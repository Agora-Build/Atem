//! Schedules (designs/messages-and-tasks.md §16) through the public API, and
//! `host-work/schedules-v1.json`: exactly what the core builds, every case
//! read back by the core's readers.
mod support;

use atem_client::session::host_work::{self, HostTarget, WorkTask};
use atem_client::session::items::{
    Aim, EVERY_MS, EndedBy, LENGTH_MS, LiveSession, MAX_CWD_LABEL_BYTES, MAX_EXCERPT_BYTES,
    MAX_SCHEDULE_RUNS, MAX_SCHEDULES, MAX_START_AHEAD_MS, PauseReason, RUN_MS, Reason, Request,
    Response, ResultBody, Run, RunReason, SCHEDULES_FEATURE, START_LATE_MS, Schedule, ScheduleAct,
    ScheduleAgent, ScheduleAnswer, ScheduleChanged, ScheduleFields, ScheduleState, Status, Target,
    Timing, Unmade, cut, excerpt, list_ok, schedule_text_ok,
};
use serde_json::{Map, Value, json};
use support::*;

const FILE: &str = "host-work/schedules-v1";

const MINUTE: u64 = 60_000;
const HOUR: u64 = 60 * MINUTE;
const DAY: u64 = 24 * HOUR;
/// 2^53 - 1, the largest number a message carries.
const LARGEST: u64 = (1 << 53) - 1;

const MSG: &str = "11111111-1111-4111-8111-111111111111";
const DECISION: &str = "22222222-2222-4222-8222-222222222222";
const ANSWER: &str = "33333333-3333-4333-8333-333333333333";
const ATTACHMENT: &str = "44444444-4444-4444-8444-444444444444";
const TASK: &str = "7d1c2b3a-4f5e-4d6c-8b7a-9f8e7d6c5b4a";
const EARLIER: &str = "8e2d3c4b-5a6f-4e7d-9c8b-0a9f8e7d6c5b";
const SCHEDULE: &str = "9f3e4d5c-6b7a-4f8e-ad9c-1b0a9f8e7d6c";
const OTHER: &str = "a04f5e6d-7c8b-4a9f-be0d-2c1b0a9f8e7d";
const THIRD: &str = "b15a6f7e-8d9c-4b0a-8f1e-3d2c1b0a9f8e";
const GEN: &str = "c26b7a8f-9e0d-4c1b-9a2f-4e3d2c1b0a9f";
const SES_A: &str = "ses-aaaaaaaaaaaa";
/// A UUID v5, which no id here is.
const V5: &str = "7d1c2b3a-4f5e-5d6c-8b7a-9f8e7d6c5b4a";

/// The start of the examples' schedules.
const START: u64 = 1_793_264_400_000;
const TEXT: &str = "Run the tests and say what failed.";
/// What its runs answer.
const PASSED: &str = "All 412 tests pass.";

fn s(text: &str) -> String {
    text.to_owned()
}

fn set(mut o: Value, key: &str, value: Value) -> Value {
    o[key] = value;
    o
}

fn unset(mut o: Value, key: &str) -> Value {
    o.as_object_mut().unwrap().remove(key);
    o
}

/// `o` with the member `key` of its object `within` set.
fn set_in(mut o: Value, within: &str, key: &str, value: Value) -> Value {
    o[within][key] = value;
    o
}

fn host_triple() -> HostTarget {
    HostTarget {
        account_id: s(ACCOUNT),
        atem_device_id: s("host-a"),
        host_trust_gen: 1,
    }
}

// --------------------------------------------- texts, excerpts and starts

/// A text longer than an excerpt whose 256th byte is the first half of a
/// character.
fn long_text() -> String {
    format!("x{}", "é".repeat(200))
}

#[test]
fn an_excerpt_is_cut_at_a_character() {
    assert_eq!(MAX_EXCERPT_BYTES, 256);
    assert_eq!(excerpt(""), "");
    assert_eq!(excerpt(TEXT), TEXT);
    let at_the_bound = "x".repeat(256);
    assert_eq!(excerpt(&at_the_bound), at_the_bound);
    assert_eq!(excerpt(&"x".repeat(257)), at_the_bound);
    assert_eq!(excerpt(&long_text()).len(), 255);
    assert!(long_text().starts_with(excerpt(&long_text())));
    // Four bytes each: 256 is a boundary, and one byte on it isn't.
    assert_eq!(excerpt(&"😀".repeat(65)).len(), 256);
    assert_eq!(excerpt(&format!("x{}", "😀".repeat(65))).len(), 253);
    assert_eq!(cut("é", 1), "");
    assert_eq!(cut("é", 0), "");
    assert_eq!(cut("é", 9), "é");
}

/// Whether a task without context or screenshot may ask for `text`.
fn task_takes(text: &str) -> bool {
    let LiveSession {
        session_id,
        process_gen,
    } = session();
    let aim = Aim::Session {
        session_id,
        process_gen,
    };
    let task = WorkTask {
        task_id: s(TASK),
        workflow_id: s(EARLIER),
        target: Target::new(host_triple(), aim).unwrap(),
        expires_at: START,
        prompt: s(text),
        context: Vec::new(),
        attachments: Vec::new(),
        mark: None,
    };
    task.valid(&host_triple())
}

#[test]
fn a_schedules_text_is_a_tasks() {
    for text in [
        s("x"),
        s(" line\n\tline "),
        "x".repeat(17 * 1024),
        // Every line escaped: one more byte each, far from a prompt's bound.
        "[atem\n".repeat(17 * 1024 / 6),
    ] {
        assert!(schedule_text_ok(&text), "{} bytes", text.len());
        assert!(task_takes(&text), "{} bytes", text.len());
    }
    for text in [
        s(""),
        s(" \n\t"),
        s("\u{3000}"),
        "x".repeat(17 * 1024 + 1),
        s("a\u{0}b"),
        s("a\rb"),
        s("a\u{1b}[0m"),
        s("a\u{85}b"),
    ] {
        assert!(!schedule_text_ok(&text), "{text:.16?}");
        assert!(!task_takes(&text), "{text:.16?}");
    }
}

fn timing(every_ms: u64, length_ms: u64, first_at: Option<u64>) -> Timing {
    Timing {
        every_ms,
        length_ms,
        first_at,
    }
}

#[test]
fn a_timing_starts_within_30_days_of_the_hosts_now() {
    assert_eq!((MAX_START_AHEAD_MS, START_LATE_MS), (30 * DAY, MINUTE));
    let now = START;
    let start = |first_at| timing(DAY, 14 * DAY, first_at).start(now);
    assert_eq!(start(None), Some(now));
    assert_eq!(start(Some(now)), Some(now));
    assert_eq!(start(Some(now + 1)), Some(now + 1));
    assert_eq!(start(Some(now + 30 * DAY)), Some(now + 30 * DAY));
    assert_eq!(start(Some(now + 30 * DAY + 1)), None);
    // Up to 60 seconds in the past counts as now.
    assert_eq!(start(Some(now - 1)), Some(now));
    assert_eq!(start(Some(now - MINUTE)), Some(now));
    assert_eq!(start(Some(now - MINUTE - 1)), None);
    assert_eq!(start(Some(0)), None);
    assert_eq!(start(Some(LARGEST)), None);

    assert_eq!((*EVERY_MS.start(), *EVERY_MS.end()), (HOUR, 30 * DAY));
    assert_eq!((*LENGTH_MS.start(), *LENGTH_MS.end()), (DAY, 90 * DAY));
    assert_eq!((*RUN_MS.start(), *RUN_MS.end()), (MINUTE, DAY));
    for (every, length, valid) in [
        (HOUR, DAY, true),
        (30 * DAY, 90 * DAY, true),
        (DAY, DAY + 1, true),
        (HOUR - 1, DAY, false),
        (30 * DAY + 1, 90 * DAY, false),
        (HOUR, DAY - 1, false),
        (HOUR, 90 * DAY + 1, false),
        // Two runs at least.
        (DAY, DAY, false),
        (2 * DAY, DAY, false),
    ] {
        assert_eq!(
            timing(every, length, None).valid(),
            valid,
            "{every} {length}"
        );
    }
    assert!(timing(HOUR, DAY, Some(LARGEST)).valid());
    assert!(!timing(HOUR, DAY, Some(LARGEST + 1)).valid());
}

// ----------------------------------------------------------- the schedule

fn session() -> LiveSession {
    LiveSession {
        session_id: s(SES_A),
        process_gen: s(GEN),
    }
}

fn run(task_id: &str, due_at: u64, status: Status, reason: Option<Reason>) -> Run {
    Run::new(task_id, due_at, status, reason, due_at + 7 * MINUTE, None).unwrap()
}

fn completed(task_id: &str, due_at: u64, at: u64, answer: &str) -> Run {
    Run::new(task_id, due_at, Status::Completed, None, at, Some(answer)).unwrap()
}

fn answered(task_id: &str, due_at: u64, answer: &str) -> Run {
    completed(task_id, due_at, due_at + 7 * MINUTE, answer)
}

fn unmade(due_at: u64, reason: RunReason) -> Unmade {
    Unmade { due_at, reason }
}

/// The run due `days` after the start, done with its answer.
fn passed(days: u64) -> Option<Run> {
    Some(answered(TASK, START + days * DAY, PASSED))
}

/// A daily schedule of two weeks, two runs done.
fn daily() -> ScheduleFields {
    ScheduleFields {
        schedule_id: s(SCHEDULE),
        rev: 1,
        sender: s("dev-phone"),
        agent: ScheduleAgent {
            provider: s("claude"),
            cwd_label: s("Atem"),
            session: Some(session()),
        },
        text: s(TEXT),
        every_ms: DAY,
        length_ms: 14 * DAY,
        run_ms: 2 * HOUR,
        starts_at: START,
        ends_at: START + 14 * DAY,
        state: ScheduleState::Active,
        asks_renewal: false,
        may_renew: false,
        next_at: Some(START + 2 * DAY),
        waits: None,
        done: 2,
        failed: 0,
        missed: 0,
        failures: 0,
        last: passed(1),
        last_missed: None,
    }
}

/// Ended at `at` by another device than its runs' sender.
fn by_mac(at: u64) -> ScheduleState {
    let by = EndedBy::Member(s("dev-mac"));
    ScheduleState::Ended { at, by }
}

/// It after all its runs, its host `late` at ending it.
fn at_its_end(late: u64) -> ScheduleFields {
    let schedule = daily();
    ScheduleFields {
        state: ScheduleState::Ended {
            at: schedule.ends_at + late,
            by: EndedBy::Time,
        },
        next_at: None,
        done: 14,
        last: passed(13),
        ..schedule
    }
}

/// It as it was made: its first run isn't due yet.
fn just_made() -> ScheduleFields {
    ScheduleFields {
        done: 0,
        next_at: Some(START),
        last: None,
        ..daily()
    }
}

/// The examples are states a host can send: the runs due until a moment are
/// the ones done, failed and missed and the one that isn't finished or
/// waits; `rev` counts the changes the name speaks of.
fn schedules() -> Vec<(&'static str, Schedule)> {
    let rows = vec![
        ("a daily one, two runs done", daily()),
        ("one just made, its first run not due yet", just_made()),
        (
            "one whose run works",
            ScheduleFields {
                last: Some(run(TASK, START + 2 * DAY, Status::Working, None)),
                next_at: Some(START + 3 * DAY),
                ..daily()
            },
        ),
        (
            "one whose run waits for an approval",
            ScheduleFields {
                last: Some(run(
                    TASK,
                    START + 2 * DAY,
                    Status::Paused,
                    Some(Reason::WaitingForApproval),
                )),
                next_at: Some(START + 3 * DAY),
                ..daily()
            },
        ),
        (
            "one whose due run waits for its agent, an earlier one missed",
            ScheduleFields {
                // The run before the missed one was made hours late, and
                // worked until after that one was due.
                run_ms: DAY,
                last: Some(completed(
                    TASK,
                    START + DAY,
                    START + 2 * DAY + 3 * HOUR,
                    PASSED,
                )),
                waits: Some(unmade(START + 3 * DAY, RunReason::AgentWorking)),
                missed: 1,
                last_missed: Some(unmade(START + 2 * DAY, RunReason::RunNotOver)),
                next_at: Some(START + 4 * DAY),
                ..daily()
            },
        ),
        (
            "one with no live session, its host off for two runs",
            ScheduleFields {
                agent: ScheduleAgent {
                    session: None,
                    ..daily().agent
                },
                waits: Some(unmade(START + 4 * DAY, RunReason::NoAgentRunning)),
                missed: 2,
                last_missed: Some(unmade(START + 3 * DAY, RunReason::HostNotReady)),
                next_at: Some(START + 5 * DAY),
                ..daily()
            },
        ),
        (
            "one whose last three runs failed",
            ScheduleFields {
                failed: 2,
                failures: 3,
                last: Some(run(
                    TASK,
                    START + 4 * DAY,
                    Status::Paused,
                    Some(Reason::Failed),
                )),
                next_at: Some(START + 5 * DAY),
                ..daily()
            },
        ),
        (
            "one whose run's reason the table doesn't hold",
            ScheduleFields {
                last: Some(run(
                    TASK,
                    START + 2 * DAY,
                    Status::Delivered,
                    Some(Reason::Unknown {
                        text: s("queued behind a backup"),
                    }),
                )),
                next_at: Some(START + 3 * DAY),
                ..daily()
            },
        ),
        (
            "one that asks to be renewed",
            ScheduleFields {
                // From 3 days before its end, when this run was due.
                done: 12,
                last: passed(11),
                next_at: Some(START + 12 * DAY),
                asks_renewal: true,
                may_renew: true,
                ..daily()
            },
        ),
        (
            "one let end, which may still be renewed",
            ScheduleFields {
                rev: 2,
                done: 12,
                last: passed(11),
                next_at: Some(START + 12 * DAY),
                may_renew: true,
                ..daily()
            },
        ),
        (
            "one renewed once, its last run made",
            ScheduleFields {
                rev: 2,
                ends_at: START + 28 * DAY,
                done: 28,
                next_at: None,
                asks_renewal: true,
                may_renew: true,
                last: passed(27),
                ..daily()
            },
        ),
        (
            "one its owner paused, which asks to be renewed",
            ScheduleFields {
                rev: 2,
                state: ScheduleState::Paused(PauseReason::ByOwner),
                next_at: None,
                asks_renewal: true,
                may_renew: true,
                missed: 1,
                last_missed: Some(unmade(START + 2 * DAY, RunReason::ByOwner)),
                ..daily()
            },
        ),
        (
            "one paused because its sender was removed",
            ScheduleFields {
                rev: 2,
                state: ScheduleState::Paused(PauseReason::SenderRemoved),
                next_at: None,
                ..daily()
            },
        ),
        (
            "one a person ended, its last answer's start cut at a character",
            ScheduleFields {
                rev: 2,
                text: s(excerpt(&long_text())),
                state: by_mac(START + 2 * DAY - HOUR),
                next_at: None,
                last: Some(answered(TASK, START + DAY, &long_text())),
                ..daily()
            },
        ),
        (
            "the shortest limits",
            ScheduleFields {
                every_ms: HOUR,
                length_ms: DAY,
                run_ms: MINUTE,
                ends_at: START + DAY,
                next_at: Some(START + 2 * HOUR),
                last: Some(completed(TASK, START + HOUR, START + HOUR + 40_000, PASSED)),
                ..daily()
            },
        ),
        (
            "the longest limits",
            ScheduleFields {
                every_ms: 30 * DAY,
                length_ms: 90 * DAY,
                run_ms: DAY,
                ends_at: START + 90 * DAY,
                next_at: Some(START + 60 * DAY),
                last: passed(30),
                ..daily()
            },
        ),
        (
            "one whose end came while its host was off",
            ScheduleFields {
                rev: 2,
                ..at_its_end(HOUR)
            },
        ),
    ];
    rows.into_iter()
        .map(|(name, fields)| {
            let schedule = Schedule::new(fields).unwrap_or_else(|why| panic!("{name}: {why}"));
            (name, schedule)
        })
        .collect()
}

/// The daily one of the examples.
fn first() -> Schedule {
    schedules().remove(0).1
}

/// Schedules no reader takes, each with why.
fn schedules_refused() -> Vec<(&'static str, Value, &'static str)> {
    let one = || first().to_json();
    let waiting = || schedules()[4].1.to_json();
    let paused = || schedules()[11].1.to_json();
    let ended = || schedules()[13].1.to_json();
    let ended_by = |by: &str| set_in(ended(), "ended", "by", json!(by));
    let last = |run: Value| set(one(), "last", run);
    let completed = || one()["last"].clone();
    let mut cases = vec![
        ("not an object", json!([one()]), "not an object"),
        ("no rev", unset(one(), "rev"), "members"),
        ("no failures", unset(one(), "failures"), "members"),
        ("no may_renew", unset(one(), "may_renew"), "members"),
        (
            "a member a schedule doesn't have",
            set(one(), "cwd", json!("/home/owner/Atem")),
            "members",
        ),
        (
            "a null next_at",
            set(one(), "next_at", Value::Null),
            "members",
        ),
        ("a null last", last(Value::Null), "members"),
        (
            "a schedule_id that is no UUID v4",
            set(one(), "schedule_id", json!(V5)),
            "schedule_id",
        ),
        ("rev 0", set(one(), "rev", json!(0)), "rev"),
        ("rev as text", set(one(), "rev", json!("1")), "rev"),
        (
            "a sender that is a service",
            set(one(), "sender", json!("service:ci")),
            "sender",
        ),
        (
            "a sender that is a device id alone",
            set(one(), "sender", json!("dev-phone")),
            "sender",
        ),
        (
            "a sender with no device id",
            set(one(), "sender", json!("member:")),
            "sender",
        ),
        (
            "an agent with its folder's path",
            set_in(one(), "agent", "cwd", json!("/home/owner/Atem")),
            "agent",
        ),
        (
            "an agent without its provider",
            set(one(), "agent", json!({"cwd_label": "Atem"})),
            "agent",
        ),
        (
            "an empty provider",
            set_in(one(), "agent", "provider", json!("")),
            "agent",
        ),
        (
            "a folder's label over 1 KiB",
            set_in(one(), "agent", "cwd_label", json!("x".repeat(1025))),
            "agent",
        ),
        (
            "a null session",
            set_in(one(), "agent", "session", Value::Null),
            "agent",
        ),
        (
            "a session without its process_gen",
            set_in(one(), "agent", "session", json!({"session_id": SES_A})),
            "agent",
        ),
        ("an empty text", set(one(), "text", json!("")), "text"),
        (
            "a text over 256 bytes",
            set(one(), "text", json!("x".repeat(257))),
            "text",
        ),
        (
            "a text with a control character",
            set(one(), "text", json!("a\rb")),
            "text",
        ),
        (
            "an interval under an hour",
            set(one(), "every_ms", json!(HOUR - 1)),
            "every_ms",
        ),
        (
            "an interval over 30 days",
            set(
                set(one(), "length_ms", json!(90 * DAY)),
                "every_ms",
                json!(30 * DAY + 1),
            ),
            "every_ms",
        ),
        (
            "a length under a day",
            set(
                set(one(), "every_ms", json!(HOUR)),
                "length_ms",
                json!(DAY - 1),
            ),
            "length_ms",
        ),
        (
            "a length over 90 days",
            set(one(), "length_ms", json!(90 * DAY + 1)),
            "length_ms",
        ),
        (
            "a length that is the interval",
            set(one(), "length_ms", json!(DAY)),
            "length_ms",
        ),
        (
            "a run under a minute",
            set(one(), "run_ms", json!(MINUTE - 1)),
            "run_ms",
        ),
        (
            "a run over 24 hours",
            set(one(), "run_ms", json!(DAY + 1)),
            "run_ms",
        ),
        (
            "an end that is its start",
            set(one(), "ends_at", json!(START)),
            "ends_at",
        ),
        (
            "a negative starts_at",
            set(one(), "starts_at", json!(-1)),
            "starts_at",
        ),
        (
            "a state there isn't",
            set(one(), "state", json!("done")),
            "state",
        ),
        (
            "an active one with a reason",
            set(one(), "reason", json!("by owner")),
            "reason",
        ),
        (
            "a paused one without its reason",
            unset(paused(), "reason"),
            "reason",
        ),
        (
            "one paused for a reason there isn't",
            set(paused(), "reason", json!("run not over")),
            "reason",
        ),
        (
            "an ended one with a reason",
            set(ended(), "reason", json!("by owner")),
            "reason",
        ),
        (
            "an ended one without what ended it",
            unset(ended(), "ended"),
            "ended",
        ),
        (
            "an active one with what ended it",
            set(one(), "ended", ended()["ended"].clone()),
            "ended",
        ),
        (
            "a paused one with what ended it",
            set(paused(), "ended", ended()["ended"].clone()),
            "ended",
        ),
        (
            "one ended without the time",
            set(ended(), "ended", json!({"by": "time"})),
            "ended",
        ),
        (
            "one ended without by",
            set(ended(), "ended", json!({"at": START})),
            "ended",
        ),
        (
            "one ended with a third member",
            set_in(ended(), "ended", "from", json!("local")),
            "ended",
        ),
        (
            "a null ended",
            set(ended(), "ended", Value::Null),
            "members",
        ),
        (
            "one ended before 1970",
            set_in(ended(), "ended", "at", json!(-1)),
            "ended",
        ),
        (
            "one ended at a time as text",
            set_in(ended(), "ended", "at", json!("1")),
            "ended",
        ),
        ("one ended by a service", ended_by("service:ci"), "ended"),
        (
            "one ended by a browser",
            ended_by("browser:grant-1"),
            "ended",
        ),
        ("one ended by a name there isn't", ended_by("atem"), "ended"),
        (
            "one ended by a device id alone",
            ended_by("dev-mac"),
            "ended",
        ),
        ("one ended by no device id", ended_by("member:"), "ended"),
        ("one ended by nobody", ended_by(""), "ended"),
        (
            "one that asks and may not be renewed",
            set(one(), "asks_renewal", json!(true)),
            "asks_renewal",
        ),
        (
            "asks_renewal as a number",
            set(one(), "asks_renewal", json!(1)),
            "asks_renewal",
        ),
        (
            "an ended one that may be renewed",
            set(ended(), "may_renew", json!(true)),
            "may_renew",
        ),
        (
            "a paused one with a next run",
            set(paused(), "next_at", json!(START + 3 * DAY)),
            "next_at",
        ),
        (
            "an ended one with a next run",
            set(ended(), "next_at", json!(START + 3 * DAY)),
            "next_at",
        ),
        (
            "a paused one whose run waits",
            set(paused(), "waits", waiting()["waits"].clone()),
            "waits",
        ),
        (
            "a run that waits for an earlier run",
            set_in(waiting(), "waits", "reason", json!("run not over")),
            "waits",
        ),
        (
            "a run that waits for a person's decision",
            set_in(waiting(), "waits", "reason", json!("by owner")),
            "waits",
        ),
        (
            "a waiting run without its due time",
            set(waiting(), "waits", json!({"reason": "agent working"})),
            "waits",
        ),
        (
            "a missed run with its task",
            set_in(waiting(), "last_missed", "task_id", json!(TASK)),
            "last_missed",
        ),
        (
            "a run missed for a reason there isn't",
            set_in(waiting(), "last_missed", "reason", json!("sender removed")),
            "last_missed",
        ),
        ("a negative count", set(one(), "done", json!(-1)), "done"),
        ("failed as text", set(one(), "failed", json!("2")), "failed"),
        (
            "missed as a flag",
            set(one(), "missed", json!(false)),
            "missed",
        ),
        (
            "failures as a list",
            set(one(), "failures", json!([])),
            "failures",
        ),
        (
            "a run no reader takes",
            last(unset(completed(), "task_id")),
            "last",
        ),
    ];
    // Every rule of a run, as `last` refuses it.
    cases.extend(
        runs_refused()
            .into_iter()
            .map(|(name, run, _)| (name, last(run), "last")),
    );
    cases
}

#[test]
fn a_schedule_reads_as_it_was_built() {
    for (name, schedule) in schedules() {
        let value = schedule.to_json();
        assert_eq!(Schedule::read(&value).as_ref(), Ok(&schedule), "{name}");
        assert_eq!(serde_json::to_value(&schedule).unwrap(), value, "{name}");
        assert_eq!(
            serde_json::from_value::<Schedule>(value).unwrap(),
            schedule,
            "{name}"
        );
    }
    for (name, value, why) in schedules_refused() {
        assert_eq!(Schedule::read(&value).err(), Some(why), "{name}");
        assert!(serde_json::from_value::<Schedule>(value).is_err(), "{name}");
    }
    let schedule = first();
    assert_eq!(schedule.sender, "dev-phone");
    assert_eq!(schedule.to_json()["sender"], "member:dev-phone");

    // What the file can't hold: a number beyond 2^53-1, or a fraction.
    let waiting = schedules()[4].1.to_json();
    for key in [
        "rev",
        "starts_at",
        "ends_at",
        "next_at",
        "done",
        "failed",
        "missed",
        "failures",
    ] {
        let value = set(schedule.to_json(), key, json!(LARGEST + 1));
        assert_eq!(Schedule::read(&value).err(), Some(key));
    }
    for key in ["waits", "last_missed"] {
        let value = set_in(waiting.clone(), key, "due_at", json!(LARGEST + 1));
        assert_eq!(Schedule::read(&value).err(), Some(key));
    }
    let ended = schedules()[13].1.to_json();
    for at in [json!(LARGEST + 1), json!(1.5)] {
        let value = set_in(ended.clone(), "ended", "at", at);
        assert_eq!(Schedule::read(&value).err(), Some("ended"));
    }
}

/// A builder makes nothing a reader refuses: each rule of the check.
#[test]
fn a_schedule_no_reader_takes_is_not_built() {
    type Edit = fn(&mut ScheduleFields);
    let edits: Vec<(Edit, &str)> = vec![
        (|f| f.schedule_id = s("nightly"), "schedule_id"),
        (|f| f.rev = 0, "rev"),
        (|f| f.rev = LARGEST + 1, "rev"),
        (|f| f.sender = s("member:dev-phone/1"), "sender"),
        (|f| f.agent.provider = s("claude code"), "agent"),
        (
            |f| f.agent.cwd_label = "x".repeat(MAX_CWD_LABEL_BYTES + 1),
            "agent",
        ),
        (
            |f| {
                f.agent.session = Some(LiveSession {
                    session_id: s("ses-1"),
                    ..session()
                })
            },
            "agent",
        ),
        (
            |f| {
                f.agent.session = Some(LiveSession {
                    process_gen: s(V5),
                    ..session()
                })
            },
            "agent",
        ),
        (|f| f.text = String::new(), "text"),
        (|f| f.text = "x".repeat(MAX_EXCERPT_BYTES + 1), "text"),
        (|f| f.text = s("a\u{0}"), "text"),
        (|f| f.every_ms = HOUR - 1, "every_ms"),
        (|f| f.length_ms = f.every_ms, "length_ms"),
        (|f| f.run_ms = DAY + 1, "run_ms"),
        (|f| f.ends_at = f.starts_at, "ends_at"),
        (|f| f.asks_renewal = true, "asks_renewal"),
        (
            |f| {
                f.state = by_mac(START);
                f.next_at = None;
                f.may_renew = true;
            },
            "may_renew",
        ),
        (|f| f.state = by_mac(START), "next_at"),
        (|f| f.state = by_mac(LARGEST + 1), "ended"),
        (
            |f| {
                let by = EndedBy::Member(s("dev-mac/1"));
                f.state = ScheduleState::Ended { at: START, by };
            },
            "ended",
        ),
        (
            |f| f.state = ScheduleState::Paused(PauseReason::SenderRemoved),
            "next_at",
        ),
        (
            |f| f.waits = Some(unmade(START, RunReason::RunNotOver)),
            "waits",
        ),
        (
            |f| {
                f.state = ScheduleState::Paused(PauseReason::ByOwner);
                f.next_at = None;
                f.waits = Some(unmade(START, RunReason::AgentWorking));
            },
            "waits",
        ),
        (
            |f| f.waits = Some(unmade(LARGEST + 1, RunReason::AgentWorking)),
            "waits",
        ),
        (
            |f| f.last_missed = Some(unmade(LARGEST + 1, RunReason::ByOwner)),
            "last_missed",
        ),
        (|f| f.failures = LARGEST + 1, "failures"),
    ];
    for (edit, why) in edits {
        let mut fields = daily();
        edit(&mut fields);
        assert_eq!(Schedule::new(fields.clone()).err(), Some(why), "{fields:?}");
    }
    // The bounds themselves.
    let mut fields = daily();
    fields.agent.cwd_label = "x".repeat(MAX_CWD_LABEL_BYTES);
    fields.text = "x".repeat(MAX_EXCERPT_BYTES);
    fields.rev = LARGEST;
    assert!(Schedule::new(fields).is_ok());
}

#[test]
fn the_names_and_reasons() {
    for (act, name) in [
        (ScheduleAct::Pause, "pause"),
        (ScheduleAct::Resume, "resume"),
        (ScheduleAct::Renew, "renew"),
        (ScheduleAct::LetEnd, "let_end"),
        (ScheduleAct::End, "end"),
    ] {
        assert_eq!(act.as_str(), name);
        assert_eq!(ScheduleAct::parse(name), Some(act));
        assert_eq!(json!(act), json!(name));
    }
    for name in ["", "Pause", "stop", "letEnd"] {
        assert_eq!(ScheduleAct::parse(name), None, "{name:?}");
    }
    assert_eq!(ScheduleState::Active.as_str(), "active");
    assert_eq!(by_mac(START).as_str(), "ended");
    for (reason, text) in [
        (PauseReason::ByOwner, "by owner"),
        (PauseReason::SenderRemoved, "sender removed"),
    ] {
        assert_eq!(reason.as_text(), text);
        assert_eq!(PauseReason::parse(text), Some(reason));
        assert_eq!(ScheduleState::Paused(reason).as_str(), "paused");
    }
    // §16.6's table: a run never waits for the last two.
    for (reason, text, waits) in [
        (RunReason::NoAgentRunning, "no agent running", true),
        (RunReason::AgentNotReady, "agent not ready", true),
        (RunReason::AgentWorking, "agent working", true),
        (RunReason::HostNotReady, "host not ready", true),
        (RunReason::RunNotOver, "run not over", false),
        (RunReason::ByOwner, "by owner", false),
    ] {
        assert_eq!(reason.as_text(), text);
        assert_eq!(RunReason::parse(text), Some(reason));
        assert_eq!(reason.waits(), waits, "{text}");
        let schedule = Schedule::new(ScheduleFields {
            waits: Some(unmade(START, reason)),
            ..daily()
        });
        assert_eq!(schedule.is_ok(), waits, "{text}");
        let missed = ScheduleFields {
            last_missed: Some(unmade(START, reason)),
            ..daily()
        };
        assert!(Schedule::new(missed).is_ok(), "{text}");
    }
    assert_eq!(RunReason::parse("sender removed"), None);
    assert_eq!(PauseReason::parse("run not over"), None);
}

// ------------------------------------------------------------------- runs

/// Runs in each status, with the reasons beside it and whether each is over
/// (§16.3).
fn runs() -> Vec<(&'static str, Run, bool)> {
    let reasoned = |status, reason| run(TASK, START, status, Some(reason));
    vec![
        (
            "just made",
            run(TASK, START, Status::Delivered, None),
            false,
        ),
        (
            "its session restarting",
            reasoned(Status::Delivered, Reason::HostNotReady),
            false,
        ),
        ("taken", run(TASK, START, Status::Consumed, None), false),
        ("working", run(TASK, START, Status::Working, None), false),
        (
            "waiting for an approval",
            reasoned(Status::Paused, Reason::WaitingForApproval),
            false,
        ),
        (
            "waiting for an answer",
            reasoned(Status::Paused, Reason::WaitingForAnAnswer),
            false,
        ),
        (
            "stopped by a person",
            reasoned(Status::Paused, Reason::Interrupted),
            true,
        ),
        ("failed", reasoned(Status::Paused, Reason::Failed), true),
        (
            "its turn's end not known",
            reasoned(Status::Paused, Reason::NeedsADecision),
            true,
        ),
        (
            "completed with its answer",
            answered(TASK, START, PASSED),
            true,
        ),
        (
            "completed with no answer",
            run(TASK, START, Status::Completed, None),
            true,
        ),
        (
            "still paused when the next one was made",
            reasoned(Status::Cancelled, Reason::NoDecision),
            true,
        ),
        (
            "expired",
            reasoned(Status::Cancelled, Reason::Expired),
            true,
        ),
    ]
}

/// Runs no reader takes, each with why.
fn runs_refused() -> Vec<(&'static str, Value, &'static str)> {
    let completed = || answered(TASK, START, PASSED).to_json();
    let working = || run(TASK, START, Status::Working, None).to_json();
    let paused = || run(TASK, START, Status::Paused, Some(Reason::Failed)).to_json();
    vec![
        (
            "a run without its due time",
            unset(working(), "due_at"),
            "members",
        ),
        (
            "a run with a receipt's counter",
            set(working(), "n", json!(3)),
            "members",
        ),
        (
            "a run with a null answer",
            set(completed(), "answer", Value::Null),
            "members",
        ),
        (
            "a run whose task_id is a UUID v5",
            set(working(), "task_id", json!(V5)),
            "task_id",
        ),
        (
            "a run due at a time before 1970",
            set(working(), "due_at", json!(-1)),
            "due_at",
        ),
        (
            "a run with no time",
            set(working(), "at", json!("now")),
            "at",
        ),
        (
            "a run with a status there isn't",
            set(working(), "status", json!("failed")),
            "status",
        ),
        (
            "a run that is sent, which a receipt never says",
            set(working(), "status", json!("sent")),
            "status",
        ),
        (
            "a paused run without its reason",
            unset(paused(), "reason"),
            "reason",
        ),
        (
            "a run with an empty reason",
            set(paused(), "reason", json!("")),
            "reason",
        ),
        (
            "a working run with an answer",
            set(working(), "answer", json!(TEXT)),
            "answer",
        ),
        (
            "a paused run with an answer",
            set(paused(), "answer", json!(TEXT)),
            "answer",
        ),
        (
            "a run with an empty answer",
            set(completed(), "answer", json!("")),
            "answer",
        ),
        (
            "a run with an answer over 256 bytes",
            set(completed(), "answer", json!("x".repeat(257))),
            "answer",
        ),
        (
            "a run's answer with a control character",
            set(completed(), "answer", json!("a\u{1b}[0m")),
            "answer",
        ),
    ]
}

#[test]
fn a_run_reads_as_it_was_built() {
    for (name, run, over) in runs() {
        assert_eq!(Run::read(&run.to_json()).as_ref(), Ok(&run), "{name}");
        assert_eq!(run.over(), over, "{name}");
    }
    for (name, value, why) in runs_refused() {
        assert_eq!(Run::read(&value).err(), Some(why), "{name}");
    }
    let one = answered(TASK, START, &long_text());
    assert_eq!(one.task_id(), TASK);
    assert_eq!((one.due_at(), one.at()), (START, START + 7 * MINUTE));
    assert_eq!((one.status(), one.reason()), (Status::Completed, None));
    assert_eq!(one.answer(), Some(excerpt(&long_text())));
    // An empty answer is none; only a Completed run has one.
    let built = |status, reason, answer| Run::new(TASK, START, status, reason, START, answer);
    let empty = built(Status::Completed, None, Some("")).unwrap();
    assert_eq!(empty.answer(), None);
    assert_eq!(
        built(Status::Working, None, Some(TEXT)).err(),
        Some("answer")
    );
    assert_eq!(
        built(Status::Cancelled, Some(Reason::Expired), Some(TEXT)).err(),
        Some("answer")
    );
    assert_eq!(
        built(Status::Completed, None, Some("a\u{0}")).err(),
        Some("answer")
    );
    assert_eq!(built(Status::Relayed, None, None).err(), Some("status"));
    // A reason stands beside its own status.
    assert_eq!(
        built(Status::Paused, Some(Reason::Expired), None).err(),
        Some("reason")
    );
    assert_eq!(built(Status::Cancelled, None, None).err(), Some("reason"));
    let beyond = |due_at, at| Run::new(TASK, due_at, Status::Working, None, at, None).err();
    assert_eq!(beyond(LARGEST + 1, START), Some("due_at"));
    assert_eq!(beyond(START, LARGEST + 1), Some("at"));
}

// --------------------------------------------------------------- requests

fn list() -> Request {
    Request::schedule_list(MSG, &host_triple())
}

fn get() -> Request {
    Request::schedule_get(MSG, &host_triple(), SCHEDULE)
}

fn put(
    rev: u64,
    text: &str,
    run_ms: u64,
    timing: Option<Timing>,
    session: Option<LiveSession>,
) -> Request {
    let host = host_triple();
    Request::schedule_put(
        MSG, &host, SCHEDULE, DECISION, rev, text, run_ms, timing, session,
    )
}

/// Makes the daily schedule.
fn make() -> Request {
    let times = timing(DAY, 14 * DAY, Some(START));
    put(0, TEXT, 2 * HOUR, Some(times), Some(session()))
}

const CHANGED_TEXT: &str = "Run the tests and say which are slow.";

/// Changes its text and how long a run may take; its times stay.
fn change() -> Request {
    put(3, CHANGED_TEXT, HOUR, None, None)
}

fn act(act: ScheduleAct) -> Request {
    Request::schedule_act(MSG, &host_triple(), SCHEDULE, DECISION, 3, act)
}

fn requests() -> Vec<(&'static str, Request)> {
    vec![
        ("every schedule of the host", list()),
        ("one schedule with its whole text and its runs", get()),
        ("make a daily schedule that starts at a time", make()),
        (
            "make one that starts now, at the shortest limits",
            put(
                0,
                "x",
                MINUTE,
                Some(timing(HOUR, DAY, None)),
                Some(session()),
            ),
        ),
        (
            "make one at the longest limits",
            put(
                0,
                &"x".repeat(17 * 1024),
                DAY,
                Some(timing(30 * DAY, 90 * DAY, Some(START))),
                Some(session()),
            ),
        ),
        ("change a schedule's text; its times stay", change()),
        (
            "change a schedule's times: it starts anew",
            put(3, TEXT, HOUR, Some(timing(HOUR, DAY, None)), None),
        ),
        ("pause", act(ScheduleAct::Pause)),
        ("resume", act(ScheduleAct::Resume)),
        ("renew", act(ScheduleAct::Renew)),
        ("let it end", act(ScheduleAct::LetEnd)),
        ("end", act(ScheduleAct::End)),
        (
            "an act on the largest rev",
            Request::schedule_act(
                MSG,
                &host_triple(),
                SCHEDULE,
                DECISION,
                LARGEST,
                ScheduleAct::End,
            ),
        ),
    ]
}

/// Messages whose `data` no reader takes as one of the four requests, each
/// with why.
fn requests_refused() -> Vec<(&'static str, Value, &'static str)> {
    let data = |request: Request| request.to_json()["data"].clone();
    let list = || data(list());
    let get = || data(get());
    let make = || data(make());
    let change = || data(change());
    let act = || data(act(ScheduleAct::Pause));
    let time = |key: &str, value: Value| set_in(make(), "timing", key, value);
    vec![
        ("v 2", set(list(), "v", json!(2)), "v"),
        (
            "an id that is no UUID v4",
            set(list(), "id", json!("1")),
            "id",
        ),
        (
            "a host triple without its account",
            set(
                list(),
                "host",
                json!({"atem_device_id": "host-a", "host_trust_gen": 1}),
            ),
            "host",
        ),
        ("a list without its host", unset(list(), "host"), "members"),
        (
            "a list with a cursor",
            set(list(), "after", json!(0)),
            "members",
        ),
        (
            "a list of one schedule",
            set(list(), "schedule_id", json!(SCHEDULE)),
            "members",
        ),
        (
            "an op there isn't",
            set(list(), "op", json!("schedule_delete")),
            "op",
        ),
        (
            "an op that is a list",
            set(list(), "op", json!(["schedule_list"])),
            "op",
        ),
        (
            "a get without its schedule_id",
            unset(get(), "schedule_id"),
            "members",
        ),
        (
            "a get of a UUID v5",
            set(get(), "schedule_id", json!(V5)),
            "schedule_id",
        ),
        (
            "a get with a null schedule_id",
            set(get(), "schedule_id", Value::Null),
            "members",
        ),
        (
            "a get with a request_id",
            set(get(), "request_id", json!(DECISION)),
            "members",
        ),
        (
            "a put without its request_id",
            unset(make(), "request_id"),
            "members",
        ),
        ("a put without its rev", unset(make(), "rev"), "members"),
        ("a put without its text", unset(change(), "text"), "members"),
        (
            "a put without its run_ms",
            unset(change(), "run_ms"),
            "members",
        ),
        (
            "a put with its interval beside the timing",
            set(make(), "every_ms", json!(DAY)),
            "members",
        ),
        (
            "a put with a null timing",
            set(change(), "timing", Value::Null),
            "members",
        ),
        (
            "a put with a null session",
            set(change(), "session", Value::Null),
            "members",
        ),
        (
            "a put of a schedule_id that is no UUID v4",
            set(make(), "schedule_id", json!("nightly")),
            "schedule_id",
        ),
        (
            "a put whose request_id is a UUID v5",
            set(make(), "request_id", json!(V5)),
            "request_id",
        ),
        ("a negative rev", set(change(), "rev", json!(-1)), "rev"),
        ("rev as text", set(change(), "rev", json!("3")), "rev"),
        (
            "a new schedule without its timing",
            unset(make(), "timing"),
            "timing",
        ),
        (
            "a new schedule without its session",
            unset(make(), "session"),
            "session",
        ),
        (
            "a new schedule with neither",
            unset(unset(make(), "session"), "timing"),
            "session",
        ),
        (
            "a change that names a session",
            set(change(), "session", json!(session())),
            "session",
        ),
        (
            "a new schedule's put with a rev",
            set(make(), "rev", json!(1)),
            "session",
        ),
        ("an empty text", set(make(), "text", json!("")), "text"),
        ("a blank text", set(make(), "text", json!(" \n\t")), "text"),
        (
            "a text over 17 KiB",
            set(make(), "text", json!("x".repeat(17 * 1024 + 1))),
            "text",
        ),
        (
            "a text with a carriage return",
            set(make(), "text", json!("one\r\ntwo")),
            "text",
        ),
        (
            "a text with a NUL",
            set(make(), "text", json!("a\u{0}b")),
            "text",
        ),
        (
            "a text that is a list",
            set(make(), "text", json!([TEXT])),
            "text",
        ),
        (
            "a run under a minute",
            set(make(), "run_ms", json!(MINUTE - 1)),
            "run_ms",
        ),
        (
            "a run over 24 hours",
            set(make(), "run_ms", json!(DAY + 1)),
            "run_ms",
        ),
        (
            "an interval under an hour",
            time("every_ms", json!(HOUR - 1)),
            "timing",
        ),
        (
            "an interval over 30 days",
            set(
                make(),
                "timing",
                json!({"every_ms": 30 * DAY + 1, "length_ms": 90 * DAY}),
            ),
            "timing",
        ),
        (
            "a length under a day",
            set(
                make(),
                "timing",
                json!({"every_ms": HOUR, "length_ms": DAY - 1}),
            ),
            "timing",
        ),
        (
            "a length over 90 days",
            time("length_ms", json!(90 * DAY + 1)),
            "timing",
        ),
        (
            "a length that is the interval: one run",
            time("length_ms", json!(DAY)),
            "timing",
        ),
        (
            "a timing without its length",
            set(make(), "timing", json!({"every_ms": DAY})),
            "timing",
        ),
        (
            "a timing with an end",
            time("ends_at", json!(START + DAY)),
            "timing",
        ),
        ("a null first_at", time("first_at", Value::Null), "timing"),
        ("a negative first_at", time("first_at", json!(-1)), "timing"),
        (
            "a session that is its id alone",
            set(make(), "session", json!(SES_A)),
            "session",
        ),
        (
            "a session without its process_gen",
            set(make(), "session", json!({"session_id": SES_A})),
            "session",
        ),
        (
            "a session_id that is no session id",
            set_in(make(), "session", "session_id", json!("ses-1")),
            "session",
        ),
        (
            "a process_gen that is no UUID v4",
            set_in(make(), "session", "process_gen", json!("1")),
            "session",
        ),
        (
            "a session with its host",
            set_in(make(), "session", "host_id", json!("host-a")),
            "session",
        ),
        ("an act without its act", unset(act(), "act"), "members"),
        (
            "an act with a null act",
            set(act(), "act", Value::Null),
            "members",
        ),
        (
            "an act with a text",
            set(act(), "text", json!(TEXT)),
            "members",
        ),
        (
            "an act there isn't",
            set(act(), "act", json!("stop")),
            "act",
        ),
        (
            "an act in another spelling",
            set(act(), "act", json!("letEnd")),
            "act",
        ),
        ("an act on rev 0", set(act(), "rev", json!(0)), "rev"),
        (
            "an act on a UUID v5",
            set(act(), "schedule_id", json!(V5)),
            "schedule_id",
        ),
        (
            "an act whose request_id is no UUID v4",
            set(act(), "request_id", json!("again")),
            "request_id",
        ),
    ]
}

#[test]
fn the_requests_read_as_they_were_built() {
    assert_eq!(SCHEDULES_FEATURE, "host.schedules");
    for (name, request) in requests() {
        assert!(request.valid(), "{name}");
        let message = request.to_json();
        assert_eq!(message["type"], "session", "{name}");
        assert_eq!(
            Request::from_data(&message["data"]).as_ref(),
            Ok(&request),
            "{name}"
        );
        assert!(Request::is_op(message["data"]["op"].as_str().unwrap()));
        assert_eq!((request.id(), request.host()), (MSG, &host_triple()));
        // A host reads it among host work's requests.
        assert_eq!(
            host_work::Request::from_data(&message["data"]).unwrap(),
            host_work::Request::Item(request.clone()),
            "{name}"
        );
        assert_eq!(request.feature(), SCHEDULES_FEATURE, "{name}");
        assert!(request.available_in(&["host.work", SCHEDULES_FEATURE]));
        assert!(!request.available_in(&["host.work", "host.activity"]));
    }
    for (name, data, why) in requests_refused() {
        assert_eq!(Request::from_data(&data), Err(why), "{name}");
    }
    // What a builder can hold and no reader takes isn't valid.
    let times = timing(DAY, 14 * DAY, None);
    let rev = |rev| {
        Request::schedule_act(
            MSG,
            &host_triple(),
            SCHEDULE,
            DECISION,
            rev,
            ScheduleAct::End,
        )
    };
    for (request, why) in [
        (Request::schedule_list("1", &host_triple()), "id"),
        (
            Request::schedule_get(MSG, &host_triple(), "nightly"),
            "schedule_id",
        ),
        (rev(0), "rev"),
        (rev(LARGEST + 1), "rev"),
        (put(LARGEST + 1, TEXT, HOUR, None, None), "rev"),
        (put(0, TEXT, HOUR, None, Some(session())), "timing"),
        (put(0, TEXT, HOUR, Some(times), None), "session"),
        (put(1, TEXT, HOUR, Some(times), Some(session())), "session"),
        (put(1, "", HOUR, None, None), "text"),
        (put(1, TEXT, 0, None, None), "run_ms"),
        (
            put(1, TEXT, HOUR, Some(timing(DAY, DAY, None)), None),
            "timing",
        ),
        (
            put(
                1,
                TEXT,
                HOUR,
                Some(timing(DAY, 2 * DAY, Some(LARGEST + 1))),
                None,
            ),
            "timing",
        ),
        (
            put(
                0,
                TEXT,
                HOUR,
                Some(times),
                Some(LiveSession {
                    session_id: s("ses-1"),
                    ..session()
                }),
            ),
            "session",
        ),
    ] {
        assert!(!request.valid(), "{request:?}");
        assert_eq!(Request::from_data(&request.to_json()["data"]), Err(why));
    }
}

fn gates() -> Value {
    [
        (list(), vec![SCHEDULES_FEATURE]),
        (list(), vec!["host.activity"]),
        (get(), vec!["host.work", SCHEDULES_FEATURE]),
        (get(), vec![]),
        (make(), vec![SCHEDULES_FEATURE]),
        (make(), vec!["host.work"]),
        (act(ScheduleAct::End), vec![SCHEDULES_FEATURE]),
        (act(ScheduleAct::End), vec!["host.schedule"]),
    ]
    .into_iter()
    .map(|(request, features)| {
        json!({
            "request": request.to_json()["data"]["op"],
            "features": features,
            "available": request.available_in(&features),
        })
    })
    .collect()
}

// ---------------------------------------------------------------- answers

fn response(request: &Request, result: ResultBody) -> Response {
    Response {
        id: s(ANSWER),
        re: s(request.id()),
        host: request.host().clone(),
        attachment_gen: s(ATTACHMENT),
        channel_id: s("channel"),
        result,
    }
}

fn result_data(response: &Response) -> Value {
    response.to_json()["data"].clone()
}

/// `fields` as the schedule `id` at `rev`.
fn at_rev(fields: ScheduleFields, id: &str, rev: u64) -> Schedule {
    Schedule::new(ScheduleFields {
        schedule_id: s(id),
        rev,
        ..fields
    })
    .unwrap()
}

/// The answer to a `schedule_put` or a `schedule_act`.
fn one(schedule: Schedule) -> ResultBody {
    ResultBody::Schedule(Box::new(ScheduleAnswer::new(schedule)))
}

/// The answer to a `schedule_get`.
fn whole(schedule: Schedule, text: &str, runs: Vec<Run>) -> ResultBody {
    ResultBody::Schedule(Box::new(
        ScheduleAnswer::whole(schedule, text, runs).unwrap(),
    ))
}

/// The daily schedule whose first run failed: it was Cancelled when the
/// second one was made ([`two_runs`]).
fn first_run_failed() -> ScheduleFields {
    ScheduleFields {
        done: 1,
        failed: 1,
        ..daily()
    }
}

/// It after [`change`], [`ScheduleAct::Pause`] and [`ScheduleAct::End`].
fn changed() -> ScheduleFields {
    ScheduleFields {
        text: s(CHANGED_TEXT),
        run_ms: HOUR,
        ..first_run_failed()
    }
}

fn paused() -> ScheduleFields {
    ScheduleFields {
        state: ScheduleState::Paused(PauseReason::ByOwner),
        next_at: None,
        ..first_run_failed()
    }
}

fn ended() -> ScheduleFields {
    ScheduleFields {
        state: by_mac(START + 2 * DAY - HOUR),
        next_at: None,
        ..first_run_failed()
    }
}

/// The runs of [`first_run_failed`].
fn two_runs() -> Vec<Run> {
    let reason = Some(Reason::NoDecision);
    let (due, next) = (START, START + DAY);
    vec![
        answered(TASK, next, PASSED),
        Run::new(EARLIER, due, Status::Cancelled, reason, next, None).unwrap(),
    ]
}

/// `host_work_result`s that read, each the answer to its request.
fn results() -> Vec<(&'static str, Request, Response)> {
    // Another schedule of the host, its last run a task of its own.
    let another = |i: usize, id: &str| {
        let schedule = set(schedules()[i].1.to_json(), "schedule_id", json!(id));
        let task = json!(numbered(i));
        Schedule::read(&set_in(schedule, "last", "task_id", task)).unwrap()
    };
    let several = vec![first(), another(4, OTHER), another(13, THIRD)];
    let long = Schedule::new(ScheduleFields {
        text: s(excerpt(&long_text())),
        ..just_made()
    })
    .unwrap();
    vec![
        ("no schedule", list(), ResultBody::Schedules(Vec::new())),
        (
            "three schedules, one waiting, one ended",
            list(),
            ResultBody::Schedules(several),
        ),
        (
            "one schedule with its text and two runs, newest first",
            get(),
            whole(at_rev(first_run_failed(), SCHEDULE, 1), TEXT, two_runs()),
        ),
        (
            "one with a text longer than it shows, no run yet",
            get(),
            whole(long, &long_text(), Vec::new()),
        ),
        (
            "a schedule made",
            make(),
            one(at_rev(just_made(), SCHEDULE, 1)),
        ),
        (
            "a schedule changed",
            change(),
            one(at_rev(changed(), SCHEDULE, 4)),
        ),
        (
            "a schedule paused",
            act(ScheduleAct::Pause),
            one(at_rev(paused(), SCHEDULE, 4)),
        ),
        (
            "an act sent again: since it was accepted, only the host itself changed the schedule, at its end",
            act(ScheduleAct::LetEnd),
            one(at_rev(at_its_end(0), SCHEDULE, 5)),
        ),
    ]
    .into_iter()
    .map(|(name, request, result)| {
        let response = response(&request, result);
        (name, request, response)
    })
    .collect()
}

/// `host_work_result` data no reader takes, each with why.
fn results_refused() -> Vec<(&'static str, Value, &'static str)> {
    let listed = || result_data(&results()[1].2);
    let detail = || result_data(&results()[2].2);
    let long = || result_data(&results()[3].2);
    let made = || result_data(&results()[4].2);
    let without = |mut data: Value, key: &str| {
        data["result"].as_object_mut().unwrap().remove(key);
        data
    };
    let runs = |edit: &dyn Fn(&mut Vec<Value>)| {
        let mut data = detail();
        edit(data["result"]["runs"].as_array_mut().unwrap());
        data
    };
    let bad = "invalid host work result";
    let mut cases = vec![
        ("no attachment_gen", unset(listed(), "attachment_gen"), bad),
        (
            "a list without its schedules",
            without(listed(), "schedules"),
            "members",
        ),
        (
            "a list with a cursor",
            set_in(listed(), "result", "next", json!(3)),
            "members",
        ),
        (
            "schedules that is no list",
            set_in(listed(), "result", "schedules", json!({})),
            "schedules",
        ),
        (
            "a schedule twice",
            set_in(
                listed(),
                "result",
                "schedules",
                json!([first(), schedules()[1].1]),
            ),
            "schedules",
        ),
        (
            "a schedule no reader takes",
            set_in(
                listed(),
                "result",
                "schedules",
                json!([set(first().to_json(), "rev", json!(0))]),
            ),
            "rev",
        ),
        (
            "an answer without its schedule",
            without(made(), "schedule"),
            "members",
        ),
        (
            "a schedule's rule broken in an answer",
            set_in(
                made(),
                "result",
                "schedule",
                unset(first().to_json(), "text"),
            ),
            "members",
        ),
        (
            "a text without the runs",
            without(detail(), "runs"),
            "members",
        ),
        (
            "runs without the text",
            without(detail(), "text"),
            "members",
        ),
        (
            "a member an answer doesn't have",
            set_in(made(), "result", "more", json!(false)),
            "members",
        ),
        (
            "a text the schedule doesn't show the start of",
            set_in(detail(), "result", "text", json!("Run the tests.")),
            "text",
        ),
        (
            "a schedule that shows less of its text than fits",
            set_in(
                detail(),
                "result",
                "text",
                json!(format!("{TEXT} Then tag.")),
            ),
            "text",
        ),
        (
            "a text with a NUL past what the schedule shows",
            set_in(
                long(),
                "result",
                "text",
                json!(format!("{}\u{0}", long_text())),
            ),
            "text",
        ),
        (
            "runs that is no list",
            set_in(detail(), "result", "runs", json!({})),
            "runs",
        ),
        (
            "a run twice",
            runs(&|runs| runs.push(runs[0].clone())),
            "runs",
        ),
        ("another op", set(made(), "op", json!("work_result")), bad),
        (
            "a result of a kind this reader doesn't have",
            set_in(made(), "result", "kind", json!("schedule_list")),
            "kind",
        ),
    ];
    cases.extend(
        runs_refused()
            .into_iter()
            .map(|(name, run, why)| (name, runs(&|runs| runs[1] = run.clone()), why)),
    );
    cases
}

/// A request, a result that reads, and whether it answers the request.
fn answers() -> Vec<(&'static str, Request, Response, bool)> {
    let other_host = HostTarget {
        host_trust_gen: 2,
        ..host_triple()
    };
    let mut another_re = response(&act(ScheduleAct::End), one(at_rev(ended(), SCHEDULE, 4)));
    another_re.re = s(DECISION);
    let detail = |id: &str| whole(at_rev(first_run_failed(), id, 4), TEXT, two_runs());
    let mut cases: Vec<(&'static str, Request, Response, bool)> = results()
        .into_iter()
        .map(|(name, request, response)| (name, request, response, true))
        .collect();
    cases.extend([
        (
            "another request's answer",
            act(ScheduleAct::End),
            another_re,
            false,
        ),
        (
            "another host generation's answer",
            get(),
            response(
                &Request::schedule_get(MSG, &other_host, SCHEDULE),
                detail(SCHEDULE),
            ),
            false,
        ),
    ]);
    cases.extend(
        [
            ("another schedule for a get", get(), detail(OTHER), false),
            (
                "a schedule without its text for a get",
                get(),
                one(first()),
                false,
            ),
            (
                "the whole list for a get",
                get(),
                ResultBody::Schedules(vec![first()]),
                false,
            ),
            ("one schedule for the list", list(), detail(SCHEDULE), false),
            (
                "another schedule for a put",
                make(),
                one(at_rev(just_made(), OTHER, 1)),
                false,
            ),
            (
                "a put answered with the whole text",
                change(),
                whole(at_rev(changed(), SCHEDULE, 4), CHANGED_TEXT, two_runs()),
                false,
            ),
            (
                "a change that left the schedule's rev as it was",
                change(),
                one(at_rev(daily(), SCHEDULE, 3)),
                false,
            ),
            (
                "the list for a put",
                make(),
                ResultBody::Schedules(Vec::new()),
                false,
            ),
            (
                "another schedule for an act",
                act(ScheduleAct::Pause),
                one(at_rev(paused(), OTHER, 4)),
                false,
            ),
            (
                "an act that left the schedule's rev as it was",
                act(ScheduleAct::Pause),
                one(at_rev(daily(), SCHEDULE, 3)),
                false,
            ),
            (
                "a schedule older than the one an act asked about",
                act(ScheduleAct::Pause),
                one(at_rev(daily(), SCHEDULE, 2)),
                false,
            ),
            (
                "an act answered with the whole text",
                act(ScheduleAct::Pause),
                whole(at_rev(paused(), SCHEDULE, 4), TEXT, two_runs()),
                false,
            ),
        ]
        .map(|(name, request, result, verdict)| {
            let response = response(&request, result);
            (name, request, response, verdict)
        }),
    );
    cases
}

#[test]
fn a_result_answers_its_request() {
    for (name, _, response) in results() {
        let data = result_data(&response);
        assert_eq!(Response::from_data(&data).as_ref(), Ok(&response), "{name}");
        // As host work's results write and read it, which a host answers with.
        let as_host_work = host_work::Response::from_data(&data)
            .unwrap_or_else(|why| panic!("{name}: host work: {why}"));
        assert_eq!(serde_json::to_value(&as_host_work).unwrap(), data, "{name}");
    }
    for (name, data, why) in results_refused() {
        assert_eq!(Response::from_data(&data).err(), Some(why), "{name}");
        assert!(host_work::Response::from_data(&data).is_err(), "{name}");
    }
    for (name, request, response, verdict) in answers() {
        assert_eq!(response.answers(&request), verdict, "{name}");
        let data = result_data(&response);
        let asked = host_work::Request::from_data(&request.to_json()["data"]).unwrap();
        assert_eq!(
            host_work::Response::from_data(&data)
                .unwrap()
                .answers(&asked),
            verdict,
            "{name}: as host work's result"
        );
    }
    // An item's status answers none of the four, and a schedule no item's
    // request.
    let query = Request::work_query(MSG, &host_triple(), TASK);
    assert!(!response(&query, one(first())).answers(&query));
    assert!(!response(&query, ResultBody::Schedules(Vec::new())).answers(&query));
    let item = atem_client::session::items::Item::new(
        SCHEDULE,
        atem_client::session::items::Kind::Task,
        Status::Delivered,
        None,
        1,
        START,
    )
    .unwrap();
    for request in [list(), get(), make(), act(ScheduleAct::End)] {
        let status = ResultBody::Item(item.clone());
        assert!(!response(&request, status).answers(&request));
    }
}

/// The UUID v4 numbered `i`.
fn numbered(i: usize) -> String {
    format!("aaaaaaaa-0000-4000-8000-{i:012x}")
}

/// What the file is spared: 20 schedules and 50 runs, and one more of each.
#[test]
fn a_host_lists_at_most_20_schedules_and_50_runs() {
    assert_eq!((MAX_SCHEDULES, MAX_SCHEDULE_RUNS), (20, 50));
    let all: Vec<Schedule> = (0..21).map(|i| at_rev(daily(), &numbered(i), 1)).collect();
    assert!(list_ok(&all[..20]));
    assert!(!list_ok(&all));
    assert!(!list_ok(&[all[0].clone(), all[0].clone()]));
    let answer = |schedules: &[Schedule]| {
        result_data(&response(
            &list(),
            ResultBody::Schedules(schedules.to_vec()),
        ))
    };
    assert!(Response::from_data(&answer(&all[..20])).is_ok());
    assert!(host_work::Response::from_data(&answer(&all[..20])).is_ok());
    assert_eq!(Response::from_data(&answer(&all)).err(), Some("schedules"));
    assert!(host_work::Response::from_data(&answer(&all)).is_err());

    let runs: Vec<Run> = (0..51)
        .map(|i| answered(&numbered(i), START, TEXT))
        .collect();
    let most = ScheduleAnswer::whole(first(), TEXT, runs[..50].to_vec()).unwrap();
    assert_eq!(most.runs().map(<[Run]>::len), Some(50));
    assert_eq!(
        ScheduleAnswer::whole(first(), TEXT, runs.clone()).err(),
        Some("runs")
    );
    let mut data = result_data(&response(&get(), ResultBody::Schedule(Box::new(most))));
    assert!(Response::from_data(&data).is_ok());
    data["result"]["runs"]
        .as_array_mut()
        .unwrap()
        .push(runs[50].to_json());
    assert_eq!(Response::from_data(&data).err(), Some("runs"));

    // The builder's other rules: the text a schedule may have, whose start
    // is the one the schedule shows; each run once.
    let build = |text: &str, runs| ScheduleAnswer::whole(first(), text, runs).err();
    assert_eq!(build("Run the tests.", Vec::new()), Some("text"));
    assert_eq!(build("", Vec::new()), Some("text"));
    assert_eq!(
        build(TEXT, vec![runs[0].clone(), runs[0].clone()]),
        Some("runs")
    );
    let answer = ScheduleAnswer::whole(first(), TEXT, two_runs()).unwrap();
    assert_eq!(answer.schedule(), &first());
    assert_eq!(answer.text(), Some(TEXT));
    assert_eq!(answer.runs(), Some(two_runs().as_slice()));
    let answer = ScheduleAnswer::new(first());
    assert_eq!((answer.text(), answer.runs()), (None, None));
}

// ------------------------------------------------------- schedule_changed

fn changes() -> Vec<(&'static str, ScheduleChanged)> {
    let changed = |i: usize| ScheduleChanged {
        id: s(ANSWER),
        schedule: schedules()[i].1.clone(),
    };
    vec![
        ("its run works", changed(2)),
        ("its run waits for its agent", changed(4)),
        ("it asks to be renewed", changed(8)),
        ("a person ended it", changed(13)),
        ("its end came", changed(16)),
    ]
}

/// `schedule_changed` data no reader takes, each with why.
fn changes_refused() -> Vec<(&'static str, Value, &'static str)> {
    let data = || changes()[0].1.to_json()["data"].clone();
    let bad = "invalid schedule_changed";
    vec![
        ("no schedule", unset(data(), "schedule"), bad),
        (
            "an id that is no UUID v4",
            set(data(), "id", json!("1")),
            bad,
        ),
        ("v 2", set(data(), "v", json!(2)), bad),
        (
            "an re: it answers nothing",
            set(data(), "re", json!(MSG)),
            bad,
        ),
        ("its whole text", set(data(), "text", json!(TEXT)), bad),
        ("another op", set(data(), "op", json!("schedule_list")), bad),
        (
            "a schedule no reader takes",
            set_in(data(), "schedule", "rev", json!(0)),
            "rev",
        ),
    ]
}

#[test]
fn a_schedule_change_carries_one_schedule() {
    for (name, change) in changes() {
        let message = change.to_json();
        assert_eq!(message["type"], "session", "{name}");
        assert_eq!(message["data"]["op"], "schedule_changed", "{name}");
        assert_eq!(
            ScheduleChanged::from_data(&message["data"]).as_ref(),
            Ok(&change),
            "{name}"
        );
    }
    for (name, data, why) in changes_refused() {
        assert_eq!(ScheduleChanged::from_data(&data).err(), Some(why), "{name}");
    }
}

// --------------------------------------------------------------- the file

const NOTE: &str = "Schedules (designs/messages-and-tasks.md §16), read and built by the shared core (crates/atem-client, session/items/schedule.rs). schedules: `schedule` objects that read (§16.6), as `schedule_list`, `schedule_get`, `schedule_put`, `schedule_act` and `schedule_changed` carry them: `reason` only beside `paused`, `ended` exactly beside the state `ended`: `at` when the host ended it and `by` what did, `time` (its end came) or `member:<device_id>`, `next_at` and `waits` only while `active`, `asks_renewal` only with `may_renew`, `may_renew` never once ended, a waiting run never for `run not over` or `by owner`; `last` a run with the status and reason of its receipt (never `sent` or `relayed`; a reason the table of §6 doesn't hold is kept) and the first 256 bytes of its answer, cut at a character, only when `completed`. schedules_refused: ones no reader takes, each with `why` (the member or rule that refuses it; a run's own rule is `last` there). requests: the `session` messages `schedule_list`, `schedule_get`, `schedule_put` (`rev` 0 makes a schedule, with `timing` and `session`; another `rev` changes one, never with `session`) and `schedule_act` (§16.5), each with the `feature` a host lists to serve it; requests_refused: messages no reader takes as one of them, each with `why` (a host answers every one `invalid_request`). `first_at` is held to the host's clock there, so any time reads. gates: whether a host whose welcome lists `features` is sent the `request` (its op). results: `host_work_result` data that answers them, `{kind: schedules, schedules}` (at most 20, each once) for the list and `{kind: schedule, schedule, text?, runs?}` for the others, `text` and `runs` (at most 50, each once, newest first) together and for a `schedule_get` only, the schedule's own `text` exactly the start of it; results_refused with `why`. answers: a `request`, a `result` that reads, and whether it answers the request: its `re` and host triple; then the schedule the request names, with its text and runs for a `schedule_get` alone, and for a `schedule_put` and a `schedule_act` with a `rev` past the one asked with. schedule_changed: the unsolicited `session` message a host sends a channel after it answered a `schedule_list` there, one schedule each; schedule_changed_refused with `why`. An activity entry's `schedule_id` is in items-v1.json.";

fn vectors() -> Value {
    fn read<T>(cases: Vec<(&'static str, T)>, key: &str, json: fn(&T) -> Value) -> Value {
        cases
            .iter()
            .map(|(name, case)| json!({"name": name, key: json(case)}))
            .collect()
    }
    let refused = |cases: Vec<(&'static str, Value, &'static str)>, key: &str| -> Value {
        cases
            .into_iter()
            .map(|(name, value, why)| json!({"name": name, key: value, "why": why}))
            .collect()
    };
    let message = |cases: Vec<(&'static str, Value, &'static str)>| {
        let whole = |data| json!({"type": "session", "data": data});
        cases
            .into_iter()
            .map(|(name, data, why)| (name, whole(data), why))
            .collect()
    };
    Value::Object(Map::from_iter([
        (s("name"), json!("schedules-v1")),
        (s("note"), json!(NOTE)),
        (
            s("schedules"),
            read(schedules(), "schedule", Schedule::to_json),
        ),
        (
            s("schedules_refused"),
            refused(schedules_refused(), "schedule"),
        ),
        (
            s("requests"),
            requests()
                .into_iter()
                .map(|(name, request)| {
                    json!({"name": name, "message": request.to_json(), "feature": request.feature()})
                })
                .collect(),
        ),
        (
            s("requests_refused"),
            refused(message(requests_refused()), "message"),
        ),
        (s("gates"), gates()),
        (
            s("results"),
            results()
                .iter()
                .map(|(name, _, response)| json!({"name": name, "result": result_data(response)}))
                .collect(),
        ),
        (s("results_refused"), refused(results_refused(), "result")),
        (
            s("answers"),
            answers()
                .iter()
                .map(|(name, request, response, verdict)| {
                    json!({
                        "name": name,
                        "request": request.to_json(),
                        "result": result_data(response),
                        "answers": verdict,
                    })
                })
                .collect(),
        ),
        (
            s("schedule_changed"),
            read(changes(), "message", ScheduleChanged::to_json),
        ),
        (
            s("schedule_changed_refused"),
            refused(message(changes_refused()), "message"),
        ),
    ]))
}

/// Writes `host-work/schedules-v1.json` from the core's builders.
#[test]
#[ignore = "writes host-work/schedules-v1.json"]
fn write_schedules_vectors() {
    let path = fixtures_dir().join(format!("{FILE}.json"));
    let mut text = serde_json::to_string_pretty(&vectors()).unwrap();
    text.push('\n');
    std::fs::write(path, text).unwrap();
}

/// The file holds exactly what the core builds, and every case reads as
/// the file says.
#[test]
fn the_schedules_file() {
    let file = load(FILE);
    assert_eq!(file, vectors(), "the file holds what the core builds");
    let cases = |section: &str| file[section].as_array().unwrap().clone();
    for case in cases("schedules") {
        let schedule = Schedule::read(&case["schedule"])
            .unwrap_or_else(|why| panic!("{}: {why}", case["name"]));
        assert_eq!(schedule.to_json(), case["schedule"], "{}", case["name"]);
    }
    for case in cases("schedules_refused") {
        let why = Schedule::read(&case["schedule"]).err();
        assert_eq!(why, case["why"].as_str(), "{}", case["name"]);
    }
    for case in cases("requests") {
        let request = Request::from_data(&case["message"]["data"])
            .unwrap_or_else(|why| panic!("{}: {why}", case["name"]));
        assert_eq!(request.to_json(), case["message"], "{}", case["name"]);
        assert_eq!(json!(request.feature()), case["feature"]);
    }
    for case in cases("requests_refused") {
        let why = Request::from_data(&case["message"]["data"]).err();
        assert_eq!(why, case["why"].as_str(), "{}", case["name"]);
    }
    for case in cases("gates") {
        let features: Vec<String> = serde_json::from_value(case["features"].clone()).unwrap();
        for asked in cases("requests")
            .iter()
            .filter(|c| c["message"]["data"]["op"] == case["request"])
        {
            let request = Request::from_data(&asked["message"]["data"]).unwrap();
            assert_eq!(json!(request.available_in(&features)), case["available"]);
        }
    }
    for case in cases("results") {
        let response = Response::from_data(&case["result"])
            .unwrap_or_else(|why| panic!("{}: {why}", case["name"]));
        assert_eq!(result_data(&response), case["result"], "{}", case["name"]);
    }
    for case in cases("results_refused") {
        let why = Response::from_data(&case["result"]).err();
        assert_eq!(why, case["why"].as_str(), "{}", case["name"]);
    }
    for case in cases("answers") {
        let request = Request::from_data(&case["request"]["data"]).unwrap();
        let response = Response::from_data(&case["result"]).unwrap();
        let answers = json!(response.answers(&request));
        assert_eq!(answers, case["answers"], "{}", case["name"]);
    }
    for case in cases("schedule_changed") {
        let change = ScheduleChanged::from_data(&case["message"]["data"])
            .unwrap_or_else(|why| panic!("{}: {why}", case["name"]));
        assert_eq!(change.to_json(), case["message"], "{}", case["name"]);
    }
    for case in cases("schedule_changed_refused") {
        let why = ScheduleChanged::from_data(&case["message"]["data"]).err();
        assert_eq!(why, case["why"].as_str(), "{}", case["name"]);
    }
}
