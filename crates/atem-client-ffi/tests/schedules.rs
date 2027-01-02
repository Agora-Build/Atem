//! Schedules (designs/messages-and-tasks.md §16) through the bindings'
//! exports, over `designs/protocol/fixtures/host-work/schedules-v1.json`:
//! every schedule read or refused with the vectors' `why`, the four requests
//! (read, and gated by `host.schedules`), their results read and correlated,
//! `schedule_changed`, and the limits and the check of a text. The Swift,
//! Kotlin and JS suites run the same vectors against the same exports.
use atem_client_ffi::AtemError;
use atem_client_ffi::items::{
    ItemResult, item_request_available, item_request_check, item_result_answers, item_result_read,
    item_status_info,
};
use atem_client_ffi::schedules::{
    ScheduleDueRun, ScheduleEndedBy, ScheduleInfo, ScheduleLimits, SchedulePauseReason,
    ScheduleRun, ScheduleRunReason, ScheduleState, schedule_changed_read, schedule_limits,
    schedule_read, schedule_text_ok,
};
use serde_json::{Value, json};

fn vectors() -> Value {
    serde_json::from_str(include_str!(
        "../../../designs/protocol/fixtures/host-work/schedules-v1.json"
    ))
    .unwrap()
}

fn cases<'a>(file: &'a Value, section: &str, count: usize) -> &'a Vec<Value> {
    let cases = file[section].as_array().unwrap();
    assert_eq!(cases.len(), count, "{section}");
    cases
}

/// A refusal's code and detail: `malformed` with the core's reason.
fn refusal<T: std::fmt::Debug>(read: Result<T, AtemError>) -> (String, String) {
    match read {
        Err(AtemError::Invalid { code, detail }) => (code, detail),
        other => panic!("not a refusal: {other:?}"),
    }
}

fn malformed(why: &Value) -> (String, String) {
    ("malformed".into(), why.as_str().unwrap().into())
}

/// A `host_work_result`'s `data` as the session message a
/// `ClientEvent::Family` carries.
fn session(data: &Value) -> String {
    json!({"type": "session", "data": data}).to_string()
}

fn due_run_json(run: &ScheduleDueRun) -> Value {
    let reason = match run.reason {
        ScheduleRunReason::NoAgentRunning => "no agent running",
        ScheduleRunReason::AgentNotReady => "agent not ready",
        ScheduleRunReason::AgentWorking => "agent working",
        ScheduleRunReason::HostNotReady => "host not ready",
        ScheduleRunReason::RunNotOver => "run not over",
        ScheduleRunReason::ByOwner => "by owner",
    };
    json!({"due_at": run.due_at, "reason": reason})
}

fn run_json(run: &ScheduleRun) -> Value {
    let mut out = json!({
        "task_id": run.task_id,
        "due_at": run.due_at,
        "status": item_status_info(run.status).name,
        "at": run.at,
    });
    if let Some(reason) = &run.reason {
        out["reason"] = json!(reason.text);
    }
    if let Some(answer) = &run.answer {
        out["answer"] = json!(answer);
    }
    out
}

/// What was read, written again as the schedule object it came from.
fn schedule_json(s: &ScheduleInfo) -> Value {
    let mut out = json!({
        "schedule_id": s.schedule_id,
        "rev": s.rev,
        "sender": s.sender,
        "agent": {"provider": s.agent.provider, "cwd_label": s.agent.cwd_label},
        "text": s.text,
        "every_ms": s.every_ms,
        "length_ms": s.length_ms,
        "run_ms": s.run_ms,
        "starts_at": s.starts_at,
        "ends_at": s.ends_at,
        "asks_renewal": s.asks_renewal,
        "may_renew": s.may_renew,
        "done": s.done,
        "failed": s.failed,
        "missed": s.missed,
        "failures": s.failures,
    });
    if let Some(session) = &s.agent.session {
        out["agent"]["session"] = json!({
            "session_id": session.session_id,
            "process_gen": session.process_gen,
        });
    }
    out["state"] = json!(match &s.state {
        ScheduleState::Active => "active",
        ScheduleState::Paused { reason } => {
            out["reason"] = json!(match reason {
                SchedulePauseReason::ByOwner => "by owner",
                SchedulePauseReason::SenderRemoved => "sender removed",
            });
            "paused"
        }
        ScheduleState::Ended { at, by } => {
            let by = match by {
                ScheduleEndedBy::Time => "time".to_owned(),
                ScheduleEndedBy::Member { device_id } => format!("member:{device_id}"),
            };
            out["ended"] = json!({"at": at, "by": by});
            "ended"
        }
    });
    if let Some(at) = s.next_at {
        out["next_at"] = json!(at);
    }
    if let Some(run) = &s.waits {
        out["waits"] = due_run_json(run);
    }
    if let Some(run) = &s.last {
        out["last"] = run_json(run);
    }
    if let Some(run) = &s.last_missed {
        out["last_missed"] = due_run_json(run);
    }
    out
}

#[test]
fn every_schedule_reads_as_the_vectors_say() {
    let file = vectors();
    for case in cases(&file, "schedules", 17) {
        let read = schedule_read(case["schedule"].to_string())
            .unwrap_or_else(|e| panic!("{}: {e:?}", case["name"]));
        assert_eq!(schedule_json(&read), case["schedule"], "{}", case["name"]);
    }
    for case in cases(&file, "schedules_refused", 82) {
        assert_eq!(
            refusal(schedule_read(case["schedule"].to_string())),
            malformed(&case["why"]),
            "{}",
            case["name"]
        );
    }
    assert_eq!(
        refusal(schedule_read("not json".into())).0,
        "not_strict_json"
    );
}

#[test]
fn every_request_reads_as_the_vectors_say() {
    let file = vectors();
    let requests = cases(&file, "requests", 13);
    for case in requests {
        let message = case["message"].to_string();
        let feature = case["feature"].as_str().unwrap().to_owned();
        assert_eq!(
            item_request_check(message.clone()),
            Ok(()),
            "{}",
            case["name"]
        );
        assert!(
            item_request_available(message, vec![feature]),
            "{}",
            case["name"]
        );
    }
    for case in cases(&file, "requests_refused", 58) {
        let message = case["message"].to_string();
        assert_eq!(
            refusal(item_request_check(message.clone())),
            malformed(&case["why"]),
            "{}",
            case["name"]
        );
        assert!(
            !item_request_available(message, vec!["host.schedules".into()]),
            "{}",
            case["name"]
        );
    }
    for gate in cases(&file, "gates", 8) {
        let request = requests
            .iter()
            .find(|c| c["message"]["data"]["op"] == gate["request"])
            .unwrap_or_else(|| panic!("{}", gate["request"]));
        let features: Vec<String> = serde_json::from_value(gate["features"].clone()).unwrap();
        assert_eq!(
            item_request_available(request["message"].to_string(), features),
            gate["available"].as_bool().unwrap(),
            "{gate}"
        );
    }
}

#[test]
fn every_result_reads_as_the_vectors_say() {
    let file = vectors();
    let mut details = 0;
    for case in cases(&file, "results", 8) {
        let data = &case["result"];
        let read =
            item_result_read(session(data)).unwrap_or_else(|e| panic!("{}: {e:?}", case["name"]));
        assert_eq!(read.re, data["re"].as_str().unwrap());
        let written = match read.result {
            ItemResult::Schedules { schedules } => json!({
                "kind": "schedules",
                "schedules": schedules.iter().map(schedule_json).collect::<Vec<_>>(),
            }),
            ItemResult::Schedule { schedule, detail } => {
                let mut out = json!({"kind": "schedule", "schedule": schedule_json(&schedule)});
                if let Some(detail) = detail {
                    details += 1;
                    out["text"] = json!(detail.text);
                    out["runs"] = detail.runs.iter().map(run_json).collect();
                }
                out
            }
            other => panic!("{}: {other:?}", case["name"]),
        };
        assert_eq!(written, data["result"], "{}", case["name"]);
    }
    assert!(details > 0);
    for case in cases(&file, "results_refused", 33) {
        assert_eq!(
            refusal(item_result_read(session(&case["result"]))),
            malformed(&case["why"]),
            "{}",
            case["name"]
        );
    }
    for case in cases(&file, "answers", 22) {
        assert_eq!(
            item_result_answers(case["request"].to_string(), session(&case["result"])),
            case["answers"].as_bool().unwrap(),
            "{}",
            case["name"]
        );
    }
}

#[test]
fn every_schedule_changed_reads_as_the_vectors_say() {
    let file = vectors();
    for case in cases(&file, "schedule_changed", 5) {
        let data = &case["message"]["data"];
        let changed = schedule_changed_read(case["message"].to_string())
            .unwrap_or_else(|e| panic!("{}: {e:?}", case["name"]));
        assert_eq!(changed.id, data["id"].as_str().unwrap());
        assert_eq!(
            schedule_json(&changed.schedule),
            data["schedule"],
            "{}",
            case["name"]
        );
    }
    for case in cases(&file, "schedule_changed_refused", 7) {
        assert_eq!(
            refusal(schedule_changed_read(case["message"].to_string())),
            malformed(&case["why"]),
            "{}",
            case["name"]
        );
    }
}

#[test]
fn what_a_schedule_may_hold() {
    const HOUR: u64 = 3_600_000;
    const DAY: u64 = 24 * HOUR;
    let limits = schedule_limits();
    assert_eq!(
        limits,
        ScheduleLimits {
            every_min_ms: HOUR,
            every_max_ms: 30 * DAY,
            length_min_ms: DAY,
            length_max_ms: 90 * DAY,
            run_min_ms: 60_000,
            run_max_ms: DAY,
            start_ahead_max_ms: 30 * DAY,
            text_bytes: 17 * 1024,
            schedules: 20,
        }
    );
    let longest = "x".repeat(limits.text_bytes as usize);
    assert!(schedule_text_ok("Run the tests.\n\tAll of them.".into()));
    assert!(schedule_text_ok(longest.clone()));
    for refused in ["", " \n", "a\rb", &format!("{longest}x")] {
        assert!(!schedule_text_ok(refused.into()), "{refused:.16?}");
    }
}
