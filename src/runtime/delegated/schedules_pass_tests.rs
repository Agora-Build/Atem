// Schedules (designs/messages-and-tasks.md §16) in the bridge: when a run is
// made and for which agent, what the requests answer, and what a channel that
// follows them is told. The rules of one schedule have their own tests
// (`schedules_tests.rs`). Included beside the messages' and the activity
// list's tests, whose helpers it shares; every name here starts with `sc_`.
//
// The time of a schedule goes on by its own start and end moving back
// ([`sc_hours`]).

use crate::runtime::delegated::schedules::{ScheduleRecord, Scheduled};
use items::{
    LiveSession, PauseReason, RunReason, Schedule, ScheduleAct, ScheduleState, Timing, Unmade,
};

const DAY: u64 = 24 * HOUR;

/// The rig's host with its senders, its session ready.
async fn sc_rig(root: &Path) -> (LocalRig, Senders, ManualOs, MsAgent) {
    let mut rig = LocalRig::new(root).await;
    let start = host_now().wall_ms;
    let os = ManualOs::at(start);
    let s = with_bot(&mut rig, root, &os, start + 3 * HOUR);
    let agent = ms_agents(&mut rig, root, 0).await.remove(0);
    (rig, s, os, agent)
}

fn sc_timing(every_ms: u64, length_ms: u64) -> Option<Timing> {
    Some(Timing {
        every_ms,
        length_ms,
        first_at: None,
    })
}

fn sc_session(rig: &LocalRig, sid: &SessionId) -> LiveSession {
    LiveSession {
        session_id: sid.to_string(),
        process_gen: rig.sessions[sid].process_gen.clone(),
    }
}

/// The schedule `who`'s request is answered with, or the refusal's code.
fn sc_ask(
    rig: &mut LocalRig,
    who: &Authority,
    request: items::Request,
) -> Result<Schedule, &'static str> {
    match ask_req(rig, who, &hw::Request::Item(request)).map_err(|e| e.code)? {
        ResultBody::Schedule(answer) => Ok(answer.schedule().clone()),
        other => panic!("a schedule: {other:?}"),
    }
}

/// A `schedule_put` of `schedule_id` at `rev`, its runs an hour long.
fn sc_put(
    rig: &LocalRig,
    schedule_id: &str,
    rev: u64,
    text: &str,
    timing: Option<Timing>,
    session: Option<LiveSession>,
) -> items::Request {
    items::Request::schedule_put(
        &pd_id(),
        &rig.bridge.work_host(),
        schedule_id,
        &pd_id(),
        rev,
        text,
        HOUR,
        timing,
        session,
    )
}

/// `who`'s new schedule for the rig's session, every 6 hours for 3 days from
/// now.
fn sc_new(rig: &mut LocalRig, who: &Authority, text: &str) -> Schedule {
    let session = Some(sc_session(rig, &rig.sid.clone()));
    let put = sc_put(
        rig,
        &pd_id(),
        0,
        text,
        sc_timing(6 * HOUR, 3 * DAY),
        session,
    );
    sc_ask(rig, who, put).unwrap()
}

/// `who`'s `act` on the schedule as `s` has it.
fn sc_act(
    rig: &mut LocalRig,
    who: &Authority,
    s: &Schedule,
    act: ScheduleAct,
) -> Result<Schedule, &'static str> {
    let host = rig.bridge.work_host();
    let id = &s.schedule_id;
    let act = items::Request::schedule_act(&pd_id(), &host, id, &pd_id(), s.rev, act);
    sc_ask(rig, who, act)
}

/// Every schedule, as `who`'s `schedule_list` answers.
fn sc_list(rig: &mut LocalRig, who: &Authority) -> Result<Vec<Schedule>, &'static str> {
    let list = items::Request::schedule_list(&pd_id(), &rig.bridge.work_host());
    match ask_req(rig, who, &hw::Request::Item(list)).map_err(|e| e.code)? {
        ResultBody::Schedules { schedules } => Ok(schedules),
        other => panic!("schedules: {other:?}"),
    }
}

/// The one schedule, as the passes left it.
fn sc_kept(rig: &LocalRig) -> &Scheduled {
    let all = rig.bridge.work.schedules.as_ref().unwrap();
    assert_eq!(*all, pd_store(rig).schedules().unwrap(), "as stored");
    assert_eq!(all.len(), 1);
    &all[0]
}

/// The task of its latest run.
fn sc_task(rig: &LocalRig) -> String {
    sc_kept(rig).runs[0].run.task_id().to_owned()
}

/// Every schedule is changed by hand.
fn sc_change(rig: &mut LocalRig, change: impl Fn(&mut ScheduleRecord)) {
    let State {
        schedules, store, ..
    } = &mut rig.bridge.work;
    for s in schedules.as_mut().unwrap() {
        change(&mut s.record);
        store.as_ref().unwrap().save_schedule(&s.record).unwrap();
    }
}

/// `hours` go by for every schedule.
fn sc_hours(rig: &mut LocalRig, hours: u64) {
    sc_change(rig, |s| {
        let waits = s.waits.as_mut().map(|run| &mut run.due_at);
        for at in waits.into_iter().chain([&mut s.starts_at, &mut s.ends_at]) {
            *at -= hours * HOUR;
        }
    });
}

fn sc_waits(rig: &LocalRig) -> Option<RunReason> {
    sc_kept(rig).record.waits.map(|run| run.reason)
}

/// §16.3, §16.5: a run is the sender's task for the session, which its agent
/// gets in the pass that made it; the channel that had the list hears of each
/// change, the answer among them. No hint is owed for it.
#[test]
fn sc_a_due_run_goes_to_its_agent_and_its_answer_is_told() {
    local_test(async |root| {
        let (mut rig, s, _, _) = sc_rig(root).await;
        al_channel(&mut rig, &s.log, "dev-phone");
        assert_eq!(sc_list(&mut rig, &s.phone), Ok(vec![]));
        let made = sc_new(&mut rig, &s.phone, "SC_CHECK");
        assert_eq!((made.rev, made.sender.as_str()), (1, "dev-phone"));
        assert_eq!(made.next_at, Some(made.starts_at));
        assert_eq!(made.ends_at, made.starts_at + 3 * DAY);
        assert_eq!(made.agent.cwd_label, "repo");
        let session = sc_session(&rig, &rig.sid);
        assert_eq!(made.agent.session.as_ref(), Some(&session));
        let before = host_now().wall_ms;
        passes(&mut rig, 1);
        let task = sc_task(&rig);
        let r = stored_record(&rig, &task);
        assert_eq!(attempts(&rig, &task).len(), 1, "dispatched in that pass");
        assert_eq!(r.principal, PHONE);
        assert_eq!(r.task.target, rig.target());
        assert!((before + HOUR..host_now().wall_ms + 2 * HOUR).contains(&r.task.expires_at));
        assert_eq!(r.run_of.as_ref().unwrap().schedule_id, made.schedule_id);
        assert_ne!(r.task.task_id, r.task.workflow_id);
        run(&mut rig, &task, "SC_CHECK").await;
        passes(&mut rig, 1);
        let answer = reply_text(ask(&mut rig, &s.mac, Q::Reply(&task)));
        let told = std::mem::take(&mut rig.bridge.work.schedules_sent);
        assert!(told.iter().all(|(attachment, _)| attachment == "att-asker"));
        for (at, (_, schedule)) in told.iter().enumerate().skip(1) {
            assert_ne!(told[at - 1].1, *schedule, "each says something new");
        }
        let (_, last) = told.last().unwrap();
        assert_eq!(
            (last.done, last.failed, last.missed, last.rev),
            (1, 0, 0, 1)
        );
        let shown = last.last.as_ref().unwrap();
        assert_eq!(
            (shown.task_id(), shown.status()),
            (task.as_str(), Status::Completed)
        );
        assert_eq!(shown.answer(), Some(items::excerpt(&answer)));
        assert_eq!(last.next_at, Some(made.starts_at + 6 * HOUR));
        let listed = sc_list(&mut rig, &s.phone).unwrap();
        assert_eq!(listed, std::slice::from_ref(last));
        assert_eq!(pd_store(&rig).task_hint_id(&task).unwrap(), None);
        // The whole of it, its runs newest first.
        let host = rig.bridge.work_host();
        let get = items::Request::schedule_get(&pd_id(), &host, &made.schedule_id);
        match ask_req(&mut rig, &s.mac, &hw::Request::Item(get)) {
            Ok(ResultBody::Schedule(whole)) => {
                assert_eq!(whole.text(), Some("SC_CHECK"));
                assert_eq!(whole.runs(), Some(&[shown.clone()][..]));
            }
            other => panic!("{other:?}"),
        }
        // Nothing follows while nothing changes, nor once it may not.
        passes(&mut rig, 2);
        assert!(rig.bridge.work.schedules_sent.is_empty());
        al_channel(&mut rig, &s.log, "dev-viewer");
        sc_act(&mut rig, &s.phone, last, ScheduleAct::Pause).unwrap();
        passes(&mut rig, 2);
        assert!(rig.bridge.work.schedules_sent.is_empty());
        assert!(rig.bridge.work.schedule_followers.is_empty());
    });
}

/// §16.1, §16.5: who asks, and the refusals in their order.
#[test]
fn sc_refusals() {
    local_test(async |root| {
        let (mut rig, mut s, _, _) = sc_rig(root).await;
        let made = sc_new(&mut rig, &s.phone, "SC_TEXT");
        let id = made.schedule_id.clone();
        let host = rig.bridge.work_host();
        let (_, browser) = phones_browser(&mut s, &["message", "notify", "prompt", "view"]);
        let session = sc_session(&rig, &rig.sid);
        let six = sc_timing(6 * HOUR, DAY);
        for who in [&s.viewer, &s.bot, &browser] {
            let id = pd_id();
            let put = sc_put(&rig, &id, 0, "SC_TEXT", six, Some(session.clone()));
            assert_eq!(sc_ask(&mut rig, who, put), Err("forbidden"));
            assert_eq!(sc_list(&mut rig, who), Err("forbidden"));
            let act = sc_act(&mut rig, who, &made, ScheduleAct::End);
            assert_eq!(act, Err("forbidden"));
        }
        assert!(rig.bridge.work.schedule_followers.is_empty());
        let phone = s.phone.clone();
        let refused = |rig: &mut LocalRig, request, code| {
            assert_eq!(sc_ask(rig, &phone, request), Err(code));
        };
        // A schedule it doesn't have.
        let get = items::Request::schedule_get(&pd_id(), &host, &pd_id());
        refused(&mut rig, get, "forbidden");
        let put = sc_put(&rig, &pd_id(), 1, "SC_TEXT", None, None);
        refused(&mut rig, put, "forbidden");
        // Another `rev`, before its state; rev 0 is another one too.
        for rev in [0, 2] {
            let (timing, session) = match rev {
                0 => (six, Some(session.clone())),
                _ => (None, None),
            };
            let put = sc_put(&rig, &id, rev, "SC_TEXT", timing, session);
            refused(&mut rig, put, "stale_target");
        }
        // What its state doesn't allow.
        for act in [ScheduleAct::Resume, ScheduleAct::Renew, ScheduleAct::LetEnd] {
            assert_eq!(
                sc_act(&mut rig, &s.phone, &made, act),
                Err("invalid_request")
            );
        }
        // A session that isn't live, and a start out of its bounds.
        let other = LiveSession {
            process_gen: pd_id(),
            ..session.clone()
        };
        let put = sc_put(&rig, &pd_id(), 0, "SC_TEXT", six, Some(other));
        refused(&mut rig, put, "invalid_request");
        let now = host_now().wall_ms;
        for first_at in [now - 5 * 60_000, now + 31 * DAY] {
            let first_at = Some(first_at);
            let timing = six.map(|t| Timing { first_at, ..t });
            let put = sc_put(&rig, &pd_id(), 0, "SC_TEXT", timing, Some(session.clone()));
            refused(&mut rig, put, "invalid_request");
            let put = sc_put(&rig, &id, 1, "SC_TEXT", timing, None);
            refused(&mut rig, put, "invalid_request");
        }
        let listed = sc_list(&mut rig, &s.mac).unwrap();
        assert_eq!((listed.len(), listed[0].rev), (1, 1));
        // Nothing changes an ended one.
        let ended = sc_act(&mut rig, &s.mac, &made, ScheduleAct::End).unwrap();
        assert_eq!((ended.state.as_str(), ended.rev), ("ended", 2));
        let put = sc_put(&rig, &id, 2, "SC_TEXT", None, None);
        refused(&mut rig, put, "invalid_request");
        for act in ScheduleAct::ALL {
            assert_eq!(
                sc_act(&mut rig, &s.phone, &ended, act),
                Err("invalid_request")
            );
        }
    });
}

/// Of two devices that answer the question whether to renew it the first
/// counts; its request sent again is answered and changes nothing, also one
/// whose start is in the past by then.
#[test]
fn sc_the_first_of_two_answers_counts() {
    local_test(async |root| {
        let (mut rig, s, _, _) = sc_rig(root).await;
        sc_new(&mut rig, &s.phone, "SC_ASKS");
        sc_hours(&mut rig, 2 * 24);
        let asks = sc_list(&mut rig, &s.phone).unwrap().remove(0);
        assert!(asks.asks_renewal && asks.may_renew);
        let host = rig.bridge.work_host();
        let (id, rev) = (asks.schedule_id.as_str(), asks.rev);
        let request_id = pd_id();
        let renew = |act| items::Request::schedule_act(&pd_id(), &host, id, &request_id, rev, act);
        let renewed = sc_ask(&mut rig, &s.mac, renew(ScheduleAct::Renew)).unwrap();
        assert_eq!(renewed.ends_at, asks.ends_at + 3 * DAY);
        assert_eq!((renewed.sender.as_str(), renewed.rev), (MAC, rev + 1));
        assert!(!renewed.asks_renewal);
        let second = sc_act(&mut rig, &s.phone, &asks, ScheduleAct::LetEnd);
        assert_eq!(second, Err("stale_target"));
        for _ in 0..2 {
            let again = sc_ask(&mut rig, &s.mac, renew(ScheduleAct::Renew));
            assert_eq!(again, Ok(renewed.clone()));
        }
        let timing = Timing {
            every_ms: HOUR,
            length_ms: DAY,
            first_at: Some(host_now().wall_ms - 1_000),
        };
        let mut put = sc_put(&rig, id, rev + 1, "SC_ANEW", Some(timing), None);
        let anew = sc_ask(&mut rig, &s.phone, put.clone()).unwrap();
        assert_eq!(
            (anew.sender.as_str(), anew.text.as_str()),
            ("dev-phone", "SC_ANEW")
        );
        if let items::Request::SchedulePut {
            timing: Some(timing),
            ..
        } = &mut put
        {
            timing.first_at = Some(host_now().wall_ms - HOUR);
        }
        let listed = sc_list(&mut rig, &s.phone).unwrap().remove(0);
        assert_eq!(listed.rev, anew.rev);
        assert_eq!(sc_ask(&mut rig, &s.phone, put), Ok(listed));
    });
}

/// §16.5, §16.6: each accepted put and act is answered with a `rev` past the
/// one it was sent with, also a put that changes nothing, and so is the last
/// one sent again. What the time brings leaves the `rev` but for an end.
#[test]
fn sc_rev_rises_with_each_change() {
    local_test(async |root| {
        let (mut rig, s, _, _) = sc_rig(root).await;
        let mut at = sc_new(&mut rig, &s.phone, "SC_REV");
        let host = rig.bridge.work_host();
        let id = at.schedule_id.clone();
        let mut changes = |rig: &mut LocalRig, act: Option<ScheduleAct>| {
            let request = match act {
                Some(act) => {
                    items::Request::schedule_act(&pd_id(), &host, &id, &pd_id(), at.rev, act)
                }
                None => sc_put(rig, &id, at.rev, "SC_REV", None, None),
            };
            let answer = sc_ask(rig, &s.phone, request.clone()).unwrap();
            assert_eq!(answer.rev, at.rev + 1, "{act:?}");
            assert_eq!(sc_ask(rig, &s.phone, request).unwrap().rev, answer.rev);
            at = answer;
        };
        changes(&mut rig, None);
        changes(&mut rig, None);
        changes(&mut rig, Some(ScheduleAct::Pause));
        changes(&mut rig, Some(ScheduleAct::Resume));
        sc_hours(&mut rig, 54);
        passes(&mut rig, 2);
        assert_eq!(sc_kept(&rig).runs.len(), 1);
        changes(&mut rig, Some(ScheduleAct::LetEnd));
        changes(&mut rig, Some(ScheduleAct::Renew));
        changes(&mut rig, None);
        sc_hours(&mut rig, 72);
        passes(&mut rig, 2);
        let active = sc_list(&mut rig, &s.phone).unwrap().remove(0);
        assert_eq!((active.state.as_str(), active.rev), ("active", 8));
        sc_hours(&mut rig, 72);
        passes(&mut rig, 2);
        let ended = sc_list(&mut rig, &s.phone).unwrap().remove(0);
        assert_eq!((ended.state.as_str(), ended.rev), ("ended", 9));
    });
}

/// §16.2: a due run waits while its agent couldn't take a task, and nothing
/// is made of it until then; the next one due takes its place.
#[test]
fn sc_a_due_run_waits_for_its_agent() {
    local_test(async |root| {
        let (mut rig, s, _, agent) = sc_rig(root).await;
        let busy = ms_busy(&mut rig, &agent, "SC_BUSY").await;
        sc_new(&mut rig, &s.phone, "SC_WAITS");
        passes(&mut rig, 2);
        assert_eq!(sc_waits(&rig), Some(RunReason::AgentWorking));
        assert!(sc_kept(&rig).runs.is_empty());
        sc_hours(&mut rig, 7);
        passes(&mut rig, 1);
        let record = &sc_kept(&rig).record;
        assert_eq!((record.missed, record.next), (1, 2));
        let first = record.last_missed.unwrap();
        assert_eq!(
            (first.reason, first.due_at),
            (RunReason::AgentWorking, record.starts_at)
        );
        // Another item is first, though the agent is free by then.
        rig.manual_clock();
        let queued = ms_queue(&mut rig, &agent, "SC_QUEUED");
        complete(&mut rig, &busy).await;
        rig.until(|r| said(r, &queued) == "working").await;
        assert_eq!(sc_waits(&rig), Some(RunReason::AgentWorking));
        complete(&mut rig, &queued).await;
        rig.until(|r| !sc_kept(r).runs.is_empty()).await;
        assert_eq!(sc_waits(&rig), None);
        let task = sc_task(&rig);
        run(&mut rig, &task, "SC_WAITS").await;
    });
}

/// Two schedules due at once for one agent: one run, then the other.
#[test]
fn sc_two_schedules_of_one_agent_take_turns() {
    local_test(async |root| {
        let (mut rig, s, _, _) = sc_rig(root).await;
        let host = rig.bridge.work_host();
        let first = sc_new(&mut rig, &s.phone, "SC_ONE");
        let second = sc_new(&mut rig, &s.mac, "SC_TWO");
        passes(&mut rig, 1);
        let listed = sc_list(&mut rig, &s.phone).unwrap();
        let ids: Vec<_> = listed.iter().map(|s| s.schedule_id.clone()).collect();
        assert_eq!(ids, [&*first.schedule_id, &*second.schedule_id]);
        assert!(listed[0].last.is_some() && listed[0].waits.is_none());
        let waits = listed[1].waits.unwrap();
        assert_eq!(waits.reason, RunReason::AgentWorking);
        assert!(listed[1].last.is_none());
        let task = listed[0].last.as_ref().unwrap().task_id().to_owned();
        run(&mut rig, &task, "SC_ONE").await;
        rig.until(|r| input(r).contains("SC_TWO")).await;
        let all = pd_store(&rig).schedules().unwrap();
        assert_eq!(all[1].runs[0].run.due_at(), waits.due_at);
        let r = stored_record(&rig, all[1].runs[0].run.task_id());
        assert_eq!((r.principal, r.task.target.host()), (s.mac.name(), &host));
    });
}

/// While nothing may start, a due run waits, `host not ready`.
#[test]
fn sc_a_run_waits_for_the_host() {
    local_test(async |root| {
        let (mut rig, s, _, _) = sc_rig(root).await;
        rig.bridge.start_view().gates = Gates::default();
        sc_new(&mut rig, &s.phone, "SC_HOST");
        passes(&mut rig, 2);
        assert_eq!(sc_waits(&rig), Some(RunReason::HostNotReady));
        rig.bridge.start_view().gates.open_own_station(ORIGIN);
        passes(&mut rig, 1);
        assert_eq!((sc_waits(&rig), sc_kept(&rig).runs.len()), (None, 1));
    });
}

/// §16.6: what its agent waits for goes before what the host does.
#[test]
fn sc_the_agents_reason_goes_before_the_hosts() {
    local_test(async |root| {
        let (mut rig, s, _, agent) = sc_rig(root).await;
        let busy = ms_busy(&mut rig, &agent, "SC_BUSY").await;
        sc_new(&mut rig, &s.phone, "SC_FIRST");
        // The device list doesn't serve.
        rig.bridge.host_key = None;
        passes(&mut rig, 2);
        assert_eq!(sc_waits(&rig), Some(RunReason::AgentWorking));
        complete(&mut rig, &busy).await;
        rig.until(|r| sc_waits(r) == Some(RunReason::HostNotReady))
            .await;
    });
}

/// §16.2 "One at a time", §16.3: a run due while the one before it is in its
/// turn is missed. Once that one is over, Paused, the next run is made and it
/// is Cancelled, `no decision`.
#[test]
fn sc_one_run_at_a_time() {
    local_test(async |root| {
        let (mut rig, s, _, _) = sc_rig(root).await;
        sc_new(&mut rig, &s.phone, "SC_SINGLE");
        passes(&mut rig, 1);
        let first = sc_task(&rig);
        turn_journaled(&mut rig, &first, "SC_SINGLE").await;
        sc_hours(&mut rig, 6);
        passes(&mut rig, 1);
        let record = &sc_kept(&rig).record;
        let second = record.starts_at + 6 * HOUR;
        let missed = Unmade {
            due_at: second,
            reason: RunReason::RunNotOver,
        };
        assert_eq!((record.last_missed, record.waits), (Some(missed), None));
        turn_interrupted(&mut rig, &first).await;
        rig.until(|r| said(r, &first) == "paused (interrupted)")
            .await;
        passes(&mut rig, 1);
        assert_eq!(
            sc_kept(&rig).runs.len(),
            1,
            "a missed run isn't made up for"
        );
        sc_hours(&mut rig, 6);
        passes(&mut rig, 1);
        assert_eq!(said(&rig, &first), "cancelled (no decision)");
        let s = sc_kept(&rig);
        assert_eq!((s.runs.len(), s.record.failed, s.record.missed), (2, 1, 1));
        assert_eq!(s.failures(), 0, "a person stopped it");
        let second = sc_task(&rig);
        rig.until(|r| input(r).matches("SC_SINGLE").count() == 2)
            .await;
        complete(&mut rig, &second).await;
    });
}

/// §16.3: a run is resumed as any task, for its own time. While it runs again
/// the next one due waits no longer than any: it is missed.
#[test]
fn sc_a_resumed_run_has_its_own_time_again() {
    local_test(async |root| {
        let (mut rig, s, os, _) = sc_rig(root).await;
        sc_new(&mut rig, &s.phone, "SC_AGAIN");
        passes(&mut rig, 1);
        let task = sc_task(&rig);
        pd_interrupted(&mut rig, &task, "SC_AGAIN").await;
        os.pass(3 * HOUR);
        passes(&mut rig, 1);
        let now = rig.bridge.start_view().now_d_ms.unwrap();
        let resumed = pd_ask(&mut rig, &s.mac, &task, Decision::Resume, &pd_id());
        assert_eq!(status(resumed).to_string(), "delivered");
        assert_eq!(stored_record(&rig, &task).task.expires_at, now + HOUR);
        sc_hours(&mut rig, 6);
        passes(&mut rig, 1);
        assert_eq!(sc_kept(&rig).runs.len(), 1);
        let missed = sc_kept(&rig).record.last_missed.unwrap();
        assert_eq!(missed.reason, RunReason::RunNotOver);
        pd_second_turn(&mut rig, &task, "SC_AGAIN").await;
        complete(&mut rig, &task).await;
        passes(&mut rig, 1);
        assert_eq!(sc_kept(&rig).record.done, 1);
    });
}

/// §16.3: a person marks a run Done or cancels it as any task, and the
/// schedule counts it so. A change of its text leaves its times.
#[test]
fn sc_a_person_decides_a_run() {
    local_test(async |root| {
        let (mut rig, s, _, _) = sc_rig(root).await;
        let made = sc_new(&mut rig, &s.phone, "SC_DONE");
        passes(&mut rig, 1);
        let task = sc_task(&rig);
        pd_interrupted(&mut rig, &task, "SC_DONE").await;
        let done = pd_ask(&mut rig, &s.mac, &task, Decision::Done, &pd_id());
        assert_eq!(status(done).to_string(), "completed");
        let put = sc_put(&rig, &made.schedule_id, 1, "SC_CANCEL", None, None);
        let changed = sc_ask(&mut rig, &s.mac, put).unwrap();
        assert_eq!((changed.done, changed.rev), (1, 2));
        assert_eq!(changed.sender, MAC);
        assert_eq!(changed.next_at, Some(made.starts_at + 6 * HOUR));
        sc_hours(&mut rig, 6);
        passes(&mut rig, 1);
        let task = sc_task(&rig);
        pd_interrupted(&mut rig, &task, "SC_CANCEL").await;
        let cancelled = pd_ask(&mut rig, &s.mac, &task, Decision::Cancel, &pd_id());
        assert_eq!(status(cancelled).to_string(), "cancelled (by sender)");
        passes(&mut rig, 1);
        let s = sc_kept(&rig);
        assert_eq!((s.record.done, s.record.failed, s.failures()), (1, 1, 0));
    });
}

/// §16.1 "The agent": the session it was made for while it lives, else the
/// one of its provider in its folder that started last, else none.
#[test]
fn sc_a_run_goes_to_the_latest_session_of_its_folder() {
    local_test(async |root| {
        let (mut rig, s, _, _) = sc_rig(root).await;
        let repo = root.join("repo");
        let elsewhere = root.join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        let older = start_agent(&mut rig, &repo, &fake_agent(), "fake-older").await;
        let latest = start_agent(&mut rig, &repo, &fake_agent(), "fake-latest").await;
        let other = start_agent(&mut rig, &elsewhere, &fake_agent(), "fake-other").await;
        for (sid, started) in [(&older, 1), (&latest, 2), (&other, 3)] {
            let now = host_now().wall_ms;
            rig.sessions.get_mut(sid).unwrap().created_at_ms = now + started;
        }
        sc_new(&mut rig, &s.phone, "SC_AGENT");
        let goes_to = |rig: &mut LocalRig| {
            let listed = sc_list(rig, &s.phone).unwrap();
            let session = listed[0].agent.session.as_ref();
            session.map(|session| session.session_id.clone())
        };
        sc_change(&mut rig, |s| s.starts_at += HOUR);
        for (ends, next) in [
            (None, Some(rig.sid.to_string())),
            (Some(rig.sid.clone()), Some(latest.to_string())),
            (Some(latest), Some(older.to_string())),
            (Some(older), None),
        ] {
            if let Some(sid) = ends {
                let _ = rig.sessions.remove(&sid).unwrap().stop();
            }
            assert_eq!(goes_to(&mut rig), next);
        }
        sc_hours(&mut rig, 1);
        passes(&mut rig, 1);
        assert_eq!(sc_waits(&rig), Some(RunReason::NoAgentRunning));
    });
}

/// §16.1 "The sender": once the device list no longer holds it the schedule is
/// paused; another device resumes it, and sends its runs from then on.
#[test]
fn sc_a_schedule_whose_sender_is_removed_is_paused() {
    local_test(async |root| {
        let (mut rig, mut s, _, agent) = sc_rig(root).await;
        al_channel(&mut rig, &s.log, MAC);
        sc_list(&mut rig, &s.mac).unwrap();
        let busy = ms_busy(&mut rig, &agent, "SC_BUSY").await;
        sc_new(&mut rig, &s.phone, "SC_REMOVED");
        passes(&mut rig, 1);
        assert_eq!(sc_waits(&rig), Some(RunReason::AgentWorking));
        rig.list_fails();
        passes(&mut rig, 1);
        rig.list_opens();
        assert_eq!(sc_kept(&rig).record.state(), ScheduleState::Active);
        let removal = s.log.remove("dev-phone");
        carry(&mut rig, &s.log, removal);
        passes(&mut rig, 1);
        let told = rig.bridge.work.schedules_sent.pop().unwrap().1;
        let removed = ScheduleState::Paused(PauseReason::SenderRemoved);
        assert_eq!((&told.state, told.rev, told.missed), (&removed, 2, 1));
        assert_eq!(told.last_missed.unwrap().reason, RunReason::AgentWorking);
        let resumed = sc_act(&mut rig, &s.mac, &told, ScheduleAct::Resume).unwrap();
        assert_eq!((resumed.sender.as_str(), resumed.rev), (MAC, 3));
        complete(&mut rig, &busy).await;
        sc_hours(&mut rig, 6);
        rig.until(|r| !sc_kept(r).runs.is_empty()).await;
        assert_eq!(stored_record(&rig, &sc_task(&rig)).principal, s.mac.name());
    });
}

/// §16.7: with 20 that haven't ended there is no room; a new one takes the
/// place of the one that ended first. An ended one is kept for 30 days.
#[test]
fn sc_a_host_keeps_20_schedules() {
    local_test(async |root| {
        let (mut rig, s, _, _) = sc_rig(root).await;
        let later = |rig: &mut LocalRig, text: &str| {
            let first_at = Some(host_now().wall_ms + DAY);
            let timing = sc_timing(6 * HOUR, DAY).map(|t| Timing { first_at, ..t });
            let session = Some(sc_session(rig, &rig.sid.clone()));
            let put = sc_put(rig, &pd_id(), 0, text, timing, session);
            sc_ask(rig, &s.phone, put)
        };
        let all: Vec<Schedule> = (0..20)
            .map(|n| later(&mut rig, &format!("SC_{n}")).unwrap())
            .collect();
        assert_eq!(later(&mut rig, "SC_MORE"), Err("busy"));
        for ends in [7, 3] {
            sc_act(&mut rig, &s.phone, &all[ends], ScheduleAct::End).unwrap();
            std::thread::sleep(Duration::from_millis(2));
        }
        let more = later(&mut rig, "SC_MORE").unwrap();
        let ids = |rig: &mut LocalRig| -> Vec<String> {
            let listed = sc_list(rig, &s.phone).unwrap();
            listed.iter().map(|s| s.schedule_id.clone()).collect()
        };
        let mut left: Vec<String> = all.iter().map(|s| s.schedule_id.clone()).collect();
        left.remove(7);
        left.push(more.schedule_id.clone());
        assert_eq!(ids(&mut rig), left);
        // The other one's 30 days.
        for (since, goes) in [(30 * DAY - HOUR, false), (30 * DAY, true)] {
            sc_change(&mut rig, |s| {
                if let Some((at, _)) = &mut s.ended {
                    *at = host_now().wall_ms - since;
                }
            });
            rig.bridge.work.cleanup = Instant::now();
            passes(&mut rig, 1);
            if goes {
                left.remove(3);
            }
            assert_eq!(ids(&mut rig), left);
            assert_eq!(pd_store(&rig).schedules().unwrap().len(), left.len());
        }
    });
}

/// §16.7: the schedules go into the next store of the same account, without
/// their runs, in the step that puts it in place; into another account's not.
#[test]
fn sc_a_host_that_pairs_again_keeps_its_schedules() {
    use crate::runtime::host_work::fail_replace_at;
    for (account_id, kept) in [("acct", true), ("other", false)] {
        local_test(async |root| {
            let (mut rig, s, _, _) = sc_rig(root).await;
            sc_new(&mut rig, &s.phone, "SC_PAIRS");
            passes(&mut rig, 1);
            assert_eq!(sc_kept(&rig).runs.len(), 1);
            let before = sc_kept(&rig).clone();
            let next = HostTarget {
                account_id: account_id.into(),
                atem_device_id: "host".into(),
                host_trust_gen: 2,
            };
            fail_replace_at(Some("rename"));
            assert!(!rig.bridge.work_store_ready(&next));
            fail_replace_at(None);
            let old = Store::open(&root.join("runtime")).unwrap();
            assert_eq!(old.schedules().unwrap(), std::slice::from_ref(&before));
            rig.bridge.work.store = Some(old);
            assert!(rig.bridge.work_store_ready(&next));
            let carried = pd_store(&rig).schedules().unwrap();
            if !kept {
                assert_eq!(carried, []);
                return;
            }
            let [s] = &carried[..] else {
                panic!("one: {carried:?}")
            };
            assert_eq!((s.runs.len(), s.record.failed, s.failures()), (0, 1, 0));
            let record = ScheduleRecord {
                failed: 0,
                ..s.record.clone()
            };
            assert_eq!(record, before.record);
        });
    }
}

/// A run that doesn't read, or whose answer doesn't (damage), stops neither
/// hosting nor the other schedules, nor the next store of the same account.
#[test]
fn sc_damage_stops_nothing() {
    let row = |change| format!("UPDATE schedule_runs SET {change} WHERE task_id='TASK'");
    let answer = "CREATE TRIGGER damage AFTER INSERT ON results WHEN new.task_id='TASK'
        BEGIN UPDATE results SET record='{' WHERE task_id=new.task_id; END";
    for (damage, counts) in [
        (row("status='gone'"), (0, 1)),
        (row("status='paused',reason=NULL"), (0, 1)),
        (answer.to_owned(), (1, 0)),
    ] {
        local_test(async |root| {
            let (mut rig, s, _, _) = sc_rig(root).await;
            sc_new(&mut rig, &s.phone, "SC_ONE");
            sc_new(&mut rig, &s.mac, "SC_TWO");
            passes(&mut rig, 1);
            let all = pd_store(&rig).schedules().unwrap();
            let task = all[0].runs[0].run.task_id().to_owned();
            let damage = damage.replace("TASK", &task);
            pd_store(&rig).db.execute_batch(&damage).unwrap();
            // As after a restart.
            rig.bridge.work.schedules = None;
            run(&mut rig, &task, "SC_ONE").await;
            rig.until(|r| input(r).contains("SC_TWO")).await;
            let all = pd_store(&rig).schedules().unwrap();
            assert_eq!(Some(&all), rig.bridge.work.schedules.as_ref());
            assert_eq!((all[0].record.done, all[0].record.failed), counts);
            assert!(all[0].runs.iter().all(|made| made.run.answer().is_none()));
            let second = all[1].runs[0].run.task_id().to_owned();
            complete(&mut rig, &second).await;
            sc_hours(&mut rig, 6);
            passes(&mut rig, 1);
            assert!(!rig.bridge.work.error, "hosting goes on");
            let all = rig.bridge.work.schedules.as_ref().unwrap();
            assert_eq!((all[0].record.next, all[0].over()), (2, false));
            assert_eq!(all[1].record.done, 1);
            // Damaged again, as the host pairs again.
            let task = all[0].runs[0].run.task_id().to_owned();
            let status = row("status='gone'").replace("TASK", &task);
            pd_store(&rig).db.execute_batch(&status).unwrap();
            let next = HostTarget {
                host_trust_gen: 2,
                ..rig.bridge.work_host()
            };
            assert!(rig.bridge.work_store_ready(&next));
            let carried = pd_store(&rig).schedules().unwrap();
            let counted = carried.iter().map(|s| (s.record.done, s.record.failed));
            let first = (counts.0, counts.1 + 1);
            assert_eq!(counted.collect::<Vec<_>>(), [first, (1, 0)]);
        });
    }
}

/// While the host's identity isn't known, the store it is bound to another one
/// with stays as it is, and with it the schedules.
#[test]
fn sc_a_host_without_its_identity_keeps_its_schedules() {
    local_test(async |root| {
        let (mut rig, s, _, _) = sc_rig(root).await;
        sc_new(&mut rig, &s.phone, "SC_KEPT");
        passes(&mut rig, 1);
        let before = pd_store(&rig).schedules().unwrap();
        let paired = rig.bridge.work_host();
        let mut becomes = |account: &str, device: &str| {
            let identity = crate::runtime::host_bridge::Identity {
                account_id: account.into(),
                atem_device_id: device.into(),
                host_trust_gen: paired.host_trust_gen,
            };
            let mut cx = Cx {
                client: &rig.app.astation_client,
                sessions: &mut rig.sessions,
            };
            assert!(rig.bridge.adopt_identity(&identity, &mut cx));
            let listed = rig.bridge.schedules_here(&rig.sessions);
            let status = rig.bridge.collab_status(None, "00000000");
            let list = rig.bridge.collab_list(None, 0);
            let errors = [
                listed.as_ref().err().map(|e| e.to_string()),
                status.err().map(|e| e.to_string()),
                list.err().map(|e| e.to_string()),
            ];
            (listed.ok(), errors)
        };
        let (listed, errors) = becomes(UNPAIRED, UNPAIRED);
        assert_eq!(listed, None);
        for error in errors {
            let error = error.expect("refused");
            assert!(error.contains("unavailable"), "{error}");
        }
        let (listed, _) = becomes(&paired.account_id, &paired.atem_device_id);
        assert_eq!(listed.unwrap().len(), 1);
        assert_eq!(pd_store(&rig).schedules().unwrap(), before);
    });
}

/// One that can't be told (damage) is left out, and the others are told.
#[test]
fn sc_one_that_cant_be_told_silences_no_other() {
    local_test(async |root| {
        let (mut rig, s, _, agent) = sc_rig(root).await;
        ms_busy(&mut rig, &agent, "SC_BUSY").await;
        al_channel(&mut rig, &s.log, "dev-phone");
        let untold = sc_new(&mut rig, &s.phone, "SC_UNTOLD");
        let told = sc_new(&mut rig, &s.phone, "SC_TOLD");
        passes(&mut rig, 1);
        assert_eq!(sc_list(&mut rig, &s.phone).unwrap().len(), 2);
        sc_change(&mut rig, |s| {
            if s.id == untold.schedule_id {
                s.run_ms = 0;
            }
        });
        rig.bridge.work.schedules_sent.clear();
        let told = sc_act(&mut rig, &s.phone, &told, ScheduleAct::Pause).unwrap();
        passes(&mut rig, 2);
        let sent = std::mem::take(&mut rig.bridge.work.schedules_sent);
        assert_eq!(sent, [("att-asker".to_owned(), told.clone())]);
        let listed = sc_list(&mut rig, &s.phone).unwrap();
        assert_eq!(listed, std::slice::from_ref(&told));
        let here = rig.bridge.schedules_here(&rig.sessions).unwrap();
        assert_eq!(here, [told]);
        let said = rig.bridge.work.schedules_untold.borrow();
        assert_eq!(
            *said,
            HashSet::from([untold.schedule_id.clone()]),
            "said once"
        );
        assert!(!rig.bridge.work.error);
    });
}

/// A broker that goes at once makes no run a second time and forgets none.
#[test]
fn sc_schedules_go_on_after_a_crash() {
    local_test(async |root| {
        let (mut rig, s, os, _) = sc_rig(root).await;
        sc_new(&mut rig, &s.phone, "SC_CRASH");
        passes(&mut rig, 1);
        let task = sc_task(&rig);
        turn_journaled(&mut rig, &task, "SC_CRASH").await;
        sc_hours(&mut rig, 6);
        let before = sc_kept(&rig).record.clone();
        restart(&mut rig, root, &os, false, true);
        passes(&mut rig, 1);
        let s = sc_kept(&rig);
        assert_eq!((s.runs.len(), sc_task(&rig)), (1, task.clone()));
        assert_eq!((s.record.next, s.record.missed), (before.next + 1, 1));
        rig.bridge.start_view().gates.open_own_station(ORIGIN);
        complete(&mut rig, &task).await;
        passes(&mut rig, 1);
        assert_eq!(sc_kept(&rig).record.done, 1);
        sc_hours(&mut rig, 6);
        rig.until(|r| sc_kept(r).runs.len() == 2).await;
        let count = "SELECT count(*) FROM work WHERE json_extract(record,'$.run_of') IS NOT NULL";
        let made: u64 = (pd_store(&rig).db)
            .query_row(count, [], |r| r.get(0))
            .unwrap();
        assert_eq!(made, 2);
    });
}

/// `atem schedule list` shows what a device's list does, and changes nothing.
#[test]
fn sc_the_owners_terminal_lists_them() {
    local_test(async |root| {
        let (mut rig, s, _, agent) = sc_rig(root).await;
        ms_busy(&mut rig, &agent, "SC_BUSY").await;
        sc_new(&mut rig, &s.phone, "SC_TERMINAL");
        passes(&mut rig, 1);
        let listed = sc_list(&mut rig, &s.phone).unwrap();
        sc_hours(&mut rig, 6);
        let before = sc_kept(&rig).clone();
        let here = rig.bridge.schedules_here(&rig.sessions).unwrap();
        assert_eq!((here.len(), here[0].missed), (1, listed[0].missed));
        assert_eq!(*sc_kept(&rig), before);
        passes(&mut rig, 1);
        let here = rig.bridge.schedules_here(&rig.sessions).unwrap();
        assert_eq!(here, sc_list(&mut rig, &s.phone).unwrap());
        assert_eq!(here[0].missed, 1);
    });
}

/// §16.4, §16.6: an ended schedule says when the host ended it and what did,
/// its time or a device, to each that asks and to the channel that follows.
#[test]
fn sc_an_ended_one_says_when_and_by_what() {
    local_test(async |root| {
        let (mut rig, s, _, agent) = sc_rig(root).await;
        ms_busy(&mut rig, &agent, "SC_BUSY").await;
        al_channel(&mut rig, &s.log, "dev-phone");
        let by_mac = sc_new(&mut rig, &s.phone, "SC_BY_MAC");
        sc_new(&mut rig, &s.phone, "SC_BY_TIME");
        sc_list(&mut rig, &s.phone).unwrap();
        let before = host_now().wall_ms;
        let ended = sc_act(&mut rig, &s.mac, &by_mac, ScheduleAct::End).unwrap();
        let of = |s: &Schedule| match &s.state {
            ScheduleState::Ended { at, by } => (*at, by.clone()),
            other => panic!("ended: {other:?}"),
        };
        let (at, by) = of(&ended);
        assert!((before..=host_now().wall_ms).contains(&at));
        assert_eq!(by, items::EndedBy::Member(MAC.into()));
        // The host was off for an hour when the other's time came.
        passes(&mut rig, 1);
        rig.bridge.work.schedules_sent.clear();
        sc_hours(&mut rig, 73);
        let before = host_now().wall_ms;
        passes(&mut rig, 1);
        let sent = std::mem::take(&mut rig.bridge.work.schedules_sent);
        let changed = items::ScheduleChanged {
            id: pd_id(),
            schedule: sent.last().unwrap().1.clone(),
        };
        let data = changed.to_json()["data"].clone();
        let read = items::ScheduleChanged::from_data(&data).unwrap().schedule;
        let (at, by) = of(&read);
        assert!((before..=host_now().wall_ms).contains(&at) && at > read.ends_at);
        assert_eq!(by, items::EndedBy::Time);
        assert_eq!(data["schedule"]["ended"], json!({"at": at, "by": "time"}));
        let listed = sc_list(&mut rig, &s.phone).unwrap();
        assert_eq!(listed[1], read);
        assert_eq!(of(&listed[0]), of(&ended));
        let list = ResultBody::Schedules { schedules: listed };
        let list = serde_json::to_value(list).unwrap();
        assert_eq!(list["schedules"][0]["ended"]["by"], s.mac.name());
    });
}

/// Every member of `v`, by its path, with the type of its value.
fn sc_members(v: &Value, at: &str, members: &mut BTreeSet<String>) {
    match v {
        Value::Object(o) => {
            for (key, v) in o {
                sc_members(v, &format!("{at}.{key}"), members);
            }
        }
        Value::Array(all) => {
            for v in all {
                sc_members(v, &format!("{at}[]"), members);
            }
        }
        Value::String(_) => drop(members.insert(format!("{at}: text"))),
        Value::Number(n) => drop(members.insert(format!("{at}: number {}", n.is_u64()))),
        Value::Bool(_) => drop(members.insert(format!("{at}: bool"))),
        Value::Null => drop(members.insert(format!("{at}: null"))),
    }
}

/// §16.5, §16.6: what the host tells, a list, an answer and a change, reads
/// back with the core's strict reader and has the members of the shared
/// fixtures (`schedules-v1.json`): none besides theirs, and each that all of
/// their schedules have.
#[test]
fn sc_what_is_told_has_the_fixtures_members() {
    let fixtures: Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/designs/protocol/fixtures/host-work/schedules-v1.json"
    )))
    .unwrap();
    let of = |section: &str, path: &str| -> Vec<BTreeSet<String>> {
        let cases = fixtures[section].as_array().unwrap().iter();
        let members = |case: &Value| {
            let mut members = BTreeSet::new();
            sc_members(case.pointer(path).unwrap(), "", &mut members);
            members
        };
        cases.map(members).collect()
    };
    let schedules = of("schedules", "/schedule");
    // All the members of `section`'s messages, `at` the schedules' among them.
    let all = |section: &str, path: &str, at: &[&str]| -> BTreeSet<String> {
        let inner = schedules.iter().flatten();
        let inner = inner.flat_map(|member| at.iter().map(move |at| format!("{at}{member}")));
        let outer = of(section, path).into_iter().flatten();
        outer.chain(inner).collect()
    };
    let at = [".result.schedule", ".result.schedules[]"];
    let results = all("results", "/result", &at);
    let changes = all("schedule_changed", "/message", &[".data.schedule"]);
    let (first, rest) = schedules.split_first().unwrap();
    let always = first
        .iter()
        .filter(|member| rest.iter().all(|s| s.contains(*member)));
    let always: BTreeSet<String> = always.cloned().collect();
    let schedules = schedules.iter().flatten().cloned().collect();
    assert!(always.len() > 15, "{always:?}");
    let known = |v: &Value, known: &BTreeSet<String>| {
        let mut members = BTreeSet::new();
        sc_members(v, "", &mut members);
        let more: Vec<_> = members.difference(known).collect();
        assert!(more.is_empty(), "{more:?} in {v}");
        members
    };
    let schedule = |v: &Value| {
        let less: Vec<_> = always.difference(&known(v, &schedules)).cloned().collect();
        assert!(less.is_empty(), "no {less:?} in {v}");
    };
    // `who`'s `request` as its channel gets the answer.
    let answered = |rig: &mut LocalRig, who: &Authority, request: items::Request| {
        let result = ask_req(rig, who, &hw::Request::Item(request.clone())).unwrap();
        let answer = hw::Response {
            v: 1,
            op: "host_work_result".into(),
            id: pd_id(),
            re: request.id().into(),
            host: rig.bridge.work_host(),
            attachment_gen: pd_id(),
            channel_id: "channel".into(),
            result,
        };
        let data = serde_json::to_value(answer).unwrap();
        let read = items::Response::from_data(&data).unwrap();
        assert!(read.answers(&request));
        assert_eq!(read.to_json()["data"], data);
        known(&data, &results);
        match &data["result"]["schedules"] {
            Value::Array(all) => all.iter().for_each(schedule),
            _ => schedule(&data["result"]["schedule"]),
        }
        data
    };
    local_test(async |root| {
        let (mut rig, s, _, agent) = sc_rig(root).await;
        al_channel(&mut rig, &s.log, "dev-phone");
        let host = rig.bridge.work_host();
        let list = || items::Request::schedule_list(&pd_id(), &host);
        answered(&mut rig, &s.phone, list());
        let session = Some(sc_session(&rig, &rig.sid));
        let (id, timing) = (pd_id(), sc_timing(6 * HOUR, 3 * DAY));
        let put = sc_put(&rig, &id, 0, "SC_SHAPE", timing, session);
        answered(&mut rig, &s.phone, put);
        // A run with its answer, then one that waits, is missed and another
        // waits.
        passes(&mut rig, 1);
        let task = sc_task(&rig);
        run(&mut rig, &task, "SC_SHAPE").await;
        passes(&mut rig, 1);
        ms_busy(&mut rig, &agent, "SC_BUSY").await;
        for _ in 0..2 {
            sc_hours(&mut rig, 6);
            passes(&mut rig, 1);
        }
        let get = items::Request::schedule_get(&pd_id(), &host, &id);
        let whole = answered(&mut rig, &s.mac, get);
        assert_eq!(whole["result"]["runs"][0]["status"], "completed");
        assert!(whole["result"]["runs"][0]["answer"].is_string());
        let listed = answered(&mut rig, &s.phone, list());
        let one = &listed["result"]["schedules"][0];
        assert!(one["waits"].is_object() && one["last_missed"].is_object());
        for (rev, act) in [(1, ScheduleAct::Pause), (2, ScheduleAct::End)] {
            let act = items::Request::schedule_act(&pd_id(), &host, &id, &pd_id(), rev, act);
            let changed = answered(&mut rig, &s.phone, act);
            let member = if rev == 1 { "reason" } else { "ended" };
            assert!(!changed["result"]["schedule"][member].is_null());
        }
        passes(&mut rig, 1);
        let sent = std::mem::take(&mut rig.bridge.work.schedules_sent);
        assert!(sent.len() > 4, "{sent:?}");
        for (_, told) in sent {
            let id = pd_id();
            let told = items::ScheduleChanged { id, schedule: told };
            let message = told.to_json();
            assert_eq!(
                items::ScheduleChanged::from_data(&message["data"]),
                Ok(told)
            );
            known(&message, &changes);
            schedule(&message["data"]["schedule"]);
        }
    });
}
