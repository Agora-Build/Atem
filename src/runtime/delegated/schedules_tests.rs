//! The rules of a schedule (designs/messages-and-tasks.md §16) and its rows,
//! without a bridge. Times are hours from [`START`].
use super::*;
use crate::runtime::collab::results::{Binding, Reply, ResultRow};
use crate::runtime::delegated::{Admission, DelegatedSender};
use RunReason as Why;
use ScheduleAct as Act;

const HOUR: u64 = 3_600_000;
const START: u64 = 1_800_000_000_000;

fn at(hours: u64) -> u64 {
    START + hours * HOUR
}

fn timing(every_hours: u64, length_hours: u64) -> Timing {
    let timing = Timing {
        every_ms: every_hours * HOUR,
        length_ms: length_hours * HOUR,
        first_at: None,
    };
    assert!(timing.valid());
    timing
}

/// A schedule from [`START`], every `every_hours` for `length_hours`.
fn schedule(every_hours: u64, length_hours: u64) -> ScheduleRecord {
    let mut record = ScheduleRecord {
        id: uuid::Uuid::new_v4().to_string(),
        rev: 1,
        request_id: uuid::Uuid::new_v4().to_string(),
        sender: "phone".into(),
        session_id: "ses-aaaaaaaaaaaa".into(),
        process_gen: uuid::Uuid::new_v4().to_string(),
        provider: "claude".into(),
        cwd: "/work/app".into(),
        cwd_label: "app".into(),
        text: "Check the build".into(),
        every_ms: 0,
        length_ms: 0,
        run_ms: HOUR,
        starts_at: 0,
        ends_at: 0,
        next: 0,
        paused: None,
        ended: None,
        let_end: false,
        waits: None,
        done: 0,
        failed: 0,
        missed: 0,
        last_missed: None,
        failures_before: 0,
    };
    record.start(&timing(every_hours, length_hours), START);
    record
}

fn unmade(hours: u64, reason: RunReason) -> Option<Unmade> {
    Some(Unmade {
        due_at: at(hours),
        reason,
    })
}

fn ended(hours: u64, by: EndedBy) -> ScheduleState {
    ScheduleState::Ended { at: at(hours), by }
}

/// It waits for its agent, for `reason`.
fn waits_for(record: &mut ScheduleRecord, reason: RunReason) {
    record.waits.as_mut().unwrap().reason = reason;
}

/// Its waiting run is made.
fn made(record: &mut ScheduleRecord) {
    record.waits = None;
}

#[test]
fn a_run_is_due_at_the_start_and_after_each_interval_before_the_end() {
    let mut s = schedule(6, 24);
    assert_eq!(s.next_at(), Some(at(0)));
    assert!(!s.tick(START - 1, true, false));
    for hours in [0, 6, 12, 18] {
        assert_eq!(s.next_at(), Some(at(hours)));
        assert!(s.tick(at(hours), true, false));
        assert_eq!(s.waits, unmade(hours, Why::HostNotReady));
        assert!(!s.tick(at(hours) + 1, true, false), "once");
        made(&mut s);
    }
    assert_eq!(s.next_at(), None, "one at the end isn't due");
    assert_eq!((s.missed, s.state()), (0, ScheduleState::Active));
    assert!(s.tick(at(24), true, false));
    assert_eq!((s.rev, s.state()), (2, ended(24, EndedBy::Time)));
    assert!(!s.tick(at(400), true, false));
}

/// A run that waits is missed when the next one is due, with the reason it
/// waited for.
#[test]
fn a_waiting_run_is_missed_when_the_next_one_is_due() {
    let mut s = schedule(6, 24);
    s.tick(at(0), true, false);
    waits_for(&mut s, Why::AgentWorking);
    assert!(!s.tick(at(5), true, false));
    assert!(s.tick(at(6), true, false));
    assert_eq!(s.waits, unmade(6, Why::HostNotReady));
    assert_eq!(s.last_missed, unmade(0, Why::AgentWorking));
    assert_eq!((s.missed, s.rev), (1, 1));
}

/// After the host was off over several due times the latest waits; of those
/// before it, one that had waited keeps its reason.
#[test]
fn after_the_host_was_off_only_the_latest_due_run_waits() {
    let mut s = schedule(6, 72);
    s.tick(at(0), true, false);
    waits_for(&mut s, Why::NoAgentRunning);
    let mut first = s.clone();
    assert!(first.tick(at(7), true, false));
    assert_eq!(first.last_missed, unmade(0, Why::NoAgentRunning));
    assert!(s.tick(at(25), true, false));
    assert_eq!(s.waits, unmade(24, Why::HostNotReady));
    assert_eq!(s.last_missed, unmade(18, Why::HostNotReady));
    assert_eq!((s.missed, s.next_at()), (4, Some(at(30))));
}

#[test]
fn a_run_due_while_an_earlier_one_isnt_over_is_missed_at_once() {
    let mut s = schedule(6, 72);
    s.tick(at(0), true, false);
    made(&mut s);
    assert!(s.tick(at(13), false, false));
    assert_eq!((s.waits, s.missed), (None, 2));
    assert_eq!(s.last_missed, unmade(12, Why::RunNotOver));
}

#[test]
fn a_due_time_that_has_come_doesnt_come_again_when_the_clock_is_set_back() {
    let mut s = schedule(6, 72);
    s.tick(at(6), true, false);
    made(&mut s);
    for hours in [0, 5, 6, 11] {
        assert!(!s.tick(at(hours), true, false));
    }
    assert!(s.tick(at(12), true, false));
    assert_eq!(s.waits, unmade(12, Why::HostNotReady));
}

/// A paused schedule has no due runs and its end stays; resumed, its next
/// run is the next one due, the one that waited is missed.
#[test]
fn a_paused_schedule_has_no_due_runs() {
    let mut s = schedule(6, 48);
    s.tick(at(6), true, false);
    made(&mut s);
    s.tick(at(12), true, false);
    assert!(!s.act(Act::Resume, "mac", at(12)), "it isn't paused");
    assert!(s.act(Act::Pause, "mac", at(12)));
    assert_eq!(s.state(), ScheduleState::Paused(PauseReason::ByOwner));
    assert_eq!(s.last_missed, unmade(12, Why::ByOwner));
    assert_eq!((s.waits, s.next_at(), s.missed), (None, None, 2));
    assert_eq!((s.sender.as_str(), s.rev), ("phone", 2), "no sender's act");
    assert!(!s.act(Act::Pause, "mac", at(12)), "paused already");
    assert!(!s.tick(at(31), true, false));
    let mut resumed = s.clone();
    assert!(resumed.act(Act::Resume, "mac", at(31)));
    assert_eq!(resumed.next_at(), Some(at(36)));
    assert_eq!((resumed.sender.as_str(), resumed.rev), ("mac", 3));
    assert_eq!(resumed.missed, 2, "none was due while it was paused");
    // The clock set back while it was paused.
    let mut early = s.clone();
    early.act(Act::Resume, "mac", at(1));
    assert_eq!(early.next_at(), Some(at(18)));
    assert!(s.tick(at(48), true, false));
    assert_eq!((s.state(), s.missed), (ended(48, EndedBy::Time), 2));
}

/// Its sender gone: paused, what was due until then missed for its own
/// reason. Resumed by another device, which is the sender from then on. One
/// that a person paused stays as it is.
#[test]
fn a_schedule_whose_sender_is_removed_is_paused() {
    let mut s = schedule(6, 48);
    s.tick(at(0), true, false);
    waits_for(&mut s, Why::AgentNotReady);
    assert!(s.tick(at(1), true, true));
    let removed = ScheduleState::Paused(PauseReason::SenderRemoved);
    assert_eq!((s.state(), s.rev, s.missed), (removed, 2, 1));
    assert_eq!(s.last_missed, unmade(0, Why::AgentNotReady));
    assert!(!s.tick(at(2), true, true), "once");
    assert!(s.act(Act::Resume, "mac", at(2)));
    assert_eq!(s.sender, "mac");
    s.act(Act::Pause, "mac", at(2));
    assert!(!s.tick(at(3), true, true));
    assert_eq!(s.state(), ScheduleState::Paused(PauseReason::ByOwner));
}

/// §16.4's table: 3 days before the end, 1 day, or its last due time.
#[test]
fn a_schedule_asks_to_be_renewed_from_its_table() {
    for (every, length, asks) in [
        (24, 24 * 14, 24 * 11),
        (24, 24 * 14 - 1, 24 * 13 - 1),
        (24, 24 * 3, 24 * 2),
        (5, 24 * 3 - 1, 70),
        (5, 24, 20),
        (12, 24, 12),
    ] {
        let s = schedule(every, length);
        let asks = at(asks);
        assert!(!s.asks_renewal(asks - 1), "{every} {length}");
        assert!(s.asks_renewal(asks) && s.may_renew(asks));
        assert!(s.asks_renewal(s.ends_at - 1));
        assert!(!s.may_renew(s.ends_at));
    }
}

/// `let_end` only stops the question: `renew` still moves the end by the
/// length, its due times going on, and it asks again at the new end.
#[test]
fn let_end_stops_the_question_and_renew_moves_the_end() {
    let mut s = schedule(6, 24);
    let refused = [Act::Renew, Act::LetEnd];
    for act in refused {
        assert!(!s.act(act, "mac", at(17)));
    }
    s.tick(at(18), true, false);
    made(&mut s);
    assert!(s.act(Act::LetEnd, "mac", at(18)));
    assert!(!s.asks_renewal(at(19)) && s.may_renew(at(19)));
    assert!(!s.act(Act::LetEnd, "mac", at(19)), "it doesn't ask");
    assert_eq!(s.sender, "phone", "no sender's act");
    assert!(s.act(Act::Renew, "mac", at(20)));
    assert_eq!((s.ends_at, s.next_at()), (at(48), Some(at(24))));
    assert_eq!((s.sender.as_str(), s.rev, s.let_end), ("mac", 3, false));
    assert!(!s.may_renew(at(41)) && s.asks_renewal(at(42)));
    // Paused, it asks and stays paused.
    s.tick(at(42), true, false);
    s.act(Act::Pause, "mac", at(42));
    assert!(s.asks_renewal(at(43)));
    assert!(s.act(Act::Renew, "phone", at(43)));
    assert_eq!(s.state(), ScheduleState::Paused(PauseReason::ByOwner));
    assert_eq!(s.ends_at, at(72));
    s.act(Act::Resume, "mac", at(44));
    assert_eq!(s.next_at(), Some(at(48)));
}

/// Put again with a timing it starts anew, its counts going on; without one
/// its times stay, and so does a run that waits.
#[test]
fn a_change_of_the_timing_starts_it_anew() {
    let mut s = schedule(6, 24);
    s.tick(at(18), true, false);
    s.act(Act::LetEnd, "mac", at(18));
    let before = s.clone();
    s.change("mac", "Another text", 2 * HOUR, None);
    assert_eq!((s.waits, s.next, s.let_end), (before.waits, 4, true));
    assert_eq!((s.text.as_str(), s.run_ms), ("Another text", 2 * HOUR));
    assert_eq!((s.sender.as_str(), s.rev), ("mac", 3));
    s.change("mac", "Another text", HOUR, Some((timing(12, 48), at(20))));
    assert_eq!((s.starts_at, s.ends_at), (at(20), at(68)));
    assert_eq!((s.waits, s.next_at(), s.missed), (None, Some(at(20)), 4));
    assert_eq!(s.last_missed, unmade(18, Why::ByOwner));
    assert!(!s.let_end);
    s.act(Act::Pause, "mac", at(20));
    s.change("mac", "Another text", HOUR, Some((timing(1, 24), at(21))));
    assert_eq!(s.state(), ScheduleState::Paused(PauseReason::ByOwner));
}

/// At its end, whatever brings it, what waits and what wasn't handled yet is
/// missed: a person's `by owner`, else the reason it waited for. It says when
/// the host ended it and what did, and nothing changes it any more.
#[test]
fn what_waits_at_the_end_is_missed() {
    let mut by_time = schedule(6, 24);
    by_time.tick(at(12), true, false);
    made(&mut by_time);
    let mut by_hand = by_time.clone();
    assert!(by_time.tick(at(30), true, false));
    assert_eq!((by_time.missed, by_time.waits), (3, None));
    assert_eq!(by_time.last_missed, unmade(18, Why::HostNotReady));
    assert_eq!(by_time.state(), ended(30, EndedBy::Time));
    by_hand.tick(at(18), true, false);
    waits_for(&mut by_hand, Why::AgentWorking);
    assert!(by_hand.act(Act::End, "mac", at(19)));
    assert_eq!(by_hand.last_missed, unmade(18, Why::ByOwner));
    let mac = EndedBy::Member("mac".into());
    assert_eq!(by_hand.state(), ended(19, mac.clone()));
    for act in Act::ALL {
        assert!(!by_hand.act(act, "mac", at(20)), "{act:?}");
    }
    assert!(!by_hand.tick(at(30), true, true));
    assert_eq!((by_hand.rev, by_hand.next_at()), (2, None));
    assert_eq!(by_hand.state(), ended(19, mac));
}

#[test]
fn a_record_reads_back_as_written() {
    let mut s = schedule(6, 48);
    for reason in [Why::NoAgentRunning, Why::AgentWorking] {
        s.tick(s.next_at().unwrap(), true, false);
        waits_for(&mut s, reason);
    }
    let read = |s: &ScheduleRecord| -> ScheduleRecord {
        serde_json::from_str(&serde_json::to_string(s).unwrap()).unwrap()
    };
    assert_eq!(read(&s), s);
    s.act(Act::Pause, "mac", at(7));
    assert_eq!(read(&s), s);
    let mut by_time = s.clone();
    by_time.tick(at(48), true, false);
    assert_eq!(read(&by_time), by_time);
    s.act(Act::End, "mac", at(8));
    assert_eq!(read(&s), s);
}

/// A store with one schedule, ticked at its start: its first run waits.
struct Rig {
    _dir: tempfile::TempDir,
    store: Store,
    s: Scheduled,
    hours: u64,
}

impl Rig {
    fn new() -> Rig {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let s = Scheduled {
            record: schedule(1, 24 * 90),
            runs: vec![],
        };
        store.save_schedule(&s.record).unwrap();
        Rig {
            _dir: dir,
            store,
            s,
            hours: 0,
        }
    }

    /// The next run comes due, and is made: its task.
    fn run(&mut self) -> WorkRecord {
        let r = self.due();
        self.store.make_run(&mut self.s, &r).unwrap();
        self.kept();
        r
    }

    /// The next run comes due: a task for it.
    fn due(&mut self) -> WorkRecord {
        assert!(self.s.record.tick(at(self.hours), self.s.over(), false));
        self.store.save_schedule(&self.s.record).unwrap();
        self.kept();
        self.hours += 1;
        let mut r = WorkRecord::for_test(Admission {
            sender: DelegatedSender::Native {
                device_id: "phone".into(),
            },
            principal: "member:phone".into(),
            ..Admission::for_local(1)
        });
        r.run_of = Some(RunOf {
            schedule_id: self.s.record.id.clone(),
            run_ms: HOUR,
        });
        r
    }

    /// `r`'s task gets `state`, and the schedule looks at it.
    fn becomes(&mut self, r: &mut WorkRecord, state: impl FnOnce(&mut State)) {
        state(&mut r.state);
        self.store.save_work(r).unwrap();
        let all = std::slice::from_mut(&mut self.s);
        self.store.observe_runs(all).unwrap();
        self.kept();
    }

    /// A run that ends Paused, `reason`, then Cancelled, `no decision`.
    fn ends(&mut self, reason: Reason) {
        let mut r = self.run();
        self.becomes(&mut r, |s| s.set(reason));
        self.becomes(&mut r, |s| s.set(Reason::NoDecision));
    }

    fn completes(&mut self) {
        let mut r = self.run();
        self.becomes(&mut r, |s| s.enter(Status::Completed));
    }

    /// `r` completes with its turn's answer `text`.
    fn answers(&self, r: &mut WorkRecord, text: &str) {
        let binding = Binding {
            task_id: r.task.task_id.clone(),
            session_id: r.session_id().into(),
            process_gen: r.process_gen().into(),
            turn_id: "turn".into(),
        };
        let row = ResultRow::new(Reply::answer(binding, text.into()), at(1));
        r.state.enter(Status::Completed);
        self.store.complete_task(r, Some(&row)).unwrap();
    }

    /// What is in memory is what the store has, and the counts add up.
    fn kept(&self) {
        let kept = self.store.schedules().unwrap();
        assert_eq!(kept, std::slice::from_ref(&self.s));
        let r = &self.s.record;
        let open = self.s.runs.iter().filter(|m| !m.finished()).count() as u64;
        let waits = u64::from(r.waits.is_some());
        assert_eq!(r.done + r.failed + r.missed + open + waits, r.next);
    }

    fn counts(&self) -> (u64, u64, u64) {
        let r = &self.s.record;
        (r.done, r.failed, self.s.failures())
    }
}

/// A run is counted once, when it is finished; its status, reason, time and
/// the start of its answer are its task's.
#[test]
fn a_run_follows_its_task_and_is_counted_once() {
    let mut rig = Rig::new();
    let mut r = rig.run();
    assert!(!rig.s.over());
    rig.becomes(&mut r, |s| s.enter(Status::Working));
    assert_eq!(rig.s.runs[0].run.status(), Status::Working);
    rig.becomes(&mut r, |s| s.set(Reason::WaitingForApproval));
    assert!(!rig.s.over(), "its turn is alive");
    assert_eq!(rig.counts(), (0, 0, 0));
    let answer = "a".repeat(300);
    rig.answers(&mut r, &answer);
    for _ in 0..2 {
        let all = std::slice::from_mut(&mut rig.s);
        rig.store.observe_runs(all).unwrap();
        rig.kept();
        assert_eq!(rig.counts(), (1, 0, 0));
    }
    let run = &rig.s.runs[0].run;
    assert_eq!(run.answer(), Some(&answer[..256]));
    assert_eq!((run.due_at(), run.at()), (at(0), r.state.at));
    assert!(rig.s.over());
}

/// §16.6 `failures`: over and not Completed, in a row, the latest first. One
/// that a person stopped neither counts nor sets it back.
#[test]
fn failures_count_the_runs_in_a_row_that_werent_completed() {
    let mut rig = Rig::new();
    rig.completes();
    rig.ends(Reason::Failed);
    assert_eq!(rig.counts(), (1, 1, 1));
    // Counted while Paused already, and once.
    let mut r = rig.run();
    rig.becomes(&mut r, |s| s.set(Reason::NeedsADecision));
    assert_eq!(rig.counts(), (1, 1, 2));
    rig.becomes(&mut r, |s| s.set(Reason::NoDecision));
    assert_eq!(rig.counts(), (1, 2, 2));
    for stopped in [Reason::Interrupted, Reason::BySender, Reason::ByOwner] {
        rig.ends(stopped);
        assert_eq!(rig.s.failures(), 2);
    }
    // Interrupted, resumed, and then it fails.
    let mut r = rig.run();
    rig.becomes(&mut r, |s| s.set(Reason::Interrupted));
    rig.becomes(&mut r, |s| s.enter(Status::Delivered));
    assert!(!rig.s.over());
    rig.becomes(&mut r, |s| s.set(Reason::Expired));
    assert_eq!(rig.counts(), (1, 6, 3));
    // Missed runs don't count.
    rig.hours += 3;
    rig.s.record.tick(at(rig.hours), true, false);
    rig.store.save_schedule(&rig.s.record).unwrap();
    assert_eq!(rig.counts(), (1, 6, 3));
    rig.hours += 1;
    rig.completes();
    assert_eq!(rig.counts(), (2, 6, 0));
}

/// The last 50 runs stay: an older one leaves the activity list and its reply
/// goes, and the failures in a row are still counted.
#[test]
fn an_older_run_than_the_last_50_goes() {
    let mut rig = Rig::new();
    let mut oldest = rig.run();
    let id = oldest.task.task_id.clone();
    rig.answers(&mut oldest, "The first answer");
    rig.store
        .observe_runs(std::slice::from_mut(&mut rig.s))
        .unwrap();
    for _ in 1..50 {
        rig.ends(Reason::Failed);
    }
    let listed = |rig: &Rig| -> Vec<String> {
        let mut after = 0;
        let mut ids = Vec::new();
        loop {
            let page = rig.store.activity("host", None, after).unwrap();
            ids.extend(page.entries().iter().map(|e| e.id().to_owned()));
            after = page.next();
            if !page.more() {
                return ids;
            }
        }
    };
    let text = |rig: &Rig| results::load(&rig.store.db, &id).unwrap().unwrap();
    assert_eq!((rig.s.runs.len(), rig.s.failures()), (50, 49));
    assert!(listed(&rig).contains(&id));
    assert_eq!(text(&rig).reply.text, "The first answer");
    for more in 1..=3 {
        rig.ends(Reason::Failed);
        assert_eq!((rig.s.runs.len(), rig.s.failures()), (50, 49 + more));
    }
    assert_eq!(rig.s.record.failures_before, 2);
    assert!(!listed(&rig).contains(&id));
    assert!(text(&rig).reply.dropped);
    assert_eq!(listed(&rig).len(), 50);
    rig.store.drop_schedule(&rig.s.record.id).unwrap();
    assert_eq!(rig.store.schedules().unwrap(), []);
    let rows: u64 = (rig.store.db)
        .query_row("SELECT count(*) FROM schedule_runs", [], |r| r.get(0))
        .unwrap();
    assert_eq!(rows, 0);
}

/// Carried to the next store of the account: the counts, the runs not. One
/// that isn't finished failed, and `failures` stays as it was.
#[test]
fn a_schedule_goes_on_without_its_runs_in_the_next_store() {
    for failed in [0, 2] {
        for (reason, over) in [
            (None, 0),
            (Some(Reason::Interrupted), 0),
            // It was counted before.
            (Some(Reason::Failed), 1),
        ] {
            let mut rig = Rig::new();
            rig.completes();
            for _ in 0..failed {
                rig.ends(Reason::Failed);
            }
            let mut r = rig.run();
            if let Some(reason) = reason {
                rig.becomes(&mut r, |s| s.set(reason));
            }
            assert_eq!(rig.counts(), (1, failed, failed + over));
            let next = Scheduled {
                record: rig.s.without_runs(),
                runs: vec![],
            };
            let counts = (next.record.done, next.record.failed, next.failures());
            assert_eq!(counts, (1, failed + 1, failed + over));
            assert_eq!(next.record.next, failed + 2);
        }
    }
}

/// What the store holds for schedules is changed from outside: damage.
fn damage(store: &Store, sql: &str, id: &str) {
    assert_eq!(store.db.execute(sql, [id]).unwrap(), 1, "{sql}");
}

/// A run that doesn't read goes, once: failed when it wasn't counted yet,
/// with nothing added to `failures`. The schedule's next run doesn't wait for
/// it.
#[test]
fn a_run_that_doesnt_read_counts_as_failed() {
    for change in [
        "status='gone'",
        "status='paused',reason=NULL",
        "stopped='gone'",
        "due_ms='soon'",
        "answer=x'ff'",
    ] {
        let sql = format!("UPDATE schedule_runs SET {change} WHERE task_id=?1");
        for finished in [false, true] {
            let mut rig = Rig::new();
            rig.completes();
            let mut r = rig.run();
            if finished {
                rig.becomes(&mut r, |s| s.set(Reason::NotAccepted));
            }
            damage(&rig.store, &sql, &r.task.task_id);
            let all = rig.store.schedules().unwrap();
            rig.s = all.into_iter().next().unwrap();
            assert_eq!(rig.s.runs.len(), 1, "{sql}");
            assert_eq!(rig.counts(), (1, 1, 0));
            rig.kept();
            let all = std::slice::from_mut(&mut rig.s);
            rig.store.observe_runs(all).unwrap();
            rig.completes();
            assert_eq!(rig.counts(), (2, 1, 0));
        }
    }
}

/// A run whose task doesn't read, or is gone, failed: in the pass that looks
/// at it, or when the next run is made. `failures` stays as it was.
#[test]
fn a_run_without_its_task_counts_as_failed() {
    for sql in [
        "UPDATE work SET status='gone' WHERE id=?1",
        "UPDATE work SET status='paused',reason=NULL WHERE id=?1",
        "DELETE FROM work WHERE id=?1",
    ] {
        // Not over yet; stopped by a person; over, and counted in `failures`.
        for (reason, failures) in [
            (None, 1),
            (Some(Reason::Interrupted), 1),
            (Some(Reason::Failed), 2),
        ] {
            let mut rig = Rig::new();
            rig.ends(Reason::Failed);
            let mut r = rig.run();
            if let Some(reason) = reason {
                rig.becomes(&mut r, |s| s.set(reason));
            }
            assert_eq!(rig.counts(), (0, 1, failures));
            damage(&rig.store, sql, &r.task.task_id);
            let all = std::slice::from_mut(&mut rig.s);
            rig.store.observe_runs(all).unwrap();
            rig.kept();
            assert_eq!(rig.s.runs[0].run.reason(), Some(&Reason::NotAccepted));
            assert_eq!(rig.counts(), (0, 2, failures), "{sql}");
            rig.completes();
            assert_eq!(rig.counts(), (1, 2, 0));
        }
    }
    let mut rig = Rig::new();
    let mut r = rig.run();
    rig.becomes(&mut r, |s| s.set(Reason::Failed));
    damage(
        &rig.store,
        "UPDATE work SET record='{' WHERE id=?1",
        &r.task.task_id,
    );
    rig.completes();
    assert_eq!(rig.counts(), (1, 1, 0));
}

/// An answer that doesn't read counts as none, and is no less one that goes
/// with its run.
#[test]
fn an_answer_that_doesnt_read_is_none() {
    for change in ["record='{'", "record=x'ff'", "created_ms='soon'"] {
        let sql = format!("UPDATE results SET {change} WHERE task_id=?1");
        let mut rig = Rig::new();
        let mut r = rig.run();
        rig.answers(&mut r, "All tests pass");
        damage(&rig.store, &sql, &r.task.task_id);
        let all = std::slice::from_mut(&mut rig.s);
        rig.store.observe_runs(all).unwrap();
        rig.kept();
        let run = &rig.s.runs[0].run;
        assert_eq!((run.status(), run.answer()), (Status::Completed, None));
        assert_eq!(rig.counts(), (1, 0, 0), "{sql}");
        for _ in 0..50 {
            rig.ends(Reason::Failed);
        }
        assert_eq!(rig.s.runs.len(), 50);
        assert_eq!(rig.counts(), (1, 50, 50));
    }
}

/// A fault of the database is an error, but for what the next store of the
/// account starts with: the schedules as their records are.
#[test]
fn a_fault_of_the_runs_keeps_no_schedule_from_the_next_store() {
    let mut rig = Rig::new();
    rig.completes();
    let fault = "ALTER TABLE schedule_runs RENAME TO gone";
    rig.store.db.execute_batch(fault).unwrap();
    assert!(rig.store.schedules().is_err());
    assert_eq!(rig.store.carried_schedules(), [rig.s.record.clone()]);
    // A record that doesn't read is left out.
    let other = schedule(6, 24);
    rig.store.save_schedule(&other).unwrap();
    for record in [
        "{".to_owned(),
        serde_json::to_string(&ScheduleRecord {
            every_ms: 0,
            ..rig.s.record.clone()
        })
        .unwrap(),
    ] {
        let sql = "UPDATE schedules SET record=?2 WHERE id=?1";
        let id = &rig.s.record.id;
        rig.store.db.execute(sql, [id, &record]).unwrap();
        let carried = rig.store.carried_schedules();
        assert_eq!(carried, std::slice::from_ref(&other));
    }
}

/// An item whose record reads names its schedule in the activity list, and
/// owes no `task_status` hint.
#[test]
fn a_run_names_its_schedule_in_the_activity_list_and_has_no_hint() {
    let mut rig = Rig::new();
    let mut r = rig.run();
    let page = rig.store.activity("host", None, 0).unwrap();
    assert_eq!(
        page.entries()[0].to_json()["schedule_id"],
        rig.s.record.id.as_str()
    );
    rig.becomes(&mut r, |s| s.set(Reason::Failed));
    assert_eq!(rig.store.task_hint_id(&r.task.task_id).unwrap(), None);
    assert_eq!(rig.store.task_hint_changes().unwrap(), []);
}

/// §16.3: making the next run Cancels one still Paused, `no decision`, in the
/// same step. When that step fails, nothing of it is there and the run waits.
#[test]
fn the_next_run_cancels_one_that_nobody_decided() {
    let mut rig = Rig::new();
    let mut first = rig.run();
    rig.becomes(&mut first, |s| s.set(Reason::Interrupted));
    let fails = "CREATE TRIGGER fails BEFORE UPDATE ON schedules
        BEGIN SELECT RAISE(ABORT,'a test'); END;";
    let r = rig.due();
    let before = rig.s.clone();
    rig.store.db.execute_batch(fails).unwrap();
    assert!(rig.store.make_run(&mut rig.s, &r).is_err());
    rig.store.db.execute_batch("DROP TRIGGER fails").unwrap();
    rig.s = rig.store.schedules().unwrap().remove(0);
    assert_eq!(rig.s, before);
    assert!(rig.store.work(&r.task.task_id).unwrap().is_none());
    let state = |rig: &Rig| rig.store.work(&first.task.task_id).unwrap().unwrap().state;
    assert_eq!(state(&rig).reason, Some(Reason::Interrupted));
    rig.store.make_run(&mut rig.s, &r).unwrap();
    rig.kept();
    assert_eq!(state(&rig).reason, Some(Reason::NoDecision));
    assert_eq!(rig.counts(), (0, 1, 0), "a person had stopped it");
    assert_eq!(rig.s.runs[1].run.reason(), Some(&Reason::NoDecision));
}

/// What a schedule's life reads and writes reaches the kept records by a key
/// or an index only.
#[test]
fn a_schedules_life_scans_no_kept_table() {
    thread_local! {
        static SAID: std::cell::RefCell<std::collections::BTreeSet<String>> = Default::default();
    }
    let mut rig = Rig::new();
    rig.store.db.trace(Some(|sql| {
        SAID.with(|said| said.borrow_mut().insert(sql.to_owned()));
    }));
    for _ in 0..51 {
        rig.ends(Reason::Failed);
    }
    rig.completes();
    rig.store.carried_schedules();
    rig.store.drop_schedule(&rig.s.record.id).unwrap();
    rig.store.db.trace(None);
    // `observe_runs` binds nothing, so its text comes back as written.
    let said = SAID.take();
    assert!(said.contains(CHANGED), "{said:?}");
    let scans: Vec<String> = said
        .into_iter()
        .filter(|sql| {
            let verb = sql.split_whitespace().next().unwrap_or_default();
            ["SELECT", "INSERT", "UPDATE", "DELETE"].contains(&verb)
        })
        .filter(|sql| {
            let (_, scans) = crate::runtime::host_work::kept_table_scans(&rig.store.db, sql);
            !scans.is_empty()
        })
        .collect();
    assert_eq!(scans, Vec::<String>::new());
}
