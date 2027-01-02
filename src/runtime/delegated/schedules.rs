//! Schedules in the host-work store (designs/messages-and-tasks.md §16): a
//! task that the host makes again in each interval. Here is what the host
//! keeps of one and its rules, apart from the bridge, which finds its agent
//! and makes its runs (`schedules_pass.rs`).
//!
//! - **When a run is due** ([`ScheduleRecord::tick`]): every `every_ms` from
//!   the start, before the end, on the host's wall clock. The record holds the
//!   number of the next one, which only rises, so a due time that has come
//!   doesn't come again when the clock is set back.
//! - **What became of it:** it waits ([`ScheduleRecord::waits`]), was missed,
//!   or is a task, whose row in `schedule_runs` follows the task's own until
//!   that is finished ([`Store::observe_runs`]). Done, failed, missed, and the
//!   one that waits or isn't finished add up to the runs that were due.
//! - **Each step is one transaction**, the record with the run it counts, so a
//!   crash never counts a run twice, nor makes one twice.
//! - **A value that doesn't read (damage) stops nothing:** neither hosting nor
//!   the other schedules. A run that can't be followed for it counts as
//!   failed, so that the sums hold and no later run waits for it; an answer
//!   counts as none. A fault of the database itself is an error, as everywhere.
use crate::runtime::collab::results;
use crate::runtime::host_work::{State, Store, WorkRecord};
use anyhow::{Result, anyhow};
use atem_client::session::items::{
    EVERY_MS, EndedBy, Kind, MAX_SCHEDULE_RUNS, PauseReason, Reason, Run, RunReason, ScheduleAct,
    ScheduleState, Status, Timing, Unmade,
};
use rusqlite::params;
use serde::{Deserialize, Serialize};

const DAY_MS: u64 = 86_400_000;

/// How long an ended schedule is kept (§16.7).
pub const ENDED_MS: u64 = 30 * DAY_MS;

pub(crate) const TABLES: &str = "
    CREATE TABLE IF NOT EXISTS schedules (id TEXT PRIMARY KEY, record TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS schedule_runs (
        task_id TEXT PRIMARY KEY, schedule_id TEXT NOT NULL, due_ms INTEGER NOT NULL,
        status TEXT NOT NULL, reason TEXT, at_ms INTEGER NOT NULL, answer TEXT,
        stopped INTEGER NOT NULL, open INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS schedule_runs_of ON schedule_runs(schedule_id);
    CREATE INDEX IF NOT EXISTS schedule_runs_open ON schedule_runs(open) WHERE open;";

/// The runs not finished whose task changed since they were last looked at,
/// or is gone.
const CHANGED: &str = "SELECT r.schedule_id,r.task_id,w.kind,w.status,w.reason,w.n,w.at_ms
    FROM schedule_runs r INDEXED BY schedule_runs_open LEFT JOIN work w ON w.id=r.task_id
    WHERE r.open AND (w.status IS NOT r.status OR w.reason IS NOT r.reason
        OR w.at_ms IS NOT r.at_ms)";

/// What a task a schedule made keeps of it ([`WorkRecord::run_of`]): the
/// schedule's id, and how long a Resume gives the task.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunOf {
    pub schedule_id: String,
    pub run_ms: u64,
}

/// A waiting or a missed run in a record: its due time and its reason's text.
mod unmade {
    use super::{RunReason, Unmade};
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error};

    pub fn serialize<S: Serializer>(run: &Option<Unmade>, s: S) -> Result<S::Ok, S::Error> {
        run.map(|run| (run.due_at, run.reason.as_text()))
            .serialize(s)
    }

    pub fn deserialize<'d, D: Deserializer<'d>>(d: D) -> Result<Option<Unmade>, D::Error> {
        Option::<(u64, String)>::deserialize(d)?
            .map(|(due_at, text)| {
                let reason = RunReason::parse(&text).ok_or_else(|| D::Error::custom("reason"))?;
                Ok(Unmade { due_at, reason })
            })
            .transpose()
    }
}

/// Why a schedule is paused, in a record: the reason's text.
mod paused {
    use super::PauseReason;
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error};

    pub fn serialize<S: Serializer>(why: &Option<PauseReason>, s: S) -> Result<S::Ok, S::Error> {
        why.map(PauseReason::as_text).serialize(s)
    }

    pub fn deserialize<'d, D: Deserializer<'d>>(d: D) -> Result<Option<PauseReason>, D::Error> {
        Option::<String>::deserialize(d)?
            .map(|text| PauseReason::parse(&text).ok_or_else(|| D::Error::custom("paused")))
            .transpose()
    }
}

/// When and by what a schedule ended, in a record: the time and the text.
mod ended {
    use super::EndedBy;
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error};

    type Ended = Option<(u64, EndedBy)>;

    pub fn serialize<S: Serializer>(ended: &Ended, s: S) -> Result<S::Ok, S::Error> {
        let ended = ended.as_ref().map(|(at, by)| (at, by.to_text()));
        ended.serialize(s)
    }

    pub fn deserialize<'d, D: Deserializer<'d>>(d: D) -> Result<Ended, D::Error> {
        Option::<(u64, String)>::deserialize(d)?
            .map(|(at, text)| {
                let by = EndedBy::parse(&text).ok_or_else(|| D::Error::custom("ended"))?;
                Ok((at, by))
            })
            .transpose()
    }
}

/// A schedule as the host keeps it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleRecord {
    pub id: String,
    pub rev: u64,
    /// The `request_id` of the request it accepted last.
    pub request_id: String,
    /// The member device its runs are sent by: its `device_id`.
    pub sender: String,
    /// The session it was made for, with its provider and its folder: a run
    /// goes there, else where those two match (§16.1). The folder's path is
    /// never told or logged, only its label.
    pub session_id: String,
    pub process_gen: String,
    pub provider: String,
    pub cwd: String,
    pub cwd_label: String,
    pub text: String,
    pub every_ms: u64,
    pub length_ms: u64,
    pub run_ms: u64,
    pub starts_at: u64,
    pub ends_at: u64,
    /// The number of the next run due, 0 the one at the start.
    pub next: u64,
    #[serde(with = "paused")]
    pub paused: Option<PauseReason>,
    /// When the host ended it, and what did.
    #[serde(with = "ended")]
    pub ended: Option<(u64, EndedBy)>,
    /// A person lets it end: it doesn't ask to be renewed.
    pub let_end: bool,
    /// The due run that waits for its agent.
    #[serde(with = "unmade")]
    pub waits: Option<Unmade>,
    pub done: u64,
    pub failed: u64,
    pub missed: u64,
    #[serde(with = "unmade")]
    pub last_missed: Option<Unmade>,
    /// [`Scheduled::failures`] of the runs no longer kept.
    pub failures_before: u64,
}

impl ScheduleRecord {
    /// The record `text` holds; none of one that doesn't read, or whose
    /// interval the due times couldn't be counted with.
    fn read(text: &str) -> Option<ScheduleRecord> {
        let record: ScheduleRecord = serde_json::from_str(text).ok()?;
        EVERY_MS.contains(&record.every_ms).then_some(record)
    }

    /// The principal its runs are sent by.
    pub fn principal(&self) -> String {
        format!("member:{}", self.sender)
    }

    pub fn state(&self) -> ScheduleState {
        match (&self.ended, self.paused) {
            (Some((at, by)), _) => ScheduleState::Ended {
                at: *at,
                by: by.clone(),
            },
            (None, Some(why)) => ScheduleState::Paused(why),
            (None, None) => ScheduleState::Active,
        }
    }

    /// It starts at `starts_at`, its runs counted from there.
    pub fn start(&mut self, timing: &Timing, starts_at: u64) {
        self.every_ms = timing.every_ms;
        self.length_ms = timing.length_ms;
        self.starts_at = starts_at;
        self.ends_at = starts_at + timing.length_ms;
        self.next = 0;
        self.let_end = false;
    }

    /// When the next run is due; none while none is.
    pub fn next_at(&self) -> Option<u64> {
        let at = self.starts_at + self.next * self.every_ms;
        (self.state() == ScheduleState::Active && at < self.ends_at).then_some(at)
    }

    /// From when it asks to be renewed (§16.4).
    fn asks_from(&self) -> u64 {
        match self.length_ms / DAY_MS {
            0..3 => {
                let last = (self.ends_at - 1 - self.starts_at) / self.every_ms;
                self.starts_at + last * self.every_ms
            }
            3..14 => self.ends_at - DAY_MS,
            _ => self.ends_at - 3 * DAY_MS,
        }
    }

    pub fn may_renew(&self, now: u64) -> bool {
        self.ended.is_none() && (self.asks_from()..self.ends_at).contains(&now)
    }

    pub fn asks_renewal(&self, now: u64) -> bool {
        self.may_renew(now) && !self.let_end
    }

    /// The waiting run is missed for `reason`, or for the one it waited for.
    fn miss(&mut self, reason: Option<RunReason>) {
        if let Some(run) = self.waits.take() {
            self.missed += 1;
            self.last_missed = Some(Unmade {
                reason: reason.unwrap_or(run.reason),
                ..run
            });
        }
    }

    /// Every due time up to `now` has come: the latest run waits, the ones
    /// before it are missed, and so is the latest unless the runs made are
    /// `over`. Whether one came.
    fn come_due(&mut self, now: u64, over: bool) -> bool {
        let mut came = false;
        while let Some(due_at) = self.next_at().filter(|at| *at <= now) {
            self.miss(None);
            self.waits = Some(Unmade {
                due_at,
                reason: RunReason::HostNotReady,
            });
            self.next += 1;
            came = true;
        }
        if came && !over {
            self.miss(Some(RunReason::RunNotOver));
        }
        came
    }

    /// What the time `now` and the device list bring: the runs that came due
    /// ([`Self::come_due`]), a pause when its sender may no longer send
    /// (`sender_gone`), its end. Whether it changed.
    pub fn tick(&mut self, now: u64, over: bool, sender_gone: bool) -> bool {
        if self.ended.is_some() {
            return false;
        }
        let mut changed = self.come_due(now, over);
        if sender_gone && self.paused.is_none() {
            self.miss(None);
            self.paused = Some(PauseReason::SenderRemoved);
            self.rev += 1;
            changed = true;
        }
        if now >= self.ends_at {
            self.miss(None);
            self.ended = Some((now, EndedBy::Time));
            self.rev += 1;
            changed = true;
        }
        changed
    }

    /// A person's `act`, from the device `by`: whether its state allows it.
    /// Ticked at `now` before.
    pub fn act(&mut self, act: ScheduleAct, by: &str, now: u64) -> bool {
        let allowed = match act {
            ScheduleAct::Pause => self.state() == ScheduleState::Active,
            ScheduleAct::Resume => matches!(self.state(), ScheduleState::Paused(_)),
            ScheduleAct::Renew => self.may_renew(now),
            ScheduleAct::LetEnd => self.asks_renewal(now),
            ScheduleAct::End => self.ended.is_none(),
        };
        if !allowed {
            return false;
        }
        match act {
            ScheduleAct::Pause => {
                self.miss(Some(RunReason::ByOwner));
                self.paused = Some(PauseReason::ByOwner);
            }
            ScheduleAct::Resume => {
                self.paused = None;
                while self.next_at().is_some_and(|at| at < now) {
                    self.next += 1;
                }
            }
            ScheduleAct::Renew => {
                self.ends_at += self.length_ms;
                self.let_end = false;
            }
            ScheduleAct::LetEnd => self.let_end = true,
            ScheduleAct::End => {
                self.miss(Some(RunReason::ByOwner));
                self.ended = Some((now, EndedBy::Member(by.to_owned())));
            }
        }
        if matches!(act, ScheduleAct::Resume | ScheduleAct::Renew) {
            self.sender = by.to_owned();
        }
        self.rev += 1;
        true
    }

    /// What `by` put of a schedule that hasn't ended: its text and how long a
    /// run may take and, with `timing`, a new start at the time beside it.
    pub fn change(&mut self, by: &str, text: &str, run_ms: u64, timing: Option<(Timing, u64)>) {
        if let Some((timing, starts_at)) = timing {
            self.miss(Some(RunReason::ByOwner));
            self.start(&timing, starts_at);
        }
        self.text = text.to_owned();
        self.run_ms = run_ms;
        self.sender = by.to_owned();
        self.rev += 1;
    }
}

/// A run made: as it is told, and whether a person stopped it, as last seen
/// while it was over, or its task couldn't be read before it was
/// ([`Scheduled::lose`]). `failures` passes over such a run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MadeRun {
    pub run: Run,
    pub stopped: bool,
}

impl MadeRun {
    /// The run `task_id`, just made.
    fn new(task_id: &str, due_at: u64, state: &State) -> Result<MadeRun> {
        let run = run(task_id, due_at, state, None)?;
        let stopped = false;
        Ok(MadeRun { run, stopped })
    }

    pub fn finished(&self) -> bool {
        self.run.status().finished(Kind::Task)
    }

    /// Its task is in `state` now, with `answer` once Completed.
    fn follow(&mut self, state: &State, answer: Option<&str>) -> Result<()> {
        self.run = run(self.run.task_id(), self.run.due_at(), state, answer)?;
        self.stopped = match self.run.reason() {
            Some(Reason::Interrupted | Reason::BySender | Reason::ByOwner) => true,
            // What ends a run that is over already.
            Some(Reason::NoDecision) => self.stopped,
            _ => false,
        };
        Ok(())
    }

    /// [`Scheduled::failures`] up to this run, `before` the ones before it.
    fn failures(&self, before: u64) -> u64 {
        match self.run.status() {
            Status::Completed => 0,
            _ if self.run.over() && !self.stopped => before + 1,
            _ => before,
        }
    }
}

/// An answer that can't be shown in a run is left out of it: `reply_query`
/// has it.
fn run(task_id: &str, due_at: u64, state: &State, answer: Option<&str>) -> Result<Run> {
    let run = |answer| {
        let reason = state.reason.clone();
        Run::new(task_id, due_at, state.status, reason, state.at, answer)
    };
    run(answer)
        .or_else(|_| run(None))
        .map_err(|part| anyhow!("run {task_id} ({part})"))
}

/// A schedule and its last 50 runs, newest first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scheduled {
    pub record: ScheduleRecord,
    pub runs: Vec<MadeRun>,
}

impl Scheduled {
    /// Whether its runs are over (§16.3): one is made only then, so only the
    /// latest may not be.
    pub fn over(&self) -> bool {
        self.runs.first().is_none_or(|made| made.run.over())
    }

    /// How many runs in a row, the latest first, are over and not Completed,
    /// without the `stopped` ones (§16.6).
    pub fn failures(&self) -> u64 {
        let before = self.record.failures_before;
        let oldest_first = self.runs.iter().rev();
        oldest_first.fold(before, |before, made| made.failures(before))
    }

    /// Run `task_id` is in `state` now: counted once finished.
    fn follow(&mut self, task_id: &str, state: &State, answer: Option<&str>) -> Result<()> {
        let Some(made) = self.runs.iter_mut().find(|m| m.run.task_id() == task_id) else {
            return Ok(());
        };
        let was_finished = made.finished();
        made.follow(state, answer)?;
        if made.finished() && !was_finished {
            match made.run.status() {
                Status::Completed => self.record.done += 1,
                _ => self.record.failed += 1,
            }
        }
        Ok(())
    }

    /// Run `task_id` isn't finished and its task can't be read. It is
    /// Cancelled, `not accepted`, as such a task itself is
    /// (`Store::fail_unreadable`), and so counts as failed; `failures` stays
    /// as it was.
    fn lose(&mut self, task_id: &str) -> Result<()> {
        let mut runs = self.runs.iter_mut();
        let made = runs.find(|m| m.run.task_id() == task_id && !m.finished());
        let Some(made) = made else {
            return Ok(());
        };
        let passed_over = made.stopped || !made.run.over();
        let mut lost = State::new(Kind::Task);
        lost.set(Reason::NotAccepted);
        made.follow(&lost, None)?;
        made.stopped = passed_over;
        self.record.failed += 1;
        Ok(())
    }

    /// As this account's next store has it, when the host pairs again
    /// (§16.7): its counts without its runs. One that isn't finished failed;
    /// `failures` stays as it was.
    pub fn without_runs(&self) -> ScheduleRecord {
        let mut record = self.record.clone();
        record.failures_before = self.failures();
        record.failed += self.runs.iter().filter(|made| !made.finished()).count() as u64;
        record
    }
}

/// The run `row` holds: the columns `schedules` selects, from the third on.
fn read_run(row: &rusqlite::Row) -> Result<MadeRun> {
    let (task_id, answer): (String, Option<String>) = (row.get(2)?, row.get(4)?);
    let run = run(
        &task_id,
        row.get(3)?,
        &State::read(row, 6)?,
        answer.as_deref(),
    )?;
    let stopped = row.get(5)?;
    Ok(MadeRun { run, stopped })
}

impl Store {
    /// Every schedule, in the order they were made, with its runs, newest
    /// first. A run that doesn't read goes: it counts as failed, unless it was
    /// finished and so counted. A runtime.log line says so.
    pub fn schedules(&self) -> Result<Vec<Scheduled>> {
        let mut all = Vec::new();
        for record in self.schedule_records()? {
            let runs = vec![];
            let mut s = Scheduled { record, runs };
            let mut q = self.db.prepare_cached(
                "SELECT rowid,open,task_id,due_ms,answer,stopped,'task',status,reason,1,at_ms
                FROM schedule_runs WHERE schedule_id=?1 ORDER BY rowid DESC",
            )?;
            let rows = q
                .query_map([&s.record.id], |r| {
                    let open = r.get(1).unwrap_or(true);
                    Ok((r.get(0)?, open, read_run(r)))
                })?
                .collect::<rusqlite::Result<Vec<(i64, bool, _)>>>()?;
            for (row, open, read) in rows {
                if let Ok(made) = read {
                    s.runs.push(made);
                    continue;
                }
                let tx = self.immediate()?;
                self.db
                    .execute("DELETE FROM schedule_runs WHERE rowid=?1", [row])?;
                s.record.failed += u64::from(open);
                self.save_schedule(&s.record)?;
                tx.commit()?;
                let id = &s.record.id;
                eprintln!("atem runtime: schedule {id}: a run of it doesn't read and is gone");
            }
            all.push(s);
        }
        Ok(all)
    }

    /// Every schedule's record, in the order they were made. One that doesn't
    /// read is left out, and a runtime.log line says so.
    fn schedule_records(&self) -> Result<Vec<ScheduleRecord>> {
        let mut q = self
            .db
            .prepare("SELECT id,record FROM schedules ORDER BY rowid")?;
        let rows = q
            .query_map([], |r| {
                Ok((r.get::<_, String>(0).ok(), r.get::<_, String>(1).ok()))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut records = Vec::new();
        for (id, text) in rows {
            match text.as_deref().and_then(ScheduleRecord::read) {
                Some(record) if id.as_ref() == Some(&record.id) => records.push(record),
                _ => {
                    let id = id.as_deref().unwrap_or("(no id)");
                    eprintln!("atem runtime: schedule {id}: its record doesn't read");
                }
            }
        }
        Ok(records)
    }

    /// The schedules as this account's next store starts with them
    /// ([`Scheduled::without_runs`]). The host's next identity doesn't wait
    /// for them: when the runs can't be read each goes on as its record is,
    /// and a runtime.log line says so.
    pub fn carried_schedules(&self) -> Vec<ScheduleRecord> {
        let all = self.schedules().and_then(|mut all| {
            self.observe_runs(&mut all)?;
            Ok(all)
        });
        match all {
            Ok(all) => all.iter().map(Scheduled::without_runs).collect(),
            Err(e) => {
                let records = self.schedule_records().unwrap_or_default();
                let n = records.len();
                eprintln!("atem runtime: schedules: runs not read ({e}); {n} go on without them");
                records
            }
        }
    }

    /// Writes a schedule's record, in the caller's transaction or its own.
    pub fn save_schedule(&self, record: &ScheduleRecord) -> Result<()> {
        self.db.execute(
            "INSERT INTO schedules(id,record) VALUES(?1,?2)
            ON CONFLICT(id) DO UPDATE SET record=excluded.record",
            params![record.id, serde_json::to_string(record)?],
        )?;
        Ok(())
    }

    fn save_run(&self, schedule_id: &str, made: &MadeRun) -> Result<()> {
        let run = &made.run;
        self.db.execute(
            "INSERT INTO schedule_runs(task_id,schedule_id,due_ms,status,reason,at_ms,answer,
                stopped,open) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)
            ON CONFLICT(task_id) DO UPDATE SET status=excluded.status, reason=excluded.reason,
                at_ms=excluded.at_ms, answer=excluded.answer, stopped=excluded.stopped,
                open=excluded.open",
            params![
                run.task_id(),
                schedule_id,
                run.due_at(),
                run.status().as_str(),
                run.reason().map(Reason::as_text),
                run.at(),
                run.answer(),
                made.stopped,
                !made.finished()
            ],
        )?;
        Ok(())
    }

    /// The schedule and its rows go. The tasks it made stay, with what they
    /// keep of it ([`WorkRecord::run_of`]).
    pub fn drop_schedule(&self, id: &str) -> Result<()> {
        self.db
            .execute("DELETE FROM schedule_runs WHERE schedule_id=?1", [id])?;
        self.db.execute("DELETE FROM schedules WHERE id=?1", [id])?;
        Ok(())
    }

    /// The runs of `all`, every schedule, as their tasks are now: those that
    /// changed are written, and counted once finished, each in one transaction
    /// with its schedule.
    pub fn observe_runs(&self, all: &mut [Scheduled]) -> Result<()> {
        let changed = self
            .db
            .prepare_cached(CHANGED)?
            .query_map([], |r| {
                let ids = (r.get::<_, String>(0).ok(), r.get::<_, String>(1).ok());
                Ok((ids, State::read(r, 2).ok()))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for (ids, state) in changed {
            if let (Some(schedule_id), Some(task_id)) = ids
                && let Some(s) = all.iter_mut().find(|s| s.record.id == schedule_id)
            {
                let tx = self.immediate()?;
                self.follow_run(s, &task_id, state.as_ref())?;
                tx.commit()?;
            }
        }
        Ok(())
    }

    /// `s`'s run `task_id` is in `state` now, written in the caller's
    /// transaction; no `state`, or none a run can have: its task can't be read
    /// ([`Scheduled::lose`]).
    fn follow_run(&self, s: &mut Scheduled, task_id: &str, state: Option<&State>) -> Result<()> {
        let answer = match state {
            Some(state) if state.status == Status::Completed => self.answer_of(task_id)?,
            _ => None,
        };
        let followed = state.map(|state| s.follow(task_id, state, answer.as_deref()));
        if !matches!(followed, Some(Ok(()))) {
            s.lose(task_id)?;
            let id = &s.record.id;
            eprintln!("atem runtime: schedule {id}: run {task_id}'s task doesn't read: failed");
        }
        if let Some(made) = s.runs.iter().find(|made| made.run.task_id() == task_id) {
            self.save_run(&s.record.id, made)?;
        }
        self.save_schedule(&s.record)
    }

    /// The text of task `id`'s answer. None of one that doesn't read.
    fn answer_of(&self, id: &str) -> Result<Option<String>> {
        match results::load(&self.db, id) {
            Ok(row) => Ok(row.map(|row| row.reply.text)),
            Err(e) => match e.downcast_ref::<rusqlite::Error>() {
                Some(fault) if fault.sqlite_error().is_some() => Err(e),
                _ => Ok(None),
            },
        }
    }

    /// `s`'s waiting run is made: its task `r` is stored, for which there is
    /// room, and the run before it, if a person could still decide that one,
    /// is Cancelled, `no decision` (§16.3). Past the last 50 the oldest leaves
    /// the activity list and its reply goes (§16.7).
    pub fn make_run(&self, s: &mut Scheduled, r: &WorkRecord) -> Result<()> {
        let tx = self.immediate()?;
        let waits = s.record.waits.take();
        let run = waits.ok_or_else(|| anyhow!("no run waits"))?;
        let before = s.runs.first().filter(|made| !made.finished());
        if let Some(id) = before.map(|made| made.run.task_id().to_owned()) {
            let mut before = self.work(&id)?;
            if let Some(before) = &mut before {
                // Its turn is over, so nothing has to follow the commit.
                self.stop_task(&tx, before, Reason::NoDecision)?;
            }
            self.follow_run(s, &id, before.as_ref().map(|r| &r.state))?;
        }
        self.enqueue(r)?;
        let made = MadeRun::new(&r.task.task_id, run.due_at, &r.state)?;
        self.save_run(&s.record.id, &made)?;
        s.runs.insert(0, made);
        while s.runs.len() > MAX_SCHEDULE_RUNS
            && let Some(oldest) = s.runs.pop()
        {
            s.record.failures_before = oldest.failures(s.record.failures_before);
            let task_id = oldest.run.task_id();
            self.db
                .execute("UPDATE work SET seq=NULL WHERE id=?1", [task_id])?;
            self.drop_reply(task_id)?;
            self.db
                .execute("DELETE FROM schedule_runs WHERE task_id=?1", [task_id])?;
        }
        self.save_schedule(&s.record)?;
        tx.commit()?;
        Ok(())
    }
}

#[cfg(test)]
#[path = "schedules_tests.rs"]
mod tests;
