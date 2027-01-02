//! (`impl HostBridge`) The schedules of this host (designs/messages-and-
//! tasks.md §16; their rules and their rows: `schedules.rs`).
//!
//! - **Each scheduling pass** ([`HostBridge::schedules_pass`]), its items
//!   looked at: what became of the runs, what came due, a sender removed, an
//!   end; then each run that waits is made once its agent could take a task
//!   now, and dispatched as any task in the same pass. Until then there is no
//!   task, and the schedule says what the run waits for.
//! - **The requests** (§16.5) see every schedule as of their own time, and a
//!   channel that had a `schedule_list` answered is told each later change
//!   ([`HostBridge::tell_schedules`]).
//! - **runtime.log** says each change a person or the host made of a schedule,
//!   once it is stored: its id, what, and the device or why. Never its text,
//!   its folder or an answer.
//! - The schedules are held in memory and written through; after an error
//!   they are read from the store again ([`HostBridge::with_schedules`]).
use super::delegated_dispatch::Waits;
use super::*;
use crate::runtime::delegated::schedules::{ENDED_MS, RunOf, ScheduleRecord, Scheduled};
use crate::runtime::delegated::start::{controllers, may_start};
use crate::runtime::delegated::{authority, native_authority};
use crate::runtime::store_busy::store_busy;
use atem_client::channel::Principal;
use atem_client::session::items::{
    Aim, LiveSession, MAX_CWD_LABEL_BYTES, MAX_SCHEDULES, RunReason, Schedule, ScheduleAct,
    ScheduleAgent, ScheduleAnswer, ScheduleFields, ScheduleState, Target, Timing, cut, excerpt,
};

/// What a `schedule_put` or a `schedule_act` is about.
enum Change {
    /// The schedule there, which accepted that `request_id` last: nothing to
    /// do.
    Again(usize),
    /// The schedule there, at the `rev` asked.
    Of(usize),
    /// None has its id; `rev` is 0.
    New,
}

impl Change {
    fn of(
        all: &[Scheduled],
        schedule_id: &str,
        request_id: &str,
        rev: u64,
    ) -> Result<Change, &'static str> {
        let Some(at) = all.iter().position(|s| s.record.id == schedule_id) else {
            return if rev == 0 {
                Ok(Change::New)
            } else {
                Err("forbidden")
            };
        };
        let record = &all[at].record;
        if record.request_id == request_id {
            return Ok(Change::Again(at));
        }
        if record.rev != rev {
            return Err("stale_target");
        }
        Ok(Change::Of(at))
    }
}

/// The session a run of `s` goes to now (§16.1): the one it was made for, else
/// the live one of its provider in its folder that started last.
fn agent_of<'s>(
    s: &ScheduleRecord,
    sessions: &'s BTreeMap<SessionId, BrokerSession>,
) -> Option<&'s BrokerSession> {
    let live = || sessions.values().filter(|session| session.is_live());
    live()
        .find(|session| session.id.as_str() == s.session_id && session.process_gen == s.process_gen)
        .or_else(|| {
            live()
                .filter(|session| {
                    session.provider == s.provider && session.cwd == Path::new(&s.cwd)
                })
                .max_by_key(|session| session.created_at_ms)
        })
}

fn live_session(session: &BrokerSession) -> LiveSession {
    LiveSession {
        session_id: session.id.to_string(),
        process_gen: session.process_gen.clone(),
    }
}

impl HostBridge {
    /// What `f` makes of every schedule, in the order they were made.
    fn with_schedules<T>(
        &mut self,
        f: impl FnOnce(&Self, &Store, &mut Vec<Scheduled>) -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        let held = self.work.schedules.take();
        let store = self
            .work
            .store
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("no host-work store"))?;
        let mut all = match held {
            Some(all) => all,
            None => store.schedules()?,
        };
        let done = f(self, store, &mut all)?;
        self.work.schedules = Some(all);
        Ok(done)
    }

    /// `all` as of `now`, written: their runs as their tasks are, then what
    /// the time and the device list bring. While the list isn't usable nobody
    /// is taken for removed.
    fn settle_schedules(
        &self,
        store: &Store,
        all: &mut [Scheduled],
        now: u64,
    ) -> anyhow::Result<()> {
        if all.is_empty() {
            return Ok(());
        }
        store.observe_runs(all)?;
        let senders = controllers(&self.start_view());
        for s in all {
            let gone = senders
                .as_ref()
                .is_some_and(|held| !held.contains(&s.record.principal()));
            let (over, before) = (s.over(), s.record.state());
            if s.record.tick(now, over, gone) {
                store.save_schedule(&s.record)?;
            }
            let after = s.record.state();
            if after != before {
                let why = match after {
                    ScheduleState::Ended { .. } => "its time came",
                    _ => "its sender was removed",
                };
                log_change(&s.record.id, after.as_str(), why);
            }
        }
        Ok(())
    }

    /// The schedules in a scheduling pass, after its items: `occupied` and
    /// `waits` are what those left.
    pub(super) fn schedules_pass(
        &mut self,
        occupied: &mut HashSet<String>,
        waits: &mut Waits,
        now_d: Option<u64>,
        cx: &mut Cx,
    ) -> anyhow::Result<()> {
        let now = host_now().wall_ms;
        let made = self.with_schedules(|host, store, all| {
            host.settle_schedules(store, all, now)?;
            let mut made: Vec<WorkRecord> = Vec::new();
            for s in all {
                let Some(run) = s.record.waits else {
                    continue;
                };
                let principal = s.record.principal();
                let free = |sid: &str| {
                    !occupied.contains(sid)
                        && !waits.holds(&principal, sid)
                        && !made.iter().any(|m| m.session_id() == sid)
                };
                match host.next_run(store, s, free, now.max(now_d.unwrap_or(0)), now_d, cx)? {
                    Ok(r) => {
                        store.make_run(s, &r)?;
                        made.push(r);
                    }
                    Err(reason) if reason != run.reason => {
                        s.record.waits = Some(items::Unmade { reason, ..run });
                        store.save_schedule(&s.record)?;
                    }
                    Err(_) => {}
                }
            }
            Ok(made)
        })?;
        for mut r in made {
            self.schedule_delegated(&mut r, occupied, waits, now_d, cx)?;
        }
        Ok(())
    }

    /// The task of `s`'s waiting run, not stored, if its agent could take one
    /// now, else what it waits for: what the dispatch would say of such a task
    /// (`delegated_dispatch`), `free` whether the other items leave it the
    /// session. What its agent waits for goes before what the host does, and is
    /// known without the task.
    fn next_run(
        &self,
        store: &Store,
        s: &Scheduled,
        free: impl FnOnce(&str) -> bool,
        now: u64,
        now_d: Option<u64>,
        cx: &Cx,
    ) -> anyhow::Result<Result<WorkRecord, RunReason>> {
        let Some(session) = agent_of(&s.record, cx.sessions) else {
            return Ok(Err(RunReason::NoAgentRunning));
        };
        match self.agent_blocker(session, false) {
            Some(Reason::AgentNotReady) => return Ok(Err(RunReason::AgentNotReady)),
            Some(_) => return Ok(Err(RunReason::AgentWorking)),
            // A person resumed the run before it, or another item is first.
            None if !s.over() || !free(session.id.as_str()) => {
                return Ok(Err(RunReason::AgentWorking));
            }
            None => {}
        }
        let sender = self
            .open_list()
            .and_then(|list| native_authority(list, &s.record.sender))
            .map(|a| Sender::Remote(Box::new(a)));
        let Some(sender) = sender else {
            return Ok(Err(RunReason::HostNotReady));
        };
        let Ok(admission) = self.admission(&sender) else {
            return Ok(Err(RunReason::HostNotReady));
        };
        let host = self.work_host();
        let aim = Aim::Session {
            session_id: session.id.to_string(),
            process_gen: session.process_gen.clone(),
        };
        let task = hw::WorkTask {
            task_id: uuid::Uuid::new_v4().to_string(),
            workflow_id: uuid::Uuid::new_v4().to_string(),
            target: Target::new(host.clone(), aim)
                .map_err(|part| anyhow::anyhow!("a run's target ({part})"))?,
            expires_at: now.saturating_add(s.record.run_ms),
            prompt: s.record.text.clone(),
            context: vec![],
            attachments: vec![],
            mark: None,
        };
        let digest = hw::digest(&serde_json::to_vec(&(&host, &task))?);
        let mut r = self.new_work_record(&sender, admission, digest, &task);
        r.run_of = Some(RunOf {
            schedule_id: s.record.id.clone(),
            run_ms: s.record.run_ms,
        });
        // A session that is live and free is held back here only while the host
        // hasn't read its repo.
        let ready = self.delegated_session_blocker(&r, cx).is_none()
            && now_d.is_some()
            && may_start(&self.start_view(), &StartTask::of(&r), now_d).is_ok()
            && self.admit_new_task(&r, &sender, cx.sessions, now).is_ok()
            && store.work_room()?;
        Ok(ready.then_some(r).ok_or(RunReason::HostNotReady))
    }

    /// `s` as it is told (§16.6).
    fn schedule_told(
        &self,
        s: &Scheduled,
        now: u64,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> anyhow::Result<Schedule> {
        let r = &s.record;
        Schedule::new(ScheduleFields {
            schedule_id: r.id.clone(),
            rev: r.rev,
            sender: r.sender.clone(),
            agent: ScheduleAgent {
                provider: r.provider.clone(),
                cwd_label: r.cwd_label.clone(),
                session: agent_of(r, sessions).map(live_session),
            },
            text: excerpt(&r.text).to_owned(),
            every_ms: r.every_ms,
            length_ms: r.length_ms,
            run_ms: r.run_ms,
            starts_at: r.starts_at,
            ends_at: r.ends_at,
            state: r.state(),
            asks_renewal: r.asks_renewal(now),
            may_renew: r.may_renew(now),
            next_at: r.next_at(),
            waits: r.waits,
            done: r.done,
            failed: r.failed,
            missed: r.missed,
            failures: s.failures(),
            last: s.runs.first().map(|made| made.run.clone()),
            last_missed: r.last_missed,
        })
        .map_err(|part| anyhow::anyhow!("schedule {}: it can't be told ({part})", r.id))
    }

    /// `all` as they are told. One that can't be (damage) is left out, and
    /// runtime.log says so once.
    fn schedules_told(
        &self,
        all: &[Scheduled],
        now: u64,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> Vec<Schedule> {
        let told = |s: &Scheduled| match self.schedule_told(s, now, sessions) {
            Ok(schedule) => Some(schedule),
            Err(e) => {
                let mut said = self.work.schedules_untold.borrow_mut();
                if said.insert(s.record.id.clone()) {
                    eprintln!("atem runtime: {e}");
                }
                None
            }
        };
        all.iter().filter_map(told).collect()
    }

    /// What `f` answers `a` of the schedules as they are now: `a` is a member
    /// device holding `control` at the committed head, whose `device_id` `f`
    /// gets with the time.
    fn schedule_asked<T>(
        &mut self,
        a: &Sender,
        f: impl FnOnce(
            &Self,
            &Store,
            &mut Vec<Scheduled>,
            &str,
            u64,
        ) -> anyhow::Result<Result<T, &'static str>>,
    ) -> Result<T, HostWorkError> {
        let device = match a.remote().map(|a| &a.principal) {
            Some(Principal::Native { device_id }) if self.holds(a, authority::owner) => device_id,
            _ => return Err("forbidden".into()),
        };
        let now = host_now().wall_ms;
        let answer = self
            .with_schedules(|host, store, all| {
                host.settle_schedules(store, all, now)?;
                f(host, store, all, device, now)
            })
            .map_err(store_busy("schedule"))?;
        Ok(answer?)
    }

    /// `schedule_list` on `attachment`: every schedule, in the order they were
    /// made. Each later change follows there.
    pub(super) fn schedule_list(
        &mut self,
        attachment: &str,
        a: &Sender,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> Result<ResultBody, HostWorkError> {
        let schedules = self.schedule_asked(a, |host, _, all, _, now| {
            Ok(Ok(host.schedules_told(all, now, sessions)))
        })?;
        self.work
            .schedule_followers
            .insert(attachment.to_owned(), schedules.clone());
        Ok(ResultBody::Schedules { schedules })
    }

    /// `schedule_get`: with its whole text and its last runs.
    pub(super) fn schedule_get(
        &mut self,
        a: &Sender,
        schedule_id: &str,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> Result<ResultBody, HostWorkError> {
        let answer = self.schedule_asked(a, |host, _, all, _, now| {
            let Some(s) = all.iter().find(|s| s.record.id == schedule_id) else {
                return Ok(Err("forbidden"));
            };
            let runs = s.runs.iter().map(|made| made.run.clone()).collect();
            let told = host.schedule_told(s, now, sessions)?;
            ScheduleAnswer::whole(told, &s.record.text, runs)
                .map(Ok)
                .map_err(|part| anyhow::anyhow!("schedule {schedule_id} ({part})"))
        })?;
        Ok(ResultBody::Schedule(Box::new(answer)))
    }

    /// `schedule_put`: a new schedule for the live session it names, or a
    /// change of the one at `rev`.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn schedule_put(
        &mut self,
        a: &Sender,
        schedule_id: &str,
        request_id: &str,
        rev: u64,
        (text, run_ms): (&str, u64),
        timing: Option<&Timing>,
        session: Option<&LiveSession>,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> Result<ResultBody, HostWorkError> {
        let answer = self.schedule_asked(a, |host, store, all, by, now| {
            let change = match Change::of(all, schedule_id, request_id, rev) {
                Ok(change) => change,
                Err(code) => return Ok(Err(code)),
            };
            let starts = match timing.map(|timing| (timing, timing.start(now))) {
                None => None,
                Some((timing, Some(at))) => Some((*timing, at)),
                // One sent again was in time when it was accepted.
                Some(_) if matches!(change, Change::Again(_)) => None,
                Some(_) => return Ok(Err("invalid_request")),
            };
            let at = match change {
                Change::Again(at) => at,
                Change::Of(at) => {
                    let record = &mut all[at].record;
                    if record.ended.is_some() {
                        return Ok(Err("invalid_request"));
                    }
                    record.change(by, text, run_ms, starts);
                    record.request_id = request_id.to_owned();
                    store.save_schedule(record)?;
                    log_change(schedule_id, "changed", &format!("by {by}"));
                    at
                }
                Change::New => {
                    let agent = session.and_then(|named| {
                        let there = sessions.get(&SessionId::parse(&named.session_id)?)?;
                        (there.is_live() && there.process_gen == named.process_gen).then_some(there)
                    });
                    let (Some((timing, starts_at)), Some(agent)) = (starts, agent) else {
                        return Ok(Err("invalid_request"));
                    };
                    let Some(cwd) = agent.cwd.to_str() else {
                        return Ok(Err("invalid_request"));
                    };
                    let mut record = ScheduleRecord {
                        id: schedule_id.to_owned(),
                        rev: 1,
                        request_id: request_id.to_owned(),
                        sender: by.to_owned(),
                        session_id: agent.id.to_string(),
                        process_gen: agent.process_gen.clone(),
                        provider: agent.provider.clone(),
                        cwd: cwd.to_owned(),
                        cwd_label: cut(&agent.cwd_label(), MAX_CWD_LABEL_BYTES).to_owned(),
                        text: text.to_owned(),
                        every_ms: 0,
                        length_ms: 0,
                        run_ms,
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
                    record.start(&timing, starts_at);
                    if !add_schedule(store, all, record)? {
                        return Ok(Err("busy"));
                    }
                    log_change(schedule_id, "made", &format!("by {by}"));
                    all.len() - 1
                }
            };
            host.schedule_told(&all[at], now, sessions).map(Ok)
        })?;
        Ok(ResultBody::Schedule(Box::new(ScheduleAnswer::new(answer))))
    }

    /// `schedule_act` on the schedule at `rev`.
    pub(super) fn schedule_act(
        &mut self,
        a: &Sender,
        schedule_id: &str,
        request_id: &str,
        rev: u64,
        act: ScheduleAct,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> Result<ResultBody, HostWorkError> {
        let answer = self.schedule_asked(a, |host, store, all, by, now| {
            let at = match Change::of(all, schedule_id, request_id, rev) {
                Ok(Change::Again(at)) => at,
                Ok(Change::Of(at)) => {
                    let record = &mut all[at].record;
                    if !record.act(act, by, now) {
                        return Ok(Err("invalid_request"));
                    }
                    record.request_id = request_id.to_owned();
                    store.save_schedule(record)?;
                    let what = match act {
                        ScheduleAct::Pause => "paused",
                        ScheduleAct::Resume => "resumed",
                        ScheduleAct::Renew => "renewed",
                        ScheduleAct::LetEnd => "let end",
                        ScheduleAct::End => "ended",
                    };
                    log_change(schedule_id, what, &format!("by {by}"));
                    at
                }
                Ok(Change::New) => return Ok(Err("forbidden")),
                Err(code) => return Ok(Err(code)),
            };
            host.schedule_told(&all[at], now, sessions).map(Ok)
        })?;
        Ok(ResultBody::Schedule(Box::new(ScheduleAnswer::new(answer))))
    }

    /// What changed of the schedules since each channel that follows them was
    /// last told: each of those once, as it is now. A channel whose device no
    /// longer holds `control` is told nothing more until it asks again; while
    /// nobody's authority can be told (the device list doesn't serve) the
    /// changes wait.
    pub(super) fn tell_schedules(&mut self, sessions: &BTreeMap<SessionId, BrokerSession>) {
        if self.work.schedule_followers.is_empty() {
            return;
        }
        let open: HashSet<String> = self.work_attachments().into_iter().collect();
        self.work
            .schedule_followers
            .retain(|at, _| open.contains(at));
        // None after an error: the next pass reads them.
        let Some(all) = &self.work.schedules else {
            return;
        };
        let all = self.schedules_told(all, host_now().wall_ms, sessions);
        let attachments: Vec<String> = self.work.schedule_followers.keys().cloned().collect();
        for attachment in attachments {
            let Some(a) = self.work_authority(&attachment) else {
                continue;
            };
            if !self.holds(&a, authority::owner) {
                self.work.schedule_followers.remove(&attachment);
                continue;
            }
            let told = (self.work.schedule_followers).insert(attachment.clone(), all.clone());
            let told = told.unwrap_or_default();
            for schedule in all.iter().filter(|s| !told.contains(s)) {
                self.send_schedule(&attachment, schedule.clone());
            }
        }
    }

    fn send_schedule(&mut self, attachment: &str, schedule: Schedule) {
        #[cfg(test)]
        self.work
            .schedules_sent
            .push((attachment.to_owned(), schedule.clone()));
        let now = self.clock.now();
        self.r9.schedule_changed(attachment, schedule, now);
    }

    /// The schedules that ended 30 days before `now` go (§16.7).
    pub(super) fn drop_ended_schedules(&mut self, now: u64) -> anyhow::Result<()> {
        self.with_schedules(|_, store, all| {
            let gone = |s: &Scheduled| {
                let ended = s.record.ended.as_ref();
                ended.is_some_and(|(at, _)| now >= at.saturating_add(ENDED_MS))
            };
            if all.iter().any(gone) {
                let tx = store.immediate()?;
                for s in all.iter().filter(|s| gone(s)) {
                    store.drop_schedule(&s.record.id)?;
                }
                tx.commit()?;
                all.retain(|s| !gone(s));
            }
            Ok(())
        })
    }

    /// `atem schedule list`, for the owner's terminal: every schedule as the
    /// last pass left it.
    pub fn schedules_here(
        &mut self,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> anyhow::Result<Vec<Schedule>> {
        self.work_config();
        if !self.work_store_ready(&self.work_host()) {
            anyhow::bail!("the store of this host's schedules is unavailable");
        }
        let now = host_now().wall_ms;
        self.with_schedules(|host, _, all| Ok(host.schedules_told(all, now, sessions)))
    }
}

/// The runtime.log line of a change of schedule `id`.
fn log_change(id: &str, what: &str, why: &str) {
    eprintln!("atem runtime: schedule {id}: {what}, {why}");
}

/// `record` is the newest of `all`; with 20 there it takes the place of the
/// one that ended first. Whether there was room.
fn add_schedule(
    store: &Store,
    all: &mut Vec<Scheduled>,
    record: ScheduleRecord,
) -> anyhow::Result<bool> {
    let tx = store.immediate()?;
    if all.len() >= MAX_SCHEDULES {
        let ended = all.iter().enumerate();
        let first = ended
            .filter_map(|(at, s)| Some((s.record.ended.as_ref()?.0, at)))
            .min();
        let Some((_, at)) = first else {
            return Ok(false);
        };
        store.drop_schedule(&all.remove(at).record.id)?;
    }
    store.save_schedule(&record)?;
    tx.commit()?;
    let runs = vec![];
    all.push(Scheduled { record, runs });
    Ok(true)
}
