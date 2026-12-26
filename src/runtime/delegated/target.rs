//! (`impl HostBridge`) The agents an item's target leads to on this host
//! (designs/messages-and-tasks.md §3): the live sessions that belong to the
//! address's project, narrowed by its repo and session parts, or the one
//! session it names, never the session that sent it. With none the item
//! waits, `no agent running`, until its expiry. A task runs on exactly one:
//! recorded once and kept; with several it ends, `several agents match:
//! <session ids>`. A message goes to each, at most [`MAX_AGENTS`], fixed the
//! first time there is one.
use super::*;
use crate::runtime::delegated::send_plan::names_repo;
use crate::runtime::delegated::start::may_start;
use atem_client::session::items::{Aim, MAX_AGENTS, Reason};

/// What looking for a task's agent found.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Placed {
    /// It has one: a session named directly, or one found before.
    Already,
    /// Found now, and recorded in the task: to be stored.
    Now,
    None,
    /// Several, with the reason.
    Several(Reason),
}

impl HostBridge {
    /// The agents `r`'s target leads to now.
    fn agents_at(
        &self,
        r: &WorkRecord,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> Vec<wire::Target> {
        let host = self.work_host();
        sessions
            .values()
            .filter(|s| {
                let sid = s.id.as_str();
                s.is_live()
                    && r.from_session.as_deref() != Some(sid)
                    && match r.task.target.aim() {
                        Aim::Session {
                            session_id,
                            process_gen,
                        } => session_id == sid && *process_gen == s.process_gen,
                        Aim::Project {
                            project_id,
                            repo,
                            session,
                        } => {
                            session.as_deref().is_none_or(|part| part == sid)
                                && repo.as_deref().is_none_or(|part| {
                                    self.repos
                                        .key_of(sid)
                                        .is_some_and(|key| names_repo(part, key))
                                })
                                && self.project_of(sid).as_deref() == Some(project_id)
                        }
                    }
            })
            .map(|s| wire::Target {
                account_id: host.account_id.clone(),
                atem_device_id: host.atem_device_id.clone(),
                host_trust_gen: host.host_trust_gen,
                session_id: s.id.to_string(),
                process_gen: s.process_gen.clone(),
            })
            .collect()
    }

    /// The task `r`'s agent, looked for when its address has none yet.
    pub(super) fn place(
        &self,
        r: &mut WorkRecord,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> Placed {
        if r.agent.is_some() {
            return Placed::Already;
        }
        let mut found = self.agents_at(r, sessions);
        match found.len() {
            0 => Placed::None,
            1 => {
                self.record_agent(r, found.remove(0));
                Placed::Now
            }
            _ => {
                let ids: Vec<String> = found.into_iter().map(|t| t.session_id).collect();
                Placed::Several(
                    Reason::several_agents_match(&ids).expect("two session ids or more"),
                )
            }
        }
    }

    /// The message `r` in a scheduling pass, ahead of the tasks: its expiry,
    /// what ends it, and its agents, looked for until it has any. Each then
    /// gets it as its own row does (`message_agents`).
    pub(super) fn schedule_message(
        &mut self,
        r: &mut WorkRecord,
        now_d: Option<u64>,
        cx: &Cx,
    ) -> anyhow::Result<()> {
        if r.ending.is_none() && now_d.is_some_and(|d| d >= r.task.expires_at) {
            self.stop_task(r, Reason::Expired)?;
        }
        let store = self.work.store.as_ref().unwrap();
        if r.state.finished() || r.ending.is_some() || !store.agents_of(r.item_id())?.is_empty() {
            return Ok(());
        }
        let checked = match now_d {
            Some(d) => may_start(&self.start_view(), &StartTask::of(r), Some(d)),
            None => Err(Reason::HostNotReady),
        };
        if let Err(reason) = &checked
            && delegated_dispatch::ends(reason)
        {
            return self.give(r, reason.clone());
        }
        let found = self.agents_at(r, cx.sessions);
        if found.is_empty() {
            let none = Reason::NoAgentRunning;
            let reason = match checked {
                Ok(()) => none,
                Err(reason) => delegated_dispatch::before_the_host(reason, Some(none)),
            };
            return self.give(r, reason);
        }
        if found.len() > MAX_AGENTS {
            return self.give(r, Reason::NotAccepted);
        }
        let agents: Vec<WorkRecord> = found
            .into_iter()
            .map(|agent| {
                let mut row = r.for_agent();
                self.record_agent(&mut row, agent);
                row
            })
            .collect();
        store.set_agents(&agents)
    }

    /// The status of each message as this pass left its agents
    /// (`Store::follow_agents`).
    pub(super) fn follow_messages(
        &self,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> anyhow::Result<()> {
        let store = self.work.store.as_ref().unwrap();
        for mut r in store.waiting_messages()? {
            let agents = store.agents_of(r.item_id())?;
            if agents.is_empty() {
                continue;
            }
            store.follow_agents(&mut r, agents, |agent| {
                !SessionId::parse(agent.session_id())
                    .and_then(|sid| sessions.get(&sid))
                    .is_some_and(|s| s.process_gen == agent.process_gen() && s.may_still_run())
            })?;
        }
        Ok(())
    }

    /// `r` runs on `agent`: its workspace's repo key and the project its
    /// launch named are recorded with it, and, sent to that session itself,
    /// the project it belongs to now.
    pub(super) fn record_agent(&self, r: &mut WorkRecord, agent: wire::Target) {
        r.project = self.session_task_project(&agent.session_id);
        r.named = self.repos.named_of(&agent.session_id).map(str::to_string);
        if r.project_id.is_none() {
            r.project_id = self.project_of(&agent.session_id);
        }
        r.agent = Some(agent);
    }
}
