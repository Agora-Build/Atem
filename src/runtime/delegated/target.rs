//! (`impl HostBridge`) The agent a task's address leads to on this host
//! (designs/messages-and-tasks.md §3): the one live session that belongs to
//! the address's project, narrowed by its repo and session parts, never the
//! session that sent it. With none the task waits, `no agent running`, until
//! its expiry; with several it ends, `several agents match: <session ids>`;
//! with one it runs there, recorded once and kept.
use super::*;
use crate::runtime::delegated::send_plan::names_repo;
use atem_client::session::items::{Aim, Reason};

/// `atem_client::session::items::Reason::NoAgentRunning`'s text.
pub(super) const NO_AGENT_RUNNING: &str = "no agent running";

/// What looking for a task's agent found.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Placed {
    /// It has one: a session named directly, or one found before.
    Already,
    /// Found now, and recorded in the task: to be stored.
    Now,
    None,
    /// Several, with the reason.
    Several(String),
}

impl HostBridge {
    /// `r`'s agent, looked for when its address has none yet.
    pub(super) fn place(
        &self,
        r: &mut WorkRecord,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> Placed {
        let Aim::Project {
            project_id,
            repo,
            session,
        } = r.task.target.aim()
        else {
            return Placed::Already;
        };
        if r.agent.is_some() {
            return Placed::Already;
        }
        let found: Vec<&BrokerSession> = sessions
            .values()
            .filter(|s| {
                let sid = s.id.as_str();
                s.is_live()
                    && r.from_session.as_deref() != Some(sid)
                    && session.as_deref().is_none_or(|part| part == sid)
                    && repo.as_deref().is_none_or(|part| {
                        self.repos
                            .key_of(sid)
                            .is_some_and(|key| names_repo(part, key))
                    })
                    && self.project_of(sid).as_deref() == Some(project_id)
            })
            .collect();
        match found.as_slice() {
            [] => Placed::None,
            [one] => {
                let host = self.work_host();
                let agent = wire::Target {
                    account_id: host.account_id,
                    atem_device_id: host.atem_device_id,
                    host_trust_gen: host.host_trust_gen,
                    session_id: one.id.to_string(),
                    process_gen: one.process_gen.clone(),
                };
                self.record_agent(r, agent);
                Placed::Now
            }
            several => {
                let ids: Vec<String> = several.iter().map(|s| s.id.to_string()).collect();
                let reason = Reason::several_agents_match(&ids).expect("two session ids or more");
                Placed::Several(reason.as_text())
            }
        }
    }

    /// `r` runs on `agent`: its workspace's repo key and the project its
    /// launch named are recorded with it.
    pub(super) fn record_agent(&self, r: &mut WorkRecord, agent: wire::Target) {
        r.project = self.session_task_project(&agent.session_id);
        r.named = self.repos.named_of(&agent.session_id).map(str::to_string);
        r.agent = Some(agent);
    }
}
