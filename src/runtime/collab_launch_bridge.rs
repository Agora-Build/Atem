//! Local launch-on-message reserves identities before invoking the worker launcher.
use super::*;
use crate::runtime::{
    collab::{self, Candidate, ResolvedTask, SendWorkspace},
    host_work::{Route, RouteLaunch},
};
use anyhow::{Result, anyhow, bail};
use atem_client::session::{
    messages::{Destination, Message},
    select::{MAX_AGENTS, Selector},
};
use rusqlite::{OptionalExtension, Transaction, params};

/// A send's `--launch` and the workspace it names (`collab_accept`): a
/// route launching on message starts an agent only when `launch`, in
/// `workspace` or the route's own; one whose agent already runs (or whose
/// launch is under way) takes the send there, whatever `workspace` names.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct LaunchAsk<'a> {
    pub(super) launch: bool,
    pub(super) workspace: Option<&'a SendWorkspace>,
}

pub(super) struct LocalLaunch {
    record: LaunchRecord,
    route: Route,
    /// Where it runs: the send's `--workspace` or `--path`, else the
    /// route's one `paths` entry (designs/agent-workspaces.md §6).
    workspace: ResolvedWorkspace,
}
pub(super) struct Resolution {
    pub(super) tasks: Vec<ResolvedTask>,
    launches: Vec<LocalLaunch>,
}

impl HostBridge {
    /// `message`'s selectors resolved once, against the live sessions and
    /// the launches under way; with `ask.launch` (the send's `--launch`), a
    /// session started on each route a selector names that launches on
    /// message and has no agent (none running, none under way), in
    /// `ask.workspace` (the send's) or the route's own
    /// (`local_launch_workspace`: none of them refuses the send, a project
    /// still being read makes it wait, `LaunchWorkspaceError`). A route
    /// whose agent already runs takes the send there, wherever it runs:
    /// the workspace a send names is used only for a launch. A workspace
    /// record may be written here for a launch that no task then takes
    /// (bookkeeping only).
    pub(super) fn collab_resolve(
        &mut self,
        atem_id: &str,
        message: &Message,
        ask: LaunchAsk<'_>,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> Result<Resolution> {
        let LaunchAsk { launch, workspace } = ask;
        let Destination::Select {
            selectors, budget, ..
        } = &message.recipients[0].destination
        else {
            bail!("invalid local destination");
        };
        let selectors: Vec<Selector> = selectors
            .iter()
            .map(|s| s.parse().map_err(|e| anyhow!("{e}")))
            .collect::<Result<_>>()?;
        let mut candidates = self.collab_candidates(sessions);
        let mut pending_ids = HashMap::new();
        let mut profiles = HashSet::new();
        for (id, pending) in &self.work.pending {
            let Some(route) = pending.local_route.as_ref() else {
                continue;
            };
            let Some(record) = self.work.store.as_ref().unwrap().launch(id)? else {
                continue;
            };
            if !pending.permit.load(Ordering::SeqCst)
                || self.work.config.route(&route.id) != Some(route)
            {
                continue;
            }
            candidates.push(self.launch_candidate(route, &record, message.created_at));
            profiles.insert(pending.profile.id.clone());
            pending_ids.insert(record.status.session_id.clone(), id.clone());
        }
        // A session this runtime started for a route stays that route's
        // candidate until its launch project is known (its worker's record
        // is read when the runtime adds the session, else at a later pass):
        // a message in that window must not start a second one.
        let store = self.work.store.as_ref().unwrap();
        for session in sessions
            .values()
            .filter(|s| s.is_live() && self.projects.project_of(s.id.as_str()).is_none())
        {
            let Some(reserved) = collab::launched_by(store, session.id.as_str())? else {
                continue;
            };
            let Some(launch_id) = reserved.launch_request_id.clone() else {
                continue;
            };
            let Some(route) = self.work.config.route(&reserved.route_id).filter(|route| {
                route.revision == reserved.route_revision
                    && route.principals.iter().any(|p| p == "local")
            }) else {
                continue;
            };
            let Some(profile) = self.work.config.profile(&route.profile_id) else {
                continue;
            };
            if session.process_gen != reserved.process_gen
                || session.provider != profile.provider
                || !store
                    .launch(&launch_id)?
                    .is_some_and(|l| l.status.state == LaunchState::Started)
            {
                continue;
            }
            let labels = self
                .work
                .config
                .instance
                .labels
                .iter()
                .chain(&route.labels)
                .chain(session.self_tags())
                .filter_map(|s| s.parse().ok())
                .collect();
            candidates.push(Candidate {
                route_id: route.id.clone(),
                route_revision: route.revision,
                session_id: session.id.to_string(),
                process_gen: session.process_gen.clone(),
                started_ms: session.created_at_ms,
                labels,
            });
            profiles.insert(profile.id.clone());
            pending_ids.insert(session.id.to_string(), launch_id);
        }
        let mut launches = Vec::new();
        let mut routes: Vec<Route> = self.work.config.routes.clone();
        routes.sort_by(|a, b| a.id.cmp(&b.id));
        for route in &routes {
            // Only a send that asked for it starts a session, and only on a
            // route one of its `atem:<atem_id>/<route_id>` selectors names
            // (spec section 5): never one that a label or the bare instance
            // matches. The route's own `launch` setting says it may.
            let named = selectors.iter().any(|s| {
                matches!(s, Selector::Instance { atem_id: id, route_id: Some(r) }
                    if id == atem_id && *r == route.id)
            });
            if !launch
                || !named
                || route.launch != RouteLaunch::OnMessage
                || !route.principals.iter().any(|p| p == "local")
                || candidates.iter().any(|c| c.route_id == route.id)
            {
                continue;
            }
            let profile = self
                .work
                .config
                .profile(&route.profile_id)
                .cloned()
                .ok_or_else(|| anyhow!("missing profile"))?;
            if !profiles.insert(profile.id.clone()) {
                continue;
            }
            // Where it runs (designs/agent-workspaces.md §6): a send that
            // names none, on a route without one `paths` entry, is refused.
            let workspace = self.local_launch_workspace(workspace, route)?;
            let record = LaunchRecord {
                principal: "local".into(),
                profile_id: profile.id.clone(),
                profile_revision: profile.revision,
                expires_at: message.expires_at,
                digest: hw::digest(&serde_json::to_vec(&(
                    &message.message_id,
                    &route.id,
                    route.revision,
                ))?),
                status: LaunchStatus {
                    request_id: uuid::Uuid::new_v4().to_string(),
                    session_id: SessionId::new().to_string(),
                    process_gen: uuid::Uuid::new_v4().to_string(),
                    state: LaunchState::Starting,
                    detail: None,
                },
                workspace: Some(workspace.launched()),
                report: Some({
                    let (mode, model) = profile.launch_defaults();
                    crate::runtime::host_work::LaunchAuth::pending(mode, model)
                }),
            };
            candidates.push(self.launch_candidate(route, &record, message.created_at));
            pending_ids.insert(
                record.status.session_id.clone(),
                record.status.request_id.clone(),
            );
            launches.push(LocalLaunch {
                record,
                route: route.clone(),
                workspace,
            });
        }
        let mut tasks = collab::resolve(
            atem_id,
            &candidates,
            &selectors,
            (*budget).min(MAX_AGENTS),
            message.from_session.as_deref().unwrap(),
            &message.message_id,
            &message.recipients[0].recipient_id,
        );
        for task in &mut tasks {
            task.launch_request_id = pending_ids.get(&task.session_id).cloned();
        }
        launches.retain(|l| {
            tasks.iter().any(|t| {
                t.launch_request_id.as_deref() == Some(l.record.status.request_id.as_str())
            })
        });
        Ok(Resolution { tasks, launches })
    }

    pub(super) fn launch_candidate(
        &self,
        route: &Route,
        record: &LaunchRecord,
        now: u64,
    ) -> Candidate {
        Candidate {
            route_id: route.id.clone(),
            route_revision: route.revision,
            session_id: record.status.session_id.clone(),
            process_gen: record.status.process_gen.clone(),
            started_ms: now,
            labels: self
                .work
                .config
                .instance
                .labels
                .iter()
                .chain(&route.labels)
                .filter_map(|s| s.parse().ok())
                .collect(),
        }
    }

    pub(super) fn collab_reserve_launches(
        &self,
        tx: &Transaction<'_>,
        plan: &Resolution,
    ) -> Result<()> {
        let count = crate::runtime::host_work::open_records(tx, "launches")?;
        if count + plan.launches.len() > crate::runtime::host_work::MAX_RECORDS {
            bail!("launch receipt capacity reached");
        }
        for launch in &plan.launches {
            tx.execute(
                "INSERT INTO launches(id,record) VALUES(?1,?2)",
                params![
                    launch.record.status.request_id,
                    serde_json::to_string(&launch.record)?
                ],
            )?;
        }
        Ok(())
    }

    pub(super) fn collab_start_launches(&mut self, plan: Resolution, expires_at: u64) {
        for launch in plan.launches {
            let (route, workspace) = (launch.route, launch.workspace);
            let profile = self.work.config.profile(&route.profile_id).unwrap().clone();
            let permit = Arc::new(AtomicBool::new(true));
            let (flag, approved, approved_route, at, dir) = (
                permit.clone(),
                profile.clone(),
                route.clone(),
                workspace.clone(),
                self.work.dir.clone(),
            );
            // At the spawn boundary, as a remote launch's: a file that
            // doesn't load (it may be the edit that removes the route),
            // hosting switched off, a changed approval or a workspace that
            // no longer resolves as it did fences the launch
            // (`take_remote_launches` holds the ones not handed out while
            // the file doesn't load).
            let guard = Arc::new(move || {
                flag.load(Ordering::SeqCst)
                    && host_now().wall_ms < expires_at
                    && crate::runtime::workspace_launch::still_approved(
                        &dir,
                        &approved,
                        Some(&approved_route),
                        &at,
                    )
            });
            let status = launch.record.status;
            self.work.pending.insert(
                status.request_id.clone(),
                PendingLaunch {
                    attachment: self.local_attachment().into(),
                    principal: "local".into(),
                    control_gen: self.host.control_gen("local"),
                    profile: profile.clone(),
                    workspace: workspace.clone(),
                    expires_at,
                    permit,
                    local_route: Some(route),
                    // `local` is v1: no check at the spawn boundary. A
                    // remote sender's launch on message would need one
                    // (design I.4.3, "Launches", "As built in step 4").
                    delegated: None,
                    signing_in: false,
                },
            );
            let (auth, model) = profile.launch_defaults();
            self.work.launches.push_back(RemoteLaunch {
                request_id: status.request_id,
                profile,
                workspace,
                session_id: status.session_id,
                process_gen: status.process_gen,
                guard,
                // See `delegated` above (design I.4.3 "As built").
                check: None,
                auth,
                model,
                after_sign_in: false,
                private: self.sign_in_root(),
                managed: self.managed_settings(),
                creds: self.cred_resolver(),
            });
        }
    }

    /// The project of the task `plan` resolved to `r`'s session: its
    /// launch's workspace's (reserved by `plan`, under way, or started with
    /// its session's project not read yet), else the session's own launch
    /// project ("" when it has none, or when its record isn't read yet: no
    /// route matches it then).
    pub(super) fn resolved_project(&self, plan: &Resolution, r: &ResolvedTask) -> Result<String> {
        if let Some(id) = &r.launch_request_id {
            if let Some(launch) = plan
                .launches
                .iter()
                .find(|l| &l.record.status.request_id == id)
            {
                return Ok(launch.workspace.project.clone().unwrap_or_default());
            }
            if let Some(pending) = self.work.pending.get(id) {
                return Ok(pending.workspace.project.clone().unwrap_or_default());
            }
            if let Some(workspace) = self
                .work
                .store
                .as_ref()
                .unwrap()
                .launch(id)?
                .and_then(|l| l.workspace)
            {
                return Ok(workspace.project.unwrap_or_default());
            }
        }
        Ok(self.session_task_project(&r.session_id))
    }

    pub(super) fn collab_wait_for_launch(&self, task: &mut WorkRecord) -> Result<bool> {
        let store = self.work.store.as_ref().unwrap();
        let id: Option<String> = store
            .db
            .query_row(
                "SELECT launch_request_id FROM resolutions WHERE task_id=?1",
                [&task.task.task_id],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        let Some(id) = id else {
            return Ok(false);
        };
        let record = store
            .launch(&id)?
            .ok_or_else(|| anyhow!("missing reserved launch"))?;
        let (state, detail) = match record.status.state {
            LaunchState::Started => return Ok(false),
            LaunchState::Starting => (WorkState::Blocked, "launching the approved route".into()),
            // The runtime refused to start it (the live-session limit, a
            // restart): that, not the route's directory or environment.
            LaunchState::Failed => (
                WorkState::Failed,
                match self.work.refused.get(&id) {
                    Some(why) => format!("approved route launch not started: {why}"),
                    None => {
                        "approved route launch failed; check its workspace and environment".into()
                    }
                },
            ),
            LaunchState::OutcomeUnknown => (
                WorkState::OutcomeUnknown,
                "launch outcome unknown; the reserved launch will not be repeated".into(),
            ),
        };
        if task.status.state != state || task.status.detail != detail {
            task.status.state = state;
            task.status.detail = detail;
            store.save_work(task)?;
        }
        Ok(true)
    }
}
