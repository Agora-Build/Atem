//! Created workspaces' lifecycle in the host-work bridge
//! (designs/agent-workspaces.md §3, "Lifecycle"; §4, `workspace_delete`):
//! explicit deletes, the daily expiry and `atem status`'s `Workspaces:`
//! counts. The checks and the removals are `workspaces::lifecycle`'s, run
//! off the pass as jobs (its `Lifecycle`); the pass answers, holds what
//! they work on, and starts them.
//!
//! - `workspace_delete` is in the `view` op: any admitted caller may ask.
//!   Refused in this order: a caller scoped to `projects` whose scope
//!   doesn't hold the workspace's project, read from its directory now
//!   (ruling R10: never a guessed key), as for a missing workspace; a
//!   workspace Atem didn't create by its record, content and identity (the
//!   record's kind and state here; in the job its identity, its project
//!   read again for a scoped caller, then its content); a session in it or
//!   under it (the sessions and launches under way when it was asked),
//!   even with `discard: true`; a Git workspace the clone's worktree
//!   registry doesn't list at its place (read under the clone's hold, so
//!   after the sessions: `forbidden`); work it holds, without `discard:
//!   true` (`busy` with its counts), or a listing cut at its bound (`busy`,
//!   whatever `discard` says). No delete runs before the last run's workspaces are
//!   settled (`busy`: the start's sweep never meets this run's tombstone).
//!   The first ask starts the job and is `busy`, "the
//!   workspace is being checked and deleted"; a retry gets its answer, kept
//!   10 seconds after it was first given. Idempotent by `request_id`: a
//!   delete that removed its workspace is recorded with it, and the same
//!   request again is `workspace_deleted`; the same id with another
//!   workspace, `discard` or sender is `request_id_reused`.
//! - A workspace a delete or the expiry holds takes no launch (`busy`,
//!   "the workspace is being deleted"): a session started meanwhile would
//!   run in a directory being removed. The holds are shared with the
//!   runtime (`Holds`): a local `atem agent launch` and a remote launch's
//!   spawn register in flight on the runtime's task and check the holds
//!   just before the spawn, so either the removal sees the launch among its
//!   sessions or the launch sees the hold. A launch waiting for the
//!   workspace it creates counts as a session in it, and isn't handed on
//!   while it is held.
//! - The daily expiry: five minutes after a start (the last run's settled
//!   first), then once a day, with hosting on, the created Git workspaces
//!   idle for `idle_days` (none with a session in them) are checked off the
//!   pass: removed when safe, else kept with their reason (shown by
//!   `workspace_list`). Bare clones no worktree used for `idle_days` are
//!   pruned with it.
//! - `atem status` reads [`HostBridge::workspaces_status`]: counted from
//!   the records and what the expiry and the lists last read of each
//!   workspace's work (no Git for it), at most every [`STATUS_EVERY`].
use super::workspace_bridge::{
    InScope, PROJECT_UNREAD, READING_PROJECT, RECORDS_UNAVAILABLE, ROOTS_UNAVAILABLE,
    SCOPE_PENDING, busy, forbidden,
};
use super::*;
use crate::runtime::broker::SessionState;
use crate::runtime::protocol::WorkspacesStatus;
use crate::runtime::workspaces::git::Git;
use crate::runtime::workspaces::lifecycle::{
    self, DeletePlan, ExpiryPlan, Holds, LiveSession, NO_SUCH_WORKSPACE, NOT_CREATED, NotStarted,
    PREPARING, Refusal, UNCHECKED,
};
use crate::runtime::workspaces::{Roots, Validity, WorkspaceRow};
use atem_client::session::workspace::{WorkspaceKind, WorkspaceState};

/// A delete being checked and done off the pass: asked again shortly, it
/// answers.
pub(in crate::runtime) const DELETING: &str = "the workspace is being checked and deleted";
/// A workspace a delete or the expiry holds: no launch goes into it.
pub(in crate::runtime) const BEING_DELETED: &str = lifecycle::BEING_DELETED;
/// The most deletes are kept at once (running, or their answers).
const TOO_MANY_DELETES: &str = "too many workspaces are being deleted";
/// No job can start now (too many given up still run).
const TOO_MANY_JOBS: &str = "too many workspace jobs";
/// The last run's workspaces aren't settled yet (`prepare::settle`, its
/// sweep of tombstones included): asked again shortly, it answers.
pub(in crate::runtime) const SETTLING: &str = "the last run's workspaces are being settled";
/// How often the `Workspaces:` counts are read again from the records (and
/// whenever a delete or the expiry changed them).
pub(in crate::runtime) const STATUS_EVERY: Duration = Duration::from_secs(10);

/// A lifecycle refusal as the wire's error.
fn refused(refusal: Refusal) -> HostWorkError {
    match refusal {
        Refusal::Forbidden(detail) => forbidden(detail),
        Refusal::Busy(detail) => HostWorkError {
            code: "busy",
            detail: Some(detail),
        },
    }
}

impl HostBridge {
    /// `workspace_delete` (designs/agent-workspaces.md §4): `a`'s delete
    /// of `workspace_id`, discarding its work with `discard`, as the
    /// module says.
    pub(in crate::runtime) fn workspace_delete(
        &mut self,
        a: &Sender,
        request_id: &str,
        workspace_id: &str,
        discard: bool,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> Result<ResultBody, HostWorkError> {
        let principal = a.name();
        let deleted = || {
            Ok(ResultBody::WorkspaceDeleted {
                request_id: request_id.to_string(),
                workspace_id: workspace_id.to_string(),
            })
        };
        // This request's run: its answer once it ended.
        if let Some(run) = self.work.lifecycle.delete_run(request_id) {
            if run.workspace_id != workspace_id
                || run.discard != discard
                || run.principal != principal
            {
                return Err("request_id_reused".into());
            }
            return match run.answer() {
                None => Err(busy(DELETING)),
                Some(Ok(())) => deleted(),
                Some(Err(refusal)) => Err(refused(refusal)),
            };
        }
        let (done, row) = {
            let db = self.workspace_db().ok_or(busy(RECORDS_UNAVAILABLE))?;
            let store = db.store();
            let done = store
                .delete_request(request_id)
                .map_err(|_| busy(RECORDS_UNAVAILABLE))?;
            let row = store
                .by_id(workspace_id)
                .map_err(|_| busy(RECORDS_UNAVAILABLE))?;
            (done, row)
        };
        // A delete that removed its workspace, recorded with it.
        if let Some(done) = done {
            if done.workspace_id == workspace_id
                && done.discard == discard
                && done.principal == principal
            {
                return deleted();
            }
            return Err("request_id_reused".into());
        }
        let row = row
            .filter(|row| row.state != WorkspaceState::Deleted)
            .ok_or(forbidden(NO_SUCH_WORKSPACE))?;
        let roots = self.work_roots().map_err(|_| busy(ROOTS_UNAVAILABLE))?;
        // 1. A scoped caller's projects, by its directory's project now
        // (read again by the job).
        let project = match projects_scoped(a) {
            true => Some(self.delete_in_scope(a, &roots, &row)?),
            false => None,
        };
        // 2. The record's part of a created workspace (its content's and
        // identity's in the job).
        if row.kind != WorkspaceKind::Created || row.path.is_empty() {
            return Err(forbidden(NOT_CREATED));
        }
        match row.state {
            WorkspaceState::Preparing => return Err(busy(PREPARING)),
            WorkspaceState::Failed => return Err(forbidden(NOT_CREATED)),
            WorkspaceState::Ready | WorkspaceState::Deleted => {}
        }
        if self.work.lifecycle.held(&row.id) {
            return Err(busy(BEING_DELETED));
        }
        // Not before the last run's are settled: its sweep never meets a
        // tombstone of this run's.
        if !self.work.preparing.settled() {
            return Err(busy(SETTLING));
        }
        let dir = roots
            .dir_of(&row.root, &row.path)
            .ok_or(forbidden(NOT_CREATED))?;
        if !self.work.lifecycle.room() {
            return Err(busy(TOO_MANY_DELETES));
        }
        // 3, 4 and the removal: off the pass, the workspace held from now
        // (no launch goes in), its sessions those now with the launches in
        // flight (the holds give them with the hold).
        self.work
            .lifecycle
            .holds()
            .set_live(self.live_sessions(sessions));
        let plan = DeletePlan {
            state: self.workspace_state(),
            roots,
            git: Git::default(),
            row,
            discard,
            request_id: request_id.to_string(),
            principal,
            project,
            sessions: Vec::new(),
            now: host_now().wall_ms,
            abandoned: Default::default(),
        };
        match self.work.lifecycle.start_delete(plan, dir) {
            Ok(()) => Err(busy(DELETING)),
            Err(NotStarted::Held) => Err(busy(BEING_DELETED)),
            Err(NotStarted::NoRoom) => Err(busy(TOO_MANY_JOBS)),
        }
    }

    /// Whether a caller scoped to `projects` may delete `row`: its scope
    /// holds the project read from its directory now (off the pass, as a
    /// launch's: `busy` while it's read; one that couldn't be read is
    /// never guessed, `busy`), else `forbidden` as for a missing
    /// workspace. The project compared (the job reads it again).
    fn delete_in_scope(
        &mut self,
        a: &Sender,
        roots: &Roots,
        row: &WorkspaceRow,
    ) -> Result<String, HostWorkError> {
        let validity = self
            .workspace_db()
            .ok_or(busy(RECORDS_UNAVAILABLE))?
            .store()
            .validated(roots, row)
            .map_err(|_| busy(RECORDS_UNAVAILABLE))?;
        let at = match validity {
            Validity::Current { at, .. } => at,
            Validity::Gone => return Err(forbidden(NO_SUCH_WORKSPACE)),
            Validity::Unusable(_) => return Err(busy(UNCHECKED)),
        };
        let facts = self.dir_facts(&at).ok_or(busy(READING_PROJECT))?;
        let project = facts.project.ok_or(busy(PROJECT_UNREAD))?;
        match self.project_scope(a, &project, false) {
            InScope::Yes => Ok(project),
            InScope::Pending => Err(busy(SCOPE_PENDING)),
            InScope::No => Err(forbidden(NO_SUCH_WORKSPACE)),
        }
    }

    /// The sessions a removal must not run under (`lifecycle::holds_session`):
    /// each running, or whose worker can't be trusted (its agent may still
    /// run), or interrupted while its worker or agent isn't confirmed gone
    /// (`BrokerSession::may_still_run`), each remote launch handed on and
    /// not yet a session, and each launch waiting for the workspace it
    /// creates (its directory once ready, else where it goes). The local
    /// launches in flight are the holds' (`Holds::launch_started`).
    pub(super) fn live_sessions(
        &self,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> Vec<LiveSession> {
        let mut live: Vec<LiveSession> = sessions
            .values()
            .filter(|s| match s.state {
                SessionState::Exited => false,
                SessionState::Interrupted => s.may_still_run(),
                SessionState::Running | SessionState::RecoveryRequired => true,
            })
            .map(|s| LiveSession {
                workspace_id: s.workspace_id.clone(),
                cwd: s.cwd.clone(),
            })
            .collect();
        let launching = self.work.pending.values().map(|p| &p.workspace);
        live.extend(launching.map(|ws| LiveSession {
            workspace_id: Some(ws.id.clone()),
            cwd: ws.dir.clone(),
        }));
        live.extend(self.work.creates.values().map(|c| c.live()));
        live
    }

    /// The holds of the workspaces being removed, shared with the
    /// runtime's launches (a local launch registers itself and checks them
    /// before its spawn: `server.rs`).
    pub fn workspace_holds(&self) -> Holds {
        self.work.lifecycle.holds()
    }

    /// The deletes' and the expiry's jobs, each pass: what ended collected
    /// (the records changed: the lists read again, the counts too); the
    /// daily expiry started when due (hosting on, its roots read, the last
    /// run's settled); the `Workspaces:` counts read again when due.
    pub(in crate::runtime) fn lifecycle_pass(
        &mut self,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) {
        let ended = self.work.lifecycle.pass();
        // What a removal that takes its hold off the pass (the expiry)
        // must not run under, as of now.
        self.work
            .lifecycle
            .holds()
            .set_live(self.live_sessions(sessions));
        if ended.changed {
            self.work.lists.records_changed();
            self.work.status_due = true;
        }
        if self.work.lifecycle.expiry_due()
            && self.hosting_enabled()
            && self.work.preparing.settled()
            && let Ok(roots) = self.work_roots()
        {
            self.start_expiry(roots, sessions);
        }
        if self.work.status_due || self.work.status_at.elapsed() >= STATUS_EVERY {
            self.refresh_workspaces_status(sessions);
        }
    }

    /// The host's wall clock for the expiry and the counts (tests set their
    /// own).
    fn expiry_now(&self) -> u64 {
        #[cfg(test)]
        if let Some(now) = self.work.expiry_now {
            return now;
        }
        host_now().wall_ms
    }

    /// The daily expiry started: the workspaces due now
    /// (`lifecycle::expiry_due`), none a delete holds or a session is
    /// recorded in, each held while the job handles it.
    fn start_expiry(&mut self, roots: Roots, sessions: &BTreeMap<SessionId, BrokerSession>) {
        let idle_days = self.work.config.workspaces.idle_days;
        let now = self.expiry_now();
        let live = self.live_sessions(sessions);
        let Some(rows) = self.workspace_db().and_then(|db| db.store().list().ok()) else {
            return;
        };
        let due: Vec<WorkspaceRow> = rows
            .into_iter()
            .filter(|row| {
                lifecycle::expiry_due(row, now, idle_days)
                    && !self.work.lifecycle.held(&row.id)
                    && !live
                        .iter()
                        .any(|s| s.workspace_id.as_deref() == Some(row.id.as_str()))
            })
            .collect();
        let plan = ExpiryPlan {
            state: self.workspace_state(),
            roots,
            git: Git::default(),
            due,
            sessions: live,
            holds: Holds::default(),
            now,
            idle_days,
            abandoned: Default::default(),
        };
        self.work.lifecycle.start_expiry(plan);
    }

    /// The `Workspaces:` counts read again from the records: the created
    /// workspaces being prepared or ready; those of them not safe to remove
    /// (a Git one whose work the expiry or a list last read as uncommitted,
    /// unpushed or unknown, or whose record the expiry kept with a reason);
    /// and those idle past `idle_days` and last read as safe, with no
    /// session recorded in them, so due at the next expiry. None with
    /// hosting off or no created workspace. No Git runs for it.
    fn refresh_workspaces_status(&mut self, sessions: &BTreeMap<SessionId, BrokerSession>) {
        self.work.status_at = Instant::now();
        self.work.status_due = false;
        self.work.workspaces_status = None;
        if !self.hosting_enabled() {
            return;
        }
        let Some(rows) = self.workspace_db().and_then(|db| db.store().list().ok()) else {
            return;
        };
        let created: Vec<WorkspaceRow> = rows
            .into_iter()
            .filter(|row| {
                row.kind == WorkspaceKind::Created
                    && matches!(row.state, WorkspaceState::Preparing | WorkspaceState::Ready)
            })
            .collect();
        if created.is_empty() {
            return;
        }
        let (now, idle_days) = (self.expiry_now(), self.work.config.workspaces.idle_days);
        let read = &self.work.lifecycle;
        let unsafe_now = |row: &WorkspaceRow| {
            row.repo.is_some()
                && row.state == WorkspaceState::Ready
                && read
                    .last_read_unsafe(&row.id)
                    .unwrap_or(row.reason.is_some())
        };
        let used = |row: &WorkspaceRow| {
            sessions
                .values()
                .any(|s| s.workspace_id.as_deref() == Some(row.id.as_str()))
        };
        let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
        self.work.workspaces_status = Some(WorkspacesStatus {
            total: count(created.len()),
            unsafe_to_remove: count(created.iter().filter(|r| unsafe_now(r)).count()),
            expiring: count(
                created
                    .iter()
                    .filter(|r| {
                        lifecycle::expiry_due(r, now, idle_days)
                            && read.last_read_unsafe(&r.id) == Some(false)
                            && !unsafe_now(r)
                            && !used(r)
                    })
                    .count(),
            ),
        });
    }

    /// `atem status`'s `Workspaces:` counts, as last read
    /// ([`HostBridge::lifecycle_pass`]).
    pub fn workspaces_status(&self) -> Option<WorkspacesStatus> {
        self.work.workspaces_status.clone()
    }

    /// Whether a delete's or the expiry's job runs: a restart waits for it.
    pub(in crate::runtime) fn removing_workspaces(&self) -> bool {
        self.work.lifecycle.busy()
    }
}
