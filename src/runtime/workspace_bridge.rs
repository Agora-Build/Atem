//! Workspaces in the host-work bridge (designs/agent-workspaces.md §5, §6):
//! where a launch runs, and which sessions a route reaches.
//!
//! - a launch names its workspace ([`WorkspaceSpec`]): a recorded one by
//!   its id, or an existing directory under a root as `{root, path}`
//!   (recorded the first time it is used). It is checked on disk now, its
//!   project read from the directory off the pass (ruling R7:
//!   [`DirFactsCache`](crate::runtime::workspace_launch::DirFactsCache);
//!   `busy` while
//!   it's being read), and a scoped caller's `projects` scope must hold
//!   that project; its guard and its worker check it again at the spawn
//!   boundary from fresh content ([`ResolvedWorkspace::still`], the
//!   worker's identity check);
//! - or it asks for one to be created (`{create}`: [`HostBridge::launch_create`]):
//!   what needs no disk is checked at once (the repo `[[repos]]` lists, a
//!   ref its patterns allow, the place's form, the caller's scope over the
//!   new workspace's project, `[workspaces] max`), with one look at the
//!   place and at the free space there; the launch is reserved `starting`
//!   and the workspace prepared off the pass
//!   ([`prepare`](crate::runtime::workspaces::prepare)), then the launch is
//!   handed to the launcher as any other once its workspace is `ready`, its
//!   facts read from it, or fails with the reason;
//! - a session's workspace is its record's id (`BrokerSession::workspace_id`,
//!   from its worker's spec and record); a route reaches a session of its
//!   profile's provider whose workspace is under a configured root, and,
//!   with `paths`, under one of them ([`HostBridge::session_in_route`]).
//!
//! Who resolves what:
//!
//! | Caller | Function | When the facts are still being read |
//! |---|---|---|
//! | `host_launch` (a remote sender) | [`HostBridge::resolve_workspace`] | `busy`, "reading the workspace's project" |
//! | local launch on message (`atem message send --launch`) | [`HostBridge::local_launch_workspace`] | the send waits, tried again ([`LaunchWorkspaceError::Reading`]) |
//! | a host sender's launch on message (admission) | [`HostBridge::host_route_workspace`] | the request waits in the inbox ([`HostLaunchWorkspace::Wait`]) |
//! | a local `atem agent launch` | `workspace_launch::local_launch` | off the pass already |
//!
//! `workspace_list` and `workspace_browse` are `workspace_requests.rs`'.
//!
//! Refusals sent to a remote caller name no path: only fixed details
//! ([`crate::runtime::workspaces::PathRefusal::detail`]'s and this
//! module's).
use super::workspace_lifecycle::BEING_DELETED;
use super::*;
use crate::runtime::collab::SendWorkspace;
use crate::runtime::host_work::{Route, ref_allowed};
use crate::runtime::workspace_launch::{
    CODEX_REPO_CONFIG_OFF, DirFacts, LaunchedWorkspace, codex_refused, locate_local,
};
use crate::runtime::workspaces::git::Git;
use crate::runtime::workspaces::prepare::{CreateKind, CreatePlan, Prepared};
use crate::runtime::workspaces::{
    PathRefusal, Resolved, Roots, StoreError, Validity, WorkspaceDb, WorkspaceRow,
    new_workspace_id, repos_dir,
};
use atem_client::session::workspace::{CreateSpec, RootPath, WorkspaceState};

/// `atem message send --launch --create`: a local launch on message creates
/// no workspace yet (a remote `host_launch` does).
pub(in crate::runtime) const LOCAL_CREATE_NOT_YET: &str =
    "--create isn't available for a launch on message yet";
/// A workspace to create named where an existing one is looked for (only
/// `host_launch` creates one: `launch_create`).
const CREATE_ONLY_AT_LAUNCH: &str = "a workspace is created only by a launch";
/// A `{create}` naming a repo `[[repos]]` doesn't list.
const REPO_NOT_LISTED: &str = "not a repo this host may clone";
/// A `{create}` whose ref its repo's patterns don't allow.
const REF_NOT_ALLOWED: &str = crate::runtime::workspaces::prepare::REF_NOT_ALLOWED;
/// A launch waiting for its workspace when hosting is switched off.
const CREATE_HOSTING_OFF: &str = "hosting was switched off before its workspace was ready";
/// A launch waiting for its workspace at a receipt-database fault.
const CREATE_FAULT: &str = "the host's records failed before its workspace was ready";
/// A launch whose workspace got ready while its sender (not a delegated
/// one) had no channel, and none came back before its expiry.
const SENDER_AWAY: &str = "its sender wasn't connected when its workspace was ready";
/// A launch whose sender (not a delegated one) was fenced (§H: its control
/// generation raised) while its workspace was prepared.
const CONTROL_CHANGED: &str = "its sender's control changed while its workspace was prepared";
/// A launch past its expiry, its workspace not ready.
const EXPIRED_UNREADY: &str = "it expired before its workspace was ready";
/// A launch past its expiry, its workspace ready, while it waited for its
/// scope's comparison, its class or a removal's hold.
const EXPIRED_WAITING: &str = "it expired before it could start";
/// `[workspaces] max` created workspaces exist (or are being prepared).
const CREATED_FULL: &str = crate::runtime::workspaces::prepare::FULL;
/// A workspace whose directory's project is being read off the pass
/// (ruling R7): asked again shortly, it answers.
pub(in crate::runtime) const READING_PROJECT: &str = "reading the workspace's project";
/// A scoped caller's launch whose directory's project couldn't be read
/// (Git failed or ran out of time: ruling R10, never a guessed key): asked
/// again shortly, it reads again.
pub(in crate::runtime) const PROJECT_UNREAD: &str = "the workspace's project couldn't be read";
/// A workspace id no live record has (or whose directory is gone).
const NO_SUCH_WORKSPACE: &str = crate::runtime::workspaces::lifecycle::NO_SUCH_WORKSPACE;
/// A root itself, which is never a workspace (Atem's reading; the wire's
/// `{root, path}` never names it, and a record of one, left by an earlier
/// build, isn't launched).
const ROOT_ITSELF: &str = "a workspace root itself is no workspace";
/// A recorded workspace that was deleted.
const WORKSPACE_DELETED: &str = "the workspace was deleted";
/// A created workspace whose preparation failed.
const WORKSPACE_FAILED: &str = "the workspace failed to be prepared";
/// A created workspace still being prepared.
const WORKSPACE_PREPARING: &str = crate::runtime::workspaces::lifecycle::PREPARING;
/// The workspace records can't be read or written now.
pub(in crate::runtime) const RECORDS_UNAVAILABLE: &str = "workspace records unavailable";
/// A record that decides which workspace a directory is can't be checked
/// on disk now (`StoreError::Busy`).
const RECORD_UNCHECKED: &str = "the workspace's record can't be checked";
/// A recorded workspace whose directory can't be checked on disk now
/// (`Validity::Unusable`): asked again later, it may be.
const WORKSPACE_UNCHECKED: &str = crate::runtime::workspaces::lifecycle::UNCHECKED;
/// The configured roots don't check on disk now.
pub(in crate::runtime) const ROOTS_UNAVAILABLE: &str = "workspace roots unavailable";
/// A scoped caller's `projects` don't hold the workspace's project.
const OUT_OF_SCOPE: &str = "the workspace's project isn't in the caller's scope";
/// A scoped caller's comparison with the workspace's project is pending.
pub(in crate::runtime) const SCOPE_PENDING: &str =
    "the workspace's project is being compared with the caller's scope";
/// A send with `--launch` whose route needs a workspace it doesn't name.
pub(in crate::runtime) const LAUNCH_NEEDS_WORKSPACE: &str =
    "--launch needs --workspace, --path or --create";

pub(in crate::runtime) fn forbidden(detail: &'static str) -> HostWorkError {
    HostWorkError {
        code: "forbidden",
        detail: Some(detail.into()),
    }
}

pub(in crate::runtime) fn busy(detail: &'static str) -> HostWorkError {
    HostWorkError {
        code: "busy",
        detail: Some(detail.into()),
    }
}

/// `error`'s fixed detail (a refusal's own text, none made for it), else
/// its code.
fn static_detail(error: &HostWorkError) -> &'static str {
    match error.detail {
        Some(std::borrow::Cow::Borrowed(detail)) => detail,
        _ => error.code,
    }
}

/// Launches go only into a `ready` workspace: a deleted or failed one is
/// `forbidden`, one still being prepared `busy`.
fn launchable(row: &WorkspaceRow) -> Result<(), HostWorkError> {
    match row.state {
        WorkspaceState::Ready => Ok(()),
        WorkspaceState::Preparing => Err(busy(WORKSPACE_PREPARING)),
        WorkspaceState::Failed => Err(forbidden(WORKSPACE_FAILED)),
        WorkspaceState::Deleted => Err(forbidden(WORKSPACE_DELETED)),
    }
}

/// Where a session's workspace is, as its record says: its root as
/// configured and its path under it (what routes match on).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::runtime) struct Spot {
    pub root: String,
    pub path: String,
}

impl From<&WorkspaceRow> for Spot {
    fn from(row: &WorkspaceRow) -> Self {
        Spot {
            root: row.root.clone(),
            path: row.path.clone(),
        }
    }
}

/// Why a local launch on message has no workspace now, by kind (never by
/// its text): what becomes of the send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::runtime) enum LaunchWorkspaceError {
    /// For good: the send is refused with it.
    Refused(String),
    /// The workspace's project is being read off the pass (ruling R7): the
    /// send waits and is tried again shortly.
    Reading,
    /// Something that may clear (the records, the roots): tried again.
    Unavailable(&'static str),
}

impl std::fmt::Display for LaunchWorkspaceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(why) => f.write_str(why),
            Self::Reading => f.write_str("reading the launch's workspace"),
            Self::Unavailable(why) => write!(f, "the launch's workspace is unavailable now: {why}"),
        }
    }
}

impl std::error::Error for LaunchWorkspaceError {}

impl From<HostWorkError> for LaunchWorkspaceError {
    /// A remote caller's refusal, for the local sender: `forbidden` stands,
    /// the rest may clear. (The read of the project, which waits, is told
    /// apart where it is asked for: `local_launch_workspace`.)
    fn from(error: HostWorkError) -> Self {
        match error.code {
            "forbidden" => Self::Refused(format!(
                "the launch's workspace: {}",
                error.detail.as_deref().unwrap_or(error.code)
            )),
            _ => Self::Unavailable(static_detail(&error)),
        }
    }
}

/// What a host sender's launch on message has for a workspace (design II.6;
/// until a `select` names one, the route's own).
pub(in crate::runtime) enum HostLaunchWorkspace {
    Ready(ResolvedWorkspace),
    /// Its project is being read off the pass (ruling R7): the request
    /// waits in the inbox, uncounted, and is admitted on a later pass.
    Wait,
    /// Not now, for what may clear (the records or roots unavailable, a
    /// path that can't be read now, a workspace still being prepared): the
    /// request is tried again, counted as an admission that failed, and
    /// settled `busy` if it goes on (`MAX_ADMIT_FAILURES`).
    Unavailable(&'static str),
    /// Never on this route as it stands (no one `paths` entry, a path under
    /// no root, a workspace the route doesn't reach, one deleted or failed):
    /// the recipient is refused `forbidden`, why in `runtime.log`.
    Refused(String),
}

/// A launch whose workspace is being created ([`HostBridge::launch_create`]):
/// its order, its workspace's id, and, once that is ready, the directory and
/// its facts, while what can clear holds the launch (its sender connected,
/// its caller's scope compared, its class decided:
/// [`HostBridge::hand_create`]).
pub(in crate::runtime) struct CreateLaunch {
    order: LaunchOrder,
    id: String,
    /// Where its workspace goes (its directory once made).
    spot: PathBuf,
    ready: Option<(Resolved, DirFacts)>,
    /// Its workspace ready, its sender (not a delegated one) had no channel
    /// at the last hand-off: it waits for one.
    away: bool,
}

impl CreateLaunch {
    /// Whether its workspace is ready and it waits for its sender's
    /// channel (tests).
    #[cfg(test)]
    pub(in crate::runtime) fn waits_for_sender(&self) -> bool {
        self.ready.is_some() && self.away
    }

    /// It as a session in its workspace (a removal waits for it).
    pub(in crate::runtime) fn live(&self) -> crate::runtime::workspaces::lifecycle::LiveSession {
        crate::runtime::workspaces::lifecycle::LiveSession {
            workspace_id: Some(self.id.clone()),
            cwd: match &self.ready {
                Some((at, _)) => at.dir().to_path_buf(),
                None => self.spot.clone(),
            },
        }
    }
}

/// Why a route has no directory for a launch ([`HostBridge::route_spot`]).
enum NoSpot {
    /// Not one `paths` entry.
    NoPath,
    /// The roots don't check on disk now.
    RootsUnavailable,
    /// Its one entry can't be read under a root now (a permission or an
    /// I/O error), and is no directory under the others.
    Unreadable,
    /// Its one entry is no existing directory under any root.
    Missing(String),
}

/// Whether a caller's scope holds a project ([`HostBridge::project_scope`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::runtime) enum InScope {
    Yes,
    No,
    /// Its keyed hash isn't made yet.
    Pending,
}

impl HostBridge {
    /// The runtime's state directory (`<config>/runtime`).
    pub(in crate::runtime) fn workspace_state(&self) -> PathBuf {
        self.dir.parent().unwrap_or(&self.dir).to_path_buf()
    }

    /// Atem's bare clones (`<state>/repos`).
    pub(in crate::runtime) fn repos_dir(&self) -> PathBuf {
        repos_dir(&self.workspace_state())
    }

    /// The workspace records, opened once; each time they can't be, why in
    /// `runtime.log` when that changed.
    pub(in crate::runtime) fn workspace_db(&mut self) -> Option<&WorkspaceDb> {
        if self.work.workspaces.is_none() {
            match WorkspaceDb::open(&self.workspace_state()) {
                Ok(db) => {
                    self.work.workspaces = Some(db);
                    self.work.workspaces_error = None;
                }
                Err(error) => {
                    let why = format!("{error:#}");
                    if self.work.workspaces_error.as_deref() != Some(why.as_str()) {
                        eprintln!("atem runtime: workspace records unavailable: {why}");
                        self.work.workspaces_error = Some(why);
                    }
                    return None;
                }
            }
        }
        self.work.workspaces.as_ref()
    }

    /// The configured roots, checked on disk ([`Roots::new`]) as the
    /// configuration last loaded them (`work_config`, which checks them
    /// each time it loads `runtime.toml`), else once for the roots
    /// configured now: no check of the roots again at every lookup on the
    /// pass. A use re-checks the root's chain anyway
    /// ([`Roots::existing`], [`Roots::recorded`]).
    pub(in crate::runtime) fn work_roots(&self) -> Result<Roots, ()> {
        let configured = &self.work.config.workspaces.roots;
        let mut cached = self
            .work
            .roots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((key, roots)) = cached.as_ref()
            && key == configured
        {
            return Ok(roots.clone());
        }
        let roots = self.work.config.roots().map_err(|_| ())?;
        *cached = Some((configured.clone(), roots.clone()));
        Ok(roots)
    }

    /// `at`'s facts (its project, the clones on its way down), read off the
    /// pass (ruling R7): none while they're being read.
    pub(in crate::runtime) fn dir_facts(&self, at: &Resolved) -> Option<DirFacts> {
        self.work
            .facts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(at, &self.repos_dir())
    }

    /// The facts' finished reads collected, expired answers dropped, the
    /// directories browsed likewise (each pass); each project read since
    /// written to its directory's record, if any (a record's key is never
    /// shown: a list reads the directory's own).
    pub(in crate::runtime) fn dir_facts_pass(&mut self) {
        let read = {
            let facts = self
                .work
                .facts
                .get_mut()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            facts.pass();
            facts.take_read()
        };
        self.work.browses.pass();
        if read.is_empty() || self.workspace_db().is_none() {
            return;
        }
        if let Some(db) = self.work.workspaces.as_ref() {
            let store = db.store();
            for (dir, project) in read {
                let _ = store.set_project(dir, &project);
            }
        }
    }

    /// The workspace `spec` names for a launch by `a`, resolved now
    /// (designs/agent-workspaces.md §4, §5): the disk now
    /// ([`HostBridge::locate_workspace`]), its project off the pass (ruling
    /// R7: `busy`, "reading the workspace's project", until read), then
    /// `a`'s scope and its record ([`HostBridge::workspace_with_facts`]).
    pub(in crate::runtime) fn resolve_workspace(
        &mut self,
        a: &Sender,
        spec: &WorkspaceSpec,
    ) -> Result<ResolvedWorkspace, HostWorkError> {
        let (roots, at, recorded) = self.locate_workspace(spec)?;
        let facts = self.dir_facts(&at).ok_or(busy(READING_PROJECT))?;
        self.workspace_with_facts(a, &roots, &at, recorded, &facts)
    }

    /// The directory `spec` names for a launch, checked on disk now, with
    /// the roots and its record's id when it names a record:
    ///
    /// - `{id}`: its record, `ready` (a deleted or failed one `forbidden`,
    ///   one being prepared `busy`; a root itself, recorded by an earlier
    ///   build, `forbidden`), its directory checked on disk again
    ///   (`WorkspaceStore::validated`), its spot noted;
    /// - `{root, path}`: an existing directory under that root
    ///   ([`Roots::existing`]);
    /// - `{create}`: never here (`host_launch` creates it,
    ///   [`HostBridge::launch_create`]).
    fn locate_workspace(
        &mut self,
        spec: &WorkspaceSpec,
    ) -> Result<(Roots, Resolved, Option<String>), HostWorkError> {
        let roots = self.work_roots().map_err(|_| busy(ROOTS_UNAVAILABLE))?;
        let (at, recorded) = match spec {
            // `host_launch` takes it apart (`launch_create`).
            WorkspaceSpec::Create { .. } => return Err(forbidden(CREATE_ONLY_AT_LAUNCH)),
            WorkspaceSpec::Id { id } => {
                // One a delete or the expiry is removing: never a session
                // there.
                if self.work.lifecycle.held(id) {
                    return Err(busy(BEING_DELETED));
                }
                let validity = {
                    let db = self.workspace_db().ok_or(busy(RECORDS_UNAVAILABLE))?;
                    let store = db.store();
                    let row = store
                        .by_id(id)
                        .map_err(|_| busy(RECORDS_UNAVAILABLE))?
                        .ok_or(forbidden(NO_SUCH_WORKSPACE))?;
                    if row.path.is_empty() {
                        return Err(forbidden(ROOT_ITSELF));
                    }
                    launchable(&row)?;
                    store
                        .validated(&roots, &row)
                        .map_err(|_| busy(RECORDS_UNAVAILABLE))?
                };
                match validity {
                    Validity::Current { row, at } => {
                        self.work.spots.insert(row.id.clone(), Spot::from(&row));
                        (at, Some(row.id))
                    }
                    Validity::Gone => return Err(forbidden(NO_SUCH_WORKSPACE)),
                    Validity::Unusable(_) => return Err(busy(WORKSPACE_UNCHECKED)),
                }
            }
            WorkspaceSpec::Path(rp) => (
                roots
                    .existing(rp)
                    .map_err(|refusal| forbidden(refusal.detail()))?,
                None,
            ),
        };
        Ok((roots, at, recorded))
    }

    /// `at` (its content's `facts`, its record's id if `recorded`) as `a`'s
    /// launch's workspace: a scoped caller's `projects` must hold its
    /// project ([`HostBridge::workspace_in_scope`]), checked before
    /// anything is recorded (a record of an existing directory is
    /// bookkeeping: it is written before the launch itself is reserved or
    /// refused); a directory with no record yet is recorded the first time
    /// (the created workspace enclosing it, if any).
    fn workspace_with_facts(
        &mut self,
        a: &Sender,
        roots: &Roots,
        at: &Resolved,
        recorded: Option<String>,
        facts: &DirFacts,
    ) -> Result<ResolvedWorkspace, HostWorkError> {
        self.workspace_in_scope(a, facts.project.as_deref())?;
        match recorded {
            Some(id) => Ok(ResolvedWorkspace::of(
                at,
                id,
                facts,
                &self.work.config,
                &self.repos_dir(),
            )),
            None => self.record_workspace(roots, at, facts),
        }
    }

    /// `at` (its content's `facts`) as a launch's workspace: recorded as an
    /// existing workspace, or the one whose record it already is (the
    /// created one enclosing it, if any), launchable. Needs the records
    /// open ([`HostBridge::workspace_db`]); writes no state of the bridge's
    /// (the admission pass reads it so).
    fn workspace_at(
        &self,
        roots: &Roots,
        at: &Resolved,
        facts: &DirFacts,
    ) -> Result<ResolvedWorkspace, HostWorkError> {
        let db = self
            .work
            .workspaces
            .as_ref()
            .ok_or(busy(RECORDS_UNAVAILABLE))?;
        let row = db
            .store()
            .record_existing(roots, at, facts.project.as_deref(), host_now().wall_ms)
            .map_err(|error| match error {
                StoreError::Busy => busy(RECORD_UNCHECKED),
                StoreError::Db(_) | StoreError::Full => busy(RECORDS_UNAVAILABLE),
                StoreError::Root => forbidden(ROOT_ITSELF),
            })?;
        launchable(&row)?;
        // One a delete or the expiry is removing: never a session there.
        if self.work.lifecycle.held(&row.id) {
            return Err(busy(BEING_DELETED));
        }
        Ok(ResolvedWorkspace::of(
            at,
            row.id,
            facts,
            &self.work.config,
            &self.repos_dir(),
        ))
    }

    /// [`HostBridge::workspace_at`], the records opened first and the
    /// workspace's spot taken from its record as it is now (`spots`).
    fn record_workspace(
        &mut self,
        roots: &Roots,
        at: &Resolved,
        facts: &DirFacts,
    ) -> Result<ResolvedWorkspace, HostWorkError> {
        self.workspace_db().ok_or(busy(RECORDS_UNAVAILABLE))?;
        let workspace = self.workspace_at(roots, at, facts)?;
        self.refresh_spot(&workspace.id);
        self.work.lists.records_changed();
        Ok(workspace)
    }

    /// Workspace `id`'s spot noted from its record, if not yet
    /// ([`HostBridge::refresh_spot`]).
    fn note_spot(&mut self, id: &str) {
        if !self.work.spots.contains_key(id) {
            self.refresh_spot(id);
        }
    }

    /// Workspace `id`'s spot taken from its record as it is now (a record
    /// moves: its root re-spelled, a created workspace moved and found
    /// again by its content), overwriting what was noted: a record whose
    /// root is no longer configured is checked again first, so it follows
    /// to the root that holds its directory now. Called whenever a lookup
    /// may have moved it (`record_existing`, `validated`), and for each
    /// session added.
    pub(in crate::runtime) fn refresh_spot(&mut self, id: &str) {
        let configured = &self.work.config.workspaces.roots;
        let row = self.work.workspaces.as_ref().and_then(|db| {
            let store = db.store();
            let row = store.by_id(id).ok().flatten()?;
            if configured.contains(&row.root) {
                return Some(row);
            }
            // Only a record whose root isn't configured is checked, with
            // the roots as last loaded: where it is now, else as it was.
            let moved =
                self.work_roots()
                    .ok()
                    .and_then(|roots| match store.validated(&roots, &row) {
                        Ok(Validity::Current { row, .. }) => Some(row),
                        _ => None,
                    });
            Some(moved.unwrap_or(row))
        });
        if let Some(row) = row {
            self.work.spots.insert(row.id.clone(), Spot::from(&row));
        }
    }

    /// Whether `a`'s scope covers a launch into a workspace of `project`
    /// (designs/agent-workspaces.md §2, "An integration"): its `projects`
    /// scope holds the project's keyed hash, `busy` while that comparison
    /// is pending; `local`, natives and unscoped callers always. The
    /// project is hashed as a probe (bounded: a refused launch keeps
    /// nothing for good); an accepted launch keeps it (`keep_project`).
    ///
    /// A project that couldn't be read (`None`, ruling R10: never guessed)
    /// is out of every `projects` scope: `busy` for a scoped caller (the
    /// read is tried again), a launch with no project for the others.
    fn workspace_in_scope(
        &mut self,
        a: &Sender,
        project: Option<&str>,
    ) -> Result<(), HostWorkError> {
        let Some(project) = project else {
            return match projects_scoped(a) {
                true => Err(busy(PROJECT_UNREAD)),
                false => Ok(()),
            };
        };
        match self.project_scope(a, project, false) {
            InScope::Yes => Ok(()),
            InScope::Pending => Err(busy(SCOPE_PENDING)),
            InScope::No => Err(forbidden(OUT_OF_SCOPE)),
        }
    }

    /// Whether `a`'s scope holds `project` (designs/agent-workspaces.md
    /// §2, "An integration"): always for `local`, natives and unscoped
    /// callers; for one scoped to `projects`, when it lists the project's
    /// keyed hash, `Pending` until that hash is made. The project is hashed
    /// as a probe: a launch's (`listing` false) or a list's or a browse's
    /// (`listing`), each bounded ([`KeptProjects`]).
    pub(in crate::runtime) fn project_scope(
        &mut self,
        a: &Sender,
        project: &str,
        listing: bool,
    ) -> InScope {
        let Some(authority) = a.remote() else {
            return InScope::Yes;
        };
        let key = crate::runtime::project_scope::task_project_key(project);
        if projects_scoped(a) {
            let kept = &mut self.work.kept_projects;
            if listing {
                kept.listed(&mut self.projects, project);
            } else {
                kept.probe(&mut self.projects, project);
            }
        }
        let host = self.host.context().atem_device_id.clone();
        let matches = |entry: &str| self.projects.matches(&key, entry);
        if authority.session_in_scope(&host, &key, &matches) {
            return InScope::Yes;
        }
        // In scope if every comparison still pending matched: it waits.
        if authority.session_in_scope(&host, &key, &|entry| matches(entry).or(Some(true))) {
            return InScope::Pending;
        }
        InScope::No
    }

    /// The workspace a local launch on message runs in (`atem message send
    /// --launch`; designs/agent-workspaces.md §6), resolved now: the send's
    /// `--workspace` or `--path` (a directory under a root, found as a local
    /// launch's is, [`locate_local`]); else `route`'s one `paths` entry
    /// ([`HostBridge::route_spot`]); else the send is refused. It must be a
    /// workspace the route reaches (the session it starts is the route's).
    /// `--create` waits for created workspaces. Only a launch asks: a route
    /// whose agent already runs (or whose launch is under way) takes the
    /// send there, whatever it names (`collab_resolve`).
    pub(in crate::runtime) fn local_launch_workspace(
        &mut self,
        send: Option<&SendWorkspace>,
        route: &Route,
    ) -> Result<ResolvedWorkspace, LaunchWorkspaceError> {
        use LaunchWorkspaceError::{Reading, Refused, Unavailable};
        let not_reached = || {
            Refused(format!(
                "the launch's workspace: not a workspace route `{}` reaches (its `paths`)",
                route.id
            ))
        };
        let (roots, at) = match send {
            Some(SendWorkspace::Id(id)) => {
                let located = self.locate_workspace(&WorkspaceSpec::Id { id: id.clone() });
                // Its record's spot is known before its project is: a
                // workspace the route doesn't reach is refused at once.
                if self.work.spots.contains_key(id) && !self.route_covers(route, id) {
                    return Err(not_reached());
                }
                let (roots, at, recorded) = located?;
                let facts = self.dir_facts(&at).ok_or(Reading)?;
                return Ok(self.workspace_with_facts(
                    &Sender::Local,
                    &roots,
                    &at,
                    recorded,
                    &facts,
                )?);
            }
            Some(SendWorkspace::Create { .. }) => return Err(Refused(LOCAL_CREATE_NOT_YET.into())),
            Some(SendWorkspace::Path(path)) => {
                let roots = self
                    .work_roots()
                    .map_err(|_| Unavailable(ROOTS_UNAVAILABLE))?;
                let at = locate_local(&roots, path).ok_or_else(|| {
                    Refused(if roots.is_root(path) {
                        format!(
                            "--path {} is a workspace root itself, which is no workspace: name a directory under it",
                            path.display()
                        )
                    } else {
                        format!(
                            "--path {} names no directory under a workspace root (`atem runtime check` lists them)",
                            path.display()
                        )
                    })
                })?;
                (roots, at)
            }
            None => self.route_spot(route).map_err(|why| match why {
                NoSpot::NoPath => Refused(LAUNCH_NEEDS_WORKSPACE.into()),
                NoSpot::RootsUnavailable => Unavailable(ROOTS_UNAVAILABLE),
                NoSpot::Unreadable => Unavailable(WORKSPACE_UNCHECKED),
                NoSpot::Missing(path) => Refused(format!(
                    "route `{}`'s path {path:?} names no directory under a workspace root",
                    route.id
                )),
            })?,
        };
        // Not under the route's `paths`: neither is the workspace that
        // encloses it (its path a prefix of this one), refused at once.
        if !route.covers_path(at.path()) {
            return Err(not_reached());
        }
        let facts = self.dir_facts(&at).ok_or(Reading)?;
        let workspace = self.record_workspace(&roots, &at, &facts)?;
        if !self.route_covers(route, &workspace.id) {
            return Err(not_reached());
        }
        Ok(workspace)
    }

    /// Whether `route` reaches a session in workspace `id` (its spot, as
    /// recorded: `session_in_route`'s rule; never a root itself, which is
    /// no workspace).
    fn route_covers(&self, route: &Route, id: &str) -> bool {
        self.work.spots.get(id).is_some_and(|spot| {
            !spot.path.is_empty()
                && self.work.config.workspaces.roots.contains(&spot.root)
                && route.covers_path(&spot.path)
        })
    }

    /// Where a launch on message through `route` runs when nothing names
    /// its workspace (designs/agent-workspaces.md §6): the route's one
    /// `paths` entry ([`Route::launch_path`]), the existing directory it is
    /// under the first root where it is one. One that can't be read under
    /// a root now (a permission or an I/O error), and is under no other,
    /// may be later (`Unreadable`), not `Missing`.
    fn route_spot(&self, route: &Route) -> Result<(Roots, Resolved), NoSpot> {
        use crate::runtime::workspaces::PathRefusal;
        let path = route.launch_path().ok_or(NoSpot::NoPath)?;
        let roots = self.work_roots().map_err(|_| NoSpot::RootsUnavailable)?;
        let mut unreadable = false;
        for root in roots.configured() {
            let rp = RootPath {
                root,
                path: path.to_string(),
            };
            match roots.existing(&rp) {
                Ok(at) => return Ok((roots, at)),
                Err(PathRefusal::Permission | PathRefusal::Unreadable) => unreadable = true,
                Err(_) => {}
            }
        }
        Err(if unreadable {
            NoSpot::Unreadable
        } else {
            NoSpot::Missing(path.to_string())
        })
    }

    /// The workspace a host sender's launch on message through `route`
    /// runs in: the route's own ([`HostBridge::route_spot`]), until a
    /// `select` names one. Its project being read waits uncounted; what
    /// else can clear (the records, the roots, a path that can't be read
    /// now, a workspace being prepared) is tried again as a failed
    /// admission; what can't is refused (design II.6, review I5). Needs the
    /// records open (`admit_mail` opens them).
    pub(in crate::runtime) fn host_route_workspace(&self, route: &Route) -> HostLaunchWorkspace {
        let (roots, at) = match self.route_spot(route) {
            Ok(spot) => spot,
            Err(NoSpot::RootsUnavailable) => {
                return HostLaunchWorkspace::Unavailable(ROOTS_UNAVAILABLE);
            }
            Err(NoSpot::Unreadable) => {
                return HostLaunchWorkspace::Unavailable(WORKSPACE_UNCHECKED);
            }
            Err(NoSpot::NoPath) => {
                return HostLaunchWorkspace::Refused(format!(
                    "route `{}` has no workspace for a launch (give it one `paths` entry)",
                    route.id
                ));
            }
            Err(NoSpot::Missing(path)) => {
                return HostLaunchWorkspace::Refused(format!(
                    "route `{}`'s path {path:?} names no directory under a workspace root",
                    route.id
                ));
            }
        };
        let Some(facts) = self.dir_facts(&at) else {
            return HostLaunchWorkspace::Wait;
        };
        let workspace = match self.workspace_at(&roots, &at, &facts) {
            Ok(workspace) => workspace,
            Err(refusal) if refusal.code == "forbidden" => {
                return HostLaunchWorkspace::Refused(format!(
                    "route `{}`'s workspace: {}",
                    route.id,
                    refusal.detail.as_deref().unwrap_or(refusal.code)
                ));
            }
            Err(refusal) => {
                return HostLaunchWorkspace::Unavailable(match refusal.detail {
                    Some(std::borrow::Cow::Borrowed(detail)) => detail,
                    _ => RECORDS_UNAVAILABLE,
                });
            }
        };
        // The workspace whose record it is (a created one enclosing it,
        // if any) must be one the route reaches.
        let row = self
            .work
            .workspaces
            .as_ref()
            .map(|db| db.store().by_id(&workspace.id));
        match row {
            Some(Ok(Some(row))) if route.covers_path(&row.path) => {
                HostLaunchWorkspace::Ready(workspace)
            }
            Some(Ok(Some(_))) => HostLaunchWorkspace::Refused(format!(
                "route `{}`'s workspace is not one it reaches (its `paths`)",
                route.id
            )),
            _ => HostLaunchWorkspace::Unavailable(RECORDS_UNAVAILABLE),
        }
    }

    /// Workspace `id`'s spot (a session's, just added), from its record as
    /// it is now; a session runs there now ([`HostBridge::workspace_used`]).
    pub(in crate::runtime) fn note_workspace(&mut self, id: &str) {
        if self.workspace_db().is_some() {
            self.workspace_used(id);
            self.refresh_spot(id);
        }
    }

    /// A session ran in workspace `id` now (it started, was adopted or
    /// ended): its last use, what `workspace_list` orders by
    /// (`WorkspaceStore::touch`; a record gone meanwhile is no matter).
    pub(in crate::runtime) fn workspace_used(&mut self, id: &str) {
        if let Some(db) = self.workspace_db() {
            let _ = db.store().touch(id, host_now().wall_ms);
        }
        self.work.lists.records_changed();
    }

    /// Each live session's workspace spot read from its record when not
    /// noted yet (`spots`: refreshed whenever a lookup returns its record,
    /// cleared whenever the configured roots change).
    pub(in crate::runtime) fn note_workspaces(
        &mut self,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) {
        let missing: Vec<String> = sessions
            .values()
            .filter_map(|s| s.workspace_id.clone())
            .filter(|id| !self.work.spots.contains_key(id))
            .collect();
        if missing.is_empty() || self.workspace_db().is_none() {
            return;
        }
        for id in missing {
            self.note_spot(&id);
        }
    }

    /// `order`'s launch into the workspace `create` asks for
    /// (designs/agent-workspaces.md §4): checked as
    /// [`HostBridge::plan_create`] says, nothing made yet; then its record
    /// reserved `starting` (its workspace's id known, its project once read
    /// from the directory) and the workspace's preparation queued. A retry
    /// of the request is answered from that record. The launch goes to the
    /// launcher once its workspace is ready, or fails with the reason
    /// ([`HostBridge::prepare_pass`]).
    pub(super) fn launch_create(
        &mut self,
        order: LaunchOrder,
        create: &CreateSpec,
    ) -> Result<ResultBody, HostWorkError> {
        let id = self.fresh_workspace_id()?;
        let plan = self.plan_create(&order.sender, create, &id)?;
        // Codex in a clone of a repo whose configuration stays out (owner
        // decision 2026-12-12): refused before anything is made.
        if let CreateKind::Git { repo, .. } = &plan.kind
            && codex_refused(&order.profile.provider, !repo.agent_config)
        {
            return Err(forbidden(CODEX_REPO_CONFIG_OFF));
        }
        let store = self.work.store.as_ref().ok_or("busy")?;
        let workspace = LaunchedWorkspace {
            id: id.clone(),
            project: None,
            created: true,
            handed: false,
        };
        // Its principal's control state is kept while it waits: the
        // generation it was accepted under is compared at its hand-off.
        self.host.keep_principal(&order.principal);
        store
            .reserve_launch(&order.record(Some(workspace)))
            .map_err(crate::runtime::store_busy::store_busy("record"))?;
        let status = order.status.clone();
        let spot = plan
            .roots
            .spot_of(
                plan.at.as_ref(),
                plan.name.as_deref(),
                plan.kind.repo(),
                &plan.id,
            )
            .map(|(_, _, dir)| dir)
            .unwrap_or_default();
        self.work.preparing.add(order.request_id.clone(), plan);
        self.work.creates.insert(
            order.request_id.clone(),
            CreateLaunch {
                order,
                id,
                spot,
                ready: None,
                away: false,
            },
        );
        Ok(ResultBody::Launch { launch: status })
    }

    /// A workspace id no record has had and no preparation holds.
    fn fresh_workspace_id(&mut self) -> Result<String, HostWorkError> {
        let preparing = self.work.preparing.ids();
        let db = self.workspace_db().ok_or(busy(RECORDS_UNAVAILABLE))?;
        loop {
            let id = new_workspace_id();
            let taken = db
                .store()
                .by_id(&id)
                .map_err(|_| busy(RECORDS_UNAVAILABLE))?
                .is_some();
            if !taken && !preparing.contains(&id) {
                return Ok(id);
            }
        }
    }

    /// What workspace `id`, which `create` asks for `a`'s launch, will be
    /// (its preparation's plan), checked with no walk of the disk:
    ///
    /// - what: a repo `[[repos]]` lists (`forbidden` else), at a ref its
    ///   patterns allow (`forbidden` else), on a new `branch` if named (its
    ///   form is the wire's); else an empty directory;
    /// - where: `{root, path}` (a configured root, a path a request may
    ///   name) or the default spot ([`Roots::spot_of`]: `forbidden` with its
    ///   fixed detail);
    /// - `a`'s scope over its project, before anything is made: the repo's
    ///   key, or an empty directory's `local:<its name>` (one the default
    ///   spot names by its new id is in no `projects` scope); read again
    ///   from the directory once made ([`HostBridge::hand_create`]);
    /// - one look at the place (`forbidden`, "the path already exists");
    /// - `busy` when `[workspaces] max` created workspaces exist or are
    ///   being prepared.
    ///
    /// The preparation checks the place again, walking it from its root,
    /// and the free space there (`[workspaces] min_free_gb`: its launch
    /// fails with the reason).
    fn plan_create(
        &mut self,
        a: &Sender,
        create: &CreateSpec,
        id: &str,
    ) -> Result<CreatePlan, HostWorkError> {
        let roots = self.work_roots().map_err(|_| busy(ROOTS_UNAVAILABLE))?;
        let kind = match (&create.repo, &create.git_ref) {
            (Some(repo), Some(r)) => {
                let listed = self
                    .work
                    .config
                    .repos
                    .iter()
                    .find(|listed| listed.repo == *repo)
                    .ok_or(forbidden(REPO_NOT_LISTED))?;
                if !ref_allowed(&listed.refs, r.name()) {
                    return Err(forbidden(REF_NOT_ALLOWED));
                }
                CreateKind::Git {
                    repo: listed.clone(),
                    r: r.clone(),
                    branch: create.branch.clone(),
                }
            }
            _ => CreateKind::Empty,
        };
        let at = create
            .root
            .clone()
            .zip(create.path.clone())
            .map(|(root, path)| RootPath { root, path });
        let (_, path, dir) = roots
            .spot_of(at.as_ref(), create.name.as_deref(), kind.repo(), id)
            .map_err(|refusal| forbidden(refusal.detail()))?;
        let project = match &kind {
            CreateKind::Git { repo, .. } => repo.repo.clone(),
            // Named by its new id: in no `projects` scope.
            CreateKind::Empty if at.is_none() && create.name.is_none() && projects_scoped(a) => {
                return Err(forbidden(OUT_OF_SCOPE));
            }
            CreateKind::Empty => {
                atem_client::project::local_project_key(path.rsplit('/').next().unwrap_or(&path))
            }
        };
        self.workspace_in_scope(a, Some(&project))?;
        if std::fs::symlink_metadata(&dir).is_ok() {
            return Err(forbidden(PathRefusal::Exists.detail()));
        }
        let max = self.work.config.workspaces.max as usize;
        let mut ids = self
            .workspace_db()
            .ok_or(busy(RECORDS_UNAVAILABLE))?
            .store()
            .created_ids()
            .map_err(|_| busy(RECORDS_UNAVAILABLE))?;
        ids.extend(self.work.preparing.ids());
        if ids.len() >= max {
            return Err(busy(CREATED_FULL));
        }
        let min_free_gb = u64::from(self.work.config.workspaces.min_free_gb);
        Ok(CreatePlan {
            id: id.to_string(),
            roots,
            at,
            name: create.name.clone(),
            kind,
            state: self.workspace_state(),
            config_dir: self.work.dir.clone(),
            created_by: a.name(),
            max,
            min_free_gb,
            git: Git::default(),
            abandoned: Default::default(),
            #[cfg(test)]
            free_gb: self.work.free_gb,
        })
    }

    /// The workspaces being created, each pass: the last run's left
    /// `preparing` settled first (once hosting is on and its roots read:
    /// none prepared before), what ended since collected (a ready one's directory and
    /// facts kept for its launch, a failed one's launch failed with the
    /// reason), and the launches whose workspace is ready handed on
    /// ([`HostBridge::hand_create`]), those past their expiry failed.
    pub(in crate::runtime) fn prepare_pass(&mut self) {
        // Hosting switched off (a file that loads with `enabled = false`)
        // or a receipt-database fault fences what waits for a workspace,
        // as the other launches' fences do: the preparations not started
        // dropped, the launches failed (a file that doesn't load is waited
        // out).
        let fenced =
            self.work.error || (!self.work.config.enabled && self.work.config_problem.is_none());
        if fenced && !self.work.creates.is_empty() {
            self.work.preparing.cancel_all();
            let why = if self.work.error {
                CREATE_FAULT
            } else {
                CREATE_HOSTING_OFF
            };
            let requests: Vec<String> = self.work.creates.keys().cloned().collect();
            for request in requests {
                self.fail_create(&request, why);
            }
        }
        // With hosting on, the roots as the configuration's load checked
        // them (no check of the disk here); the sessions and launches in
        // flight as the holds have them (the adopted workers among them: no
        // pass runs before the start's adoptions ended).
        if self.work.preparing.settle_due()
            && self.hosting_enabled()
            && let Ok(roots) = self.work_roots()
        {
            let state = self.workspace_state();
            let holds = self.work.lifecycle.holds();
            self.work
                .preparing
                .start_settle(state, roots, Git::default(), holds);
        }
        for (request, prepared) in self.work.preparing.pass() {
            self.work.lists.records_changed();
            match prepared {
                Prepared::Ready { id, at, facts } => {
                    if self.workspace_db().is_some() {
                        self.refresh_spot(&id);
                    }
                    if let Some(create) = self.work.creates.get_mut(&request) {
                        create.ready = Some((at, facts));
                    }
                }
                // Its line (with Git's words) in runtime.log already.
                Prepared::Failed { reason } => {
                    self.fail_create(
                        &request,
                        &format!("its workspace couldn't be created: {reason}"),
                    );
                }
            }
        }
        if self.work.creates.is_empty() {
            return;
        }
        let now = host_now().wall_ms;
        let due: Vec<String> = self
            .work
            .creates
            .iter()
            .filter(|(_, c)| c.ready.is_some() || now >= c.order.expires_at)
            .map(|(request, _)| request.clone())
            .collect();
        for request in due {
            self.hand_create(&request, now);
        }
    }

    /// Launch `request`, its workspace ready, handed to the launcher as any
    /// launch is ([`HostBridge::hand_launch`]), its record naming the
    /// project read from the workspace, once its class is decided (waits
    /// while it can't be: never a v1 launch in its place), its sender is
    /// connected, and its caller's scope holds that project (a comparison
    /// pending waits; one the scope doesn't hold, or a project that couldn't
    /// be read for a caller scoped to `projects`, fails it). A delegated
    /// sender's launch goes as accepted (no channel of its sender needed:
    /// design I.4.3); any other is bound to its principal's current
    /// authority on a live channel ([`HostBridge::create_sender`]: the one
    /// it came on, or another, as after a reconnect), checked as at a new
    /// launch, and with none it waits for one (Atem's reading, for
    /// Astation); its principal's control generation must still be the one
    /// it was accepted under ([`CONTROL_CHANGED`] else: a §H fence during
    /// the preparation rejects it, whatever channel it would go on). Past
    /// its expiry, still waiting, it fails ([`EXPIRED_UNREADY`], or with its
    /// workspace ready [`SENDER_AWAY`] when it waited for its sender, else
    /// [`EXPIRED_WAITING`]); its workspace stays, as any created one.
    fn hand_create(&mut self, request: &str, now: u64) {
        let Some(create) = self.work.creates.get(request) else {
            return;
        };
        if now >= create.order.expires_at {
            let why = match (create.ready.is_some(), create.away) {
                (false, _) => EXPIRED_UNREADY,
                (true, true) => SENDER_AWAY,
                (true, false) => EXPIRED_WAITING,
            };
            return self.fail_create(request, why);
        }
        let Some((at, facts)) = create.ready.clone() else {
            return;
        };
        // Being removed: not handed on while it is (the removal counts
        // this launch as a session in it, so it is refused, and lets go).
        if self.work.lifecycle.held(&create.id) {
            return;
        }
        let (accepted, profile, expires_at) = (
            create.order.sender.clone(),
            create.order.profile.clone(),
            create.order.expires_at,
        );
        let ws = ResolvedWorkspace::of(
            &at,
            create.id.clone(),
            &facts,
            &self.work.config,
            &self.repos_dir(),
        );
        if codex_refused(&profile.provider, ws.no_repo_config) {
            return self.fail_create(request, CODEX_REPO_CONFIG_OFF);
        }
        let permit = Arc::new(AtomicBool::new(true));
        let Ok(delegated) = self.delegated_launch(&accepted, &profile, &ws, expires_at, &permit)
        else {
            return;
        };
        // Its sender: as accepted for a delegated one, else bound now, once
        // its principal's control generation is still the one it was
        // accepted under (§H: a fence meanwhile rejects it, as it does a
        // launch waiting for its spawn).
        if delegated.is_none() {
            let order = &self.work.creates[request].order;
            if self.host.control_gen(&order.principal) != order.control_gen {
                return self.fail_create(request, CONTROL_CHANGED);
            }
        }
        let bound = match delegated {
            Some(_) => None,
            None => match self.create_sender(request) {
                Some(bound) => Some(bound),
                None => {
                    if let Some(create) = self.work.creates.get_mut(request) {
                        create.away = true;
                    }
                    return;
                }
            },
        };
        if let Some(create) = self.work.creates.get_mut(request) {
            create.away = false;
        }
        let sender = bound.as_ref().map_or(&accepted, |(_, a)| a);
        if facts.project.is_none() && projects_scoped(sender) {
            return self.fail_create(request, PROJECT_UNREAD);
        }
        match self.workspace_in_scope(sender, facts.project.as_deref()) {
            Ok(()) => {}
            Err(refusal) if refusal.code == "forbidden" => {
                return self.fail_create(request, OUT_OF_SCOPE);
            }
            // Compared once the hash is made.
            Err(_) => return,
        }
        let Some(store) = self.work.store.as_ref() else {
            return;
        };
        let mut create = self.work.creates.remove(request).expect("checked above");
        if let Some((attachment, sender)) = bound {
            create.order.attachment = attachment;
            create.order.sender = sender;
        }
        // Handed on from here: written before the launcher has it, so a
        // start that finds a create's launch not marked so knows it never
        // spawned.
        let workspace = LaunchedWorkspace {
            created: true,
            handed: true,
            ..ws.launched()
        };
        if store
            .save_launch(&create.order.record(Some(workspace)))
            .is_err()
        {
            self.work_fail();
            return;
        }
        self.hand_launch(create.order, ws, delegated, permit);
    }

    /// Launch `request`'s sender now, a launch that isn't a delegated
    /// sender's (final review I1): its principal's current authority on the
    /// channel it came on, else on another live channel of that principal (a
    /// phone that backgrounded and reconnected, or polls on a new one), each
    /// checked as at a new launch (its profile still configured as it was
    /// accepted, and allowed to that authority, a service not refused for
    /// its control standing); its attachment and that authority. None while
    /// its principal has no such channel; another principal's channel never
    /// takes it.
    fn create_sender(&mut self, request: &str) -> Option<(String, Sender)> {
        let create = self.work.creates.get(request)?;
        let (principal, profile, came_on) = (
            create.order.principal.clone(),
            create.order.profile.clone(),
            create.order.attachment.clone(),
        );
        let attachments: Vec<String> = std::iter::once(came_on)
            .chain(self.work_attachments())
            .collect();
        for attachment in attachments {
            let Some(a) = self.work_authority(&attachment) else {
                continue;
            };
            if a.name() == principal
                && self.service_refused(&a).is_ok()
                && self.work.config.profile(&profile.id) == Some(&profile)
                && self.profile_allowed(&profile, &a, true)
            {
                return Some((attachment, a));
            }
        }
        None
    }

    /// The principals of the launches waiting for the workspace they create
    /// (their control states kept meanwhile: `SessionHost::keep_principals`).
    pub(super) fn create_principals(&self) -> Vec<String> {
        self.work
            .creates
            .values()
            .map(|c| c.order.principal.clone())
            .collect()
    }

    /// Whether a workspace's preparation job runs: a restart waits for it,
    /// as for a session starting (never for a ready workspace whose launch
    /// waits for its scope's comparison or its sender's class, nor for one
    /// waiting for its turn).
    pub(in crate::runtime) fn creating_workspaces(&self) -> bool {
        self.work.preparing.busy()
    }

    /// Launch `request`, waiting for the workspace it creates, failed with
    /// `why` (nothing started; its preparation dropped if it hadn't begun,
    /// one under way going on, what it makes kept): its record `failed`
    /// with `why` as its detail (`host_launch_query` shows it: a fixed text
    /// naming no path), and in `runtime.log`.
    fn fail_create(&mut self, request: &str, why: &str) {
        if self.work.creates.remove(request).is_none() {
            return;
        }
        self.work.preparing.cancel(request);
        eprintln!("atem runtime: launch {request} failed: {why}");
        let result = (|| -> anyhow::Result<()> {
            let store = self
                .work
                .store
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("no work store"))?;
            let mut record = store
                .launch(request)?
                .ok_or_else(|| anyhow::anyhow!("missing launch"))?;
            record.status.state = LaunchState::Failed;
            record.status.detail = hw::failure_detail_ok(why).then(|| why.to_string());
            store.save_launch(&record)
        })();
        if result.is_err() {
            self.work_fail();
        }
    }

    /// Whether `session` runs in a workspace `route` covers: its workspace
    /// (as recorded) is under a root configured now and, with the route's
    /// `paths`, at or under one of them. A session with no workspace (a
    /// local launch outside every root, or a worker adopted from a build
    /// before workspaces) is no route's.
    pub(in crate::runtime) fn session_in_route(
        &self,
        session: &BrokerSession,
        route: &Route,
    ) -> bool {
        session
            .workspace_id
            .as_ref()
            .is_some_and(|id| self.route_covers(route, id))
    }
}
