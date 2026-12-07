//! Workspaces in the host-work bridge (designs/agent-workspaces.md §5, §6):
//! where a launch runs, and which sessions a route reaches.
//!
//! - a launch names its workspace ([`WorkspaceSpec`]): a recorded one by
//!   its id, or an existing directory under a root as `{root, path}`
//!   (recorded the first time it is used); `{create}` waits for created
//!   workspaces. It is checked on disk now, its project read from the
//!   directory off the pass (ruling R7:
//!   [`DirFactsCache`](crate::runtime::workspace_launch::DirFactsCache);
//!   `busy` while
//!   it's being read), and a scoped caller's `projects` scope must hold
//!   that project; its guard and its worker check it again at the spawn
//!   boundary from fresh content ([`ResolvedWorkspace::still`], the
//!   worker's identity check);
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
//! | a local `atem agent launch` | `workspace_launch::local_workspace` | off the pass already |
//!
//! Refusals sent to a remote caller name no path: only fixed details
//! ([`crate::runtime::workspaces::PathRefusal::detail`]'s and this
//! module's).
use super::*;
use crate::runtime::collab::SendWorkspace;
use crate::runtime::host_work::Route;
use crate::runtime::workspace_launch::{DirFacts, locate_local};
use crate::runtime::workspaces::{
    Resolved, Roots, StoreError, Validity, WorkspaceDb, WorkspaceRow, repos_dir,
};
use atem_client::session::workspace::{RootPath, WorkspaceSpec, WorkspaceState};

/// `{create}`, until created workspaces are built.
pub(in crate::runtime) const CREATE_NOT_YET: &str = "creating workspaces isn't available yet";
/// A workspace whose directory's project is being read off the pass
/// (ruling R7): asked again shortly, it answers.
pub(in crate::runtime) const READING_PROJECT: &str = "reading the workspace's project";
/// A workspace id no live record has (or whose directory is gone).
const NO_SUCH_WORKSPACE: &str = "no such workspace";
/// A recorded workspace that was deleted.
const WORKSPACE_DELETED: &str = "the workspace was deleted";
/// A created workspace whose preparation failed.
const WORKSPACE_FAILED: &str = "the workspace failed to be prepared";
/// A created workspace still being prepared.
const WORKSPACE_PREPARING: &str = "the workspace is being prepared";
/// The workspace records can't be read or written now.
const RECORDS_UNAVAILABLE: &str = "workspace records unavailable";
/// A record that decides which workspace a directory is can't be checked
/// on disk now (`StoreError::Busy`).
const RECORD_UNCHECKED: &str = "the workspace's record can't be checked";
/// A recorded workspace whose directory can't be checked on disk now
/// (`Validity::Unusable`): asked again later, it may be.
const WORKSPACE_UNCHECKED: &str = "the workspace can't be checked now";
/// The configured roots don't check on disk now.
const ROOTS_UNAVAILABLE: &str = "workspace roots unavailable";
/// A scoped caller's `projects` don't hold the workspace's project.
const OUT_OF_SCOPE: &str = "the workspace's project isn't in the caller's scope";
/// A scoped caller's comparison with the workspace's project is pending.
const SCOPE_PENDING: &str = "the workspace's project is being compared with the caller's scope";
/// A send with `--launch` whose route needs a workspace it doesn't name.
pub(in crate::runtime) const LAUNCH_NEEDS_WORKSPACE: &str =
    "--launch needs --workspace, --path or --create";

fn forbidden(detail: &'static str) -> HostWorkError {
    HostWorkError {
        code: "forbidden",
        detail: Some(detail),
    }
}

fn busy(detail: &'static str) -> HostWorkError {
    HostWorkError {
        code: "busy",
        detail: Some(detail),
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
    /// the read of the project waits, the rest may clear.
    fn from(error: HostWorkError) -> Self {
        let detail = error.detail.unwrap_or(error.code);
        match error.code {
            "forbidden" => Self::Refused(format!("the launch's workspace: {detail}")),
            _ if detail == READING_PROJECT => Self::Reading,
            _ => Self::Unavailable(detail),
        }
    }
}

/// What a host sender's launch on message has for a workspace (design II.6;
/// until a `select` names one, the route's own).
pub(in crate::runtime) enum HostLaunchWorkspace {
    Ready(ResolvedWorkspace),
    /// Not now (its project being read, the records or roots unavailable,
    /// a workspace still being prepared): the request waits in the inbox
    /// and is admitted on a later pass.
    Wait,
    /// Never on this route as it stands (no one `paths` entry, a path under
    /// no root, a workspace the route doesn't reach, one deleted or failed):
    /// the recipient is refused `forbidden`, why in `runtime.log`.
    Refused(String),
}

/// Why a route has no directory for a launch ([`HostBridge::route_spot`]).
enum NoSpot {
    /// Not one `paths` entry.
    NoPath,
    /// The roots don't check on disk now.
    RootsUnavailable,
    /// Its one entry is no existing directory under any root.
    Missing(String),
}

impl HostBridge {
    /// The runtime's state directory (`<config>/runtime`).
    fn workspace_state(&self) -> PathBuf {
        self.dir.parent().unwrap_or(&self.dir).to_path_buf()
    }

    /// Atem's bare clones (`<state>/repos`).
    fn repos_dir(&self) -> PathBuf {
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

    /// `at`'s facts (its project, the clones on its way down), read off the
    /// pass (ruling R7): none while they're being read.
    fn dir_facts(&self, at: &Resolved) -> Option<DirFacts> {
        self.work
            .facts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(at, &self.repos_dir())
    }

    /// The facts' finished reads collected, expired answers dropped (each
    /// pass).
    pub(in crate::runtime) fn dir_facts_pass(&mut self) {
        self.work
            .facts
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pass();
    }

    /// The workspace `spec` names for a launch by `a`, resolved now
    /// (designs/agent-workspaces.md §4, §5): the disk now, its project off
    /// the pass (ruling R7: `busy`, "reading the workspace's project",
    /// until read).
    ///
    /// - `{id}`: its record, `ready` (a deleted or failed one `forbidden`,
    ///   one being prepared `busy`), its directory checked on disk again
    ///   ([`WorkspaceStore::validated`](crate::runtime::workspaces::WorkspaceStore::validated));
    /// - `{root, path}`: an existing directory under that root
    ///   ([`Roots::existing`]), recorded the first time (the created
    ///   workspace enclosing it, if any);
    /// - `{create}`: `busy` until created workspaces are built.
    ///
    /// A scoped caller's `projects` must hold its project
    /// ([`HostBridge::workspace_in_scope`]), checked before anything is
    /// recorded (a record of an existing directory is bookkeeping: it is
    /// written before the launch itself is reserved or refused).
    pub(in crate::runtime) fn resolve_workspace(
        &mut self,
        a: &Sender,
        spec: &WorkspaceSpec,
    ) -> Result<ResolvedWorkspace, HostWorkError> {
        let roots = self
            .work
            .config
            .roots()
            .map_err(|_| busy(ROOTS_UNAVAILABLE))?;
        let (at, recorded) = match spec {
            WorkspaceSpec::Create { .. } => return Err(busy(CREATE_NOT_YET)),
            WorkspaceSpec::Id { id } => {
                let validity = {
                    let db = self.workspace_db().ok_or(busy(RECORDS_UNAVAILABLE))?;
                    let store = db.store();
                    let row = store
                        .by_id(id)
                        .map_err(|_| busy(RECORDS_UNAVAILABLE))?
                        .ok_or(forbidden(NO_SUCH_WORKSPACE))?;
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
        let facts = self.dir_facts(&at).ok_or(busy(READING_PROJECT))?;
        self.workspace_in_scope(a, &facts.project)?;
        match recorded {
            Some(id) => Ok(ResolvedWorkspace::of(
                &at,
                id,
                &facts,
                &self.work.config,
                &self.repos_dir(),
            )),
            None => self.record_workspace(&roots, &at, &facts),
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
            .record_existing(roots, at, &facts.project, host_now().wall_ms)
            .map_err(|error| match error {
                StoreError::Busy => busy(RECORD_UNCHECKED),
                StoreError::Db(_) => busy(RECORDS_UNAVAILABLE),
            })?;
        launchable(&row)?;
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
        let roots = self.work.config.roots().ok();
        let row = self.work.workspaces.as_ref().and_then(|db| {
            let store = db.store();
            let row = store.by_id(id).ok().flatten()?;
            if configured.contains(&row.root) {
                return Some(row);
            }
            match roots.as_ref().map(|roots| store.validated(roots, &row)) {
                Some(Ok(Validity::Current { row, .. })) => Some(row),
                _ => Some(row),
            }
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
    fn workspace_in_scope(&mut self, a: &Sender, project: &str) -> Result<(), HostWorkError> {
        let Some(authority) = a.remote() else {
            return Ok(());
        };
        let key = crate::runtime::project_scope::task_project_key(project);
        if projects_scoped(a) {
            self.work.kept_projects.probe(&mut self.projects, project);
        }
        let host = self.host.context().atem_device_id.clone();
        let matches = |entry: &str| self.projects.matches(&key, entry);
        if authority.session_in_scope(&host, &key, &matches) {
            return Ok(());
        }
        // In scope if every comparison still pending matched: it waits.
        if authority.session_in_scope(&host, &key, &|entry| matches(entry).or(Some(true))) {
            return Err(busy(SCOPE_PENDING));
        }
        Err(forbidden(OUT_OF_SCOPE))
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
                let workspace =
                    self.resolve_workspace(&Sender::Local, &WorkspaceSpec::Id { id: id.clone() });
                // Its record's spot is known before its project is: a
                // workspace the route doesn't reach is refused at once.
                if self.work.spots.contains_key(id) && !self.route_covers(route, id) {
                    return Err(not_reached());
                }
                return Ok(workspace?);
            }
            Some(SendWorkspace::Create { .. }) => return Err(Refused(CREATE_NOT_YET.into())),
            Some(SendWorkspace::Path(path)) => {
                let roots = self
                    .work
                    .config
                    .roots()
                    .map_err(|_| Unavailable(ROOTS_UNAVAILABLE))?;
                let at = locate_local(&roots, path).ok_or_else(|| {
                    Refused(format!(
                        "--path {} names no directory under a workspace root (`atem runtime check` lists them)",
                        path.display()
                    ))
                })?;
                (roots, at)
            }
            None => self.route_spot(route).map_err(|why| match why {
                NoSpot::NoPath => Refused(LAUNCH_NEEDS_WORKSPACE.into()),
                NoSpot::RootsUnavailable => Unavailable(ROOTS_UNAVAILABLE),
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
    /// recorded: `session_in_route`'s rule).
    fn route_covers(&self, route: &Route, id: &str) -> bool {
        self.work.spots.get(id).is_some_and(|spot| {
            self.work.config.workspaces.roots.contains(&spot.root) && route.covers_path(&spot.path)
        })
    }

    /// Where a launch on message through `route` runs when nothing names
    /// its workspace (designs/agent-workspaces.md §6): the route's one
    /// `paths` entry ([`Route::launch_path`]), the existing directory it is
    /// under the first root where it is one.
    fn route_spot(&self, route: &Route) -> Result<(Roots, Resolved), NoSpot> {
        let path = route.launch_path().ok_or(NoSpot::NoPath)?;
        let roots = self
            .work
            .config
            .roots()
            .map_err(|_| NoSpot::RootsUnavailable)?;
        let at = roots
            .configured()
            .into_iter()
            .find_map(|root| {
                roots
                    .existing(&RootPath {
                        root,
                        path: path.to_string(),
                    })
                    .ok()
            })
            .ok_or_else(|| NoSpot::Missing(path.to_string()))?;
        Ok((roots, at))
    }

    /// The workspace a host sender's launch on message through `route`
    /// runs in: the route's own ([`HostBridge::route_spot`]), until a
    /// `select` names one; what can clear (its project being read, the
    /// records, the roots, a workspace being prepared) waits, what can't is
    /// refused (design II.6, review I5). Needs the records open
    /// (`admit_mail` opens them).
    pub(in crate::runtime) fn host_route_workspace(&self, route: &Route) -> HostLaunchWorkspace {
        let (roots, at) = match self.route_spot(route) {
            Ok(spot) => spot,
            Err(NoSpot::RootsUnavailable) => return HostLaunchWorkspace::Wait,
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
                    refusal.detail.unwrap_or(refusal.code)
                ));
            }
            Err(_) => return HostLaunchWorkspace::Wait,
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
            _ => HostLaunchWorkspace::Wait,
        }
    }

    /// Workspace `id`'s spot (a session's, just added), from its record as
    /// it is now.
    pub(in crate::runtime) fn note_workspace(&mut self, id: &str) {
        if self.workspace_db().is_some() {
            self.refresh_spot(id);
        }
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
