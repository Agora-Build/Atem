//! Workspaces in the host-work bridge (designs/agent-workspaces.md §5, §6):
//! where a launch runs, and which sessions a route reaches.
//!
//! - a launch names its workspace ([`WorkspaceSpec`]): a recorded one by
//!   its id, or an existing directory under a root as `{root, path}`
//!   (recorded the first time it is used); `{create}` waits for created
//!   workspaces. It is checked on disk now, its project read from the
//!   directory, and a scoped caller's `projects` scope must hold that
//!   project ([`HostBridge::resolve_workspace`]); its guard and its worker
//!   check it again at the spawn boundary
//!   ([`ResolvedWorkspace::still`], the worker's identity check);
//! - a session's workspace is its record's id (`BrokerSession::workspace_id`,
//!   from its worker's spec and record); a route reaches a session of its
//!   profile's provider whose workspace is under a configured root, and,
//!   with `paths`, under one of them ([`HostBridge::session_in_route`]).
//!
//! Refusals sent to a remote caller name no path: only fixed details
//! ([`crate::runtime::workspaces::PathRefusal::detail`]'s and this
//! module's).
use super::*;
use crate::runtime::host_work::Route;
use crate::runtime::workspaces::{
    Resolved, Roots, StoreError, Validity, WorkspaceDb, WorkspaceRow, project_key, repos_dir,
};
use atem_client::session::workspace::{RootPath, WorkspaceSpec, WorkspaceState};

/// `{create}`, until created workspaces are built.
pub(in crate::runtime) const CREATE_NOT_YET: &str = "creating workspaces isn't available yet";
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
/// The configured roots don't check on disk now.
const ROOTS_UNAVAILABLE: &str = "workspace roots unavailable";
/// A scoped caller's `projects` don't hold the workspace's project.
const OUT_OF_SCOPE: &str = "the workspace's project isn't in the caller's scope";
/// A scoped caller's comparison with the workspace's project is pending.
const SCOPE_PENDING: &str = "the workspace's project is being compared with the caller's scope";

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

/// Why a local launch's workspace isn't taken (`atem message send
/// --launch`): the refusal's own words, for the local sender; one that
/// stands (`forbidden`) apart from one that may clear.
pub(in crate::runtime) fn local_refusal(error: HostWorkError) -> anyhow::Error {
    let detail = error.detail.unwrap_or(error.code);
    match error.code {
        "forbidden" => anyhow::anyhow!("{REFUSED_PREFIX}{detail}"),
        _ => anyhow::anyhow!("the launch's workspace is unavailable now: {detail}"),
    }
}

const REFUSED_PREFIX: &str = "the launch's workspace: ";

/// A send's launch refused for good for its workspace (none named where the
/// route has none, one that isn't there or isn't taken): its context
/// publication isn't tried again.
pub(in crate::runtime) fn launch_refused(detail: &str) -> bool {
    detail == LAUNCH_NEEDS_WORKSPACE
        || detail == CREATE_NOT_YET
        || detail.starts_with(REFUSED_PREFIX)
        || detail.starts_with("--path ")
}

impl HostBridge {
    /// The profile's config directory, where `runtime.toml` is.
    pub fn config_dir(&self) -> &Path {
        &self.work.dir
    }

    /// The runtime's state directory (`<config>/runtime`).
    fn workspace_state(&self) -> PathBuf {
        self.dir.parent().unwrap_or(&self.dir).to_path_buf()
    }

    /// The workspace records, opened once (an error each time it can't
    /// be, logged once).
    pub(in crate::runtime) fn workspace_db(&mut self) -> Option<&WorkspaceDb> {
        if self.work.workspaces.is_none() {
            match WorkspaceDb::open(&self.workspace_state()) {
                Ok(db) => self.work.workspaces = Some(db),
                Err(error) => {
                    static LOGGED: std::sync::Once = std::sync::Once::new();
                    LOGGED.call_once(|| {
                        eprintln!("atem runtime: workspace records unavailable: {error:#}");
                    });
                    return None;
                }
            }
        }
        self.work.workspaces.as_ref()
    }

    /// The workspace `spec` names for a launch by `a`, resolved now
    /// (designs/agent-workspaces.md §4, §5): blocking (the disk and Git).
    ///
    /// - `{id}`: its record, `ready` (a deleted or failed one `forbidden`,
    ///   one being prepared `busy`), its directory checked on disk again
    ///   ([`WorkspaceStore::validated`](crate::runtime::workspaces::WorkspaceStore::validated));
    /// - `{root, path}`: an existing directory under that root
    ///   ([`Roots::existing`]), recorded the first time (the created
    ///   workspace enclosing it, if any, by identity);
    /// - `{create}`: `busy` until created workspaces are built.
    ///
    /// Its project is read from the directory ([`project_key`]); a scoped
    /// caller's `projects` must hold it ([`HostBridge::workspace_in_scope`]),
    /// checked before anything is recorded.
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
                        self.work
                            .spots
                            .insert(row.id.clone(), (row.root.clone(), row.path));
                        (at, Some(row.id))
                    }
                    Validity::Gone => return Err(forbidden(NO_SUCH_WORKSPACE)),
                    Validity::Unusable(refusal) => return Err(forbidden(refusal.detail())),
                }
            }
            WorkspaceSpec::Path(rp) => (
                roots
                    .existing(rp)
                    .map_err(|refusal| forbidden(refusal.detail()))?,
                None,
            ),
        };
        let project = project_key(at.dir());
        self.workspace_in_scope(a, &project)?;
        match recorded {
            Some(id) => Ok(ResolvedWorkspace::of(
                &at,
                id,
                project,
                &self.work.config,
                &self.repos_dir(),
            )),
            None => self.record_workspace(&roots, &at, project),
        }
    }

    /// Atem's bare clones (`<state>/repos`).
    fn repos_dir(&self) -> PathBuf {
        repos_dir(&self.workspace_state())
    }

    /// `at` (of `project`, read from it) as a launch's workspace: recorded
    /// as an existing workspace, or the one whose record it already is
    /// (the created one enclosing it, if any, by identity), launchable.
    /// Needs the records open ([`HostBridge::workspace_db`]); writes no
    /// state of the bridge's (the admission pass reads it so).
    fn workspace_at(
        &self,
        roots: &Roots,
        at: &Resolved,
        project: String,
    ) -> Result<ResolvedWorkspace, HostWorkError> {
        let db = self
            .work
            .workspaces
            .as_ref()
            .ok_or(busy(RECORDS_UNAVAILABLE))?;
        let row = db
            .store()
            .record_existing(roots, at, &project, host_now().wall_ms)
            .map_err(|error| match error {
                StoreError::Busy => busy(RECORD_UNCHECKED),
                StoreError::Db(_) => busy(RECORDS_UNAVAILABLE),
            })?;
        launchable(&row)?;
        Ok(ResolvedWorkspace::of(
            at,
            row.id,
            project,
            &self.work.config,
            &self.repos_dir(),
        ))
    }

    /// [`HostBridge::workspace_at`], the records opened first and the
    /// workspace's spot noted (`spots`).
    fn record_workspace(
        &mut self,
        roots: &Roots,
        at: &Resolved,
        project: String,
    ) -> Result<ResolvedWorkspace, HostWorkError> {
        self.workspace_db().ok_or(busy(RECORDS_UNAVAILABLE))?;
        let workspace = self.workspace_at(roots, at, project)?;
        self.note_spot(&workspace.id);
        Ok(workspace)
    }

    /// Workspace `id`'s spot noted from its record, if not yet.
    fn note_spot(&mut self, id: &str) {
        if self.work.spots.contains_key(id) {
            return;
        }
        let row = self
            .work
            .workspaces
            .as_ref()
            .and_then(|db| db.store().by_id(id).ok().flatten());
        if let Some(row) = row {
            self.work.spots.insert(row.id, (row.root, row.path));
        }
    }

    /// Whether `a`'s scope covers a launch into a workspace of `project`
    /// (designs/agent-workspaces.md §2, "An integration"): its `projects`
    /// scope holds the project's keyed hash (the project kept hashed under
    /// every kid in use from now on, `keep_project`), `busy` while that
    /// comparison is pending; `local`, natives and unscoped callers always.
    fn workspace_in_scope(&mut self, a: &Sender, project: &str) -> Result<(), HostWorkError> {
        let Some(authority) = a.remote() else {
            return Ok(());
        };
        let key = crate::runtime::project_scope::task_project_key(project);
        if authority
            .scope
            .as_ref()
            .is_some_and(|scope| scope.projects.is_some())
        {
            keep_project(&mut self.projects, project);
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
    /// launch's is, [`Roots::locate`]); else `route`'s one `paths` entry
    /// ([`HostBridge::route_spot`]); else the send is refused.
    /// `--create` waits for created workspaces.
    pub(in crate::runtime) fn local_launch_workspace(
        &mut self,
        send: Option<&crate::runtime::collab::SendWorkspace>,
        route: &Route,
    ) -> anyhow::Result<ResolvedWorkspace> {
        use crate::runtime::collab::SendWorkspace;
        let (roots, at) = match send {
            Some(SendWorkspace::Id(id)) => {
                let workspace = self
                    .resolve_workspace(&Sender::Local, &WorkspaceSpec::Id { id: id.clone() })
                    .map_err(local_refusal)?;
                if !self.route_covers(route, &workspace.id) {
                    anyhow::bail!(
                        "{REFUSED_PREFIX}not a workspace route `{}` reaches (its `paths`)",
                        route.id
                    );
                }
                return Ok(workspace);
            }
            Some(SendWorkspace::Create { .. }) => anyhow::bail!(CREATE_NOT_YET),
            Some(SendWorkspace::Path(path)) => {
                let roots = self
                    .work
                    .config
                    .roots()
                    .map_err(|_| local_refusal(busy(ROOTS_UNAVAILABLE)))?;
                let at = crate::runtime::host_work::locate_local(&roots, path).ok_or_else(|| {
                    anyhow::anyhow!(
                        "--path {} names no directory under a workspace root (`atem runtime check` lists them)",
                        path.display()
                    )
                })?;
                (roots, at)
            }
            None => match route.launch_path() {
                Some(path) => self.route_spot(route).ok_or_else(|| {
                    anyhow::anyhow!(
                        "route `{}`'s path {path:?} names no directory under a workspace root",
                        route.id
                    )
                })?,
                None => anyhow::bail!(LAUNCH_NEEDS_WORKSPACE),
            },
        };
        let project = project_key(at.dir());
        let workspace = self
            .record_workspace(&roots, &at, project)
            .map_err(local_refusal)?;
        // The session it starts must be one the route reaches.
        if !self.route_covers(route, &workspace.id) {
            anyhow::bail!(
                "{REFUSED_PREFIX}not a workspace route `{}` reaches (its `paths`)",
                route.id
            );
        }
        Ok(workspace)
    }

    /// Whether `route` reaches a session in workspace `id` (its spot, as
    /// recorded: `session_in_route`'s rule).
    fn route_covers(&self, route: &Route, id: &str) -> bool {
        self.work.spots.get(id).is_some_and(|(root, path)| {
            self.work.config.workspaces.roots.contains(root) && route.covers_path(path)
        })
    }

    /// Where a launch on message through `route` runs when nothing names
    /// its workspace (designs/agent-workspaces.md §6): the route's one
    /// `paths` entry ([`Route::launch_path`]), the existing directory it is
    /// under the first root where it is one; none without one entry, or
    /// with no root holding it.
    fn route_spot(&self, route: &Route) -> Option<(Roots, Resolved)> {
        let path = route.launch_path()?;
        let roots = self.work.config.roots().ok()?;
        let at = roots.configured().into_iter().find_map(|root| {
            roots
                .existing(&RootPath {
                    root,
                    path: path.to_string(),
                })
                .ok()
        })?;
        Some((roots, at))
    }

    /// The workspace a host sender's launch on message through `route`
    /// runs in: the route's own ([`HostBridge::route_spot`]), until a
    /// `select` names one; none without it (the launch is refused,
    /// `forbidden`). Needs the records open (`admit_mail` opens them).
    pub(in crate::runtime) fn host_route_workspace(
        &self,
        route: &Route,
    ) -> Option<ResolvedWorkspace> {
        let (roots, at) = self.route_spot(route)?;
        let project = project_key(at.dir());
        let workspace = self.workspace_at(&roots, &at, project).ok()?;
        // The workspace whose record it is (a created one enclosing it,
        // if any) must be one the route reaches.
        let covered = self
            .work
            .workspaces
            .as_ref()
            .and_then(|db| db.store().by_id(&workspace.id).ok().flatten())
            .is_some_and(|row| route.covers_path(&row.path));
        covered.then_some(workspace)
    }

    /// Workspace `id`'s spot (a session's), noted from its record now.
    pub(in crate::runtime) fn note_workspace(&mut self, id: &str) {
        if self.workspace_db().is_some() {
            self.note_spot(id);
        }
    }

    /// Each live session's workspace spot read from its record when first
    /// seen (`spots`): a record's root and path never change.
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
    /// local launch outside every root) is no route's.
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

/// A send with `--launch` whose route needs a workspace it doesn't name.
pub(in crate::runtime) const LAUNCH_NEEDS_WORKSPACE: &str =
    "--launch needs --workspace, --path or --create";
