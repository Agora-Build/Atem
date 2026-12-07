//! `workspace_list` and `workspace_browse` in the host-work bridge
//! (designs/agent-workspaces.md §3, "Finding workspaces", and §4; feature
//! `host.workspaces`): how Astation finds the workspaces a launch may use.
//! Both are reads under the `launch` op, and need the caller to be allowed
//! to launch some profile; `workspace_delete` waits for created
//! workspaces.
//!
//! - `workspace_list`: the host's bounds (its roots as configured, the
//!   repos Atem may clone with their ref patterns) and the workspaces it
//!   knows, each record checked on disk first
//!   ([`WorkspaceStore::validated`](crate::runtime::workspaces::WorkspaceStore::validated):
//!   a gone one retired, one that can't be checked now left out), its
//!   project and Git work read from its directory off the pass
//!   ([`DirFactsCache`](crate::runtime::workspace_launch::DirFactsCache);
//!   never the record's stored key), its live sessions those the caller
//!   may see;
//! - `workspace_browse`: one directory's subdirectories, read off the pass
//!   ([`BrowseCache`]), each marked as the workspace it is and whether a
//!   session the caller may see runs there, when it answers.
//!
//! A directory not read in the last minute (or browsed in the last
//! [`BROWSE_TTL`]) answers `busy` first, with its own detail, while it is
//! read; the client asks again. A caller scoped to `projects` sees only
//! what its scope holds (a directory with no project key, not a Git
//! checkout, is in none), `busy` while that comparison is pending; for a
//! browse, before the first [`MAX_BROWSE`] are cut. Every answer is built
//! by the shared core's builders, and one a reader would refuse is never
//! sent: `busy`, and why in `runtime.log`.
use super::workspace_bridge::{
    InScope, RECORDS_UNAVAILABLE, ROOTS_UNAVAILABLE, Spot, busy, forbidden,
};
use super::*;
use crate::runtime::workspaces::browse::{Scan, scan};
use crate::runtime::workspaces::{DirId, PathRefusal, Resolved, Roots, Validity};
use atem_client::session::workspace::{
    BrowseEntry, MAX_BROWSE, MAX_LIST, MAX_SESSIONS, RepoBound, RootPath, WorkspaceInfo,
};

/// The workspaces' directories being read off the pass (their projects,
/// their Git work): asked again shortly, the list answers.
pub(in crate::runtime) const READING_PROJECTS: &str = "reading the workspaces' projects";
/// The directory browsed being read off the pass: asked again shortly, the
/// browse answers.
pub(in crate::runtime) const READING_DIRECTORY: &str = "reading the directory";
/// A scoped caller's comparisons with the projects it would see pending.
const COMPARING_PROJECTS: &str = "the projects are being compared with the caller's scope";
/// A caller allowed to launch no profile (`workspace_list`,
/// `workspace_browse`).
const NO_PROFILE: &str = "the caller may launch no profile";
/// `workspace_delete`, until created workspaces are built.
pub(in crate::runtime) const DELETE_NOT_YET: &str = "deleting workspaces isn't available yet";
/// A workspace whose Git work couldn't be read: both flags are set, and
/// this is its reason.
const GIT_WORK_UNKNOWN: &str = "its Git state couldn't be read";
/// The most records one list reads, the most recently used first (each is
/// checked on disk on the pass).
const MAX_LIST_SCAN: usize = 1024;
/// The subdirectories a scoped caller's browse compares with its scope, by
/// name, before the first [`MAX_BROWSE`] in its scope are listed (Atem's
/// reading: no cursor; a directory with more lists those among its first
/// [`MAX_SCOPED_SCAN`]).
pub(in crate::runtime) const MAX_SCOPED_SCAN: usize = super::MAX_LISTED_PROJECTS;

/// How long a directory's scan is taken as read: a browse's listing is
/// current to within this.
pub(in crate::runtime) const BROWSE_TTL: Duration = Duration::from_secs(10);
/// The most scans that run at once (each reads a directory and runs Git,
/// bounded; a hung mount holds one): a directory beyond them waits, as one
/// being scanned does.
const MAX_BROWSE_JOBS: usize = 4;
/// The most scans kept.
const MAX_BROWSES: usize = 64;

/// A scan: the directory's identity and how many names it reads.
type BrowseKey = (DirId, usize);
/// What a scan found, or why the directory couldn't be read.
type Scanned = Result<Scan, PathRefusal>;

/// The directories `workspace_browse` names, scanned off the async pass
/// ([`scan`]: the disk, and Git once per checkout, bounded): one job per
/// directory at a time, at most [`MAX_BROWSE_JOBS`] at once, its answer
/// kept [`BROWSE_TTL`] under the directory's identity, and dropped when
/// the directory read is another than the one asked about.
pub(in crate::runtime) struct BrowseCache {
    read: HashMap<BrowseKey, (Instant, Scanned)>,
    jobs: HashMap<BrowseKey, tokio::sync::oneshot::Receiver<Option<Scanned>>>,
    /// Tests: a miss is scanned at once, on the caller's thread.
    #[cfg(test)]
    pub inline: bool,
}

impl BrowseCache {
    pub(in crate::runtime) fn new() -> Self {
        Self {
            read: HashMap::new(),
            jobs: HashMap::new(),
            #[cfg(test)]
            inline: true,
        }
    }

    /// `rp`'s scan (`at`, the directory as the pass resolved it), its
    /// first `limit` names, read within [`BROWSE_TTL`]: none while it is
    /// being read (a job started if none runs, and there is room for one).
    fn get(
        &mut self,
        roots: &Roots,
        rp: &RootPath,
        at: &Resolved,
        limit: usize,
    ) -> Option<Scanned> {
        let key = (at.id(), limit);
        self.collect(&key);
        if let Some((when, scanned)) = self.read.get(&key)
            && when.elapsed() < BROWSE_TTL
        {
            return Some(scanned.clone());
        }
        #[cfg(test)]
        if self.inline {
            let scanned = scan(roots, rp, limit);
            self.read.insert(key, (Instant::now(), scanned.clone()));
            return Some(scanned);
        }
        if !self.jobs.contains_key(&key) && self.jobs.len() < MAX_BROWSE_JOBS {
            let (tx, rx) = tokio::sync::oneshot::channel();
            let (roots, rp) = (roots.clone(), rp.clone());
            let read = move || {
                let scanned = scan(&roots, &rp, limit);
                // The directory read is the one asked about.
                let same = match &scanned {
                    Ok(scan) => scan.id.same(&key.0),
                    Err(_) => true,
                };
                let _ = tx.send(same.then_some(scanned));
            };
            match tokio::runtime::Handle::try_current() {
                Ok(runtime) => drop(runtime.spawn_blocking(read)),
                Err(_) => drop(std::thread::spawn(read)),
            }
            self.jobs.insert(key, rx);
        }
        None
    }

    /// The finished scans collected and the expired ones dropped (each
    /// pass), at most [`MAX_BROWSES`] kept (the oldest go first).
    pub(in crate::runtime) fn pass(&mut self) {
        let keys: Vec<BrowseKey> = self.jobs.keys().copied().collect();
        for key in keys {
            self.collect(&key);
        }
        self.read.retain(|_, (when, _)| when.elapsed() < BROWSE_TTL);
        while self.read.len() > MAX_BROWSES {
            let Some(oldest) = self
                .read
                .iter()
                .min_by_key(|(_, (when, _))| *when)
                .map(|(key, _)| *key)
            else {
                break;
            };
            self.read.remove(&oldest);
        }
    }

    /// `key`'s scan, if it ended: kept (none: the directory changed
    /// meanwhile, or the job went away).
    fn collect(&mut self, key: &BrowseKey) {
        let Some(job) = self.jobs.get_mut(key) else {
            return;
        };
        match job.try_recv() {
            Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {}
            Ok(Some(scanned)) => {
                self.jobs.remove(key);
                self.read.insert(*key, (Instant::now(), scanned));
            }
            Ok(None) | Err(tokio::sync::oneshot::error::TryRecvError::Closed) => {
                self.jobs.remove(key);
            }
        }
    }

    /// Whether a scan of `id` runs (tests).
    #[cfg(test)]
    pub(in crate::runtime) fn scanning(&self, id: &DirId) -> bool {
        self.jobs.keys().any(|(dir, _)| dir == id)
    }
}

impl HostBridge {
    /// Whether `a` may launch some profile ([`HostBridge::profile_allowed`]):
    /// what listing and browsing workspaces need, beside the `launch` op the
    /// channel checks (designs/agent-workspaces.md §4).
    fn may_launch_any(&self, a: &Sender) -> bool {
        self.work
            .config
            .profiles
            .iter()
            .any(|p| self.profile_allowed(p, a, true))
    }

    /// The live sessions `a` may see (`host_routes`' and `list`'s rule: in
    /// its scope, a `projects` scope by the session's launch project).
    fn sessions_seen<'s>(
        &self,
        a: &Sender,
        sessions: &'s BTreeMap<SessionId, BrokerSession>,
    ) -> Vec<&'s BrokerSession> {
        let host_id = self.host.context().atem_device_id.clone();
        sessions
            .values()
            .filter(|s| {
                s.is_live() && authority_session(a, &host_id, s.id.as_str(), &self.projects)
            })
            .collect()
    }

    /// `workspace_list` (designs/agent-workspaces.md §4): the host's bounds
    /// and the workspaces it knows that `a` may use, at most [`MAX_LIST`],
    /// the most recently used (sorted by id in the reply), `more` when it
    /// left others out.
    ///
    /// Each record (of the [`MAX_LIST_SCAN`] most recently used) is checked
    /// on disk first: a gone one is retired, one that can't be checked now
    /// left out, one moved under another spelling of its root followed
    /// there. `root` and `project` are exact filters, both applying when
    /// both are named (Atem's reading); `root` matches the record's root as
    /// configured, `project` its directory's key as read now. A caller
    /// scoped to `projects` sees only the workspaces whose key its scope
    /// holds. `sessions` lists the live sessions there that `a` may see.
    ///
    /// `busy`, "reading the workspaces' projects", while a directory's
    /// project or Git work is being read off the pass (ruling R7; at most
    /// [`MAX_FACT_JOBS`](crate::runtime::workspace_launch::MAX_FACT_JOBS)
    /// at once); `busy` while a scoped caller's comparison is pending.
    pub(in crate::runtime) fn workspace_list(
        &mut self,
        a: &Sender,
        root: Option<&str>,
        project: Option<&str>,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> Result<ResultBody, HostWorkError> {
        use crate::runtime::workspace_launch::{GitWork, MAX_FACT_JOBS};
        if !self.may_launch_any(a) {
            return Err(forbidden(NO_PROFILE));
        }
        let roots = self.work_roots().map_err(|_| busy(ROOTS_UNAVAILABLE))?;
        let mut rows = self
            .workspace_db()
            .ok_or(busy(RECORDS_UNAVAILABLE))?
            .store()
            .list()
            .map_err(|_| busy(RECORDS_UNAVAILABLE))?;
        rows.sort_by(|x, y| y.last_used.cmp(&x.last_used).then_with(|| x.id.cmp(&y.id)));
        let cut = rows.len() > MAX_LIST_SCAN;
        rows.truncate(MAX_LIST_SCAN);
        let mut seen: HashMap<String, Vec<String>> = HashMap::new();
        for s in self.sessions_seen(a, sessions) {
            if let Some(id) = &s.workspace_id {
                seen.entry(id.clone()).or_default().push(s.id.to_string());
            }
        }
        let mut listed: Vec<WorkspaceInfo> = Vec::new();
        let (mut reading, mut pending, mut more) = (0, false, false);
        for row in rows {
            let validity = self
                .work
                .workspaces
                .as_ref()
                .ok_or(busy(RECORDS_UNAVAILABLE))?
                .store()
                .validated(&roots, &row)
                .map_err(|_| busy(RECORDS_UNAVAILABLE))?;
            let Validity::Current { row, at } = validity else {
                continue;
            };
            self.work.spots.insert(row.id.clone(), Spot::from(&row));
            if root.is_some_and(|root| row.root != root) {
                continue;
            }
            let Some(facts) = self.dir_facts_work(&at) else {
                // Read off the pass; once the reads that can run at once
                // are out, the rest wait for the next ask.
                reading += 1;
                if reading >= MAX_FACT_JOBS {
                    break;
                }
                continue;
            };
            if project.is_some_and(|project| facts.project != project) {
                continue;
            }
            match self.project_scope(a, &facts.project, true) {
                InScope::Yes => {}
                InScope::No => continue,
                InScope::Pending => {
                    pending = true;
                    continue;
                }
            }
            if listed.len() == MAX_LIST {
                more = true;
                break;
            }
            let work = facts.work.unwrap_or(GitWork::UNKNOWN);
            let mut ids = seen.get(&row.id).cloned().unwrap_or_default();
            ids.sort();
            ids.truncate(MAX_SESSIONS);
            listed.push(WorkspaceInfo {
                id: row.id,
                root: row.root,
                path: row.path,
                kind: row.kind,
                project: facts.project,
                state: row.state,
                git_ref: row.git_ref,
                branch: row.branch,
                sessions: ids,
                last_used: row.last_used,
                dirty: work.dirty,
                unpushed: work.unpushed,
                reason: row
                    .reason
                    .or_else(|| work.unknown.then(|| GIT_WORK_UNKNOWN.to_string())),
            });
        }
        if reading > 0 {
            return Err(busy(READING_PROJECTS));
        }
        if pending {
            return Err(busy(COMPARING_PROJECTS));
        }
        more |= cut && listed.len() == MAX_LIST;
        let roots = self.work.config.workspaces.roots.clone();
        let repos: Vec<RepoBound> = self
            .work
            .config
            .repos
            .iter()
            .map(|r| RepoBound {
                repo: r.repo.clone(),
                refs: r.refs.clone(),
            })
            .collect();
        let reason = workspaces_unsent_reason(&roots, &repos, &listed, more);
        hw::workspaces_result(roots, repos, listed, more).map_err(|_| {
            self.answer_unsent("workspace_list", reason);
            "busy".into()
        })
    }

    /// `workspace_browse` (designs/agent-workspaces.md §4): the
    /// subdirectories of `{root, path}` (checked as a launch's `{root,
    /// path}` is: `forbidden` with its fixed detail, a path outside the
    /// roots or no directory included), the first [`MAX_BROWSE`] by name,
    /// `more` when it left others out (no cursor). Each says whether it is
    /// a Git checkout with its project key, the workspace it is (by its
    /// record's directory identity) and whether a session `a` may see runs
    /// there. A caller scoped to `projects` sees only the checkouts whose
    /// key its scope holds, compared before the cut among the first
    /// [`MAX_SCOPED_SCAN`] by name.
    ///
    /// `busy`, "reading the directory", while it is scanned off the pass;
    /// `busy` while a scoped caller's comparison is pending.
    pub(in crate::runtime) fn workspace_browse(
        &mut self,
        a: &Sender,
        root: &str,
        path: &str,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> Result<ResultBody, HostWorkError> {
        if !self.may_launch_any(a) {
            return Err(forbidden(NO_PROFILE));
        }
        let roots = self.work_roots().map_err(|_| busy(ROOTS_UNAVAILABLE))?;
        let rp = RootPath {
            root: root.to_string(),
            path: path.to_string(),
        };
        let at = roots
            .existing(&rp)
            .map_err(|refusal| forbidden(refusal.detail()))?;
        let scoped = projects_scoped(a);
        let limit = if scoped { MAX_SCOPED_SCAN } else { MAX_BROWSE };
        let scanned = self
            .work
            .browses
            .get(&roots, &rp, &at, limit)
            .ok_or(busy(READING_DIRECTORY))?;
        let scan = scanned.map_err(|refusal| forbidden(refusal.detail()))?;
        // The records by their directory's device and inode (as stored:
        // a record moved since shows where its identity is).
        let known: HashMap<(u64, u64), (DirId, String)> = self
            .workspace_db()
            .ok_or(busy(RECORDS_UNAVAILABLE))?
            .store()
            .list()
            .map_err(|_| busy(RECORDS_UNAVAILABLE))?
            .into_iter()
            .map(|row| ((row.dir_id.dev, row.dir_id.ino), (row.dir_id, row.id)))
            .collect();
        let live: Vec<DirId> = self
            .sessions_seen(a, sessions)
            .iter()
            .filter_map(|s| std::fs::symlink_metadata(&s.cwd).ok())
            .map(|meta| DirId::of(&meta))
            .collect();
        let mut entries = Vec::new();
        let mut pending = false;
        for subdir in scan.subdirs {
            if scoped {
                let Some(project) = &subdir.project else {
                    continue;
                };
                match self.project_scope(a, project, true) {
                    InScope::Yes => {}
                    InScope::No => continue,
                    InScope::Pending => {
                        pending = true;
                        continue;
                    }
                }
            }
            entries.push(BrowseEntry {
                git: subdir.project.is_some(),
                project: subdir.project,
                workspace_id: known
                    .get(&(subdir.id.dev, subdir.id.ino))
                    .filter(|(id, _)| id.same(&subdir.id))
                    .map(|(_, ws)| ws.clone()),
                in_use: live.iter().any(|id| id.same(&subdir.id)),
                name: subdir.name,
            });
        }
        if pending {
            return Err(busy(COMPARING_PROJECTS));
        }
        let more = entries.len() > MAX_BROWSE || (scan.more && entries.len() >= MAX_BROWSE);
        entries.truncate(MAX_BROWSE);
        let reason = browse_unsent_reason(&entries, more);
        hw::browse_result(rp.root, rp.path, entries, more).map_err(|_| {
            self.answer_unsent("workspace_browse", reason);
            "busy".into()
        })
    }

    /// A result a reader would refuse (`op` answered `busy`): why, in
    /// runtime.log once per distinct reason an hour, at most 32 reasons at
    /// a time (no route's principals, no session's, no path).
    pub(in crate::runtime) fn answer_unsent(&mut self, op: &str, reason: String) {
        let key = format!("{op}: {reason}");
        let now = Instant::now();
        let logged = &mut self.work.routes_unlisted;
        logged.retain(|_, at| now.duration_since(*at) < Duration::from_secs(3600));
        if logged.contains_key(&key) || logged.len() >= 32 {
            return;
        }
        eprintln!("atem runtime: {op} answered busy: {reason}");
        logged.insert(key, now);
    }
}

/// Why a `workspaces` result is one a reader would refuse: the first part
/// that is, by what it is (a workspace by its id, a repo by its key; never
/// a path).
fn workspaces_unsent_reason(
    roots: &[String],
    repos: &[RepoBound],
    workspaces: &[WorkspaceInfo],
    more: bool,
) -> String {
    use atem_client::session::workspace::{MAX_REPOS, MAX_ROOTS, root_ok};
    if roots.len() > MAX_ROOTS || !roots.iter().all(|r| root_ok(r)) {
        return format!("{} roots, not all a reader takes", roots.len());
    }
    if repos.len() > MAX_REPOS {
        return format!("{} repos, more than {MAX_REPOS}", repos.len());
    }
    if let Some(repo) = repos.iter().find(|r| !r.valid()) {
        return format!("repo {} isn't one a reader takes", repo.repo);
    }
    if let Some(workspace) = workspaces.iter().find(|w| !w.valid()) {
        return format!("workspace {} isn't one a reader takes", workspace.id);
    }
    format!("{} workspaces, more {more}", workspaces.len())
}

/// Why a `browse` result is one a reader would refuse (never a name: a
/// position).
fn browse_unsent_reason(entries: &[BrowseEntry], more: bool) -> String {
    match entries.iter().position(|e| !e.valid()) {
        Some(at) => format!("entry {at} isn't one a reader takes"),
        None => format!("{} entries, more {more}", entries.len()),
    }
}
