//! `workspace_list` and `workspace_browse` in the host-work bridge
//! (designs/agent-workspaces.md §3, "Finding workspaces", and §4; feature
//! `host.workspaces`): how Astation finds the workspaces a launch may use.
//! Both are reads under the `launch` op, and need the caller to be allowed
//! to launch some profile (`workspace_delete` is `workspace_lifecycle.rs`').
//!
//! - `workspace_list` ([`ListReads`]): one ask starts a read that the
//!   runtime's pass drives to its end, whatever the client's retry
//!   cadence. A background job (its own connection to the records) checks
//!   each record on disk (`WorkspaceStore::validated`: a gone one retired,
//!   one that can't be checked now left out) and reads each directory's
//!   project key (never the record's stored key, which takes the one
//!   read); a record whose key couldn't be read (a `.git` on the way and
//!   Git failed or ran out of time: ruling R10) is left out of the answer
//!   for every caller, with a `runtime.log` line, and read again by the
//!   next snapshot, never shown under a guessed key. The pass then chooses
//!   the rows (the caller's scope first, then the filters; waiting while a
//!   comparison is pending); a second job reads the chosen rows' Git work.
//!   Nothing of it runs on the pass but the choosing. The answer is kept
//!   for the caller's retries. Git across all of these jobs runs in at
//!   most [`LIST_GIT_PROCESSES`] processes at once.
//! - `workspace_browse` ([`BrowseCache`]): one directory's subdirectories,
//!   scanned off the pass, each marked as the workspace it is and whether
//!   a session the caller may see runs there, when it answers. A checkout
//!   whose key couldn't be read is left out; a plain directory whose
//!   launch key couldn't be read is left out for a caller scoped to
//!   `projects`.
//!
//! One ask drives a read to its end (the pass), and its answer is kept for
//! the client's retries whatever their cadence: a list's [`LIST_KEPT`]
//! after it was first given, a browse's [`BROWSE_TTL`]; either [`LIST_UNASKED`]
//! / [`BROWSE_UNASKED`] after it was read when it never was. Atem's reading,
//! for Astation: an answer nobody asked for meanwhile may be given up to
//! that long after its read began, with project keys that old (a launch
//! reads fresh facts and checks them again at the spawn). A read nobody
//! asked about within [`LIST_UNASKED`] is dropped, in any stage, and a
//! caller holds at most [`MAX_READS_PER_CALLER`] of them.
//!
//! Until a read ends, the request is `busy` with its own detail; the
//! client asks again. Every background read shares the job budget
//! ([`JobBudget`]: given up past its deadline, a bound on those given up).
//! A caller scoped to `projects` sees only what its scope holds, by the
//! project key a launch there takes (`local:<name>` for a plain
//! directory), `busy` while that comparison is pending: the workspaces,
//! the repos, a browse's subdirectories (compared before the first
//! [`MAX_BROWSE`] are cut). Every answer is built by the shared core's
//! builders, and one a reader would refuse is never sent: `busy`, and why
//! in `runtime.log`.
use super::workspace_bridge::{
    InScope, RECORDS_UNAVAILABLE, ROOTS_UNAVAILABLE, Spot, busy, forbidden,
};
use super::*;
use crate::runtime::workspace_launch::{GitWork, Job, JobBudget, Polled, read_all};
use crate::runtime::workspaces::browse::{Scan, scan};
use crate::runtime::workspaces::git::Slots;
use crate::runtime::workspaces::{
    DirId, PathRefusal, Resolved, Roots, Validity, WorkspaceDb, WorkspaceRow, project_key_until,
};
use atem_client::session::workspace::{
    BrowseEntry, MAX_BROWSE, MAX_LIST, MAX_SESSIONS, RepoBound, RootPath, WorkspaceInfo,
};
use std::sync::Arc;

/// A list being read off the pass (its records checked, their projects
/// and Git work read): asked again shortly, it answers.
pub(in crate::runtime) const READING_PROJECTS: &str = "reading the workspaces' projects";
/// The directory browsed being read off the pass: asked again shortly, the
/// browse answers.
pub(in crate::runtime) const READING_DIRECTORY: &str = "reading the directory";
/// A scoped caller's comparisons with the projects it would see pending.
const COMPARING_PROJECTS: &str = "the projects are being compared with the caller's scope";
/// A caller allowed to launch no profile (`workspace_list`,
/// `workspace_browse`).
const NO_PROFILE: &str = "the caller may launch no profile";
/// A workspace whose Git work couldn't be read: both flags are set, and
/// this is its reason.
const GIT_WORK_UNKNOWN: &str = crate::runtime::workspaces::lifecycle::GIT_UNREAD;
/// The most records one list reads, the most recently used first.
const MAX_LIST_SCAN: usize = 1024;
/// The subdirectories a scoped caller's browse compares with its scope, by
/// name, before the first [`MAX_BROWSE`] in its scope are listed (Atem's
/// reading: no cursor; a directory with more lists those among its first
/// [`MAX_SCOPED_SCAN`]).
pub(in crate::runtime) const MAX_SCOPED_SCAN: usize = super::MAX_LISTED_PROJECTS;

/// How long a directory's scan is kept after it was first given: a
/// browse's listing is current to within this (a client retrying slower
/// than the scan takes still gets its answer once).
pub(in crate::runtime) const BROWSE_TTL: Duration = Duration::from_secs(10);
/// A scan never asked for again is dropped after this.
const BROWSE_UNASKED: Duration = Duration::from_secs(300);
/// The most scans that run at once (each reads a directory and runs Git,
/// bounded; one stuck in a disk call is given up at its deadline): a
/// directory beyond them waits, as one being scanned does.
const MAX_BROWSE_JOBS: usize = 4;
/// The most scans kept.
const MAX_BROWSES: usize = 64;

/// A snapshot of the records serves the list reads begun within this of
/// its start.
const SNAPSHOT_REUSE: Duration = Duration::from_secs(10);
/// A list's answer, once given, is kept this long for the caller's retries
/// (a list asked for again later is read again).
pub(in crate::runtime) const LIST_KEPT: Duration = Duration::from_secs(10);
/// A list's answer never asked for again is dropped after this.
const LIST_UNASKED: Duration = Duration::from_secs(300);
/// The most recent changes of the records a list remembers.
const MAX_CHANGES: usize = 256;
/// The most list reads at a time (by caller and filters).
const MAX_LIST_READS: usize = 32;
/// The most list reads one caller (its principal) holds: a fifth, by
/// other filters, is `busy` until one is done and gives way.
const MAX_READS_PER_CALLER: usize = 4;
/// After a list's background read failed or was given up, the next one
/// starts no sooner than this.
const LIST_RETRY: Duration = Duration::from_secs(10);
/// A list's Git, per call and for all of one background job, measured
/// from the job's start (the checks of its records included), with margin
/// under the job's own deadline (`JOB_DEADLINE`, 30 s): what is left then
/// has no key (left out) or unknown Git work.
const LIST_GIT_PER_CALL: Duration = Duration::from_secs(2);
const LIST_GIT_OVERALL: Duration = Duration::from_secs(20);
/// Threads one list read runs Git on.
const LIST_READERS: usize = 8;
/// The most Git processes the list's background jobs run at once, all
/// reads together.
const LIST_GIT_PROCESSES: usize = 8;

/// A scan: the directory's identity and how many names it reads.
/// (and whether the keys a scoped caller compares were read).
type BrowseKey = (DirId, usize, bool);
/// What a scan found, or why the directory couldn't be read.
type Scanned = Result<Scan, PathRefusal>;

/// The directories `workspace_browse` names, scanned off the async pass
/// ([`scan`]: the disk, and Git once per checkout, bounded): one job per
/// directory at a time, at most [`MAX_BROWSE_JOBS`] at once, each given up
/// past its deadline ([`JobBudget`]), its answer kept [`BROWSE_TTL`] under
/// the directory's identity, and dropped when the directory read is
/// another than the one asked about.
pub(in crate::runtime) struct BrowseCache {
    read: HashMap<BrowseKey, Browsed>,
    jobs: HashMap<BrowseKey, Job<Option<Scanned>>>,
    budget: JobBudget,
    /// Tests: a miss is scanned at once, on the caller's thread.
    #[cfg(test)]
    pub inline: bool,
}

/// A scan as kept: when it ended, when it was first given, what it found.
struct Browsed {
    at: Instant,
    given: Option<Instant>,
    scanned: Scanned,
}

impl Browsed {
    /// Whether it is still kept: [`BROWSE_TTL`] after it was first given,
    /// else [`BROWSE_UNASKED`] after it ended.
    fn kept(&self) -> bool {
        match self.given {
            Some(given) => given.elapsed() < BROWSE_TTL,
            None => self.at.elapsed() < BROWSE_UNASKED,
        }
    }
}

impl BrowseCache {
    pub(in crate::runtime) fn new(budget: JobBudget) -> Self {
        Self {
            read: HashMap::new(),
            jobs: HashMap::new(),
            budget,
            #[cfg(test)]
            inline: true,
        }
    }

    /// `rp`'s scan (`at`, the directory as the pass resolved it), its
    /// first `limit` names, with the launch keys a scoped caller compares
    /// when `keys`: the one kept (an answer is first given at this ask and
    /// kept [`BROWSE_TTL`] from it), none while it is being read (a job
    /// started if none runs, and there is room for one; the pass collects
    /// it whether or not the caller asks again).
    fn get(
        &mut self,
        roots: &Roots,
        rp: &RootPath,
        at: &Resolved,
        limit: usize,
        keys: bool,
    ) -> Option<Scanned> {
        let key = (at.id(), limit, keys);
        self.collect(&key);
        if let Some(browsed) = self.read.get_mut(&key) {
            if browsed.kept() {
                browsed.given.get_or_insert_with(Instant::now);
                return Some(browsed.scanned.clone());
            }
            self.read.remove(&key);
        }
        #[cfg(test)]
        if self.inline {
            let scanned = scan(roots, rp, limit, keys);
            self.read.insert(
                key,
                Browsed {
                    at: Instant::now(),
                    given: Some(Instant::now()),
                    scanned: scanned.clone(),
                },
            );
            return Some(scanned);
        }
        if !self.jobs.contains_key(&key) && self.jobs.len() < MAX_BROWSE_JOBS {
            let (roots, rp) = (roots.clone(), rp.clone());
            let job = self.budget.spawn(move || {
                let scanned = scan(&roots, &rp, limit, keys);
                // The directory read is the one asked about.
                let same = match &scanned {
                    Ok(scan) => scan.id.same(&key.0),
                    Err(_) => true,
                };
                same.then_some(scanned)
            });
            if let Some(job) = job {
                self.jobs.insert(key, job);
            }
        }
        None
    }

    /// The finished scans collected (one past its deadline given up) and
    /// the expired ones dropped (each pass), at most [`MAX_BROWSES`] kept
    /// (the oldest go first).
    pub(in crate::runtime) fn pass(&mut self) {
        let keys: Vec<BrowseKey> = self.jobs.keys().copied().collect();
        for key in keys {
            self.collect(&key);
        }
        self.read.retain(|_, browsed| browsed.kept());
        while self.read.len() > MAX_BROWSES {
            let Some(oldest) = self
                .read
                .iter()
                .min_by_key(|(_, browsed)| browsed.at)
                .map(|(key, _)| *key)
            else {
                break;
            };
            self.read.remove(&oldest);
        }
    }

    /// `key`'s scan, if it ended: kept (none: the directory changed
    /// meanwhile, the job went away or was given up).
    fn collect(&mut self, key: &BrowseKey) {
        let Some(job) = self.jobs.get_mut(key) else {
            return;
        };
        match job.poll() {
            Polled::Running => {}
            Polled::Ready(Some(scanned)) => {
                self.jobs.remove(key);
                self.read.insert(
                    *key,
                    Browsed {
                        at: Instant::now(),
                        given: None,
                        scanned,
                    },
                );
            }
            Polled::Ready(None) | Polled::Gone => {
                self.jobs.remove(key);
            }
        }
    }

    /// Every answer given long enough ago to be dropped (tests).
    #[cfg(test)]
    pub(in crate::runtime) fn expire_given(&mut self) {
        for browsed in self.read.values_mut() {
            if let Some(given) = &mut browsed.given {
                *given = Instant::now() - BROWSE_TTL - Duration::from_secs(1);
            }
        }
        self.pass();
    }

    /// Whether a scan of `id` runs (tests).
    #[cfg(test)]
    pub(in crate::runtime) fn scanning(&self, id: &DirId) -> bool {
        self.jobs.keys().any(|(dir, ..)| dir == id)
    }
}

/// One record as a list's background read found it: checked on disk (its
/// row as it is now, its directory resolved) and its directory's project
/// key.
#[derive(Clone)]
struct Listed {
    row: WorkspaceRow,
    at: Resolved,
    project: String,
}

/// The records as one background read found them, the most recently used
/// first, and whether more were left unread ([`MAX_LIST_SCAN`]). A record
/// whose directory's project couldn't be read isn't in it (ruling R10).
struct Snapshot {
    began: Instant,
    rows: Vec<Listed>,
    cut: bool,
    /// Its rows' projects as `projects` scopes key them
    /// (`task_project_key`): held hashed while a read compares them
    /// ([`KeptProjects::pin_lists`]).
    keys: Arc<HashSet<String>>,
}

/// A list read: who asked (its principal) and its filters.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ListKey {
    caller: String,
    root: Option<String>,
    project: Option<String>,
}

/// Where a list read is.
enum ListStage {
    /// Waiting for a snapshot of the records begun no earlier than
    /// [`SNAPSHOT_REUSE`] before the read.
    Snapshot,
    /// Choosing its rows on the pass: the caller's scope, then the
    /// filters (waiting while a comparison is pending: `pending`).
    Select {
        snapshot: Arc<Snapshot>,
        pending: bool,
    },
    /// Reading the chosen rows' Git work off the pass.
    Work {
        rows: Vec<Listed>,
        repos: Vec<RepoBound>,
        more: bool,
        job: Option<Job<Vec<GitWork>>>,
        retry: Instant,
    },
    /// Read: its answer, kept for the caller ([`LIST_KEPT`] once given,
    /// [`LIST_UNASKED`] until then).
    Done {
        at: Instant,
        given: Option<Instant>,
        rows: Vec<(Listed, GitWork)>,
        repos: Vec<RepoBound>,
        more: bool,
    },
}

struct ListRead {
    key: ListKey,
    asker: Sender,
    began: Instant,
    /// When it was last asked about: a read nobody asks about within
    /// [`LIST_UNASKED`] is dropped, in any stage.
    asked: Instant,
    stage: ListStage,
}

/// The list reads under way and done ([`HostBridge::list_reads_pass`]
/// drives them each pass), and the snapshot of the records they share
/// (one background read of them at a time).
pub(in crate::runtime) struct ListReads {
    budget: JobBudget,
    snapshot: Option<Arc<Snapshot>>,
    job: Option<Job<Result<Snapshot, String>>>,
    /// No snapshot read starts before then (after one failed or was given
    /// up).
    retry: Instant,
    /// When the bridge changed the records lately (a workspace recorded, a
    /// session's use), the latest [`MAX_CHANGES`]: a snapshot serves a read
    /// only if none of them fell between its start and the read's.
    changes: std::collections::VecDeque<Instant>,
    /// Why the last snapshot read failed, as runtime.log said.
    failure: Option<String>,
    reads: Vec<ListRead>,
    /// Git across every background job of the lists (their reads' rows'
    /// keys and Git work): [`LIST_GIT_PROCESSES`] at once in all.
    git: Slots,
    /// Tests: a background read runs at once, on the caller's thread.
    #[cfg(test)]
    pub inline: bool,
}

impl ListReads {
    pub(in crate::runtime) fn new(budget: JobBudget) -> Self {
        Self {
            budget,
            snapshot: None,
            job: None,
            retry: Instant::now(),
            changes: std::iter::once(Instant::now()).collect(),
            failure: None,
            reads: Vec::new(),
            git: Slots::new(LIST_GIT_PROCESSES),
            #[cfg(test)]
            inline: true,
        }
    }

    /// Whether the read for `caller` with these filters is done (tests).
    #[cfg(test)]
    pub(in crate::runtime) fn done(
        &self,
        caller: &str,
        root: Option<&str>,
        project: Option<&str>,
    ) -> bool {
        self.reads.iter().any(|r| {
            r.key.caller == caller
                && r.key.root.as_deref() == root
                && r.key.project.as_deref() == project
                && matches!(r.stage, ListStage::Done { .. })
        })
    }

    /// The snapshot read's answer, if it ended: kept, or why it failed
    /// (once in runtime.log), and none for [`LIST_RETRY`].
    fn collect(&mut self) {
        let Some(job) = self.job.as_mut() else {
            return;
        };
        let failed = match job.poll() {
            Polled::Running => return,
            Polled::Ready(Ok(snapshot)) => {
                self.snapshot = Some(Arc::new(snapshot));
                self.failure = None;
                None
            }
            Polled::Ready(Err(why)) => Some(why),
            Polled::Gone => Some("its read took too long".to_string()),
        };
        self.job = None;
        if let Some(why) = failed {
            if self.failure.as_deref() != Some(why.as_str()) {
                eprintln!("atem runtime: workspace_list: the records couldn't be read ({why})");
            }
            self.failure = Some(why);
            self.retry = Instant::now() + LIST_RETRY;
        }
    }

    /// The snapshot that serves a read begun `began`, if one was taken:
    /// begun at most [`SNAPSHOT_REUSE`] before it, with no change of the
    /// records after its start up to the read's (a change after the read
    /// began never holds it back; one before it is always seen).
    fn serving(&self, began: Instant) -> Option<Arc<Snapshot>> {
        self.snapshot
            .as_ref()
            .filter(|s| {
                s.began + SNAPSHOT_REUSE >= began
                    && !self.changes.iter().any(|c| *c > s.began && *c <= began)
            })
            .cloned()
    }

    /// The bridge changed the records (a workspace recorded, a session's
    /// use): reads begun from now take a snapshot begun after it, and an
    /// answer already given isn't given again (an answer not yet given
    /// is, as read: its read began before the change).
    pub(in crate::runtime) fn records_changed(&mut self) {
        self.changes.push_back(Instant::now());
        while self.changes.len() > MAX_CHANGES {
            self.changes.pop_front();
        }
        self.reads
            .retain(|r| !matches!(r.stage, ListStage::Done { given: Some(_), .. }));
    }

    /// How many reads are held (tests).
    #[cfg(test)]
    pub(in crate::runtime) fn held(&self) -> usize {
        self.reads.len()
    }

    /// An empty snapshot begun `began` taken (tests).
    #[cfg(test)]
    pub(in crate::runtime) fn seed(&mut self, began: Instant) {
        self.snapshot = Some(Arc::new(Snapshot {
            began,
            rows: Vec::new(),
            cut: false,
            keys: Default::default(),
        }));
    }

    /// Whether the snapshot taken serves a read begun `began` (tests).
    #[cfg(test)]
    pub(in crate::runtime) fn serves(&self, began: Instant) -> bool {
        self.serving(began).is_some()
    }

    /// Every answer first given long enough ago to be dropped (tests).
    #[cfg(test)]
    pub(in crate::runtime) fn pretend_kept_out(&mut self) {
        for read in &mut self.reads {
            if let ListStage::Done {
                given: Some(given), ..
            } = &mut read.stage
            {
                *given = Instant::now() - LIST_KEPT - Duration::from_secs(1);
            }
        }
    }

    /// Every read last asked about long enough ago to be dropped (tests).
    #[cfg(test)]
    pub(in crate::runtime) fn pretend_unasked(&mut self) {
        for read in &mut self.reads {
            read.asked = Instant::now() - LIST_UNASKED - Duration::from_secs(1);
        }
    }

    /// Every read and snapshot forgotten (tests: what's on disk changed).
    #[cfg(test)]
    pub(in crate::runtime) fn forget(&mut self) {
        self.reads.clear();
        self.snapshot = None;
    }

    /// A snapshot read of the records (`state`'s, under `roots`), unless
    /// one runs or is due later.
    fn start_snapshot(&mut self, state: PathBuf, roots: Roots) {
        if self.job.is_some() || Instant::now() < self.retry {
            return;
        }
        #[cfg(test)]
        if self.inline {
            match read_records(&state, &roots, &self.git) {
                Ok(snapshot) => self.snapshot = Some(Arc::new(snapshot)),
                Err(why) => {
                    self.failure = Some(why);
                    self.retry = Instant::now() + LIST_RETRY;
                }
            }
            return;
        }
        let slots = self.git.clone();
        self.job = self
            .budget
            .spawn(move || read_records(&state, &roots, &slots));
    }
}

/// The records of `state` read off the pass, the [`MAX_LIST_SCAN`] most
/// recently used: each checked on disk (`validated`, in this connection's
/// own short transactions: a gone one retired, one moved under another
/// spelling of its root followed, one that can't be checked now left out),
/// each directory's project key read ([`LIST_READERS`] at a time, in
/// `slots` all together, Git within [`LIST_GIT_PER_CALL`] and until
/// [`LIST_GIT_OVERALL`] from the job's start) and written to its record
/// (only a key that was read, ruling R10). A record whose key couldn't be
/// read is left out, once in runtime.log. Blocking.
fn read_records(state: &Path, roots: &Roots, slots: &Slots) -> Result<Snapshot, String> {
    let began = Instant::now();
    let deadline = began + LIST_GIT_OVERALL;
    let db = WorkspaceDb::open(state).map_err(|e| format!("{e:#}"))?;
    let store = db.store();
    let mut rows = store.list().map_err(|e| e.to_string())?;
    rows.sort_by(|x, y| y.last_used.cmp(&x.last_used).then_with(|| x.id.cmp(&y.id)));
    let cut = rows.len() > MAX_LIST_SCAN;
    rows.truncate(MAX_LIST_SCAN);
    let mut current = Vec::with_capacity(rows.len());
    for row in rows {
        if let Validity::Current { row, at } =
            store.validated(roots, &row).map_err(|e| e.to_string())?
        {
            current.push((row, at));
        }
    }
    let read = read_all(&current, LIST_READERS, |(_, at)| {
        project_key_until(at, LIST_GIT_PER_CALL, Some(deadline), Some(slots))
    });
    let mut listed = Vec::with_capacity(current.len());
    for ((row, at), key) in current.into_iter().zip(read) {
        let Some(project) = key.into_key() else {
            log_unread(&row.id);
            continue;
        };
        if row.project != project {
            let _ = store.set_project(at.id(), &project);
        }
        listed.push(Listed { row, at, project });
    }
    let keys = listed
        .iter()
        .map(|l| crate::runtime::project_scope::task_project_key(&l.project))
        .collect();
    Ok(Snapshot {
        began,
        rows: listed,
        cut,
        keys: Arc::new(keys),
    })
}

/// A record left out of a list for want of its project: one runtime.log
/// line per record an hour, at most 1,024 records remembered.
fn log_unread(id: &str) {
    use std::sync::{Mutex, OnceLock};
    static LOGGED: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();
    let mut logged = LOGGED
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    logged.retain(|_, at| now.duration_since(*at) < Duration::from_secs(3600));
    if logged.contains_key(id) || logged.len() >= 1024 {
        return;
    }
    eprintln!(
        "atem runtime: workspace_list: record {id:?} left out: its project couldn't be read (Git failed, ran out of time or was cut short); read again with the next snapshot"
    );
    logged.insert(id.to_string(), now);
}

/// The Git work of `rows` read off the pass ([`LIST_READERS`] at a time, in
/// `slots` all together, within [`LIST_GIT_PER_CALL`] and until
/// [`LIST_GIT_OVERALL`] from the job's start; a row left then, unknown when
/// it is in Git). Blocking.
fn read_work(rows: &[Listed], slots: &Slots) -> Vec<GitWork> {
    let deadline = Instant::now() + LIST_GIT_OVERALL;
    read_all(rows, LIST_READERS, |l| {
        GitWork::read(
            &l.at,
            LIST_GIT_PER_CALL,
            deadline,
            Some(slots),
            crate::runtime::workspace_launch::TagStart::of(&l.row),
        )
    })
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
    /// The ask starts a read the pass drives to its end
    /// ([`HostBridge::list_reads_pass`]): `busy`, "reading the workspaces'
    /// projects", until it is done; then its answer, kept for retries. Its
    /// rows are checked again for `a`'s scope as it is now (one no longer
    /// in it left out, `busy` while a comparison is pending), and its
    /// sessions are those live now that `a` may see.
    pub(in crate::runtime) fn workspace_list(
        &mut self,
        a: &Sender,
        root: Option<&str>,
        project: Option<&str>,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> Result<ResultBody, HostWorkError> {
        if !self.may_launch_any(a) {
            return Err(forbidden(NO_PROFILE));
        }
        self.work_roots().map_err(|_| busy(ROOTS_UNAVAILABLE))?;
        let key = ListKey {
            caller: a.name(),
            root: root.map(str::to_string),
            project: project.map(str::to_string),
        };
        if let Some(read) = self.work.lists.reads.iter_mut().find(|r| r.key == key) {
            read.asked = Instant::now();
        } else {
            let reads = &mut self.work.lists.reads;
            // Room, for the caller and in all: its own oldest read done
            // goes first, then the oldest of all.
            let mine = reads.iter().filter(|r| r.key.caller == key.caller).count();
            if mine >= MAX_READS_PER_CALLER
                && !drop_oldest_done(reads, |r| r.key.caller == key.caller)
            {
                return Err(busy(READING_PROJECTS));
            }
            if reads.len() >= MAX_LIST_READS && !drop_oldest_done(reads, |_| true) {
                return Err(busy(READING_PROJECTS));
            }
            reads.push(ListRead {
                key: key.clone(),
                asker: a.clone(),
                began: Instant::now(),
                asked: Instant::now(),
                stage: ListStage::Snapshot,
            });
            // Started at once (the pass goes on with it either way).
            self.list_reads_pass();
        }
        let Some(read) = self.work.lists.reads.iter_mut().find(|r| r.key == key) else {
            return Err(busy(READING_PROJECTS));
        };
        if let ListStage::Select { pending: true, .. } = read.stage {
            return Err(busy(COMPARING_PROJECTS));
        }
        let ListStage::Done {
            rows,
            repos,
            more,
            given,
            ..
        } = &mut read.stage
        else {
            return Err(busy(READING_PROJECTS));
        };
        given.get_or_insert_with(Instant::now);
        let (rows, repos, more) = (rows.clone(), repos.clone(), *more);
        self.list_answer(a, rows, repos, more, sessions)
    }

    /// A list read's answer for `a` now: its rows and repos still in `a`'s
    /// scope (`busy` while a comparison is pending), each row with the
    /// live sessions there `a` may see.
    fn list_answer(
        &mut self,
        a: &Sender,
        rows: Vec<(Listed, GitWork)>,
        repos: Vec<RepoBound>,
        more: bool,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> Result<ResultBody, HostWorkError> {
        let mut seen: HashMap<String, Vec<String>> = HashMap::new();
        for s in self.sessions_seen(a, sessions) {
            if let Some(id) = &s.workspace_id {
                seen.entry(id.clone()).or_default().push(s.id.to_string());
            }
        }
        let mut pending = false;
        let mut listed = Vec::with_capacity(rows.len());
        for (l, work) in rows {
            match self.project_scope(a, &l.project, true) {
                InScope::Yes => {}
                InScope::No => continue,
                InScope::Pending => {
                    pending = true;
                    continue;
                }
            }
            let mut ids = seen.get(&l.row.id).cloned().unwrap_or_default();
            ids.sort();
            ids.truncate(MAX_SESSIONS);
            let row = l.row;
            listed.push(WorkspaceInfo {
                id: row.id,
                root: row.root,
                path: row.path,
                kind: row.kind,
                project: l.project,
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
        let repos = match self.repos_in_scope(a, repos) {
            Some(repos) if !pending => repos,
            _ => return Err(busy(COMPARING_PROJECTS)),
        };
        // A row left out now: the list is no longer full.
        let more = more && listed.len() == MAX_LIST;
        let roots = self.work.config.workspaces.roots.clone();
        let reason = workspaces_unsent_reason(&roots, &repos, &listed);
        hw::workspaces_result(roots, repos, listed, more).map_err(|_| {
            self.answer_unsent("workspace_list", reason);
            "busy".into()
        })
    }

    /// `repos` a caller may see: every one to a caller not scoped to
    /// `projects` (the host's bounds), else only those whose key (a project
    /// key) its scope holds (Atem's reading, for Astation); none while a
    /// comparison is pending.
    fn repos_in_scope(&mut self, a: &Sender, repos: Vec<RepoBound>) -> Option<Vec<RepoBound>> {
        if !projects_scoped(a) {
            return Some(repos);
        }
        let mut pending = false;
        let mut kept = Vec::with_capacity(repos.len());
        for repo in repos {
            match self.project_scope(a, &repo.repo, true) {
                InScope::Yes => kept.push(repo),
                InScope::No => {}
                InScope::Pending => pending = true,
            }
        }
        (!pending).then_some(kept)
    }

    /// The list reads, driven each pass (and at the ask that starts one):
    /// a snapshot of the records read off the pass when a read waits for
    /// one; each read's rows chosen on the pass (`a`'s scope first, so a
    /// pending comparison never tells whether a filtered project exists,
    /// then the filters), the chosen rows' Git work read off the pass; an
    /// answer dropped [`LIST_KEPT`] after it was first given, or
    /// [`LIST_UNASKED`] after it was read when never given. No record's
    /// directory is read on the pass.
    pub(in crate::runtime) fn list_reads_pass(&mut self) {
        self.work.lists.collect();
        let mut reads = std::mem::take(&mut self.work.lists.reads);
        reads.retain(|r| {
            r.asked.elapsed() < LIST_UNASKED
                && match &r.stage {
                    ListStage::Done { at, given, .. } => match given {
                        Some(given) => given.elapsed() < LIST_KEPT,
                        None => at.elapsed() < LIST_UNASKED,
                    },
                    _ => true,
                }
        });
        let mut served = None;
        let mut waiting = false;
        for read in &mut reads {
            if matches!(read.stage, ListStage::Snapshot) {
                match self.work.lists.serving(read.began) {
                    Some(snapshot) => {
                        served = Some(snapshot.clone());
                        read.stage = ListStage::Select {
                            snapshot,
                            pending: false,
                        };
                    }
                    None => waiting = true,
                }
            }
        }
        if waiting && let Ok(roots) = self.work_roots() {
            let state = self.workspace_state();
            self.work.lists.start_snapshot(state, roots);
            // Read at once (tests): taken by the reads waiting for it.
            if let Some(snapshot) = self.work.lists.serving(Instant::now()) {
                for read in &mut reads {
                    if matches!(read.stage, ListStage::Snapshot) {
                        served = Some(snapshot.clone());
                        read.stage = ListStage::Select {
                            snapshot: snapshot.clone(),
                            pending: false,
                        };
                    }
                }
            }
        }
        // A snapshot taken up: the sessions' spots follow its records.
        if let Some(snapshot) = served {
            for l in &snapshot.rows {
                self.work.spots.insert(l.row.id.clone(), Spot::from(&l.row));
            }
        }
        for read in &mut reads {
            if let ListStage::Select { snapshot, .. } = &read.stage {
                let snapshot = snapshot.clone();
                read.stage = match self.list_select(read, &snapshot) {
                    Some((rows, repos, more)) => ListStage::Work {
                        rows,
                        repos,
                        more,
                        job: None,
                        retry: Instant::now(),
                    },
                    None => ListStage::Select {
                        snapshot,
                        pending: true,
                    },
                };
            }
            if let ListStage::Work { .. } = read.stage {
                self.list_work(read);
            }
        }
        // The projects a read still compares stay hashed meanwhile, however
        // many others a scoped caller's lists and browses compare.
        let mut pins: Vec<Arc<HashSet<String>>> = Vec::new();
        for read in &reads {
            if let ListStage::Select { snapshot, .. } = &read.stage
                && !pins.iter().any(|p| Arc::ptr_eq(p, &snapshot.keys))
            {
                pins.push(snapshot.keys.clone());
            }
        }
        self.work.kept_projects.pin_lists(pins);
        self.work.lists.reads = reads;
    }

    /// `read`'s rows chosen from `snapshot` on the pass: the caller's
    /// scope first (none while a comparison is pending, every row's
    /// compared so its hash is made), then the root and project filters,
    /// the first [`MAX_LIST`], `more` when another followed (or the
    /// snapshot left records unread); its repos in the caller's scope.
    #[allow(clippy::type_complexity)]
    fn list_select(
        &mut self,
        read: &ListRead,
        snapshot: &Snapshot,
    ) -> Option<(Vec<Listed>, Vec<RepoBound>, bool)> {
        let a = &read.asker;
        let mut rows = Vec::new();
        let (mut pending, mut more) = (false, false);
        for l in &snapshot.rows {
            // A root is never a workspace: a record of a root itself (an
            // earlier build of this one recorded some) is never listed.
            if l.row.path.is_empty()
                || read
                    .key
                    .root
                    .as_ref()
                    .is_some_and(|root| &l.row.root != root)
            {
                continue;
            }
            match self.project_scope(a, &l.project, true) {
                InScope::Yes => {}
                InScope::No => continue,
                InScope::Pending => {
                    pending = true;
                    continue;
                }
            }
            if read.key.project.as_ref().is_some_and(|p| &l.project != p) {
                continue;
            }
            if rows.len() == MAX_LIST {
                more = true;
                break;
            }
            rows.push(l.clone());
        }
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
        let repos = self.repos_in_scope(a, repos);
        if pending {
            return None;
        }
        more |= snapshot.cut && rows.len() == MAX_LIST;
        Some((rows, repos?, more))
    }

    /// A read in its `Work` stage: its rows' Git work read off the pass
    /// (a job started, or collected; one that failed or was given up
    /// started again after [`LIST_RETRY`]), then done.
    fn list_work(&mut self, read: &mut ListRead) {
        let ListStage::Work {
            rows,
            repos,
            more,
            job,
            retry,
        } = &mut read.stage
        else {
            return;
        };
        if job.is_none() && Instant::now() >= *retry {
            #[cfg(test)]
            if self.work.lists.inline {
                let works = read_work(rows, &self.work.lists.git);
                note_safety(&mut self.work.lifecycle, rows, &works);
                read.stage = ListStage::Done {
                    at: Instant::now(),
                    given: None,
                    rows: std::mem::take(rows).into_iter().zip(works).collect(),
                    repos: std::mem::take(repos),
                    more: *more,
                };
                return;
            }
            let (chosen, slots) = (rows.clone(), self.work.lists.git.clone());
            *job = self
                .work
                .lists
                .budget
                .spawn(move || read_work(&chosen, &slots));
        }
        let Some(running) = job.as_mut() else {
            return;
        };
        match running.poll() {
            Polled::Running => {}
            Polled::Ready(works) => {
                note_safety(&mut self.work.lifecycle, rows, &works);
                read.stage = ListStage::Done {
                    at: Instant::now(),
                    given: None,
                    rows: std::mem::take(rows).into_iter().zip(works).collect(),
                    repos: std::mem::take(repos),
                    more: *more,
                };
            }
            Polled::Gone => {
                *job = None;
                *retry = Instant::now() + LIST_RETRY;
            }
        }
    }

    /// `workspace_browse` (designs/agent-workspaces.md §4): the
    /// subdirectories of `{root, path}` (checked as a launch's `{root,
    /// path}` is: `forbidden` with its fixed detail, a path outside the
    /// roots or no directory included), the first [`MAX_BROWSE`] by name,
    /// `more` when it left others out (no cursor). Each says whether it is
    /// a Git checkout with its project key, the workspace it is (by its
    /// record's directory identity) and whether a session `a` may see runs
    /// there. A caller scoped to `projects` sees only the subdirectories
    /// whose key (the one a launch there takes: `local:<name>` for a plain
    /// directory) its scope holds, compared before the cut among the first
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
            .get(&roots, &rp, &at, limit, scoped)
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
        if scoped {
            // Compared all at once: none is forgotten for room meanwhile.
            let keys = scan
                .subdirs
                .iter()
                .filter_map(|s| s.key.as_deref())
                .map(crate::runtime::project_scope::task_project_key)
                .collect();
            self.work.kept_projects.pin_browse(keys);
        }
        for subdir in scan.subdirs {
            // The key a launch there takes (`local:<name>` for a plain
            // directory), as a list and a launch compare it. One that
            // couldn't be read (a `.git` on the way, Git failed) is never
            // guessed: left out for a scoped caller.
            if scoped {
                let Some(key) = &subdir.key else {
                    continue;
                };
                match self.project_scope(a, key, true) {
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
        let reason = browse_unsent_reason(&entries);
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

/// What a list read of each created Git workspace's work (`rows`, `works`)
/// says of it, for `atem status`: not safe to remove when uncommitted,
/// unpushed or unknown.
fn note_safety(
    lifecycle: &mut crate::runtime::workspaces::lifecycle::Lifecycle,
    rows: &[Listed],
    works: &[GitWork],
) {
    use atem_client::session::workspace::{WorkspaceKind, WorkspaceState};
    for (l, work) in rows.iter().zip(works) {
        if l.row.kind == WorkspaceKind::Created
            && l.row.repo.is_some()
            && l.row.state == WorkspaceState::Ready
        {
            lifecycle.note_safety(&l.row.id, work.dirty || work.unpushed || work.unknown);
        }
    }
}

/// The oldest read done among those `of` takes dropped: whether there was
/// one.
fn drop_oldest_done(reads: &mut Vec<ListRead>, of: impl Fn(&ListRead) -> bool) -> bool {
    let oldest = reads
        .iter()
        .enumerate()
        .filter(|(_, r)| of(r) && matches!(r.stage, ListStage::Done { .. }))
        .min_by_key(|(_, r)| r.began)
        .map(|(i, _)| i);
    match oldest {
        Some(i) => {
            reads.remove(i);
            true
        }
        None => false,
    }
}

/// Why a `workspaces` result is one a reader would refuse: the first part
/// that is, by what it is (a workspace by its id, a repo by its key; never
/// a path).
fn workspaces_unsent_reason(
    roots: &[String],
    repos: &[RepoBound],
    workspaces: &[WorkspaceInfo],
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
    "the result's bounds".into()
}

/// Why a `browse` result is one a reader would refuse (never a name: a
/// position).
fn browse_unsent_reason(entries: &[BrowseEntry]) -> String {
    match entries.iter().position(|e| !e.valid()) {
        Some(at) => format!("entry {at} isn't one a reader takes"),
        None => "the result's bounds".into(),
    }
}
