//! Where a launch runs (designs/agent-workspaces.md §5): a workspace as a
//! launch resolved it, what its directory's content says, and the
//! directory a local launch belongs to.
//!
//! - [`DirFacts`]: a directory's project key (Git, bounded; none when it
//!   couldn't be read, never a guess: ruling R10) and Atem's clones on its
//!   way down from `/`, read off the async pass ([`DirFactsCache`]: one
//!   job per directory, the answer kept 60 s, 10 s without a project,
//!   keyed by the directory's identity); [`GitWork`], what a list shows of a
//!   checkout's work; [`JobBudget`], the deadline and the bound every
//!   background read of the workspaces shares;
//! - [`ResolvedWorkspace`]: a launch's workspace as resolved from those
//!   facts, checked again at the spawn boundary from fresh content
//!   ([`ResolvedWorkspace::still`]: the same directory, project and agent
//!   configuration decision);
//! - [`local_launch`]: the workspace a local launch's directory is in, and
//!   whether a clone's own agent configuration loads there (blocking, off
//!   the pass).
//!
//! Which of these a request or a send names, and what it may do, is the
//! bridge's (`workspace_bridge.rs`).
use super::host_work::Config;
use super::workspaces::git::{Groups, Slots};
use super::workspaces::{
    DirId, KeyRead, PROJECT_KEY_TIMEOUT, Resolved, Roots, bare_name, created_clones_on,
    git_on_the_way, project_key, project_key_in,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// What a directory's content says, read off the async pass
/// ([`DirFacts::read`]): its project key (none when it couldn't be read,
/// ruling R10: never guessed), and each of Atem's clones from `/` down to
/// it (the bare clone's `<slug>-<8 hex>.git`; none for a `.git` file
/// another user owns, whose repo can't be told). A list reads its
/// workspaces' Git work on its own ([`GitWork`], `workspace_requests.rs`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirFacts {
    pub project: Option<String>,
    clones: Vec<Option<String>>,
}

impl DirFacts {
    /// `at`'s, read now: its project key ([`project_key`]: Git, bounded;
    /// none for [`KeyRead::Unknown`]) and the clones on its way down
    /// ([`created_clones_on`](super::workspaces::created_clones_on), Atem's
    /// in `repos_dir`). Blocking (Git and the disk).
    pub fn read(at: &Resolved, repos_dir: &Path) -> DirFacts {
        DirFacts {
            project: project_key(at).into_key(),
            clones: clones_of(at, repos_dir),
        }
    }

    /// Whether a launch there leaves the repo's own agent configuration out
    /// under `config` (ruling R6: [`repo_config_off`]'s rule, on these
    /// facts).
    pub fn repo_config_off(&self, config: &Config) -> bool {
        clones_off(config, &self.clones)
    }

    /// Facts given as they are (tests).
    #[cfg(test)]
    pub fn of(project: &str, clones: &[Option<&str>]) -> DirFacts {
        DirFacts {
            project: Some(project.into()),
            clones: clones.iter().map(|c| c.map(str::to_string)).collect(),
        }
    }
}

/// A directory's Git work, as `workspace_list` shows it
/// (designs/agent-workspaces.md §4): uncommitted work (tracked changes, or
/// untracked files that aren't ignored) and commits its checkout reaches
/// that are on no remote branch; none outside Git.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GitWork {
    pub dirty: bool,
    pub unpushed: bool,
    /// Git couldn't tell (a timeout, an error): both read as there, never
    /// as safe.
    pub unknown: bool,
}

impl GitWork {
    /// What Git couldn't tell: both there.
    pub const UNKNOWN: GitWork = GitWork {
        dirty: true,
        unpushed: true,
        unknown: true,
    };

    /// `at`'s, read now (Git, each call within `per_call` and none past
    /// `deadline`, and with `slots` only in one of them, waited for until
    /// `deadline`). `core.fsmonitor=false` stops the fsmonitor hook only:
    /// the repository's own local configuration (`.git/config`, which a
    /// clone never takes from its remote) still applies, so `git status`
    /// may run the clean and process filters it names, and with
    /// `--ignore-submodules=none` it reads each submodule too. Only a
    /// directory with no `.git` from it
    /// up to its root is outside Git (none; roots bound the search: one
    /// above the root isn't looked at, and no Git runs). Inside Git,
    /// whatever Git can't tell (a failure, a timeout, the deadline, no
    /// slot: a worktree whose gitdir is gone, a repository another user
    /// owns or a damaged one) is [`GitWork::UNKNOWN`], never clean; a
    /// repository with no commit has none unpushed. With `start`, a created
    /// workspace made from a tag ([`TagStart`]), what the commit it started
    /// from reaches counts as pushed too, while that tag (as the repository
    /// has it now: a removal fetches it first) still names that commit (a
    /// checkout at a tag on no branch, never moved, holds nothing unpushed);
    /// a tag moved or gone leaves the rule without it. One made from a
    /// branch has none: `--remotes` alone. Blocking.
    pub fn read(
        at: &Resolved,
        per_call: Duration,
        deadline: Instant,
        slots: Option<&Slots>,
        start: Option<TagStart<'_>>,
    ) -> GitWork {
        Self::read_into(at, per_call, deadline, slots, start, None)
    }

    /// [`GitWork::read`], with what the work is listed (a created
    /// workspace's removal: what it would lose, `lifecycle.rs`): its
    /// uncommitted entries and its unpushed commits, the first
    /// [`MAX_LISTED`] of each, and how many there are. Nothing is listed
    /// when Git couldn't tell. `start` as [`GitWork::read`] takes it. Its
    /// Git calls counted in `groups` (killed with them at an orderly stop).
    /// Blocking.
    pub fn listed(
        at: &Resolved,
        per_call: Duration,
        deadline: Instant,
        groups: Option<&Groups>,
        start: Option<TagStart<'_>>,
    ) -> (GitWork, WorkList) {
        let mut list = WorkList::default();
        let work = Self::read_into(
            at,
            per_call,
            deadline,
            None,
            start,
            Some((&mut list, groups)),
        );
        if work.unknown {
            list = WorkList::default();
        }
        (work, list)
    }

    /// Whether `at`'s work is still what `list` read (a removal checks just
    /// before): the same `git status` and the same `HEAD`; never when the
    /// listing was cut (its status beyond Git's output bound can't be
    /// compared). Blocking.
    pub fn still(
        at: &Resolved,
        list: &WorkList,
        per_call: Duration,
        groups: Option<&Groups>,
    ) -> bool {
        use super::workspaces::git::run_in;
        if list.files_cut {
            return false;
        }
        let head = ["rev-parse", "--verify", "--quiet", "HEAD"];
        run_in(at.dir(), &STATUS, per_call, groups).is_ok_and(|status| status == list.status)
            && run_in(at.dir(), &head, per_call, groups)
                .ok()
                .map(|h| h.trim().to_string())
                == list.head
    }

    fn read_into(
        at: &Resolved,
        per_call: Duration,
        deadline: Instant,
        slots: Option<&Slots>,
        start: Option<TagStart<'_>>,
        listing: Option<(&mut WorkList, Option<&Groups>)>,
    ) -> GitWork {
        use super::workspaces::git::{GitError, MAX_OUTPUT};
        let (mut list, groups) = match listing {
            Some((list, groups)) => (Some(list), groups),
            None => (None, None),
        };
        let run = |dir: &Path, args: &[&str], timeout: Duration| {
            super::workspaces::git::run_in(dir, args, timeout, groups)
        };
        if !git_on_the_way(at) {
            return GitWork::default();
        }
        let _slot = match slots {
            Some(slots) => match slots.take(deadline) {
                Some(slot) => Some(slot),
                None => return GitWork::UNKNOWN,
            },
            None => None,
        };
        let left = || per_call.min(deadline.saturating_duration_since(Instant::now()));
        if left().is_zero() {
            return GitWork::UNKNOWN;
        }
        match run(at.dir(), &["rev-parse", "--is-inside-work-tree"], left()) {
            Ok(inside) if inside.trim() == "true" => {}
            // A `.git` on the way that isn't a work tree's.
            _ => return GitWork::UNKNOWN,
        }
        let dirty = match run(at.dir(), &STATUS, left()) {
            Ok(changes) => {
                if let Some(list) = list.as_deref_mut() {
                    list.status = changes.clone();
                    let entries: Vec<&str> = changes.lines().filter(|l| !l.is_empty()).collect();
                    list.file_count = entries.len();
                    // Cut at the output's bound: a lower bound.
                    list.files_cut = changes.len() >= MAX_OUTPUT;
                    list.files = entries
                        .iter()
                        .take(MAX_LISTED)
                        .map(|e| e.to_string())
                        .collect();
                }
                !changes.trim().is_empty()
            }
            Err(_) => return GitWork::UNKNOWN,
        };
        let head = ["rev-parse", "--verify", "--quiet", "HEAD"];
        let unpushed = match run(at.dir(), &head, left()) {
            // No commit yet.
            Err(GitError::Failed { .. }) => false,
            Err(_) => return GitWork::UNKNOWN,
            Ok(head) => {
                // What HEAD reaches that no remote branch does, nor the
                // commit a tag it started from still names.
                let start = match start.filter(TagStart::well_formed) {
                    None => None,
                    Some(start) => {
                        let rev = format!("refs/tags/{}^{{commit}}", start.tag);
                        match run(
                            at.dir(),
                            &["rev-parse", "--verify", "--quiet", &rev],
                            left(),
                        ) {
                            Ok(named) if named.trim() == start.commit => Some(start.commit),
                            Ok(_) | Err(GitError::Failed { .. }) => None,
                            Err(_) => return GitWork::UNKNOWN,
                        }
                    }
                };
                let not: Vec<&str> = ["HEAD", "--not", "--remotes"]
                    .into_iter()
                    .chain(start)
                    .collect();
                match list {
                    None => {
                        let commits: Vec<&str> = ["rev-list", "-n", "1"]
                            .into_iter()
                            .chain(not.iter().copied())
                            .collect();
                        match run(at.dir(), &commits, left()) {
                            Ok(commits) => !commits.trim().is_empty(),
                            Err(_) => return GitWork::UNKNOWN,
                        }
                    }
                    Some(list) => {
                        list.head = Some(head.trim().to_string());
                        let count: Vec<&str> = ["rev-list", "--count"]
                            .into_iter()
                            .chain(not.iter().copied())
                            .collect();
                        let Some(n) = run(at.dir(), &count, left())
                            .ok()
                            .and_then(|n| n.trim().parse::<usize>().ok())
                        else {
                            return GitWork::UNKNOWN;
                        };
                        if n > 0 {
                            let max = MAX_LISTED.to_string();
                            let commits: Vec<&str> = [
                                "-c",
                                "log.showSignature=false",
                                "log",
                                "--no-color",
                                "--no-decorate",
                                "--format=%h %s",
                                "-n",
                                &max,
                            ]
                            .into_iter()
                            .chain(not.iter().copied())
                            .collect();
                            match run(at.dir(), &commits, left()) {
                                Ok(out) => list.commits = out.lines().map(str::to_string).collect(),
                                Err(_) => return GitWork::UNKNOWN,
                            }
                        }
                        list.commit_count = n;
                        n > 0
                    }
                }
            }
        };
        GitWork {
            dirty,
            unpushed,
            unknown: false,
        }
    }
}

/// A created Git workspace made from a tag: the tag's name and the commit
/// it named when the workspace was made (`WorkspaceRow::start`). While the
/// tag still names that commit, what it reaches counts as pushed
/// ([`GitWork::read`]): it came from the remote, and a tag on no branch is
/// on no remote branch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TagStart<'a> {
    pub tag: &'a str,
    pub commit: &'a str,
}

impl<'a> TagStart<'a> {
    /// `row`'s: one created from a tag whose record keeps the commit it
    /// started from (none for a branch's, or a record from before it was
    /// kept).
    pub fn of(row: &'a super::workspaces::WorkspaceRow) -> Option<Self> {
        match (&row.git_ref, &row.start) {
            (Some(atem_client::session::workspace::RefName::Tag(tag)), Some(commit)) => {
                Some(Self { tag, commit })
            }
            _ => None,
        }
    }

    /// A tag name Git may see and a full commit id.
    fn well_formed(&self) -> bool {
        super::workspaces::git::checked_ref(self.tag).is_ok()
            && super::workspaces::git::is_commit_id(self.commit)
    }
}

/// The most of a checkout's uncommitted entries, and of its unpushed
/// commits, a [`WorkList`] names (`runtime.log` lists them so when they're
/// discarded).
pub const MAX_LISTED: usize = 32;

/// `git status` as [`GitWork`] reads a checkout's uncommitted work.
const STATUS: [&str; 6] = [
    "-c",
    "core.fsmonitor=false",
    "status",
    "--porcelain",
    "--untracked-files=normal",
    "--ignore-submodules=none",
];

/// A checkout's work, listed ([`GitWork::listed`]): its uncommitted entries
/// (`git status --porcelain`'s lines: tracked changes and untracked files
/// Git doesn't ignore, an untracked directory as one) and its unpushed
/// commits (`<abbreviated id> <subject>`), the first [`MAX_LISTED`] of each,
/// and how many there are (`files_cut`: the entries were more than Git's
/// output bound holds, so their count is a lower bound).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WorkList {
    pub files: Vec<String>,
    pub file_count: usize,
    pub files_cut: bool,
    pub commits: Vec<String>,
    pub commit_count: usize,
    /// `git status`'s whole output and the `HEAD` commit as read
    /// ([`GitWork::still`] compares them).
    pub status: String,
    pub head: Option<String>,
}

impl WorkList {
    /// What a removal would lose, counted for people ("3 uncommitted files,
    /// 2 unpushed commits"); none when nothing.
    pub fn reason(&self) -> Option<String> {
        let mut parts = Vec::new();
        if self.file_count > 0 {
            let more = if self.files_cut { "+" } else { "" };
            parts.push(match self.file_count {
                1 if !self.files_cut => "1 uncommitted file".to_string(),
                n => format!("{n}{more} uncommitted files"),
            });
        }
        if self.commit_count > 0 {
            parts.push(match self.commit_count {
                1 => "1 unpushed commit".to_string(),
                n => format!("{n} unpushed commits"),
            });
        }
        (!parts.is_empty()).then(|| parts.join(", "))
    }
}

/// `f` over each of `items`, `workers` at a time on scoped threads, in
/// order. Blocking: off the pass.
pub fn read_all<T: Sync, R: Send>(
    items: &[T],
    workers: usize,
    f: impl Fn(&T) -> R + Sync,
) -> Vec<R> {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let next = AtomicUsize::new(0);
    let out: Vec<Mutex<Option<R>>> = items.iter().map(|_| Mutex::new(None)).collect();
    std::thread::scope(|scope| {
        for _ in 0..workers.clamp(1, items.len().max(1)) {
            scope.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(item) = items.get(i) else { break };
                    let r = f(item);
                    *out[i].lock().unwrap_or_else(|e| e.into_inner()) = Some(r);
                }
            });
        }
    });
    out.into_iter()
        .map(|r| {
            r.into_inner()
                .unwrap_or_else(|e| e.into_inner())
                .expect("each item read")
        })
        .collect()
}

/// Atem's clones from `/` down to `at` (bare names; none: another user's).
fn clones_of(at: &Resolved, repos_dir: &Path) -> Vec<Option<String>> {
    created_clones_on(&at.dirs_from_slash(), repos_dir)
        .into_iter()
        .map(|(_, clone)| clone.map(|clone| clone.bare_name))
        .collect()
}

/// The repo's own agent configuration stays out under `config` unless
/// every clone in `clones` is of a repo `config` lists with `agent_config =
/// true`, each told by its bare clone's name ([`bare_name`], the one
/// definition its clone was made under): off for another user's `.git`
/// (none), or a clone of no listed repo.
fn clones_off(config: &Config, clones: &[Option<String>]) -> bool {
    clones.iter().any(|clone| {
        let Some(bare) = clone else {
            return true;
        };
        !config
            .repos
            .iter()
            .any(|r| bare_name(&r.repo) == *bare && r.agent_config)
    })
}

/// Whether a launch in `at` leaves the repo's own agent configuration out
/// (designs/agent-workspaces.md §5; ruling R6): decided by content, never by
/// a record. Every directory from `/` down to `at` is looked at
/// ([`created_clones_on`](super::workspaces::created_clones_on)): the
/// configuration loads only if each of Atem's clones found there is of a
/// repo `config` lists with `agent_config = true` (told by its bare
/// clone's name, [`bare_name`]). Off for a clone of no listed repo and a
/// `.git` file another user owns (its repo can't be told). Blocking (the
/// disk): at the spawn boundary, and off the pass ([`DirFacts`]).
pub fn repo_config_off(config: &Config, at: &Resolved, repos_dir: &Path) -> bool {
    clones_off(config, &clones_of(at, repos_dir))
}

/// The refusal of a Codex launch into a clone whose repo's own agent
/// configuration stays out (owner decision 2026-12-12, review I1): Codex
/// has no flag that keeps a project's configuration out, so it isn't run
/// there until the owner opts the repo in.
pub const CODEX_REPO_CONFIG_OFF: &str = "this repository's agent configuration is off; set agent_config = true for it in runtime.toml to run Codex there";

/// Whether a launch of `provider` (a profile's) into a workspace whose
/// `no_repo_config` is as given is refused ([`CODEX_REPO_CONFIG_OFF`]):
/// Codex's, with the repo's configuration off.
pub fn codex_refused(provider: &str, no_repo_config: bool) -> bool {
    no_repo_config
        && crate::session::Provider::from_alias(provider) == Some(crate::session::Provider::Codex)
}

/// How long a directory's facts are taken as read (ruling R7).
pub const FACTS_TTL: Duration = Duration::from_secs(60);
/// How long facts whose project couldn't be read are kept (ruling R10):
/// a launch they hold back (a scoped caller's, `busy`) reads them again
/// soon.
pub const UNREAD_FACTS_TTL: Duration = Duration::from_secs(10);

impl DirFacts {
    /// How long these are taken as read: [`FACTS_TTL`], or
    /// [`UNREAD_FACTS_TTL`] when the project couldn't be read.
    fn ttl(&self) -> Duration {
        match self.project {
            Some(_) => FACTS_TTL,
            None => UNREAD_FACTS_TTL,
        }
    }
}
/// The most directories whose facts are kept.
const MAX_FACTS: usize = 1024;
/// The most reads that run at once (each runs Git): a directory beyond
/// them waits, as a read under way does.
pub const MAX_FACT_JOBS: usize = 16;

/// How long a background read (a directory's facts, a browse's scan, a
/// list's) may run before its slot is given up: one stuck in a disk call
/// (a hung mount) no longer holds it.
pub const JOB_DEADLINE: Duration = Duration::from_secs(30);
/// The most background reads given up while their threads still run
/// ([`JOB_DEADLINE`]): beyond them nothing new starts (the request is
/// `busy`) until one ends.
pub const MAX_ABANDONED: usize = 16;

/// A job's state, between its thread and the pass.
const RUNNING: u8 = 0;
const DONE: u8 = 1;
const ABANDONED: u8 = 2;

/// What every background read of the workspaces shares: how long one may
/// run, and how many were given up while their threads still run (a
/// thread blocked in a disk call can't be stopped: it is counted until it
/// returns, or panics).
///
/// The bound is soft: it counts jobs given up, not threads. Jobs not given
/// up yet run beside them (each cache bounds its own: 16 facts, 4 scans,
/// the list's snapshot and one Git read per list read), so at most
/// [`MAX_ABANDONED`] plus those run at once, and none new starts while
/// [`MAX_ABANDONED`] given up still run.
#[derive(Clone)]
pub struct JobBudget {
    abandoned: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    deadline: Duration,
    max: usize,
}

impl Default for JobBudget {
    fn default() -> Self {
        Self {
            abandoned: Default::default(),
            deadline: JOB_DEADLINE,
            max: MAX_ABANDONED,
        }
    }
}

impl JobBudget {
    /// `read` on a blocking thread (`spawn_blocking` within a runtime, a
    /// thread without): its job, or none when [`MAX_ABANDONED`] reads given
    /// up still run.
    pub fn spawn<T: Send + 'static>(
        &self,
        read: impl FnOnce() -> T + Send + 'static,
    ) -> Option<Job<T>> {
        use std::sync::atomic::{AtomicU8, Ordering};
        if self.abandoned.load(Ordering::SeqCst) >= self.max {
            return None;
        }
        let (tx, rx) = tokio::sync::oneshot::channel();
        let state = std::sync::Arc::new(AtomicU8::new(RUNNING));
        let ended = Ended {
            state: state.clone(),
            abandoned: self.abandoned.clone(),
        };
        let run = move || {
            let out = read();
            // Ended before its answer goes: a poll then sees it (ready, or
            // just about to be).
            drop(ended);
            let _ = tx.send(out);
        };
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => drop(runtime.spawn_blocking(run)),
            Err(_) => drop(std::thread::spawn(run)),
        }
        Some(Job {
            started: Instant::now(),
            answer: rx,
            state,
            budget: self.clone(),
        })
    }

    /// A budget of its own whose jobs are given up only after `deadline`
    /// (a workspace's preparation, which clones), at most
    /// [`MAX_ABANDONED`] of them given up while their threads still run.
    pub fn lasting(deadline: Duration) -> Self {
        Self {
            abandoned: Default::default(),
            deadline,
            max: MAX_ABANDONED,
        }
    }

    /// A budget whose reads are given up after `deadline`, at most `max`
    /// at a time (tests).
    #[cfg(test)]
    pub fn with(deadline: Duration, max: usize) -> Self {
        Self {
            abandoned: Default::default(),
            deadline,
            max,
        }
    }

    /// How many reads given up still run (tests).
    #[cfg(test)]
    pub fn abandoned(&self) -> usize {
        self.abandoned.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// A job's thread ending, however it ends (it returns, or panics): if it
/// was given up meanwhile, it is no longer counted.
struct Ended {
    state: std::sync::Arc<std::sync::atomic::AtomicU8>,
    abandoned: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl Drop for Ended {
    fn drop(&mut self) {
        use std::sync::atomic::Ordering;
        if self
            .state
            .compare_exchange(RUNNING, DONE, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            // Given up: counted when it was (`Job::poll`).
            self.abandoned.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

/// A background read ([`JobBudget::spawn`]).
pub struct Job<T> {
    started: Instant,
    answer: tokio::sync::oneshot::Receiver<T>,
    state: std::sync::Arc<std::sync::atomic::AtomicU8>,
    budget: JobBudget,
}

/// What a [`Job`] has now.
pub enum Polled<T> {
    Ready(T),
    Running,
    /// Given up at its deadline (its thread counted until it returns), or
    /// gone: none will come.
    Gone,
}

impl<T> Job<T> {
    /// Its answer, if it ended; given up once past its deadline.
    pub fn poll(&mut self) -> Polled<T> {
        use tokio::sync::oneshot::error::TryRecvError;
        match self.answer.try_recv() {
            Ok(out) => Polled::Ready(out),
            Err(TryRecvError::Closed) => Polled::Gone,
            Err(TryRecvError::Empty) if self.started.elapsed() >= self.budget.deadline => {
                use std::sync::atomic::Ordering;
                // Counted before it is marked given up, so its thread's end
                // never takes it below zero.
                self.budget.abandoned.fetch_add(1, Ordering::SeqCst);
                if self
                    .state
                    .compare_exchange(RUNNING, ABANDONED, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
                {
                    return Polled::Gone;
                }
                self.budget.abandoned.fetch_sub(1, Ordering::SeqCst);
                // It ended just now: its answer is on its way (or here).
                match self.answer.try_recv() {
                    Ok(out) => Polled::Ready(out),
                    Err(TryRecvError::Empty) => Polled::Running,
                    Err(TryRecvError::Closed) => Polled::Gone,
                }
            }
            Err(TryRecvError::Empty) => Polled::Running,
        }
    }
}

/// The facts of the directories launches name, read off the async pass
/// (ruling R7: no Git on the bridge's pass): one background job per
/// directory at a time ([`JobBudget`]), at most [`MAX_FACT_JOBS`] at once,
/// each given up past [`JOB_DEADLINE`], its answer kept [`FACTS_TTL`]
/// under the directory's identity ([`DirId`], its birth time included),
/// and dropped when the directory at its path is another by the time the
/// read ends. The pass collects finished jobs ([`DirFactsCache::pass`]) and
/// the projects read since, for the records ([`DirFactsCache::take_read`]).
pub struct DirFactsCache {
    read: HashMap<DirId, (Instant, DirFacts)>,
    jobs: HashMap<DirId, Job<Option<DirFacts>>>,
    budget: JobBudget,
    /// The projects read since the bridge last took them (at most
    /// [`MAX_FACTS`], the oldest dropped; none that couldn't be read).
    fresh: Vec<(DirId, String)>,
    /// Tests: a miss is read at once, on the caller's thread (the bridge's
    /// tests that aren't about the miss).
    #[cfg(test)]
    pub inline: bool,
}

impl DirFactsCache {
    /// An empty cache whose reads share `budget` (tests: reading a miss at
    /// once, `inline`).
    pub fn new(budget: JobBudget) -> Self {
        Self {
            read: HashMap::new(),
            jobs: HashMap::new(),
            budget,
            fresh: Vec::new(),
            #[cfg(test)]
            inline: true,
        }
    }

    /// `at`'s facts, read within [`FACTS_TTL`]: none while they're being
    /// read (a job started for its directory if none runs, and there is
    /// room for one).
    pub fn get(&mut self, at: &Resolved, repos_dir: &Path) -> Option<DirFacts> {
        let id = at.id();
        self.collect(&id);
        if let Some((when, facts)) = self.read.get(&id)
            && when.elapsed() < facts.ttl()
        {
            return Some(facts.clone());
        }
        #[cfg(test)]
        if self.inline {
            let facts = DirFacts::read(at, repos_dir);
            self.keep(id, facts.clone());
            return Some(facts);
        }
        if !self.jobs.contains_key(&id) && self.jobs.len() < MAX_FACT_JOBS {
            let (at, repos_dir) = (at.clone(), repos_dir.to_path_buf());
            let job = self.budget.spawn(move || {
                let facts = DirFacts::read(&at, &repos_dir);
                // The directory at its path is still the one asked about.
                let same = std::fs::symlink_metadata(at.dir())
                    .is_ok_and(|meta| DirId::of(&meta).same(&at.id()));
                same.then_some(facts)
            });
            if let Some(job) = job {
                self.jobs.insert(id, job);
            }
        }
        None
    }

    /// The finished reads collected (one past its deadline given up) and
    /// the expired answers dropped (each pass), at most [`MAX_FACTS`] kept
    /// (the oldest go first).
    pub fn pass(&mut self) {
        let ids: Vec<DirId> = self.jobs.keys().copied().collect();
        for id in ids {
            self.collect(&id);
        }
        self.read
            .retain(|_, (when, facts)| when.elapsed() < facts.ttl());
        while self.read.len() > MAX_FACTS {
            let Some(oldest) = self
                .read
                .iter()
                .min_by_key(|(_, (when, _))| *when)
                .map(|(id, _)| *id)
            else {
                break;
            };
            self.read.remove(&oldest);
        }
    }

    /// The projects read since the last call, by directory: what the
    /// records of those directories take (`WorkspaceStore::set_project`).
    pub fn take_read(&mut self) -> Vec<(DirId, String)> {
        std::mem::take(&mut self.fresh)
    }

    /// `facts`, just read for `id`, kept.
    fn keep(&mut self, id: DirId, facts: DirFacts) {
        if let Some(project) = &facts.project {
            if self.fresh.len() >= MAX_FACTS {
                self.fresh.remove(0);
            }
            self.fresh.push((id, project.clone()));
        }
        self.read.insert(id, (Instant::now(), facts));
    }

    /// `id`'s read, if it ended: its answer kept (none: the directory
    /// changed meanwhile, the job went away or was given up).
    fn collect(&mut self, id: &DirId) {
        let Some(job) = self.jobs.get_mut(id) else {
            return;
        };
        match job.poll() {
            Polled::Running => {}
            Polled::Ready(Some(facts)) => {
                self.jobs.remove(id);
                self.keep(*id, facts);
            }
            Polled::Ready(None) | Polled::Gone => {
                self.jobs.remove(id);
            }
        }
    }

    /// Whether a read of `at`'s directory runs (tests).
    #[cfg(test)]
    pub fn reading(&self, at: &DirId) -> bool {
        self.jobs.contains_key(at)
    }
}

/// A launch's workspace, resolved (designs/agent-workspaces.md §5): its
/// record's id, the directory it runs in (as `{root, path}` names it, and
/// its identity on disk), the directory's project key (read from it, never
/// from a record; none when it couldn't be read, ruling R10: only a launch
/// outside every `projects` scope goes ahead so, and its session is in
/// none) and whether the repo's own agent configuration stays out
/// (decided by the directory's content: an Atem-made clone of a repo
/// without `agent_config`). Checked again at the spawn boundary
/// ([`ResolvedWorkspace::still`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedWorkspace {
    pub id: String,
    pub dir: PathBuf,
    pub project: Option<String>,
    pub no_repo_config: bool,
    /// The root as configured.
    pub root: String,
    /// Relative to the root (`dir` is its root's directory and this).
    pub path: String,
    /// `dir`'s identity when resolved.
    pub dir_id: DirId,
    /// Atem's bare clones (`<state>/repos`), which the decision on the
    /// repo's agent configuration reads.
    pub repos_dir: PathBuf,
}

impl ResolvedWorkspace {
    /// `at` (a directory under the roots), its record `id`, what its
    /// content says (`facts`: its project, and whether the repo's agent
    /// configuration stays out under `config`), Atem's clones in
    /// `repos_dir`. Reads nothing.
    pub fn of(
        at: &Resolved,
        id: String,
        facts: &DirFacts,
        config: &Config,
        repos_dir: &Path,
    ) -> Self {
        Self {
            id,
            dir: at.dir().to_path_buf(),
            project: facts.project.clone(),
            no_repo_config: facts.repo_config_off(config),
            root: at.root().to_string(),
            path: at.path().to_string(),
            dir_id: at.id(),
            repos_dir: repos_dir.to_path_buf(),
        }
    }

    /// Whether it still resolves as it did, under `config` (as re-read at
    /// the spawn boundary), from the directory's content now (never the
    /// facts' cache): its `{root, path}` under the roots configured now,
    /// the same directory (by identity) at the same place, of the same
    /// project ([`ResolvedWorkspace::same_project`]), and the same decision
    /// on the repo's agent configuration (`config`'s repos as re-read,
    /// every clone on the way down: ruling R6). Blocking (the disk and
    /// Git).
    pub fn still(&self, config: &Config) -> bool {
        let Ok(roots) = config.roots() else {
            return false;
        };
        roots.recorded(&self.root, &self.path).is_ok_and(|at| {
            at.dir() == self.dir
                && at.id().same(&self.dir_id)
                && self.same_project(&project_key(&at))
                && repo_config_off(config, &at, &self.repos_dir) == self.no_repo_config
        })
    }

    /// Whether its project, read again (`now`), is still the one resolved
    /// (ruling R10): the same key, never one that couldn't be read. A
    /// launch resolved with none (a native's, where it couldn't be read:
    /// its session is in no `projects` scope) takes whatever reads now,
    /// its session still in none.
    fn same_project(&self, now: &KeyRead) -> bool {
        match &self.project {
            Some(project) => now.key() == Some(project.as_str()),
            None => true,
        }
    }

    /// Before a launch is prepared (its spawn boundary checks
    /// [`Self::still`] again, against `runtime.toml` as re-read then): its
    /// directory is still there, the same one, of the same project. An
    /// error means nothing started, so the launch fails (never
    /// `outcome_unknown`), as a missing approved directory did before
    /// workspaces. Blocking (the disk and Git).
    pub fn present(&self) -> anyhow::Result<()> {
        use anyhow::Context;
        let meta = std::fs::symlink_metadata(&self.dir)
            .context("the launch's workspace is unavailable")?;
        if !meta.is_dir() || !DirId::of(&meta).same(&self.dir_id) {
            anyhow::bail!("the launch's workspace changed");
        }
        let now = project_key_in(&self.dir, &self.path, PROJECT_KEY_TIMEOUT, None, None);
        if !self.same_project(&now) {
            match now {
                KeyRead::Unknown => {
                    anyhow::bail!("the launch's workspace's Git project couldn't be read")
                }
                _ => anyhow::bail!("the launch's workspace's Git project changed"),
            }
        }
        Ok(())
    }

    /// What a launch record keeps of it (one that existed: `created`
    /// false).
    pub fn launched(&self) -> LaunchedWorkspace {
        LaunchedWorkspace {
            id: self.id.clone(),
            project: self.project.clone(),
            created: false,
            handed: false,
        }
    }
}

/// A launch's approval at the spawn boundary (its guard): `runtime.toml` in
/// `config_dir` as re-read now loads with hosting on, still approves
/// `profile` (and `route`, a launch on message's) as they were, its
/// `workspace` still resolves as it did ([`ResolvedWorkspace::still`]), and
/// the profile isn't Codex's in a clone whose repo's configuration is off
/// ([`codex_refused`]). Blocking (the disk and Git).
pub fn still_approved(
    config_dir: &Path,
    profile: &super::host_work::Profile,
    route: Option<&super::host_work::Route>,
    workspace: &ResolvedWorkspace,
) -> bool {
    !codex_refused(&profile.provider, workspace.no_repo_config)
        && Config::load(config_dir).is_ok_and(|c| {
            c.enabled
                && c.profile(&profile.id) == Some(profile)
                && route.is_none_or(|route| c.route(&route.id) == Some(route))
                && workspace.still(&c)
        })
}

/// The workspace a launch runs in, as its record keeps it: the workspace's
/// id and project key, as resolved when the launch was reserved (the
/// project of the tasks waiting for its session; none when it couldn't be
/// read, ruling R10), whether the launch created it (`{create}`: only such
/// a launch's workspace can prove, at a start, that it never got ready and
/// so that the launch never spawned), and whether such a launch was handed
/// to the launcher (written before it is: one not handed never spawned,
/// whatever its workspace became).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchedWorkspace {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub created: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub handed: bool,
}

/// What a local launch in `cwd` (`atem agent launch`, absolute) runs with
/// ([`local_launch`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalLaunch {
    /// Its workspace, if `cwd` is in one ([`local_workspace`]).
    pub workspace: Option<ResolvedWorkspace>,
    /// The repo's own agent configuration stays out: decided by `cwd`'s
    /// content whatever its record (ruling R6; review N2).
    pub no_repo_config: bool,
}

/// A local launch in `cwd`: the workspace it is in, if any, and whether a
/// clone's own agent configuration stays out. That decision needs no
/// record: every directory from `/` down to `cwd` is looked at for Atem's
/// clones (`state`'s `repos`), against `runtime.toml`'s repos in
/// `config_dir`; with a file that doesn't load, any clone found keeps it
/// out (its repo can't be told allowed). Blocking (the disk and Git): off
/// the pass.
pub fn local_launch(config_dir: &Path, state: &Path, cwd: &Path) -> LocalLaunch {
    let workspace = local_workspace(config_dir, state, cwd);
    let mut dirs: Vec<PathBuf> = cwd.ancestors().map(Path::to_path_buf).collect();
    dirs.reverse();
    let clones: Vec<Option<String>> =
        created_clones_on(&dirs, &super::workspaces::repos_dir(state))
            .into_iter()
            .map(|(_, clone)| clone.map(|clone| clone.bare_name))
            .collect();
    let off = match Config::load(config_dir) {
        Ok(config) => clones_off(&config, &clones),
        Err(_) => !clones.is_empty(),
    };
    LocalLaunch {
        no_repo_config: off || workspace.as_ref().is_some_and(|w| w.no_repo_config),
        workspace,
    }
}

/// [`local_launch`] as its job ended off the pass: one that didn't end (it
/// panicked, or was cancelled) is an error, so the launch fails and starts
/// nothing (never with the repo's own configuration loaded for want of a
/// decision).
pub fn local_launch_checked(
    joined: Result<LocalLaunch, tokio::task::JoinError>,
) -> anyhow::Result<LocalLaunch> {
    joined.map_err(|error| anyhow::anyhow!("the launch's directory couldn't be checked ({error})"))
}

/// The workspace a local launch in `cwd` (`atem agent launch`, absolute)
/// belongs to (designs/agent-workspaces.md §5, "Local launches"): the
/// directory [`locate_local`] finds under the roots of `runtime.toml` in
/// `config_dir`, recorded in `state`'s workspace records (the created
/// workspace enclosing it, if any; launches go only into a `ready` one);
/// none outside every root, under a hidden or symlinked component, or when
/// the file, its roots or the records can't be read (the session runs as
/// before, and no route reaches it: a `runtime.log` line, once per cause).
/// Blocking (the disk and Git): off the pass.
pub fn local_workspace(config_dir: &Path, state: &Path, cwd: &Path) -> Option<ResolvedWorkspace> {
    // No file: no hosting, nothing to say.
    let config = match Config::load(config_dir) {
        Ok(config) => config,
        Err(error) => {
            log_once(&format!("runtime.toml doesn't load ({error:#})"));
            return None;
        }
    };
    workspace_in(&config, state, cwd)
}

/// [`local_workspace`] under `config` as loaded.
pub fn workspace_in(config: &Config, state: &Path, cwd: &Path) -> Option<ResolvedWorkspace> {
    use atem_client::session::workspace::WorkspaceState;
    if config.workspaces.roots.is_empty() {
        return None;
    }
    let roots = config
        .roots()
        .map_err(|error| {
            // Disabled, its roots needn't hold yet (`Config::load`).
            if config.enabled {
                log_once(&format!("{error:#}"));
            }
        })
        .ok()?;
    let at = locate_local(&roots, cwd)?;
    let repos_dir = super::workspaces::repos_dir(state);
    let facts = DirFacts::read(&at, &repos_dir);
    let db = super::workspaces::WorkspaceDb::open(state)
        .map_err(|error| log_once(&format!("workspace records unavailable ({error:#})")))
        .ok()?;
    let row = db
        .store()
        .record_existing(
            &roots,
            &at,
            facts.project.as_deref(),
            crate::session_protocol::membership::host_now().wall_ms,
        )
        .map_err(|error| log_once(&format!("{error}")))
        .ok()?;
    (row.state == WorkspaceState::Ready)
        .then(|| ResolvedWorkspace::of(&at, row.id, &facts, config, &repos_dir))
}

/// One `runtime.log` line per cause a local launch inside a root got no
/// workspace for, in this process.
fn log_once(cause: &str) {
    use std::sync::{Mutex, OnceLock};
    static LOGGED: OnceLock<Mutex<std::collections::HashSet<String>>> = OnceLock::new();
    let first = LOGGED
        .get_or_init(Default::default)
        .lock()
        .map(|mut logged| logged.len() < 64 && logged.insert(cause.to_string()))
        .unwrap_or(false);
    if first {
        eprintln!(
            "atem runtime: a local launch's workspace can't be told: {cause}; its session belongs to no workspace, and no route reaches it"
        );
    }
}

/// The directory under `roots` a local path names (a local launch's
/// directory, `atem message send --path`): found by identity
/// ([`Roots::locate`](super::workspaces::Roots::locate)); else, when the
/// path reaches a root through a symlink (macOS's `/tmp`), through its
/// canonical form, taken only when the path ends with the same components
/// under the root (a symlink above the root, in the usual case; a
/// contrived one under it that leads to the same place is taken too, the
/// directory still under the root); and only when `path` itself is that
/// directory (by identity, not a symlink to it).
pub fn locate_local(roots: &Roots, path: &Path) -> Option<Resolved> {
    let at = roots.locate(path).or_else(|| {
        let canonical = std::fs::canonicalize(path).ok()?;
        let at = roots.locate(&canonical)?;
        path.ends_with(at.path()).then_some(at)
    })?;
    let meta = std::fs::symlink_metadata(path).ok()?;
    (!meta.file_type().is_symlink() && DirId::of(&meta).same(&at.id())).then_some(at)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::host_work::RepoConfig;

    fn repo(key: &str, agent_config: bool) -> RepoConfig {
        RepoConfig {
            repo: key.into(),
            url: "file:///nowhere".into(),
            refs: vec!["*".into()],
            agent_config,
        }
    }

    /// Ruling R6 on a directory's facts: the repo's configuration loads
    /// only when every clone on the way down is of a listed repo that
    /// allows it, each told by its bare clone's name (`bare_name`: two
    /// repos sharing a last segment have clones of their own); a clone of
    /// no listed repo, one named by the slug alone (an earlier build's) and
    /// another user's `.git` keep it out. A directory with no clone loads
    /// its own, as the owner's own directories do.
    #[test]
    fn the_repo_configuration_loads_only_where_every_clone_allows_it() {
        use crate::runtime::workspaces::bare_name;
        let config = Config {
            repos: vec![
                repo("example.com/a/allowed", true),
                repo("example.com/a/denied", false),
                repo("example.com/x/shared", true),
                repo("example.com/y/shared", false),
            ],
            ..Default::default()
        };
        let name = |key: &str| bare_name(key);
        let (allowed, denied) = (name("example.com/a/allowed"), name("example.com/a/denied"));
        let (x, y) = (name("example.com/x/shared"), name("example.com/y/shared"));
        assert_ne!(x, y, "a clone per repo");
        let off = |clones: &[Option<&str>]| DirFacts::of("p", clones).repo_config_off(&config);
        assert!(!off(&[]), "no clone: the owner's own directory");
        assert!(!off(&[Some(&allowed)]));
        assert!(off(&[Some(&denied)]));
        assert!(!off(&[Some(&x)]), "its own repo allows it");
        assert!(off(&[Some(&y)]), "its own repo doesn't");
        assert!(
            off(&[Some(&name("example.com/a/unlisted"))]),
            "a clone of no listed repo"
        );
        assert!(off(&[Some("allowed.git")]), "the slug alone names no repo");
        assert!(off(&[None]), "another user's .git");
        assert!(
            off(&[Some(&allowed), Some(&denied)]),
            "a denied clone inside an allowed one"
        );
        assert!(off(&[Some(&denied), Some(&allowed)]));
    }

    /// A `.git` file another user owns reads as a clone no one can name
    /// (the ownership seam of `created_clones_on`), which keeps the repo's
    /// configuration out whatever the listed repos allow.
    #[test]
    fn another_users_git_file_keeps_the_repo_configuration_out() {
        use std::os::unix::fs::MetadataExt;
        let (_profile, _scope) = crate::test_profile::temp();
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        std::fs::create_dir(&ws).unwrap();
        let repos = tmp.path().join("state/repos");
        let bare = crate::runtime::workspaces::bare_name("example.com/a/allowed");
        std::fs::write(
            ws.join(".git"),
            format!(
                "gitdir: {}\n",
                repos.join(&bare).join("worktrees/ws").display()
            ),
        )
        .unwrap();
        let foreign = std::fs::symlink_metadata(ws.join(".git")).unwrap().ino();
        let owner = |meta: &std::fs::Metadata| {
            if meta.ino() == foreign {
                meta.uid().wrapping_add(1)
            } else {
                meta.uid()
            }
        };
        let names = |owner: &dyn Fn(&std::fs::Metadata) -> u32| -> Vec<Option<String>> {
            crate::runtime::workspaces::created::clones_on(std::slice::from_ref(&ws), &repos, owner)
                .into_iter()
                .map(|(_, clone)| clone.map(|c| c.bare_name))
                .collect()
        };
        let config = Config {
            repos: vec![repo("example.com/a/allowed", true)],
            ..Default::default()
        };
        let off = |names: &[Option<String>]| {
            let names: Vec<Option<&str>> = names.iter().map(|n| n.as_deref()).collect();
            DirFacts::of("p", &names).repo_config_off(&config)
        };
        // This user's: a clone of a repo that allows it.
        let own = names(&|meta: &std::fs::Metadata| meta.uid());
        assert_eq!(own, vec![Some(bare.clone())]);
        assert!(!off(&own));
        // Another user's: unknown, out.
        let theirs = names(&owner);
        assert_eq!(theirs, vec![None]);
        assert!(off(&theirs));
    }

    /// Review carry 1: a local launch's check that didn't end (it
    /// panicked) fails the launch; one that ended is taken as it is.
    #[test]
    fn a_local_launch_whose_check_failed_starts_nothing() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let panicked = rt.block_on(async {
            tokio::task::spawn_blocking(|| -> LocalLaunch {
                panic!("the check failed");
            })
            .await
        });
        let error = local_launch_checked(panicked).unwrap_err();
        assert!(
            error
                .to_string()
                .starts_with("the launch's directory couldn't be checked"),
            "{error}"
        );
        let ended = LocalLaunch {
            workspace: None,
            no_repo_config: true,
        };
        let checked = local_launch_checked(Ok(ended.clone())).unwrap();
        assert_eq!(checked, ended);
    }

    /// Review carry 2: at most [`MAX_FACT_JOBS`] reads run at once; a
    /// directory beyond them gets none (asked again once one ends), apart
    /// from the answers kept.
    #[test]
    fn at_most_sixteen_reads_run_at_once() {
        let (_profile, _scope) = crate::test_profile::temp();
        let tmp = tempfile::tempdir().unwrap();
        let top = tmp.path().canonicalize().unwrap();
        let roots = Roots::new(&[top.to_str().unwrap().to_string()]).unwrap();
        let mut cache = DirFactsCache::new(JobBudget::default());
        cache.inline = false;
        let dirs: Vec<Resolved> = (0..MAX_FACT_JOBS + 1)
            .map(|i| {
                let name = format!("d{i}");
                std::fs::create_dir(top.join(&name)).unwrap();
                roots
                    .existing(&atem_client::session::workspace::RootPath {
                        root: top.to_str().unwrap().into(),
                        path: name,
                    })
                    .unwrap()
            })
            .collect();
        let repos = top.join("repos");
        for at in &dirs {
            assert!(cache.get(at, &repos).is_none());
        }
        let running = dirs.iter().filter(|at| cache.reading(&at.id())).count();
        assert_eq!(running, MAX_FACT_JOBS);
        assert!(!cache.reading(&dirs[MAX_FACT_JOBS].id()), "no room");
        // Once the first ends (asked again), the last starts.
        let deadline = Instant::now() + Duration::from_secs(60);
        while cache.get(&dirs[0], &repos).is_none() {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(cache.get(&dirs[MAX_FACT_JOBS], &repos).is_none());
        assert!(cache.reading(&dirs[MAX_FACT_JOBS].id()));
    }

    /// Review M2: a directory with a `.git` on its way whose Git fails (a
    /// worktree whose gitdir is gone) reads as unknown, never clean; one
    /// with no `.git` up to its root is outside Git; a clean checkout with
    /// no commit, clean.
    #[test]
    fn a_failing_git_reads_unknown_never_clean() {
        let (_profile, _scope) = crate::test_profile::temp();
        let tmp = tempfile::tempdir().unwrap();
        let top = tmp.path().canonicalize().unwrap();
        let roots = Roots::new(&[top.to_str().unwrap().to_string()]).unwrap();
        let at = |path: &str| {
            std::fs::create_dir_all(top.join(path)).unwrap();
            roots
                .existing(&atem_client::session::workspace::RootPath {
                    root: top.to_str().unwrap().into(),
                    path: path.into(),
                })
                .unwrap()
        };
        let read = |at: &Resolved| {
            GitWork::read(
                at,
                Duration::from_secs(10),
                Instant::now() + Duration::from_secs(30),
                None,
                None,
            )
        };
        let gone = at("gone");
        std::fs::write(
            top.join("gone/.git"),
            format!(
                "gitdir: {}\n",
                top.join("nowhere/.git/worktrees/gone").display()
            ),
        )
        .unwrap();
        assert_eq!(read(&gone), GitWork::UNKNOWN);
        // Under it too: the `.git` is on its way.
        assert_eq!(read(&at("gone/sub")), GitWork::UNKNOWN);
        assert_eq!(read(&at("plain")), GitWork::default());
        let fresh = at("fresh");
        let ok = std::process::Command::new("git")
            .arg("-C")
            .arg(fresh.dir())
            .args(["init", "-q"])
            .status()
            .unwrap()
            .success();
        assert!(ok);
        assert_eq!(read(&fresh), GitWork::default());
        // Past its deadline, inside Git: unknown.
        assert_eq!(
            GitWork::read(&fresh, Duration::from_secs(10), Instant::now(), None, None),
            GitWork::UNKNOWN
        );
    }

    /// Review M4: a background read stuck past its deadline gives up its
    /// slot (counted as given up while its thread runs); at the bound,
    /// nothing new starts; once it returns, it no longer counts.
    #[test]
    fn a_stuck_read_gives_up_its_slot_and_is_counted_until_it_returns() {
        let budget = JobBudget::with(Duration::from_millis(20), 1);
        let (release, held) = std::sync::mpsc::channel::<()>();
        let mut stuck = budget
            .spawn(move || {
                let _ = held.recv();
                1
            })
            .unwrap();
        assert!(matches!(stuck.poll(), Polled::Running));
        std::thread::sleep(Duration::from_millis(40));
        assert!(matches!(stuck.poll(), Polled::Gone));
        assert_eq!(budget.abandoned(), 1);
        assert!(budget.spawn(|| 2).is_none(), "at the bound");
        release.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while budget.abandoned() > 0 {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        let mut next = budget.spawn(|| 3).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match next.poll() {
                Polled::Ready(v) => {
                    assert_eq!(v, 3);
                    break;
                }
                Polled::Running => {}
                Polled::Gone => panic!("given up"),
            }
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// A given-up read that then panics no longer counts (the drop guard),
    /// and one that ended just as it was given up isn't lost: its poll says
    /// it still runs, then has its answer.
    #[test]
    fn a_given_up_read_that_panics_is_no_longer_counted() {
        let budget = JobBudget::with(Duration::from_millis(20), 1);
        let (release, held) = std::sync::mpsc::channel::<()>();
        let mut stuck = budget
            .spawn(move || {
                let _ = held.recv();
                panic!("a read that fails after it was given up");
                #[allow(unreachable_code)]
                1
            })
            .unwrap();
        std::thread::sleep(Duration::from_millis(40));
        assert!(matches!(stuck.poll(), Polled::Gone));
        assert_eq!(budget.abandoned(), 1);
        release.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while budget.abandoned() > 0 {
            assert!(Instant::now() < deadline, "leaked");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(budget.spawn(|| 1).is_some(), "room again");
    }
}
