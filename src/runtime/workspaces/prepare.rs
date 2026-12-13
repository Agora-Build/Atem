//! Created workspaces (designs/agent-workspaces.md §3, "Where created
//! workspaces go", "Lifecycle" and "Limits"; §4, `{create}`): an empty
//! directory, or a worktree of Atem's bare clone of an allowed repo, made
//! off the async pass for a `host_launch` that asks for one.
//!
//! One preparation ([`run`]) goes in this order, each step only once the
//! one before held:
//!
//! 1. where: the spot checked on disk ([`Roots::spot`]: its parent under
//!    its root, the path free), no `.git` and no created workspace on its
//!    way (by content, [`nesting`], and by record,
//!    `WorkspaceStore::enclosing`), at least `min_free_gb` free there
//!    ([`free_gb`]);
//! 2. a Git workspace's clone and ref: its repo still listed in
//!    `runtime.toml` as read now, at the URL the launch was accepted with,
//!    and the ref still one its patterns allow ([`repo_now`]), its name
//!    and the branch's taken by `git check-ref-format`, the repo's bare
//!    clone made if missing
//!    ([`Git::clone_bare`], `<state>/repos/<bare_name>`), its `origin` the
//!    configured URL, the one ref fetched ([`Git::fetch_ref`]), a named
//!    branch neither checked out in another worktree nor existing;
//! 3. unless the pass gave the preparation up meanwhile ([`Abandoned`]),
//!    the directory, its place checked again, made with one `mkdir` in its
//!    parent ([`make_dir`]) and found again from the root as the same
//!    directory;
//! 4. its record `preparing` (`WorkspaceStore::insert_created`, within
//!    `[workspaces] max`), with the commit a worktree starts from;
//! 5. its content: the marker naming its record (an empty directory,
//!    [`write_marker`]) or a locked worktree ([`Git::worktree_add`]),
//!    detached at the ref or on the new branch. Steps 3 and 4, and an
//!    empty directory's marker, are one preparation's at a time in the
//!    process (two creates never nest); Git runs outside that. A Git
//!    workspace's steps 2 to 5 hold its repo's clone ([`hold`]): no removal
//!    or pruning runs Git on it meanwhile.
//! 6. unless given up meanwhile (then failed, [`NOT_ENDED`]), its record
//!    `ready` with what its content proves (a clone's names), and its facts
//!    read for the launch (its project, the clones on its way down:
//!    [`DirFacts`]).
//!
//! A step after 3 that fails removes what this preparation made (the
//! worktree and a branch it added, the marker, the directory: only while it
//! is still the directory made and holds no work, [`remove_made`]) and
//! leaves the record `failed`; but one that fails because an orderly stop
//! killed its Git (`Groups::kill`) removes nothing and leaves its record
//! `preparing`, for the next start's [`settle`]. Every reason is a fixed text that names no path or URL (it is
//! shown to remote callers with the record); Git's own words go to
//! `runtime.log` only, in the one line each preparation writes there (made
//! or not, naming the workspace, its place, repo, ref and who asked).
//!
//! The launch's record (`host-work.sqlite`) is reserved before any of this,
//! when the request is accepted: `starting` while its workspace is
//! prepared, so a retry of the request is answered from that record and
//! never prepares another. A stop between 3 and 4 leaves an empty directory
//! no record names (the owner's then, as any); one after 4 leaves a record
//! `preparing` whose preparation is gone, settled at the next start
//! ([`settle`]).
//!
//! [`Preparing`] runs the preparations as jobs: one at a time per repo, so
//! a repo's clone and fetch run once at a time and the creates behind it
//! share its clone; an empty directory's at once; none before [`settle`]
//! ended. Blocking work all of it, never on the async pass.
use super::git::{Git, Groups, hold};
use super::lifecycle::{Abandoned, Holds, LiveSession, holds_session};
use super::{
    CloneName, MARKER, NewSpot, PathRefusal, Resolved, Roots, StoreError, UNREAD_PROJECT,
    WorkspaceDb, WorkspaceRow, atem_clone_of, bare_name, make_dir, marker_id, nesting, repos_dir,
    write_marker,
};
use crate::runtime::host_work::{Config, RepoConfig, ref_allowed};
use crate::runtime::workspace_launch::{DirFacts, Job, JobBudget, Polled, TagStart};
use atem_client::session::workspace::{RefName, RootPath, WorkspaceKind, WorkspaceState};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// How long a preparation may run before the pass gives its launch up: well
/// past every Git call's own timeout together (about 18 minutes: a clone's
/// 10, a fetch's and a worktree's checkout's 2 each, the checks beside them
/// at 30 seconds each). Its repo's queue stays held until its thread ends.
pub const PREPARE_DEADLINE: Duration = Duration::from_secs(30 * 60);

/// The records can't be opened or written.
pub const RECORDS_FAILED: &str = "the workspace records are unavailable";
/// A record that decides whether the place is inside a created workspace
/// can't be checked on disk now.
const RECORD_UNCHECKED: &str = "the workspace's record can't be checked";
/// `[workspaces] max` created workspaces exist.
pub const FULL: &str = "the most workspaces Atem may create exist";
/// Less than `[workspaces] min_free_gb` free where it would go.
pub const NO_ROOM: &str = "too little free disk space for a new workspace";
/// The free disk space there couldn't be read.
const ROOM_UNREAD: &str = "the free disk space couldn't be read";
/// The ref is no longer one its repo's patterns allow.
pub const REF_NOT_ALLOWED: &str = "the ref isn't one its repo's patterns allow";
/// `runtime.toml` no longer lists its repo.
const REPO_GONE: &str = "its repo is no longer one this host may clone";
/// `runtime.toml` lists its repo at another URL now.
const REPO_MOVED: &str = "its repo's URL changed in runtime.toml";
/// `runtime.toml` doesn't load, so its repo can't be checked again.
const CONFIG_UNREAD: &str = "runtime.toml doesn't load";
/// Git doesn't take the ref's or the branch's name.
const BAD_REF: &str = "not a branch or tag name Git takes";
/// Atem's store of bare clones can't be made or read.
const STORE_FAILED: &str = "Atem's clones can't be kept";
/// The repo couldn't be cloned.
const CLONE_FAILED: &str = "the repo couldn't be cloned";
/// The ref couldn't be fetched.
const FETCH_FAILED: &str = "the ref couldn't be fetched";
/// The branch is checked out in another worktree.
const BRANCH_CHECKED_OUT: &str = "the branch is checked out in another workspace";
/// A branch of that name exists in Atem's clone.
const BRANCH_EXISTS: &str = "a branch of that name exists already";
/// The directory couldn't be made.
const MKDIR_FAILED: &str = "the directory couldn't be made";
/// The directory, or its parent, changed while it was prepared.
const CHANGED: &str = "the directory changed while it was prepared";
/// The worktree couldn't be added.
const WORKTREE_FAILED: &str = "the worktree couldn't be added";
/// The marker couldn't be written.
const MARKER_FAILED: &str = "the workspace's marker couldn't be written";
/// A record `preparing` whose preparation stopped with its run.
pub const INTERRUPTED: &str = "its preparation was interrupted";
/// A preparation the pass gave up (past [`PREPARE_DEADLINE`]), or whose
/// job went away.
pub const NOT_ENDED: &str = "its preparation didn't end";
/// A preparation whose Git an orderly stop killed (its record left
/// `preparing`: the next start settles it).
pub const STOPPED: &str = "its preparation was stopped with the runtime";

/// What to create, as the launch named it.
#[derive(Clone, Debug)]
pub enum CreateKind {
    /// An empty directory.
    Empty,
    /// A worktree of `repo` (as `[[repos]]` named it when the launch was
    /// accepted) at `r`, detached, or on a new `branch`.
    Git {
        repo: RepoConfig,
        r: RefName,
        branch: Option<String>,
    },
}

impl CreateKind {
    /// The repo's key, for a Git workspace.
    pub fn repo(&self) -> Option<&str> {
        match self {
            Self::Empty => None,
            Self::Git { repo, .. } => Some(&repo.repo),
        }
    }
}

/// One workspace to create, as the request named it and the bridge
/// checked it ([`run`]).
#[derive(Clone, Debug)]
pub struct CreatePlan {
    /// Its id (`ws-…`), drawn when the launch was accepted.
    pub id: String,
    /// The roots as configured then, checked on disk.
    pub roots: Roots,
    /// Where the request put it, if it did.
    pub at: Option<RootPath>,
    /// Its name at the default spot, if the request gave one.
    pub name: Option<String>,
    pub kind: CreateKind,
    /// The runtime's state directory (`<config>/runtime`): the records and
    /// the bare clones.
    pub state: PathBuf,
    /// The runtime's configuration directory: its `runtime.toml`, read
    /// again for a Git workspace's repo at step 2 ([`repo_now`]).
    pub config_dir: PathBuf,
    /// The principal whose launch asked for it.
    pub created_by: String,
    /// `[workspaces] max` and `min_free_gb`.
    pub max: usize,
    pub min_free_gb: u64,
    pub git: Git,
    /// Set once the pass gave it up (past [`PREPARE_DEADLINE`]): it then
    /// makes no directory, and marks none `ready`.
    pub abandoned: Abandoned,
    /// Tests: the free space read, in place of the disk's.
    #[cfg(test)]
    pub free_gb: Option<u64>,
}

impl CreatePlan {
    /// The jobs it waits behind: its repo's, or its own (an empty
    /// directory's runs at once).
    fn queue(&self) -> String {
        match self.kind.repo() {
            Some(repo) => format!("repo:{repo}"),
            None => format!("ws:{}", self.id),
        }
    }

    /// Its workspace for `runtime.log` (`lifecycle::describe`): its id,
    /// where it goes as the request named it, its repo and ref.
    fn described(&self) -> String {
        let (root, path) = self
            .roots
            .spot_of(
                self.at.as_ref(),
                self.name.as_deref(),
                self.kind.repo(),
                &self.id,
            )
            .map(|(root, path, _)| (root, path))
            .unwrap_or_else(|_| ("?".into(), "?".into()));
        let (r, branch) = match &self.kind {
            CreateKind::Empty => (None, None),
            CreateKind::Git { r, branch, .. } => (Some(r), branch.as_deref()),
        };
        super::lifecycle::describe(&self.id, &root, &path, self.kind.repo(), r, branch)
    }

    /// The free space where `dir` would go ([`free_gb`]).
    fn free(&self, dir: &Path) -> std::io::Result<u64> {
        #[cfg(test)]
        if let Some(free) = self.free_gb {
            return Ok(free);
        }
        free_gb(dir)
    }
}

/// What became of a preparation.
// One per preparation, handed to the pass once: the size is no cost.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum Prepared {
    /// Its record `ready`: the directory as checked, and its facts.
    Ready {
        id: String,
        at: Resolved,
        facts: DirFacts,
    },
    /// Nothing left of it (but a directory not proven its own, kept), its
    /// record (if any) `failed` with `reason` (its `runtime.log` line, with
    /// Git's words, written already).
    Failed { reason: &'static str },
}

/// A step that failed: the reason (fixed), and the cause.
struct Failure {
    reason: &'static str,
    cause: Option<String>,
}

fn failed(reason: &'static str) -> Failure {
    Failure {
        reason,
        cause: None,
    }
}

/// A failure for `reason`, its cause `e`'s text.
fn because<E: std::fmt::Display>(reason: &'static str) -> impl FnOnce(E) -> Failure {
    move |e| Failure {
        reason,
        cause: Some(e.to_string()),
    }
}

fn refused(refusal: PathRefusal) -> Failure {
    failed(refusal.detail())
}

/// Free space, in whole GiB, on the filesystem `dir` would be on:
/// `statvfs` of its nearest existing ancestor (the space an unprivileged
/// user may take).
pub fn free_gb(dir: &Path) -> std::io::Result<u64> {
    use std::os::unix::ffi::OsStrExt;
    let mut last = None;
    for at in dir.ancestors() {
        let path = std::ffi::CString::new(at.as_os_str().as_bytes())?;
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(path.as_ptr(), &mut st) } == 0 {
            // Their widths differ by platform.
            #[allow(clippy::unnecessary_cast)]
            let bytes = (st.f_bavail as u64).saturating_mul(st.f_frsize as u64);
            return Ok(bytes >> 30);
        }
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::ENOENT) {
            return Err(e);
        }
        last = Some(e);
    }
    Err(last.unwrap_or_else(|| std::io::Error::other("no directory to read")))
}

/// `plan` prepared ([`Prepared`]): every step in the module's order, and
/// one `runtime.log` line naming the workspace, its place, repo, ref and the
/// principal that asked (designs/agent-workspaces.md §7, "Who did what").
/// Blocking (the disk, Git and the records).
pub fn run(plan: &CreatePlan) -> Prepared {
    match prepare(plan) {
        Ok((at, facts)) => {
            eprintln!(
                "atem runtime: workspace {} created for {}",
                plan.described(),
                super::one_line(&plan.created_by)
            );
            Prepared::Ready {
                id: plan.id.clone(),
                at,
                facts,
            }
        }
        Err(Failure { reason, cause }) => {
            // Git's words (paths, a URL) for runtime.log only.
            let why = cause
                .as_ref()
                .map(|cause| format!(" ({})", super::one_line(cause)))
                .unwrap_or_default();
            eprintln!(
                "atem runtime: workspace {} couldn't be created for {}: {reason}{why}",
                plan.described(),
                super::one_line(&plan.created_by)
            );
            Prepared::Failed { reason }
        }
    }
}

/// Steps 3 and 4 (and an empty directory's marker) are taken by one
/// preparation at a time in the process, the place checked again first:
/// two creates never nest (one's directory made, its record not yet
/// written, while the other checks a place inside it). Git runs outside it.
static CREATING: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn prepare(plan: &CreatePlan) -> Result<(Resolved, DirFacts), Failure> {
    let repos = repos_dir(&plan.state);
    let db = WorkspaceDb::open(&plan.state).map_err(because(RECORDS_FAILED))?;
    // 1. Where (checked again in step 3).
    let spot = place(plan, &db)?;
    if plan.free(&spot.dir).map_err(because(ROOM_UNREAD))? < plan.min_free_gb {
        return Err(failed(NO_ROOM));
    }
    // 2. A Git workspace's clone and ref, and the commit its worktree
    // starts from, the clone held through step 5 (no removal or pruning
    // runs Git on it meanwhile); its repo as `runtime.toml` lists it now.
    let _held = plan
        .kind
        .repo()
        .map(|repo| hold(&repos.join(bare_name(repo))));
    let (bare, start, agent_config) = match &plan.kind {
        CreateKind::Empty => (None, None, true),
        CreateKind::Git { repo, r, branch } => {
            let now = repo_now(plan, repo, r)?;
            let bare = clone_and_fetch(&plan.git, &repos, repo, r, branch.as_deref())?;
            let start = plan
                .git
                .commit_of(&bare, r)
                .map_err(because(FETCH_FAILED))?
                .ok_or(failed(FETCH_FAILED))?;
            (Some(bare), Some(start), now.agent_config)
        }
    };
    let creating = CREATING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // Given up meanwhile: nothing is made.
    if plan.abandoned.is_set() {
        return Err(failed(NOT_ENDED));
    }
    // 3. The directory, its place checked again.
    let spot = place(plan, &db)?;
    let at = make(plan, &spot)?;
    // 4. Its record.
    let (git_ref, branch, repo) = match &plan.kind {
        CreateKind::Empty => (None, None, None),
        CreateKind::Git { repo, r, branch } => {
            (Some(r.clone()), branch.clone(), Some(repo.repo.clone()))
        }
    };
    let made = Made {
        at: &at,
        id: &plan.id,
        repo: repo.as_deref(),
        branch: branch.as_deref(),
        start: start.as_deref(),
        tag_start: None,
    };
    let now = crate::session_protocol::membership::host_now().wall_ms;
    let row = WorkspaceRow {
        id: plan.id.clone(),
        root: spot.root.clone(),
        path: spot.path.clone(),
        dir_id: at.id(),
        kind: WorkspaceKind::Created,
        // Read from the directory once it holds its content (step 6).
        project: UNREAD_PROJECT.to_string(),
        state: WorkspaceState::Preparing,
        git_ref,
        branch: branch.clone(),
        repo: repo.clone(),
        clone: None,
        created_by: Some(plan.created_by.clone()),
        created_at: now,
        last_used: now,
        reason: None,
        agent_config,
        start: start.clone(),
    };
    let store = db.store();
    if let Err(e) = store.insert_created(&plan.roots, &row, plan.max) {
        remove_made(&plan.git, &repos, &made, false);
        return Err(match e {
            StoreError::Full => failed(FULL),
            e => because(RECORDS_FAILED)(e),
        });
    }
    // From here on a failure leaves the record `failed`; one an orderly
    // stop caused (its Git killed) leaves it `preparing`, nothing removed
    // (no Git runs any more): the next start settles it.
    let fail = |f: Failure| {
        if plan.git.groups.as_ref().is_some_and(Groups::killed) {
            return Failure {
                reason: STOPPED,
                cause: f.cause,
            };
        }
        remove_made(&plan.git, &repos, &made, false);
        let _ = store.set_state(&plan.id, WorkspaceState::Failed, Some(f.reason));
        f
    };
    // 5. Its content: an empty directory's marker, under the lock; a Git
    // workspace's worktree after it.
    if bare.is_none() {
        write_marker(at.dir(), &plan.id).map_err(|e| fail(because(MARKER_FAILED)(e)))?;
    }
    drop(creating);
    let clone = match (&plan.kind, &bare) {
        (CreateKind::Git { r, branch, .. }, Some(bare)) => {
            plan.git
                .worktree_add(bare, at.dir(), r, branch.as_deref())
                .map_err(|e| fail(because(WORKTREE_FAILED)(e)))?;
            match atem_clone_of(at.dir(), &repos) {
                Some(info) if info.bare_name == bare_name(repo.as_deref().unwrap_or_default()) => {
                    // A worktree again: its clone isn't empty.
                    let _ = store.clone_not_empty(&info.bare_name);
                    Some(CloneName {
                        bare: info.bare_name,
                        worktree: info.worktree_name,
                    })
                }
                _ => return Err(fail(failed(WORKTREE_FAILED))),
            }
        }
        _ => None,
    };
    // Still the directory made (Git fills the one it is given).
    match plan.roots.recorded(&spot.root, &spot.path) {
        Ok(now) if now.id().same(&at.id()) => {}
        _ => return Err(fail(failed(CHANGED))),
    }
    // 6. Ready, unless given up meanwhile (its launch failed already).
    if plan.abandoned.is_set() {
        return Err(fail(failed(NOT_ENDED)));
    }
    store
        .prepared(&plan.id, clone.as_ref())
        .map_err(|e| fail(because(RECORDS_FAILED)(e)))?;
    let facts = DirFacts::read(&at, &repos);
    if let Some(project) = &facts.project {
        let _ = store.set_project(at.id(), project);
    }
    Ok((at, facts))
}

/// Step 2: `planned`, the repo as `[[repos]]` named it when the launch was
/// accepted, as `runtime.toml` lists it now: still listed, at the same URL,
/// with `r` one its patterns allow (each refusal its own reason; a file
/// that doesn't load refuses too). That entry.
fn repo_now(plan: &CreatePlan, planned: &RepoConfig, r: &RefName) -> Result<RepoConfig, Failure> {
    let config = Config::load(&plan.config_dir).map_err(because(CONFIG_UNREAD))?;
    let now = config
        .repos
        .into_iter()
        .find(|listed| listed.repo == planned.repo)
        .ok_or(failed(REPO_GONE))?;
    if now.url != planned.url {
        return Err(failed(REPO_MOVED));
    }
    if !ref_allowed(&now.refs, r.name()) {
        return Err(failed(REF_NOT_ALLOWED));
    }
    Ok(now)
}

/// Where `plan`'s workspace goes, checked on disk now ([`Roots::spot`]),
/// with nothing created or Git's on its way: by content ([`nesting`]) and
/// by record (a created workspace whose content is gone,
/// `WorkspaceStore::enclosing`).
fn place(plan: &CreatePlan, db: &WorkspaceDb) -> Result<NewSpot, Failure> {
    let spot = plan
        .roots
        .spot(
            plan.at.as_ref(),
            plan.name.as_deref(),
            plan.kind.repo(),
            &plan.id,
        )
        .map_err(refused)?;
    nesting(&spot.parent).map_err(refused)?;
    match db.store().enclosing(&plan.roots, &spot.parent) {
        Ok(None) => Ok(spot),
        Ok(Some(_)) => Err(refused(PathRefusal::InsideWorkspace)),
        Err(StoreError::Busy) => Err(failed(RECORD_UNCHECKED)),
        Err(e) => Err(because(RECORDS_FAILED)(e)),
    }
}

/// Step 2: `repo`'s bare clone (made if missing, its `origin` the URL
/// configured now) with `r` fetched, `branch` free to be made there.
fn clone_and_fetch(
    git: &Git,
    repos: &Path,
    repo: &RepoConfig,
    r: &RefName,
    branch: Option<&str>,
) -> Result<PathBuf, Failure> {
    if !ref_allowed(&repo.refs, r.name()) {
        return Err(failed(REF_NOT_ALLOWED));
    }
    crate::runtime::worker::private_dir(repos).map_err(because(STORE_FAILED))?;
    let names = std::iter::once(r.clone()).chain(branch.map(|b| RefName::Branch(b.to_string())));
    for name in names {
        if !git.ref_format_ok(repos, &name).map_err(because(BAD_REF))? {
            return Err(failed(BAD_REF));
        }
    }
    let bare = repos.join(bare_name(&repo.repo));
    match std::fs::symlink_metadata(&bare) {
        // Only a bare Git directory: anything else there is never touched.
        Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {
            if !git.is_bare(&bare).map_err(because(STORE_FAILED))? {
                return Err(failed(STORE_FAILED));
            }
            git.set_origin(&bare, &repo.url)
                .map_err(because(FETCH_FAILED))?;
        }
        Ok(_) => return Err(failed(STORE_FAILED)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            git.clone_bare(&repo.url, &bare)
                .map_err(because(CLONE_FAILED))?;
        }
        Err(e) => return Err(because(STORE_FAILED)(e)),
    }
    git.fetch_ref(&bare, r).map_err(because(FETCH_FAILED))?;
    if let Some(branch) = branch {
        if git
            .branch_checked_out(&bare, branch)
            .map_err(because(FETCH_FAILED))?
        {
            return Err(failed(BRANCH_CHECKED_OUT));
        }
        if git
            .has_branch(&bare, branch)
            .map_err(because(FETCH_FAILED))?
        {
            return Err(failed(BRANCH_EXISTS));
        }
    }
    Ok(bare)
}

/// Step 3: `spot`'s directory made and found again from its root as that
/// directory (its walk's identity, the birth time with it).
fn make(plan: &CreatePlan, spot: &NewSpot) -> Result<Resolved, Failure> {
    let made = make_dir(spot).map_err(|e| match e.raw_os_error() {
        Some(libc::EEXIST) => refused(PathRefusal::Exists),
        _ => because(MKDIR_FAILED)(e),
    })?;
    match plan.roots.recorded(&spot.root, &spot.path) {
        Ok(at) if (at.id().dev, at.id().ino) == made => Ok(at),
        _ => Err(failed(CHANGED)),
    }
}

/// What a preparation made: its directory as checked, its record's id,
/// and for a Git workspace its repo, the new branch it asked for and the
/// commit its worktree starts from (and, made from a tag, that tag with it:
/// what a clean check counts as pushed, [`TagStart`]).
struct Made<'a> {
    at: &'a Resolved,
    id: &'a str,
    repo: Option<&'a str>,
    branch: Option<&'a str>,
    start: Option<&'a str>,
    tag_start: Option<TagStart<'a>>,
}

/// What a preparation made removed, while its directory is still the one
/// made (its identity as checked), and only what holds no work:
///
/// - a worktree of Atem's clone of its repo, removed as Git removes a clean
///   one (unlocked, no `--force`); with `clean`, only if its Git work reads
///   clean, with nothing unpushed and nothing unknown (`GitWork::read`);
/// - else the marker naming its record and the directory, only if nothing
///   else is in it.
///
/// Its new branch goes too (the one its add made, or that an add that
/// failed made before its checkout), only while no worktree has it and its
/// tip is still the commit the worktree started from: nothing on it that
/// the clone's `refs/remotes/…` doesn't hold. Whether the directory is gone.
fn remove_made(git: &Git, repos: &Path, made: &Made, clean: bool) -> bool {
    let at = made.at;
    let still = std::fs::symlink_metadata(at.dir()).is_ok_and(|meta| {
        meta.is_dir() && !meta.file_type().is_symlink() && super::DirId::of(&meta).same(&at.id())
    });
    let clone = made.repo.filter(|_| still).and_then(|repo| {
        atem_clone_of(at.dir(), repos).filter(|info| info.bare_name == bare_name(repo))
    });
    let removed = match clone {
        Some(info) => {
            let work = clean.then(|| {
                crate::runtime::workspace_launch::GitWork::read(
                    at,
                    git.other,
                    std::time::Instant::now() + git.fetch,
                    None,
                    made.tag_start,
                )
            });
            if work.is_some_and(|w| w.dirty || w.unpushed || w.unknown) {
                return false;
            }
            git.worktree_remove(&info.bare, at.dir()).is_ok()
        }
        None if still => {
            // Nothing in it but (maybe) its marker: never a directory kept
            // touched.
            let only_marker = std::fs::read_dir(at.dir())
                .is_ok_and(|mut entries| entries.all(|e| e.is_ok_and(|e| e.file_name() == MARKER)));
            let marked = marker_id(at.dir()).as_deref() == Some(made.id);
            only_marker
                && (!marked || std::fs::remove_file(at.dir().join(MARKER)).is_ok())
                && std::fs::remove_dir(at.dir()).is_ok()
        }
        None => false,
    };
    if let (Some(repo), Some(branch), Some(start)) = (made.repo, made.branch, made.start) {
        let bare = repos.join(bare_name(repo));
        if git.is_bare(&bare).unwrap_or(false)
            && !git.branch_checked_out(&bare, branch).unwrap_or(true)
            && git.branch_tip(&bare, branch).ok().flatten().as_deref() == Some(start)
        {
            let _ = git.branch_delete(&bare, branch);
        }
    }
    removed
}

/// At a start, before any preparation of this run: Atem's own half-made
/// clones (`<x>.git.partial`, a clone a stopped run was making) removed,
/// then each record a stopped run left `preparing` (its preparation went
/// with it; a launch waits for `ready`, so none of its launches ran there)
/// becomes `failed` ([`INTERRUPTED`]), unless a session runs at or under
/// its directory (one of `holds`' sessions as the bridge last saw them, the
/// workers adopted at the start among them, or a launch in flight: by its
/// record, its path or its identity): that record is kept `preparing`,
/// nothing removed, with a `runtime.log` line (a later start settles it).
/// What a record made is removed only while its directory is still the one
/// recorded (its identity at its path) and holds no work ([`remove_made`]
/// with `clean`): empty (or holding only its marker), or a worktree of
/// Atem's clone of its repo whose Git work reads clean with nothing
/// unpushed (with its new branch, still at its start); otherwise it is
/// kept, Atem no longer managing it. One `runtime.log` line per record.
/// Then what a removal stopped half way left: its tombstones
/// (`lifecycle::sweep`), a worktree it unlocked (`lifecycle::relock`).
/// Blocking.
pub fn settle(state: &Path, roots: &Roots, git: &Git, holds: &Holds) {
    let repos = repos_dir(state);
    if let Ok(entries) = std::fs::read_dir(&repos) {
        for entry in entries.flatten() {
            let partial = entry
                .file_name()
                .as_encoded_bytes()
                .ends_with(b".git.partial")
                && entry.file_type().is_ok_and(|t| t.is_dir());
            if partial && std::fs::remove_dir_all(entry.path()).is_ok() {
                eprintln!(
                    "atem runtime: workspaces: a clone the last run was making removed ({})",
                    entry.file_name().to_string_lossy()
                );
            }
        }
    }
    // No records yet: nothing was ever prepared (none made here either).
    if std::fs::symlink_metadata(state.join(super::store::DB_FILE)).is_err() {
        return;
    }
    let db = match WorkspaceDb::open(state) {
        Ok(db) => db,
        Err(error) => {
            eprintln!(
                "atem runtime: workspaces left preparing by the last run can't be settled: {error:#}"
            );
            return;
        }
    };
    let store = db.store();
    let rows = match store.list() {
        Ok(rows) => rows,
        Err(error) => {
            eprintln!(
                "atem runtime: workspaces left preparing by the last run can't be settled: {error}"
            );
            return;
        }
    };
    for row in rows
        .into_iter()
        .filter(|r| r.state == WorkspaceState::Preparing && r.kind == WorkspaceKind::Created)
    {
        let recorded = roots.recorded(&row.root, &row.path);
        // A session there (as of now, each record read afresh): kept.
        if session_in(&row, roots, recorded.as_ref().ok(), &holds.live_now()) {
            eprintln!(
                "atem runtime: workspace {}: left preparing by the last run, but a session runs in it; kept preparing (a later start settles it)",
                row.id
            );
            continue;
        }
        let removed = match recorded {
            Ok(at) if at.id().same(&row.dir_id) => {
                // The commit its worktree started from: as recorded, else
                // as the clone holds its ref now (a record from before it
                // was kept).
                let start = match (&row.start, &row.repo, &row.git_ref) {
                    (Some(start), _, _) => Some(start.clone()),
                    (None, Some(repo), Some(r)) => {
                        let bare = repos.join(bare_name(repo));
                        git.is_bare(&bare)
                            .unwrap_or(false)
                            .then(|| git.commit_of(&bare, r).ok().flatten())
                            .flatten()
                    }
                    _ => None,
                };
                let made = Made {
                    at: &at,
                    id: &row.id,
                    repo: row.repo.as_deref(),
                    branch: row.branch.as_deref(),
                    start: start.as_deref(),
                    tag_start: TagStart::of(&row),
                };
                remove_made(git, &repos, &made, true)
            }
            _ => false,
        };
        if store
            .set_state(&row.id, WorkspaceState::Failed, Some(INTERRUPTED))
            .is_err()
        {
            eprintln!(
                "atem runtime: workspace {}: {INTERRUPTED}; its record couldn't be marked failed",
                row.id
            );
            continue;
        }
        let what = if removed {
            "what it made removed"
        } else {
            "its directory kept (gone, replaced, or holding work), no longer managed"
        };
        eprintln!("atem runtime: workspace {}: {INTERRUPTED}; {what}", row.id);
    }
    // What a removal stopped half way left (its tombstones, a worktree it
    // unlocked).
    super::lifecycle::sweep(state, roots, &db);
    super::lifecycle::relock(roots, git, &db);
}

/// Whether a session of `live` runs in `row`, a record left `preparing`: by
/// its record, at or under its directory by path, or (its directory found
/// at its path, `at`) by identity ([`holds_session`]). Blocking (the disk).
fn session_in(
    row: &WorkspaceRow,
    roots: &Roots,
    at: Option<&Resolved>,
    live: &[LiveSession],
) -> bool {
    let dir = roots.dir_of(&row.root, &row.path);
    live.iter().any(|s| {
        s.workspace_id.as_deref() == Some(row.id.as_str())
            || dir.as_ref().is_some_and(|dir| s.cwd.starts_with(dir))
    }) || at.is_some_and(|at| holds_session(row, at, live))
}

/// A preparation under way: its launch request, its workspace's id, and
/// whether its launch was given up (past [`PREPARE_DEADLINE`]: its queue
/// stays held until its thread ends).
struct Running {
    request: String,
    id: String,
    /// Its workspace for `runtime.log` ([`CreatePlan::described`]), and who
    /// asked.
    described: String,
    created_by: String,
    job: Job<Prepared>,
    given_up: bool,
    /// Set as it is given up: its job then makes nothing more of it.
    abandoned: Abandoned,
}

/// The settling of what the last run left ([`settle`]).
enum Settle {
    Due,
    Running(Job<()>),
    Done,
}

/// The preparations of the launches that create their workspace, each a
/// job of its own (given up only past [`PREPARE_DEADLINE`]): at most one at
/// a time per repo (its clone and fetch run once at a time, and the creates
/// queued behind it share the clone), an empty directory's at once; none
/// before the last run's are settled ([`settle`]). The pass hands them in
/// and collects what became of them ([`Preparing::pass`]).
pub struct Preparing {
    budget: JobBudget,
    /// By queue ([`CreatePlan::queue`]).
    running: HashMap<String, Running>,
    /// Waiting for their queue, in order.
    queued: VecDeque<(String, CreatePlan)>,
    settle: Settle,
    /// The process groups of their Git calls (killed at an orderly stop).
    groups: Groups,
}

impl Default for Preparing {
    fn default() -> Self {
        Self {
            budget: JobBudget::lasting(PREPARE_DEADLINE),
            running: HashMap::new(),
            queued: VecDeque::new(),
            settle: Settle::Due,
            groups: Groups::default(),
        }
    }
}

impl Preparing {
    /// Preparations given up after `deadline` (tests).
    #[cfg(test)]
    pub fn with_deadline(deadline: Duration) -> Self {
        Self {
            budget: JobBudget::lasting(deadline),
            ..Self::default()
        }
    }

    /// Whether the last run's are still to be settled (not started yet).
    pub fn settle_due(&self) -> bool {
        matches!(self.settle, Settle::Due)
    }

    /// Whether the last run's were settled (its tombstones swept too): the
    /// daily expiry waits for it.
    pub fn settled(&self) -> bool {
        matches!(self.settle, Settle::Done)
    }

    /// The last run's settled now, in the background ([`settle`]: the
    /// sessions and launches in flight as `holds` has them), unless started
    /// already.
    pub fn start_settle(&mut self, state: PathBuf, roots: Roots, mut git: Git, holds: Holds) {
        if !self.settle_due() {
            return;
        }
        git.groups = Some(self.groups.clone());
        if let Some(job) = self
            .budget
            .spawn(move || settle(&state, &roots, &git, &holds))
        {
            self.settle = Settle::Running(job);
        }
    }

    /// `plan`, the preparation of launch `request`'s workspace, queued.
    pub fn add(&mut self, request: String, mut plan: CreatePlan) {
        plan.git.groups = Some(self.groups.clone());
        self.queued.push_back((request, plan));
    }

    /// Every Git call of theirs still running killed (an orderly stop: none
    /// outlives the runtime; what they leave, the next start settles).
    pub fn kill_running(&self) {
        self.groups.kill();
    }

    /// Launch `request`'s preparation dropped if it hasn't started (nothing
    /// was made); one under way goes on, what it makes kept.
    pub fn cancel(&mut self, request: &str) {
        self.queued.retain(|(r, _)| r != request);
    }

    /// Every preparation not started dropped (the host's identity changed:
    /// their launches went aside with the old records).
    pub fn cancel_all(&mut self) {
        self.queued.clear();
    }

    /// The ids of the workspaces being prepared, or waiting to be.
    pub fn ids(&self) -> HashSet<String> {
        let queued = self.queued.iter().map(|(_, plan)| plan.id.clone());
        let running = self.running.values().map(|r| r.id.clone());
        queued.chain(running).collect()
    }

    /// What ended since the last pass, by launch request: a preparation
    /// given up past its deadline, or whose job went away, as
    /// [`NOT_ENDED`] (its record left as it is: `preparing`, settled at the
    /// next start, if its thread never ends); a given-up one keeps its
    /// queue held until its thread ends, and makes nothing more meanwhile
    /// ([`Abandoned`]: no directory made, none marked `ready`; one made
    /// already failed and removed while it holds no work). Then the next of
    /// each queue started, once the last run's are settled.
    pub fn pass(&mut self) -> Vec<(String, Prepared)> {
        if let Settle::Running(job) = &mut self.settle
            && !matches!(job.poll(), Polled::Running)
        {
            self.settle = Settle::Done;
        }
        let mut out = Vec::new();
        let queues: Vec<String> = self.running.keys().cloned().collect();
        for queue in queues {
            let running = self.running.get_mut(&queue).expect("listed");
            let ended = match running.job.poll() {
                Polled::Running => continue,
                // Its launch already told: the queue frees now.
                _ if running.given_up => {
                    self.running.remove(&queue);
                    continue;
                }
                Polled::Ready(prepared) => prepared,
                // Given up (or gone): its launch told now, its queue held
                // until its thread ends (a later poll says so).
                Polled::Gone => {
                    running.given_up = true;
                    running.abandoned.set();
                    eprintln!(
                        "atem runtime: workspace {} couldn't be created for {}: {NOT_ENDED}",
                        running.described,
                        super::one_line(&running.created_by)
                    );
                    out.push((
                        running.request.clone(),
                        Prepared::Failed { reason: NOT_ENDED },
                    ));
                    continue;
                }
            };
            let running = self.running.remove(&queue).expect("listed");
            out.push((running.request, ended));
        }
        if matches!(self.settle, Settle::Done) {
            self.start_queued();
        }
        out
    }

    /// The first waiting of each queue with none running, started.
    fn start_queued(&mut self) {
        let mut waiting = VecDeque::new();
        while let Some((request, plan)) = self.queued.pop_front() {
            let queue = plan.queue();
            if self.running.contains_key(&queue) {
                waiting.push_back((request, plan));
                continue;
            }
            let job_plan = plan.clone();
            match self.budget.spawn(move || run(&job_plan)) {
                Some(job) => {
                    let running = Running {
                        request,
                        described: plan.described(),
                        created_by: plan.created_by,
                        id: plan.id,
                        job,
                        given_up: false,
                        abandoned: plan.abandoned,
                    };
                    self.running.insert(queue, running);
                }
                // Too many given up still run: tried again next pass.
                None => waiting.push_back((request, plan)),
            }
        }
        self.queued = waiting;
    }

    /// Whether a preparation's job runs (a runtime asked to restart waits
    /// for it, as for a session starting: Git it started would outlive it).
    /// Not one waiting for its turn, which made nothing yet (its launch
    /// fails at the next start: its workspace never got ready), nor the
    /// settling of the last run's, which the next start does again.
    pub fn busy(&self) -> bool {
        !self.running.is_empty()
    }

    /// How many run, and how many wait (tests).
    #[cfg(test)]
    pub fn counts(&self) -> (usize, usize) {
        (self.running.len(), self.queued.len())
    }
}
