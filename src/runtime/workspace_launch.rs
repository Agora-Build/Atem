//! Where a launch runs (designs/agent-workspaces.md §5): a workspace as a
//! launch resolved it, what its directory's content says, and the
//! directory a local launch belongs to.
//!
//! - [`DirFacts`]: a directory's project key (Git, bounded) and Atem's
//!   clones on its way down from `/`, read off the async pass
//!   ([`DirFactsCache`]: one job per directory, the answer kept 60 s, keyed
//!   by the directory's identity);
//! - [`ResolvedWorkspace`]: a launch's workspace as resolved from those
//!   facts, checked again at the spawn boundary from fresh content
//!   ([`ResolvedWorkspace::still`]: the same directory, project and agent
//!   configuration decision);
//! - [`local_workspace`]: the workspace a local launch's directory is in
//!   (blocking, off the pass).
//!
//! Which of these a request or a send names, and what it may do, is the
//! bridge's (`workspace_bridge.rs`).
use super::host_work::Config;
use super::workspaces::{DirId, Resolved, Roots, created_clones_on, project_key, repo_slug};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// What a directory's content says, read off the async pass
/// ([`DirFacts::read`]): its project key, and each of Atem's clones from
/// `/` down to it (the bare clone's `<slug>.git`; none for a `.git` file
/// another user owns, whose repo can't be told).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirFacts {
    pub project: String,
    clones: Vec<Option<String>>,
}

impl DirFacts {
    /// `at`'s, read now: its project key ([`project_key`]: Git, bounded)
    /// and the clones on its way down
    /// ([`created_clones_on`](super::workspaces::created_clones_on), Atem's
    /// in `repos_dir`). Blocking (Git and the disk).
    pub fn read(at: &Resolved, repos_dir: &Path) -> DirFacts {
        DirFacts {
            project: project_key(at.dir()),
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
            project: project.into(),
            clones: clones.iter().map(|c| c.map(str::to_string)).collect(),
        }
    }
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
/// true`: off for another user's `.git` (none), a clone of no listed repo,
/// or one whose `<slug>.git` several listed repos share with at least one
/// of them without it.
fn clones_off(config: &Config, clones: &[Option<String>]) -> bool {
    clones.iter().any(|clone| {
        let Some(bare) = clone else {
            return true;
        };
        let mut repos = config
            .repos
            .iter()
            .filter(|r| format!("{}.git", repo_slug(&r.repo)) == *bare)
            .peekable();
        repos.peek().is_none() || repos.any(|r| !r.agent_config)
    })
}

/// Whether a launch in `at` leaves the repo's own agent configuration out
/// (designs/agent-workspaces.md §5; ruling R6): decided by content, never by
/// a record. Every directory from `/` down to `at` is looked at
/// ([`created_clones_on`](super::workspaces::created_clones_on)): the
/// configuration loads only if each of Atem's clones found there is of a
/// repo `config` lists with `agent_config = true`. Off for a clone of no
/// listed repo, one whose `<slug>.git` several repos share with at least
/// one of them without it, and a `.git` file another user owns (its repo
/// can't be told). Blocking (the disk): at the spawn boundary, and off the
/// pass ([`DirFacts`]).
pub fn repo_config_off(config: &Config, at: &Resolved, repos_dir: &Path) -> bool {
    clones_off(config, &clones_of(at, repos_dir))
}

/// How long a directory's facts are taken as read (ruling R7).
pub const FACTS_TTL: Duration = Duration::from_secs(60);
/// The most directories whose facts are kept, and whose reads run, at once.
const MAX_FACTS: usize = 1024;

/// The facts of the directories launches name, read off the async pass
/// (ruling R7: no Git on the bridge's pass): one background job per
/// directory at a time (`spawn_blocking`), its answer kept [`FACTS_TTL`]
/// under the directory's identity ([`DirId`], its birth time included), and
/// dropped when the directory at its path is another by the time the read
/// ends. The pass collects finished jobs ([`DirFactsCache::pass`]).
#[derive(Default)]
pub struct DirFactsCache {
    read: HashMap<DirId, (Instant, DirFacts)>,
    jobs: HashMap<DirId, tokio::sync::oneshot::Receiver<Option<DirFacts>>>,
    /// Tests: a miss is read at once, on the caller's thread (the bridge's
    /// tests that aren't about the miss).
    #[cfg(test)]
    pub inline: bool,
}

impl DirFactsCache {
    /// An empty cache (tests: reading a miss at once, `inline`).
    pub fn new() -> Self {
        Self {
            #[cfg(test)]
            inline: true,
            ..Default::default()
        }
    }

    /// `at`'s facts, read within [`FACTS_TTL`]: none while they're being
    /// read (a job started for its directory if none runs, or there is no
    /// room for one now).
    pub fn get(&mut self, at: &Resolved, repos_dir: &Path) -> Option<DirFacts> {
        let id = at.id();
        self.collect(&id);
        if let Some((when, facts)) = self.read.get(&id)
            && when.elapsed() < FACTS_TTL
        {
            return Some(facts.clone());
        }
        #[cfg(test)]
        if self.inline {
            let facts = DirFacts::read(at, repos_dir);
            self.read.insert(id, (Instant::now(), facts.clone()));
            return Some(facts);
        }
        if !self.jobs.contains_key(&id) && self.jobs.len() < MAX_FACTS {
            let (tx, rx) = tokio::sync::oneshot::channel();
            let (at, repos_dir) = (at.clone(), repos_dir.to_path_buf());
            let read = move || {
                let facts = DirFacts::read(&at, &repos_dir);
                // The directory at its path is still the one asked about.
                let same = std::fs::symlink_metadata(at.dir())
                    .is_ok_and(|meta| DirId::of(&meta).same(&at.id()));
                let _ = tx.send(same.then_some(facts));
            };
            match tokio::runtime::Handle::try_current() {
                Ok(runtime) => drop(runtime.spawn_blocking(read)),
                Err(_) => drop(std::thread::spawn(read)),
            }
            self.jobs.insert(id, rx);
        }
        None
    }

    /// The finished reads collected and the expired answers dropped (each
    /// pass), at most [`MAX_FACTS`] kept (the oldest go first).
    pub fn pass(&mut self) {
        let ids: Vec<DirId> = self.jobs.keys().copied().collect();
        for id in ids {
            self.collect(&id);
        }
        self.read.retain(|_, (when, _)| when.elapsed() < FACTS_TTL);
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

    /// `id`'s read, if it ended: its answer kept (none: the directory
    /// changed meanwhile, or the job went away).
    fn collect(&mut self, id: &DirId) {
        let Some(job) = self.jobs.get_mut(id) else {
            return;
        };
        match job.try_recv() {
            Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {}
            Ok(Some(facts)) => {
                self.jobs.remove(id);
                self.read.insert(*id, (Instant::now(), facts));
            }
            Ok(None) | Err(tokio::sync::oneshot::error::TryRecvError::Closed) => {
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
/// from a record) and whether the repo's own agent configuration stays out
/// (decided by the directory's content: an Atem-made clone of a repo
/// without `agent_config`). Checked again at the spawn boundary
/// ([`ResolvedWorkspace::still`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedWorkspace {
    pub id: String,
    pub dir: PathBuf,
    pub project: String,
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
    /// project, and the same decision on the repo's agent configuration
    /// (`config`'s repos as re-read, every clone on the way down: ruling
    /// R6). Blocking (the disk and Git).
    pub fn still(&self, config: &Config) -> bool {
        let Ok(roots) = config.roots() else {
            return false;
        };
        roots.recorded(&self.root, &self.path).is_ok_and(|at| {
            at.dir() == self.dir
                && at.id().same(&self.dir_id)
                && project_key(at.dir()) == self.project
                && repo_config_off(config, &at, &self.repos_dir) == self.no_repo_config
        })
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
        if project_key(&self.dir) != self.project {
            anyhow::bail!("the launch's workspace's Git project changed");
        }
        Ok(())
    }

    /// What a launch record keeps of it.
    pub fn launched(&self) -> LaunchedWorkspace {
        LaunchedWorkspace {
            id: self.id.clone(),
            project: self.project.clone(),
        }
    }
}

/// A launch's approval at the spawn boundary (its guard): `runtime.toml` in
/// `config_dir` as re-read now loads with hosting on, still approves
/// `profile` (and `route`, a launch on message's) as they were, and its
/// `workspace` still resolves as it did ([`ResolvedWorkspace::still`]).
/// Blocking (the disk and Git).
pub fn still_approved(
    config_dir: &Path,
    profile: &super::host_work::Profile,
    route: Option<&super::host_work::Route>,
    workspace: &ResolvedWorkspace,
) -> bool {
    Config::load(config_dir).is_ok_and(|c| {
        c.enabled
            && c.profile(&profile.id) == Some(profile)
            && route.is_none_or(|route| c.route(&route.id) == Some(route))
            && workspace.still(&c)
    })
}

/// The workspace a launch runs in, as its record keeps it: the workspace's
/// id and project key, as resolved when the launch was reserved (the
/// project of the tasks waiting for its session).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchedWorkspace {
    pub id: String,
    pub project: String,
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
            &facts.project,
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
    /// allows it; a clone of no listed repo, another user's `.git`, and a
    /// `<slug>.git` two listed repos share with one of them not allowing it
    /// keep it out. A directory with no clone loads its own, as the owner's
    /// own directories do.
    #[test]
    fn the_repo_configuration_loads_only_where_every_clone_allows_it() {
        let config = Config {
            repos: vec![
                repo("example.com/a/allowed", true),
                repo("example.com/a/denied", false),
                repo("example.com/x/shared", true),
                repo("example.com/y/shared", false),
                repo("example.com/z/both", true),
                repo("example.org/z/both", true),
            ],
            ..Default::default()
        };
        let off = |clones: &[Option<&str>]| DirFacts::of("p", clones).repo_config_off(&config);
        assert!(!off(&[]), "no clone: the owner's own directory");
        assert!(!off(&[Some("allowed.git")]));
        assert!(
            !off(&[Some("both.git")]),
            "every repo of the slug allows it"
        );
        assert!(off(&[Some("denied.git")]));
        assert!(off(&[Some("unlisted.git")]), "a clone of no listed repo");
        assert!(off(&[None]), "another user's .git");
        assert!(
            off(&[Some("shared.git")]),
            "one repo of the slug doesn't allow it"
        );
        assert!(
            off(&[Some("allowed.git"), Some("denied.git")]),
            "a denied clone inside an allowed one"
        );
        assert!(off(&[Some("denied.git"), Some("allowed.git")]));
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
        std::fs::write(
            ws.join(".git"),
            format!(
                "gitdir: {}\n",
                repos.join("allowed.git/worktrees/ws").display()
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
        assert_eq!(own, vec![Some("allowed.git".to_string())]);
        assert!(!off(&own));
        // Another user's: unknown, out.
        let theirs = names(&owner);
        assert_eq!(theirs, vec![None]);
        assert!(off(&theirs));
    }
}
