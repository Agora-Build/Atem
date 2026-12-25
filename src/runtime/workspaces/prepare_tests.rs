//! Created workspaces prepared ([`prepare`]): an empty directory or a
//! worktree of Atem's clone of the git fixture (`file://`), what a failure
//! leaves, and what the next start settles.
use super::git::{Git, Groups};
use super::git_tests::{fixture, fixture_git};
use super::lifecycle::{Holds, LiveSession};
use super::prepare::*;
use super::tests::{Fx, rp};
use super::*;
use crate::runtime::host_work::RepoConfig;
use atem_client::session::workspace::{RefName, WorkspaceKind, WorkspaceState};

const REPO: &str = "example.com/fixture/repo";

/// A root `r`, the runtime's state, the git fixture's URL and a
/// `runtime.toml` listing its repo.
struct Rig {
    fx: Fx,
    roots: Roots,
    state: PathBuf,
    url: String,
    config: PathBuf,
}

impl Rig {
    fn new() -> Self {
        let fx = Fx::new();
        let url = fixture(&fx.dir("src"));
        let roots = fx.roots(&["r"]);
        let state = fx.dir("state");
        let config = fx.repo_config("config", &fx.root("r"), REPO, &url);
        Rig {
            fx,
            roots,
            state,
            url,
            config,
        }
    }

    fn root(&self) -> String {
        self.fx.root("r")
    }

    /// A plan for `kind` at the default spot, a fresh id, no limit.
    fn plan(&self, kind: CreateKind) -> CreatePlan {
        CreatePlan {
            id: new_workspace_id(),
            roots: self.roots.clone(),
            at: None,
            name: None,
            kind,
            state: self.state.clone(),
            config_dir: self.config.clone(),
            created_by: "member:owner".into(),
            max: 64,
            min_free_gb: 0,
            git: Git::default(),
            abandoned: Default::default(),
            free_gb: None,
        }
    }

    /// The fixture's repo (its `refs` patterns, its agent configuration
    /// off) at `r`, on a new `branch` if named.
    fn git(&self, refs: &[&str], r: RefName, branch: Option<&str>) -> CreateKind {
        CreateKind::Git {
            repo: RepoConfig {
                repo: REPO.into(),
                url: self.url.clone(),
                refs: refs.iter().map(|r| r.to_string()).collect(),
                agent_config: false,
            },
            r,
            branch: branch.map(str::to_string),
        }
    }

    fn record(&self, id: &str) -> Option<WorkspaceRow> {
        WorkspaceDb::open(&self.state)
            .unwrap()
            .store()
            .by_id(id)
            .unwrap()
    }

    fn repos(&self) -> PathBuf {
        repos_dir(&self.state)
    }

    /// The bare clones in Atem's store.
    fn clones(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.repos())
            .map(|d| {
                d.map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        names
    }

    /// A branch `name` of the fixture whose checkout takes about `secs`
    /// seconds in Atem's clone (made first): a smudge filter that sleeps.
    fn slow_branch(&self, name: &str, secs: u32) {
        let src = self.fx.base.join("src/fixture-src");
        fixture_git(&src, &["checkout", "-q", "-b", name, "main"]);
        std::fs::write(src.join(".gitattributes"), "a filter=slow\n").unwrap();
        fixture_git(&src, &["add", ".gitattributes"]);
        fixture_git(&src, &["commit", "-q", "-m", name]);
        fixture_git(&src, &["checkout", "-q", "main"]);
        let fixture_bare = self.fx.base.join("src/fixture.git");
        fixture_git(&src, &["push", "-q", fixture_bare.to_str().unwrap(), name]);
        let bare = self.repos().join(bare_name(REPO));
        let smudge = format!("sleep {secs}; cat");
        fixture_git(&bare, &["config", "filter.slow.smudge", &smudge]);
        fixture_git(&bare, &["config", "filter.slow.clean", "cat"]);
        fixture_git(&bare, &["config", "filter.slow.required", "true"]);
    }

    /// Waits until record `id` is written (a preparation's step 4).
    fn wait_for_record(&self, id: &str) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while self.record(id).is_none() {
            assert!(std::time::Instant::now() < deadline, "no record");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    /// What's under the root.
    fn under_root(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.fx.base.join("r"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }
}

fn branch(name: &str) -> RefName {
    RefName::Branch(name.into())
}

fn ready(prepared: Prepared) -> (String, Resolved, crate::runtime::workspace_launch::DirFacts) {
    match prepared {
        Prepared::Ready { id, at, facts } => (id, at, facts),
        Prepared::Failed { reason } => panic!("failed: {reason}"),
    }
}

fn reason(prepared: Prepared) -> &'static str {
    match prepared {
        Prepared::Failed { reason, .. } => reason,
        Prepared::Ready { id, .. } => panic!("{id} was made"),
    }
}

/// An empty directory: made at the default spot (its id), at a name, or
/// where `{root, path}` says, holding its marker, its record `ready` with
/// its project read (`local:<its name>`) and its creator.
#[test]
fn an_empty_directory_is_made_with_its_marker_and_record() {
    let rig = Rig::new();
    let plan = rig.plan(CreateKind::Empty);
    let (id, at, facts) = ready(run(&plan));
    assert_eq!(id, plan.id);
    assert_eq!(at.dir(), rig.fx.base.join("r").join(&id));
    assert_eq!(marker_id(at.dir()).as_deref(), Some(id.as_str()));
    assert_eq!(facts.project, Some(format!("local:{id}")));
    let row = rig.record(&id).unwrap();
    assert_eq!(
        (row.kind, row.state, row.path.as_str()),
        (WorkspaceKind::Created, WorkspaceState::Ready, id.as_str())
    );
    assert_eq!(row.created_by.as_deref(), Some("member:owner"));
    assert_eq!(row.project, format!("local:{id}"));
    assert_eq!(row.dir_id, at.id());
    assert!(row.agent_config && row.repo.is_none() && row.clone.is_none());

    let mut named = rig.plan(CreateKind::Empty);
    named.name = Some("proj".into());
    let (_, at, _) = ready(run(&named));
    assert_eq!(at.path(), "proj");
    rig.fx.dir("r/a");
    let mut placed = rig.plan(CreateKind::Empty);
    placed.at = Some(rp(&rig.root(), "a/new"));
    let (_, at, facts) = ready(run(&placed));
    assert_eq!(at.dir(), rig.fx.base.join("r/a/new"));
    assert_eq!(facts.project.as_deref(), Some("local:new"));
}

/// A Git workspace: Atem's clone of the repo made once (`<slug>-<hash>.git`
/// in its store), the one ref fetched, a locked worktree at the default
/// spot, detached at the ref or on a new branch from it; its record `ready`
/// with its clone's names, its repo, ref and branch, its agent
/// configuration as the repo says.
#[test]
fn a_worktree_of_an_allowed_repo_is_made_at_its_ref() {
    let rig = Rig::new();
    let plan = rig.plan(rig.git(&["main", "release/*"], branch("main"), None));
    let (id, at, facts) = ready(run(&plan));
    let bare = bare_name(REPO);
    assert_eq!(rig.clones(), vec![bare.clone()]);
    assert_eq!(at.path(), format!("repo-{id}"));
    assert_eq!(
        fixture_git(at.dir(), &["rev-parse", "--abbrev-ref", "HEAD"]).trim(),
        "HEAD"
    );
    let info = atem_clone_of(at.dir(), &rig.repos()).unwrap();
    let row = rig.record(&id).unwrap();
    assert_eq!(row.state, WorkspaceState::Ready);
    assert_eq!(
        row.clone,
        Some(CloneName {
            bare: bare.clone(),
            worktree: info.worktree_name
        })
    );
    assert_eq!(
        (row.repo.as_deref(), row.git_ref.clone(), row.agent_config),
        (Some(REPO), Some(branch("main")), false)
    );
    assert!(facts.repo_config_off(&crate::runtime::host_work::Config {
        repos: vec![RepoConfig {
            repo: REPO.into(),
            url: rig.url.clone(),
            refs: vec!["*".into()],
            agent_config: false,
        }],
        ..Default::default()
    }));
    // On a new branch, sharing the clone.
    let plan = rig.plan(rig.git(
        &["main", "release/*"],
        branch("release/1"),
        Some("feature/x"),
    ));
    let (id, at, _) = ready(run(&plan));
    assert_eq!(rig.clones(), vec![bare]);
    assert_eq!(
        fixture_git(at.dir(), &["rev-parse", "--abbrev-ref", "HEAD"]).trim(),
        "feature/x"
    );
    assert!(at.dir().join("r").exists());
    assert_eq!(
        rig.record(&id).unwrap().branch.as_deref(),
        Some("feature/x")
    );
}

/// A ref its repo's patterns refuse is never fetched (the clone isn't even
/// made); a branch checked out in another workspace, or one that exists,
/// is refused before anything is made; a clone that fails leaves nothing.
#[test]
fn refusals_before_anything_is_made() {
    let rig = Rig::new();
    let refused = rig.plan(rig.git(&["release/*"], branch("main"), None));
    assert_eq!(reason(run(&refused)), REF_NOT_ALLOWED);
    assert!(rig.clones().is_empty(), "nothing fetched");
    assert!(rig.under_root().is_empty());

    let first = rig.plan(rig.git(&["*"], branch("main"), Some("feature/x")));
    let (first_id, _, _) = ready(run(&first));
    let before = rig.under_root();
    let again = rig.plan(rig.git(&["*"], branch("v2/x"), Some("feature/x")));
    assert_eq!(
        reason(run(&again)),
        "the branch is checked out in another workspace"
    );
    assert_eq!(rig.under_root(), before);
    assert!(rig.record(&again.id).is_none());
    // A branch Atem's clone has, checked out nowhere.
    let bare = rig.repos().join(bare_name(REPO));
    fixture_git(&bare, &["branch", "kept", "refs/remotes/origin/main"]);
    let kept = rig.plan(rig.git(&["*"], branch("main"), Some("kept")));
    assert_eq!(reason(run(&kept)), "a branch of that name exists already");
    assert!(rig.record(&first_id).is_some());

    let mut broken = rig.plan(rig.git(&["*"], branch("main"), None));
    let nowhere = format!("file://{}", rig.fx.base.join("nowhere.git").display());
    if let CreateKind::Git { repo, .. } = &mut broken.kind {
        repo.repo = "example.com/fixture/gone".into();
        repo.url = nowhere.clone();
    }
    broken.config_dir = rig.fx.repo_config(
        "config-gone",
        &rig.root(),
        "example.com/fixture/gone",
        &nowhere,
    );
    match run(&broken) {
        Prepared::Failed { reason } => assert_eq!(reason, "the repo couldn't be cloned"),
        Prepared::Ready { .. } => panic!("cloned nothing"),
    }
    assert!(rig.record(&broken.id).is_none());
    assert_eq!(rig.clones(), vec![bare_name(REPO)], "no partial clone left");
    assert_eq!(rig.under_root(), before);
}

/// A worktree's add that fails after the directory was made (its checkout:
/// a required filter that fails) leaves nothing of it: the directory, the
/// branch its add made and Git's metadata gone, the record `failed` with
/// its reason.
#[test]
fn a_failed_worktree_removes_what_was_made() {
    let rig = Rig::new();
    ready(run(&rig.plan(rig.git(&["*"], branch("main"), None))));
    // A branch whose checkout runs a filter, and a clone whose filter fails.
    let src = rig.fx.base.join("src/fixture-src");
    fixture_git(&src, &["checkout", "-q", "-b", "filtered"]);
    std::fs::write(src.join(".gitattributes"), "a filter=fail\n").unwrap();
    fixture_git(&src, &["add", ".gitattributes"]);
    fixture_git(&src, &["commit", "-q", "-m", "filtered"]);
    let fixture_bare = rig.fx.base.join("src/fixture.git");
    fixture_git(
        &src,
        &["push", "-q", fixture_bare.to_str().unwrap(), "filtered"],
    );
    let bare = rig.repos().join(bare_name(REPO));
    fixture_git(&bare, &["config", "filter.fail.smudge", "false"]);
    fixture_git(&bare, &["config", "filter.fail.required", "true"]);
    let before = rig.under_root();
    let plan = rig.plan(rig.git(&["*"], branch("filtered"), Some("b-fail")));
    assert_eq!(reason(run(&plan)), "the worktree couldn't be added");
    assert_eq!(rig.under_root(), before, "the directory removed");
    let row = rig.record(&plan.id).unwrap();
    assert_eq!(row.state, WorkspaceState::Failed);
    assert_eq!(
        row.reason.as_deref(),
        Some("the worktree couldn't be added")
    );
    let git = Git::default();
    assert!(!git.has_branch(&bare, "b-fail").unwrap(), "its branch gone");
    let list = fixture_git(&bare, &["worktree", "list", "--porcelain"]);
    assert_eq!(list.matches("worktree ").count(), 2, "{list}");
}

/// Nothing is made inside a Git checkout, nor inside a workspace Atem
/// created (its marker on the way, or its record), nor at a path that
/// exists.
#[test]
fn no_workspace_is_made_inside_another_or_over_a_path() {
    let rig = Rig::new();
    let checkout = rig.fx.dir("r/checkout");
    fixture_git(&checkout, &["init", "-q"]);
    rig.fx.dir("r/checkout/sub");
    let (id, _, _) = ready(run(&{
        let mut p = rig.plan(CreateKind::Empty);
        p.name = Some("made".into());
        p
    }));
    rig.fx.dir("r/made/sub");
    rig.fx.dir("r/taken");
    for (path, refusal) in [
        ("checkout/new", PathRefusal::InsideCheckout),
        ("checkout/sub/new", PathRefusal::InsideCheckout),
        ("made/new", PathRefusal::InsideWorkspace),
        ("made/sub/new", PathRefusal::InsideWorkspace),
        ("taken", PathRefusal::Exists),
        ("nope/new", PathRefusal::ParentMissing),
    ] {
        let mut plan = rig.plan(CreateKind::Empty);
        plan.at = Some(rp(&rig.root(), path));
        assert_eq!(reason(run(&plan)), refusal.detail(), "{path}");
        assert!(rig.record(&plan.id).is_none());
    }
    assert!(!rig.fx.base.join("r/checkout/new").exists());
    assert!(!rig.fx.base.join("r/made/new").exists());
    // Its marker gone, its record still names it.
    std::fs::remove_file(rig.fx.base.join("r/made").join(MARKER)).unwrap();
    let mut plan = rig.plan(CreateKind::Empty);
    plan.at = Some(rp(&rig.root(), "made/sub/new"));
    assert_eq!(reason(run(&plan)), PathRefusal::InsideWorkspace.detail());
    assert!(!rig.fx.base.join("r/made/sub/new").exists());
    assert!(rig.record(&id).is_some());
}

/// `[workspaces] max`: the record refused at its limit, the directory made
/// for it removed; `min_free_gb` (the free-space seam): refused before
/// anything is made.
#[test]
fn the_limits_refuse_a_new_workspace() {
    let rig = Rig::new();
    ready(run(&rig.plan(CreateKind::Empty)));
    let before = rig.under_root();
    let mut full = rig.plan(CreateKind::Empty);
    full.max = 1;
    assert_eq!(reason(run(&full)), FULL);
    assert_eq!(rig.under_root(), before);
    assert!(rig.record(&full.id).is_none());
    let mut low = rig.plan(CreateKind::Empty);
    low.min_free_gb = 10;
    low.free_gb = Some(9);
    assert_eq!(reason(run(&low)), NO_ROOM);
    low.free_gb = Some(10);
    ready(run(&low));
    // The disk's own reading: a positive count of GiB on the temp dir.
    assert!(free_gb(&rig.fx.base.join("r/not/yet")).is_ok());
}

/// Two creates of one repo queue behind one job and share its clone; an
/// empty directory's runs beside them; none before the last run's are
/// settled.
#[test]
fn creates_of_a_repo_queue_behind_one_job() {
    let rig = Rig::new();
    let mut preparing = Preparing::default();
    let a = rig.plan(rig.git(&["*"], branch("main"), None));
    let b = rig.plan(rig.git(&["*"], branch("v2/x"), None));
    let e = rig.plan(CreateKind::Empty);
    preparing.add("a".into(), a.clone());
    preparing.add("b".into(), b.clone());
    preparing.add("e".into(), e.clone());
    assert!(preparing.pass().is_empty());
    assert_eq!(preparing.counts(), (0, 3), "waits for the settling");
    assert_eq!(preparing.ids().len(), 3);
    preparing.start_settle(
        rig.state.clone(),
        rig.roots.clone(),
        Git::default(),
        Holds::default(),
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    let mut ended = Vec::new();
    let mut most = 0;
    while ended.len() < 3 {
        assert!(std::time::Instant::now() < deadline, "{ended:?}");
        ended.extend(preparing.pass());
        let (running, _) = preparing.counts();
        most = most.max(running);
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(most <= 2, "one per repo, and the empty one: {most}");
    let mut requests: Vec<&str> = ended.iter().map(|(r, _)| r.as_str()).collect();
    requests.sort();
    assert_eq!(requests, ["a", "b", "e"]);
    let order: Vec<&str> = ended
        .iter()
        .map(|(r, _)| r.as_str())
        .filter(|r| *r != "e")
        .collect();
    assert_eq!(order, ["a", "b"], "the repo's in order");
    for (_, prepared) in ended {
        ready(prepared);
    }
    assert_eq!(rig.clones(), vec![bare_name(REPO)], "one clone");
    assert!(preparing.ids().is_empty());
}

/// A launch's preparation dropped before it started makes nothing.
#[test]
fn a_cancelled_preparation_makes_nothing() {
    let rig = Rig::new();
    let mut preparing = Preparing::default();
    let plan = rig.plan(CreateKind::Empty);
    preparing.add("x".into(), plan.clone());
    preparing.cancel("x");
    preparing.start_settle(
        rig.state.clone(),
        rig.roots.clone(),
        Git::default(),
        Holds::default(),
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while preparing.settle_due() || preparing.counts() != (0, 0) || !preparing.pass().is_empty() {
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(rig.under_root().is_empty());
    assert!(rig.record(&plan.id).is_none());
}

/// At a start, the records a stopped run left `preparing` become `failed`;
/// what their preparation made goes only while it is still the directory
/// recorded and holds nothing else: an empty directory (its marker
/// included), a worktree of Atem's clone with the branch its add made. One
/// holding other content, or gone, is only marked.
#[test]
fn the_last_runs_preparations_are_settled_at_a_start() {
    let rig = Rig::new();
    let db = WorkspaceDb::open(&rig.state).unwrap();
    let store = db.store();
    let preparing = |id: &str| {
        store
            .set_state(id, WorkspaceState::Preparing, None)
            .unwrap()
    };
    let (empty, empty_at, _) = ready(run(&rig.plan(CreateKind::Empty)));
    preparing(&empty);
    let (unmarked, unmarked_at, _) = ready(run(&rig.plan(CreateKind::Empty)));
    std::fs::remove_file(unmarked_at.dir().join(MARKER)).unwrap();
    preparing(&unmarked);
    let (tree, tree_at, _) = ready(run(&rig.plan(rig.git(
        &["*"],
        branch("main"),
        Some("feature/s"),
    ))));
    preparing(&tree);
    let (worked, worked_at, _) = ready(run(&rig.plan(CreateKind::Empty)));
    std::fs::write(worked_at.dir().join("work.txt"), "x").unwrap();
    preparing(&worked);
    // Made last: no later directory takes its inode.
    let (kept, _, _) = ready(run(&rig.plan(CreateKind::Empty)));
    let (gone, gone_at, _) = ready(run(&rig.plan(CreateKind::Empty)));
    std::fs::remove_file(gone_at.dir().join(MARKER)).unwrap();
    std::fs::remove_dir(gone_at.dir()).unwrap();
    preparing(&gone);

    settle(&rig.state, &rig.roots, &Git::default(), &Holds::default());
    for id in [&empty, &unmarked, &tree, &worked, &gone] {
        let row = rig.record(id).unwrap();
        assert_eq!(row.state, WorkspaceState::Failed, "{id}");
        assert_eq!(row.reason.as_deref(), Some(INTERRUPTED));
    }
    assert_eq!(rig.record(&kept).unwrap().state, WorkspaceState::Ready);
    assert!(!empty_at.dir().exists() && !unmarked_at.dir().exists());
    assert!(!tree_at.dir().exists());
    let bare = rig.repos().join(bare_name(REPO));
    assert!(!Git::default().has_branch(&bare, "feature/s").unwrap());
    assert!(worked_at.dir().join("work.txt").exists(), "kept");
}

/// One clone per repo: two repos sharing a last segment have clones of
/// their own, each named `<slug>-<8 hex>.git`.
#[test]
fn bare_clones_are_one_per_repo() {
    let (a, b) = (
        bare_name("example.com/x/shared"),
        bare_name("example.com/y/shared"),
    );
    assert_ne!(a, b);
    for name in [&a, &b] {
        let hex = name
            .strip_prefix("shared-")
            .and_then(|r| r.strip_suffix(".git"))
            .unwrap();
        assert!(hex.len() == 8 && hex.bytes().all(|c| c.is_ascii_hexdigit()));
    }
    assert_eq!(a, bare_name("example.com/x/shared"), "stable");
}

// --- review round 1 ---

/// Review I2: a directory at the repo's clone path that isn't a bare Git
/// directory (here in a home that is itself a repository) fails the
/// preparation and is never touched, nor is the repository around it.
#[test]
fn a_clone_path_that_isnt_a_bare_clone_is_never_used() {
    let rig = Rig::new();
    let home = rig.fx.dir("home");
    fixture_git(&home, &["init", "-q"]);
    fixture_git(
        &home,
        &["remote", "add", "origin", "file:///the-owners-own"],
    );
    let state = rig.fx.dir("home/.config/atem/runtime");
    let planted = repos_dir(&state).join(bare_name(REPO));
    std::fs::create_dir_all(&planted).unwrap();
    std::fs::write(planted.join("notes"), "mine").unwrap();
    let mut plan = rig.plan(rig.git(&["*"], branch("main"), None));
    plan.state = state.clone();
    assert_eq!(reason(run(&plan)), "Atem's clones can't be kept");
    assert_eq!(
        fixture_git(&home, &["remote", "get-url", "origin"]).trim(),
        "file:///the-owners-own"
    );
    assert_eq!(
        std::fs::read_to_string(planted.join("notes")).unwrap(),
        "mine"
    );
    assert!(rig.under_root().is_empty());
}

/// Review M7: a start's settling removes Atem's own half-made clones
/// (`<x>.git.partial`) and nothing else in the store.
#[test]
fn a_start_removes_half_made_clones() {
    let rig = Rig::new();
    ready(run(&rig.plan(rig.git(&["*"], branch("main"), None))));
    let partial = rig.repos().join("other-0123abcd.git.partial");
    std::fs::create_dir_all(partial.join("objects")).unwrap();
    settle(&rig.state, &rig.roots, &Git::default(), &Holds::default());
    assert!(!partial.exists());
    assert_eq!(rig.clones(), vec![bare_name(REPO)]);
}

/// Review M5 and N2: a `preparing` record's worktree goes at a start only
/// while it holds no work: one with an untracked file, or with a commit
/// that is on no remote branch, is kept (the record `failed`), its branch
/// too; a clean one goes, its branch with it only while that is still at
/// the commit the worktree started from.
#[test]
fn a_start_keeps_a_preparing_worktree_that_holds_work() {
    let rig = Rig::new();
    let db = WorkspaceDb::open(&rig.state).unwrap();
    let store = db.store();
    let make = |branch: &str| {
        let (id, at, _) = ready(run(&rig.plan(rig.git(
            &["*"],
            self::branch("main"),
            Some(branch),
        ))));
        store
            .set_state(&id, WorkspaceState::Preparing, None)
            .unwrap();
        (id, at)
    };
    let (dirty, dirty_at) = make("b-dirty");
    std::fs::write(dirty_at.dir().join("work.txt"), "x").unwrap();
    let (ahead, ahead_at) = make("b-ahead");
    std::fs::write(ahead_at.dir().join("c"), "c").unwrap();
    fixture_git(ahead_at.dir(), &["add", "c"]);
    fixture_git(ahead_at.dir(), &["commit", "-q", "-m", "c"]);
    let (clean, clean_at) = make("b-clean");
    // Committed and pushed: nothing held there, but its branch moved from
    // where the worktree started.
    let (pushed, pushed_at) = make("b-pushed");
    std::fs::write(pushed_at.dir().join("p"), "p").unwrap();
    fixture_git(pushed_at.dir(), &["add", "p"]);
    fixture_git(pushed_at.dir(), &["commit", "-q", "-m", "p"]);
    fixture_git(
        pushed_at.dir(),
        &["push", "-q", "origin", "HEAD:refs/heads/b-pushed"],
    );
    settle(&rig.state, &rig.roots, &Git::default(), &Holds::default());
    let bare = rig.repos().join(bare_name(REPO));
    let git = Git::default();
    for (id, at, branch) in [
        (&dirty, &dirty_at, "b-dirty"),
        (&ahead, &ahead_at, "b-ahead"),
    ] {
        assert_eq!(rig.record(id).unwrap().state, WorkspaceState::Failed);
        assert!(at.dir().exists(), "{branch} kept");
        assert!(git.has_branch(&bare, branch).unwrap(), "{branch} kept");
    }
    assert!(dirty_at.dir().join("work.txt").exists());
    assert_eq!(rig.record(&clean).unwrap().state, WorkspaceState::Failed);
    assert!(!clean_at.dir().exists());
    assert!(!git.has_branch(&bare, "b-clean").unwrap());
    assert_eq!(rig.record(&pushed).unwrap().state, WorkspaceState::Failed);
    assert!(!pushed_at.dir().exists(), "clean and pushed: removed");
    assert!(git.has_branch(&bare, "b-pushed").unwrap(), "moved: kept");
}

/// Review M10: a `preparing` record whose directory was replaced at its
/// path (another identity, the identity seam) keeps that directory, empty
/// or not; the record is `failed`.
#[test]
fn a_start_keeps_a_directory_replaced_at_its_path() {
    let mut rig = Rig::new();
    let (id, at, _) = ready(run(&rig.plan(CreateKind::Empty)));
    WorkspaceDb::open(&rig.state)
        .unwrap()
        .store()
        .set_state(&id, WorkspaceState::Preparing, None)
        .unwrap();
    let other = DirId {
        ino: at.id().ino.wrapping_add(1_000_000),
        ..at.id()
    };
    rig.roots
        .checker
        .renumbered
        .insert(at.dir().to_path_buf(), other);
    settle(&rig.state, &rig.roots, &Git::default(), &Holds::default());
    assert!(at.dir().exists(), "another directory now: kept");
    assert_eq!(rig.record(&id).unwrap().state, WorkspaceState::Failed);
}

/// Review M4: a preparation given up at its deadline tells its launch at
/// once, but keeps its repo's queue held until its thread ends: the next
/// create of that repo waits as long as the given-up one's Git still runs
/// (here its transport, a script that sleeps), never beside it on one
/// clone, and starts once it ended (whatever then becomes of it).
#[test]
fn a_given_up_preparation_holds_its_repos_queue_until_it_ends() {
    use std::time::{Duration, Instant};
    let rig = Rig::new();
    ready(run(&rig.plan(rig.git(&["*"], branch("main"), None))));
    // The clone's transport hangs for a while, its pid in a file.
    let bare = rig.repos().join(bare_name(REPO));
    let pid = rig.fx.base.join("ssh.pid");
    let script = rig.fx.base.join("ssh.sh");
    std::fs::write(
        &script,
        format!("#!/bin/sh\necho $$ > '{}'\nexec sleep 4\n", pid.display()),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    fixture_git(
        &bare,
        &["config", "core.sshCommand", script.to_str().unwrap()],
    );
    fixture_git(&bare, &["config", "ssh.variant", "ssh"]);
    let ssh = "ssh://example.invalid/x.git";
    let ssh_config = rig.fx.repo_config("config-ssh", &rig.root(), REPO, ssh);
    let hanging = |rig: &Rig| {
        let mut plan = rig.plan(rig.git(&["*"], branch("main"), None));
        if let CreateKind::Git { repo, .. } = &mut plan.kind {
            repo.url = ssh.into();
        }
        plan.config_dir = ssh_config.clone();
        plan
    };
    let mut preparing = Preparing::with_deadline(Duration::from_millis(300));
    preparing.start_settle(
        rig.state.clone(),
        rig.roots.clone(),
        Git::default(),
        Holds::default(),
    );
    preparing.add("a".into(), hanging(&rig));
    preparing.add("b".into(), rig.plan(rig.git(&["*"], branch("v2/x"), None)));
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut ended = Vec::new();
    while !ended.iter().any(|(r, _): &(String, Prepared)| r == "a") {
        assert!(Instant::now() < deadline);
        ended.extend(preparing.pass());
        std::thread::sleep(Duration::from_millis(20));
    }
    let a = ended.iter().position(|(r, _)| r == "a").unwrap();
    assert!(matches!(
        ended[a].1,
        Prepared::Failed {
            reason: NOT_ENDED,
            ..
        }
    ));
    // While a's transport runs, b waits.
    let alive = |pid: &Path| {
        std::fs::read_to_string(pid)
            .ok()
            .and_then(|t| t.trim().parse::<i32>().ok())
            .is_none_or(|p| unsafe { libc::kill(p, 0) } == 0)
    };
    let mut waited = 0;
    while alive(&pid) {
        assert!(Instant::now() < deadline);
        ended.extend(preparing.pass());
        let counts = preparing.counts();
        // Judged only while the transport still runs after the read: a's
        // thread can't have ended before it.
        if alive(&pid) {
            assert_eq!(counts, (1, 1), "a's queue held, b waits");
            waited += 1;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(waited > 0, "b waited for a's thread");
    // Once a's thread ended, b starts.
    while preparing.counts().1 > 0 {
        assert!(Instant::now() < deadline);
        ended.extend(preparing.pass());
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Review M6: two creates at once, one inside the other's place, never
/// both make their directory: the inner one finds the outer's directory
/// missing, or made and marked as created.
#[test]
fn two_creates_at_once_never_nest() {
    let rig = Rig::new();
    for i in 0..12 {
        let mut outer = rig.plan(CreateKind::Empty);
        outer.at = Some(rp(&rig.root(), &format!("o{i}")));
        let mut inner = rig.plan(CreateKind::Empty);
        inner.at = Some(rp(&rig.root(), &format!("o{i}/in")));
        let (a, b) = std::thread::scope(|s| {
            let a = s.spawn(|| run(&outer));
            let b = s.spawn(|| run(&inner));
            (a.join().unwrap(), b.join().unwrap())
        });
        assert!(matches!(a, Prepared::Ready { .. }), "{a:?}");
        match b {
            Prepared::Failed { reason, .. } => assert!(
                [
                    PathRefusal::ParentMissing.detail(),
                    PathRefusal::InsideWorkspace.detail()
                ]
                .contains(&reason),
                "{reason}"
            ),
            Prepared::Ready { .. } => panic!("nested in o{i}"),
        }
    }
}

/// Final review M1: a preparation whose Git an orderly stop killed (here
/// its worktree's checkout) removes nothing and leaves its record
/// `preparing`, its launch told why; the next start's settling then makes
/// it `failed`.
#[test]
fn a_preparation_a_stop_killed_is_left_to_the_next_start() {
    let rig = Rig::new();
    ready(run(&rig.plan(rig.git(&["*"], branch("main"), None))));
    rig.slow_branch("slow", 5);
    let groups = Groups::default();
    let mut plan = rig.plan(rig.git(&["*"], branch("slow"), None));
    plan.git.groups = Some(groups.clone());
    let id = plan.id.clone();
    let job = std::thread::spawn(move || run(&plan));
    rig.wait_for_record(&id);
    std::thread::sleep(std::time::Duration::from_millis(500));
    groups.kill();
    assert_eq!(reason(job.join().unwrap()), STOPPED);
    let row = rig.record(&id).unwrap();
    assert_eq!((row.state, row.reason), (WorkspaceState::Preparing, None));
    settle(&rig.state, &rig.roots, &Git::default(), &Holds::default());
    let row = rig.record(&id).unwrap();
    assert_eq!(
        (row.state, row.reason.as_deref()),
        (WorkspaceState::Failed, Some(INTERRUPTED))
    );
}

/// Final review M3: a preparation the pass gave up makes nothing from then
/// on: given up before its directory, nothing is made and no record
/// written; given up during its worktree's checkout, it never becomes
/// `ready` (`failed`, what it made removed).
#[test]
fn a_given_up_preparation_makes_nothing_more() {
    let rig = Rig::new();
    let plan = rig.plan(CreateKind::Empty);
    plan.abandoned.set();
    assert_eq!(reason(run(&plan)), NOT_ENDED);
    assert!(rig.under_root().is_empty());
    assert!(rig.record(&plan.id).is_none());

    ready(run(&rig.plan(rig.git(&["*"], branch("main"), None))));
    let before = rig.under_root();
    rig.slow_branch("slow", 2);
    let plan = rig.plan(rig.git(&["*"], branch("slow"), None));
    let (id, abandoned) = (plan.id.clone(), plan.abandoned.clone());
    let job = std::thread::spawn(move || run(&plan));
    rig.wait_for_record(&id);
    abandoned.set();
    assert_eq!(reason(job.join().unwrap()), NOT_ENDED);
    let row = rig.record(&id).unwrap();
    assert_eq!(
        (row.state, row.reason.as_deref()),
        (WorkspaceState::Failed, Some(NOT_ENDED))
    );
    assert_eq!(rig.under_root(), before, "what it made removed");
}

/// Final review M4: a preparation reads `runtime.toml` again for its repo:
/// one no longer listed, listed at another URL, or whose patterns no longer
/// allow the ref fails the create with its reason, nothing made; so does
/// an entry skipped for a mistake in it. A file that isn't TOML keeps what
/// was last loaded in use.
#[test]
fn a_repo_changed_in_runtime_toml_fails_its_preparation() {
    use std::os::unix::fs::PermissionsExt;
    let rig = Rig::new();
    let write = |text: &str| {
        let path = rig.config.join("runtime.toml");
        std::fs::write(&path, text).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    };
    let head = format!("folders = [{:?}]\n", rig.root());
    let repo = |url: &str, refs: &str| {
        format!("{head}[[repos]]\nrepo = \"{REPO}\"\nurl = \"{url}\"\nrefs = {refs}\n")
    };
    for (text, why) in [
        (
            head.clone(),
            "its repo is no longer one this host may clone",
        ),
        (
            repo("file:///elsewhere.git", "[\"*\"]"),
            "its repo's URL changed in runtime.toml",
        ),
        (repo(&rig.url, "[\"release/*\"]"), REF_NOT_ALLOWED),
        (
            format!("{}surprise = 1\n", repo(&rig.url, "[\"*\"]")),
            "its repo is no longer one this host may clone",
        ),
    ] {
        write(&text);
        let plan = rig.plan(rig.git(&["*"], branch("main"), None));
        assert_eq!(reason(run(&plan)), why, "{text}");
        assert!(rig.under_root().is_empty());
        assert!(rig.record(&plan.id).is_none());
    }
    assert!(rig.clones().is_empty(), "nothing cloned");
    write(&repo(&rig.url, "[\"*\"]"));
    let loaded = crate::runtime::host_work::Config::load(&rig.config);
    assert_eq!(loaded.problems, Vec::<String>::new());
    // No longer TOML: what was last loaded stays in use.
    write("not = [toml\n");
    ready(run(&rig.plan(rig.git(&["*"], branch("main"), None))));
}

/// Final review M2: the start's settling keeps a record left `preparing`
/// that a session runs in (at its directory, under it, or recorded in it,
/// a launch in flight included): `preparing`, nothing removed; one with no
/// session is settled.
#[test]
fn a_start_keeps_a_preparing_record_a_session_runs_in() {
    let rig = Rig::new();
    let db = WorkspaceDb::open(&rig.state).unwrap();
    let store = db.store();
    let make = || {
        let (id, at, _) = ready(run(&rig.plan(CreateKind::Empty)));
        store
            .set_state(&id, WorkspaceState::Preparing, None)
            .unwrap();
        (id, at)
    };
    let (at_dir, at_dir_at) = make();
    let (under, under_at) = make();
    let (recorded, recorded_at) = make();
    let (free, free_at) = make();
    let holds = Holds::default();
    holds.add_live(LiveSession {
        workspace_id: None,
        cwd: at_dir_at.dir().to_path_buf(),
    });
    let _token = holds.launch_started(LiveSession {
        workspace_id: None,
        cwd: under_at.dir().join("sub"),
    });
    holds.add_live(LiveSession {
        workspace_id: Some(recorded.clone()),
        cwd: rig.fx.dir("elsewhere"),
    });
    settle(&rig.state, &rig.roots, &Git::default(), &holds);
    for (id, at) in [
        (&at_dir, &at_dir_at),
        (&under, &under_at),
        (&recorded, &recorded_at),
    ] {
        assert_eq!(
            rig.record(id).unwrap().state,
            WorkspaceState::Preparing,
            "{id}"
        );
        assert!(at.dir().exists(), "{id}");
    }
    assert_eq!(rig.record(&free).unwrap().state, WorkspaceState::Failed);
    assert!(!free_at.dir().exists());
}
