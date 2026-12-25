//! Created workspaces' lifecycle ([`lifecycle`]): deletes, the daily
//! expiry, the pruning of bare clones and the tombstones a stopped removal
//! left, against workspaces prepared from the git fixture (`file://`).
use super::git::Git;
use super::git_tests::{fixture, fixture_git};
use super::lifecycle::*;
use super::prepare::{CreateKind, CreatePlan, Prepared, run, settle};
use super::store::{DELETED, DIRECTORY_GONE, DISCARDED, EXPIRED, PARTLY_REMOVED};
use super::tests::Fx;
use super::*;
use crate::runtime::host_work::RepoConfig;
use crate::runtime::workspace_launch::{GitWork, WorkList};
use atem_client::session::workspace::{RefName, WorkspaceKind, WorkspaceState};
use std::borrow::Cow;

const REPO: &str = "example.com/fixture/repo";
const DAY: u64 = 24 * 60 * 60 * 1000;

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

    /// A workspace created as `kind` asks, at the default spot: its id and
    /// its directory.
    fn create(&self, kind: CreateKind) -> (String, Resolved) {
        let plan = CreatePlan {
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
        };
        match run(&plan) {
            Prepared::Ready { at, .. } => (plan.id, at),
            Prepared::Failed { reason } => panic!("failed: {reason}"),
        }
    }

    /// A worktree of the fixture repo at `main`, detached or on `branch`.
    fn worktree(&self, branch: Option<&str>) -> (String, Resolved) {
        self.create(CreateKind::Git {
            repo: RepoConfig {
                repo: REPO.into(),
                url: self.url.clone(),
                refs: vec!["*".into()],
                agent_config: false,
            },
            r: RefName::Branch("main".into()),
            branch: branch.map(str::to_string),
        })
    }

    fn db(&self) -> WorkspaceDb {
        WorkspaceDb::open(&self.state).unwrap()
    }

    fn row(&self, id: &str) -> WorkspaceRow {
        self.db().store().by_id(id).unwrap().unwrap()
    }

    fn bare(&self) -> PathBuf {
        repos_dir(&self.state).join(bare_name(REPO))
    }

    /// `id`'s delete, discarding with `discard`, with `sessions` running.
    fn delete(&self, id: &str, discard: bool, sessions: &[LiveSession]) -> Result<(), Refusal> {
        self.delete_as(id, discard, sessions, &uuid::Uuid::new_v4().to_string())
    }

    fn delete_as(
        &self,
        id: &str,
        discard: bool,
        sessions: &[LiveSession],
        request_id: &str,
    ) -> Result<(), Refusal> {
        delete(&DeletePlan {
            state: self.state.clone(),
            roots: self.roots.clone(),
            git: Git::default(),
            row: self.row(id),
            discard,
            request_id: request_id.into(),
            principal: "member:dev-phone".into(),
            project: None,
            sessions: sessions.to_vec(),
            now: 1,
            abandoned: Default::default(),
        })
    }

    /// The worktrees in the fixture clone's registry.
    fn registry(&self) -> Vec<PathBuf> {
        Git::default()
            .worktrees(&self.bare())
            .unwrap()
            .into_iter()
            .map(|w| w.path)
            .collect()
    }
}

fn busy(text: &str) -> Result<(), Refusal> {
    Err(Refusal::Busy(Cow::Owned(text.into())))
}

fn session_at(cwd: &Path) -> LiveSession {
    LiveSession {
        workspace_id: None,
        cwd: cwd.to_path_buf(),
    }
}

/// Spec §3, "Explicit delete": a created Git workspace with nothing
/// uncommitted and every commit on a remote branch is removed (its
/// directory, its entry in the clone's registry, and the branch its create
/// named, still at the workspace's commit), its record `deleted` with the
/// request recorded; a detached one likewise.
#[test]
fn a_clean_pushed_worktree_is_deleted_with_its_branch() {
    let rig = Rig::new();
    let (id, at) = rig.worktree(Some("feature/x"));
    assert_eq!(rig.registry(), vec![at.dir().to_path_buf()]);
    rig.delete_as(&id, false, &[], "req-1").unwrap();
    assert!(!at.dir().exists());
    assert!(rig.registry().is_empty());
    assert!(!Git::default().has_branch(&rig.bare(), "feature/x").unwrap());
    let row = rig.row(&id);
    assert_eq!(
        (row.state, row.reason.as_deref()),
        (WorkspaceState::Deleted, Some(DELETED))
    );
    let done = rig.db().store().delete_request("req-1").unwrap().unwrap();
    assert_eq!(
        (done.workspace_id.as_str(), done.discard),
        (id.as_str(), false)
    );

    let (id, at) = rig.worktree(None);
    rig.delete(&id, false, &[]).unwrap();
    assert!(!at.dir().exists());
    assert_eq!(rig.row(&id).state, WorkspaceState::Deleted);
}

/// The branch a create named stays when the workspace's commit isn't its
/// tip any more (the agent moved off it, and committed there).
#[test]
fn a_branch_whose_tip_moved_off_the_workspace_stays() {
    let rig = Rig::new();
    let (id, at) = rig.worktree(Some("feature/y"));
    std::fs::write(at.dir().join("b"), "b\n").unwrap();
    fixture_git(at.dir(), &["add", "b"]);
    fixture_git(at.dir(), &["commit", "-q", "-m", "on y"]);
    fixture_git(at.dir(), &["checkout", "-q", "--detach", "origin/main"]);
    rig.delete(&id, false, &[]).unwrap();
    assert!(Git::default().has_branch(&rig.bare(), "feature/y").unwrap());
}

/// Spec §3, "Safe to remove": never while a session runs in it, recorded
/// there or in a directory under it, by path or by identity (a spelling
/// through a symlink), even with `discard`; a session elsewhere holds
/// nothing.
#[test]
fn a_session_in_it_or_under_it_holds_it() {
    let rig = Rig::new();
    let (id, at) = rig.worktree(None);
    let sub = at.dir().join("sub");
    std::fs::create_dir(&sub).unwrap();
    std::fs::write(sub.join(".keep"), "").unwrap();
    let link = rig.fx.base.join("link");
    std::os::unix::fs::symlink(at.dir(), &link).unwrap();
    let recorded = LiveSession {
        workspace_id: Some(id.clone()),
        cwd: rig.fx.base.clone(),
    };
    for (what, session) in [
        ("recorded", recorded),
        ("its directory", session_at(at.dir())),
        ("under it", session_at(&sub)),
        ("through a symlink", session_at(&link.join("sub"))),
    ] {
        for discard in [false, true] {
            assert_eq!(
                rig.delete(&id, discard, std::slice::from_ref(&session)),
                busy(SESSION_RUNS),
                "{what}"
            );
        }
    }
    assert!(at.dir().exists());
    let elsewhere = rig.fx.dir("elsewhere");
    rig.delete(&id, true, &[session_at(&elsewhere)]).unwrap();
    assert!(!at.dir().exists());
}

/// Spec §3, "Safe to remove" and "Explicit delete": uncommitted files (Git
/// doesn't ignore) and commits on no remote branch are refused `busy`,
/// counted; an ignored file isn't work. With `discard` it goes, its record
/// `discarded`, the files and commits listed for runtime.log.
#[test]
fn work_needs_discard_and_is_counted() {
    let rig = Rig::new();
    let (id, at) = rig.worktree(None);
    let read = |rig: &Rig| {
        let checked = check(
            &rig.db(),
            &rig.roots,
            &Git::default(),
            &rig.row(&id),
            None,
            &[],
        )
        .unwrap();
        safety(&Git::default(), &checked)
    };
    std::fs::write(at.dir().join("ignored.txt"), "x").unwrap();
    assert_eq!(read(&rig).reason(), None, "an ignored file is no work");
    std::fs::write(at.dir().join("a"), "changed\n").unwrap();
    std::fs::write(at.dir().join("new.txt"), "new\n").unwrap();
    assert_eq!(rig.delete(&id, false, &[]), busy("2 uncommitted files"));
    fixture_git(at.dir(), &["add", "a", "new.txt"]);
    fixture_git(at.dir(), &["commit", "-q", "-m", "local work"]);
    assert_eq!(rig.delete(&id, false, &[]), busy("1 unpushed commit"));
    std::fs::write(at.dir().join("more.txt"), "more\n").unwrap();
    assert_eq!(
        rig.delete(&id, false, &[]),
        busy("1 uncommitted file, 1 unpushed commit")
    );
    let lines = discard_lines(&read(&rig));
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(lines[0], "uncommitted: ?? more.txt");
    assert!(lines[1].starts_with("unpushed: ") && lines[1].ends_with(" local work"));
    rig.delete(&id, true, &[]).unwrap();
    assert!(!at.dir().exists());
    assert!(rig.registry().is_empty());
    assert_eq!(rig.row(&id).reason.as_deref(), Some(DISCARDED));
}

/// What a discard lists: at most 32 of each, then how many more.
#[test]
fn a_discard_lists_32_of_each_and_how_many_more() {
    let files: Vec<String> = (0..40).map(|i| format!("?? f{i}")).collect();
    let read = Safety::Git {
        work: GitWork {
            dirty: true,
            unpushed: true,
            unknown: false,
        },
        list: WorkList {
            files: files[..32].to_vec(),
            file_count: 40,
            files_cut: false,
            commits: vec!["abc1234 one\x1bline".into()],
            commit_count: 1,
            ..WorkList::default()
        },
        fetched: true,
    };
    let lines = discard_lines(&read);
    assert_eq!(lines.len(), 34, "{lines:?}");
    assert_eq!(lines[31], "uncommitted: ?? f31");
    assert_eq!(lines[32], "and 8 more uncommitted files");
    assert_eq!(lines[33], "unpushed: abc1234 one line");
    assert_eq!(
        read.reason().as_deref(),
        Some("40 uncommitted files, 1 unpushed commit")
    );
    let plain = Safety::Plain(PlainList {
        entries: vec!["a".into()],
        count: 1,
        ..PlainList::default()
    });
    assert_eq!(discard_lines(&plain), ["file: a"]);
    assert_eq!(plain.reason().as_deref(), Some("1 file in it"));
    // Git couldn't tell: not safe, and nothing a discard may go on.
    let unknown = Safety::Git {
        work: GitWork::UNKNOWN,
        list: WorkList::default(),
        fetched: true,
    };
    assert_eq!(unknown.reason().as_deref(), Some(GIT_UNREAD));
    assert!(!unknown.listed());
}

/// Spec §4: a workspace Atem didn't create is `forbidden` (an existing
/// directory), and so is a created one whose content no longer proves it:
/// a marker with a `.git` on its way (the agent ran `git init`), a marker
/// gone, a worktree whose `.git` names no clone of Atem's; and a record
/// whose root isn't configured now (never followed to another root by
/// identity alone for a removal).
#[test]
fn what_atem_did_not_create_is_forbidden() {
    let rig = Rig::new();
    let existing = rig.fx.dir("r/mine");
    let at = rig.roots.locate(&existing).unwrap();
    let row = rig
        .db()
        .store()
        .record_existing(&rig.roots, &at, Some("local:mine"), 1)
        .unwrap();
    assert_eq!(
        rig.delete(&row.id, true, &[]),
        Err(Refusal::Forbidden(NOT_CREATED))
    );
    assert!(existing.exists());

    let (inited, at) = rig.create(CreateKind::Empty);
    fixture_git(at.dir(), &["init", "-q"]);
    assert_eq!(
        rig.delete(&inited, true, &[]),
        Err(Refusal::Forbidden(NOT_CREATED))
    );
    let (unmarked, at) = rig.create(CreateKind::Empty);
    std::fs::remove_file(at.dir().join(MARKER)).unwrap();
    assert_eq!(
        rig.delete(&unmarked, true, &[]),
        Err(Refusal::Forbidden(NOT_CREATED))
    );
    let (relinked, at) = rig.worktree(None);
    std::fs::write(at.dir().join(".git"), "gitdir: /nowhere/.git\n").unwrap();
    assert_eq!(
        rig.delete(&relinked, true, &[]),
        Err(Refusal::Forbidden(NOT_CREATED))
    );
    for dir in [&rig.fx.base.join("r").join(&inited), at.dir()] {
        assert!(dir.exists(), "{}", dir.display());
    }

    // Its root no longer configured: not followed by identity.
    let (moved, at) = rig.create(CreateKind::Empty);
    let refused = delete(&DeletePlan {
        state: rig.state.clone(),
        roots: rig.fx.roots(&["r2"]),
        git: Git::default(),
        row: rig.row(&moved),
        discard: true,
        request_id: "req".into(),
        principal: "member:owner".into(),
        project: None,
        sessions: Vec::new(),
        now: 1,
        abandoned: Default::default(),
    });
    assert_eq!(refused, Err(Refusal::Forbidden(NOT_CREATED)));
    assert!(at.dir().exists());
}

/// Spec §3, "Explicit delete": a created plain directory empty but for its
/// marker goes; one holding files needs `discard` (`busy`, counted), and
/// goes through its tombstone, nothing left.
#[test]
fn a_plain_workspace_needs_discard_unless_empty() {
    let rig = Rig::new();
    let (empty, at) = rig.create(CreateKind::Empty);
    rig.delete(&empty, false, &[]).unwrap();
    assert!(!at.dir().exists());
    assert_eq!(rig.row(&empty).reason.as_deref(), Some(DELETED));

    let (full, at) = rig.create(CreateKind::Empty);
    std::fs::write(at.dir().join("a.txt"), "a").unwrap();
    std::fs::create_dir_all(at.dir().join("sub/empty")).unwrap();
    std::fs::write(at.dir().join("sub/b.txt"), "b").unwrap();
    assert_eq!(rig.delete(&full, false, &[]), busy("3 files in it"));
    let checked = check(
        &rig.db(),
        &rig.roots,
        &Git::default(),
        &rig.row(&full),
        None,
        &[],
    )
    .unwrap();
    assert_eq!(
        discard_lines(&safety(&Git::default(), &checked)),
        ["file: a.txt", "file: sub/b.txt", "file: sub/empty/"]
    );
    drop(checked);
    rig.delete(&full, true, &[]).unwrap();
    assert!(!at.dir().exists());
    assert_eq!(rig.row(&full).reason.as_deref(), Some(DISCARDED));
    let left: Vec<String> = std::fs::read_dir(rig.fx.base.join("r"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        left.iter().all(|n| !n.starts_with(".atem-removing-")),
        "{left:?}"
    );
}

/// Ruling: a directory the owner removed (or a mount gone) retires its
/// record (`directory gone`), and the worktree's metadata stays in the
/// clone, locked, so neither Git nor Atem prunes it; that entry keeps the
/// clone.
#[test]
fn a_directory_the_owner_removed_keeps_its_worktree_metadata() {
    let rig = Rig::new();
    let (id, at) = rig.worktree(None);
    std::fs::remove_dir_all(at.dir()).unwrap();
    assert_eq!(
        rig.db()
            .store()
            .validated(&rig.roots, &rig.row(&id))
            .unwrap(),
        Validity::Gone
    );
    assert_eq!(rig.row(&id).reason.as_deref(), Some(DIRECTORY_GONE));
    let entries = Git::default().worktrees(&rig.bare()).unwrap();
    assert_eq!(entries.len(), 1);
    assert!(entries[0].locked && entries[0].path == at.dir());
    assert!(
        prune_bare(
            &Git::default(),
            &repos_dir(&rig.state),
            &rig.db(),
            1000 * DAY,
            1,
            &Abandoned::default()
        )
        .is_empty()
    );
    assert!(rig.bare().exists());
}

/// A removal stopped half way leaves its tombstone: the next start removes
/// one whose content proves Atem made it (its marker naming its record) and
/// keeps one that doesn't; a pruned clone's tombstone in Atem's store goes.
#[test]
fn a_tombstone_left_by_a_stopped_removal_is_swept_at_start() {
    let rig = Rig::new();
    let (proven, at) = rig.create(CreateKind::Empty);
    std::fs::write(at.dir().join("work.txt"), "w").unwrap();
    let tomb = rig.fx.base.join(format!("r/.atem-removing-{proven}"));
    std::fs::rename(at.dir(), &tomb).unwrap();
    let (unproven, at) = rig.create(CreateKind::Empty);
    let other = rig.fx.base.join(format!("r/.atem-removing-{unproven}"));
    std::fs::create_dir(&other).unwrap();
    std::fs::write(other.join("owner.txt"), "o").unwrap();
    let store_tomb = repos_dir(&rig.state).join(".atem-removing-x.git");
    std::fs::create_dir_all(store_tomb.join("objects")).unwrap();
    settle(&rig.state, &rig.roots, &Git::default(), &Holds::default());
    assert!(!tomb.exists());
    assert!(other.join("owner.txt").exists() && at.dir().exists());
    assert!(!store_tomb.exists());
}

/// Spec §3, "Expiry": due only for a created Git workspace, `ready`, idle
/// for `idle_days` (counted from its last use); never with `idle_days` 0,
/// nor for a plain one.
#[test]
fn expiry_is_due_for_idle_git_workspaces_only() {
    let rig = Rig::new();
    let (git, _) = rig.worktree(None);
    let (plain, _) = rig.create(CreateKind::Empty);
    let (git, plain) = (rig.row(&git), rig.row(&plain));
    let at = git.last_used + 14 * DAY;
    assert!(expiry_due(&git, at, 14));
    assert!(!expiry_due(&git, at - 1, 14));
    assert!(!expiry_due(&git, at + 100 * DAY, 0));
    assert!(!expiry_due(&plain, plain.last_used + 100 * DAY, 14));
    let failed = WorkspaceRow {
        state: WorkspaceState::Failed,
        ..git.clone()
    };
    assert!(!expiry_due(&failed, at, 14));
    let existing = WorkspaceRow {
        kind: WorkspaceKind::Existing,
        ..git
    };
    assert!(!expiry_due(&existing, at, 14));
}

/// Spec §3, "Expiry": an idle workspace safe to remove goes (`expired`); one
/// that isn't is kept with its reason set (a later use clears it); one a
/// session runs in is skipped. Then a clone no worktree has used for
/// `idle_days` is pruned (its first empty pass records when; the next
/// create clones again), not before.
#[test]
fn the_expiry_removes_idle_safe_workspaces_and_keeps_the_rest() {
    let rig = Rig::new();
    let (clean, clean_at) = rig.worktree(None);
    let (busy_one, busy_at) = rig.worktree(None);
    let (used, _) = rig.worktree(None);
    std::fs::write(busy_at.dir().join("b"), "b\n").unwrap();
    fixture_git(busy_at.dir(), &["add", "b"]);
    fixture_git(busy_at.dir(), &["commit", "-q", "-m", "b"]);
    let now = rig.row(&used).last_used + 15 * DAY;
    let plan = ExpiryPlan {
        state: rig.state.clone(),
        roots: rig.roots.clone(),
        git: Git::default(),
        due: vec![rig.row(&clean), rig.row(&busy_one), rig.row(&used)],
        sessions: vec![LiveSession {
            workspace_id: Some(used.clone()),
            cwd: rig.fx.base.clone(),
        }],
        holds: Holds::default(),
        now,
        idle_days: 14,
        abandoned: Default::default(),
    };
    let report = expire(&plan);
    assert_eq!(
        report.outcomes,
        vec![
            (clean.clone(), Expired::Removed),
            (busy_one.clone(), Expired::Kept("1 unpushed commit".into())),
            (used.clone(), Expired::Skipped(SESSION_RUNS.into())),
        ]
    );
    assert!(!clean_at.dir().exists());
    assert_eq!(rig.row(&clean).reason.as_deref(), Some(EXPIRED));
    let kept = rig.row(&busy_one);
    assert_eq!(
        (kept.state, kept.reason.as_deref()),
        (WorkspaceState::Ready, Some("1 unpushed commit"))
    );
    rig.db().store().touch(&busy_one, now).unwrap();
    assert_eq!(rig.row(&busy_one).reason, None);
    assert!(report.pruned.is_empty(), "worktrees still use it");

    // No worktree left: the clone goes once empty for `idle_days`.
    let git = Git::default();
    for id in [&busy_one, &used] {
        let row = rig.row(id);
        rig.delete(&row.id, true, &[]).unwrap();
    }
    let repos = repos_dir(&rig.state);
    assert!(prune_bare(&git, &repos, &rig.db(), now, 14, &Abandoned::default()).is_empty());
    assert!(
        prune_bare(
            &git,
            &repos,
            &rig.db(),
            now + 13 * DAY,
            14,
            &Abandoned::default()
        )
        .is_empty()
    );
    assert_eq!(
        prune_bare(
            &git,
            &repos,
            &rig.db(),
            now + 14 * DAY,
            14,
            &Abandoned::default()
        ),
        vec![rig.bare()]
    );
    assert!(!rig.bare().exists());
    let left: Vec<_> = std::fs::read_dir(&repos).unwrap().collect();
    assert!(left.is_empty(), "{left:?}");
    // The next create clones again.
    let (again, _) = rig.worktree(None);
    assert_eq!(rig.row(&again).state, WorkspaceState::Ready);
    // `idle_days` 0: never pruned.
    rig.delete(&again, false, &[]).unwrap();
    assert!(
        prune_bare(
            &git,
            &repos,
            &rig.db(),
            now + 1000 * DAY,
            0,
            &Abandoned::default()
        )
        .is_empty()
    );
}

/// A plain directory's content as a removal reads it: its marker apart, a
/// file, a symlink (never followed) and an empty directory each an entry.
#[test]
fn a_plain_workspaces_content_is_listed_without_its_marker() {
    let fx = Fx::new();
    let dir = fx.dir("ws");
    std::fs::write(dir.join(MARKER), "ws-abcdefgh2345").unwrap();
    let empty = plain_content(&dir).unwrap();
    assert_eq!((empty.count, empty.entries.len(), empty.cut), (0, 0, false));
    assert_eq!(empty.reason(), None);
    std::fs::create_dir_all(dir.join("d/e")).unwrap();
    std::fs::write(dir.join("d/f"), "f").unwrap();
    std::os::unix::fs::symlink(fx.dir("elsewhere"), dir.join("link")).unwrap();
    let list = plain_content(&dir).unwrap();
    assert_eq!(list.entries, ["d/e/", "d/f", "link"]);
    assert_eq!(list.count, 3);
}

/// Review I-1: what was judged is checked again just before anything
/// goes: a plain workspace's content, listed again once set aside, and with
/// `discard` a Git workspace's `git status` and `HEAD`. A file written
/// after the listing: `busy`, nothing removed (the plain one back in its
/// place, no tombstone left).
#[test]
fn a_change_after_the_listing_removes_nothing() {
    let rig = Rig::new();
    let (plain, at) = rig.create(CreateKind::Empty);
    std::fs::write(at.dir().join("a.txt"), "a").unwrap();
    let checked = check(
        &rig.db(),
        &rig.roots,
        &Git::default(),
        &rig.row(&plain),
        None,
        &[],
    )
    .unwrap();
    let read = safety(&Git::default(), &checked);
    std::fs::write(at.dir().join("late.txt"), "late").unwrap();
    assert_eq!(
        remove(&Git::default(), &rig.roots, &checked, &read, true),
        Err(Refusal::Busy(CONTENT_CHANGED.into()))
    );
    assert!(at.dir().join("a.txt").exists() && at.dir().join("late.txt").exists());
    assert!(
        !rig.fx
            .base
            .join(format!("r/.atem-removing-{plain}"))
            .exists()
    );
    drop(checked);

    let (git, at) = rig.worktree(None);
    std::fs::write(at.dir().join("a"), "changed\n").unwrap();
    let checked = check(
        &rig.db(),
        &rig.roots,
        &Git::default(),
        &rig.row(&git),
        None,
        &[],
    )
    .unwrap();
    let read = safety(&Git::default(), &checked);
    std::fs::write(at.dir().join("late.txt"), "late").unwrap();
    assert_eq!(
        remove(&Git::default(), &rig.roots, &checked, &read, true),
        Err(Refusal::Busy(CONTENT_CHANGED.into()))
    );
    drop(checked);
    assert!(at.dir().join("late.txt").exists());
    assert_eq!(rig.registry(), vec![at.dir().to_path_buf()]);
    // A new listing judges it again: the discard then goes.
    rig.delete(&git, true, &[]).unwrap();
    assert!(!at.dir().exists());

    // Without discard too: a commit made after the safety check stops it.
    let (clean, at) = rig.worktree(None);
    let checked = check(
        &rig.db(),
        &rig.roots,
        &Git::default(),
        &rig.row(&clean),
        None,
        &[],
    )
    .unwrap();
    let read = safety(&Git::default(), &checked);
    assert_eq!(read.reason(), None);
    std::fs::write(at.dir().join("c"), "c\n").unwrap();
    fixture_git(at.dir(), &["add", "c"]);
    fixture_git(at.dir(), &["commit", "-q", "-m", "late"]);
    assert_eq!(
        remove(&Git::default(), &rig.roots, &checked, &read, false),
        Err(Refusal::Busy(CONTENT_CHANGED.into()))
    );
    drop(checked);
    assert!(at.dir().join("c").exists());
}

/// Review I-1: a launch into a workspace held for removal, by its id, its
/// directory or one under it, is seen as held; and a removal that takes its
/// hold gets the launches in flight with it.
#[test]
fn holds_tell_launches_and_removals_of_each_other() {
    let rig = Rig::new();
    let (id, at) = rig.create(CreateKind::Empty);
    let sub = at.dir().join("sub");
    std::fs::create_dir(&sub).unwrap();
    let holds = Holds::default();
    let elsewhere = session_at(&rig.fx.dir("elsewhere"));
    let token = holds.launch_started(elsewhere.clone());
    let live = holds
        .hold(
            &id,
            at.dir().to_path_buf(),
            at.id(),
            super::lifecycle::Holder::Expiry,
        )
        .unwrap();
    assert_eq!(live, vec![elsewhere.clone()], "the launch in flight");
    assert!(holds.held(&id));
    assert!(
        holds
            .hold(
                &id,
                at.dir().to_path_buf(),
                at.id(),
                super::lifecycle::Holder::Expiry
            )
            .is_none(),
        "held once"
    );
    for launch in [
        session_at(at.dir()),
        session_at(&sub),
        LiveSession {
            workspace_id: Some(id.clone()),
            cwd: rig.fx.base.clone(),
        },
    ] {
        assert!(holds.holding(&launch), "{launch:?}");
    }
    assert!(!holds.holding(&elsewhere));
    holds.launch_ended(token);
    holds.release(&id, &super::lifecycle::Holder::Expiry);
    assert!(!holds.held(&id) && !holds.holding(&session_at(at.dir())));
}

/// Review I-2: a clone keeps what no remote has: a local branch with a
/// commit on no remote branch (a create's branch whose tip moved off the
/// workspace stays), or a stash. Past `idle_days` with no worktree, such a
/// clone is kept; once that work is gone, it is pruned.
#[test]
fn a_clone_holding_local_work_is_never_pruned() {
    let rig = Rig::new();
    let (id, at) = rig.worktree(Some("feature/y"));
    std::fs::write(at.dir().join("b"), "b\n").unwrap();
    fixture_git(at.dir(), &["add", "b"]);
    fixture_git(at.dir(), &["commit", "-q", "-m", "on y"]);
    fixture_git(at.dir(), &["checkout", "-q", "--detach", "origin/main"]);
    rig.delete(&id, false, &[]).unwrap();
    let git = Git::default();
    let repos = repos_dir(&rig.state);
    assert!(prune_bare(&git, &repos, &rig.db(), 0, 1, &Abandoned::default()).is_empty());
    assert!(prune_bare(&git, &repos, &rig.db(), 30 * DAY, 1, &Abandoned::default()).is_empty());
    assert!(rig.bare().exists(), "branch feature/y holds a commit");
    assert_eq!(
        git.local_work(&rig.bare()).unwrap(),
        vec!["branch feature/y".to_string()]
    );
    fixture_git(&rig.bare(), &["branch", "-D", "feature/y"]);

    // A stash, made in a workspace since removed.
    let (id, at) = rig.worktree(None);
    std::fs::write(at.dir().join("a"), "stashed\n").unwrap();
    fixture_git(at.dir(), &["stash", "-q"]);
    rig.delete(&id, false, &[]).unwrap();
    assert!(prune_bare(&git, &repos, &rig.db(), 60 * DAY, 1, &Abandoned::default()).is_empty());
    assert_eq!(
        git.local_work(&rig.bare()).unwrap(),
        vec!["a stash".to_string()]
    );
    fixture_git(&rig.bare(), &["update-ref", "-d", "refs/stash"]);
    assert_eq!(
        prune_bare(&git, &repos, &rig.db(), 90 * DAY, 1, &Abandoned::default()),
        vec![rig.bare()]
    );
}

/// The safety fetch updates every remote branch: one that fails leaves a
/// clean workspace `busy` (what's on its remote isn't known), and with
/// `discard` it goes.
#[test]
fn a_failed_fetch_holds_a_delete_without_discard() {
    let rig = Rig::new();
    let (id, at) = rig.worktree(None);
    let gone = format!("file://{}", rig.fx.base.join("gone.git").display());
    fixture_git(&rig.bare(), &["config", "remote.origin.url", &gone]);
    assert_eq!(rig.delete(&id, false, &[]), busy(NOT_FETCHED));
    assert!(at.dir().exists());
    let checked = check(
        &rig.db(),
        &rig.roots,
        &Git::default(),
        &rig.row(&id),
        None,
        &[],
    )
    .unwrap();
    assert_eq!(
        discard_lines(&safety(&Git::default(), &checked)),
        ["its ref couldn't be fetched; judged on the last fetched view"]
    );
    drop(checked);
    rig.delete(&id, true, &[]).unwrap();
    assert!(!at.dir().exists());
    assert_eq!(
        rig.row(&id).reason.as_deref(),
        Some(DISCARDED),
        "judged on a view it couldn't fetch"
    );
}

/// Review M8: a scoped caller's delete reads the workspace's project again:
/// another key than the one its scope was compared with is `busy`.
#[test]
fn a_project_that_changed_since_the_scope_check_holds_a_delete() {
    let rig = Rig::new();
    let (id, at) = rig.create(CreateKind::Empty);
    let plan = |project: &str| DeletePlan {
        state: rig.state.clone(),
        roots: rig.roots.clone(),
        git: Git::default(),
        row: rig.row(&id),
        discard: false,
        request_id: uuid::Uuid::new_v4().to_string(),
        principal: "service:svc".into(),
        project: Some(project.into()),
        sessions: Vec::new(),
        now: 1,
        abandoned: Default::default(),
    };
    assert_eq!(delete(&plan("local:other")), busy(PROJECT_CHANGED));
    assert!(at.dir().exists());
    delete(&plan(&format!("local:{id}"))).unwrap();
    assert!(!at.dir().exists());
}

/// Review M2: a tombstone that can't be removed whole (a directory in it
/// this user can't write) is its own outcome: the record says `partly
/// removed`, and the next start's sweep, once it can, removes the rest.
#[test]
fn a_partial_removal_says_so_and_is_swept_later() {
    use std::os::unix::fs::PermissionsExt;
    let rig = Rig::new();
    let (id, at) = rig.create(CreateKind::Empty);
    let locked = at.dir().join("locked");
    std::fs::create_dir(&locked).unwrap();
    std::fs::write(locked.join("f"), "f").unwrap();
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o500)).unwrap();
    if std::fs::remove_file(locked.join("f")).is_ok() {
        // Root ignores modes: nothing to show here.
        return;
    }
    rig.delete(&id, true, &[]).unwrap();
    assert!(!at.dir().exists());
    assert_eq!(rig.row(&id).reason.as_deref(), Some(PARTLY_REMOVED));
    let tomb = rig.fx.base.join(format!("r/.atem-removing-{id}"));
    assert_eq!(marker_id(&tomb).as_deref(), Some(id.as_str()));
    std::fs::set_permissions(tomb.join("locked"), std::fs::Permissions::from_mode(0o700)).unwrap();
    settle(&rig.state, &rig.roots, &Git::default(), &Holds::default());
    assert!(!tomb.exists());
}

/// Review M12: `mark_deleted` takes over a record retired meanwhile as
/// `directory gone` (Atem's own removal read by a list), and records the
/// request even when the record was deleted for another reason (a retry
/// then gets the same answer).
#[test]
fn mark_deleted_takes_over_a_retired_record_and_always_records_its_request() {
    use super::store::DeleteRequest;
    let rig = Rig::new();
    let request = |n: &str, id: &str| DeleteRequest {
        request_id: n.into(),
        workspace_id: id.into(),
        discard: false,
        principal: "member:owner".into(),
        at: 1,
    };
    let (gone, at) = rig.create(CreateKind::Empty);
    std::fs::remove_dir_all(at.dir()).unwrap();
    let store_db = rig.db();
    let store = store_db.store();
    assert_eq!(
        store.validated(&rig.roots, &rig.row(&gone)).unwrap(),
        Validity::Gone
    );
    assert!(
        store
            .mark_deleted(&gone, DELETED, Some(&request("r1", &gone)))
            .unwrap()
    );
    assert_eq!(rig.row(&gone).reason.as_deref(), Some(DELETED));
    let (other, _) = rig.create(CreateKind::Empty);
    store
        .set_state(&other, WorkspaceState::Deleted, Some(EXPIRED))
        .unwrap();
    assert!(
        !store
            .mark_deleted(&other, DELETED, Some(&request("r2", &other)))
            .unwrap()
    );
    assert_eq!(rig.row(&other).reason.as_deref(), Some(EXPIRED));
    for r in ["r1", "r2"] {
        assert!(store.delete_request(r).unwrap().is_some(), "{r}");
    }
}

/// Review M11 and the nits: a clone's "empty since" is cleared when a
/// worktree is added (its count starts again when it next empties), and a
/// row of a clone no longer in the store is dropped.
#[test]
fn a_clones_empty_since_follows_its_worktrees() {
    let rig = Rig::new();
    let (id, _) = rig.worktree(None);
    rig.delete(&id, false, &[]).unwrap();
    let git = Git::default();
    let repos = repos_dir(&rig.state);
    let name = bare_name(REPO);
    assert!(prune_bare(&git, &repos, &rig.db(), 10 * DAY, 14, &Abandoned::default()).is_empty());
    assert_eq!(
        rig.db().store().clone_empty_since(&name, 99 * DAY).unwrap(),
        10 * DAY
    );
    let (again, _) = rig.worktree(None);
    assert_eq!(
        rig.db().store().clone_empty_since(&name, 20 * DAY).unwrap(),
        20 * DAY,
        "cleared by the add"
    );
    rig.delete(&again, false, &[]).unwrap();
    rig.db().store().clone_empty_since("gone.git", 1).unwrap();
    assert!(prune_bare(&git, &repos, &rig.db(), 21 * DAY, 14, &Abandoned::default()).is_empty());
    assert_eq!(
        rig.db().store().clone_empty_since("gone.git", 5).unwrap(),
        5,
        "its row was dropped"
    );
}

/// Review M3: a removal stopped between its unlock and its removal leaves
/// the worktree unlocked; the next start locks it again.
#[test]
fn a_start_locks_an_unlocked_worktree_again() {
    let rig = Rig::new();
    let (_, at) = rig.worktree(None);
    fixture_git(
        &rig.bare(),
        &["worktree", "unlock", at.dir().to_str().unwrap()],
    );
    let locked = |rig: &Rig| Git::default().worktrees(&rig.bare()).unwrap()[0].locked;
    assert!(!locked(&rig));
    settle(&rig.state, &rig.roots, &Git::default(), &Holds::default());
    assert!(locked(&rig));
}

/// Review M6: mount points are read from `mountinfo` as bytes (escaped as
/// the kernel writes them; a mount point elsewhere that isn't UTF-8 refuses
/// nothing); one at or under a directory is found.
#[cfg(target_os = "linux")]
#[test]
fn mounts_at_or_under_a_directory_are_found() {
    use super::lifecycle::{mount_under_in, unescape_mount};
    assert_eq!(
        unescape_mount(b"/a\\040b/c\\134d"),
        PathBuf::from("/a b/c\\d")
    );
    let mut info = b"22 1 8:1 / / rw - ext4 /dev/sda1 rw\n".to_vec();
    info.extend_from_slice(b"23 22 0:5 / /media/\xff\xfe rw - tmpfs t rw\n");
    info.extend_from_slice(b"24 22 0:6 / /home/u/ws/sub\\040dir rw - tmpfs t rw\n");
    assert_eq!(mount_under_in(&info, Path::new("/home/u/other")), None);
    assert_eq!(
        mount_under_in(&info, Path::new("/home/u/ws")),
        Some(PathBuf::from("/home/u/ws/sub dir"))
    );
    assert_eq!(
        super::lifecycle::mounted_under(Path::new("/proc")).unwrap(),
        Some(PathBuf::from("/proc"))
    );
}

/// Review N5: a directory that changed while being removed and can't be
/// put back (something is at its place now) is renamed where no sweep
/// removes it (`.atem-kept-<id>`), never left as a tombstone.
#[test]
fn what_cant_be_put_back_is_kept_under_another_name() {
    let fx = Fx::new();
    let tomb = fx.dir("r/.atem-removing-ws-abcdefgh2345");
    std::fs::write(tomb.join("late.txt"), "late").unwrap();
    let place = fx.dir("r/ws-abcdefgh2345");
    std::fs::write(place.join("new.txt"), "new").unwrap();
    super::lifecycle::put_back(&tomb, &place, "ws-abcdefgh2345");
    let kept = fx.base.join("r/.atem-kept-ws-abcdefgh2345");
    assert!(!tomb.exists());
    assert!(kept.join("late.txt").exists() && place.join("new.txt").exists());
}

/// Review N2: a delete the pass gave up removes nothing afterwards.
#[test]
fn a_given_up_delete_removes_nothing() {
    let rig = Rig::new();
    let (id, at) = rig.create(CreateKind::Empty);
    let abandoned = Abandoned::default();
    let plan = DeletePlan {
        state: rig.state.clone(),
        roots: rig.roots.clone(),
        git: Git::default(),
        row: rig.row(&id),
        discard: false,
        request_id: "req".into(),
        principal: "member:owner".into(),
        project: None,
        sessions: Vec::new(),
        now: 1,
        abandoned: abandoned.clone(),
    };
    abandoned.set_for_test();
    assert_eq!(delete(&plan), busy(NOT_ENDED));
    assert!(at.dir().exists());
    assert_eq!(rig.row(&id).state, WorkspaceState::Ready);
}

/// Review concern 3: a launch's entry in flight ends when its guard drops,
/// after its session was added or as it failed (a panic before its spawn
/// included); not when its task panics (or is dropped) while its spawn had
/// begun: then it stays, and a removal of its workspace keeps refusing
/// (fail closed).
#[test]
fn a_launch_in_flight_stays_when_its_spawn_panics() {
    let holds = Holds::default();
    let launch = session_at(Path::new("/somewhere"));
    let flight = |spawning: bool| {
        let token = std::sync::Mutex::new(0);
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut flight = InFlight::start(holds.clone(), launch.clone());
            *token.lock().unwrap() = flight.token;
            flight.spawning = spawning;
            panic!("the launch's task");
        }));
        assert!(panicked.is_err());
        token.into_inner().unwrap()
    };
    let ended = InFlight::start(holds.clone(), launch.clone());
    let token = ended.token;
    drop(ended);
    assert!(!holds.in_flight(token), "ended");
    assert!(!holds.in_flight(flight(false)), "nothing was spawned");
    assert!(holds.in_flight(flight(true)), "kept: it may have spawned");
}

/// Final review I3: a clone's pruning judges its local branches on its
/// remote as it is now (every branch fetched, those gone pruned), never on
/// the view last fetched: a branch pushed, then deleted upstream unmerged,
/// keeps the clone; a fetch that fails keeps it too; with no local branch
/// left, it goes (no fetch needed).
#[test]
fn a_branch_deleted_upstream_unmerged_keeps_its_clone() {
    let rig = Rig::new();
    let git = Git::default();
    let (id, at) = rig.worktree(Some("feature/z"));
    std::fs::write(at.dir().join("z"), "z\n").unwrap();
    fixture_git(at.dir(), &["add", "z"]);
    fixture_git(at.dir(), &["commit", "-q", "-m", "on z"]);
    fixture_git(
        at.dir(),
        &["push", "-q", "origin", "HEAD:refs/heads/feature/z"],
    );
    // Off the branch, so the delete leaves it (pushed, as the clone sees).
    fixture_git(at.dir(), &["checkout", "-q", "--detach", "origin/main"]);
    rig.delete(&id, false, &[]).unwrap();
    assert!(git.has_branch(&rig.bare(), "feature/z").unwrap());
    assert!(
        git.local_work(&rig.bare()).unwrap().is_empty(),
        "stale view"
    );
    let repos = repos_dir(&rig.state);
    assert!(prune_bare(&git, &repos, &rig.db(), 0, 1, &Abandoned::default()).is_empty());
    // Its remote can't be fetched: kept.
    let url = fixture_git(&rig.bare(), &["config", "remote.origin.url"]);
    let gone = format!("file://{}", rig.fx.base.join("gone.git").display());
    fixture_git(&rig.bare(), &["config", "remote.origin.url", &gone]);
    assert!(prune_bare(&git, &repos, &rig.db(), 30 * DAY, 1, &Abandoned::default()).is_empty());
    assert!(rig.bare().exists(), "not fetched: kept");
    fixture_git(&rig.bare(), &["config", "remote.origin.url", url.trim()]);
    // Deleted upstream, unmerged: kept, its branch named.
    let upstream = rig.fx.base.join("src/fixture.git");
    fixture_git(&upstream, &["branch", "-q", "-D", "feature/z"]);
    assert!(prune_bare(&git, &repos, &rig.db(), 31 * DAY, 1, &Abandoned::default()).is_empty());
    assert!(rig.bare().exists(), "its only copy: kept");
    assert_eq!(
        git.local_work(&rig.bare()).unwrap(),
        vec!["branch feature/z".to_string()]
    );
    // The owner deletes the branch: pruned.
    fixture_git(&rig.bare(), &["branch", "-q", "-D", "feature/z"]);
    assert_eq!(
        prune_bare(&git, &repos, &rig.db(), 32 * DAY, 1, &Abandoned::default()),
        vec![rig.bare()]
    );
}

/// Final review M9: a workspace created at a tag on no branch, never
/// moved, holds nothing unpushed (what its start commit reaches counts as
/// pushed while the tag, fetched again, still names it): its delete needs
/// no discard and discards nothing, and it expires. A record from before
/// the start commit was kept keeps the rule without it, and so does one
/// whose tag moved or was deleted upstream (its tag's commit unpushed).
#[test]
fn a_checkout_at_a_tag_on_no_branch_is_clean() {
    let rig = Rig::new();
    let src = rig.fx.base.join("src/fixture-src");
    fixture_git(&src, &["checkout", "-q", "--detach", "main"]);
    std::fs::write(src.join("lonely"), "l\n").unwrap();
    fixture_git(&src, &["add", "lonely"]);
    fixture_git(&src, &["commit", "-q", "-m", "lonely"]);
    fixture_git(&src, &["tag", "lonely"]);
    fixture_git(&src, &["checkout", "-q", "main"]);
    let upstream = rig.fx.base.join("src/fixture.git");
    fixture_git(
        &src,
        &["push", "-q", upstream.to_str().unwrap(), "refs/tags/lonely"],
    );
    let at_tag = |rig: &Rig| {
        rig.create(CreateKind::Git {
            repo: RepoConfig {
                repo: REPO.into(),
                url: rig.url.clone(),
                refs: vec!["*".into()],
                agent_config: false,
            },
            r: RefName::Tag("lonely".into()),
            branch: None,
        })
    };
    let (id, at) = at_tag(&rig);
    let row = rig.row(&id);
    let start = fixture_git(at.dir(), &["rev-parse", "HEAD"]);
    assert_eq!(row.start.as_deref(), Some(start.trim()));
    let checked = check(&rig.db(), &rig.roots, &Git::default(), &row, None, &[]).unwrap();
    let read = safety(&Git::default(), &checked);
    assert_eq!(read.reason(), None);
    assert!(discard_lines(&read).is_empty(), "nothing to discard");
    drop(checked);
    rig.delete(&id, false, &[]).unwrap();
    assert!(!at.dir().exists());
    // With `discard: true`, nothing is discarded either.
    let (id, _) = at_tag(&rig);
    rig.delete(&id, true, &[]).unwrap();
    assert_eq!(rig.row(&id).reason.as_deref(), Some(DELETED));
    // It expires.
    let (id, at) = at_tag(&rig);
    let row = rig.row(&id);
    let plan = ExpiryPlan {
        state: rig.state.clone(),
        roots: rig.roots.clone(),
        git: Git::default(),
        due: vec![row.clone()],
        sessions: Vec::new(),
        holds: Holds::default(),
        now: row.last_used + 15 * DAY,
        idle_days: 14,
        abandoned: Default::default(),
    };
    assert_eq!(expire(&plan).outcomes, vec![(id, Expired::Removed)]);
    assert!(!at.dir().exists());
    // A record from before its start commit was kept.
    let (id, _) = at_tag(&rig);
    let db = rusqlite::Connection::open(rig.state.join("workspaces.sqlite")).unwrap();
    db.execute("UPDATE workspaces SET start=NULL WHERE id=?1", [&id])
        .unwrap();
    assert_eq!(rig.delete(&id, false, &[]), busy("1 unpushed commit"));
    // The tag moved upstream (the delete fetches it again): its start no
    // longer counts as pushed.
    let (moved, _) = at_tag(&rig);
    let main = fixture_git(&upstream, &["rev-parse", "refs/heads/main"]);
    fixture_git(&upstream, &["update-ref", "refs/tags/lonely", main.trim()]);
    assert_eq!(rig.delete(&moved, false, &[]), busy("1 unpushed commit"));
    // Deleted upstream: the same.
    fixture_git(&upstream, &["update-ref", "-d", "refs/tags/lonely"]);
    assert_eq!(rig.delete(&moved, false, &[]), busy("1 unpushed commit"));
}

/// Final re-review, M9 narrowed: a workspace created from a branch relies
/// on the remote's branches alone, never on the commit it started from: a
/// branch force-pushed upstream past that commit leaves it unpushed there.
#[test]
fn a_checkout_from_a_branch_relies_on_the_remote_alone() {
    let rig = Rig::new();
    let (id, _) = rig.create(CreateKind::Git {
        repo: RepoConfig {
            repo: REPO.into(),
            url: rig.url.clone(),
            refs: vec!["*".into()],
            agent_config: false,
        },
        r: RefName::Branch("release/1".into()),
        branch: None,
    });
    assert!(rig.row(&id).start.is_some(), "its start is recorded");
    let upstream = rig.fx.base.join("src/fixture.git");
    let main = fixture_git(&upstream, &["rev-parse", "refs/heads/main"]);
    fixture_git(
        &upstream,
        &["update-ref", "refs/heads/release/1", main.trim()],
    );
    assert_eq!(rig.delete(&id, false, &[]), busy("1 unpushed commit"));
}

/// Final review M10: a Git listing cut at its bound (`git status` past its
/// output bound) is refused with its own reason, without `discard` and
/// with it: nothing removed. A plain listing cut likewise.
#[test]
fn a_listing_cut_at_its_bound_is_never_removed() {
    let rig = Rig::new();
    let (id, at) = rig.worktree(None);
    let long = "x".repeat(96);
    for i in 0..800 {
        std::fs::write(at.dir().join(format!("f-{long}-{i:04}")), "").unwrap();
    }
    for discard in [false, true] {
        assert_eq!(rig.delete(&id, discard, &[]), busy(TOO_MUCH), "{discard}");
    }
    assert!(at.dir().exists());
    assert_eq!(rig.registry(), vec![at.dir().to_path_buf()]);
    let plain = Safety::Plain(PlainList {
        entries: vec!["a".into()],
        count: 100_000,
        cut: true,
        ..PlainList::default()
    });
    assert_eq!(plain.reason().as_deref(), Some(TOO_MUCH));
    assert!(!plain.listed(), "a discard never goes on a cut listing");
}
