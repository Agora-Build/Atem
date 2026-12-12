//! Created workspaces' lifecycle ([`lifecycle`]): deletes, the daily
//! expiry, the pruning of bare clones and the tombstones a stopped removal
//! left, against workspaces prepared from the git fixture (`file://`).
use super::git::Git;
use super::git_tests::{fixture, fixture_git};
use super::lifecycle::*;
use super::prepare::{CreateKind, CreatePlan, Prepared, run, settle};
use super::store::{DELETED, DIRECTORY_GONE, DISCARDED, EXPIRED};
use super::tests::Fx;
use super::*;
use crate::runtime::host_work::RepoConfig;
use crate::runtime::workspace_launch::{GitWork, WorkList};
use atem_client::session::workspace::{RefName, WorkspaceKind, WorkspaceState};
use std::borrow::Cow;

const REPO: &str = "example.com/fixture/repo";
const DAY: u64 = 24 * 60 * 60 * 1000;

/// A root `r`, the runtime's state and the git fixture's URL.
struct Rig {
    fx: Fx,
    roots: Roots,
    state: PathBuf,
    url: String,
}

impl Rig {
    fn new() -> Self {
        let fx = Fx::new();
        let url = fixture(&fx.dir("src"));
        let roots = fx.roots(&["r"]);
        let state = fx.dir("state");
        Rig {
            fx,
            roots,
            state,
            url,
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
            created_by: "member:owner".into(),
            max: 64,
            min_free_gb: 0,
            git: Git::default(),
            free_gb: None,
        };
        match run(&plan) {
            Prepared::Ready { id, at, .. } => (id, at),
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
            sessions: sessions.to_vec(),
            now: 1,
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
        let checked = check(&rig.db(), &rig.roots, &Git::default(), &rig.row(&id), &[]).unwrap();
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
        cut: false,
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
        sessions: Vec::new(),
        now: 1,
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
    let checked = check(&rig.db(), &rig.roots, &Git::default(), &rig.row(&full), &[]).unwrap();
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
            1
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
    settle(&rig.state, &rig.roots, &Git::default());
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
        now,
        idle_days: 14,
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
    assert!(prune_bare(&git, &repos, &rig.db(), now, 14).is_empty());
    assert!(prune_bare(&git, &repos, &rig.db(), now + 13 * DAY, 14).is_empty());
    assert_eq!(
        prune_bare(&git, &repos, &rig.db(), now + 14 * DAY, 14),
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
    assert!(prune_bare(&git, &repos, &rig.db(), now + 1000 * DAY, 0).is_empty());
}

/// A plain directory's content as a removal reads it: its marker apart, a
/// file, a symlink (never followed) and an empty directory each an entry.
#[test]
fn a_plain_workspaces_content_is_listed_without_its_marker() {
    let fx = Fx::new();
    let dir = fx.dir("ws");
    std::fs::write(dir.join(MARKER), "ws-abcdefgh2345").unwrap();
    assert_eq!(plain_content(&dir).unwrap(), PlainList::default());
    std::fs::create_dir_all(dir.join("d/e")).unwrap();
    std::fs::write(dir.join("d/f"), "f").unwrap();
    std::os::unix::fs::symlink(fx.dir("elsewhere"), dir.join("link")).unwrap();
    let list = plain_content(&dir).unwrap();
    assert_eq!(list.entries, ["d/e/", "d/f", "link"]);
    assert_eq!(list.count, 3);
}
