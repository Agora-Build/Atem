//! Git on Atem's bare clones ([`Git`]), against a local bare repo made in a
//! temp directory (`file://` URLs, never the network).
use super::git::{Git, GitError, checked_ref};
use super::tests::Fx;
use crate::runtime::workspace_launch::GitWork;
use atem_client::session::workspace::RefName;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

/// `git -C <dir> <args…>` for a fixture, steered by nothing of the user's
/// (no global or system configuration), with an author; panics on failure.
pub(crate) fn fixture_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.com",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "tag.gpgsign=false",
            "-c",
            "init.defaultBranch=main",
        ])
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

/// A bare repo `<dir>/fixture.git` to clone: branch `main` (a file `a`
/// and a `.gitignore` naming `ignored.txt`), `release/1` (and its file
/// `r`), `v2/x`, the tag `v1.0`, and a `post-checkout` hook of its own
/// (a clone never takes it). Its `file://` URL.
pub(crate) fn fixture(dir: &Path) -> String {
    let src = dir.join("fixture-src");
    std::fs::create_dir_all(&src).unwrap();
    fixture_git(&src, &["init", "-q"]);
    std::fs::write(src.join("a"), "a\n").unwrap();
    std::fs::write(src.join(".gitignore"), "ignored.txt\n").unwrap();
    fixture_git(&src, &["add", "."]);
    fixture_git(&src, &["commit", "-q", "-m", "main"]);
    fixture_git(&src, &["branch", "v2/x"]);
    fixture_git(&src, &["tag", "v1.0"]);
    fixture_git(&src, &["checkout", "-q", "-b", "release/1"]);
    std::fs::write(src.join("r"), "r\n").unwrap();
    fixture_git(&src, &["add", "r"]);
    fixture_git(&src, &["commit", "-q", "-m", "release"]);
    fixture_git(&src, &["checkout", "-q", "main"]);
    let bare = dir.join("fixture.git");
    fixture_git(
        dir,
        &[
            "clone",
            "-q",
            "--bare",
            src.to_str().unwrap(),
            bare.to_str().unwrap(),
        ],
    );
    let marker = dir.join("fixture-hook-ran");
    hook(&bare.join("hooks"), "post-checkout", &marker);
    format!("file://{}", bare.display())
}

/// An executable hook `name` in `hooks` that creates `marker`.
pub(crate) fn hook(hooks: &Path, name: &str, marker: &Path) {
    std::fs::create_dir_all(hooks).unwrap();
    let path = hooks.join(name);
    std::fs::write(&path, format!("#!/bin/sh\ntouch '{}'\n", marker.display())).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// What `dir`'s checkout is on: a branch's name, or `HEAD` (detached).
fn on(dir: &Path) -> String {
    fixture_git(dir, &["rev-parse", "--abbrev-ref", "HEAD"])
        .trim()
        .to_string()
}

fn branch(name: &str) -> RefName {
    RefName::Branch(name.into())
}

/// A clone of the fixture in `<fx>/repos/fixture.git`, as Atem makes one.
fn cloned(fx: &Fx) -> (Git, PathBuf) {
    let url = fixture(&fx.dir("src"));
    let repos = fx.dir("repos");
    let bare = repos.join("fixture.git");
    let git = Git::default();
    git.clone_bare(&url, &bare).unwrap();
    (git, bare)
}

/// A bare clone keeps every branch as `refs/remotes/origin/…`, no tag and
/// no template (no hook), and is made whole or not at all
/// (`<dest>.partial`, renamed); one ref is fetched at a time; a worktree is
/// added locked, detached at the ref, or on a new branch from it.
#[test]
fn a_clone_a_fetch_and_worktrees_at_a_ref() {
    let fx = Fx::new();
    let (git, bare) = cloned(&fx);
    let refs = fixture_git(&bare, &["for-each-ref", "--format=%(refname)"]);
    let refs: Vec<&str> = refs.lines().collect();
    assert_eq!(
        refs,
        [
            "refs/remotes/origin/main",
            "refs/remotes/origin/release/1",
            "refs/remotes/origin/v2/x"
        ]
    );
    assert!(!bare.with_extension("git.partial").exists());
    assert!(
        std::fs::read_dir(bare.join("hooks"))
            .map(|d| d.count() == 0)
            .unwrap_or(true),
        "no template"
    );

    // Detached at `main`.
    git.fetch_ref(&bare, &branch("main")).unwrap();
    let one = fx.dir("ws/one");
    git.worktree_add(&bare, &one, &branch("main"), None)
        .unwrap();
    assert_eq!(on(&one), "HEAD");
    assert!(one.join("a").exists() && !one.join("r").exists());
    // On a new branch from `release/1`.
    git.fetch_ref(&bare, &branch("release/1")).unwrap();
    let two = fx.dir("ws/two");
    git.worktree_add(&bare, &two, &branch("release/1"), Some("feature/x"))
        .unwrap();
    assert_eq!(on(&two), "feature/x");
    assert!(two.join("r").exists());
    assert!(git.branch_checked_out(&bare, "feature/x").unwrap());
    assert!(git.has_branch(&bare, "feature/x").unwrap());
    assert!(!git.branch_checked_out(&bare, "main").unwrap());
    // At a tag.
    let tag = RefName::Tag("v1.0".into());
    git.fetch_ref(&bare, &tag).unwrap();
    let three = fx.dir("ws/three");
    git.worktree_add(&bare, &three, &tag, None).unwrap();
    assert_eq!(on(&three), "HEAD");
    // Each locked, its link absolute.
    let list = fixture_git(&bare, &["worktree", "list", "--porcelain"]);
    assert_eq!(
        list.matches("locked an Atem workspace").count(),
        3,
        "{list}"
    );
    let link = std::fs::read_to_string(one.join(".git")).unwrap();
    assert_eq!(
        link.trim(),
        format!("gitdir: {}", bare.join("worktrees/one").display())
    );
    // A branch that is no ref, and a directory that isn't empty, refused.
    assert!(git.fetch_ref(&bare, &branch("nope")).is_err());
    std::fs::write(fx.dir("ws/full").join("x"), "x").unwrap();
    assert!(
        git.worktree_add(&bare, &fx.base.join("ws/full"), &branch("main"), None)
            .is_err()
    );
    // Removed, locked or not; then the branch deleted.
    git.worktree_remove(&bare, &two).unwrap();
    assert!(!two.exists());
    assert!(!git.branch_checked_out(&bare, "feature/x").unwrap());
    git.branch_delete(&bare, "feature/x").unwrap();
    assert!(!git.has_branch(&bare, "feature/x").unwrap());
    // A clone that exists is never cloned over.
    assert!(git.clone_bare("file:///nowhere", &bare).is_err());
}

/// A ref or branch Git could read as an option, or that `git
/// check-ref-format` refuses, never reaches a fetch or an add; nor does a
/// URL beginning with `-`.
#[test]
fn a_name_git_could_misread_never_reaches_it() {
    let fx = Fx::new();
    let (git, bare) = cloned(&fx);
    for name in ["--upload-pack=touch x", "-x", "a..b", "a b", "a~1", ""] {
        assert!(checked_ref(name).is_err(), "{name:?}");
        assert!(matches!(
            git.fetch_ref(&bare, &branch(name)),
            Err(GitError::Refused(_))
        ));
        assert!(matches!(
            git.worktree_add(&bare, &fx.base.join("x"), &branch("main"), Some(name)),
            Err(GitError::Refused(_))
        ));
    }
    assert!(git.ref_format_ok(&bare, &branch("release/1")).unwrap());
    assert!(matches!(
        git.clone_bare("--upload-pack=touch x", &fx.base.join("repos/y.git")),
        Err(GitError::Refused(_))
    ));
    assert!(!fx.base.join("x").exists());
}

/// No hook runs in Atem's Git calls: neither the clone's own (one put in
/// its `hooks`) nor one `core.hooksPath` names in its configuration; the
/// fixture's own never comes with a clone.
#[test]
fn no_repo_hook_runs() {
    let fx = Fx::new();
    let (git, bare) = cloned(&fx);
    let ran = fx.base.join("hook-ran");
    hook(&bare.join("hooks"), "post-checkout", &ran);
    let elsewhere = fx.dir("hooks-elsewhere");
    hook(&elsewhere, "post-checkout", &ran);
    hook(&elsewhere, "reference-transaction", &ran);
    fixture_git(
        &bare,
        &["config", "core.hooksPath", elsewhere.to_str().unwrap()],
    );
    git.fetch_ref(&bare, &branch("main")).unwrap();
    git.worktree_add(&bare, &fx.dir("ws/one"), &branch("main"), Some("b"))
        .unwrap();
    assert!(!ran.exists(), "a hook ran");
    assert!(!fx.base.join("src/fixture-hook-ran").exists());
}

/// What a list shows of a worktree's work (`GitWork::read`, which created
/// workspaces share): an untracked file is uncommitted work, an ignored one
/// isn't; a new commit is unpushed until it is pushed to the fixture.
#[test]
fn a_worktrees_work_is_seen_until_it_is_saved() {
    let fx = Fx::new();
    let (git, bare) = cloned(&fx);
    git.fetch_ref(&bare, &branch("main")).unwrap();
    let roots = fx.roots(&["ws"]);
    let dir = fx.base.join("ws/one");
    git.worktree_add(&bare, &dir, &branch("main"), Some("feature/y"))
        .unwrap();
    let at = roots
        .existing(&super::tests::rp(&fx.root("ws"), "one"))
        .unwrap();
    let read = || {
        GitWork::read(
            &at,
            Duration::from_secs(10),
            Instant::now() + Duration::from_secs(30),
            None,
            None,
        )
    };
    assert_eq!(read(), GitWork::default(), "fresh");
    std::fs::write(dir.join("ignored.txt"), "x").unwrap();
    assert!(!read().dirty, "ignored");
    std::fs::write(dir.join("new.txt"), "x").unwrap();
    assert!(read().dirty, "untracked");
    fixture_git(&dir, &["add", "new.txt"]);
    fixture_git(&dir, &["commit", "-q", "-m", "new"]);
    let work = read();
    assert!(!work.dirty && work.unpushed, "{work:?}");
    fixture_git(&dir, &["push", "-q", "origin", "HEAD:refs/heads/feature/y"]);
    assert_eq!(read(), GitWork::default(), "pushed");
}

/// A Git call past its timeout is killed with what it started: a fetch
/// whose transport (the clone's `core.sshCommand`, a script that sleeps)
/// never answers ends `Timeout`, and the script is gone.
#[test]
fn a_timeout_kills_the_child() {
    let fx = Fx::new();
    let (_, bare) = cloned(&fx);
    let pid = fx.base.join("ssh.pid");
    let script = fx.base.join("ssh.sh");
    std::fs::write(
        &script,
        format!("#!/bin/sh\necho $$ > '{}'\nexec sleep 30\n", pid.display()),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    fixture_git(
        &bare,
        &["config", "core.sshCommand", script.to_str().unwrap()],
    );
    fixture_git(&bare, &["config", "ssh.variant", "ssh"]);
    let git = Git {
        fetch: Duration::from_millis(1500),
        ..Git::default()
    };
    git.set_origin(&bare, "ssh://example.invalid/x.git")
        .unwrap();
    let started = Instant::now();
    assert!(matches!(
        git.fetch_ref(&bare, &branch("main")),
        Err(GitError::Timeout)
    ));
    assert!(started.elapsed() < Duration::from_secs(10));
    let pid: i32 = std::fs::read_to_string(&pid)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while unsafe { libc::kill(pid, 0) } == 0 {
        assert!(Instant::now() < deadline, "the transport still runs");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Review I2: every call on a clone names it with `--git-dir`. A
/// directory at a clone's path that isn't a Git directory (inside a home
/// that is a repository, as the reviewer found it) is never taken for one:
/// Git refuses there, and the repository around it is never touched.
#[test]
fn a_directory_that_isnt_a_clone_never_lets_git_act_around_it() {
    let fx = Fx::new();
    let home = fx.dir("home");
    fixture_git(&home, &["init", "-q"]);
    fixture_git(
        &home,
        &["remote", "add", "origin", "file:///the-owners-own"],
    );
    let repos = fx.dir("home/.config/atem/runtime/repos");
    let plain = repos.join("plain.git");
    std::fs::create_dir_all(&plain).unwrap();
    let git = Git::default();
    assert!(!git.is_bare(&plain).unwrap());
    assert!(git.set_origin(&plain, "file:///elsewhere").is_err());
    assert!(git.fetch_ref(&plain, &branch("main")).is_err());
    assert!(git.branch_checked_out(&plain, "x").is_err());
    // Shaped as one (HEAD, objects, refs), still not one Git takes as bare.
    std::fs::write(plain.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::create_dir_all(plain.join("objects")).unwrap();
    std::fs::create_dir_all(plain.join("refs")).unwrap();
    assert!(!git.is_bare(&plain).unwrap());
    assert_eq!(
        fixture_git(&home, &["remote", "get-url", "origin"]).trim(),
        "file:///the-owners-own"
    );
    // A clone Atem made is one.
    let (git, bare) = cloned(&fx);
    assert!(git.is_bare(&bare).unwrap());
}

/// Review I2: with a global `safe.bareRepository = explicit` (the user's
/// own configuration), a clone, a fetch, a worktree and its removal still
/// work: every call names its clone.
#[test]
fn a_global_safe_bare_repository_explicit_still_creates() {
    let fx = Fx::new();
    let url = fixture(&fx.dir("src"));
    let global = fx.base.join("gitconfig");
    std::fs::write(&global, "[safe]\n\tbareRepository = explicit\n").unwrap();
    let git = Git {
        env: vec![("GIT_CONFIG_GLOBAL".into(), global.into_os_string())],
        ..Git::default()
    };
    let bare = fx.dir("repos").join("fixture.git");
    git.clone_bare(&url, &bare).unwrap();
    assert!(git.is_bare(&bare).unwrap());
    git.fetch_ref(&bare, &branch("main")).unwrap();
    let dir = fx.dir("ws/one");
    git.worktree_add(&bare, &dir, &branch("main"), Some("feature/e"))
        .unwrap();
    assert!(git.branch_checked_out(&bare, "feature/e").unwrap());
    git.worktree_remove(&bare, &dir).unwrap();
    assert!(!dir.exists());
}

/// A worktree is removed only as Git removes a clean one (no `--force`):
/// one with an untracked file stays, locked again.
#[test]
fn a_worktree_holding_work_is_never_removed() {
    let fx = Fx::new();
    let (git, bare) = cloned(&fx);
    git.fetch_ref(&bare, &branch("main")).unwrap();
    let dir = fx.dir("ws/one");
    git.worktree_add(&bare, &dir, &branch("main"), None)
        .unwrap();
    std::fs::write(dir.join("ignored.txt"), "x").unwrap();
    std::fs::write(dir.join("work.txt"), "x").unwrap();
    assert!(git.worktree_remove(&bare, &dir).is_err());
    assert!(dir.join("work.txt").exists());
    let list = fixture_git(&bare, &["worktree", "list", "--porcelain"]);
    assert!(list.contains("locked an Atem workspace"), "{list}");
    std::fs::remove_file(dir.join("work.txt")).unwrap();
    git.worktree_remove(&bare, &dir).unwrap();
    assert!(!dir.exists(), "an ignored file alone holds nothing");
}

/// Review M7: the Git calls of a set of jobs are killed together
/// ([`Groups::kill`], at an orderly stop): a fetch whose transport never
/// answers ends at once, its transport gone.
#[test]
fn the_git_of_a_set_of_jobs_is_killed_together() {
    use super::git::Groups;
    let fx = Fx::new();
    let (_, bare) = cloned(&fx);
    let pid = fx.base.join("ssh.pid");
    let script = fx.base.join("ssh.sh");
    std::fs::write(
        &script,
        format!("#!/bin/sh\necho $$ > '{}'\nexec sleep 60\n", pid.display()),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    fixture_git(
        &bare,
        &["config", "core.sshCommand", script.to_str().unwrap()],
    );
    fixture_git(&bare, &["config", "ssh.variant", "ssh"]);
    let groups = Groups::default();
    let git = Git {
        groups: Some(groups.clone()),
        ..Git::default()
    };
    git.set_origin(&bare, "ssh://example.invalid/x.git")
        .unwrap();
    let started = Instant::now();
    let fetch = std::thread::spawn({
        let (git, bare) = (git.clone(), bare.clone());
        move || git.fetch_ref(&bare, &branch("main"))
    });
    while !pid.exists() {
        assert!(started.elapsed() < Duration::from_secs(20));
        std::thread::sleep(Duration::from_millis(20));
    }
    groups.kill();
    // Ended at once, killed (no code; never its transport's end or its
    // 2-minute timeout), its transport gone with it (below). Its group was
    // counted under the same lock as its spawn: no kill misses it.
    let ended = fetch.join().unwrap();
    assert!(
        matches!(ended, Err(GitError::Failed { code: None, .. })),
        "{ended:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(30));
    // Killed, its groups start nothing more.
    assert!(matches!(
        git.fetch_ref(&bare, &branch("main")),
        Err(GitError::Refused(_))
    ));
    let pid: i32 = std::fs::read_to_string(&pid)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while unsafe { libc::kill(pid, 0) } == 0 {
        assert!(Instant::now() < deadline, "the transport still runs");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A call killed with its jobs' groups ends at once even when something it
/// started outlives the kill holding its stderr: here a process that left
/// the group (on macOS a child forked while the group is killed can escape
/// the kill too). Its pipes are read only until git has exited and they
/// are empty, never until their holder lets go (30 s here).
#[test]
fn a_killed_call_waits_for_nothing_that_escaped_the_kill() {
    crate::test_profile::python_ready();
    use super::git::Groups;
    let fx = Fx::new();
    let (_, bare) = cloned(&fx);
    let holder = fx.base.join("holder.pid");
    let script = fx.base.join("ssh.sh");
    // The holder (stderr inherited) leaves the group, then writes its pid.
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\n/usr/bin/python3 -I -c 'import os, sys, time; os.setsid(); \
             open(sys.argv[1] + \".tmp\", \"w\").write(str(os.getpid())); \
             os.rename(sys.argv[1] + \".tmp\", sys.argv[1]); time.sleep(30)' '{}' &\n\
             exec sleep 60\n",
            holder.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    fixture_git(
        &bare,
        &["config", "core.sshCommand", script.to_str().unwrap()],
    );
    fixture_git(&bare, &["config", "ssh.variant", "ssh"]);
    let groups = Groups::default();
    let git = Git {
        groups: Some(groups.clone()),
        ..Git::default()
    };
    git.set_origin(&bare, "ssh://example.invalid/x.git")
        .unwrap();
    let started = Instant::now();
    let fetch = std::thread::spawn({
        let (git, bare) = (git.clone(), bare.clone());
        move || git.fetch_ref(&bare, &branch("main"))
    });
    while !holder.exists() {
        assert!(started.elapsed() < Duration::from_secs(20));
        std::thread::sleep(Duration::from_millis(20));
    }
    groups.kill();
    let killed = Instant::now();
    let ended = fetch.join().unwrap();
    let took = killed.elapsed();
    let pid: i32 = std::fs::read_to_string(&holder)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let outlived = unsafe { libc::kill(pid, 0) } == 0;
    unsafe { libc::kill(pid, libc::SIGKILL) };
    assert!(
        matches!(ended, Err(GitError::Failed { code: None, .. })),
        "{ended:?}"
    );
    assert!(
        took < Duration::from_secs(10),
        "ended {took:?} after the kill"
    );
    assert!(outlived, "the holder escaped the kill");
}
