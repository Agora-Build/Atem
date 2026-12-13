//! What Atem created (content), and the records (bookkeeping), on disk.
use super::created::clones_on;
use super::store::{DIRECTORY_GONE, REPOS_DIR, WorkspaceStore, prepare};
use super::tests::{Fx, atem_clone, checker, git, id_of, rp, uid};
use super::*;
use atem_client::session::workspace::{RefName, WorkspaceKind, WorkspaceState, is_workspace_id};
use rusqlite::Connection;
use std::os::unix::fs::{MetadataExt, symlink};

// --- Atem's clones ---

#[test]
fn an_atem_clone_is_a_worktree_linked_into_the_bare_clones() {
    let fx = Fx::new();
    let repos = fx.base.join("state/repos");
    let ws = fx.base.join("r/ws");
    fx.dir("r");
    atem_clone(&fx, &repos, "repo", &ws);
    let info: CloneInfo = atem_clone_of(&ws, &repos).unwrap();
    assert_eq!(
        (info.bare_name.as_str(), info.worktree_name.as_str()),
        ("repo.git", "ws")
    );
    assert!(info.bare.ends_with("repo.git"), "{info:?}");
    // Another spelling of the store (canonical or not) works the same.
    let canonical = std::fs::canonicalize(&repos).unwrap();
    assert!(atem_clone_of(&ws, &canonical).is_some());
    // Another store isn't Atem's.
    assert_eq!(atem_clone_of(&ws, &fx.dir("other-repos")), None);

    // An ordinary clone (`.git` a directory) isn't.
    let own = fx.dir("r/own");
    git(&own, &["init", "-q"]);
    assert_eq!(atem_clone_of(&own, &repos), None);
    // Nor a directory without `.git`.
    assert_eq!(atem_clone_of(&fx.dir("r/plain"), &repos), None);

    let gitfile = |name: &str, text: &[u8]| {
        let dir = fx.dir(&format!("r/{name}"));
        std::fs::write(dir.join(".git"), text).unwrap();
        dir
    };
    let wt = repos.join("repo.git/worktrees/ws");
    let line = format!("gitdir: {}\n", wt.display());
    assert!(atem_clone_of(&gitfile("copy", line.as_bytes()), &repos).is_some());
    // Trailing CR and LF dropped, as Git drops them.
    let crlf = format!("gitdir: {}\r\n\n", wt.display());
    assert!(atem_clone_of(&gitfile("crlf", crlf.as_bytes()), &repos).is_some());
    let bare_line = format!("gitdir: {}", wt.display());
    assert!(atem_clone_of(&gitfile("no-newline", bare_line.as_bytes()), &repos).is_some());
    // Its metadata gone: still Atem's (the safe direction for a launch).
    let gone = format!(
        "gitdir: {}\n",
        repos.join("repo.git/worktrees/gone").display()
    );
    assert!(atem_clone_of(&gitfile("pruned", gone.as_bytes()), &repos).is_some());
    // A relative path, as `worktree.useRelativePaths` writes it.
    let relative = gitfile("rel", b"gitdir: ../../state/repos/repo.git/worktrees/ws\n");
    assert!(atem_clone_of(&relative, &repos).is_some());
    for (name, text) in [
        ("two-lines", format!("{}gitdir: {}\n", line, wt.display())),
        ("no-prefix", format!("{}\n", wt.display())),
        (
            "bare-itself",
            format!("gitdir: {}\n", repos.join("repo.git").display()),
        ),
        (
            "deeper",
            format!("gitdir: {}\n", wt.join("extra").display()),
        ),
        (
            "elsewhere",
            format!("gitdir: {}\n", fx.base.join("x.git/worktrees/ws").display()),
        ),
        (
            "escapes",
            format!("gitdir: {}/../../x.git/worktrees/ws\n", repos.display()),
        ),
        (
            "not-a-git-dir",
            format!("gitdir: {}\n", repos.join("x/worktrees/ws").display()),
        ),
        ("nul", format!("gitdir: {}\0x\n", wt.display())),
    ] {
        assert_eq!(
            atem_clone_of(&gitfile(name, text.as_bytes()), &repos),
            None,
            "{name}"
        );
    }
    // Over 4 KiB.
    let mut long = line.clone().into_bytes();
    long.resize(5000, b'\n');
    assert_eq!(atem_clone_of(&gitfile("long", &long), &repos), None);
    // `.git` a symlink to a good file.
    let linked = fx.dir("r/linked");
    symlink(ws.join(".git"), linked.join(".git")).unwrap();
    assert_eq!(atem_clone_of(&linked, &repos), None);
}

/// A store whose path isn't UTF-8 (the home directory's name, say).
#[cfg(target_os = "linux")]
#[test]
fn a_store_path_need_not_be_utf8() {
    use std::os::unix::ffi::OsStrExt;
    let fx = Fx::new();
    let state = fx.base.join(std::ffi::OsStr::from_bytes(b"st\xffte"));
    if std::fs::create_dir(&state).is_err() {
        return;
    }
    let repos = state.join("repos");
    let dir = fx.dir("ws");
    let mut text = b"gitdir: ".to_vec();
    text.extend_from_slice(repos.join("x.git/worktrees/ws").as_os_str().as_bytes());
    text.push(b'\n');
    std::fs::write(dir.join(".git"), text).unwrap();
    let info = atem_clone_of(&dir, &repos).unwrap();
    assert_eq!(
        (info.bare_name.as_str(), info.worktree_name.as_str()),
        ("x.git", "ws")
    );
}

/// Every clone on the way from `/`, outermost first; whatever the
/// directories' identities.
#[test]
fn every_clone_on_the_way_down_is_found() {
    let fx = Fx::new();
    let root = fx.root("r");
    let repos = fx.base.join("state/repos");
    let ws = fx.base.join("r/a/ws");
    fx.dir("r/a");
    atem_clone(&fx, &repos, "repo", &ws);
    fx.dir("r/a/ws/sub/deeper");
    let inner = fx.base.join("r/a/ws/sub/inner");
    atem_clone(&fx, &repos, "other", &inner);
    let mut roots = fx.roots(&["r"]);
    let found = |roots: &Roots, path: &str| -> Vec<(PathBuf, Option<String>)> {
        let at = roots.existing(&rp(&root, path)).unwrap();
        created_clones_on(&at.dirs_from_slash(), &repos)
            .into_iter()
            .map(|(dir, info)| (dir, info.map(|i| i.bare_name)))
            .collect()
    };
    assert_eq!(
        found(&roots, "a/ws/sub/deeper"),
        vec![(ws.clone(), Some("repo.git".to_string()))]
    );
    assert_eq!(
        found(&roots, "a/ws/sub/inner"),
        vec![
            (ws.clone(), Some("repo.git".to_string())),
            (inner.clone(), Some("other.git".to_string())),
        ]
    );
    assert_eq!(found(&roots, "a"), Vec::<(PathBuf, Option<String>)>::new());
    // Renumbered (a remount, a restore): the same answer.
    roots.checker.renumbered.insert(
        ws.clone(),
        DirId {
            dev: 4242,
            ino: 4242,
            born: None,
        },
    );
    assert_eq!(
        found(&roots, "a/ws/sub"),
        vec![(ws.clone(), Some("repo.git".to_string()))]
    );

    // A `.git` file another user owns: a clone of a repo no one can name,
    // never "no clone", whatever it says.
    let theirs = fx.dir("r/theirs");
    std::fs::write(theirs.join(".git"), b"gitdir: /elsewhere/.git\n").unwrap();
    let foreign = std::fs::symlink_metadata(theirs.join(".git"))
        .unwrap()
        .ino();
    let owner = |meta: &std::fs::Metadata| {
        if meta.ino() == foreign {
            uid().wrapping_add(1)
        } else {
            meta.uid()
        }
    };
    let at = roots.existing(&rp(&root, "theirs")).unwrap();
    assert_eq!(
        clones_on(&at.dirs_from_slash(), &repos, &owner),
        vec![(theirs.clone(), None)]
    );
    // This user's own worktree of something else: no clone of Atem's.
    assert!(created_clones_on(&at.dirs_from_slash(), &repos).is_empty());
}

/// The repo's own agent configuration loads only if every clone of
/// Atem's on the way down is of a repo that allows it.
#[test]
fn a_repos_agent_configuration_loads_only_where_every_clone_allows_it() {
    use crate::runtime::host_work::{Config, RepoConfig};
    use crate::runtime::workspace_launch::repo_config_off;
    let fx = Fx::new();
    let root = fx.root("r");
    let repos = fx.base.join("state/repos");
    fx.dir("r/plain");
    // Each clone named as Atem names a repo's (`bare_name`).
    let named = |key: &str| bare_name(key).trim_end_matches(".git").to_string();
    atem_clone(
        &fx,
        &repos,
        &named("example.com/a/repo"),
        &fx.base.join("r/ok"),
    );
    fx.dir("r/ok/sub");
    atem_clone(
        &fx,
        &repos,
        &named("example.com/a/other"),
        &fx.base.join("r/ok/sub/off"),
    );
    atem_clone(
        &fx,
        &repos,
        &named("example.com/a/nope"),
        &fx.base.join("r/unknown"),
    );
    // A worktree of another Atem store (another profile's), and the
    // owner's own worktree of anything else.
    let other_store = fx.dir("r/other-store");
    std::fs::write(
        other_store.join(".git"),
        b"gitdir: /elsewhere/.config/atem/runtime/repos/repo.git/worktrees/w\n",
    )
    .unwrap();
    let owners = fx.dir("r/owners");
    std::fs::write(
        owners.join(".git"),
        b"gitdir: /elsewhere/project/.git/worktrees/w\n",
    )
    .unwrap();
    let roots = fx.roots(&["r"]);
    let repo = |key: &str, agent_config: bool| RepoConfig {
        repo: key.into(),
        url: "file:///nowhere".into(),
        refs: vec!["*".into()],
        agent_config,
    };
    let config = Config {
        repos: vec![
            repo("example.com/a/repo", true),
            repo("example.com/a/other", false),
        ],
        ..Default::default()
    };
    let off =
        |path: &str| repo_config_off(&config, &roots.existing(&rp(&root, path)).unwrap(), &repos);
    assert!(!off("plain"));
    assert!(!off("ok"));
    assert!(!off("ok/sub"));
    assert!(off("ok/sub/off"), "inside a clone of a repo without it");
    assert!(off("unknown"), "a clone of no listed repo");
    assert!(off("other-store"), "a worktree of another Atem store");
    assert!(!off("owners"), "the owner's own worktree");
    let at = roots.existing(&rp(&root, "other-store")).unwrap();
    assert_eq!(
        created_clones_on(&at.dirs_from_slash(), &repos),
        vec![(other_store, None)]
    );
}

// --- markers ---

#[test]
fn markers_name_their_workspace_exactly() {
    let fx = Fx::new();
    let dir = fx.dir("ws");
    let id = "ws-abcdefgh2345";
    assert!(!marker_matches(&dir, id));
    assert_eq!(marker_id(&dir), None);
    write_marker(&dir, id).unwrap();
    let meta = std::fs::symlink_metadata(dir.join(MARKER)).unwrap();
    assert_eq!(meta.mode() & 0o777, 0o600);
    assert_eq!(std::fs::read(dir.join(MARKER)).unwrap(), id.as_bytes());
    assert!(marker_matches(&dir, id));
    assert_eq!(marker_id(&dir).as_deref(), Some(id));
    assert!(!marker_matches(&dir, "ws-aaaaaaaaaaaa"));
    assert!(!marker_matches(&dir, "not-an-id"));
    // Never over an existing one.
    assert!(write_marker(&dir, "ws-aaaaaaaaaaaa").is_err());
    assert!(write_marker(&fx.dir("other"), "not-an-id").is_err());
    // A changed one.
    for text in [
        &b"ws-abcdefgh2345\n"[..],
        b" ws-abcdefgh2345",
        b"",
        b"not-an-id",
    ] {
        std::fs::write(dir.join(MARKER), text).unwrap();
        assert!(!marker_matches(&dir, id), "{text:?}");
        assert_eq!(marker_id(&dir), None, "{text:?}");
    }
    // A symlink to a good one.
    let good = fx.dir("good");
    write_marker(&good, id).unwrap();
    let linked = fx.dir("linked");
    symlink(good.join(MARKER), linked.join(MARKER)).unwrap();
    assert!(!marker_matches(&linked, id));
    // Never written through a symlink either.
    let dangling = fx.dir("dangling");
    symlink(fx.base.join("target"), dangling.join(MARKER)).unwrap();
    assert!(write_marker(&dangling, id).is_err());
    assert!(!fx.base.join("target").exists());
}

// --- the records ---

fn db() -> Connection {
    let db = Connection::open_in_memory().unwrap();
    prepare(&db).unwrap();
    // Twice: made if missing.
    prepare(&db).unwrap();
    db
}

/// An identity a remount or a restore gave.
fn renumbered(ino: u64, born: Option<u64>) -> DirId {
    DirId {
        dev: 4242,
        ino,
        born,
    }
}

/// A temp root `r`, a workspace store over a fresh database and its
/// repos.
struct Disk {
    fx: Fx,
    root: String,
    roots: Roots,
    repos: PathBuf,
    db: Connection,
}

impl Disk {
    fn new(dirs: &[&str]) -> Disk {
        let fx = Fx::new();
        let root = fx.root("r");
        for d in dirs {
            fx.dir(&format!("r/{d}"));
        }
        let roots = fx.roots(&["r"]);
        let repos = fx.base.join("state/repos");
        Disk {
            fx,
            root,
            roots,
            repos,
            db: db(),
        }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.fx.base.join("r").join(rel)
    }

    fn store(&self) -> WorkspaceStore<'_> {
        WorkspaceStore::new(&self.db, &self.repos)
    }

    fn at(&self, rel: &str) -> Resolved {
        self.roots.existing(&rp(&self.root, rel)).unwrap()
    }

    fn renumber(&mut self, rel: &str, id: DirId) {
        self.roots.checker.renumbered.insert(self.path(rel), id);
    }

    /// `rel` recorded as an existing workspace.
    fn record(&self, rel: &str) -> WorkspaceRow {
        self.store()
            .record_existing(&self.roots, &self.at(rel), Some(&format!("local:{rel}")), 1)
            .unwrap()
    }

    /// A created record of `rel` as it is now: a clone (`repo.git`, its
    /// worktree named as `rel`'s last component) or not.
    fn created(&self, id: &str, rel: &str, git: bool) -> WorkspaceRow {
        WorkspaceRow {
            id: id.to_string(),
            root: self.root.clone(),
            path: rel.to_string(),
            dir_id: self.at(rel).id(),
            kind: WorkspaceKind::Created,
            project: "local:x".to_string(),
            state: WorkspaceState::Ready,
            git_ref: git.then(|| RefName::Branch("main".to_string())),
            branch: None,
            repo: git.then(|| "example.com/a/repo".to_string()),
            clone: git.then(|| CloneName {
                bare: "repo.git".to_string(),
                worktree: rel.rsplit('/').next().unwrap().to_string(),
            }),
            created_by: Some("member:abc".to_string()),
            created_at: 10,
            last_used: 10,
            reason: None,
            agent_config: false,
            start: None,
        }
    }

    /// A created non-Git workspace at `rel`, its marker written.
    fn marked(&self, id: &str, rel: &str) -> WorkspaceRow {
        write_marker(&self.path(rel), id).unwrap();
        let row = self.created(id, rel, false);
        self.store()
            .insert_created(&self.roots, &row, usize::MAX)
            .unwrap();
        row
    }

    fn live(&self) -> Vec<String> {
        self.store()
            .list()
            .unwrap()
            .into_iter()
            .map(|r| r.id)
            .collect()
    }
}

#[test]
fn a_directory_is_recorded_once_whatever_spells_it() {
    let mut disk = Disk::new(&["proj", "alias"]);
    let row = disk.record("proj");
    assert!(is_workspace_id(&row.id));
    assert_eq!(
        row,
        WorkspaceRow {
            id: row.id.clone(),
            root: disk.root.clone(),
            path: "proj".to_string(),
            dir_id: id_of(&disk.path("proj")),
            kind: WorkspaceKind::Existing,
            project: "local:proj".to_string(),
            state: WorkspaceState::Ready,
            git_ref: None,
            branch: None,
            repo: None,
            clone: None,
            created_by: None,
            created_at: 1,
            last_used: 1,
            reason: None,
            agent_config: true,
            start: None,
        }
    );
    assert_eq!(disk.record("proj"), row);
    // Another spelling of the same directory (the identity seam): the
    // record as first spelled.
    disk.renumber("alias", row.dir_id);
    assert_eq!(disk.record("alias"), row);
    assert_eq!(disk.store().by_id(&row.id).unwrap(), Some(row.clone()));
    assert_eq!(disk.store().by_dir(row.dir_id).unwrap(), Some(row.clone()));
    assert_eq!(disk.store().by_id("ws-aaaaaaaaaaaa").unwrap(), None);
    // A root itself is never a workspace: refused, nothing recorded.
    assert!(matches!(
        disk.store()
            .record_existing(&disk.roots, &disk.at(""), Some("local:r"), 1),
        Err(StoreError::Root)
    ));
    assert_eq!(disk.store().by_dir(disk.at("").id()).unwrap(), None);
    assert_eq!(disk.store().created_count().unwrap(), 0);
}

#[test]
fn recording_inside_a_created_workspace_is_that_workspace() {
    let mut disk = Disk::new(&["a/ws/sub/x", "alias"]);
    let ws = disk.marked("ws-aaaaaaaaaaaa", "a/ws");
    for path in ["a/ws", "a/ws/sub", "a/ws/sub/x"] {
        assert_eq!(disk.record(path), ws, "{path}");
    }
    // Its directory under another name (the identity seam).
    disk.renumber("alias", ws.dir_id);
    assert_eq!(disk.record("alias"), ws);
    // Its marker gone: its identity still leads to it.
    std::fs::remove_file(disk.path("a/ws").join(MARKER)).unwrap();
    assert_eq!(disk.record("a/ws/sub"), ws);
    assert_eq!(disk.live(), vec![ws.id]);
}

#[test]
fn one_live_record_per_directory_and_per_clone() {
    let disk = Disk::new(&["a", "b"]);
    let a = disk.created("ws-aaaaaaaaaaaa", "a", false);
    disk.store()
        .insert_created(&disk.roots, &a, usize::MAX)
        .unwrap();
    // Another live record of the same directory.
    let mut again = disk.created("ws-bbbbbbbbbbbb", "a", false);
    assert!(
        disk.store()
            .insert_created(&disk.roots, &again, usize::MAX)
            .is_err()
    );
    // Deleted, the directory is free again.
    disk.store()
        .set_state(&a.id, WorkspaceState::Deleted, Some("expired"))
        .unwrap();
    assert_eq!(disk.store().by_dir(a.dir_id).unwrap(), None);
    let deleted = disk.store().by_id(&a.id).unwrap().unwrap();
    assert_eq!(deleted.state, WorkspaceState::Deleted);
    assert_eq!(deleted.reason.as_deref(), Some("expired"));
    disk.store()
        .insert_created(&disk.roots, &again, usize::MAX)
        .unwrap();
    // An id is never taken twice.
    again.dir_id = disk.at("b").id();
    assert!(
        disk.store()
            .insert_created(&disk.roots, &again, usize::MAX)
            .is_err()
    );
    // One live record per clone.
    let c1 = disk.created("ws-cccccccccccc", "a", true);
    let mut c2 = disk.created("ws-dddddddddddd", "b", true);
    c2.clone = c1.clone.clone();
    disk.store()
        .set_state(&again.id, WorkspaceState::Deleted, None)
        .unwrap();
    disk.store()
        .insert_created(&disk.roots, &c1, usize::MAX)
        .unwrap();
    assert!(
        disk.store()
            .insert_created(&disk.roots, &c2, usize::MAX)
            .is_err()
    );
    // An existing workspace has no repo, ref, clone or creator.
    let mut bad = disk.created("ws-eeeeeeeeeeee", "b", true);
    bad.kind = WorkspaceKind::Existing;
    assert!(
        disk.store()
            .insert_created(&disk.roots, &bad, usize::MAX)
            .is_err()
    );
}

#[test]
fn a_record_holding_a_reused_inode_gives_way_to_a_new_one() {
    let mut disk = Disk::new(&["old", "new"]);
    disk.renumber("old", renumbered(9, Some(100)));
    let old = disk.record("old");
    // Another directory with the same device and inode, another birth.
    disk.renumber("new", renumbered(9, Some(200)));
    let row = disk.created("ws-nnnnnnnnnnnn", "new", false);
    disk.store()
        .insert_created(&disk.roots, &row, usize::MAX)
        .unwrap();
    let old = disk.store().by_id(&old.id).unwrap().unwrap();
    assert_eq!(old.state, WorkspaceState::Deleted);
    assert_eq!(old.reason.as_deref(), Some(DIRECTORY_GONE));
}

#[test]
fn the_records_are_listed_and_counted_live() {
    let disk = Disk::new(&["a", "c", "d", "e"]);
    for (id, path) in [
        ("ws-cccccccccccc", "c"),
        ("ws-aaaaaaaaaaaa", "a"),
        ("ws-dddddddddddd", "d"),
    ] {
        disk.store()
            .insert_created(&disk.roots, &disk.created(id, path, false), usize::MAX)
            .unwrap();
    }
    let existing = disk.record("e");
    disk.store()
        .set_state("ws-dddddddddddd", WorkspaceState::Deleted, None)
        .unwrap();
    disk.store()
        .set_state(
            "ws-cccccccccccc",
            WorkspaceState::Failed,
            Some("clone failed"),
        )
        .unwrap();
    let mut ids = vec![
        "ws-aaaaaaaaaaaa".to_string(),
        "ws-cccccccccccc".to_string(),
        existing.id.clone(),
    ];
    ids.sort();
    assert_eq!(disk.live(), ids);
    // Created, being prepared or ready (neither a failed one nor a deleted
    // one counts toward `[workspaces] max`).
    assert_eq!(disk.store().created_count().unwrap(), 1);
    assert!(
        disk.store()
            .set_state("ws-zzzzzzzzzzzz", WorkspaceState::Ready, None)
            .is_err()
    );
}

#[test]
fn a_record_this_build_cannot_read_is_left_out() {
    let disk = Disk::new(&["a"]);
    let good = disk.created("ws-aaaaaaaaaaaa", "a", false);
    disk.store()
        .insert_created(&disk.roots, &good, usize::MAX)
        .unwrap();
    // Rows the schema takes but this build doesn't: an id, a path and a
    // project of no form.
    for (id, path, project, ino) in [
        ("ws-NOTANID0000", "b", "local:b", 2),
        ("ws-bbbbbbbbbbbb", "../b", "local:b", 3),
        ("ws-cccccccccccc", "c", "local:\nc", 4),
    ] {
        disk.db
            .execute(
                "INSERT INTO workspaces(id, root, path, dev, ino, kind, project, state,
                    created_at, last_used, agent_config)
                VALUES(?1, '~/Dev', ?2, 7, ?3, 'existing', ?4, 'ready', 1, 1, 1)",
                rusqlite::params![id, path, ino, project],
            )
            .unwrap();
    }
    assert_eq!(disk.store().list().unwrap(), vec![good]);
    // Looked up, it's none (and logged once), not an error for every
    // lookup that meets it.
    assert_eq!(disk.store().by_id("ws-bbbbbbbbbbbb").unwrap(), None);
    assert_eq!(
        disk.store()
            .by_dir(DirId {
                dev: 7,
                ino: 4,
                born: None
            })
            .unwrap(),
        None
    );
}

#[test]
fn a_records_last_use_only_moves_forward() {
    let disk = Disk::new(&["p"]);
    let row = disk.record("p");
    disk.store().touch(&row.id, 5_000).unwrap();
    assert_eq!(
        disk.store().by_id(&row.id).unwrap().unwrap().last_used,
        5_000
    );
    disk.store().touch(&row.id, 3_000).unwrap();
    assert_eq!(
        disk.store().by_id(&row.id).unwrap().unwrap().last_used,
        5_000
    );
    assert!(disk.store().touch("ws-zzzzzzzzzzzz", 1).is_err());
}

// --- records checked on disk ---

#[test]
fn a_record_is_current_while_its_path_leads_to_its_directory() {
    let disk = Disk::new(&["p"]);
    let row = disk.record("p");
    match disk.store().validated(&disk.roots, &row).unwrap() {
        Validity::Current { row: now, at } => {
            assert_eq!(now, row);
            assert_eq!(at.dir(), disk.path("p"));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_record_whose_directory_is_gone_under_its_root_is_deleted_at_its_use() {
    let mut disk = Disk::new(&["p", "q"]);
    let p = disk.record("p");
    let q = disk.record("q");
    std::fs::remove_dir(disk.path("p")).unwrap();
    assert_eq!(
        disk.store().validated(&disk.roots, &p).unwrap(),
        Validity::Gone
    );
    let p = disk.store().by_id(&p.id).unwrap().unwrap();
    assert_eq!(p.state, WorkspaceState::Deleted);
    assert_eq!(p.reason.as_deref(), Some(DIRECTORY_GONE));
    // Another directory at `q` now (removed and made again: same spelling,
    // another identity).
    disk.renumber("q", renumbered(77, None));
    assert_eq!(
        disk.store().validated(&disk.roots, &q).unwrap(),
        Validity::Gone
    );
    assert_eq!(disk.live(), Vec::<String>::new());
}

/// A refusal at the root or above it never deletes a record: the root may
/// be unmounted, renamed in `runtime.toml` or refused for a while.
#[test]
fn a_record_whose_root_is_refused_is_kept() {
    let mut disk = Disk::new(&["p", "q/x"]);
    let row = disk.record("p");
    let unusable = |disk: &Disk, roots: &Roots| match disk.store().validated(roots, &row).unwrap() {
        Validity::Unusable(refusal) => refusal,
        other => panic!("{other:?}"),
    };
    // A root no longer configured.
    let none = Roots::checked(&[], None, checker(&[])).unwrap();
    assert_eq!(unusable(&disk, &none), PathRefusal::UnknownRoot);
    // The root another user's, or above it writable by others.
    disk.roots.checker.foreign = [disk.fx.base.join("r")].into();
    assert_eq!(unusable(&disk, &disk.roots), PathRefusal::NotOwned);
    disk.roots.checker.foreign.clear();
    // A directory under the root another user's: refused, kept.
    disk.roots.checker.foreign = [disk.path("p")].into();
    assert_eq!(unusable(&disk, &disk.roots), PathRefusal::NotOwned);
    disk.roots.checker.foreign.clear();
    // The root gone (unmounted, moved away).
    std::fs::rename(disk.fx.base.join("r"), disk.fx.base.join("moved")).unwrap();
    assert_eq!(unusable(&disk, &disk.roots), PathRefusal::NotFound);
    // A symlink where the root was.
    symlink(disk.fx.base.join("moved"), disk.fx.base.join("r")).unwrap();
    assert_eq!(unusable(&disk, &disk.roots), PathRefusal::Symlink);
    assert_eq!(disk.live(), vec![row.id.clone()]);
    // Back: current.
    std::fs::remove_file(disk.fx.base.join("r")).unwrap();
    std::fs::rename(disk.fx.base.join("moved"), disk.fx.base.join("r")).unwrap();
    assert!(matches!(
        disk.store().validated(&disk.roots, &row).unwrap(),
        Validity::Current { .. }
    ));
}

/// Inode reuse: a new directory gets the identity a removed one's record
/// holds. The stale record is retired, never inherited.
#[test]
fn recording_after_an_inode_is_reused_retires_the_stale_record() {
    let mut disk = Disk::new(&["old", "new", "x", "y"]);
    let old = disk.record("old");
    std::fs::remove_dir(disk.path("old")).unwrap();
    disk.renumber("new", old.dir_id);
    let row = disk.record("new");
    assert_ne!(row.id, old.id);
    assert_eq!(
        (row.path.as_str(), row.project.as_str()),
        ("new", "local:new")
    );
    let old = disk.store().by_id(&old.id).unwrap().unwrap();
    assert_eq!(old.state, WorkspaceState::Deleted);
    assert_eq!(old.reason.as_deref(), Some(DIRECTORY_GONE));
    // The same device and inode with another birth time: retired at once,
    // its own path not even looked at.
    disk.renumber("x", renumbered(5, Some(100)));
    let x = disk.record("x");
    disk.renumber("y", renumbered(5, Some(200)));
    let y = disk.record("y");
    assert_ne!(x.id, y.id);
    assert_eq!(
        disk.store().by_id(&x.id).unwrap().unwrap().state,
        WorkspaceState::Deleted
    );
}

/// A remount renumbers the device (Linux): the inode and birth time say
/// it's the same directory.
#[cfg(target_os = "linux")]
#[test]
fn an_existing_record_follows_a_remount() {
    let mut disk = Disk::new(&["p", "q"]);
    disk.renumber(
        "p",
        DirId {
            dev: 1,
            ino: 9,
            born: Some(5),
        },
    );
    let p = disk.record("p");
    let remounted = DirId {
        dev: 2,
        ino: 9,
        born: Some(5),
    };
    disk.renumber("p", remounted);
    match disk.store().validated(&disk.roots, &p).unwrap() {
        Validity::Current { row, .. } => {
            assert_eq!(row.id, p.id);
            assert_eq!(row.dir_id, remounted);
        }
        other => panic!("{other:?}"),
    }
    // No birth time to compare: not provably the same.
    disk.renumber(
        "q",
        DirId {
            dev: 1,
            ino: 10,
            born: None,
        },
    );
    let q = disk.record("q");
    disk.renumber(
        "q",
        DirId {
            dev: 2,
            ino: 10,
            born: None,
        },
    );
    assert_eq!(
        disk.store().validated(&disk.roots, &q).unwrap(),
        Validity::Gone
    );
}

/// A record that decides which workspace a directory is, but can't be
/// checked now: nothing recorded, `Busy`.
#[test]
fn recording_waits_for_a_record_it_cannot_check() {
    let mut disk = Disk::new(&["p", "a/ws/sub", "alias", "other"]);
    // No birth times: nothing proves `alias` and `other` are those
    // directories but their device and inode.
    disk.renumber("p", renumbered(31, None));
    let p = disk.record("p");
    disk.renumber("a/ws", renumbered(32, None));
    let ws = disk.marked("ws-aaaaaaaaaaaa", "a/ws");
    // `alias` and `other` are those directories under other names (the
    // identity seam), while their own paths are refused for now.
    disk.renumber("alias", p.dir_id);
    disk.renumber("other", ws.dir_id);
    disk.roots.checker.foreign = [disk.path("p"), disk.path("a")].into();
    let at = |path: &str| disk.roots.existing(&rp(&disk.root, path)).unwrap();
    assert!(matches!(
        disk.store()
            .record_existing(&disk.roots, &at("alias"), Some("local:p"), 2),
        Err(StoreError::Busy)
    ));
    assert!(matches!(
        disk.store()
            .record_existing(&disk.roots, &at("other"), Some("local:ws"), 2),
        Err(StoreError::Busy)
    ));
    assert!(matches!(
        disk.store().enclosing(&disk.roots, &at("other")),
        Err(StoreError::Busy)
    ));
    let mut live = vec![p.id, ws.id];
    live.sort();
    assert_eq!(disk.live(), live);
}

/// The owner spells a root another way in `runtime.toml` (`~/Dev` as
/// `/home/u/Dev`): its records move to the new spelling, never stuck on
/// the old one.
#[test]
fn a_record_follows_its_root_respelled() {
    let disk = Disk::new(&["p", "q", "a/ws/sub"]);
    let p = disk.record("p");
    let q = disk.record("q");
    let ws = disk.marked("ws-aaaaaaaaaaaa", "a/ws");
    let respelled = format!("{}/", disk.root);
    let roots = Roots::checked(std::slice::from_ref(&respelled), None, checker(&[])).unwrap();
    let at = |path: &str| roots.existing(&rp(&respelled, path)).unwrap();
    // Checked alone: its path under a configured root leads to it.
    match disk.store().validated(&roots, &p).unwrap() {
        Validity::Current { row, at } => {
            assert_eq!(
                (row.id.as_str(), row.root.as_str()),
                (p.id.as_str(), respelled.as_str())
            );
            assert_eq!(at.root(), respelled);
        }
        other => panic!("{other:?}"),
    }
    // Recorded again under the new spelling: the same record.
    let row = disk
        .store()
        .record_existing(&roots, &at("q"), Some("local:q"), 2)
        .unwrap();
    assert_eq!(
        (row.id.as_str(), row.root.as_str()),
        (q.id.as_str(), respelled.as_str())
    );
    // A created workspace, through its content.
    let row = disk
        .store()
        .record_existing(&roots, &at("a/ws/sub"), Some("local:sub"), 2)
        .unwrap();
    assert_eq!(
        (row.id.as_str(), row.root.as_str()),
        (ws.id.as_str(), respelled.as_str())
    );
    // No configured root reaches it: kept as it is.
    let none = Roots::checked(&[], None, checker(&[])).unwrap();
    let row = disk.store().by_id(&p.id).unwrap().unwrap();
    assert_eq!(
        disk.store().validated(&none, &row).unwrap(),
        Validity::Unusable(PathRefusal::UnknownRoot)
    );
    assert_eq!(disk.live().len(), 3);
}

/// A root replaced by another (the identity seam: `r2/q` is `r/p`): the
/// record of a directory the caller has just resolved under the new root
/// moves there, its path as the new root names it.
#[test]
fn a_record_follows_its_directory_to_another_root() {
    let fx = Fx::new();
    let r = fx.root("r");
    fx.dir("r/p");
    let r2 = fx.root("r2");
    fx.dir("r2/q");
    let old = fx.roots(&["r"]);
    let db = db();
    let repos = fx.base.join("state/repos");
    let store = WorkspaceStore::new(&db, &repos);
    let p = store
        .record_existing(
            &old,
            &old.existing(&rp(&r, "p")).unwrap(),
            Some("local:p"),
            1,
        )
        .unwrap();
    let mut c = checker(&[]);
    c.renumbered.insert(fx.base.join("r2/q"), p.dir_id);
    let new = Roots::checked(std::slice::from_ref(&r2), None, c).unwrap();
    // Alone, its path under the new root leads nowhere: kept.
    assert_eq!(
        store.validated(&new, &p).unwrap(),
        Validity::Unusable(PathRefusal::UnknownRoot)
    );
    // Resolved there by the caller: it moves.
    let row = store
        .record_existing(
            &new,
            &new.existing(&rp(&r2, "q")).unwrap(),
            Some("local:q"),
            2,
        )
        .unwrap();
    assert_eq!(
        (row.id.as_str(), row.root.as_str(), row.path.as_str()),
        (p.id.as_str(), r2.as_str(), "q")
    );
    assert_eq!(store.list().unwrap().len(), 1);
}

/// A remount or a restore renumbers a created workspace: its content
/// leads to its record first, so it is never recorded as an existing one.
#[test]
fn a_renumbered_created_workspace_is_found_by_its_content() {
    let mut disk = Disk::new(&["marked/sub", "plain", "theirs", "stale"]);
    let clone_dir = disk.path("clone");
    atem_clone(&disk.fx, &disk.repos, "repo", &clone_dir);
    let clone = disk.created("ws-cccccccccccc", "clone", true);
    disk.store()
        .insert_created(&disk.roots, &clone, usize::MAX)
        .unwrap();
    let marked = disk.marked("ws-mmmmmmmmmmmm", "marked");
    let plain = disk.created("ws-pppppppppppp", "plain", false);
    disk.store()
        .insert_created(&disk.roots, &plain, usize::MAX)
        .unwrap();
    let theirs = disk.created("ws-tttttttttttt", "theirs", false);
    disk.store()
        .insert_created(&disk.roots, &theirs, usize::MAX)
        .unwrap();
    write_marker(&disk.path("theirs"), "ws-zzzzzzzzzzzz").unwrap();
    // A stale record holding the clone's new device and inode with another
    // birth time.
    disk.renumber("stale", renumbered(1, Some(9)));
    let stale = disk.record("stale");
    std::fs::remove_dir(disk.path("stale")).unwrap();

    disk.renumber("clone", renumbered(1, Some(10)));
    disk.renumber("marked", renumbered(2, None));
    disk.renumber("plain", renumbered(3, None));
    disk.renumber("theirs", renumbered(4, None));

    // Recorded at their directories: the created records, renumbered.
    let row = disk.record("clone");
    assert_eq!(
        (row.id.as_str(), row.dir_id),
        (clone.id.as_str(), renumbered(1, Some(10)))
    );
    let row = disk.record("marked/sub");
    assert_eq!(
        (row.id.as_str(), row.dir_id),
        (marked.id.as_str(), renumbered(2, None))
    );
    assert_eq!(
        disk.store().by_id(&stale.id).unwrap().unwrap().state,
        WorkspaceState::Deleted
    );
    // No marker, or another workspace's: not proven, gone.
    for row in [&plain, &theirs] {
        assert_eq!(
            disk.store().validated(&disk.roots, row).unwrap(),
            Validity::Gone,
            "{}",
            row.id
        );
    }
    assert_eq!(disk.live(), vec![clone.id, marked.id]);
}

/// A clone's content proves only the record of that clone: another
/// worktree of the same bare clone isn't it.
#[test]
fn a_clone_proves_only_its_own_record() {
    let mut disk = Disk::new(&[]);
    let a = disk.path("a");
    let b = disk.path("b");
    atem_clone(&disk.fx, &disk.repos, "repo", &a);
    atem_clone(&disk.fx, &disk.repos, "repo", &b);
    let row = disk.created("ws-aaaaaaaaaaaa", "a", true);
    disk.store()
        .insert_created(&disk.roots, &row, usize::MAX)
        .unwrap();
    // `a` replaced by `b` (another worktree of the same clone).
    std::fs::remove_file(a.join(".git")).unwrap();
    std::fs::copy(b.join(".git"), a.join(".git")).unwrap();
    disk.renumber("a", renumbered(1, None));
    assert_eq!(
        disk.store().validated(&disk.roots, &row).unwrap(),
        Validity::Gone
    );
}

/// A created workspace moved (renamed) keeps its record: its content leads
/// to it, and the record follows it.
#[test]
fn a_moved_created_workspace_keeps_its_record() {
    let disk = Disk::new(&["ws"]);
    let ws = disk.marked("ws-aaaaaaaaaaaa", "ws");
    std::fs::rename(disk.path("ws"), disk.path("moved")).unwrap();
    let row = disk.record("moved");
    assert_eq!(row.id, ws.id);
    assert_eq!(row.path, "moved");
    assert_eq!(row.dir_id, id_of(&disk.path("moved")));
    assert!(matches!(
        disk.store().validated(&disk.roots, &row).unwrap(),
        Validity::Current { .. }
    ));
}

/// A copy of a created workspace (its marker too) while the original is
/// still in its place isn't it.
#[test]
fn a_copy_of_a_created_workspace_is_not_it() {
    let disk = Disk::new(&["ws", "copy"]);
    let ws = disk.marked("ws-aaaaaaaaaaaa", "ws");
    std::fs::copy(disk.path("ws").join(MARKER), disk.path("copy").join(MARKER)).unwrap();
    let copy = disk.record("copy");
    assert_ne!(copy.id, ws.id);
    assert_eq!(copy.kind, WorkspaceKind::Existing);
    assert_eq!(disk.store().by_id(&ws.id).unwrap(), Some(ws));
}

#[test]
fn a_created_workspace_encloses_its_whole_tree_outermost_first() {
    let disk = Disk::new(&["a/ws/inner/x", "b"]);
    let ws = disk.marked("ws-aaaaaaaaaaaa", "a/ws");
    let inner = disk.marked("ws-iiiiiiiiiiii", "a/ws/inner");
    let enclosing = |path: &str| {
        disk.store()
            .enclosing(&disk.roots, &disk.at(path))
            .unwrap()
            .map(|r| r.id)
    };
    assert_eq!(enclosing("a/ws/inner/x"), Some(ws.id.clone()));
    assert_eq!(enclosing("a/ws"), Some(ws.id.clone()));
    assert_eq!(enclosing("a"), None);
    assert_eq!(enclosing("b"), None);
    // The outer one's marker gone: content first (the inner one's), then
    // identity (the outer one's own directory still).
    std::fs::remove_file(disk.path("a/ws").join(MARKER)).unwrap();
    assert_eq!(enclosing("a/ws/inner/x"), Some(inner.id));
    assert_eq!(enclosing("a/ws"), Some(ws.id.clone()));
    disk.store()
        .set_state(&ws.id, WorkspaceState::Deleted, None)
        .unwrap();
    assert_eq!(enclosing("a/ws"), None);
}

#[test]
fn the_workspace_db_is_a_private_file_of_its_own() {
    let fx = Fx::new();
    let root = fx.root("r");
    fx.dir("r/p");
    let roots = fx.roots(&["r"]);
    let at = roots.existing(&rp(&root, "p")).unwrap();
    let state = fx.dir("state");
    let wdb = WorkspaceDb::open(&state).unwrap();
    let row = wdb
        .store()
        .record_existing(&roots, &at, Some("local:p"), 1)
        .unwrap();
    drop(wdb);
    let meta = std::fs::symlink_metadata(state.join(DB_FILE)).unwrap();
    assert_eq!(meta.mode() & 0o777, 0o600);
    assert_eq!(repos_dir(&state), state.join(REPOS_DIR));
    assert_eq!(REPOS_DIR, "repos");
    // Kept across an open, and by a second connection.
    let wdb = WorkspaceDb::open(&state).unwrap();
    let other = WorkspaceDb::open(&state).unwrap();
    assert_eq!(wdb.store().by_id(&row.id).unwrap(), Some(row.clone()));
    assert_eq!(
        other
            .store()
            .record_existing(&roots, &at, Some("local:p"), 2)
            .unwrap(),
        row
    );

    // The host-work store has no workspaces, and retiring it (a new host
    // identity) leaves this file alone.
    let store = crate::runtime::host_work::Store::open(&state).unwrap();
    let has_table: bool = store
        .db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='workspaces')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(!has_table);
    store.retire(7).unwrap();
    drop((wdb, other));
    let wdb = WorkspaceDb::open(&state).unwrap();
    assert_eq!(wdb.store().by_id(&row.id).unwrap(), Some(row));
}

#[test]
fn the_workspace_db_is_never_opened_through_a_symlink() {
    let fx = Fx::new();
    let state = fx.dir("state");
    fx.file("elsewhere.sqlite");
    symlink(fx.base.join("elsewhere.sqlite"), state.join(DB_FILE)).unwrap();
    assert!(WorkspaceDb::open(&state).is_err());
}

// --- round 4 ---

/// A created record found by identity with another birth time (its
/// directory restored elsewhere, its inode reused): its content decides
/// where it is now, and it is re-stamped there, never retired for it.
#[test]
fn a_created_record_on_a_reused_inode_follows_its_content() {
    let mut disk = Disk::new(&["c", "n", "m"]);
    disk.renumber("c", renumbered(1, Some(1)));
    let c = disk.marked("ws-cccccccccccc", "c");
    // Restored: `c` is (5, born 5) now; (1) is `n`'s, born 9.
    disk.renumber("c", renumbered(5, Some(5)));
    disk.renumber("n", renumbered(1, Some(9)));
    let n = disk.record("n");
    assert_ne!(n.id, c.id);
    let now = disk.store().by_id(&c.id).unwrap().unwrap();
    assert_eq!(
        (now.state, now.dir_id),
        (WorkspaceState::Ready, renumbered(5, Some(5)))
    );
    // A created record inserted on its stored device and inode.
    disk.renumber("c", renumbered(6, Some(6)));
    disk.renumber("m", renumbered(5, Some(7)));
    let m = disk.created("ws-mmmmmmmmmmmm", "m", false);
    disk.store()
        .insert_created(&disk.roots, &m, usize::MAX)
        .unwrap();
    let now = disk.store().by_id(&c.id).unwrap().unwrap();
    assert_eq!(
        (now.state, now.dir_id),
        (WorkspaceState::Ready, renumbered(6, Some(6)))
    );
    assert_eq!(disk.store().created_count().unwrap(), 2);
}

/// A re-stamp onto an identity another created record holds with another
/// birth time moves that one off by its own content first.
#[test]
fn a_restamp_moves_a_created_holder_off_by_its_content() {
    let mut disk = Disk::new(&["a", "b"]);
    disk.renumber("a", renumbered(1, Some(1)));
    let a = disk.marked("ws-aaaaaaaaaaaa", "a");
    disk.renumber("b", renumbered(2, Some(2)));
    let b = disk.marked("ws-bbbbbbbbbbbb", "b");
    // Both restored: `a` has `b`'s device and inode (another birth).
    disk.renumber("a", renumbered(2, Some(3)));
    disk.renumber("b", renumbered(7, Some(7)));
    match disk.store().validated(&disk.roots, &a).unwrap() {
        Validity::Current { row, .. } => assert_eq!(row.dir_id, renumbered(2, Some(3))),
        other => panic!("{other:?}"),
    }
    let b = disk.store().by_id(&b.id).unwrap().unwrap();
    assert_eq!(
        (b.state, b.dir_id),
        (WorkspaceState::Ready, renumbered(7, Some(7)))
    );
}

/// Content alone moves a record only onto its very directory: a copy
/// restored elsewhere isn't it.
#[test]
fn content_moves_a_record_only_onto_its_own_directory() {
    let disk = Disk::new(&["ws", "copy"]);
    let ws = disk.marked("ws-aaaaaaaaaaaa", "ws");
    std::fs::copy(disk.path("ws").join(MARKER), disk.path("copy").join(MARKER)).unwrap();
    std::fs::remove_file(disk.path("ws").join(MARKER)).unwrap();
    std::fs::remove_dir(disk.path("ws")).unwrap();
    let copy = disk.record("copy");
    assert_ne!(copy.id, ws.id);
    assert_eq!(copy.kind, WorkspaceKind::Existing);
    assert_eq!(disk.store().by_id(&ws.id).unwrap().unwrap().path, "ws");
}

/// A created record never moves onto a root itself (deleting the
/// workspace would take the root): its own directory configured as a
/// root (its old root no longer is), the root is no workspace to record
/// (refused, review M5), and the record stays where it was.
#[test]
fn a_created_record_never_moves_onto_a_root() {
    let disk = Disk::new(&["a/ws"]);
    let ws = disk.marked("ws-aaaaaaaaaaaa", "a/ws");
    let new_root = disk.path("a/ws").to_str().unwrap().to_string();
    let roots = Roots::checked(std::slice::from_ref(&new_root), None, checker(&[])).unwrap();
    let at = roots.existing(&rp(&new_root, "")).unwrap();
    assert!(matches!(
        disk.store()
            .record_existing(&roots, &at, Some("local:ws"), 2),
        Err(StoreError::Root)
    ));
    assert_eq!(disk.store().by_id(&ws.id).unwrap(), Some(ws.clone()));
    // Launchable under it from now on.
    disk.fx.dir("r/a/ws/sub");
    let at = roots.existing(&rp(&new_root, "sub")).unwrap();
    let sub = disk
        .store()
        .record_existing(&roots, &at, Some("local:sub"), 3)
        .unwrap();
    assert_eq!(sub.kind, WorkspaceKind::Existing);
}

/// Nor onto a directory holding another live created record: the record
/// whose own path is gone is retired, and its directory is recorded as an
/// existing workspace.
#[test]
fn a_created_record_never_moves_onto_a_directory_holding_another() {
    let disk = Disk::new(&["moved/b"]);
    // `a`'s directory is `moved` (its identity and marker), its record
    // still at `p`; `b`, created, inside it.
    write_marker(&disk.path("moved"), "ws-aaaaaaaaaaaa").unwrap();
    let mut a = disk.created("ws-aaaaaaaaaaaa", "moved", false);
    a.path = "p".into();
    disk.store()
        .insert_created(&disk.roots, &a, usize::MAX)
        .unwrap();
    let b = disk.marked("ws-bbbbbbbbbbbb", "moved/b");
    assert_eq!(
        disk.store()
            .enclosing(&disk.roots, &disk.at("moved"))
            .unwrap(),
        None
    );
    let now = disk.store().by_id(&a.id).unwrap().unwrap();
    assert_eq!(
        (now.state, now.path.as_str()),
        (WorkspaceState::Deleted, "p")
    );
    let moved = disk.record("moved");
    assert_eq!(
        (moved.kind, moved.path.as_str()),
        (WorkspaceKind::Existing, "moved")
    );
    assert_eq!(disk.store().by_id(&b.id).unwrap(), Some(b.clone()));
    assert_eq!(disk.record("moved/b"), b);
}

/// The record content leads to can't be checked now: the lookup waits.
/// Ruling R9 (Stage 1 carry): content found in a directory proven not the
/// record's (another device and inode) while the record's own path can't
/// be checked never waits: the directory isn't that record's (a copy), and
/// is recorded as itself; the record stays as it is. Only one of the
/// record's own identity, with no birth time to compare, waits.
#[test]
fn content_found_in_another_directory_never_waits() {
    let mut disk = Disk::new(&["a/ws", "b", "c"]);
    let ws = disk.marked("ws-aaaaaaaaaaaa", "a/ws");
    std::fs::copy(disk.path("a/ws").join(MARKER), disk.path("b").join(MARKER)).unwrap();
    disk.roots.checker.foreign = [disk.path("a")].into();
    let b = disk
        .store()
        .record_existing(&disk.roots, &disk.at("b"), Some("local:b"), 2)
        .unwrap();
    assert_ne!(b.id, ws.id);
    assert_eq!(b.kind, WorkspaceKind::Existing);
    assert_eq!(disk.store().by_id(&ws.id).unwrap(), Some(ws.clone()));
    // Its own identity (no birth time to tell): it waits.
    std::fs::copy(disk.path("a/ws").join(MARKER), disk.path("c").join(MARKER)).unwrap();
    disk.renumber(
        "c",
        DirId {
            born: None,
            ..ws.dir_id
        },
    );
    if ws.dir_id.born.is_none() {
        assert!(matches!(
            disk.store()
                .record_existing(&disk.roots, &disk.at("c"), Some("local:c"), 2),
            Err(StoreError::Busy)
        ));
    }
}

/// A record whose own path is refused under its root, while its birth
/// time proves the caller's directory is its own (Linux), follows it there
/// by identity; without a birth time it can't be told, and waits.
#[cfg(target_os = "linux")]
#[test]
fn a_record_refused_under_its_root_follows_its_proven_directory() {
    let mut disk = Disk::new(&["p", "q", "x", "y"]);
    disk.renumber(
        "p",
        DirId {
            dev: 1,
            ino: 9,
            born: Some(5),
        },
    );
    let p = disk.record("p");
    disk.renumber("q", p.dir_id);
    disk.roots.checker.foreign = [disk.path("p")].into();
    let row = disk.record("q");
    assert_eq!((row.id.as_str(), row.path.as_str()), (p.id.as_str(), "q"));
    disk.renumber(
        "x",
        DirId {
            dev: 1,
            ino: 10,
            born: None,
        },
    );
    let x = disk.record("x");
    disk.renumber("y", x.dir_id);
    disk.roots.checker.foreign.insert(disk.path("x"));
    assert!(matches!(
        disk.store()
            .record_existing(&disk.roots, &disk.at("y"), Some("local:y"), 2),
        Err(StoreError::Busy)
    ));
}

/// A record this build can't read, holding the identity of a directory
/// on the way down, blocks no launch under it.
#[test]
fn an_unreadable_record_on_the_way_down_blocks_nothing() {
    let disk = Disk::new(&["a/b"]);
    let a = disk.at("a").id();
    disk.db
        .execute(
            "INSERT INTO workspaces(id, root, path, dev, ino, kind, project, state,
                created_at, last_used, agent_config)
            VALUES('ws-BAD', ?1, 'a', ?2, ?3, 'created', 'local:a', 'ready', 1, 1, 1)",
            rusqlite::params![disk.root, a.dev as i64, a.ino as i64],
        )
        .unwrap();
    let row = disk.record("a/b");
    assert_eq!(row.path, "a/b");
}

// --- round 5: a record never keeps an identity that isn't its own ---

/// Two created records whose directories swapped inodes (a restore): each
/// is re-stamped at its own directory, both live, whichever is checked
/// first and however.
#[test]
fn created_records_that_swapped_inodes_each_follow_their_own() {
    let mut disk = Disk::new(&["a", "b", "c", "d"]);
    let mut swapped = |x: &str, y: &str, ids: [&str; 2], inos: [u64; 2]| {
        disk.renumber(x, renumbered(inos[0], Some(inos[0])));
        let x_row = disk.marked(ids[0], x);
        disk.renumber(y, renumbered(inos[1], Some(inos[1])));
        let y_row = disk.marked(ids[1], y);
        // Restored: each has the other's device and inode, new births.
        disk.renumber(x, renumbered(inos[1], Some(inos[1] + 100)));
        disk.renumber(y, renumbered(inos[0], Some(inos[0] + 100)));
        (x_row, y_row)
    };
    let (a, b) = swapped("a", "b", ["ws-aaaaaaaaaaaa", "ws-bbbbbbbbbbbb"], [1, 2]);
    let (c, d) = swapped("c", "d", ["ws-cccccccccccc", "ws-dddddddddddd"], [3, 4]);
    let now = |disk: &Disk, id: &str| {
        let row = disk.store().by_id(id).unwrap().unwrap();
        (row.state, row.dir_id)
    };
    let ready = |ino: u64| (WorkspaceState::Ready, renumbered(ino, Some(ino + 100)));

    // Checked by its record (a launch by id).
    match disk.store().validated(&disk.roots, &a).unwrap() {
        Validity::Current { row, .. } => {
            assert_eq!(
                (row.id.as_str(), row.state),
                (a.id.as_str(), WorkspaceState::Ready)
            );
            assert_eq!(row.dir_id, renumbered(2, Some(102)));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(now(&disk, &b.id), ready(1));
    assert!(matches!(
        disk.store().validated(&disk.roots, &b).unwrap(),
        Validity::Current { .. }
    ));
    // Found by its path (a launch by path).
    assert_eq!(disk.record("d").id, d.id);
    assert_eq!(now(&disk, &d.id), ready(3));
    assert_eq!(now(&disk, &c.id), ready(4));
    assert_eq!(disk.record("c").id, c.id);
    assert_eq!(disk.live(), vec![a.id, b.id, c.id, d.id]);
}

/// A chain of reused inodes (each directory restored onto the next one's):
/// every record re-stamped at its own directory; one whose directory is
/// gone, at the chain's end, retired.
#[test]
fn a_chain_of_reused_inodes_is_followed_to_its_end() {
    let mut disk = Disk::new(&["a", "b", "c", "x", "y"]);
    let ids = ["ws-aaaaaaaaaaaa", "ws-bbbbbbbbbbbb", "ws-cccccccccccc"];
    for (rel, (id, ino)) in ["a", "b", "c"].into_iter().zip(ids.into_iter().zip(1..)) {
        disk.renumber(rel, renumbered(ino, Some(ino)));
        disk.marked(id, rel);
    }
    // `a` on `b`'s inode, `b` on `c`'s, `c` on `a`'s.
    disk.renumber("a", renumbered(2, Some(12)));
    disk.renumber("b", renumbered(3, Some(13)));
    disk.renumber("c", renumbered(1, Some(11)));
    assert_eq!(disk.record("a").id, ids[0]);
    for (id, ino) in ids.into_iter().zip([2, 3, 1]) {
        let row = disk.store().by_id(id).unwrap().unwrap();
        assert_eq!(
            (row.state, row.dir_id),
            (WorkspaceState::Ready, renumbered(ino, Some(ino + 10))),
            "{id}"
        );
    }

    // `x` on `y`'s inode, `y`'s directory gone.
    disk.renumber("x", renumbered(4, Some(4)));
    let x = disk.marked("ws-xxxxxxxxxxxx", "x");
    disk.renumber("y", renumbered(5, Some(5)));
    let y = disk.marked("ws-yyyyyyyyyyyy", "y");
    std::fs::remove_file(disk.path("y").join(MARKER)).unwrap();
    std::fs::remove_dir(disk.path("y")).unwrap();
    disk.renumber("x", renumbered(5, Some(15)));
    match disk.store().validated(&disk.roots, &x).unwrap() {
        Validity::Current { row, .. } => assert_eq!(row.dir_id, renumbered(5, Some(15))),
        other => panic!("{other:?}"),
    }
    let y = disk.store().by_id(&y.id).unwrap().unwrap();
    assert_eq!(
        (y.state, y.reason.as_deref()),
        (WorkspaceState::Deleted, Some(DIRECTORY_GONE))
    );
}

/// A record deleted meanwhile (the caller's copy read before) is never
/// handed back as current, even where its content would re-stamp it.
#[test]
fn a_record_deleted_meanwhile_is_never_current() {
    let mut disk = Disk::new(&["a"]);
    let a = disk.marked("ws-aaaaaaaaaaaa", "a");
    disk.store()
        .set_state(&a.id, WorkspaceState::Deleted, Some("expired"))
        .unwrap();
    disk.renumber("a", renumbered(1, Some(1)));
    assert_eq!(
        disk.store().validated(&disk.roots, &a).unwrap(),
        Validity::Gone
    );
    let now = disk.store().by_id(&a.id).unwrap().unwrap();
    assert_eq!(
        (now.state, now.reason.as_deref(), now.dir_id),
        (WorkspaceState::Deleted, Some("expired"), a.dir_id)
    );
}

/// Records under a root no longer configured, holding the device and
/// inode another directory has now (another birth time): theirs can't be
/// that directory, so they give them up (retired: their own paths can't be
/// checked) rather than keep it waiting; through a lookup, a creation and
/// another record's re-stamp alike.
#[test]
fn a_holder_under_an_unconfigured_root_gives_up_a_reused_identity() {
    let mut disk = Disk::new(&["old1", "old2", "old3"]);
    let old = ["ws-aaaaaaaaaaaa", "ws-bbbbbbbbbbbb", "ws-cccccccccccc"];
    for (rel, (id, ino)) in ["old1", "old2", "old3"]
        .into_iter()
        .zip(old.into_iter().zip(1..))
    {
        disk.renumber(rel, renumbered(ino, Some(ino)));
        disk.marked(id, rel);
    }
    // `r` dropped from the configuration; `r2`'s directories reuse its
    // records' inodes (another birth time).
    let r2 = disk.fx.root("r2");
    for d in ["n", "m", "c"] {
        disk.fx.dir(&format!("r2/{d}"));
    }
    let mut c = checker(&[]);
    for (d, ino) in [("n", 1), ("m", 2), ("c", 20)] {
        c.renumbered.insert(
            disk.fx.base.join("r2").join(d),
            renumbered(ino, Some(ino + 10)),
        );
    }
    let mut roots = Roots::checked(std::slice::from_ref(&r2), None, c).unwrap();
    let at = |roots: &Roots, path: &str| roots.existing(&rp(&r2, path)).unwrap();
    let in_r2 = |id: &str, path: &str, dir_id: DirId| WorkspaceRow {
        root: r2.clone(),
        path: path.to_string(),
        dir_id,
        ..disk.created(id, "old1", false)
    };

    // A lookup.
    let n = disk
        .store()
        .record_existing(&roots, &at(&roots, "n"), Some("local:n"), 2)
        .unwrap();
    assert_eq!((n.kind, n.path.as_str()), (WorkspaceKind::Existing, "n"));
    // A creation.
    let m = in_r2("ws-mmmmmmmmmmmm", "m", renumbered(2, Some(12)));
    disk.store().insert_created(&roots, &m, usize::MAX).unwrap();
    // A created record re-stamped by its content onto `old3`'s inode.
    write_marker(&disk.fx.base.join("r2/c"), "ws-ffffffffffff").unwrap();
    let f = in_r2("ws-ffffffffffff", "c", renumbered(20, Some(30)));
    disk.store().insert_created(&roots, &f, usize::MAX).unwrap();
    roots
        .checker
        .renumbered
        .insert(disk.fx.base.join("r2/c"), renumbered(3, Some(13)));
    match disk.store().validated(&roots, &f).unwrap() {
        Validity::Current { row, .. } => assert_eq!(row.dir_id, renumbered(3, Some(13))),
        other => panic!("{other:?}"),
    }
    for id in old {
        let row = disk.store().by_id(id).unwrap().unwrap();
        assert_eq!(
            (row.state, row.reason.as_deref()),
            (WorkspaceState::Deleted, Some(DIRECTORY_GONE)),
            "{id}"
        );
    }
    let mut live = vec![n.id, m.id, f.id];
    live.sort();
    assert_eq!(disk.live(), live);
}

/// An existing record holding a reused device and inode follows its own
/// directory renumbered by a remount (`validated`'s rule: the same inode
/// and birth time, another device) rather than being retired (Linux).
#[cfg(target_os = "linux")]
#[test]
fn a_displaced_existing_record_follows_a_remount() {
    let mut disk = Disk::new(&["e", "f"]);
    let before = DirId {
        dev: 1,
        ino: 9,
        born: Some(5),
    };
    disk.renumber("e", before);
    let e = disk.record("e");
    let after = DirId { dev: 2, ..before };
    disk.renumber("e", after);
    disk.renumber(
        "f",
        DirId {
            born: Some(8),
            ..before
        },
    );
    let f = disk.record("f");
    assert_ne!(f.id, e.id);
    let e = disk.store().by_id(&e.id).unwrap().unwrap();
    assert_eq!((e.state, e.dir_id), (WorkspaceState::Ready, after));
}

/// A created workspace moved while its old path is refused under its root
/// (its old parent another user's now): its birth time proves the new
/// place is its directory (Linux), so its record follows it there, by its
/// content or by identity alone.
#[cfg(target_os = "linux")]
#[test]
fn a_created_record_follows_its_proven_directory_from_a_refused_path() {
    let mut disk = Disk::new(&["x/ws", "x/plain", "y"]);
    let moved = |disk: &mut Disk, from: &str, to: &str, id: DirId| {
        std::fs::rename(disk.path(from), disk.path(to)).unwrap();
        disk.renumber(to, id);
    };
    let ws_id = DirId {
        dev: 1,
        ino: 9,
        born: Some(5),
    };
    disk.renumber("x/ws", ws_id);
    let ws = disk.marked("ws-aaaaaaaaaaaa", "x/ws");
    let plain_id = DirId {
        ino: 10,
        born: Some(6),
        ..ws_id
    };
    disk.renumber("x/plain", plain_id);
    let plain = disk.created("ws-pppppppppppp", "x/plain", false);
    disk.store()
        .insert_created(&disk.roots, &plain, usize::MAX)
        .unwrap();
    moved(&mut disk, "x/ws", "y/ws", ws_id);
    moved(&mut disk, "x/plain", "y/plain", plain_id);
    disk.roots.checker.foreign = [disk.path("x")].into();
    // Its marker with it: by content.
    let row = disk.record("y/ws");
    assert_eq!(
        (row.id.as_str(), row.path.as_str(), row.dir_id),
        (ws.id.as_str(), "y/ws", ws_id)
    );
    // No marker: by identity.
    let row = disk.record("y/plain");
    assert_eq!(
        (row.id.as_str(), row.path.as_str(), row.dir_id),
        (plain.id.as_str(), "y/plain", plain_id)
    );
}

/// A record whose root itself is refused (another user's now), while its
/// birth time proves a directory under another root is its own (the
/// identity seam; Linux): it follows there rather than keep it waiting.
#[cfg(target_os = "linux")]
#[test]
fn a_record_whose_root_is_refused_follows_its_proven_directory() {
    let disk = Disk::new(&["p"]);
    let p_id = DirId {
        dev: 1,
        ino: 9,
        born: Some(5),
    };
    let r2 = disk.fx.root("r2");
    disk.fx.dir("r2/q");
    let mut c = checker(&[]);
    c.renumbered.insert(disk.path("p"), p_id);
    c.renumbered.insert(disk.fx.base.join("r2/q"), p_id);
    let both = [disk.root.clone(), r2.clone()];
    let mut roots = Roots::checked(&both, None, c).unwrap();
    let p = disk
        .store()
        .record_existing(
            &roots,
            &roots.existing(&rp(&disk.root, "p")).unwrap(),
            Some("local:p"),
            1,
        )
        .unwrap();
    roots.checker.foreign.insert(disk.fx.base.join("r"));
    let row = disk
        .store()
        .record_existing(
            &roots,
            &roots.existing(&rp(&r2, "q")).unwrap(),
            Some("local:q"),
            2,
        )
        .unwrap();
    assert_eq!(
        (row.id.as_str(), row.root.as_str(), row.path.as_str()),
        (p.id.as_str(), r2.as_str(), "q")
    );
}

/// On the identity path too (its own path refused, its birth time proving
/// the caller's directory is its own; Linux), a created record never moves
/// onto a directory holding another live created record (it is retired,
/// and the directory recorded as an existing workspace) nor onto a root (a
/// root itself is never recorded: review M5).
#[cfg(target_os = "linux")]
#[test]
fn a_created_record_following_by_identity_never_moves_onto_a_root_or_another() {
    let mut disk = Disk::new(&["p", "q/b", "c"]);
    let a_id = DirId {
        dev: 1,
        ino: 9,
        born: Some(5),
    };
    disk.renumber("p", a_id);
    let a = disk.created("ws-aaaaaaaaaaaa", "p", false);
    disk.store()
        .insert_created(&disk.roots, &a, usize::MAX)
        .unwrap();
    let b = disk.marked("ws-bbbbbbbbbbbb", "q/b");
    // `q` is `a`'s directory, `b` inside it; `a`'s own path refused.
    disk.renumber("q", a_id);
    disk.roots.checker.foreign = [disk.path("p")].into();
    let q = disk.record("q");
    assert_ne!(q.id, a.id);
    assert_eq!(
        (q.kind, q.path.as_str(), q.dir_id),
        (WorkspaceKind::Existing, "q", a_id)
    );
    assert_eq!(
        disk.store().by_id(&a.id).unwrap().unwrap().state,
        WorkspaceState::Deleted
    );
    assert_eq!(disk.store().by_id(&b.id).unwrap(), Some(b));

    // A second root that is `c`'s directory (the identity seam).
    let c_id = DirId {
        ino: 11,
        born: Some(7),
        ..a_id
    };
    disk.renumber("c", c_id);
    let c = disk.created("ws-cccccccccccc", "c", false);
    disk.store()
        .insert_created(&disk.roots, &c, usize::MAX)
        .unwrap();
    let r2 = disk.fx.root("r2");
    let mut checker = checker(&[disk.path("c")]);
    checker.renumbered.insert(disk.path("c"), c_id);
    checker.renumbered.insert(disk.fx.base.join("r2"), c_id);
    let both = [disk.root.clone(), r2.clone()];
    let roots = Roots::checked(&both, None, checker).unwrap();
    // A root itself is no workspace to record (review M5): nothing
    // follows `c`'s identity onto it.
    assert!(matches!(
        disk.store().record_existing(
            &roots,
            &roots.existing(&rp(&r2, "")).unwrap(),
            Some("local:c"),
            2,
        ),
        Err(StoreError::Root)
    ));
    assert_eq!(disk.store().by_id(&c.id).unwrap(), Some(c));
}

/// A holder whose own path leads to the very directory being freed (made
/// again there, a new birth on its inode, its content proving it) is
/// re-stamped onto it, then weighed as a record of that directory, never
/// left holding an identity another record takes (the identity seam: `d`
/// and `alias` are one directory).
#[test]
fn a_holder_restamped_onto_the_directory_being_freed_is_weighed_again() {
    let mut disk = Disk::new(&["d", "alias", "e", "other"]);
    let x = renumbered(1, Some(2));
    disk.renumber("d", renumbered(1, Some(1)));
    let h = disk.marked("ws-hhhhhhhhhhhh", "d");
    disk.renumber("alias", renumbered(9, Some(9)));
    let r = disk.marked("ws-rrrrrrrrrrrr", "alias");
    disk.renumber("d", x);
    disk.renumber("alias", x);
    // `r` checked: both contents prove their records there; the record
    // checked wins (the content decides), the other retired.
    match disk.store().validated(&disk.roots, &r).unwrap() {
        Validity::Current { row, .. } => assert_eq!(row.dir_id, x),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        disk.store().by_id(&h.id).unwrap().unwrap().state,
        WorkspaceState::Deleted
    );

    // Found by identity from another spelling: the holder re-stamped onto
    // it is that directory's record.
    let y = renumbered(3, Some(4));
    disk.renumber("e", renumbered(3, Some(3)));
    let e = disk.marked("ws-eeeeeeeeeeee", "e");
    disk.renumber("e", y);
    disk.renumber("other", y);
    let row = disk.record("other");
    assert_eq!((row.id.as_str(), row.dir_id), (e.id.as_str(), y));
}

// --- no write lock across a disk check ---

/// A store call whose disk check blocks holds no write lock: another
/// connection's write goes through meanwhile (the check is made before the
/// transaction opens).
#[test]
fn a_disk_check_never_holds_the_write_lock() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;
    use std::time::Instant;
    let fx = Fx::new();
    let r = fx.root("r");
    fx.dir("r/p");
    let roots = fx.roots(&["r"]);
    let state = fx.base.join("state");
    let db = WorkspaceDb::open(&state).unwrap();
    let row = db
        .store()
        .record_existing(
            &roots,
            &roots.existing(&rp(&r, "p")).unwrap(),
            Some("local:p"),
            1,
        )
        .unwrap();
    let (entered_tx, entered) = mpsc::channel();
    let (release, released) = mpsc::channel::<()>();
    let (state2, row2, roots2) = (state.clone(), row.clone(), roots.clone());
    let worker = std::thread::spawn(move || {
        let db = WorkspaceDb::open(&state2).unwrap();
        let store = db.store();
        let first = AtomicBool::new(true);
        store.on_disk_read(move || {
            // Only the first read blocks (the retry's don't).
            if first.swap(false, Ordering::SeqCst) {
                let _ = entered_tx.send(());
                let _ = released.recv_timeout(Duration::from_secs(20));
            }
        });
        store.validated(&roots2, &row2).unwrap()
    });
    entered.recv_timeout(Duration::from_secs(20)).unwrap();
    // The write goes through at once: no lock held by the blocked check.
    let started = Instant::now();
    db.store().touch(&row.id, 99).unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    release.send(()).unwrap();
    // The row changed under the check: checked again once from its new
    // state, and (the directory still there) it is current, as touched.
    match worker.join().unwrap() {
        Validity::Current { row, .. } => assert_eq!(row.last_used, 99),
        other => panic!("{other:?}"),
    }
}

/// The retirement is applied only to the row the disk check was made for:
/// a record that changed meanwhile is checked from its new state.
#[test]
fn a_retirement_applies_only_to_the_row_that_was_checked() {
    let disk = Disk::new(&["p"]);
    let row = disk.record("p");
    std::fs::remove_dir(disk.path("p")).unwrap();
    // The caller's copy is stale (another writer touched the record).
    disk.store().touch(&row.id, 50).unwrap();
    assert_eq!(
        disk.store().validated(&disk.roots, &row).unwrap(),
        Validity::Gone
    );
    assert_eq!(
        disk.store().by_id(&row.id).unwrap().unwrap().state,
        WorkspaceState::Deleted
    );
}

// --- Stage 2 carries ---

/// A retirement's `runtime.log` line is written only once its transaction
/// commits: one rolled back (the insert after it failed) says nothing,
/// and leaves the record live.
#[test]
fn a_retirement_is_logged_only_once_it_commits() {
    use super::store::RETIREMENTS_LOGGED;
    let mut disk = Disk::new(&["old", "new", "x"]);
    disk.renumber("old", renumbered(31, Some(100)));
    let old = disk.record("old");
    let taken = disk.record("x");
    // Another directory with old's device and inode, another birth.
    disk.renumber("new", renumbered(31, Some(200)));
    let mut row = disk.created("ws-nnnnnnnnnnnn", "new", false);
    row.id = taken.id.clone();
    assert!(
        disk.store()
            .insert_created(&disk.roots, &row, usize::MAX)
            .is_err()
    );
    let logged = |id: &str| {
        RETIREMENTS_LOGGED
            .lock()
            .unwrap()
            .iter()
            .any(|logged| logged == id)
    };
    assert!(!logged(&old.id), "rolled back: no line");
    assert_eq!(
        disk.store().by_id(&old.id).unwrap().unwrap().state,
        WorkspaceState::Ready
    );
    row.id = "ws-nnnnnnnnnnnn".into();
    disk.store()
        .insert_created(&disk.roots, &row, usize::MAX)
        .unwrap();
    assert!(logged(&old.id), "committed: its line");
    assert_eq!(
        disk.store().by_id(&old.id).unwrap().unwrap().state,
        WorkspaceState::Deleted
    );
}

/// A record whose re-stamp target is held by a row this build can't read
/// gives up its identity (retired, logged) instead of breaking the one
/// live record per directory (which would leave every lookup `busy`).
#[test]
fn a_restamp_onto_an_unreadable_rows_directory_retires_instead() {
    let mut disk = Disk::new(&["a", "n"]);
    disk.renumber("a", renumbered(41, Some(10)));
    let held = disk.marked("ws-hhhhhhhhhhhh", "a");
    // `a` restored (another inode): its content proves it there, where an
    // unreadable row holds that device and inode.
    disk.renumber("a", renumbered(42, Some(20)));
    disk.db
        .execute(
            "INSERT INTO workspaces(id, root, path, dev, ino, kind, project, state,
                created_at, last_used, agent_config)
            VALUES('ws-BAD', ?1, 'z', ?2, 42, 'existing', 'local:z', 'ready', 1, 1, 1)",
            rusqlite::params![disk.root, renumbered(42, None).dev as i64],
        )
        .unwrap();
    // A new directory with held's old device and inode, another birth.
    disk.renumber("n", renumbered(41, Some(99)));
    let row = disk.created("ws-nnnnnnnnnnnn", "n", false);
    disk.store()
        .insert_created(&disk.roots, &row, usize::MAX)
        .unwrap();
    assert_eq!(
        disk.store().by_id(&held.id).unwrap().unwrap().state,
        WorkspaceState::Deleted
    );
    assert_eq!(disk.store().by_dir(row.dir_id).unwrap(), Some(row));
}

/// `validated` decides on the record as it is in the transaction, never on
/// the caller's copy: in a transaction of the caller's too.
#[test]
fn validated_reads_the_record_again_in_the_callers_transaction() {
    let disk = Disk::new(&["p"]);
    let stale = disk.record("p");
    disk.store().touch(&stale.id, 50).unwrap();
    let tx = disk.db.unchecked_transaction().unwrap();
    match disk.store().validated(&disk.roots, &stale).unwrap() {
        Validity::Current { row, .. } => assert_eq!(row.last_used, 50),
        other => panic!("{other:?}"),
    }
    drop(tx);
}

/// Review N5: with no birth time to compare, a record holding a new
/// directory's device and inode is checked by its own path: gone (its
/// inode reused by the new directory), it is retired and the new record
/// goes in; still its own directory there, the new one doesn't.
#[test]
fn a_stale_holder_without_birth_times_is_checked_by_its_path() {
    let mut disk = Disk::new(&["old", "new", "same"]);
    disk.renumber("old", renumbered(51, None));
    let old = disk.record("old");
    std::fs::remove_dir(disk.path("old")).unwrap();
    disk.renumber("new", renumbered(51, None));
    let row = disk.created("ws-nnnnnnnnnnnn", "new", false);
    disk.store()
        .insert_created(&disk.roots, &row, usize::MAX)
        .unwrap();
    assert_eq!(
        disk.store().by_id(&old.id).unwrap().unwrap().state,
        WorkspaceState::Deleted
    );
    // A holder whose own path still leads to that directory: kept, the
    // insert refused.
    disk.renumber("same", renumbered(52, None));
    let same = disk.record("same");
    let mut clash = disk.created("ws-cccccccccccc", "same", false);
    clash.dir_id = same.dir_id;
    assert!(
        disk.store()
            .insert_created(&disk.roots, &clash, usize::MAX)
            .is_err()
    );
    assert_eq!(
        disk.store().by_id(&same.id).unwrap().unwrap().state,
        WorkspaceState::Ready
    );
}

/// `[workspaces] max` counts the created records being prepared or ready
/// (not failed or deleted ones), checked in the insert's transaction.
#[test]
fn the_created_count_bounds_an_insert() {
    let disk = Disk::new(&["a", "b", "c"]);
    let a = disk.created("ws-aaaaaaaaaaaa", "a", false);
    disk.store().insert_created(&disk.roots, &a, 1).unwrap();
    let b = disk.created("ws-bbbbbbbbbbbb", "b", false);
    assert!(matches!(
        disk.store().insert_created(&disk.roots, &b, 1),
        Err(StoreError::Full)
    ));
    assert!(disk.store().by_id(&b.id).unwrap().is_none());
    disk.store()
        .set_state(&a.id, WorkspaceState::Failed, Some("x"))
        .unwrap();
    assert_eq!(disk.store().created_count().unwrap(), 0);
    disk.store().insert_created(&disk.roots, &b, 1).unwrap();
    assert_eq!(
        disk.store().created_ids().unwrap(),
        [b.id.clone()].into_iter().collect()
    );
    // `ready` only from `preparing`, with what its content proves.
    let mut c = disk.created("ws-cccccccccccc", "c", true);
    c.state = WorkspaceState::Preparing;
    let clone = c.clone.take();
    disk.store().insert_created(&disk.roots, &c, 64).unwrap();
    disk.store().prepared(&c.id, clone.as_ref()).unwrap();
    let ready = disk.store().by_id(&c.id).unwrap().unwrap();
    assert_eq!((ready.state, ready.clone), (WorkspaceState::Ready, clone));
    assert!(
        disk.store().prepared(&c.id, None).is_err(),
        "no longer preparing"
    );
}

/// Review M9: a marker with a `.git` on its way up to its root (committed
/// to a repo, checked out over a created workspace's old path) never proves
/// a directory Atem-made: a record whose directory gave way to such a
/// checkout is retired, never moved onto it, and the checkout is recorded
/// as itself.
#[test]
fn a_marker_inside_a_checkout_proves_nothing() {
    let mut disk = Disk::new(&["x", "y"]);
    let ws = disk.marked("ws-aaaaaaaaaaaa", "x");
    // `x` replaced by a checkout carrying ws's marker (another identity).
    disk.renumber("x", renumbered(61, Some(7)));
    std::fs::create_dir_all(disk.path("x/.git")).unwrap();
    assert_eq!(
        disk.store().validated(&disk.roots, &ws).unwrap(),
        Validity::Gone
    );
    // Found by its content elsewhere: a checkout's marker leads nowhere.
    std::fs::create_dir_all(disk.path("y/.git")).unwrap();
    write_marker(&disk.path("y"), "ws-bbbbbbbbbbbb").unwrap();
    let b = disk.created("ws-bbbbbbbbbbbb", "y", false);
    disk.store()
        .insert_created(&disk.roots, &b, usize::MAX)
        .unwrap();
    disk.renumber("y", renumbered(62, Some(8)));
    assert_eq!(
        disk.store().validated(&disk.roots, &b).unwrap(),
        Validity::Gone,
        "its own marker under a .git: not proven"
    );
}

/// Final re-review: a `workspaces.sqlite` made at Stage 1 (caa75156, its
/// table without `start`) opens: the column is added (once, in an
/// IMMEDIATE transaction), its rows read with no start commit, and new
/// rows keep theirs.
#[test]
fn a_stage_1_table_gains_the_start_column() {
    use std::os::unix::fs::PermissionsExt;
    const STAGE_1: &str = "
CREATE TABLE IF NOT EXISTS workspaces (
    id TEXT PRIMARY KEY,
    root TEXT NOT NULL,
    path TEXT NOT NULL,
    dev INTEGER NOT NULL,
    ino INTEGER NOT NULL,
    born INTEGER,
    kind TEXT NOT NULL CHECK (kind IN ('existing','created')),
    project TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('preparing','ready','failed','deleted')),
    ref_kind TEXT CHECK (ref_kind IN ('branch','tag')),
    ref_name TEXT,
    branch TEXT,
    repo TEXT,
    clone_bare TEXT,
    clone_worktree TEXT,
    created_by TEXT,
    created_at INTEGER NOT NULL,
    last_used INTEGER NOT NULL,
    reason TEXT,
    agent_config INTEGER NOT NULL CHECK (agent_config IN (0,1)),
    CHECK ((ref_kind IS NULL) = (ref_name IS NULL)),
    CHECK (branch IS NULL OR ref_kind IS NOT NULL),
    CHECK ((clone_bare IS NULL) = (clone_worktree IS NULL)),
    CHECK (clone_bare IS NULL OR repo IS NOT NULL),
    CHECK (kind = 'created' OR (ref_kind IS NULL AND repo IS NULL
        AND created_by IS NULL AND agent_config = 1))
);
CREATE UNIQUE INDEX IF NOT EXISTS workspaces_live_dir
    ON workspaces(dev, ino) WHERE state != 'deleted';
CREATE UNIQUE INDEX IF NOT EXISTS workspaces_live_clone
    ON workspaces(clone_bare, clone_worktree)
    WHERE state != 'deleted' AND clone_bare IS NOT NULL;
";
    let fx = Fx::new();
    let state = fx.dir("state");
    {
        let old = Connection::open(state.join("workspaces.sqlite")).unwrap();
        old.execute_batch(STAGE_1).unwrap();
        old.execute(
            "INSERT INTO workspaces(id, root, path, dev, ino, kind, project, state,
                ref_kind, ref_name, repo, created_by, created_at, last_used, agent_config)
            VALUES('ws-aaaaaaaaaaaa', '/r', 'a', 1, 1, 'created', 'example.com/a/repo',
                'ready', 'tag', 'v1', 'example.com/a/repo', 'member:x', 1, 1, 0)",
            [],
        )
        .unwrap();
    }
    std::fs::set_permissions(
        state.join("workspaces.sqlite"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let db = WorkspaceDb::open(&state).unwrap();
    let row = db.store().by_id("ws-aaaaaaaaaaaa").unwrap().unwrap();
    assert_eq!(row.start, None, "recorded before it was kept");
    assert_eq!(row.git_ref, Some(RefName::Tag("v1".into())));
    // Opened again: the column isn't added twice; a start written there
    // reads back.
    drop(db);
    let db = WorkspaceDb::open(&state).unwrap();
    let start = "a".repeat(40);
    Connection::open(state.join("workspaces.sqlite"))
        .unwrap()
        .execute(
            "UPDATE workspaces SET start=?1 WHERE id='ws-aaaaaaaaaaaa'",
            [&start],
        )
        .unwrap();
    let row = db.store().by_id("ws-aaaaaaaaaaaa").unwrap().unwrap();
    assert_eq!(row.start.as_deref(), Some(start.as_str()));
}
