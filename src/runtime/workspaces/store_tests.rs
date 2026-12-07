//! What Atem created (content), and the records (bookkeeping), on disk.
use super::created::clones_on;
use super::store::{DIRECTORY_GONE, REPOS_DIR, prepare};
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
    atem_clone(&fx, &repos, "repo", &fx.base.join("r/ok"));
    fx.dir("r/ok/sub");
    atem_clone(&fx, &repos, "other", &fx.base.join("r/ok/sub/off"));
    atem_clone(&fx, &repos, "nope", &fx.base.join("r/unknown"));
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
            .record_existing(&self.roots, &self.at(rel), &format!("local:{rel}"), 1)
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
        }
    }

    /// A created non-Git workspace at `rel`, its marker written.
    fn marked(&self, id: &str, rel: &str) -> WorkspaceRow {
        write_marker(&self.path(rel), id).unwrap();
        let row = self.created(id, rel, false);
        self.store().insert_created(&self.roots, &row).unwrap();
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
    // The root itself is a place too.
    let at_root = disk.record("");
    assert_ne!(at_root.id, row.id);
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
    disk.store().insert_created(&disk.roots, &a).unwrap();
    // Another live record of the same directory.
    let mut again = disk.created("ws-bbbbbbbbbbbb", "a", false);
    assert!(disk.store().insert_created(&disk.roots, &again).is_err());
    // Deleted, the directory is free again.
    disk.store()
        .set_state(&a.id, WorkspaceState::Deleted, Some("expired"))
        .unwrap();
    assert_eq!(disk.store().by_dir(a.dir_id).unwrap(), None);
    let deleted = disk.store().by_id(&a.id).unwrap().unwrap();
    assert_eq!(deleted.state, WorkspaceState::Deleted);
    assert_eq!(deleted.reason.as_deref(), Some("expired"));
    disk.store().insert_created(&disk.roots, &again).unwrap();
    // An id is never taken twice.
    again.dir_id = disk.at("b").id();
    assert!(disk.store().insert_created(&disk.roots, &again).is_err());
    // One live record per clone.
    let c1 = disk.created("ws-cccccccccccc", "a", true);
    let mut c2 = disk.created("ws-dddddddddddd", "b", true);
    c2.clone = c1.clone.clone();
    disk.store()
        .set_state(&again.id, WorkspaceState::Deleted, None)
        .unwrap();
    disk.store().insert_created(&disk.roots, &c1).unwrap();
    assert!(disk.store().insert_created(&disk.roots, &c2).is_err());
    // An existing workspace has no repo, ref, clone or creator.
    let mut bad = disk.created("ws-eeeeeeeeeeee", "b", true);
    bad.kind = WorkspaceKind::Existing;
    assert!(disk.store().insert_created(&disk.roots, &bad).is_err());
}

#[test]
fn a_record_holding_a_reused_inode_gives_way_to_a_new_one() {
    let mut disk = Disk::new(&["old", "new"]);
    disk.renumber("old", renumbered(9, Some(100)));
    let old = disk.record("old");
    // Another directory with the same device and inode, another birth.
    disk.renumber("new", renumbered(9, Some(200)));
    let row = disk.created("ws-nnnnnnnnnnnn", "new", false);
    disk.store().insert_created(&disk.roots, &row).unwrap();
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
            .insert_created(&disk.roots, &disk.created(id, path, false))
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
    // Created and not deleted (a failed one still counts).
    assert_eq!(disk.store().created_count().unwrap(), 2);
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
    disk.store().insert_created(&disk.roots, &good).unwrap();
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
            .record_existing(&disk.roots, &at("alias"), "local:p", 2),
        Err(StoreError::Busy)
    ));
    assert!(matches!(
        disk.store()
            .record_existing(&disk.roots, &at("other"), "local:ws", 2),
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
        .record_existing(&roots, &at("q"), "local:q", 2)
        .unwrap();
    assert_eq!(
        (row.id.as_str(), row.root.as_str()),
        (q.id.as_str(), respelled.as_str())
    );
    // A created workspace, through its content.
    let row = disk
        .store()
        .record_existing(&roots, &at("a/ws/sub"), "local:sub", 2)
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
        .record_existing(&old, &old.existing(&rp(&r, "p")).unwrap(), "local:p", 1)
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
        .record_existing(&new, &new.existing(&rp(&r2, "q")).unwrap(), "local:q", 2)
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
    disk.store().insert_created(&disk.roots, &clone).unwrap();
    let marked = disk.marked("ws-mmmmmmmmmmmm", "marked");
    let plain = disk.created("ws-pppppppppppp", "plain", false);
    disk.store().insert_created(&disk.roots, &plain).unwrap();
    let theirs = disk.created("ws-tttttttttttt", "theirs", false);
    disk.store().insert_created(&disk.roots, &theirs).unwrap();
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
    disk.store().insert_created(&disk.roots, &row).unwrap();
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
        .record_existing(&roots, &at, "local:p", 1)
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
            .record_existing(&roots, &at, "local:p", 2)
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
    disk.store().insert_created(&disk.roots, &m).unwrap();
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
/// root, the lookup waits.
#[test]
fn a_created_record_never_moves_onto_a_root() {
    let disk = Disk::new(&["a/ws"]);
    let ws = disk.marked("ws-aaaaaaaaaaaa", "a/ws");
    let new_root = disk.path("a/ws").to_str().unwrap().to_string();
    let roots = Roots::checked(std::slice::from_ref(&new_root), None, checker(&[])).unwrap();
    let at = roots.existing(&rp(&new_root, "")).unwrap();
    assert!(matches!(
        disk.store().record_existing(&roots, &at, "local:ws", 2),
        Err(StoreError::Busy)
    ));
    assert_eq!(disk.store().by_id(&ws.id).unwrap(), Some(ws));
}

/// Nor onto a directory holding another live created record.
#[test]
fn a_created_record_never_moves_onto_a_directory_holding_another() {
    let disk = Disk::new(&["moved/b"]);
    // `a`'s directory is `moved` (its identity and marker), its record
    // still at `p`; `b`, created, inside it.
    write_marker(&disk.path("moved"), "ws-aaaaaaaaaaaa").unwrap();
    let mut a = disk.created("ws-aaaaaaaaaaaa", "moved", false);
    a.path = "p".into();
    disk.store().insert_created(&disk.roots, &a).unwrap();
    let b = disk.marked("ws-bbbbbbbbbbbb", "moved/b");
    assert_eq!(
        disk.store()
            .enclosing(&disk.roots, &disk.at("moved"))
            .unwrap(),
        None
    );
    assert_eq!(disk.store().by_id(&a.id).unwrap().unwrap().path, "p");
    assert_eq!(disk.store().by_id(&b.id).unwrap(), Some(b));
}

/// The record content leads to can't be checked now: the lookup waits.
#[test]
fn content_whose_record_cannot_be_checked_waits() {
    let mut disk = Disk::new(&["a/ws", "b"]);
    let ws = disk.marked("ws-aaaaaaaaaaaa", "a/ws");
    std::fs::copy(disk.path("a/ws").join(MARKER), disk.path("b").join(MARKER)).unwrap();
    disk.roots.checker.foreign = [disk.path("a")].into();
    assert!(matches!(
        disk.store()
            .record_existing(&disk.roots, &disk.at("b"), "local:b", 2),
        Err(StoreError::Busy)
    ));
    assert_eq!(disk.store().by_id(&ws.id).unwrap(), Some(ws));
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
            .record_existing(&disk.roots, &disk.at("y"), "local:y", 2),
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
