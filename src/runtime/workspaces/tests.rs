use super::browse::browse;
use super::*;
use atem_client::session::host_work::browse_result;
use atem_client::session::workspace::{BrowseEntry, MAX_BROWSE, RefName, is_workspace_id};
use rusqlite::Connection;
use std::collections::{HashMap, HashSet};
use std::os::unix::fs::symlink;

/// A temp profile and a temp directory whose path has no symlinked
/// component (canonical: macOS's `/var` is one).
struct Fx {
    base: PathBuf,
    _tmp: tempfile::TempDir,
    _scope: crate::test_profile::Scope,
    _profile: tempfile::TempDir,
}

impl Fx {
    fn new() -> Fx {
        let (profile, scope) = crate::test_profile::temp();
        let tmp = tempfile::Builder::new()
            .prefix("atem-ws")
            .tempdir()
            .unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        Fx {
            base,
            _tmp: tmp,
            _scope: scope,
            _profile: profile,
        }
    }

    /// `rel` under the base, made with its parents.
    fn dir(&self, rel: &str) -> PathBuf {
        let dir = self.base.join(rel);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn file(&self, rel: &str) -> PathBuf {
        let file = self.base.join(rel);
        std::fs::write(&file, b"x").unwrap();
        file
    }

    /// The configured form of `rel`'s directory (absolute).
    fn root(&self, rel: &str) -> String {
        self.dir(rel).to_str().unwrap().to_string()
    }

    /// Roots for `rels`, each made first.
    fn roots(&self, rels: &[&str]) -> Roots {
        let configured: Vec<String> = rels.iter().map(|r| self.root(r)).collect();
        Roots::new(&configured).unwrap()
    }
}

fn rp(root: &str, path: &str) -> RootPath {
    RootPath {
        root: root.to_string(),
        path: path.to_string(),
    }
}

fn uid() -> u32 {
    unsafe { libc::getuid() }
}

// --- Roots::new ---

#[test]
fn roots_exist_are_directories_and_have_no_symlinked_component() {
    let fx = Fx::new();
    let good = fx.root("good");
    let roots = Roots::new(std::slice::from_ref(&good)).unwrap();
    assert_eq!(roots.configured(), vec![good]);

    let missing = fx.base.join("missing").to_str().unwrap().to_string();
    let err = Roots::new(std::slice::from_ref(&missing)).unwrap_err();
    assert!(err.to_string().contains(&missing), "{err}");
    assert!(err.to_string().contains("doesn't exist"), "{err}");

    let file = fx.file("a-file").to_str().unwrap().to_string();
    let err = Roots::new(std::slice::from_ref(&file)).unwrap_err();
    assert!(err.to_string().contains(&file), "{err}");
    assert!(err.to_string().contains("not a directory"), "{err}");

    // The root itself a symlink.
    fx.dir("real");
    symlink(fx.base.join("real"), fx.base.join("link")).unwrap();
    let link = fx.base.join("link").to_str().unwrap().to_string();
    let err = Roots::new(std::slice::from_ref(&link)).unwrap_err();
    assert!(err.to_string().contains(&link), "{err}");
    assert!(err.to_string().contains("symlink"), "{err}");

    // A parent of the root a symlink.
    fx.dir("p/inner");
    symlink(fx.base.join("p"), fx.base.join("plink")).unwrap();
    let under = fx.base.join("plink/inner").to_str().unwrap().to_string();
    let err = Roots::new(std::slice::from_ref(&under)).unwrap_err();
    assert!(err.to_string().contains(&under), "{err}");
    assert!(err.to_string().contains("symlink"), "{err}");
}

#[test]
fn roots_are_absolute_or_under_home() {
    let fx = Fx::new();
    let home = fx.dir("home");
    fx.dir("home/Dev/proj");
    let roots = Roots::checked(&["~/Dev".to_string()], Some(&home), uid()).unwrap();
    assert_eq!(roots.configured(), vec!["~/Dev".to_string()]);
    assert_eq!(
        roots.existing(&rp("~/Dev", "proj")).unwrap(),
        home.join("Dev/proj")
    );
    let roots = Roots::checked(&["~".to_string()], Some(&home), uid()).unwrap();
    assert_eq!(roots.existing(&rp("~", "")).unwrap(), home);
    // A trailing slash names the same directory.
    let roots = Roots::checked(&["~/Dev/".to_string()], Some(&home), uid()).unwrap();
    assert_eq!(
        roots.existing(&rp("~/Dev/", "proj")).unwrap(),
        home.join("Dev/proj")
    );

    for bad in ["Dev", "~other/Dev", "./Dev", "", "/a/\nb"] {
        assert!(
            Roots::checked(&[bad.to_string()], Some(&home), uid()).is_err(),
            "{bad:?}"
        );
    }
    let dotdot = format!("{}/../home", home.display());
    assert!(Roots::checked(&[dotdot], Some(&home), uid()).is_err());
    // No home: `~` can't be expanded.
    assert!(Roots::checked(&["~/Dev".to_string()], None, uid()).is_err());
}

#[test]
fn roots_owned_by_another_user_are_refused() {
    let fx = Fx::new();
    let root = fx.root("r");
    let err = Roots::checked(std::slice::from_ref(&root), None, uid() + 1).unwrap_err();
    assert!(err.to_string().contains(&root), "{err}");
    assert!(err.to_string().contains("owned"), "{err}");
}

#[test]
fn roots_never_overlap() {
    let fx = Fx::new();
    let a = fx.root("a");
    let ab = fx.root("a/b");
    let c = fx.root("c");
    assert!(Roots::new(&[a.clone(), ab.clone()]).is_err());
    assert!(Roots::new(&[ab, a.clone()]).is_err());
    assert!(Roots::new(&[a.clone(), a.clone()]).is_err());
    assert!(Roots::new(&[format!("{a}/"), a.clone()]).is_err());
    assert_eq!(
        Roots::new(&[a.clone(), c.clone()]).unwrap().configured(),
        vec![a, c]
    );
}

// --- Roots::existing ---

#[test]
fn existing_takes_a_directory_under_a_root() {
    let fx = Fx::new();
    let root = fx.root("r");
    fx.dir("r/a/b/c");
    let roots = fx.roots(&["r"]);
    assert_eq!(
        roots.existing(&rp(&root, "a/b/c")).unwrap(),
        fx.base.join("r/a/b/c")
    );
    assert_eq!(roots.existing(&rp(&root, "")).unwrap(), fx.base.join("r"));
}

#[test]
fn existing_refuses_what_a_request_cannot_name() {
    let fx = Fx::new();
    let root = fx.root("r");
    fx.dir("r/a/b");
    fx.dir("r/a/.git");
    fx.dir("r/.ssh");
    let roots = fx.roots(&["r"]);
    for path in [
        "..",
        "a/../a",
        "/a",
        fx.base.join("r/a").to_str().unwrap(),
        "a/",
        "a//b",
        "./a",
        "a/.git",
        ".ssh",
        "a\nb",
        "a\0b",
    ] {
        assert_eq!(
            roots.existing(&rp(&root, path)),
            Err(PathRefusal::BadPath),
            "{path:?}"
        );
    }
    assert_eq!(
        roots.existing(&rp("/elsewhere", "a")),
        Err(PathRefusal::UnknownRoot)
    );
    // The root exactly as configured.
    assert_eq!(
        roots.existing(&rp(&format!("{root}/"), "a")),
        Err(PathRefusal::UnknownRoot)
    );
}

#[test]
fn existing_refuses_missing_files_and_symlinks() {
    let fx = Fx::new();
    let root = fx.root("r");
    fx.dir("r/a/b");
    fx.file("r/a/file");
    symlink(fx.base.join("r/a/b"), fx.base.join("r/a/link")).unwrap();
    fx.dir("outside");
    symlink(fx.base.join("outside"), fx.base.join("r/out")).unwrap();
    let roots = fx.roots(&["r"]);
    let refused = |path: &str| roots.existing(&rp(&root, path)).unwrap_err();
    assert_eq!(refused("nope"), PathRefusal::NotFound);
    assert_eq!(refused("a/nope/deeper"), PathRefusal::NotFound);
    assert_eq!(refused("a/file"), PathRefusal::NotDirectory);
    assert_eq!(refused("a/file/x"), PathRefusal::NotDirectory);
    assert_eq!(refused("a/link"), PathRefusal::Symlink);
    assert_eq!(refused("out"), PathRefusal::Symlink);
}

#[test]
fn existing_never_expands_a_tilde_in_the_path() {
    let fx = Fx::new();
    let home = fx.dir("home");
    fx.dir("home/x");
    fx.dir("r");
    let root = fx.root("r");
    let roots = Roots::checked(std::slice::from_ref(&root), Some(&home), uid()).unwrap();
    assert_eq!(
        roots.existing(&rp(&root, "~/x")),
        Err(PathRefusal::NotFound)
    );
    // A directory named `~` is just a name.
    fx.dir("r/~/x");
    assert_eq!(
        roots.existing(&rp(&root, "~/x")).unwrap(),
        fx.base.join("r/~/x")
    );
}

#[test]
fn existing_refuses_a_directory_another_user_owns() {
    let fx = Fx::new();
    let root = fx.root("r");
    fx.dir("r/a");
    let mut roots = fx.roots(&["r"]);
    // The ownership check's seam: this user is someone else now.
    roots.uid = uid() + 1;
    assert_eq!(roots.existing(&rp(&root, "a")), Err(PathRefusal::NotOwned));
}

#[test]
fn refusals_have_fixed_details() {
    let all = [
        PathRefusal::UnknownRoot,
        PathRefusal::BadPath,
        PathRefusal::NotFound,
        PathRefusal::NotDirectory,
        PathRefusal::NotOwned,
        PathRefusal::Symlink,
        PathRefusal::Exists,
        PathRefusal::ParentMissing,
    ];
    let details: HashSet<&str> = all.iter().map(PathRefusal::detail).collect();
    assert_eq!(details.len(), all.len());
    for d in details {
        assert!(!d.is_empty() && !d.contains('/'), "{d}");
    }
}

// --- Roots::new_spot ---

#[test]
fn new_spot_where_the_launch_says() {
    let fx = Fx::new();
    let root = fx.root("r");
    fx.dir("r/a/taken");
    fx.file("r/a/file");
    fx.dir("elsewhere");
    symlink(fx.base.join("elsewhere"), fx.base.join("r/link")).unwrap();
    let roots = fx.roots(&["r"]);
    let ws = new_workspace_id();
    let spot = |path: &str| roots.new_spot(Some(&rp(&root, path)), None, None, &ws);
    assert_eq!(
        spot("new").unwrap(),
        (root.clone(), "new".to_string(), fx.base.join("r/new"))
    );
    assert_eq!(
        spot("a/new").unwrap(),
        (root.clone(), "a/new".to_string(), fx.base.join("r/a/new"))
    );
    // A repo doesn't change where.
    assert_eq!(
        roots
            .new_spot(
                Some(&rp(&root, "a/new")),
                None,
                Some("github.com/example/repo"),
                &ws
            )
            .unwrap()
            .2,
        fx.base.join("r/a/new")
    );
    assert_eq!(spot("a/taken"), Err(PathRefusal::Exists));
    assert_eq!(spot("a/file"), Err(PathRefusal::Exists));
    assert_eq!(spot("link"), Err(PathRefusal::Exists));
    assert_eq!(spot("nope/new"), Err(PathRefusal::ParentMissing));
    assert_eq!(spot("a/file/new"), Err(PathRefusal::NotDirectory));
    assert_eq!(spot("link/new"), Err(PathRefusal::Symlink));
    for path in ["", "..", "a/../b", "/new", ".new", "a/.new", "a\nb"] {
        assert_eq!(spot(path), Err(PathRefusal::BadPath), "{path:?}");
    }
    assert_eq!(
        roots.new_spot(Some(&rp("/elsewhere", "new")), None, None, &ws),
        Err(PathRefusal::UnknownRoot)
    );
    // A name only at the default spot.
    assert_eq!(
        roots.new_spot(Some(&rp(&root, "new")), Some("x"), None, &ws),
        Err(PathRefusal::BadPath)
    );
}

#[test]
fn new_spot_default_is_the_first_root() {
    let fx = Fx::new();
    let first = fx.root("first");
    fx.root("second");
    fx.dir("first/taken");
    let roots = fx.roots(&["first", "second"]);
    let ws = "ws-abcdefgh2345";
    assert_eq!(
        roots.new_spot(None, Some("proj"), None, ws).unwrap(),
        (
            first.clone(),
            "proj".to_string(),
            fx.base.join("first/proj")
        )
    );
    // A name wins over the repo.
    assert_eq!(
        roots
            .new_spot(None, Some("proj"), Some("github.com/example/repo"), ws)
            .unwrap()
            .1,
        "proj"
    );
    assert_eq!(
        roots
            .new_spot(None, None, Some("github.com/example/repo"), ws)
            .unwrap(),
        (
            first.clone(),
            "repo-ws-abcdefgh2345".to_string(),
            fx.base.join("first/repo-ws-abcdefgh2345")
        )
    );
    assert_eq!(
        roots.new_spot(None, None, None, ws).unwrap(),
        (
            first.clone(),
            ws.to_string(),
            fx.base.join("first").join(ws)
        )
    );
    assert_eq!(
        roots.new_spot(None, Some("taken"), None, ws),
        Err(PathRefusal::Exists)
    );
    for name in [".x", "a/b", "..", "", "a b"] {
        assert_eq!(
            roots.new_spot(None, Some(name), None, ws),
            Err(PathRefusal::BadPath),
            "{name:?}"
        );
    }
    assert_eq!(
        roots.new_spot(None, None, Some("Not A Repo"), ws),
        Err(PathRefusal::BadPath)
    );
    assert_eq!(
        roots.new_spot(None, None, None, "ses-abcdefgh2345"),
        Err(PathRefusal::BadPath)
    );
    let none = Roots::new(&[]).unwrap();
    assert_eq!(
        none.new_spot(None, Some("proj"), None, ws),
        Err(PathRefusal::UnknownRoot)
    );
}

#[test]
fn repo_slugs_are_a_short_readable_name() {
    assert_eq!(repo_slug("github.com/agora-build/atem"), "atem");
    assert_eq!(repo_slug("example.com/a/b.c_d-e"), "b.c_d-e");
    assert_eq!(repo_slug("example.com/a/.hidden"), "hidden");
    assert_eq!(repo_slug("example.com/a/x~y%z"), "x-y-z");
    assert_eq!(repo_slug("example.com/..."), "repo");
    assert_eq!(
        repo_slug(&format!("example.com/{}", "a".repeat(100))).len(),
        48
    );
}

// --- Roots::locate and dir_of ---

#[test]
fn locate_finds_the_root_and_relative_path() {
    let fx = Fx::new();
    let first = fx.root("first");
    let second = fx.root("second");
    fx.dir("first/a/b");
    fx.dir("first/.scratch");
    fx.dir("second/x");
    fx.dir("outside");
    symlink(fx.base.join("first/a"), fx.base.join("first/link")).unwrap();
    let roots = fx.roots(&["first", "second"]);
    assert_eq!(
        roots.locate(&fx.base.join("first/a/b")),
        Some((first.clone(), "a/b".to_string()))
    );
    assert_eq!(
        roots.locate(&fx.base.join("first")),
        Some((first.clone(), String::new()))
    );
    assert_eq!(
        roots.locate(&fx.base.join("second/x")),
        Some((second, "x".to_string()))
    );
    // The owner's own hidden directory is still a place.
    assert_eq!(
        roots.locate(&fx.base.join("first/.scratch")),
        Some((first.clone(), ".scratch".to_string()))
    );
    assert_eq!(roots.locate(&fx.base.join("outside")), None);
    assert_eq!(roots.locate(&fx.base.join("first/nope")), None);
    assert_eq!(roots.locate(&fx.base.join("first/link/b")), None);
    assert_eq!(roots.locate(&fx.base.join("first/a/../a/b")), None);
    assert_eq!(roots.locate(Path::new("first/a")), None);
    // A sibling whose name starts with the root's is not under it.
    fx.dir("firstly");
    assert_eq!(roots.locate(&fx.base.join("firstly")), None);

    assert_eq!(roots.dir_of(&first, "a/b"), Some(fx.base.join("first/a/b")));
    assert_eq!(roots.dir_of(&first, ""), Some(fx.base.join("first")));
    assert_eq!(roots.dir_of(&first, "../x"), None);
    assert_eq!(roots.dir_of("/elsewhere", "a"), None);
}

// --- ids and project keys ---

#[test]
fn workspace_ids_are_ws_and_twelve_base32() {
    let ids: HashSet<String> = (0..64).map(|_| new_workspace_id()).collect();
    assert_eq!(ids.len(), 64);
    assert!(ids.iter().all(|id| is_workspace_id(id)), "{ids:?}");
}

fn git(dir: &Path, args: &[&str]) {
    let ok = std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .unwrap()
        .status
        .success();
    assert!(ok, "git {args:?} failed");
}

#[test]
fn project_keys_are_the_origin_or_the_folder() {
    let fx = Fx::new();
    let plain = fx.dir("Plain");
    assert_eq!(project_key(&plain), "local:Plain");
    let repo = fx.dir("repo");
    git(&repo, &["init", "-q"]);
    git(
        &repo,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/Example/Repo.git",
        ],
    );
    assert_eq!(project_key(&repo), "github.com/example/repo");
}

// --- the store ---

fn db() -> Connection {
    let db = Connection::open_in_memory().unwrap();
    prepare(&db).unwrap();
    // Twice: made if missing.
    prepare(&db).unwrap();
    db
}

fn created(id: &str, path: &str) -> WorkspaceRow {
    WorkspaceRow {
        id: id.to_string(),
        root: "~/Dev".to_string(),
        path: path.to_string(),
        kind: WorkspaceKind::Created,
        project: "github.com/example/repo".to_string(),
        state: WorkspaceState::Preparing,
        git_ref: Some(RefName::Branch("main".to_string())),
        branch: Some("feature/x".to_string()),
        repo: Some("github.com/example/repo".to_string()),
        created_by: Some("member:abc".to_string()),
        created_at: 10,
        last_used: 10,
        reason: None,
        agent_config: false,
    }
}

#[test]
fn the_store_records_an_existing_directory_once() {
    let db = db();
    let store = WorkspaceStore::new(&db);
    let row = store
        .record_existing("~/Dev", "proj", "local:proj", 1_000)
        .unwrap();
    assert!(is_workspace_id(&row.id));
    assert_eq!(
        row,
        WorkspaceRow {
            id: row.id.clone(),
            root: "~/Dev".to_string(),
            path: "proj".to_string(),
            kind: WorkspaceKind::Existing,
            project: "local:proj".to_string(),
            state: WorkspaceState::Ready,
            git_ref: None,
            branch: None,
            repo: None,
            created_by: None,
            created_at: 1_000,
            last_used: 1_000,
            reason: None,
            agent_config: true,
        }
    );
    // Again: the same record, as it was.
    assert_eq!(
        store
            .record_existing("~/Dev", "proj", "local:proj", 2_000)
            .unwrap(),
        row
    );
    assert_eq!(store.by_id(&row.id).unwrap(), Some(row.clone()));
    assert_eq!(store.by_path("~/Dev", "proj").unwrap(), Some(row.clone()));
    assert_eq!(store.by_path("~/Dev", "other").unwrap(), None);
    assert_eq!(store.by_path("/srv", "proj").unwrap(), None);
    assert_eq!(store.by_id("ws-aaaaaaaaaaaa").unwrap(), None);
    // The root itself is a place too.
    let at_root = store
        .record_existing("~/Dev", "", "local:Dev", 3_000)
        .unwrap();
    assert_ne!(at_root.id, row.id);
    assert_eq!(store.created_count().unwrap(), 0);
}

#[test]
fn the_store_keeps_one_live_record_per_path() {
    let db = db();
    let store = WorkspaceStore::new(&db);
    let a = created("ws-aaaaaaaaaaaa", "a");
    store.insert_created(&a).unwrap();
    assert_eq!(store.by_id(&a.id).unwrap(), Some(a.clone()));
    assert_eq!(store.by_path("~/Dev", "a").unwrap(), Some(a.clone()));
    // Another live record at the same path is refused.
    assert!(
        store
            .insert_created(&created("ws-bbbbbbbbbbbb", "a"))
            .is_err()
    );
    assert!(
        store
            .record_existing("~/Dev", "a", "local:a", 5)
            .is_ok_and(|row| row == a)
    );
    // Deleted, the path is free again.
    store
        .set_state(&a.id, WorkspaceState::Deleted, Some("expired"))
        .unwrap();
    assert_eq!(store.by_path("~/Dev", "a").unwrap(), None);
    let deleted = store.by_id(&a.id).unwrap().unwrap();
    assert_eq!(deleted.state, WorkspaceState::Deleted);
    assert_eq!(deleted.reason.as_deref(), Some("expired"));
    store
        .insert_created(&created("ws-bbbbbbbbbbbb", "a"))
        .unwrap();
    assert_eq!(
        store.by_path("~/Dev", "a").unwrap().unwrap().id,
        "ws-bbbbbbbbbbbb"
    );
    // A second id is refused.
    assert!(
        store
            .insert_created(&created("ws-bbbbbbbbbbbb", "b"))
            .is_err()
    );
}

#[test]
fn the_store_lists_and_counts_live_records() {
    let db = db();
    let store = WorkspaceStore::new(&db);
    store
        .insert_created(&created("ws-cccccccccccc", "c"))
        .unwrap();
    store
        .insert_created(&created("ws-aaaaaaaaaaaa", "a"))
        .unwrap();
    store
        .insert_created(&created("ws-dddddddddddd", "d"))
        .unwrap();
    let existing = store.record_existing("~/Dev", "e", "local:e", 1).unwrap();
    store
        .set_state("ws-dddddddddddd", WorkspaceState::Deleted, None)
        .unwrap();
    store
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
    assert_eq!(
        store
            .list()
            .unwrap()
            .into_iter()
            .map(|r| r.id)
            .collect::<Vec<_>>(),
        ids
    );
    // Created and not deleted (a failed one still counts).
    assert_eq!(store.created_count().unwrap(), 2);
    assert!(
        store
            .set_state("ws-zzzzzzzzzzzz", WorkspaceState::Ready, None)
            .is_err()
    );
}

#[test]
fn the_store_touches_forward_only() {
    let db = db();
    let store = WorkspaceStore::new(&db);
    let row = store
        .record_existing("~/Dev", "p", "local:p", 1_000)
        .unwrap();
    store.touch(&row.id, 5_000).unwrap();
    assert_eq!(store.by_id(&row.id).unwrap().unwrap().last_used, 5_000);
    store.touch(&row.id, 3_000).unwrap();
    assert_eq!(store.by_id(&row.id).unwrap().unwrap().last_used, 5_000);
    assert!(store.touch("ws-zzzzzzzzzzzz", 1).is_err());
}

#[test]
fn a_created_workspace_encloses_its_whole_tree() {
    let db = db();
    let store = WorkspaceStore::new(&db);
    let ws = created("ws-aaaaaaaaaaaa", "a/ws");
    store.insert_created(&ws).unwrap();
    store.record_existing("~/Dev", "b", "local:b", 1).unwrap();
    let mut gone = created("ws-gggggggggggg", "gone");
    gone.state = WorkspaceState::Deleted;
    store.insert_created(&gone).unwrap();
    assert_eq!(store.enclosing("~/Dev", "a/ws").unwrap(), Some(ws.clone()));
    assert_eq!(
        store.enclosing("~/Dev", "a/ws/sub/x").unwrap(),
        Some(ws.clone())
    );
    for path in ["a", "", "a/wsx", "a/w", "b", "b/c", "gone", "gone/x"] {
        assert_eq!(store.enclosing("~/Dev", path).unwrap(), None, "{path:?}");
    }
    assert_eq!(store.enclosing("/srv", "a/ws").unwrap(), None);
}

#[test]
fn a_host_work_store_has_the_workspaces_table() {
    let fx = Fx::new();
    let state = fx.dir("state");
    let store = crate::runtime::host_work::Store::open(&state).unwrap();
    let row = WorkspaceStore::new(&store.db)
        .record_existing("~/Dev", "p", "local:p", 1)
        .unwrap();
    drop(store);
    // Kept across an open.
    let store = crate::runtime::host_work::Store::open(&state).unwrap();
    assert_eq!(
        WorkspaceStore::new(&store.db).by_id(&row.id).unwrap(),
        Some(row)
    );
}

// --- browse ---

fn names(entries: &[BrowseEntry]) -> Vec<&str> {
    entries.iter().map(|e| e.name.as_str()).collect()
}

#[test]
fn browse_lists_subdirectories_sorted_skipping_what_a_request_cannot_name() {
    let fx = Fx::new();
    let root = fx.root("r");
    for name in ["b", "a", "C", "\u{e4}", "a b", ".hidden", "a\nb", "x/y"] {
        fx.dir(&format!("r/{name}"));
    }
    fx.file("r/file");
    fx.dir("elsewhere");
    symlink(fx.base.join("elsewhere"), fx.base.join("r/link")).unwrap();
    // A name that isn't UTF-8 (a filesystem that refuses one skips this).
    {
        use std::os::unix::ffi::OsStrExt;
        let _ = std::fs::create_dir(
            fx.base
                .join("r")
                .join(std::ffi::OsStr::from_bytes(b"bad\xff")),
        );
    }
    let roots = fx.roots(&["r"]);
    let (entries, more) = browse(&roots, &rp(&root, ""), &HashMap::new(), &HashSet::new()).unwrap();
    assert_eq!(names(&entries), vec!["C", "a", "a b", "b", "x", "\u{e4}"]);
    assert!(!more);
    assert!(entries.iter().all(|e| !e.git && e.project.is_none()));
    assert!(browse_result(root.clone(), String::new(), entries, more).is_ok());

    let (entries, more) =
        browse(&roots, &rp(&root, "x"), &HashMap::new(), &HashSet::new()).unwrap();
    assert_eq!(names(&entries), vec!["y"]);
    assert!(!more);
}

#[test]
fn browse_lists_at_most_the_first_256() {
    let fx = Fx::new();
    let root = fx.root("r");
    for i in 0..300 {
        fx.dir(&format!("r/d{i:03}"));
    }
    fx.root("s");
    for i in 0..MAX_BROWSE {
        fx.dir(&format!("s/d{i:03}"));
    }
    let roots = fx.roots(&["r", "s"]);
    let (entries, more) = browse(&roots, &rp(&root, ""), &HashMap::new(), &HashSet::new()).unwrap();
    assert_eq!(entries.len(), MAX_BROWSE);
    assert_eq!(entries[0].name, "d000");
    assert_eq!(entries[MAX_BROWSE - 1].name, "d255");
    assert!(more);
    assert!(browse_result(root, String::new(), entries, more).is_ok());

    let s = fx.root("s");
    let (entries, more) = browse(&roots, &rp(&s, ""), &HashMap::new(), &HashSet::new()).unwrap();
    assert_eq!(entries.len(), MAX_BROWSE);
    assert!(!more);
}

#[test]
fn browse_marks_git_checkouts_known_workspaces_and_live_ones() {
    let fx = Fx::new();
    let root = fx.root("r");
    let repo = fx.dir("r/repo");
    git(&repo, &["init", "-q"]);
    git(
        &repo,
        &["remote", "add", "origin", "git@github.com:Example/Repo.git"],
    );
    let local = fx.dir("r/local");
    git(&local, &["init", "-q"]);
    fx.dir("r/plain");
    let busy = fx.dir("r/busy");
    let roots = fx.roots(&["r"]);
    let known = HashMap::from([
        (repo.clone(), "ws-aaaaaaaaaaaa".to_string()),
        (busy.clone(), "ws-bbbbbbbbbbbb".to_string()),
    ]);
    let live = HashSet::from([busy.clone()]);
    let (entries, more) = browse(&roots, &rp(&root, ""), &known, &live).unwrap();
    assert!(!more);
    assert_eq!(
        entries,
        vec![
            BrowseEntry {
                name: "busy".to_string(),
                git: false,
                project: None,
                workspace_id: Some("ws-bbbbbbbbbbbb".to_string()),
                in_use: true,
            },
            BrowseEntry {
                name: "local".to_string(),
                git: true,
                project: Some("local:local".to_string()),
                workspace_id: None,
                in_use: false,
            },
            BrowseEntry {
                name: "plain".to_string(),
                git: false,
                project: None,
                workspace_id: None,
                in_use: false,
            },
            BrowseEntry {
                name: "repo".to_string(),
                git: true,
                project: Some("github.com/example/repo".to_string()),
                workspace_id: Some("ws-aaaaaaaaaaaa".to_string()),
                in_use: false,
            },
        ]
    );
    assert!(browse_result(root, String::new(), entries, more).is_ok());
}

#[test]
fn browse_refuses_what_existing_refuses() {
    let fx = Fx::new();
    let root = fx.root("r");
    fx.file("r/file");
    fx.dir("r/.hidden");
    let roots = fx.roots(&["r"]);
    let none = HashMap::new();
    let idle = HashSet::new();
    let refused = |rp: RootPath| browse(&roots, &rp, &none, &idle).unwrap_err();
    assert_eq!(refused(rp("/elsewhere", "")), PathRefusal::UnknownRoot);
    assert_eq!(refused(rp(&root, "..")), PathRefusal::BadPath);
    assert_eq!(refused(rp(&root, ".hidden")), PathRefusal::BadPath);
    assert_eq!(refused(rp(&root, "nope")), PathRefusal::NotFound);
    assert_eq!(refused(rp(&root, "file")), PathRefusal::NotDirectory);
}
