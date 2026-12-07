use super::browse::{Limits, browse, browse_limited};
use super::*;
use atem_client::session::host_work::browse_result;
use atem_client::session::workspace::{BrowseEntry, MAX_BROWSE, RefName, is_workspace_id};
use rusqlite::Connection;
use std::collections::{HashMap, HashSet};
use std::os::unix::fs::{PermissionsExt, symlink};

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

    /// The configured form of `rel`'s directory (absolute), made first.
    fn root(&self, rel: &str) -> String {
        self.dir(rel).to_str().unwrap().to_string()
    }

    /// Roots for `rels`, each made first.
    fn roots(&self, rels: &[&str]) -> Roots {
        let configured: Vec<String> = rels.iter().map(|r| self.root(r)).collect();
        Roots::new(&configured).unwrap()
    }

    fn mode(&self, rel: &str, mode: u32) {
        std::fs::set_permissions(self.base.join(rel), std::fs::Permissions::from_mode(mode))
            .unwrap();
    }

    /// Whether the base's filesystem folds case (macOS's default).
    fn case_insensitive(&self) -> bool {
        let probe = self.dir("case-probe");
        let folded = std::fs::symlink_metadata(self.base.join("CASE-PROBE")).is_ok();
        std::fs::remove_dir(probe).unwrap();
        folded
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

/// This user, with `foreign` read as another user's directories.
fn owner(foreign: &[PathBuf]) -> Owner {
    Owner {
        uid: uid(),
        foreign: foreign.iter().cloned().collect(),
    }
}

fn id_of(dir: &Path) -> DirId {
    DirId::of(&std::fs::symlink_metadata(dir).unwrap())
}

fn ids(n: &[u64]) -> Vec<DirId> {
    n.iter().map(|&ino| DirId { dev: 1, ino }).collect()
}

/// Permission checks don't bind uid 0.
fn root_user() -> bool {
    uid() == 0
}

// --- Roots::new ---

#[test]
fn roots_exist_are_directories_and_have_no_symlinked_component() {
    let fx = Fx::new();
    let good = fx.root("good");
    let roots = Roots::new(std::slice::from_ref(&good)).unwrap();
    assert_eq!(roots.configured(), vec![good]);

    let missing = fx.base.join("missing").to_str().unwrap().to_string();
    let err = Roots::new(std::slice::from_ref(&missing))
        .unwrap_err()
        .to_string();
    assert!(err.contains(&missing), "{err}");
    assert!(err.contains("no such directory"), "{err}");

    let file = fx.file("a-file").to_str().unwrap().to_string();
    let err = Roots::new(std::slice::from_ref(&file))
        .unwrap_err()
        .to_string();
    assert!(
        err.contains(&file) && err.contains("not a directory"),
        "{err}"
    );

    // The root itself a symlink.
    fx.dir("real");
    symlink(fx.base.join("real"), fx.base.join("link")).unwrap();
    let link = fx.base.join("link").to_str().unwrap().to_string();
    let err = Roots::new(std::slice::from_ref(&link))
        .unwrap_err()
        .to_string();
    assert!(err.contains(&link) && err.contains("symlink"), "{err}");

    // A parent of the root a symlink.
    fx.dir("p/inner");
    symlink(fx.base.join("p"), fx.base.join("plink")).unwrap();
    let under = fx.base.join("plink/inner").to_str().unwrap().to_string();
    let err = Roots::new(std::slice::from_ref(&under))
        .unwrap_err()
        .to_string();
    assert!(err.contains(&under) && err.contains("symlink"), "{err}");
}

#[test]
fn roots_are_absolute_or_under_home() {
    let fx = Fx::new();
    let home = fx.dir("home");
    fx.dir("home/Dev/proj");
    let checked =
        |root: &str, home: Option<&Path>| Roots::checked(&[root.into()], home, owner(&[]));
    let roots = checked("~/Dev", Some(&home)).unwrap();
    assert_eq!(roots.configured(), vec!["~/Dev".to_string()]);
    assert_eq!(
        roots.existing(&rp("~/Dev", "proj")).unwrap().dir,
        home.join("Dev/proj")
    );
    let roots = checked("~", Some(&home)).unwrap();
    assert_eq!(roots.existing(&rp("~", "")).unwrap().dir, home);
    // A trailing slash names the same directory.
    let roots = checked("~/Dev/", Some(&home)).unwrap();
    assert_eq!(
        roots.existing(&rp("~/Dev/", "proj")).unwrap().dir,
        home.join("Dev/proj")
    );

    for bad in [
        "Dev",
        "~other/Dev",
        "./Dev",
        "",
        "/a/\nb",
        "~/./Dev",
        "~/Dev/.",
    ] {
        assert!(checked(bad, Some(&home)).is_err(), "{bad:?}");
    }
    // No `.` or `..` component anywhere.
    let home_text = home.to_str().unwrap();
    for bad in [
        format!("{home_text}/../home"),
        format!("{home_text}/./Dev"),
        format!("{home_text}/Dev/."),
    ] {
        assert!(checked(&bad, Some(&home)).is_err(), "{bad:?}");
    }
    // No home: `~` can't be expanded.
    assert!(checked("~/Dev", None).is_err());
}

#[test]
fn roots_and_their_ancestors_have_owners_this_user_trusts() {
    let fx = Fx::new();
    let root = fx.root("r");
    let dir = fx.base.join("r");
    // The root itself another user's.
    let err = Roots::checked(std::slice::from_ref(&root), None, owner(&[dir]))
        .unwrap_err()
        .to_string();
    assert!(err.contains(&root) && err.contains("owned"), "{err}");
    // An ancestor another user's (neither this user nor the system).
    let err = Roots::checked(
        std::slice::from_ref(&root),
        None,
        owner(std::slice::from_ref(&fx.base)),
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("owned"), "{err}");
    assert!(err.contains(fx.base.to_str().unwrap()), "{err}");
}

#[test]
fn roots_and_their_ancestors_are_not_writable_by_others() {
    let fx = Fx::new();
    let root = fx.root("p/r");
    let check = || Roots::new(std::slice::from_ref(&root));
    fx.mode("p", 0o777);
    let err = check().unwrap_err().to_string();
    assert!(err.contains("writable by other users"), "{err}");
    // Sticky (as /tmp is): others can't rename what isn't theirs.
    fx.mode("p", 0o1777);
    check().unwrap();
    // Group write is allowed.
    fx.mode("p", 0o775);
    check().unwrap();
    fx.mode("p/r", 0o777);
    assert!(check().is_err());
    fx.mode("p/r", 0o755);
    fx.mode("p", 0o755);
    check().unwrap();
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

/// Overlap is by identity: two spellings of one directory (another case, a
/// bind mount) are one root.
#[test]
fn roots_overlap_by_identity_whatever_their_spelling() {
    // Crafted chains from `/`: the same directory reached two ways.
    assert_eq!(overlap(&[ids(&[1, 2, 3]), ids(&[1, 9, 3])]), Some((0, 1)));
    // One inside the other, through another spelling of the outer.
    assert_eq!(
        overlap(&[ids(&[1, 2, 3]), ids(&[1, 9, 3, 4])]),
        Some((0, 1))
    );
    assert_eq!(
        overlap(&[ids(&[1, 2, 3, 4]), ids(&[1, 2, 3])]),
        Some((0, 1))
    );
    // Siblings don't.
    assert_eq!(overlap(&[ids(&[1, 2, 3]), ids(&[1, 2, 4])]), None);
    assert_eq!(
        overlap(&[ids(&[1, 5]), ids(&[1, 2, 3]), ids(&[1, 2, 3, 7])]),
        Some((1, 2))
    );

    // On a filesystem that folds case, `Dev` and `dev` are one directory.
    let fx = Fx::new();
    let dev = fx.root("Dev");
    if fx.case_insensitive() {
        let other = fx.base.join("dev").to_str().unwrap().to_string();
        let err = Roots::new(&[dev, other]).unwrap_err().to_string();
        assert!(err.contains("overlap"), "{err}");
    }
}

// --- Roots::existing ---

#[test]
fn existing_takes_a_directory_under_a_root() {
    let fx = Fx::new();
    let root = fx.root("r");
    fx.dir("r/a/b/c");
    let roots = fx.roots(&["r"]);
    let at = roots.existing(&rp(&root, "a/b/c")).unwrap();
    assert_eq!(
        at,
        Resolved {
            root: root.clone(),
            path: "a/b/c".to_string(),
            dir: fx.base.join("r/a/b/c"),
            chain: ["r", "r/a", "r/a/b", "r/a/b/c"]
                .iter()
                .map(|p| id_of(&fx.base.join(p)))
                .collect(),
        }
    );
    assert_eq!(at.id(), id_of(&fx.base.join("r/a/b/c")));
    let at = roots.existing(&rp(&root, "")).unwrap();
    assert_eq!(at.dir, fx.base.join("r"));
    assert_eq!(at.chain, vec![id_of(&fx.base.join("r"))]);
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
    let root = fx.root("r");
    let roots = Roots::checked(std::slice::from_ref(&root), Some(&home), owner(&[])).unwrap();
    assert_eq!(
        roots.existing(&rp(&root, "~/x")),
        Err(PathRefusal::NotFound)
    );
    // A directory named `~` is just a name.
    fx.dir("r/~/x");
    assert_eq!(
        roots.existing(&rp(&root, "~/x")).unwrap().dir,
        fx.base.join("r/~/x")
    );
}

#[test]
fn existing_refuses_a_directory_another_user_owns_under_the_root() {
    let fx = Fx::new();
    let root = fx.root("r");
    fx.dir("r/a/b");
    fx.dir("r/c");
    let mut roots = fx.roots(&["r"]);
    roots.owner.foreign.insert(fx.base.join("r/a"));
    assert_eq!(roots.existing(&rp(&root, "a")), Err(PathRefusal::NotOwned));
    // Nothing past it is reached.
    assert_eq!(
        roots.existing(&rp(&root, "a/b")),
        Err(PathRefusal::NotOwned)
    );
    assert!(roots.existing(&rp(&root, "c")).is_ok());
    // The last only.
    roots.owner.foreign = [fx.base.join("r/a/b")].into();
    assert!(roots.existing(&rp(&root, "a")).is_ok());
    assert_eq!(
        roots.existing(&rp(&root, "a/b")),
        Err(PathRefusal::NotOwned)
    );
}

/// The root's ancestors are checked again at every use, not only at start.
#[test]
fn existing_checks_the_whole_chain_at_each_use() {
    let fx = Fx::new();
    let root = fx.root("p/r");
    fx.dir("p/r/a");
    let mut roots = fx.roots(&["p/r"]);
    assert!(roots.existing(&rp(&root, "a")).is_ok());
    // An ancestor another (non-system) user's now.
    roots.owner.foreign = [fx.base.join("p")].into();
    assert_eq!(roots.existing(&rp(&root, "a")), Err(PathRefusal::NotOwned));
    roots.owner.foreign.clear();
    // The root another user's now.
    roots.owner.foreign = [fx.base.join("p/r")].into();
    assert_eq!(roots.existing(&rp(&root, "a")), Err(PathRefusal::NotOwned));
    roots.owner.foreign.clear();
    // An ancestor writable by others now.
    fx.mode("p", 0o777);
    assert_eq!(roots.existing(&rp(&root, "a")), Err(PathRefusal::Writable));
    fx.mode("p", 0o755);
    // The root replaced by a symlink.
    std::fs::rename(fx.base.join("p/r"), fx.base.join("p/real")).unwrap();
    symlink(fx.base.join("p/real"), fx.base.join("p/r")).unwrap();
    assert_eq!(roots.existing(&rp(&root, "a")), Err(PathRefusal::Symlink));
}

#[test]
fn existing_refuses_a_component_writable_by_others() {
    let fx = Fx::new();
    let root = fx.root("r");
    fx.dir("r/shared/proj");
    let roots = fx.roots(&["r"]);
    fx.mode("r/shared", 0o777);
    assert_eq!(
        roots.existing(&rp(&root, "shared/proj")),
        Err(PathRefusal::Writable)
    );
    assert_eq!(
        roots.existing(&rp(&root, "shared")),
        Err(PathRefusal::Writable)
    );
    fx.mode("r/shared", 0o1777);
    assert!(roots.existing(&rp(&root, "shared/proj")).is_ok());
    fx.mode("r/shared", 0o775);
    assert!(roots.existing(&rp(&root, "shared/proj")).is_ok());
}

#[test]
fn existing_refuses_a_directory_it_cannot_search() {
    if root_user() {
        return;
    }
    let fx = Fx::new();
    let root = fx.root("r");
    fx.dir("r/locked/inner");
    let roots = fx.roots(&["r"]);
    fx.mode("r/locked", 0o600);
    assert_eq!(
        roots.existing(&rp(&root, "locked/inner")),
        Err(PathRefusal::Permission)
    );
    fx.mode("r/locked", 0o755);
}

#[test]
fn refusals_have_fixed_details_of_their_own() {
    let all = [
        PathRefusal::UnknownRoot,
        PathRefusal::BadPath,
        PathRefusal::BadName,
        PathRefusal::NameWithPath,
        PathRefusal::BadRepo,
        PathRefusal::BadId,
        PathRefusal::NotFound,
        PathRefusal::NotDirectory,
        PathRefusal::NotOwned,
        PathRefusal::Symlink,
        PathRefusal::Writable,
        PathRefusal::Permission,
        PathRefusal::Unreadable,
        PathRefusal::Exists,
        PathRefusal::ParentMissing,
    ];
    let details: HashSet<&str> = all.iter().map(PathRefusal::detail).collect();
    assert_eq!(details.len(), all.len());
    for d in details {
        assert!(!d.is_empty() && !d.contains('/'), "{d}");
    }
}

// --- Roots::recorded ---

#[test]
fn recorded_checks_a_record_on_disk_hidden_components_too() {
    let fx = Fx::new();
    let root = fx.root("r");
    fx.dir("r/.scratch/x");
    fx.dir("r/a");
    let mut roots = fx.roots(&["r"]);
    let at = roots.recorded(&root, ".scratch/x").unwrap();
    assert_eq!(at.dir, fx.base.join("r/.scratch/x"));
    assert_eq!(at.id(), id_of(&fx.base.join("r/.scratch/x")));
    assert_eq!(
        roots.recorded(&root, "a").unwrap().id(),
        roots.existing(&rp(&root, "a")).unwrap().id()
    );
    assert_eq!(roots.recorded(&root, "../x"), Err(PathRefusal::BadPath));
    assert_eq!(roots.recorded(&root, "gone"), Err(PathRefusal::NotFound));
    assert_eq!(
        roots.recorded("/elsewhere", "a"),
        Err(PathRefusal::UnknownRoot)
    );
    roots.owner.foreign = [fx.base.join("r/a")].into();
    assert_eq!(roots.recorded(&root, "a"), Err(PathRefusal::NotOwned));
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
        Err(PathRefusal::NameWithPath)
    );
}

#[test]
fn new_spot_refuses_a_parent_another_user_owns_or_others_can_write() {
    let fx = Fx::new();
    let root = fx.root("r");
    fx.dir("r/theirs");
    fx.dir("r/shared");
    let mut roots = fx.roots(&["r"]);
    roots.owner.foreign = [fx.base.join("r/theirs")].into();
    let ws = new_workspace_id();
    assert_eq!(
        roots.new_spot(Some(&rp(&root, "theirs/new")), None, None, &ws),
        Err(PathRefusal::NotOwned)
    );
    fx.mode("r/shared", 0o777);
    assert_eq!(
        roots.new_spot(Some(&rp(&root, "shared/new")), None, None, &ws),
        Err(PathRefusal::Writable)
    );
    if !root_user() {
        // A parent this user can't search: what's in it can't be told.
        fx.mode("r/shared", 0o600);
        assert_eq!(
            roots.new_spot(Some(&rp(&root, "shared/new")), None, None, &ws),
            Err(PathRefusal::Permission)
        );
    }
    fx.mode("r/shared", 0o755);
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
            Err(PathRefusal::BadName),
            "{name:?}"
        );
    }
    assert_eq!(
        roots.new_spot(None, None, Some("Not A Repo"), ws),
        Err(PathRefusal::BadRepo)
    );
    assert_eq!(
        roots.new_spot(None, None, None, "ses-abcdefgh2345"),
        Err(PathRefusal::BadId)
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

// --- Roots::locate ---

#[test]
fn locate_finds_the_root_and_relative_path() {
    let fx = Fx::new();
    let first = fx.root("first");
    let second = fx.root("second");
    fx.dir("first/a/b");
    fx.dir("first/.scratch/x");
    fx.dir("second/x");
    fx.dir("outside");
    symlink(fx.base.join("first/a"), fx.base.join("first/link")).unwrap();
    let mut roots = fx.roots(&["first", "second"]);
    let at = roots.locate(&fx.base.join("first/a/b")).unwrap();
    assert_eq!(
        (at.root.as_str(), at.path.as_str()),
        (first.as_str(), "a/b")
    );
    assert_eq!(at.id(), id_of(&fx.base.join("first/a/b")));
    assert_eq!(at.chain.len(), 3);
    let at = roots.locate(&fx.base.join("first")).unwrap();
    assert_eq!((at.root.as_str(), at.path.as_str()), (first.as_str(), ""));
    let at = roots.locate(&fx.base.join("second/x")).unwrap();
    assert_eq!((at.root.as_str(), at.path.as_str()), (second.as_str(), "x"));
    // A hidden component: a session there belongs to no workspace.
    assert_eq!(roots.locate(&fx.base.join("first/.scratch")), None);
    assert_eq!(roots.locate(&fx.base.join("first/.scratch/x")), None);
    assert_eq!(roots.locate(&fx.base.join("outside")), None);
    assert_eq!(roots.locate(&fx.base), None);
    assert_eq!(roots.locate(&fx.base.join("first/nope")), None);
    assert_eq!(roots.locate(&fx.base.join("first/link/b")), None);
    assert_eq!(roots.locate(&fx.base.join("first/a/../a/b")), None);
    assert_eq!(roots.locate(Path::new("first/a")), None);
    // A sibling whose name starts with the root's is not under it.
    fx.dir("firstly");
    assert_eq!(roots.locate(&fx.base.join("firstly")), None);
    // Another user's directory on the way.
    roots.owner.foreign = [fx.base.join("first/a")].into();
    assert_eq!(roots.locate(&fx.base.join("first/a/b")), None);
}

#[test]
fn locate_finds_a_root_through_another_spelling() {
    let fx = Fx::new();
    let root = fx.root("Dev");
    fx.dir("Dev/proj");
    if !fx.case_insensitive() {
        return;
    }
    let roots = fx.roots(&["Dev"]);
    let at = roots.locate(&fx.base.join("dev/proj")).unwrap();
    assert_eq!(
        (at.root.as_str(), at.path.as_str()),
        (root.as_str(), "proj")
    );
    assert_eq!(at.id(), id_of(&fx.base.join("Dev/proj")));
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

/// A checkout Git hangs on: its `HEAD` a FIFO nobody writes.
fn hanging_checkout(dir: &Path) {
    std::fs::create_dir_all(dir.join(".git/objects")).unwrap();
    std::fs::create_dir_all(dir.join(".git/refs")).unwrap();
    let head = std::ffi::CString::new(dir.join(".git/HEAD").to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(head.as_ptr(), 0o600) }, 0);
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
    // Inside a repository: the repository's.
    let sub = fx.dir("repo/sub");
    assert_eq!(project_key(&sub), "github.com/example/repo");
    // No origin: the repository root's folder.
    let local = fx.dir("Local");
    git(&local, &["init", "-q"]);
    let inner = fx.dir("Local/inner");
    assert_eq!(project_key(&inner), "local:Local");
    assert_eq!(
        project_key(&repo),
        crate::memory::project::project_key_for(&repo)
    );
    assert_eq!(
        project_key(&inner),
        crate::memory::project::project_key_for(&inner)
    );
}

#[test]
fn project_keys_never_wait_for_a_hanging_git() {
    let fx = Fx::new();
    let stuck = fx.base.join("Stuck");
    hanging_checkout(&stuck);
    let started = Instant::now();
    assert_eq!(
        project_key_bounded(&stuck, Duration::from_millis(300)),
        "local:Stuck"
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn git_runs_bounded() {
    let fx = Fx::new();
    let repo = fx.dir("repo");
    git(&repo, &["init", "-q"]);
    assert_eq!(
        git::run(
            &repo,
            &["rev-parse", "--is-inside-work-tree"],
            Duration::from_secs(10)
        )
        .unwrap()
        .trim(),
        "true"
    );
    match git::run(&repo, &["no-such-command"], Duration::from_secs(10)) {
        Err(git::GitError::Failed {
            code: Some(_),
            stderr,
        }) => {
            assert!(!stderr.is_empty())
        }
        other => panic!("{other:?}"),
    }
    let stuck = fx.base.join("stuck");
    hanging_checkout(&stuck);
    let started = Instant::now();
    assert!(matches!(
        git::run(&stuck, &["status"], Duration::from_millis(300)),
        Err(git::GitError::Timeout)
    ));
    assert!(started.elapsed() < Duration::from_secs(5));
    // Output is bounded, the rest read and dropped.
    let big = vec![b'x'; git::MAX_OUTPUT * 3];
    assert_eq!(
        git::read_bounded(&big[..], git::MAX_OUTPUT).len(),
        git::MAX_OUTPUT
    );
    assert_eq!(git::read_bounded(&b"abc"[..], git::MAX_OUTPUT), b"abc");
}

// --- the store ---

fn db() -> Connection {
    let db = Connection::open_in_memory().unwrap();
    prepare(&db).unwrap();
    // Twice: made if missing.
    prepare(&db).unwrap();
    db
}

fn dir_id(ino: u64) -> DirId {
    DirId { dev: 7, ino }
}

/// A resolved directory with a crafted chain (`ids` from the root down).
fn at(root: &str, path: &str, chain: &[u64]) -> Resolved {
    Resolved {
        root: root.to_string(),
        path: path.to_string(),
        dir: PathBuf::from("/nowhere").join(path),
        chain: chain.iter().map(|&ino| dir_id(ino)).collect(),
    }
}

fn created(id: &str, path: &str, ino: u64) -> WorkspaceRow {
    WorkspaceRow {
        id: id.to_string(),
        root: "~/Dev".to_string(),
        path: path.to_string(),
        dir_id: dir_id(ino),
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
fn the_store_records_a_directory_once_whatever_spells_it() {
    let db = db();
    let store = WorkspaceStore::new(&db);
    let row = store
        .record_existing(&at("~/Dev", "proj", &[1, 2]), "local:proj", 1_000)
        .unwrap();
    assert!(is_workspace_id(&row.id));
    assert_eq!(
        row,
        WorkspaceRow {
            id: row.id.clone(),
            root: "~/Dev".to_string(),
            path: "proj".to_string(),
            dir_id: dir_id(2),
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
    // Again, and through another spelling: the same record, as first
    // recorded.
    assert_eq!(
        store
            .record_existing(&at("~/Dev", "proj", &[1, 2]), "local:proj", 2_000)
            .unwrap(),
        row
    );
    assert_eq!(
        store
            .record_existing(&at("~/Dev", "PROJ", &[1, 2]), "local:PROJ", 3_000)
            .unwrap(),
        row
    );
    assert_eq!(store.by_id(&row.id).unwrap(), Some(row.clone()));
    assert_eq!(store.by_dir(dir_id(2)).unwrap(), Some(row.clone()));
    assert_eq!(store.by_dir(dir_id(3)).unwrap(), None);
    assert_eq!(store.by_id("ws-aaaaaaaaaaaa").unwrap(), None);
    // The root itself is a place too.
    let at_root = store
        .record_existing(&at("~/Dev", "", &[1]), "local:Dev", 3_000)
        .unwrap();
    assert_ne!(at_root.id, row.id);
    assert_eq!(store.created_count().unwrap(), 0);
}

#[test]
fn recording_inside_a_created_workspace_is_that_workspace() {
    let db = db();
    let store = WorkspaceStore::new(&db);
    let ws = created("ws-aaaaaaaaaaaa", "a/ws", 3);
    store.insert_created(&ws).unwrap();
    // Its own directory, through any spelling, and anything inside it.
    for (path, chain) in [
        ("a/ws", &[1u64, 2, 3][..]),
        ("A/WS", &[1, 2, 3]),
        ("a/ws/sub/x", &[1, 2, 3, 4, 5]),
    ] {
        assert_eq!(
            store
                .record_existing(&at("~/Dev", path, chain), "local:x", 5)
                .unwrap(),
            ws,
            "{path}"
        );
    }
    assert_eq!(store.list().unwrap(), vec![ws]);
}

#[test]
fn the_store_keeps_one_live_record_per_directory() {
    let db = db();
    let store = WorkspaceStore::new(&db);
    let a = created("ws-aaaaaaaaaaaa", "a", 2);
    store.insert_created(&a).unwrap();
    assert_eq!(store.by_id(&a.id).unwrap(), Some(a.clone()));
    assert_eq!(store.by_dir(dir_id(2)).unwrap(), Some(a.clone()));
    // Another live record of the same directory is refused, however it's
    // spelled.
    assert!(
        store
            .insert_created(&created("ws-bbbbbbbbbbbb", "A", 2))
            .is_err()
    );
    // Deleted, the directory is free again.
    store
        .set_state(&a.id, WorkspaceState::Deleted, Some("expired"))
        .unwrap();
    assert_eq!(store.by_dir(dir_id(2)).unwrap(), None);
    let deleted = store.by_id(&a.id).unwrap().unwrap();
    assert_eq!(deleted.state, WorkspaceState::Deleted);
    assert_eq!(deleted.reason.as_deref(), Some("expired"));
    store
        .insert_created(&created("ws-bbbbbbbbbbbb", "a", 2))
        .unwrap();
    assert_eq!(
        store.by_dir(dir_id(2)).unwrap().unwrap().id,
        "ws-bbbbbbbbbbbb"
    );
    // An id is never taken twice.
    assert!(
        store
            .insert_created(&created("ws-bbbbbbbbbbbb", "b", 9))
            .is_err()
    );
    // An existing workspace has no repo, ref or creator.
    let mut bad = created("ws-cccccccccccc", "c", 10);
    bad.kind = WorkspaceKind::Existing;
    assert!(store.insert_created(&bad).is_err());
}

#[test]
fn the_store_lists_and_counts_live_records() {
    let db = db();
    let store = WorkspaceStore::new(&db);
    store
        .insert_created(&created("ws-cccccccccccc", "c", 3))
        .unwrap();
    store
        .insert_created(&created("ws-aaaaaaaaaaaa", "a", 1))
        .unwrap();
    store
        .insert_created(&created("ws-dddddddddddd", "d", 4))
        .unwrap();
    let existing = store
        .record_existing(&at("~/Dev", "e", &[0, 5]), "local:e", 1)
        .unwrap();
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
fn the_store_leaves_out_a_record_it_cannot_read() {
    let db = db();
    let store = WorkspaceStore::new(&db);
    let good = created("ws-aaaaaaaaaaaa", "a", 1);
    store.insert_created(&good).unwrap();
    // Rows the schema takes but this build doesn't: an id, a path and a
    // project of no form.
    for (id, path, project, ino) in [
        ("ws-NOTANID0000", "b", "local:b", 2),
        ("ws-bbbbbbbbbbbb", "../b", "local:b", 3),
        ("ws-cccccccccccc", "c", "local:\nc", 4),
    ] {
        db.execute(
            "INSERT INTO workspaces(id, root, path, dev, ino, kind, project, state,
                created_at, last_used, agent_config)
            VALUES(?1, '~/Dev', ?2, 7, ?3, 'existing', ?4, 'ready', 1, 1, 1)",
            rusqlite::params![id, path, ino, project],
        )
        .unwrap();
    }
    assert_eq!(store.list().unwrap(), vec![good]);
    assert!(store.by_id("ws-bbbbbbbbbbbb").is_err());
    assert!(store.by_dir(dir_id(4)).is_err());
}

#[test]
fn the_store_touches_forward_only() {
    let db = db();
    let store = WorkspaceStore::new(&db);
    let row = store
        .record_existing(&at("~/Dev", "p", &[0, 1]), "local:p", 1_000)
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
    let ws = created("ws-aaaaaaaaaaaa", "a/ws", 3);
    store.insert_created(&ws).unwrap();
    store
        .record_existing(&at("~/Dev", "b", &[1, 8]), "local:b", 1)
        .unwrap();
    let mut gone = created("ws-gggggggggggg", "gone", 9);
    gone.state = WorkspaceState::Deleted;
    store.insert_created(&gone).unwrap();
    let chain = |inos: &[u64]| inos.iter().map(|&i| dir_id(i)).collect::<Vec<_>>();
    assert_eq!(
        store.enclosing(&chain(&[1, 2, 3])).unwrap(),
        Some(ws.clone())
    );
    assert_eq!(
        store.enclosing(&chain(&[1, 2, 3, 4, 5])).unwrap(),
        Some(ws.clone())
    );
    // Another root reaching it (a bind mount, another spelling).
    assert_eq!(
        store.enclosing(&chain(&[20, 3, 4])).unwrap(),
        Some(ws.clone())
    );
    for inos in [
        &[1u64, 2][..],
        &[1],
        &[1, 2, 6],
        &[1, 8],
        &[1, 8, 4],
        &[1, 9],
    ] {
        assert_eq!(store.enclosing(&chain(inos)).unwrap(), None, "{inos:?}");
    }
    // The outermost first.
    store
        .insert_created(&created("ws-iiiiiiiiiiii", "a/ws/inner", 4))
        .unwrap();
    assert_eq!(
        store.enclosing(&chain(&[1, 2, 3, 4])).unwrap(),
        Some(ws.clone())
    );
    assert_eq!(
        store.enclosing(&chain(&[1, 4])).unwrap().unwrap().id,
        "ws-iiiiiiiiiiii"
    );
}

/// On disk: a created workspace reached through another spelling of its
/// path is that workspace.
#[test]
fn a_created_workspace_is_found_through_another_spelling() {
    let fx = Fx::new();
    let root = fx.root("r");
    let dir = fx.dir("r/a/ws/sub");
    let roots = fx.roots(&["r"]);
    let db = db();
    let store = WorkspaceStore::new(&db);
    let ws_at = roots.existing(&rp(&root, "a/ws")).unwrap();
    let mut ws = created("ws-aaaaaaaaaaaa", "a/ws", 0);
    ws.root = root.clone();
    ws.dir_id = ws_at.id();
    store.insert_created(&ws).unwrap();
    let inside = roots.existing(&rp(&root, "a/ws/sub")).unwrap();
    assert_eq!(inside.dir, dir);
    assert_eq!(store.enclosing(&inside.chain).unwrap(), Some(ws.clone()));
    if fx.case_insensitive() {
        let alias = roots.existing(&rp(&root, "A/WS")).unwrap();
        assert_eq!(alias.id(), ws.dir_id);
        assert_eq!(store.enclosing(&alias.chain).unwrap(), Some(ws.clone()));
        assert_eq!(store.record_existing(&alias, "local:WS", 1).unwrap(), ws);
    }
}

#[test]
fn the_workspace_db_is_a_private_file_of_its_own() {
    let fx = Fx::new();
    let state = fx.dir("state");
    let wdb = WorkspaceDb::open(&state).unwrap();
    let row = wdb
        .store()
        .record_existing(&at("~/Dev", "p", &[0, 1]), "local:p", 1)
        .unwrap();
    drop(wdb);
    let meta = std::fs::symlink_metadata(state.join(DB_FILE)).unwrap();
    assert_eq!(meta.mode() & 0o777, 0o600);
    // Kept across an open, and by a second connection.
    let wdb = WorkspaceDb::open(&state).unwrap();
    let other = WorkspaceDb::open(&state).unwrap();
    assert_eq!(wdb.store().by_id(&row.id).unwrap(), Some(row.clone()));
    assert_eq!(
        other
            .store()
            .record_existing(&at("~/Dev", "P", &[0, 1]), "local:P", 2)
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

// --- browse ---

fn names(entries: &[BrowseEntry]) -> Vec<&str> {
    entries.iter().map(|e| e.name.as_str()).collect()
}

fn none() -> (HashMap<DirId, String>, HashSet<DirId>) {
    (HashMap::new(), HashSet::new())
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
    let (known, live) = none();
    let (entries, more) = browse(&roots, &rp(&root, ""), &known, &live).unwrap();
    assert_eq!(names(&entries), vec!["C", "a", "a b", "b", "x", "\u{e4}"]);
    assert!(!more);
    assert!(entries.iter().all(|e| !e.git && e.project.is_none()));
    assert!(browse_result(root.clone(), String::new(), entries, more).is_ok());

    let (entries, more) = browse(&roots, &rp(&root, "x"), &known, &live).unwrap();
    assert_eq!(names(&entries), vec!["y"]);
    assert!(!more);
}

#[test]
fn browse_leaves_out_what_a_request_there_would_be_refused() {
    let fx = Fx::new();
    let root = fx.root("r");
    for name in ["mine", "theirs", "shared", "sticky", "group"] {
        fx.dir(&format!("r/{name}"));
    }
    fx.mode("r/shared", 0o777);
    fx.mode("r/sticky", 0o1777);
    fx.mode("r/group", 0o775);
    let mut roots = fx.roots(&["r"]);
    roots.owner.foreign = [fx.base.join("r/theirs")].into();
    let (known, live) = none();
    let (entries, more) = browse(&roots, &rp(&root, ""), &known, &live).unwrap();
    assert_eq!(names(&entries), vec!["group", "mine", "sticky"]);
    assert!(!more);
}

#[test]
fn browse_lists_at_most_the_first_256() {
    let fx = Fx::new();
    let root = fx.root("r");
    for i in 0..300 {
        fx.dir(&format!("r/d{i:03}"));
    }
    let s = fx.root("s");
    for i in 0..MAX_BROWSE {
        fx.dir(&format!("s/d{i:03}"));
    }
    // Beside the 256: only what isn't listed anyway.
    fx.dir("s/.zz");
    fx.file("s/zzz");
    symlink(fx.base.join("s/d000"), fx.base.join("s/zlink")).unwrap();
    let roots = fx.roots(&["r", "s"]);
    let (known, live) = none();
    let (entries, more) = browse(&roots, &rp(&root, ""), &known, &live).unwrap();
    assert_eq!(entries.len(), MAX_BROWSE);
    assert_eq!(entries[0].name, "d000");
    assert_eq!(entries[MAX_BROWSE - 1].name, "d255");
    assert!(more);
    assert!(browse_result(root, String::new(), entries, more).is_ok());

    let (entries, more) = browse(&roots, &rp(&s, ""), &known, &live).unwrap();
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
        (id_of(&repo), "ws-aaaaaaaaaaaa".to_string()),
        (id_of(&busy), "ws-bbbbbbbbbbbb".to_string()),
        // A value of no form is no workspace.
        (id_of(&local), "not-an-id".to_string()),
    ]);
    let live = HashSet::from([id_of(&busy)]);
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
fn browse_never_waits_for_git_past_its_deadline() {
    let fx = Fx::new();
    let root = fx.root("r");
    for name in ["s1", "s2", "s3", "s4"] {
        hanging_checkout(&fx.base.join("r").join(name));
    }
    let roots = fx.roots(&["r"]);
    let (known, live) = none();
    let limits = Limits {
        per_call: Duration::from_millis(400),
        overall: Duration::from_millis(600),
        workers: 2,
    };
    let started = Instant::now();
    let (entries, more) = browse_limited(&roots, &rp(&root, ""), &known, &live, limits).unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    assert!(!more);
    assert_eq!(names(&entries), vec!["s1", "s2", "s3", "s4"]);
    for e in &entries {
        assert!(e.git);
        assert_eq!(
            e.project.as_deref(),
            Some(format!("local:{}", e.name).as_str())
        );
    }
}

#[test]
fn browse_refuses_what_existing_refuses() {
    let fx = Fx::new();
    let root = fx.root("r");
    fx.file("r/file");
    fx.dir("r/.hidden");
    fx.dir("r/theirs");
    let mut roots = fx.roots(&["r"]);
    roots.owner.foreign = [fx.base.join("r/theirs")].into();
    let (known, live) = none();
    let refused = |rp: RootPath| browse(&roots, &rp, &known, &live).unwrap_err();
    assert_eq!(refused(rp("/elsewhere", "")), PathRefusal::UnknownRoot);
    assert_eq!(refused(rp(&root, "..")), PathRefusal::BadPath);
    assert_eq!(refused(rp(&root, ".hidden")), PathRefusal::BadPath);
    assert_eq!(refused(rp(&root, "nope")), PathRefusal::NotFound);
    assert_eq!(refused(rp(&root, "file")), PathRefusal::NotDirectory);
    assert_eq!(refused(rp(&root, "theirs")), PathRefusal::NotOwned);
}
