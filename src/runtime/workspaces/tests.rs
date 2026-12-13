use super::browse::{Limits, browse, browse_limited};
use super::*;
use atem_client::session::host_work::browse_result;
use atem_client::session::workspace::{BrowseEntry, MAX_BROWSE, is_workspace_id};
use std::collections::{HashMap, HashSet};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};

/// A temp profile and a temp directory whose path has no symlinked
/// component (canonical: macOS's `/var` is one).
pub(super) struct Fx {
    pub(super) base: PathBuf,
    _tmp: tempfile::TempDir,
    _scope: crate::test_profile::Scope,
    _profile: tempfile::TempDir,
}

impl Fx {
    pub(super) fn new() -> Fx {
        let (profile, scope) = crate::test_profile::temp();
        let tmp = tempfile::Builder::new()
            .prefix("atem-ws")
            .tempdir()
            .unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        // Whatever the umask (002 makes it group-writable).
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
        Fx {
            base,
            _tmp: tmp,
            _scope: scope,
            _profile: profile,
        }
    }

    /// `rel` under the base, made with its parents, 0755 whatever the
    /// umask.
    pub(super) fn dir(&self, rel: &str) -> PathBuf {
        let dir = self.base.join(rel);
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(&dir)
            .unwrap();
        dir
    }

    pub(super) fn file(&self, rel: &str) -> PathBuf {
        let file = self.base.join(rel);
        std::fs::write(&file, b"x").unwrap();
        file
    }

    /// The configured form of `rel`'s directory (absolute), made first.
    pub(super) fn root(&self, rel: &str) -> String {
        self.dir(rel).to_str().unwrap().to_string()
    }

    /// A `runtime.toml` in `<base>/<rel>` (made first; version 2) with
    /// `root` its one root, listing repo `repo` at `url` with every ref, its
    /// agent configuration off: what a preparation reads again
    /// (`CreatePlan::config_dir`). Its directory.
    pub(super) fn repo_config(&self, rel: &str, root: &str, repo: &str, url: &str) -> PathBuf {
        let dir = self.dir(rel);
        let path = dir.join("runtime.toml");
        std::fs::write(
            &path,
            format!(
                "version = 2\n[workspaces]\nroots = [{root:?}]\n[[repos]]\nrepo = \"{repo}\"\n\
                 url = \"{url}\"\nrefs = [\"*\"]\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        dir
    }

    /// Roots for `rels`, each made first, checked by [`checker`].
    pub(super) fn roots(&self, rels: &[&str]) -> Roots {
        let configured: Vec<String> = rels.iter().map(|r| self.root(r)).collect();
        Roots::checked(&configured, None, checker(&[])).unwrap()
    }

    pub(super) fn mode(&self, rel: &str, mode: u32) {
        std::fs::set_permissions(self.base.join(rel), std::fs::Permissions::from_mode(mode))
            .unwrap();
    }

    /// Whether the base's filesystem folds case (macOS's default).
    pub(super) fn case_insensitive(&self) -> bool {
        let probe = self.dir("case-probe");
        let folded = std::fs::symlink_metadata(self.base.join("CASE-PROBE")).is_ok();
        std::fs::remove_dir(probe).unwrap();
        folded
    }
}

pub(super) fn rp(root: &str, path: &str) -> RootPath {
    RootPath {
        root: root.to_string(),
        path: path.to_string(),
    }
}

pub(super) fn uid() -> u32 {
    unsafe { libc::getuid() }
}

pub(super) fn gid() -> u32 {
    unsafe { libc::getgid() }
}

/// This user, whose process group counts as its private group (so the
/// tests don't depend on the account's groups), with `foreign` read as
/// another user's directories.
pub(super) fn checker(foreign: &[PathBuf]) -> Checker {
    Checker {
        uid: uid(),
        private_gid: Some(gid()),
        foreign: foreign.iter().cloned().collect(),
        renumbered: HashMap::new(),
    }
}

pub(super) fn id_of(dir: &Path) -> DirId {
    DirId::of(&std::fs::symlink_metadata(dir).unwrap())
}

/// A crafted identity (no birth time).
pub(super) fn dir_id(ino: u64) -> DirId {
    DirId {
        dev: 7,
        ino,
        born: None,
    }
}

fn ids(n: &[u64]) -> Vec<DirId> {
    n.iter().map(|&ino| dir_id(ino)).collect()
}

/// Permission checks don't bind uid 0.
pub(super) fn root_user() -> bool {
    uid() == 0
}

// --- identities ---

#[test]
fn identities_compare_birth_times_when_both_have_one() {
    let at = |dev, ino, born| DirId { dev, ino, born };
    assert!(at(1, 2, Some(3)).same(&at(1, 2, Some(3))));
    assert!(at(1, 2, None).same(&at(1, 2, Some(3))));
    assert!(at(1, 2, Some(3)).same(&at(1, 2, None)));
    assert!(!at(1, 2, Some(3)).same(&at(1, 2, Some(4))));
    assert!(!at(1, 2, None).same(&at(9, 2, None)));
    assert!(!at(1, 2, None).same(&at(1, 9, None)));
    let fx = Fx::new();
    let dir = fx.dir("d");
    assert!(id_of(&dir).same(&id_of(&dir)));
    // Birth times only on Linux (APFS never reuses an inode; copies set
    // birth times back).
    if !cfg!(target_os = "linux") {
        assert_eq!(id_of(&dir).born, None);
    }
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
        |root: &str, home: Option<&Path>| Roots::checked(&[root.into()], home, checker(&[]));
    let roots = checked("~/Dev", Some(&home)).unwrap();
    assert_eq!(roots.configured(), vec!["~/Dev".to_string()]);
    assert_eq!(
        roots.existing(&rp("~/Dev", "proj")).unwrap().dir(),
        home.join("Dev/proj")
    );
    let roots = checked("~", Some(&home)).unwrap();
    assert_eq!(roots.existing(&rp("~", "")).unwrap().dir(), home);
    // A trailing slash names the same directory.
    let roots = checked("~/Dev/", Some(&home)).unwrap();
    assert_eq!(
        roots.existing(&rp("~/Dev/", "proj")).unwrap().dir(),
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
    let err = Roots::checked(std::slice::from_ref(&root), None, checker(&[dir]))
        .unwrap_err()
        .to_string();
    assert!(err.contains(&root) && err.contains("owned"), "{err}");
    // An ancestor another user's (neither this user nor the system).
    let err = Roots::checked(
        std::slice::from_ref(&root),
        None,
        checker(std::slice::from_ref(&fx.base)),
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("owned"), "{err}");
    assert!(err.contains(fx.base.to_str().unwrap()), "{err}");
}

#[test]
fn a_root_is_writable_by_no_one_else_its_ancestors_only_when_sticky() {
    let fx = Fx::new();
    let root = fx.root("p/r");
    let with = |private_gid: Option<u32>| {
        let mut c = checker(&[]);
        c.private_gid = private_gid;
        Roots::checked(std::slice::from_ref(&root), None, c)
    };
    // An ancestor: others' write, or a group's other than this user's
    // private group, only when sticky (as /tmp).
    fx.mode("p", 0o777);
    let err = with(Some(gid())).unwrap_err().to_string();
    assert!(err.contains("writable by other users"), "{err}");
    fx.mode("p", 0o1777);
    with(None).unwrap();
    fx.mode("p", 0o775);
    assert!(with(None).is_err());
    assert!(with(Some(gid().wrapping_add(1))).is_err());
    with(Some(gid())).unwrap();
    fx.mode("p", 0o1775);
    with(None).unwrap();
    fx.mode("p", 0o755);
    // The root itself: never others', sticky or not; its group only when
    // that's this user's private group.
    fx.mode("p/r", 0o777);
    assert!(with(Some(gid())).is_err());
    fx.mode("p/r", 0o1777);
    assert!(with(Some(gid())).is_err());
    fx.mode("p/r", 0o775);
    with(Some(gid())).unwrap();
    assert!(with(None).is_err());
    assert!(with(Some(gid().wrapping_add(1))).is_err());
    fx.mode("p/r", 0o755);
    with(None).unwrap();
}

#[test]
fn a_private_group_is_named_as_its_user_with_no_other_member() {
    assert!(is_private(b"ann", &[], b"ann"));
    assert!(is_private(b"ann", &[b"ann"], b"ann"));
    assert!(!is_private(b"ann", &[b"ann", b"bob"], b"ann"));
    assert!(!is_private(b"ann", &[b"bob"], b"ann"));
    assert!(!is_private(b"staff", &[], b"ann"));
}

#[test]
fn private_groups_are_named_as_their_user() {
    // Whatever this account's groups, the answer is its primary group or
    // none.
    if let Some(found) = private_gid(uid()) {
        assert_eq!(found, gid());
    }
    // No such user.
    assert_eq!(private_gid(u32::MAX - 7), None);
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
    // Through the identity seam: `b` is `a` under another name.
    let fx = Fx::new();
    let a = fx.root("a");
    let b = fx.root("b");
    let mut c = checker(&[]);
    c.renumbered
        .insert(fx.base.join("b"), id_of(&fx.base.join("a")));
    assert!(Roots::checked(&[a.clone(), b], None, c).is_err());

    // On a filesystem that folds case, `Dev` and `dev` are one directory.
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
    assert_eq!(at.root(), root);
    assert_eq!(at.path(), "a/b/c");
    assert_eq!(at.dir(), fx.base.join("r/a/b/c"));
    assert_eq!(
        at.chain(),
        ["r", "r/a", "r/a/b", "r/a/b/c"]
            .iter()
            .map(|p| id_of(&fx.base.join(p)))
            .collect::<Vec<_>>()
    );
    assert_eq!(at.id(), id_of(&fx.base.join("r/a/b/c")));
    let from_slash = at.dirs_from_slash();
    assert_eq!(from_slash.first().unwrap(), Path::new("/"));
    assert_eq!(from_slash.last().unwrap(), &fx.base.join("r/a/b/c"));
    assert_eq!(
        from_slash.len(),
        fx.base.join("r/a/b/c").components().count()
    );
    let at = roots.existing(&rp(&root, "")).unwrap();
    assert_eq!(at.dir(), fx.base.join("r"));
    assert_eq!(at.chain(), [id_of(&fx.base.join("r"))]);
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
    let roots = Roots::checked(std::slice::from_ref(&root), Some(&home), checker(&[])).unwrap();
    assert_eq!(
        roots.existing(&rp(&root, "~/x")),
        Err(PathRefusal::NotFound)
    );
    // A directory named `~` is just a name.
    fx.dir("r/~/x");
    assert_eq!(
        roots.existing(&rp(&root, "~/x")).unwrap().dir(),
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
    roots.checker.foreign.insert(fx.base.join("r/a"));
    assert_eq!(roots.existing(&rp(&root, "a")), Err(PathRefusal::NotOwned));
    // Nothing past it is reached.
    assert_eq!(
        roots.existing(&rp(&root, "a/b")),
        Err(PathRefusal::NotOwned)
    );
    assert!(roots.existing(&rp(&root, "c")).is_ok());
    // The last only.
    roots.checker.foreign = [fx.base.join("r/a/b")].into();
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
    roots.checker.foreign = [fx.base.join("p")].into();
    assert_eq!(roots.existing(&rp(&root, "a")), Err(PathRefusal::NotOwned));
    // The root another user's now.
    roots.checker.foreign = [fx.base.join("p/r")].into();
    assert_eq!(roots.existing(&rp(&root, "a")), Err(PathRefusal::NotOwned));
    roots.checker.foreign.clear();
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
fn existing_refuses_a_directory_others_may_write_under_the_root() {
    let fx = Fx::new();
    let root = fx.root("r");
    fx.dir("r/shared/proj");
    let mut roots = fx.roots(&["r"]);
    let refused = |roots: &Roots, path: &str| roots.existing(&rp(&root, path)).err();
    // Others: refused, sticky or not, the directory itself or above it.
    for mode in [0o777, 0o1777, 0o757] {
        fx.mode("r/shared", mode);
        assert_eq!(refused(&roots, "shared"), Some(PathRefusal::Writable));
        assert_eq!(refused(&roots, "shared/proj"), Some(PathRefusal::Writable));
    }
    fx.mode("r/shared", 0o755);
    fx.mode("r/shared/proj", 0o1777);
    assert_eq!(refused(&roots, "shared/proj"), Some(PathRefusal::Writable));
    fx.mode("r/shared/proj", 0o755);
    // Its group: only this user's private group.
    fx.mode("r/shared", 0o775);
    assert_eq!(refused(&roots, "shared/proj"), None);
    roots.checker.private_gid = None;
    assert_eq!(refused(&roots, "shared/proj"), Some(PathRefusal::Writable));
    roots.checker.private_gid = Some(gid().wrapping_add(1));
    assert_eq!(refused(&roots, "shared/proj"), Some(PathRefusal::Writable));
    fx.mode("r/shared", 0o755);
    assert_eq!(refused(&roots, "shared/proj"), None);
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
    assert_eq!(at.dir(), fx.base.join("r/.scratch/x"));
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
    roots.checker.foreign = [fx.base.join("r/a")].into();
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
    roots.checker.foreign = [fx.base.join("r/theirs")].into();
    let ws = new_workspace_id();
    assert_eq!(
        roots.new_spot(Some(&rp(&root, "theirs/new")), None, None, &ws),
        Err(PathRefusal::NotOwned)
    );
    for mode in [0o777, 0o1777] {
        fx.mode("r/shared", mode);
        assert_eq!(
            roots.new_spot(Some(&rp(&root, "shared/new")), None, None, &ws),
            Err(PathRefusal::Writable)
        );
    }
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
    assert_eq!((at.root(), at.path()), (first.as_str(), "a/b"));
    assert_eq!(at.id(), id_of(&fx.base.join("first/a/b")));
    assert_eq!(at.chain().len(), 3);
    // A root itself is never a workspace (review M5).
    assert_eq!(roots.locate(&fx.base.join("first")), None);
    assert!(roots.is_root(&fx.base.join("first")));
    assert!(!roots.is_root(&fx.base.join("first/a")));
    let at = roots.locate(&fx.base.join("second/x")).unwrap();
    assert_eq!((at.root(), at.path()), (second.as_str(), "x"));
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
    roots.checker.foreign = [fx.base.join("first/a")].into();
    assert_eq!(roots.locate(&fx.base.join("first/a/b")), None);
}

#[test]
fn locate_finds_a_root_through_another_spelling() {
    let fx = Fx::new();
    let root = fx.root("Dev");
    fx.dir("Dev/proj");
    fx.dir("alias/proj");
    // The identity seam: `alias` is `Dev` under another name (a bind
    // mount, another case).
    let mut roots = fx.roots(&["Dev"]);
    roots
        .checker
        .renumbered
        .insert(fx.base.join("alias"), id_of(&fx.base.join("Dev")));
    let at = roots.locate(&fx.base.join("alias/proj")).unwrap();
    assert_eq!((at.root(), at.path()), (root.as_str(), "proj"));
    assert_eq!(at.id(), id_of(&fx.base.join("Dev/proj")));
    if fx.case_insensitive() {
        let roots = fx.roots(&["Dev"]);
        let at = roots.locate(&fx.base.join("dev/proj")).unwrap();
        assert_eq!((at.root(), at.path()), (root.as_str(), "proj"));
    }
}

// --- ids and project keys ---

#[test]
fn workspace_ids_are_ws_and_twelve_base32() {
    let ids: HashSet<String> = (0..64).map(|_| new_workspace_id()).collect();
    assert_eq!(ids.len(), 64);
    assert!(ids.iter().all(|id| is_workspace_id(id)), "{ids:?}");
}

pub(super) fn git(dir: &Path, args: &[&str]) {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A checkout Git hangs on: its `HEAD` a FIFO nobody writes.
pub(super) fn hanging_checkout(dir: &Path) {
    std::fs::create_dir_all(dir.join(".git/objects")).unwrap();
    std::fs::create_dir_all(dir.join(".git/refs")).unwrap();
    let head = std::ffi::CString::new(dir.join(".git/HEAD").to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(head.as_ptr(), 0o600) }, 0);
}

/// A worktree at `wt` of a bare clone `<repos>/<slug>.git`, as Atem makes
/// one, the clone named as given (a test's own name, not `bare_name`'s
/// `<slug>-<8 hex>.git`).
pub(super) fn atem_clone(fx: &Fx, repos: &Path, slug: &str, wt: &Path) {
    let src = fx.base.join(format!("src-{slug}"));
    if !src.exists() {
        std::fs::create_dir_all(&src).unwrap();
        git(&src, &["init", "-q"]);
        git(&src, &["commit", "-q", "--allow-empty", "-m", "init"]);
    }
    std::fs::create_dir_all(repos).unwrap();
    let bare = repos.join(format!("{slug}.git"));
    if !bare.exists() {
        git(
            repos,
            &[
                "clone",
                "-q",
                "--bare",
                src.to_str().unwrap(),
                bare.to_str().unwrap(),
            ],
        );
    }
    git(
        &bare,
        &["worktree", "add", "-q", "--detach", wt.to_str().unwrap()],
    );
}

#[test]
fn project_keys_are_the_origin_or_the_folder() {
    let fx = Fx::new();
    let roots = fx.roots(&["keys"]);
    let root = fx.root("keys");
    let at = |rel: &str| {
        fx.dir(&format!("keys/{rel}"));
        roots.existing(&rp(&root, rel)).unwrap()
    };
    let plain = at("Plain");
    assert_eq!(project_key(&plain), KeyRead::NoGit("local:Plain".into()));
    let repo = at("repo");
    git(repo.dir(), &["init", "-q"]);
    git(
        repo.dir(),
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/Example/Repo.git",
        ],
    );
    assert_eq!(
        project_key(&repo),
        KeyRead::Read("github.com/example/repo".into())
    );
    // Inside a repository: the repository's.
    let sub = at("repo/sub");
    assert_eq!(
        project_key(&sub),
        KeyRead::Read("github.com/example/repo".into())
    );
    // No origin: the repository root's folder.
    let local = at("Local");
    git(local.dir(), &["init", "-q"]);
    let inner = at("Local/inner");
    assert_eq!(project_key(&inner), KeyRead::Read("local:Local".into()));
    assert_eq!(
        project_key(&repo).key(),
        Some(crate::memory::project::project_key_for(repo.dir()).as_str())
    );
    assert_eq!(
        project_key(&inner).key(),
        Some(crate::memory::project::project_key_for(inner.dir()).as_str())
    );
    // A `.git` that Git can't read: no key, never the folder's.
    let broken = at("Broken");
    std::fs::write(broken.dir().join(".git"), "gitdir: /nowhere/at/all\n").unwrap();
    assert_eq!(project_key(&broken), KeyRead::Unknown);
    assert_eq!(project_key(&at("Broken/below")), KeyRead::Unknown);
}

/// Roots bound the search: a `.git` above the root (dotfiles in `~`) isn't
/// looked at, so a directory under the root with none on the way is
/// outside Git (its folder's key, no Git work), never in the repository
/// above.
#[test]
fn a_git_above_the_root_is_out_of_view() {
    let fx = Fx::new();
    let home = fx.dir("home");
    git(&home, &["init", "-q"]);
    git(
        &home,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/a/dotfiles.git",
        ],
    );
    let roots = fx.roots(&["home/Dev"]);
    fx.dir("home/Dev/Plain");
    let at = roots.existing(&rp(&fx.root("home/Dev"), "Plain")).unwrap();
    assert_eq!(project_key(&at), KeyRead::NoGit("local:Plain".into()));
    assert!(!git_on_the_way(&at));
    let deadline = Instant::now() + Duration::from_secs(10);
    let work = crate::runtime::workspace_launch::GitWork::read(
        &at,
        Duration::from_secs(5),
        deadline,
        None,
        None,
    );
    assert_eq!(work, crate::runtime::workspace_launch::GitWork::default());
}

/// A Git that hangs: no key (ruling R10), never the folder's name, and
/// never a wait past the call's bound.
#[test]
fn project_keys_never_wait_for_a_hanging_git() {
    let fx = Fx::new();
    let roots = fx.roots(&["hang"]);
    let stuck = fx.base.join("hang/Stuck");
    hanging_checkout(&stuck);
    let at = roots.existing(&rp(&fx.root("hang"), "Stuck")).unwrap();
    let started = Instant::now();
    assert_eq!(
        project_key_until(&at, Duration::from_millis(300), None, None),
        KeyRead::Unknown
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    // Cut short by a deadline, or for want of a slot: no key either.
    let past = Instant::now();
    assert_eq!(
        project_key_until(&at, Duration::from_secs(5), Some(past), None),
        KeyRead::Unknown
    );
    let slots = git::Slots::new(1);
    let _held = slots.take(Instant::now()).unwrap();
    let soon = Instant::now() + Duration::from_millis(100);
    assert_eq!(
        project_key_until(&at, Duration::from_secs(5), Some(soon), Some(&slots)),
        KeyRead::Unknown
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

/// Git that exits leaving a process that holds its pipes (here a shell
/// alias's background loop, writing to its stderr every 10 ms, a broken
/// pipe ignored) gives its whole output once it exited, never waiting for
/// the holder, however much it writes.
#[test]
fn git_output_is_whole_without_waiting_for_its_pipes_holder() {
    let fx = Fx::new();
    let repo = fx.dir("repo");
    git(&repo, &["init", "-q"]);
    let holder = fx.base.join("holder.pid");
    let alias = format!(
        "alias.hold=!(trap '' PIPE; while :; do echo x >&2; sleep 0.01; done) & \
         echo $! > '{}'; echo out",
        holder.display()
    );
    let started = Instant::now();
    let out = git::run(&repo, &["-c", &alias, "hold"], Duration::from_secs(60));
    let took = started.elapsed();
    let pid: i32 = std::fs::read_to_string(&holder)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let outlived = unsafe { libc::kill(pid, 0) } == 0;
    unsafe { libc::kill(pid, libc::SIGKILL) };
    assert_eq!(out.unwrap(), "out\n");
    assert!(took < Duration::from_secs(10), "took {took:?}");
    assert!(outlived, "the holder outlived git");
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
    roots.checker.foreign = [fx.base.join("r/theirs")].into();
    let (known, live) = none();
    let (entries, more) = browse(&roots, &rp(&root, ""), &known, &live).unwrap();
    assert_eq!(names(&entries), vec!["group", "mine"]);
    assert!(!more);
    // A shared group's write: left out too.
    roots.checker.private_gid = None;
    let (entries, _) = browse(&roots, &rp(&root, ""), &known, &live).unwrap();
    assert_eq!(names(&entries), vec!["mine"]);
}

#[test]
fn browse_lists_at_most_the_first_256() {
    let fx = Fx::new();
    let root = fx.root("r");
    // Made out of order: the scan keeps the smallest whatever it reads
    // first.
    for i in (0..300).rev() {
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

/// Checkouts whose Git ran out of time are left out of the answer (ruling
/// R10: it names a checkout's project, and none is guessed): never shown
/// under their folder's name.
#[test]
fn browse_never_waits_for_git_past_its_deadline() {
    let fx = Fx::new();
    let root = fx.root("r");
    for name in ["s1", "s2", "s3", "s4"] {
        hanging_checkout(&fx.base.join("r").join(name));
    }
    fx.dir("r/plain");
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
    assert_eq!(names(&entries), vec!["plain"]);
    assert!(!entries[0].git);
}

#[test]
fn browse_refuses_what_existing_refuses() {
    let fx = Fx::new();
    let root = fx.root("r");
    fx.file("r/file");
    fx.dir("r/.hidden");
    fx.dir("r/theirs");
    let mut roots = fx.roots(&["r"]);
    roots.checker.foreign = [fx.base.join("r/theirs")].into();
    let (known, live) = none();
    let refused = |rp: RootPath| browse(&roots, &rp, &known, &live).unwrap_err();
    assert_eq!(refused(rp("/elsewhere", "")), PathRefusal::UnknownRoot);
    assert_eq!(refused(rp(&root, "..")), PathRefusal::BadPath);
    assert_eq!(refused(rp(&root, ".hidden")), PathRefusal::BadPath);
    assert_eq!(refused(rp(&root, "nope")), PathRefusal::NotFound);
    assert_eq!(refused(rp(&root, "file")), PathRefusal::NotDirectory);
    assert_eq!(refused(rp(&root, "theirs")), PathRefusal::NotOwned);
}

/// The Git slots every list job shares: at most `max` held at once, the
/// rest waiting until their deadline, a slot given back when dropped.
#[test]
fn git_slots_bound_what_runs_at_once() {
    let slots = git::Slots::new(2);
    let soon = || Instant::now() + Duration::from_millis(50);
    let a = slots.take(soon()).unwrap();
    let _b = slots.take(soon()).unwrap();
    assert_eq!(slots.taken(), 2);
    // A clone is the same bound.
    assert!(slots.clone().take(soon()).is_none());
    drop(a);
    assert_eq!(slots.taken(), 1);
    assert!(slots.clone().take(soon()).is_some());
}

/// Only a missing `.git` is "none": a symlinked one is a `.git` on the way
/// (a checkout in a browse, its key from Git or unknown, never
/// `local:<name>`), and one the disk can't stat isn't known absent.
#[test]
fn only_a_missing_git_is_no_git() {
    use std::os::unix::fs::PermissionsExt;
    let fx = Fx::new();
    let roots = fx.roots(&["g"]);
    let root = fx.root("g");
    let plain = fx.dir("g/plain");
    assert_eq!(git_entry(&plain), Some(false));
    let linked = fx.dir("g/linked");
    std::os::unix::fs::symlink("/nowhere", linked.join(".git")).unwrap();
    assert_eq!(git_entry(&linked), Some(true));
    let at = roots.existing(&rp(&root, "linked")).unwrap();
    assert!(git_on_the_way(&at));
    assert_eq!(project_key(&at), KeyRead::Unknown);
    let (known, live) = none();
    let (entries, _) =
        browse_limited(&roots, &rp(&root, ""), &known, &live, browse::LIMITS).unwrap();
    let linked = entries.iter().find(|e| e.name == "linked");
    assert!(
        linked.is_none(),
        "a checkout whose key is unknown is left out"
    );
    // Not stat-able (EACCES): not known absent.
    if unsafe { libc::getuid() } != 0 {
        let sealed = fx.dir("g/sealed");
        std::fs::set_permissions(&sealed, std::fs::Permissions::from_mode(0o0)).unwrap();
        let seen = git_entry(&sealed);
        std::fs::set_permissions(&sealed, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(seen, None);
    }
}

/// Only Git's "no such remote" (exit 2) goes on to the repository root's
/// folder; another failure (a damaged config, exit 128) is no key.
#[test]
fn only_a_missing_remote_falls_back_to_the_repository_root() {
    let fx = Fx::new();
    let roots = fx.roots(&["m"]);
    let root = fx.root("m");
    let no_origin = fx.dir("m/no-origin");
    git(&no_origin, &["init", "-q"]);
    let at = roots.existing(&rp(&root, "no-origin")).unwrap();
    assert_eq!(project_key(&at), KeyRead::Read("local:no-origin".into()));
    std::fs::write(no_origin.join(".git/config"), "[remote\n").unwrap();
    assert_eq!(project_key(&at), KeyRead::Unknown);
}
