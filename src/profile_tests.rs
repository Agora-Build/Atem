//! `profile::ready`: a new user gets a profile, and files that aren't one of
//! this layout stay as they are.
use super::*;
use std::collections::BTreeMap;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;

/// A home whose `.config/atem` isn't there yet.
fn home() -> (tempfile::TempDir, PathBuf) {
    let home = tempfile::tempdir().unwrap();
    let dir = home.path().join(".config").join("atem");
    (home, dir)
}

/// The files in `dir`, each with its mode and content.
fn files(dir: &Path) -> BTreeMap<String, (u32, String)> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| entry.file_type().unwrap().is_file())
        .map(|entry| {
            let mode = entry.metadata().unwrap().mode() & 0o777;
            let text = std::fs::read_to_string(entry.path()).unwrap();
            (entry.file_name().into_string().unwrap(), (mode, text))
        })
        .collect()
}

#[test]
fn a_new_user_gets_a_private_profile_with_the_mark() {
    let (_home, dir) = home();
    assert!(!is_current(&dir).unwrap());
    ready_in(&dir).unwrap();
    assert!(is_current(&dir).unwrap());
    assert_eq!(dir.metadata().unwrap().mode() & 0o777, 0o700);
    let mark = BTreeMap::from([("layout".to_string(), (0o600, "1\n".to_string()))]);
    assert_eq!(files(&dir), mark);
    // The next command leaves it as it is, whatever it holds by then.
    std::fs::write(dir.join("config.toml"), "").unwrap();
    let before = files(&dir);
    ready_in(&dir).unwrap();
    assert_eq!(files(&dir), before);
}

/// A mounted volume, empty or with its own `lost+found`; what a first command
/// that was killed left; and the log of a boot service that starts first.
#[test]
fn a_directory_without_a_profile_gets_the_mark_where_it_is() {
    let nothing = |_: &Path| {};
    let volume = |dir: &Path| std::fs::create_dir(dir.join("lost+found")).unwrap();
    let cut_short = |dir: &Path| std::fs::write(dir.join("layout.tmp123"), "").unwrap();
    let service = |dir: &Path| std::fs::write(dir.join("runtime.log"), "").unwrap();
    for left in [
        &nothing as &dyn Fn(&Path),
        &service as &dyn Fn(&Path),
        &volume as &dyn Fn(&Path),
        &cut_short as &dyn Fn(&Path),
    ] {
        let (_home, dir) = home();
        paths::create_private_dir(&dir).unwrap();
        left(&dir);
        let inode = dir.metadata().unwrap().ino();
        ready_in(&dir).unwrap();
        assert!(is_current(&dir).unwrap());
        assert_eq!(dir.metadata().unwrap().ino(), inode);
    }
}

#[test]
fn files_without_this_layouts_mark_are_refused_and_unchanged() {
    for (file, text) in [
        ("config.toml", "terminal_prefix = \"Ctrl-a\"\n"),
        ("layout", ""),
        ("layout", "0\n"),
        ("layout", "one\n"),
    ] {
        let (_home, dir) = home();
        paths::create_private_dir(&dir).unwrap();
        std::fs::write(dir.join(file), text).unwrap();
        let before = files(&dir);
        let error = ready_in(&dir).unwrap_err().to_string();
        assert!(
            error.starts_with(&format!("{} holds files but no ", dir.display()))
                && error.contains("move them elsewhere"),
            "{error}"
        );
        assert_eq!(files(&dir), before);
    }
}

/// A later Atem made it, with its pairing and keys: a downgrade changes
/// nothing.
#[test]
fn a_newer_layouts_profile_is_left_alone() {
    for mark in ["2", "11\n"] {
        let (_home, dir) = home();
        paths::create_private_dir(&dir).unwrap();
        std::fs::write(dir.join("layout"), mark).unwrap();
        let before = files(&dir);
        let error = ready_in(&dir).unwrap_err().to_string();
        assert!(
            error.starts_with("a newer Atem made the profile "),
            "{error}"
        );
        assert_eq!(files(&dir), before);
    }
}

/// A link to a disk that isn't mounted, a file in the profile's place, and a
/// directory this user can't read.
#[test]
fn what_cannot_be_read_as_a_profile_is_an_error() {
    let (_home, dir) = home();
    std::fs::create_dir_all(dir.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink("/nowhere/atem", &dir).unwrap();
    ready_in(&dir).unwrap_err();
    std::fs::remove_file(&dir).unwrap();
    std::fs::write(&dir, "a file").unwrap();
    ready_in(&dir).unwrap_err();
    assert_eq!(std::fs::read(&dir).unwrap(), b"a file");
    if unsafe { libc::geteuid() } != 0 {
        std::fs::remove_file(&dir).unwrap();
        paths::create_private_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, PermissionsExt::from_mode(0o000)).unwrap();
        ready_in(&dir).unwrap_err();
        std::fs::set_permissions(&dir, PermissionsExt::from_mode(0o700)).unwrap();
        assert!(files(&dir).is_empty());
    }
}
