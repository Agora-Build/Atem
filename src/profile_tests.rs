//! `profile::ready`: an older Atem's profile is set aside whole or left as
//! it was, whatever fails.
use super::*;
use std::collections::BTreeMap;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

/// A home whose `.config/atem` isn't there yet.
fn home() -> (tempfile::TempDir, PathBuf) {
    let home = tempfile::tempdir().unwrap();
    let dir = home.path().join(".config").join("atem");
    (home, dir)
}

/// What an older Atem left: private files and directories, and a link.
fn older(dir: &Path) {
    for sub in ["cred", "pairing", "runtime/workers", "logs"] {
        std::fs::create_dir_all(dir.join(sub)).unwrap();
    }
    std::fs::set_permissions(dir.join("cred"), PermissionsExt::from_mode(0o700)).unwrap();
    for (file, text, mode) in [
        ("config.toml", "display_name = \"Genie\"\n", 0o644),
        ("pairing/pairing.enc", "sealed", 0o600),
        ("cred/state.json", "{}", 0o600),
        ("cred/agent.lock", "", 0o600),
        ("runtime.lock", "4194304\n", 0o600),
        ("runtime/workers/ses-a.lock", "4194304\n", 0o600),
        ("knowledge.db", "\0rows", 0o600),
    ] {
        std::fs::write(dir.join(file), text).unwrap();
        std::fs::set_permissions(dir.join(file), PermissionsExt::from_mode(mode)).unwrap();
    }
    symlink("../elsewhere/runtime.toml", dir.join("runtime.toml")).unwrap();
}

/// Everything under `dir`: each path with its mode, inode and content, which
/// a move of the whole keeps and a copy or a rewrite doesn't.
fn tree(dir: &Path) -> BTreeMap<PathBuf, (u32, u64, Vec<u8>)> {
    fn walk(root: &Path, dir: &Path, found: &mut BTreeMap<PathBuf, (u32, u64, Vec<u8>)>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let meta = path.symlink_metadata().unwrap();
            let content = if meta.is_symlink() {
                std::fs::read_link(&path)
                    .unwrap()
                    .into_os_string()
                    .into_encoded_bytes()
            } else if meta.is_dir() {
                walk(root, &path, found);
                Vec::new()
            } else {
                std::fs::read(&path).unwrap()
            };
            let name = path.strip_prefix(root).unwrap().to_path_buf();
            found.insert(name, (meta.mode(), meta.ino(), content));
        }
    }
    let mut found = BTreeMap::new();
    walk(dir, dir, &mut found);
    found
}

/// The names in the directory `dir` is in.
fn beside(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// `dir` is a new profile: private, with the mark and nothing else.
#[track_caller]
fn assert_new(dir: &Path) {
    let meta = dir.symlink_metadata().unwrap();
    assert!(meta.is_dir() && meta.mode() & 0o777 == 0o700, "{meta:?}");
    let files = tree(dir);
    assert_eq!(
        files.keys().collect::<Vec<_>>(),
        [Path::new("layout")],
        "only the mark"
    );
    let (mode, _, content) = &files[Path::new("layout")];
    assert_eq!((mode & 0o777, content.as_slice()), (0o600, &b"1\n"[..]));
}

fn note(aside: &Path) -> Option<String> {
    Some(format!(
        "This version of Atem starts with a new profile; the older one's files are in {}.\n\
         Run `atem pair` to pair this host again.",
        aside.display()
    ))
}

#[test]
fn a_first_run_without_a_profile_makes_a_marked_one_and_says_nothing() {
    let (_home, dir) = home();
    assert_eq!(ready_in(&dir, make).unwrap(), None);
    assert_new(&dir);
    assert_eq!(beside(&dir), ["atem", "atem.lock"]);
    assert_eq!(ready_in(&dir, make).unwrap(), None);
    // An empty directory (a mounted volume, say) is no older profile.
    let (_home, dir) = home();
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, PermissionsExt::from_mode(0o700)).unwrap();
    let inode = dir.metadata().unwrap().ino();
    assert_eq!(ready_in(&dir, make).unwrap(), None);
    assert_new(&dir);
    assert_eq!(dir.metadata().unwrap().ino(), inode, "never moved");
    assert_eq!(beside(&dir), ["atem", "atem.lock"]);
}

#[test]
fn an_older_profile_is_set_aside_whole_once() {
    let (_home, dir) = home();
    older(&dir);
    let before = tree(&dir);
    let aside = paths::older_profile(&dir, 1);
    assert_eq!(ready_in(&dir, make).unwrap(), note(&aside));
    assert_eq!(tree(&aside), before);
    assert_new(&dir);
    // The next command leaves both alone, whatever the new one holds.
    std::fs::write(dir.join("config.toml"), "").unwrap();
    assert_eq!(ready_in(&dir, make).unwrap(), None);
    assert!(dir.join("config.toml").exists());
    assert_eq!(tree(&aside), before);
    assert_eq!(beside(&dir), ["atem", "atem.before-0.20", "atem.lock"]);
}

#[test]
fn a_mark_with_another_number_is_not_this_layouts() {
    for mark in ["", "0\n", "11\n", "one\n"] {
        let (_home, dir) = home();
        older(&dir);
        std::fs::write(dir.join("layout"), mark).unwrap();
        let before = tree(&dir);
        assert!(!is_current(&dir).unwrap());
        assert!(ready_in(&dir, make).unwrap().is_some(), "{mark:?}");
        assert_eq!(tree(&paths::older_profile(&dir, 1)), before);
        assert_new(&dir);
        // Alone in its directory too: never written over.
        let (_home, dir) = home();
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("layout"), mark).unwrap();
        let before = tree(&dir);
        assert!(ready_in(&dir, make).unwrap().is_some(), "{mark:?}");
        assert_eq!(tree(&paths::older_profile(&dir, 1)), before);
        assert_new(&dir);
    }
}

#[test]
fn a_taken_name_is_never_written_over() {
    let (_home, dir) = home();
    older(&dir);
    let before = tree(&dir);
    // An empty directory and a file, which a rename could replace, and a
    // link that leads nowhere, which `exists` wouldn't see.
    std::fs::create_dir(paths::older_profile(&dir, 1)).unwrap();
    std::fs::write(paths::older_profile(&dir, 2), "mine").unwrap();
    symlink("nowhere", paths::older_profile(&dir, 3)).unwrap();
    let aside = paths::older_profile(&dir, 4);
    assert_eq!(ready_in(&dir, make).unwrap(), note(&aside));
    assert_eq!(tree(&aside), before);
    assert!(tree(&paths::older_profile(&dir, 1)).is_empty());
    assert_eq!(
        std::fs::read(paths::older_profile(&dir, 2)).unwrap(),
        b"mine"
    );
    assert_eq!(
        std::fs::read_link(paths::older_profile(&dir, 3)).unwrap(),
        Path::new("nowhere")
    );
    assert_new(&dir);
}

#[test]
fn a_linked_profile_gives_up_its_link_and_keeps_its_files() {
    let (home, dir) = home();
    let target = home.path().join("dotfiles");
    older(&target);
    let before = tree(&target);
    std::fs::create_dir_all(dir.parent().unwrap()).unwrap();
    symlink("../dotfiles", &dir).unwrap();
    let aside = paths::older_profile(&dir, 1);
    assert_eq!(ready_in(&dir, make).unwrap(), note(&aside));
    assert_eq!(tree(&target), before);
    assert_eq!(tree(&aside), before, "the moved link still leads there");
    assert_new(&dir);
}

/// A link to a disk that isn't mounted may lead to a profile, and a file
/// isn't one: an error, and nothing changes.
#[test]
fn what_cannot_be_read_as_a_profile_is_left_alone() {
    let (_home, dir) = home();
    std::fs::create_dir_all(dir.parent().unwrap()).unwrap();
    symlink("/nowhere/atem", &dir).unwrap();
    ready_in(&dir, make).unwrap_err();
    assert_eq!(
        std::fs::read_link(&dir).unwrap(),
        Path::new("/nowhere/atem")
    );
    std::fs::remove_file(&dir).unwrap();
    std::fs::write(&dir, "a file").unwrap();
    ready_in(&dir, make).unwrap_err();
    assert_eq!(std::fs::read(&dir).unwrap(), b"a file");
    assert_eq!(beside(&dir), ["atem", "atem.lock"]);
}

/// This user may not write beside the profile, or not read it.
#[test]
fn without_permission_the_profile_stays_where_it_was() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let (_home, dir) = home();
    older(&dir);
    let before = tree(&dir);
    let parent = dir.parent().unwrap();
    let mode = |path: &Path, mode| {
        std::fs::set_permissions(path, PermissionsExt::from_mode(mode)).unwrap()
    };
    // No lock can be made; then the lock is there, and the rename refused.
    mode(parent, 0o500);
    ready_in(&dir, make).unwrap_err();
    mode(parent, 0o700);
    std::fs::write(paths::profile_lock(&dir), "").unwrap();
    mode(parent, 0o500);
    let error = format!("{:#}", ready_in(&dir, make).unwrap_err());
    mode(parent, 0o700);
    assert!(error.contains("so it is unchanged; move "), "{error}");
    assert_eq!(tree(&dir), before);
    mode(&dir, 0o000);
    let error = format!("{:#}", ready_in(&dir, make).unwrap_err());
    mode(&dir, 0o700);
    assert!(error.contains("couldn't read "), "{error}");
    assert_eq!(tree(&dir), before);
    assert_eq!(beside(&dir), ["atem", "atem.lock"]);
}

/// The disk is full once the old profile is moved: it goes back.
#[test]
fn a_new_profile_that_cannot_be_made_puts_the_old_one_back() {
    let full = || io::Error::from_raw_os_error(libc::ENOSPC);
    let no_directory = |_: &Path| Err(full());
    let no_mark = |dir: &Path| {
        paths::create_private_dir(dir)?;
        Err(full())
    };
    let (_home, dir) = home();
    older(&dir);
    let before = tree(&dir);
    for error in [ready_in(&dir, no_directory), ready_in(&dir, no_mark)] {
        let error = format!("{:#}", error.unwrap_err());
        assert!(error.contains("No space left"), "{error}");
        assert!(error.contains("is back in its place"), "{error}");
        assert_eq!(tree(&dir), before);
        assert_eq!(beside(&dir), ["atem", "atem.lock"]);
    }
    // The same through a link.
    let (home, linked) = home_with_link(&dir);
    ready_in(&linked, no_mark).unwrap_err();
    assert_eq!(std::fs::read_link(&linked).unwrap(), dir);
    assert_eq!(tree(&dir), before);
    drop(home);
    // Something is written there meanwhile, so it can't go back: it stays
    // whole where it is, the error says where, and the next command, with
    // room again, sets what was written aside too.
    let raced = |dir: &Path| {
        paths::create_private_dir(dir)?;
        std::fs::write(dir.join("runtime.log"), "a line")?;
        Err(full())
    };
    let aside = paths::older_profile(&dir, 1);
    let error = format!("{:#}", ready_in(&dir, raced).unwrap_err());
    assert!(
        error.contains(&format!("is whole in {}", aside.display())),
        "{error}"
    );
    assert_eq!(tree(&aside), before);
    let second = paths::older_profile(&dir, 2);
    assert_eq!(ready_in(&dir, make).unwrap(), note(&second));
    assert_eq!(tree(&aside), before);
    assert_eq!(
        std::fs::read(second.join("runtime.log")).unwrap(),
        b"a line"
    );
    assert_new(&dir);
}

fn home_with_link(target: &Path) -> (tempfile::TempDir, PathBuf) {
    let (home, dir) = home();
    std::fs::create_dir_all(dir.parent().unwrap()).unwrap();
    symlink(target, &dir).unwrap();
    (home, dir)
}

/// A command that is killed between the move and the mark leaves the old
/// profile aside and, at most, an unfinished new one: the next command
/// finishes it, says where the old one is, and moves nothing.
#[test]
fn a_crash_after_the_move_is_finished_by_the_next_command() {
    let nothing = |_: &Path| {};
    let directory = |dir: &Path| paths::create_private_dir(dir).unwrap();
    let unfinished_mark = |dir: &Path| {
        paths::create_private_dir(dir).unwrap();
        std::fs::write(dir.join("layout.tmp123"), "").unwrap();
    };
    for left in [
        &nothing as &dyn Fn(&Path),
        &directory as &dyn Fn(&Path),
        &unfinished_mark as &dyn Fn(&Path),
    ] {
        let (_home, dir) = home();
        older(&dir);
        let before = tree(&dir);
        let aside = paths::older_profile(&dir, 1);
        std::fs::rename(&dir, &aside).unwrap();
        left(&dir);
        assert_eq!(ready_in(&dir, make).unwrap(), note(&aside));
        assert!(is_current(&dir).unwrap());
        assert_eq!(tree(&aside), before);
        assert_eq!(beside(&dir), ["atem", "atem.before-0.20", "atem.lock"]);
    }
}

#[test]
fn of_commands_at_once_one_moves_and_the_others_wait() {
    let (_home, dir) = home();
    older(&dir);
    let before = tree(&dir);
    let start = std::sync::Barrier::new(8);
    let notes: Vec<Option<String>> = std::thread::scope(|scope| {
        let commands: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    start.wait();
                    let note = ready_in(&dir, make).unwrap();
                    assert!(is_current(&dir).unwrap(), "ready for every one of them");
                    note
                })
            })
            .collect();
        commands.into_iter().map(|c| c.join().unwrap()).collect()
    });
    let said: Vec<_> = notes.into_iter().flatten().collect();
    let aside = paths::older_profile(&dir, 1);
    assert_eq!(said, [note(&aside).unwrap()]);
    assert_eq!(tree(&aside), before);
    assert_new(&dir);
}

/// The one that moves holds the lock beside the profile until the new one is
/// there: another waits for it.
#[test]
fn a_command_waits_for_the_one_that_moves() {
    let (_home, dir) = home();
    older(&dir);
    let held = daemon::lock_waiting(&paths::profile_lock(&dir)).unwrap();
    let started = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        let waiting = scope.spawn(|| {
            started.wait();
            ready_in(&dir, make).unwrap()
        });
        started.wait();
        make(&dir).unwrap();
        assert!(dir.join("config.toml").exists());
        drop(held);
        assert_eq!(waiting.join().unwrap(), None, "it is ready already");
    });
    assert!(dir.join("config.toml").exists());
}

#[test]
fn nothing_moves_while_a_process_of_the_older_atem_runs() {
    let (_home, dir) = home();
    older(&dir);
    let own = std::process::id();
    let hold = |file: &str| {
        daemon::lock_exclusive_with_pid(&dir.join(file))
            .unwrap()
            .unwrap()
    };
    // A program another test starts meanwhile holds a copy of a lock's
    // descriptor until it runs: free once that one is closed too.
    let free = |file: &str| {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while daemon::lock_is_held(&dir.join(file)) == Some(true) {
            assert!(std::time::Instant::now() < deadline, "{file} is held");
            std::thread::yield_now();
        }
    };
    let refused = || {
        let before = tree(&dir);
        let error = ready_in(&dir, make).unwrap_err().to_string();
        assert_eq!(tree(&dir), before);
        assert_eq!(beside(&dir), ["atem", "atem.lock"]);
        error
    };
    for (file, name) in [
        ("runtime.lock", "its runtime"),
        ("cred/agent.lock", "its cred agent"),
        (
            "runtime/workers/ses-a.lock",
            "the worker of its session ses-a",
        ),
    ] {
        let held = hold(file);
        let error = refused();
        assert_eq!(
            error,
            format!(
                "an older Atem still runs with the profile {}, so nothing was moved:\n  \
                 {name}, process {own}\n\
                 Stop it with `kill {own}` (an agent's session ends with its worker), \
                 then run this command again.",
                dir.display()
            )
        );
        drop(held);
        free(file);
    }
    // Together: all of them, in one answer.
    let held = [hold("runtime.lock"), hold("runtime/workers/ses-b.lock")];
    let error = refused();
    assert!(
        error.contains("its runtime") && error.contains("session ses-b"),
        "{error}"
    );
    assert!(error.contains(&format!("`kill {own} {own}`")), "{error}");
    // A process that is stopping has taken its id out of its lock already.
    for lock in &held {
        lock.clear_pid().unwrap();
    }
    let error = refused();
    assert!(
        error.contains("its runtime, which is starting or stopping") && !error.contains("kill"),
        "{error}"
    );
    drop(held);
    free("runtime.lock");
    free("runtime/workers/ses-b.lock");
    // A lock that can't be asked is no proof that nothing runs.
    std::fs::remove_file(dir.join("cred/agent.lock")).unwrap();
    symlink("elsewhere", dir.join("cred/agent.lock")).unwrap();
    let error = refused();
    assert!(error.contains("agent.lock can't be opened"), "{error}");
    std::fs::remove_file(dir.join("cred/agent.lock")).unwrap();
    // Nothing runs, whatever ids the files still name.
    assert!(ready_in(&dir, make).unwrap().is_some());
    assert_new(&dir);
}
