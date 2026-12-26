//! The first run of this version on a profile an older Atem left, through the
//! real binary in a sandbox HOME: the profile is set aside whole, once, by
//! whichever command comes first; nothing moves while the older Atem runs, or
//! for a command that doesn't touch the profile (`src/profile.rs`).
#![cfg(target_os = "linux")]

mod support;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use support::{Sandbox, atem_bin, cred_station, within};

const SET_ASIDE: &str = "This version of Atem starts with a new profile";

/// The identity in [`older`]'s `config.toml`, which the host keeps.
const IDENTITY: &str = "\
atem_id = \"Genie-dc1649f-550e8400\"
display_name = \"The Genie\"
instance_id = \"550e8400-e29b-41d4-a716-446655440000\"
";

/// A sandbox whose profile an older Atem left: files, and no mark.
fn older() -> Sandbox {
    let sandbox = Sandbox::new();
    let config = sandbox.config();
    let settings = format!("{IDENTITY}terminal_prefix = \"Ctrl-a\"\n");
    for (file, text) in [
        ("config.toml", &*settings),
        ("pairing/pairing.enc", "sealed"),
        ("cred/state.json", "{}"),
        ("knowledge.db", "not a database of this version"),
        ("runtime/workers/ses-old.lock", "4194304\n"),
        ("runtime.lock", "4194304\n"),
    ] {
        let path = config.join(file);
        support::profile::paths::create_private_dir(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    unmark(&sandbox);
    sandbox
}

fn mark(sandbox: &Sandbox) -> PathBuf {
    support::profile::ProfilePaths::in_dir(&sandbox.config()).mark
}

fn unmark(sandbox: &Sandbox) {
    std::fs::remove_file(mark(sandbox)).unwrap();
}

fn aside(sandbox: &Sandbox) -> PathBuf {
    support::profile::paths::older_profile(&sandbox.config(), 1)
}

/// The names in `~/.config`.
fn beside(sandbox: &Sandbox) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(sandbox.home.join(".config")) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// Every file under `dir` with its content, but its sockets and
/// `runtime.log`: the service opens that before its runtime runs, so when
/// that runtime moves the profile, its output still goes to the older one's
/// until it starts again (no release has the service with an older layout).
fn files(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut found = BTreeMap::new();
    let mut dirs = vec![dir.to_path_buf()];
    while let Some(next) = dirs.pop() {
        for entry in std::fs::read_dir(next).unwrap() {
            let entry = entry.unwrap();
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                dirs.push(entry.path());
            } else if kind.is_file() && entry.file_name() != "runtime.log" {
                let name = entry.path().strip_prefix(dir).unwrap().to_path_buf();
                found.insert(name, std::fs::read(entry.path()).unwrap());
            }
        }
    }
    found
}

fn command(sandbox: &Sandbox, args: &[&str]) -> Command {
    let mut command = Command::new(atem_bin());
    command
        .args(args)
        .env_clear()
        .envs(sandbox.env())
        .current_dir(&sandbox.home)
        .stdin(Stdio::null());
    command
}

#[test]
fn the_first_command_sets_the_older_profile_aside_and_says_so_once() {
    let sandbox = older();
    let before = files(&sandbox.config());
    let (out, err, ok) = sandbox.atem(&["status"]);
    assert!(ok, "{out}{err}");
    assert!(
        out.contains("The Genie (atem_id Genie-dc1649f-550e8400)"),
        "the same host: {out}"
    );
    let aside = aside(&sandbox);
    assert_eq!(
        err,
        format!(
            "{SET_ASIDE}; the older one's files are in {}.\n\
             Run `atem pair` to pair this host again.\n",
            aside.display()
        )
    );
    assert_eq!(files(&aside), before);
    assert_eq!(std::fs::read(mark(&sandbox)).unwrap(), b"1\n");
    assert_eq!(
        std::fs::read_to_string(sandbox.config().join("config.toml")).unwrap(),
        IDENTITY,
        "its identity and nothing else"
    );
    // The second command finds a profile of its own.
    let (_, err, ok) = sandbox.atem(&["status"]);
    assert!(ok && err.is_empty(), "{err}");
    assert_eq!(files(&aside), before);
    assert_eq!(
        beside(&sandbox),
        ["atem", "atem.before-0.20", "atem.lock"],
        "one profile was set aside"
    );
}

#[test]
fn a_new_user_gets_a_profile_and_hears_nothing_of_an_older_one() {
    let sandbox = Sandbox::new();
    std::fs::remove_dir_all(sandbox.home.join(".config")).unwrap();
    let (out, err, ok) = sandbox.atem(&["status"]);
    assert!(ok && err.is_empty(), "{out}{err}");
    assert_eq!(std::fs::read(mark(&sandbox)).unwrap(), b"1\n");
    assert_eq!(beside(&sandbox), ["atem", "atem.lock"]);
}

/// With an older profile they leave it alone, with none they make none.
#[test]
fn commands_that_use_no_profile_move_and_make_none() {
    const ID: &str = "0123456789abcdef0123456789abcdef";
    let none = Sandbox::new();
    std::fs::remove_dir_all(none.home.join(".config")).unwrap();
    let old = older();
    let before = files(&old.config());
    for sandbox in [&none, &old] {
        let was = beside(sandbox);
        let mut token = String::new();
        for (args, works) in [
            (&["--help"][..], true),
            (&["agent", "launch", "--help"], true),
            (&["--version"], true),
            (&["log-prefix"], true),
            (&["no-such-command"], false),
            (
                &[
                    "token",
                    "rtc",
                    "create",
                    "--channel",
                    "c",
                    "--rtc-user-id",
                    "1",
                ],
                true,
            ),
            (&["token", "rtc", "decode", "TOKEN"], true),
        ] {
            let args: Vec<&str> = args
                .iter()
                .map(|arg| if *arg == "TOKEN" { token.as_str() } else { arg })
                .collect();
            let ran = command(sandbox, &args)
                .env("AGORA_APP_ID", ID)
                .env("AGORA_APP_CERTIFICATE", ID)
                .output()
                .unwrap();
            let out = String::from_utf8_lossy(&ran.stdout).into_owned();
            let err = String::from_utf8_lossy(&ran.stderr).into_owned();
            assert_eq!(ran.status.success(), works, "{args:?}: {out}{err}");
            assert!(!err.contains(SET_ASIDE), "{args:?}: {err}");
            assert_eq!(beside(sandbox), was, "{args:?}");
            if let Some(line) = out.lines().find(|line| line.starts_with("007")) {
                token = line.to_string();
            }
        }
        assert!(token.starts_with("007"));
    }
    assert_eq!(files(&old.config()), before);
}

/// The new profile can't be written (a file size limit of 0, which its first
/// byte breaks, once the old one is moved). With the limit's signal ignored
/// that is an error, as on a full disk, and the old profile goes back; else
/// the kernel kills the command there, and the next one finishes what it
/// began.
#[test]
fn a_command_that_cannot_write_the_new_profile_or_dies_there_loses_nothing() {
    use std::os::unix::process::ExitStatusExt;
    let sandbox = older();
    let before = files(&sandbox.config());
    let limited = |signal: &str| {
        let script = format!("{signal} ulimit -f 0; exec \"$0\" status");
        Command::new("/bin/sh")
            .args(["-c", &script])
            .arg(atem_bin())
            .env_clear()
            .envs(sandbox.env())
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    let ran = limited("trap '' XFSZ;");
    let err = String::from_utf8_lossy(&ran.stderr).into_owned();
    assert!(!ran.status.success(), "{err}");
    assert!(
        err.contains("File too large") && err.contains("is back in its place"),
        "{err}"
    );
    assert_eq!(files(&sandbox.config()), before);
    assert_eq!(beside(&sandbox), ["atem", "atem.lock"]);

    let ran = limited("");
    assert_eq!(ran.status.signal(), Some(libc::SIGXFSZ), "{ran:?}");
    let aside = aside(&sandbox);
    assert_eq!(files(&aside), before, "moved, whole");
    assert!(!mark(&sandbox).exists());
    let (_, err, ok) = sandbox.atem(&["status"]);
    assert!(ok && err.starts_with(SET_ASIDE), "{err}");
    assert!(err.contains(&aside.display().to_string()), "{err}");
    assert_eq!(files(&aside), before);
    assert_eq!(std::fs::read(mark(&sandbox)).unwrap(), b"1\n");
    let config = std::fs::read_to_string(sandbox.config().join("config.toml")).unwrap();
    assert_eq!(config, IDENTITY);
    assert_eq!(beside(&sandbox), ["atem", "atem.before-0.20", "atem.lock"]);
}

/// A runtime, its cred agent and a worker as the older Atem left them
/// running: every command names them and moves nothing, and the `kill` it
/// prints ends them.
#[test]
fn nothing_moves_until_the_older_atem_is_stopped() {
    let sandbox = Sandbox::new();
    let agent = sandbox.script("agent", "echo AGENT_READY\nwhile read -r line; do :; done");
    let mut frontend = sandbox.spawn(
        &["agent", "launch", "codex"],
        &sandbox.home,
        &[("CODEX_CLI_BIN", agent.to_str().unwrap())],
    );
    frontend.shows("AGENT_READY");
    let session = frontend.detach();
    let _cred_agent = cred_station::start_agent(&sandbox);
    sandbox.track();
    let worker = sandbox.records()[0]["worker_pid"].as_u64().unwrap() as u32;
    let running = [
        ("its runtime", sandbox.runtime_pid().unwrap()),
        ("its cred agent", sandbox.cred_agent_pid().unwrap()),
        (&*format!("the worker of its session {session}"), worker),
    ]
    .map(|(name, pid)| (format!("  {name}, process {pid}\n"), pid));

    unmark(&sandbox);
    for args in [&["status"][..], &["agent", "list"], &["runtime"], &["pair"]] {
        let (out, err, ok) = sandbox.atem(args);
        assert!(!ok && out.is_empty(), "{args:?}: {out}{err}");
        for (line, _) in &running {
            assert!(err.contains(line), "{args:?}: no {line:?} in {err}");
        }
        assert!(err.contains("If you are an agent, don't: "), "{err}");
        assert_eq!(beside(&sandbox), ["atem", "atem.lock"], "{args:?}");
        assert!(!mark(&sandbox).exists(), "{args:?}");
    }

    // As the owner would: the command from the message.
    let (_, err, _) = sandbox.atem(&["status"]);
    let line = err.split('`').nth(1).unwrap();
    let mut named: Vec<u32> = line
        .strip_prefix("kill ")
        .unwrap()
        .split(' ')
        .map(|pid| pid.parse().unwrap())
        .collect();
    let mut expected: Vec<u32> = running.iter().map(|(_, pid)| *pid).collect();
    named.sort();
    expected.sort();
    assert_eq!(named, expected, "only the older Atem's own: {err}");
    for pid in &named {
        unsafe { libc::kill(*pid as libc::pid_t, libc::SIGTERM) };
    }
    within("the older Atem to end and its profile to move", || {
        let (_, err, ok) = sandbox.atem(&["status"]);
        assert!(ok || err.contains("so nothing was moved"), "{err}");
        ok
    });
    assert!(aside(&sandbox).join("runtime/workers").is_dir());
    assert_eq!(std::fs::read(mark(&sandbox)).unwrap(), b"1\n");
}

/// The service manager starts `atem runtime` while the owner types commands:
/// one of them moves the profile, the rest wait and use the new one. The
/// service's output goes to the profile's `runtime.log`, opened before any of
/// them runs.
#[test]
fn commands_and_the_services_runtime_at_once_move_it_once() {
    let sandbox = older();
    let config = sandbox.config();
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(config.join("runtime.log"))
        .unwrap();
    let before = files(&config);
    let mut runtime = command(&sandbox, &["runtime"])
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .unwrap();
    let commands: Vec<_> = (0..6)
        .map(|_| {
            command(&sandbox, &["status"])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();
    let mut said = String::new();
    for command in commands {
        let ran = command.wait_with_output().unwrap();
        let err = String::from_utf8_lossy(&ran.stderr).into_owned();
        assert!(ran.status.success(), "{err}");
        said += &err;
    }
    let listening = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        within("the runtime to listen", || {
            config.join("runtime.socket").exists()
        })
    }));
    let _ = runtime.kill();
    let _ = runtime.wait();
    let aside = aside(&sandbox);
    said += &std::fs::read_to_string(aside.join("runtime.log")).unwrap();
    assert!(listening.is_ok(), "{said}");
    assert_eq!(said.matches(SET_ASIDE).count(), 1, "{said}");
    assert_eq!(files(&aside), before);
    assert_eq!(beside(&sandbox), ["atem", "atem.before-0.20", "atem.lock"]);
}
