//! The first run, through the real binary in a sandbox HOME: a new user gets a
//! profile, from one command or several at once; files that aren't one are
//! refused; and a command that doesn't use the profile makes none
//! (`src/profile.rs`).
#![cfg(target_os = "linux")]

mod support;

use std::process::{Command, Stdio};
use support::{Sandbox, atem_bin};

/// A sandbox without a `~/.config`.
fn new_user() -> Sandbox {
    let sandbox = Sandbox::new();
    std::fs::remove_dir_all(sandbox.home.join(".config")).unwrap();
    sandbox
}

fn mark(sandbox: &Sandbox) -> std::path::PathBuf {
    support::profile::ProfilePaths::in_dir(&sandbox.config()).mark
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
fn a_new_users_first_commands_at_once_make_one_profile() {
    let sandbox = new_user();
    let commands: Vec<_> = (0..6)
        .map(|_| {
            command(&sandbox, &["status"])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();
    for command in commands {
        let ran = command.wait_with_output().unwrap();
        let err = String::from_utf8_lossy(&ran.stderr).into_owned();
        assert!(ran.status.success() && err.is_empty(), "{err}");
    }
    assert_eq!(std::fs::read(mark(&sandbox)).unwrap(), b"1\n");
}

#[test]
fn files_that_are_no_profile_are_refused() {
    let sandbox = Sandbox::new();
    std::fs::remove_file(mark(&sandbox)).unwrap();
    std::fs::write(sandbox.config().join("knowledge.db"), "not a database").unwrap();
    for args in [&["status"][..], &["agent", "list"], &["runtime"], &["pair"]] {
        let (out, err, ok) = sandbox.atem(args);
        assert!(!ok && out.is_empty(), "{args:?}: {out}{err}");
        assert!(err.contains("move them elsewhere"), "{args:?}: {err}");
        assert!(!mark(&sandbox).exists(), "{args:?}");
    }
}

#[test]
fn commands_that_use_no_profile_make_none() {
    const ID: &str = "0123456789abcdef0123456789abcdef";
    let sandbox = new_user();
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
        let ran = command(&sandbox, &args)
            .env("AGORA_APP_ID", ID)
            .env("AGORA_APP_CERTIFICATE", ID)
            .output()
            .unwrap();
        let out = String::from_utf8_lossy(&ran.stdout).into_owned();
        let err = String::from_utf8_lossy(&ran.stderr).into_owned();
        assert_eq!(ran.status.success(), works, "{args:?}: {out}{err}");
        assert!(!sandbox.home.join(".config").exists(), "{args:?}");
        if let Some(line) = out.lines().find(|line| line.starts_with("007")) {
            token = line.to_string();
        }
    }
    assert!(token.starts_with("007"));
}
