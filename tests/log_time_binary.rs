//! The log's UTC prefix survives the death of the process that wrote it, and the
//! log is the owner's alone.
#![cfg(target_os = "linux")]
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn read(path: &std::path::Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

/// Polls `done` for up to `secs` seconds.
fn within(secs: u64, mut done: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < deadline {
        if done() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    done()
}

/// Pids of `atem log-prefix` processes whose stdout is `log`.
fn prefixers_of(log: &std::path::Path) -> Vec<u32> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir("/proc").unwrap().flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let Ok(cmd) = std::fs::read(format!("/proc/{pid}/cmdline")) else {
            continue;
        };
        let mut parts = cmd.split(|b| *b == 0);
        let (_, arg) = (parts.next(), parts.next());
        if arg != Some(b"log-prefix") {
            continue;
        }
        if std::fs::read_link(format!("/proc/{pid}/fd/1"))
            .ok()
            .as_deref()
            == Some(log)
        {
            found.push(pid);
        }
    }
    found
}

fn start_runtime(
    home: &std::path::Path,
    run: &std::path::Path,
    log_path: &std::path::Path,
) -> std::process::Child {
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
        .unwrap();
    Command::new(env!("CARGO_BIN_EXE_atem"))
        .arg("runtime")
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home)
        .env("ATEM_SERVICE", "off")
        .env("XDG_RUNTIME_DIR", run)
        .env("ASTATION_RELAY_URL", "http://127.0.0.1:1")
        .stdin(Stdio::null())
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .unwrap()
}

#[test]
fn a_killed_runtime_leaves_its_lines_prefixed_and_no_prefixer_or_lock() {
    let dir = tempfile::Builder::new()
        .prefix("atem-lt")
        .tempdir_in("/tmp")
        .unwrap();
    let (home, run) = (dir.path().join("home"), dir.path().join("run"));
    std::fs::create_dir_all(&home).unwrap();
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(&run).unwrap();
    }
    let log_path = dir.path().join("runtime.log");
    let mut child = start_runtime(&home, &run, &log_path);
    assert!(
        within(60, || read(&log_path).contains("listening on")),
        "{}",
        read(&log_path)
    );
    let prefixers = prefixers_of(&log_path);
    assert_eq!(prefixers.len(), 1, "{prefixers:?}");
    unsafe { libc::kill(child.id() as i32, libc::SIGKILL) };
    let _ = child.wait();
    let text = read(&log_path);
    for line in text.lines() {
        let (time, _) = line.split_once(' ').unwrap();
        assert!(
            time.len() == 24 && time.ends_with('Z') && time.as_bytes()[10] == b'T',
            "{line}"
        );
    }
    // The prefixer ends once the runtime is gone.
    assert!(
        within(10, || {
            // Gone: no /proc entry, or a zombie (a container whose PID 1
            // doesn't reap leaves one; it runs nothing).
            match std::fs::read_to_string(format!("/proc/{}/stat", prefixers[0])) {
                Err(_) => true,
                Ok(stat) => stat
                    .rsplit_once(')')
                    .is_some_and(|(_, rest)| rest.trim_start().starts_with('Z')),
            }
        }),
        "the prefixer {} still runs",
        prefixers[0]
    );
    // The runtime's lock is free: a new runtime serves the same profile.
    let second_log = dir.path().join("second.log");
    let mut second = start_runtime(&home, &run, &second_log);
    let started = within(60, || {
        let text = read(&second_log);
        text.contains("listening on") || text.contains("another runtime")
    });
    let text = read(&second_log);
    unsafe { libc::kill(second.id() as i32, libc::SIGKILL) };
    let _ = second.wait();
    assert!(started && text.contains("listening on"), "{text}");
}

/// The profile's log is the owner's alone, also one that the service manager or an
/// older Atem made readable by others.
#[test]
fn the_log_is_open_to_nobody_else() {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let dir = tempfile::Builder::new()
        .prefix("atem-lm")
        .tempdir_in("/tmp")
        .unwrap();
    let (home, run) = (dir.path().join("home"), dir.path().join("run"));
    let config = home.join(".config/atem");
    std::fs::create_dir_all(&config).unwrap();
    std::fs::DirBuilder::new().mode(0o700).create(&run).unwrap();
    let log = config.join("runtime.log");
    std::fs::write(&log, "").unwrap();
    std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o664)).unwrap();
    let mut child = start_runtime(&home, &run, &log);
    let listens = within(60, || read(&log).contains("listening on"));
    unsafe { libc::kill(child.id() as i32, libc::SIGKILL) };
    let _ = child.wait();
    assert!(listens, "{}", read(&log));
    let mode = std::fs::metadata(&log).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

/// A line written right before a SIGKILL still reaches the log, prefixed:
/// the debug crash point writes its line and kills the runtime at once.
/// Repeated, since a lost line would depend on timing.
#[test]
#[cfg_attr(not(debug_assertions), ignore = "needs the debug test hooks")]
fn the_line_written_right_before_a_kill_survives_prefixed() {
    for round in 0..25 {
        let dir = tempfile::Builder::new()
            .prefix("atem-lk")
            .tempdir_in("/tmp")
            .unwrap();
        let (home, run, faults) = (
            dir.path().join("home"),
            dir.path().join("run"),
            dir.path().join("faults"),
        );
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&faults).unwrap();
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new().mode(0o700).create(&run).unwrap();
        }
        std::fs::write(faults.join("crash_after_listening"), "").unwrap();
        let log_path = dir.path().join("runtime.log");
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_atem"))
            .arg("runtime")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &home)
            .env("ATEM_SERVICE", "off")
            .env("XDG_RUNTIME_DIR", &run)
            .env("ASTATION_RELAY_URL", "http://127.0.0.1:1")
            .env("ATEM_TEST_PTY_FAULTS", &faults)
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap();
        let status = child.wait().unwrap();
        assert_eq!(
            std::os::unix::process::ExitStatusExt::signal(&status),
            Some(libc::SIGKILL),
            "round {round}: {status:?}"
        );
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut text = String::new();
        while Instant::now() < deadline {
            text = std::fs::read_to_string(&log_path).unwrap_or_default();
            if text.contains("test hook: killed right after its listening line") {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            text.contains("test hook: killed right after its listening line"),
            "round {round}: {text}"
        );
        for line in text.lines() {
            let (time, _) = line.split_once(' ').unwrap();
            assert!(
                time.len() == 24 && time.ends_with('Z') && time.as_bytes()[10] == b'T',
                "round {round}: {line}"
            );
        }
    }
}
