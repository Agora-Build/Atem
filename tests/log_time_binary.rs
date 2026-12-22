//! The log's UTC prefix survives the death of the process that wrote it.
#![cfg(target_os = "linux")]
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[test]
fn a_killed_runtime_leaves_its_lines_prefixed() {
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
        .env("XDG_RUNTIME_DIR", &run)
        .env("ASTATION_WS", "ws://127.0.0.1:1/ws")
        .stdin(Stdio::null())
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .unwrap();
    // The first line the runtime writes is its "listening" line; kill it
    // as soon as the process has started, whatever is in the pipe.
    std::thread::sleep(Duration::from_millis(500));
    unsafe { libc::kill(child.id() as i32, libc::SIGKILL) };
    let _ = child.wait();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut text = String::new();
    while Instant::now() < deadline {
        text = std::fs::read_to_string(&log_path).unwrap_or_default();
        if text.contains("listening on") {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(text.contains("listening on"), "{text}");
    for line in text.lines() {
        let (time, _) = line.split_once(' ').unwrap();
        assert!(
            time.len() == 24 && time.ends_with('Z') && time.as_bytes()[10] == b'T',
            "{line}"
        );
    }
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
            .env("XDG_RUNTIME_DIR", &run)
            .env("ASTATION_WS", "ws://127.0.0.1:1/ws")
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
