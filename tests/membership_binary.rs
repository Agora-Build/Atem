//! The r9 device list in the real `atem runtime` process (§R9.3–§R9.5):
//! a temp profile pinned to the vectors' log, carriages applied as the
//! runtime's own relay fetch, and the debug-only hooks
//! (`ATEM_TEST_MEMBERSHIP_FAULTS`, `ATEM_TEST_HOST_CLOCK`;
//! `src/runtime/test_hooks.rs`) to fail a write step, abort the process
//! between the commit and its fences, or move the host clock across a
//! simulated reboot. Every check reads the real files the runtime wrote.
//!
//! The hooks exist only in debug builds; under `--release` these tests are
//! ignored.
mod support;

use atem_client::canonical::StrictValue;
use atem_client::encoding::Hash32;
use atem_client::membership::{Entry, HostNow, Membership};
use serde_json::{Value, json};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// The longest a "wait until" helper waits. A passing run never gets near it;
/// a slow runner (the Intel macOS CI one takes ~340 s for ~45 s of tests) needs
/// the slack, and a hung test still ends.
const WAIT: Duration = Duration::from_secs(60);
const WALL0: u64 = 1_793_264_000_000;

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("designs/protocol/fixtures")
}

/// The vectors' entries by label (wire objects).
fn vector(label: &str) -> Value {
    let file: Value = serde_json::from_slice(
        &std::fs::read(fixtures().join("r9-vectors-membership-log.json")).unwrap(),
    )
    .unwrap();
    for list in ["log", "others"] {
        for v in file[list].as_array().unwrap() {
            if v["label"] == label {
                return v["entry"].clone();
            }
        }
    }
    panic!("no vector {label}")
}

/// An entry of `r9-vectors-host-route` by label (on log L, as E7 is).
fn host_route_vector(label: &str) -> Value {
    let file: Value = serde_json::from_slice(
        &std::fs::read(fixtures().join("r9-vectors-host-route.json")).unwrap(),
    )
    .unwrap();
    file["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["label"] == label)
        .map(|v| v["entry"].clone())
        .unwrap_or_else(|| panic!("no vector {label}"))
}

/// An entry of `r9-vectors-held-tail` by label (#234 item 2: log L, R7 and
/// N8, then the entries R7's subject signed behind it).
fn held_vector(label: &str) -> Value {
    let file: Value = serde_json::from_slice(
        &std::fs::read(fixtures().join("r9-vectors-held-tail.json")).unwrap(),
    )
    .unwrap();
    file["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["label"] == label)
        .map(|v| v["entry"].clone())
        .unwrap_or_else(|| panic!("no vector {label}"))
}

fn hash(label: &str) -> String {
    StrictValue::parse(vector(label).to_string().as_bytes(), usize::MAX)
        .map(|s| Entry::from_strict(&s).unwrap().hash().to_hex())
        .unwrap()
}

fn private(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
}

struct Box_ {
    sandbox: support::Sandbox,
    faults: PathBuf,
    clock: PathBuf,
    runtime: Option<Child>,
    starts: u32,
}

impl Box_ {
    /// A profile whose device list is pinned at E1..E6 (as `atem pair`
    /// will write it), its fences applied.
    fn new() -> Box_ {
        let sandbox = support::Sandbox::new();
        let config = sandbox.config();
        let pairing = config.join("pairing");
        let journal = config.join("runtime").join("journal");
        private(&pairing);
        private(&config.join("runtime"));
        private(&journal);
        let entries: Vec<Entry> = ["E1", "E2", "E3", "E4", "E5", "E6"]
            .iter()
            .map(|l| {
                Entry::from_strict(
                    &StrictValue::parse(vector(l).to_string().as_bytes(), usize::MAX).unwrap(),
                )
                .unwrap()
            })
            .collect();
        let now = HostNow {
            wall_ms: WALL0,
            mono_ms: 1_000,
            boot_id: "boot-1".into(),
        };
        let genesis = Hash32::from_hex(&hash("E1")).unwrap();
        let m = Membership::verify_chain("acct-test-1", &genesis, &entries, &now)
            .unwrap()
            .membership;
        let mut state = m.to_stored();
        state["v"] = json!(1);
        state["host"] = json!({"host_id": "host-a", "host_trust_gen": 1});
        let write = |path: PathBuf, text: String| {
            std::fs::write(&path, text).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        };
        write(pairing.join("membership.json"), state.to_string());
        write(
            journal.join("membership_applied"),
            json!({"seq": 6, "hash": hash("E6")}).to_string(),
        );
        let faults = sandbox.dir.path().join("faults");
        std::fs::create_dir_all(&faults).unwrap();
        let clock = sandbox.dir.path().join("host-clock");
        Box_ {
            sandbox,
            faults,
            clock,
            runtime: None,
            starts: 0,
        }
    }

    /// A host paired during the account's recovery (#234 item 2, option B;
    /// owner decision 2026-12-20), as `atem pair` pins it: host-b, whose
    /// `add_host` (H9) and `host_enc_key` (H10) R7's subject signed behind
    /// N8, all held behind R7 (pending on this host since the pin, at
    /// `WALL0` on its clock); the list pinned at R7, host-b's
    /// `host_channel_key` the held `add_host`'s.
    fn held() -> Box_ {
        let b = Box_::new();
        let entries: Vec<Entry> = ["E1", "E2", "E3", "E4", "E5", "E6", "R7"]
            .iter()
            .map(|l| {
                Entry::from_strict(
                    &StrictValue::parse(vector(l).to_string().as_bytes(), usize::MAX).unwrap(),
                )
                .unwrap()
            })
            .collect();
        let now = HostNow {
            wall_ms: WALL0,
            mono_ms: 1_000,
            boot_id: "boot-1".into(),
        };
        let genesis = Hash32::from_hex(&hash("E1")).unwrap();
        let m = Membership::verify_chain("acct-test-1", &genesis, &entries, &now)
            .unwrap()
            .membership;
        let mut state = m.to_stored();
        state["v"] = json!(1);
        state["host"] = json!({"host_id": "host-b", "host_trust_gen": 1});
        state["held"] = json!({"on": hash("R7"), "entries": [
            vector("N8"), held_vector("H9_add_host_b"), held_vector("H10_host_enc_key_b")]});
        let write = |path: PathBuf, text: &[u8]| {
            std::fs::write(&path, text).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        };
        write(
            b.pairing().join("membership.json"),
            state.to_string().as_bytes(),
        );
        write(
            b.journal().join("membership_applied"),
            json!({"seq": 7, "hash": hash("R7")}).to_string().as_bytes(),
        );
        let keys: Value = serde_json::from_slice(
            &std::fs::read(fixtures().join("r9-vectors-keys.json")).unwrap(),
        )
        .unwrap();
        let seed: [u8; 32] = Hash32::from_hex(
            keys["keys"]["host-b"]["host_key"]["secret_hex"]
                .as_str()
                .unwrap(),
        )
        .unwrap()
        .0;
        let public = ed25519_dalek::SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes();
        write(
            b.pairing().join("host_channel_key"),
            json!({"v": 1, "seed": atem_client::encoding::b64u(&seed),
                   "pub": atem_client::encoding::b64u(&public)})
            .to_string()
            .as_bytes(),
        );
        b
    }

    /// `atem status`'s line `name` (its value), if it shows one.
    fn status_line(&self, name: &str) -> Option<String> {
        let (out, _, _) = self.sandbox.atem(&["status"]);
        out.lines()
            .find_map(|l| l.strip_prefix(&format!("{name}:")))
            .map(|l| l.trim().to_string())
    }

    fn pairing(&self) -> PathBuf {
        self.sandbox.config().join("pairing")
    }

    fn journal(&self) -> PathBuf {
        self.sandbox.config().join("runtime").join("journal")
    }

    fn mark(&self, name: &str, text: &str) {
        std::fs::write(self.faults.join(name), text).unwrap();
    }

    fn carry(&self, labels: &[&str]) {
        let entries: Vec<Value> = labels.iter().map(|l| vector(l)).collect();
        self.mark("carry.json", &json!({ "entries": entries }).to_string());
    }

    /// Moves the host clock the runtime reads (`ATEM_TEST_HOST_CLOCK`). The
    /// file is replaced atomically: the runtime reads it on every pass, and
    /// a read between `write`'s truncate and its data is no clock at all, so
    /// the hook answers with the real one (another boot, another wall time):
    /// the wait's accounting then loses the step just made, and the test
    /// below timed out (about 1 run in 150 under load).
    fn set_clock(&self, wall: u64, mono: u64, boot: &str) {
        let tmp = self.clock.with_extension("tmp");
        std::fs::write(&tmp, format!("{wall} {mono} {boot}")).unwrap();
        std::fs::rename(&tmp, &self.clock).unwrap();
    }

    fn log(&self) -> String {
        (0..self.starts)
            .map(|i| {
                std::fs::read_to_string(self.sandbox.dir.path().join(format!("runtime-{i}.log")))
                    .unwrap_or_default()
            })
            .collect()
    }

    fn start(&mut self, host_clock: bool) {
        let log = std::fs::File::create(
            self.sandbox
                .dir
                .path()
                .join(format!("runtime-{}.log", self.starts)),
        )
        .unwrap();
        self.starts += 1;
        let mut command = Command::new(env!("CARGO_BIN_EXE_atem"));
        command
            .arg("runtime")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.sandbox.home)
            .env("ATEM_SERVICE", "off")
            .env("XDG_RUNTIME_DIR", &self.sandbox.run)
            .env("ASTATION_WS", "ws://127.0.0.1:1/ws")
            .env("ASTATION_RELAY_URL", "http://127.0.0.1:1")
            .env("ATEM_TEST_MEMBERSHIP_FAULTS", &self.faults);
        if host_clock {
            command.env("ATEM_TEST_HOST_CLOCK", &self.clock);
        }
        let child = command
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap();
        self.runtime = Some(child);
        let config = self.sandbox.config();
        self.until("the runtime to listen", || {
            config.join("runtime.socket").exists()
                && std::fs::read_to_string(config.join("runtime.lock"))
                    .is_ok_and(|pid| !pid.trim().is_empty())
        });
    }

    /// SIGTERM: an orderly stop.
    fn stop(&mut self) {
        let mut child = self.runtime.take().unwrap();
        unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
        let deadline = Instant::now() + WAIT;
        while child.try_wait().unwrap().is_none() {
            assert!(Instant::now() < deadline, "the runtime didn't stop");
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = std::fs::remove_file(self.sandbox.config().join("runtime.socket"));
    }

    /// Waits for the runtime to exit on its own; its status.
    fn exited(&mut self) -> std::process::ExitStatus {
        let mut child = self.runtime.take().unwrap();
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                let _ = std::fs::remove_file(self.sandbox.config().join("runtime.socket"));
                return status;
            }
            assert!(Instant::now() < deadline, "the runtime didn't exit");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[track_caller]
    fn until(&self, what: &str, mut done: impl FnMut() -> bool) {
        let deadline = Instant::now() + WAIT;
        while !done() {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {what}\n{}",
                self.log()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// The outcome lines of the test carriages.
    fn carried(&self) -> Vec<String> {
        std::fs::read_to_string(self.faults.join("carried"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    fn read(&self, path: PathBuf) -> Option<Value> {
        serde_json::from_slice(&std::fs::read(path).ok()?).ok()
    }

    fn state(&self) -> Value {
        self.read(self.pairing().join("membership.json")).unwrap()
    }

    fn head_seq(&self) -> u64 {
        self.state()["head"]["seq"].as_u64().unwrap()
    }

    fn applied_seq(&self) -> u64 {
        self.read(self.journal().join("membership_applied"))
            .unwrap()["seq"]
            .as_u64()
            .unwrap()
    }

    fn exists(&self, name: &str) -> bool {
        self.pairing().join(name).exists()
    }

    /// The durable principal record (`principals`: `<len> <crc> <json>`).
    fn principal(&self, principal: &str) -> Option<Value> {
        let text = std::fs::read_to_string(self.journal().join("principals")).ok()?;
        let json = text.splitn(3, ' ').nth(2)?.trim_end();
        let file: Value = serde_json::from_str(json).ok()?;
        let p = file["principals"].get(principal)?.clone();
        Some(p)
    }
}

impl Drop for Box_ {
    fn drop(&mut self) {
        if let Some(mut child) = self.runtime.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

const SVC: &str = "service:svc-discord";

/// The runtime is killed (SIGKILL, by a hook) right after `membership.json`
/// with the removal E7 is durable, before any fence. The next runtime
/// replays the carriage record and the fences after `membership_applied`
/// before any remote admission, writes the bot's fence once (naming
/// entry 7), and isn't held (a plain crash records no fault). Later starts
/// never raise it again.
#[test]
#[cfg_attr(not(debug_assertions), ignore = "debug-only test hooks")]
fn a_runtime_killed_between_commit_and_fences_replays_them_at_start() {
    let mut b = Box_::new();
    b.mark("crash_after_commit", "");
    b.carry(&["E7"]);
    b.start(false);
    let status = b.exited();
    assert_eq!(status.signal(), Some(libc::SIGKILL), "{}", b.log());
    assert_eq!(b.head_seq(), 7, "the commit was durable");
    assert!(b.exists("membership.intent") && b.exists("membership.carriage"));
    assert_eq!(b.applied_seq(), 6, "no fence was applied");
    assert!(b.principal(SVC).is_none());

    b.start(false);
    // The start's whole replay is done once the runtime logs it (the
    // applied head is written before the leftover intent is removed).
    b.until("the fences replayed", || b.log().contains("replayed"));
    assert_eq!(b.applied_seq(), 7);
    let fence = b.principal(SVC).unwrap();
    assert_eq!(fence["control"], false);
    assert_eq!(fence["control_gen"], 2);
    assert_eq!(fence["fence_seq"], 7);
    assert!(!b.exists("membership.intent") && !b.exists("membership.carriage"));
    assert!(!b.exists("membership.fault"), "a crash records no fault");
    assert!(b.log().contains("replayed"), "{}", b.log());
    assert!(!b.log().contains("held ("));
    b.stop();
    assert_eq!(
        b.state()["checkpoint"]["runtime_epoch"],
        2,
        "clean checkpoint"
    );

    b.start(false);
    std::thread::sleep(Duration::from_millis(500));
    b.stop();
    assert_eq!(b.principal(SVC).unwrap()["control_gen"], 2, "raised once");
}

/// A device-list write step fails in the runtime: the run fails closed
/// (the fault is recorded, the journal halts so the stop isn't clean,
/// local use goes on) and every later carriage is refused unread. The
/// next runtime replays the carriage record (when it was durable) and is
/// held until a manager reconciles.
#[test]
#[cfg_attr(not(debug_assertions), ignore = "debug-only test hooks")]
fn a_write_fault_in_the_runtime_halts_and_the_next_start_is_held() {
    // (marker, the carriage record was durable, membership.json holds E7
    // right after the fault: an uncertain rename)
    for (marker, recorded, renamed) in [
        ("state:temp_write", true, false),
        ("state:temp_fsync", true, false),
        ("state:rename", true, false),
        ("state:directory_fsync", true, true),
        ("intent:temp_write", true, false),
        ("intent:directory_fsync", true, false),
        ("carriage:temp_fsync", false, false),
    ] {
        let mut b = Box_::new();
        b.mark("fail_next", marker);
        b.carry(&["E7"]);
        b.start(false);
        b.until("the carriage", || !b.carried().is_empty());
        assert!(
            b.carried()[0].starts_with("NotRecorded"),
            "{marker}: {:?}",
            b.carried()
        );
        assert!(b.exists("membership.fault"), "{marker}");
        assert_eq!(b.exists("membership.carriage"), recorded, "{marker}");
        assert_eq!(b.head_seq(), if renamed { 7 } else { 6 }, "{marker}");
        let fault = b.read(b.pairing().join("membership.fault")).unwrap();
        assert_eq!(fault["runtime_epoch"], 1, "{marker}");
        // Faulted for the run: the next carriage is refused unread.
        b.carry(&["E7"]);
        b.until("the second carriage", || b.carried().len() == 2);
        assert!(b.carried()[1].starts_with("Refused"), "{marker}");
        // Local use goes on: the runtime still serves its socket.
        let (out, err, ok) = b.sandbox.atem(&["agent", "list"]);
        assert!(ok, "{marker}: {out}{err}");
        b.stop();
        assert!(
            b.log().contains("not closed cleanly"),
            "{marker}: the halted journal writes no clean close\n{}",
            b.log()
        );

        b.start(false);
        b.until("the restart", || b.log().contains("held ("));
        if recorded {
            assert_eq!(b.head_seq(), 7, "{marker}: replayed");
            b.until("the replayed fence", || b.principal(SVC).is_some());
            assert_eq!(b.principal(SVC).unwrap()["control_gen"], 2, "{marker}");
        } else {
            assert_eq!(b.head_seq(), 6, "{marker}: never evaluated");
        }
        assert!(!b.exists("membership.carriage"), "{marker}");
        assert!(
            b.exists("membership.fault"),
            "{marker}: held until reconciled"
        );
        b.stop();
    }
}

/// A recovery entry carried to the runtime waits 24 h on the host clock:
/// the time waited is persisted while it runs and at the stop; after a
/// simulated reboot (another boot id, the monotonic clock restarted, the
/// wall clock far ahead) only the persisted time counts, so it takes
/// effect only once 24 h of host time have passed in total, and that is
/// written to `membership.json`.
#[test]
#[cfg_attr(not(debug_assertions), ignore = "debug-only test hooks")]
fn a_pending_recovery_waits_on_the_host_clock_across_a_reboot() {
    let hour = 3_600_000u64;
    let mut b = Box_::new();
    b.set_clock(WALL0, 1_000, "boot-1");
    b.carry(&["R7"]);
    b.start(true);
    b.until("the carriage", || !b.carried().is_empty());
    assert!(b.carried()[0].starts_with("Committed"), "{:?}", b.carried());
    let record = |b: &Box_| b.state()["recovery"][0].clone();
    assert_eq!(record(&b)["state"], "pending");
    assert_eq!(record(&b)["boot_id"], "boot-1");
    // 10 h of host time: the pass persists it (at least once a minute).
    b.set_clock(WALL0 + 10 * hour, 1_000 + 10 * hour, "boot-1");
    b.until("the time waited", || {
        record(&b)["mono_waited_ms"].as_u64() == Some(10 * hour)
    });
    b.stop();

    // A reboot: 30 h off, a new boot whose clock starts at 5 s.
    b.set_clock(WALL0 + 40 * hour, 5_000, "boot-2");
    b.start(true);
    // The device list opens (and reads the host clock) after the socket
    // listens: move the clock only once it has.
    b.until("the device list to open", || {
        b.log().matches("host_channel_key is missing").count() >= 2
    });
    b.set_clock(WALL0 + 40 * hour + 13 * hour, 5_000 + 13 * hour, "boot-2");
    b.until("the time waited after the reboot", || {
        record(&b)["mono_waited_ms"].as_u64() == Some(23 * hour)
    });
    assert_eq!(record(&b)["state"], "pending", "23 h of host time");
    b.set_clock(
        WALL0 + 40 * hour + 14 * hour,
        5_000 + 14 * hour + 1,
        "boot-2",
    );
    b.until("the recovery in effect", || record(&b)["state"] == "active");
    assert_eq!(record(&b)["reason"], "wait_ended");
    b.stop();
}

/// Re-review N3: the hold an observed write fault put on the host isn't
/// lifted by losing one of its two records: with `membership.fault` (or
/// its mirror, `runtime/journal/membership_fault`) removed, `atem status`
/// still says held and the next runtime starts held.
#[test]
#[cfg_attr(not(debug_assertions), ignore = "debug-only test hooks")]
fn losing_one_fault_record_keeps_the_runtime_held() {
    for lost in ["pairing", "journal"] {
        let mut b = Box_::new();
        b.mark("fail_next", "state:temp_write");
        b.carry(&["E7"]);
        b.start(false);
        b.until("the carriage", || !b.carried().is_empty());
        assert!(b.exists("membership.fault"), "{lost}");
        assert!(b.journal().join("membership_fault").exists(), "{lost}");
        b.stop();
        let path = match lost {
            "pairing" => b.pairing().join("membership.fault"),
            _ => b.journal().join("membership_fault"),
        };
        std::fs::remove_file(&path).unwrap();
        let (out, err, _) = b.sandbox.atem(&["status"]);
        assert!(
            out.contains("held (a device-list write fault"),
            "{lost}: {out}{err}"
        );
        b.start(false);
        b.until("the restart", || b.log().contains("held ("));
        b.stop();
    }
}

/// Astation's 6a (the custody cutover's follow-up): a carriage commits
/// `remove_host` of this host (Astation's "Deny and revoke"). `atem status`
/// asks the running runtime: its `Device list:` line says the host was
/// removed, with the entry and how to re-pair, and `Authorization:` that
/// it isn't authorized; with no runtime the files say the same.
#[test]
#[cfg_attr(not(debug_assertions), ignore = "debug-only test hooks")]
fn a_committed_removal_of_this_host_is_what_atem_status_says() {
    const REMOVED: &str = "this host was removed from the device list (remove_host at seq 7); remote access is off; re-pair: atem unpair, then atem pair";
    const NOT_AUTHORIZED: &str = "not authorized (this host was removed from the device list)";
    let mut b = Box_::new();
    let entries = json!({ "entries": [host_route_vector("H7_remove_host")] });
    b.mark("carry.json", &entries.to_string());
    b.start(false);
    b.until("the removal committed", || b.head_seq() == 7);
    b.until("atem status saying so", || {
        let (out, _, _) = b.sandbox.atem(&["status"]);
        out.contains(REMOVED) && out.contains(NOT_AUTHORIZED)
    });
    b.stop();
    let (out, err, _) = b.sandbox.atem(&["status"]);
    assert!(
        out.contains(&format!("{REMOVED} (from disk; no runtime running)")),
        "{out}{err}"
    );
}

/// A pin read while it is still being written (its key first, the list
/// last) and opened finished: the host still runs under the pinned
/// identity once the list opened. The debug hook `hold_reopen` holds the
/// runtime's reopen between reading the pin and opening the list, so the
/// pin is read before the new list is in place and the list opened after
/// it: deterministic. Both identities a pin carries the host doesn't run
/// at yet: a higher trust generation of the same account, and another
/// account at the generation the host already runs (cleanup review,
/// finding 2).
#[test]
#[cfg_attr(not(debug_assertions), ignore = "debug-only test hooks")]
fn a_pin_read_mid_write_still_moves_the_host_to_its_identity() {
    use support::r9log::{TestLog, secret};
    const HOST: &str = "host-repin";
    for case in ["trust generation", "account"] {
        let sandbox = support::Sandbox::new();
        let config = sandbox.config();
        support::astation::write_verified_pairing(&config, "acct-repin-a", HOST, 1);
        let mut log = TestLog::genesis("acct-repin-a", &secret("repin astation a"));
        log.add_host(HOST, 1, &secret("repin host 1"));
        support::r9::write_pin(&config, &log, HOST, 1, &secret("repin host 1"));
        let faults = sandbox.dir.path().join("faults");
        std::fs::create_dir_all(&faults).unwrap();
        let dump = sandbox.dir.path().join("state.json");
        let runtime_log = sandbox.dir.path().join("runtime.log");
        let output = std::fs::File::create(&runtime_log).unwrap();
        let mut runtime = Command::new(env!("CARGO_BIN_EXE_atem"))
            .arg("runtime")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &sandbox.home)
            .env("ATEM_SERVICE", "off")
            .env("XDG_RUNTIME_DIR", &sandbox.run)
            .env("ASTATION_WS", "ws://127.0.0.1:1/ws")
            .env("ASTATION_RELAY_URL", "http://127.0.0.1:1")
            .env("ATEM_TEST_PTY_FAULTS", &faults)
            .env("ATEM_TEST_STATE_DUMP", &dump)
            .stdin(Stdio::null())
            .stdout(output.try_clone().unwrap())
            .stderr(output)
            .spawn()
            .unwrap();
        let host = || -> Value {
            std::fs::read_to_string(&dump)
                .ok()
                .and_then(|t| serde_json::from_str::<Value>(&t).ok())
                .map(|v| v["host"].clone())
                .unwrap_or(Value::Null)
        };
        let until = |what: &str, done: &dyn Fn() -> bool| {
            let deadline = Instant::now() + WAIT;
            while !done() {
                assert!(
                    Instant::now() < deadline,
                    "{case}: timed out waiting for {what}; host {}\n{}",
                    host(),
                    std::fs::read_to_string(&runtime_log).unwrap_or_default()
                );
                std::thread::sleep(Duration::from_millis(20));
            }
        };
        let pinned = json!({"account_id": "acct-repin-a", "atem_device_id": HOST,
                            "host_trust_gen": 1});
        until("the first pin", &|| host() == pinned);
        // The new pin: another trust generation, or another account.
        let seed = secret("repin host 2");
        let (log, want) = match case {
            "trust generation" => {
                log.add_host(HOST, 2, &seed);
                (
                    log,
                    json!({"account_id": "acct-repin-a", "atem_device_id": HOST,
                             "host_trust_gen": 2}),
                )
            }
            _ => {
                let mut other = TestLog::genesis("acct-repin-b", &secret("repin astation b"));
                other.add_host(HOST, 1, &seed);
                (
                    other,
                    json!({"account_id": "acct-repin-b", "atem_device_id": HOST,
                               "host_trust_gen": 1}),
                )
            }
        };
        // The pin's key first: the runtime reopens and is held after reading
        // the old list's pin.
        std::fs::write(faults.join("hold_reopen"), "").unwrap();
        let public = ed25519_dalek::SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes();
        let key = config.join("pairing/host_channel_key");
        let tmp = key.with_extension("tmp");
        std::fs::write(
            &tmp,
            json!({"v": 1, "seed": atem_client::encoding::b64u(&seed),
                   "pub": atem_client::encoding::b64u(&public)})
            .to_string(),
        )
        .unwrap();
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::rename(&tmp, &key).unwrap();
        until("the held reopen", &|| faults.join("reopen_held").exists());
        // The rest of the pin, the list last; then the open reads it.
        support::r9::write_pin(
            &config,
            &log,
            HOST,
            want["host_trust_gen"].as_u64().unwrap(),
            &seed,
        );
        std::fs::remove_file(faults.join("hold_reopen")).unwrap();
        until("the host under the new pin", &|| host() == want);
        unsafe { libc::kill(runtime.id() as libc::pid_t, libc::SIGTERM) };
        let deadline = Instant::now() + WAIT;
        while runtime.try_wait().unwrap().is_none() {
            assert!(Instant::now() < deadline, "{case}: the runtime didn't stop");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// #234 item 2 (option B; owner decision 2026-12-20): a host paired during
/// the account's recovery, its own `add_host` held behind the kit manager's
/// `recovery_add`, waits its own 24 h from the pin on its clock: `atem
/// status` says paired, waiting (usable after about N h more of this host
/// running) and not authorized,
/// from the runtime and from the files; the held entries are kept in
/// `membership.json`. The time waited is persisted, a restart in another
/// boot keeps the wait's start (and what it waited), and once 24 h of host
/// time passed the held entries apply as a carriage: the list reaches its
/// own `add_host` and `host_enc_key`, nothing is held any more, and the
/// host is pinned like any other.
#[test]
#[cfg_attr(not(debug_assertions), ignore = "debug-only test hooks")]
fn a_host_paired_during_a_recovery_waits_its_own_24_h_across_a_restart() {
    let hour = 3_600_000u64;
    let mut b = Box_::held();
    b.set_clock(WALL0, 1_000, "boot-1");
    b.start(true);
    let record = |b: &Box_| b.state()["recovery"][0].clone();
    b.until("atem status: waiting", || {
        b.status_line("Device list").is_some_and(|l| {
            l.starts_with("paired, waiting for the recovery (usable after about 24 h more of this host running)")
        })
    });
    // Read until a passive look answers in time (a busy runtime may miss
    // its 500 ms).
    b.until("atem status: not authorized while waiting", || {
        b.status_line("Authorization").is_some_and(|a| {
            a.starts_with(
                "not authorized (paired, waiting for the account's recovery: usable after about 24 h more of this host running",
            )
        })
    });
    assert_eq!(b.head_seq(), 7);
    assert!(b.state().get("held").is_some());
    // 10 h of host time, persisted.
    b.set_clock(WALL0 + 10 * hour, 1_000 + 10 * hour, "boot-1");
    b.until("the time waited", || {
        record(&b)["mono_waited_ms"].as_u64() == Some(10 * hour)
    });
    b.until("atem status: 14 h left", || {
        b.status_line("Device list").is_some_and(|l| {
            l.starts_with("paired, waiting for the recovery (usable after about 14 h more of this host running)")
        })
    });
    b.stop();
    // The files say the same with no runtime.
    let line = b.status_line("Device list").unwrap();
    assert!(
        line.starts_with("paired, waiting for the recovery (usable after about 14 h more of this host running) (from disk; no runtime running)"),
        "{line}"
    );
    // A restart in another boot: the wait goes on from what it waited, its
    // start kept.
    b.set_clock(WALL0 + 10 * hour + 60_000, 5_000, "boot-2");
    b.start(true);
    b.until("the device list to open again", || {
        b.status_line("Device list")
            .is_some_and(|l| l.starts_with("paired, waiting for the recovery"))
    });
    assert_eq!(
        record(&b)["first_seen_wall"],
        WALL0,
        "the wait's start kept"
    );
    b.set_clock(WALL0 + 24 * hour, 5_000 + 13 * hour, "boot-2");
    b.until("the time waited after the restart", || {
        record(&b)["mono_waited_ms"].as_u64() == Some(23 * hour)
    });
    assert_eq!(record(&b)["state"], "pending", "23 h of host time");
    assert_eq!(b.head_seq(), 7);
    b.set_clock(WALL0 + 25 * hour, 5_000 + 14 * hour + 1, "boot-2");
    b.until("the held entries applied", || b.head_seq() == 10);
    assert_eq!(record(&b)["state"], "active");
    assert_eq!(record(&b)["reason"], "wait_ended");
    assert!(b.state().get("held").is_none(), "nothing held any more");
    // `membership_applied` follows the list's write (after its fences).
    b.until("the applied head", || b.applied_seq() == 10);
    b.until("atem status: pinned", || {
        b.status_line("Device list")
            .is_some_and(|l| l.starts_with("pinned at seq 10"))
    });
    b.stop();
}

/// #234 item 2: a manager in effect on the waiting host (dev-phone)
/// approves the recovery after the held entries; a carriage holding them
/// and the approval (here the host's own fetch, by the debug hook) ends
/// the wait at once: the recovery in effect (`approved`, at the host's
/// head), the held entries and the approval committed.
#[test]
#[cfg_attr(not(debug_assertions), ignore = "debug-only test hooks")]
fn an_approval_behind_the_held_entries_ends_the_wait_at_once() {
    let mut b = Box_::held();
    b.set_clock(WALL0 + 3_600_000, 1_000 + 3_600_000, "boot-1");
    let entries = json!({"entries": [vector("N8"), held_vector("H9_add_host_b"),
        held_vector("H10_host_enc_key_b"), held_vector("A11_approve")]});
    b.mark("carry.json", &entries.to_string());
    b.start(true);
    b.until("the carriage", || !b.carried().is_empty());
    assert!(b.carried()[0].starts_with("Committed"), "{:?}", b.carried());
    assert_eq!(b.head_seq(), 11);
    let record = &b.state()["recovery"][0];
    assert_eq!(record["state"], "active");
    assert_eq!(record["reason"], "approved");
    assert_eq!(record["decided_at_seq"], 7);
    assert!(b.state().get("held").is_none());
    b.until("atem status: pinned", || {
        b.status_line("Device list")
            .is_some_and(|l| l.starts_with("pinned at seq 11"))
    });
    b.stop();
}

/// #234 item 2: a manager vetoes the recovery after the held entries: the
/// recovery is cancelled on this host, its subject's entries (this host's
/// own `add_host` among them) never apply, and `atem status` says the host
/// can't be used and to pair it again once the account is secure, even
/// past the 24 h.
#[test]
#[cfg_attr(not(debug_assertions), ignore = "debug-only test hooks")]
fn a_veto_behind_the_held_entries_leaves_the_host_unusable() {
    let mut b = Box_::held();
    b.set_clock(WALL0 + 3_600_000, 1_000 + 3_600_000, "boot-1");
    let entries = json!({"entries": [vector("N8"), held_vector("H9_add_host_b"),
        held_vector("H10_host_enc_key_b"), held_vector("V11_veto")]});
    b.mark("carry.json", &entries.to_string());
    b.start(true);
    b.until("the carriage", || !b.carried().is_empty());
    assert!(b.carried()[0].starts_with("Committed"), "{:?}", b.carried());
    assert_eq!(b.head_seq(), 7);
    let record = &b.state()["recovery"][0];
    assert_eq!(record["state"], "cancelled");
    assert_eq!(record["reason"], "vetoed");
    const VETOED: &str = "the account's recovery was vetoed: this host can't be used; pair it again once the account is secure: atem unpair, then atem pair";
    b.until("atem status: vetoed", || {
        b.status_line("Device list")
            .is_some_and(|l| l.starts_with(VETOED))
    });
    b.until("atem status: not authorized, vetoed", || {
        b.status_line("Authorization")
            .is_some_and(|a| a.starts_with("not authorized (the account's recovery was vetoed"))
    });
    // A day on: nothing applies.
    b.set_clock(WALL0 + 30 * 3_600_000, 1_000 + 30 * 3_600_000, "boot-1");
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(b.head_seq(), 7);
    assert!(
        b.state().get("held").is_some(),
        "kept: the host stays unusable"
    );
    b.stop();
}
