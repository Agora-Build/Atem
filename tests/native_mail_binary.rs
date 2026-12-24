//! Natives' offline tasks on the receiving host in the real runtime
//! (designs/offline-tasks.md §3, §8 row 8; host-work-v1 §11.5, "The native
//! mailbox on the receiving host", "Admission of natives' objects" and
//! "Natives' gate"): a phone (tests/support/phone.rs, a native member of
//! the pinned device list holding `control`) seals its objects with the
//! shared core and puts them through the fake Station's native mailbox
//! (tests/support/station.rs, the Station's `native_put_check`), and the
//! host reads, admits and runs them on the fake agent. A temp profile with
//! a pinned device list (the Mac, this host and its `host_enc_key`, another
//! host, the phone, a tablet and a viewer without `control`) and agent
//! hosting on; the host's relay link with the fake Astation in the room (a
//! paired host connects only through the relay since the owner's decision
//! of 2026-12-20), the fake Station behind it requiring the host's route
//! proof at connect (as a Station associates a link only after it: its
//! `heads` carry the native mailbox once the host announced
//! `host.native_mail` there). `host.delegated` (and
//! with it `host.native_mail`) comes from the debug hook
//! (`ATEM_TEST_HOST_FEATURES`). The host's state is read from the debug
//! state dump, its store (`runtime/host-work.sqlite`) and the phone's own
//! channel; its clocks are moved on the debug host clock, never by waiting.
//! Every test of the runtime needs the debug hooks (release builds ignore
//! them); the fake Station's own test runs in every build.
#![cfg(target_os = "linux")]
mod support;

use atem_client::SignedObject;
use atem_client::host_mail::NativePlain;
use atem_client::host_mail::mailbox::{MailboxRefusedCall, MailboxToStation, PutRefusal};
use serde_json::{Value, json};
use std::cell::Cell;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use support::astation::{ASTATION, Event, FakeAstation, write_verified_pairing};
use support::delegated::{
    Dev, HostIds, HostRig, WAIT, attempts, complete_turn, complete_turn_with, escs, hosting_toml,
    in_turn, input, intents, never_ran, private, record, stored, task, uuid, wait_stored,
};
use support::host_clock::HostClock;
use support::phone::{Phone, Put, object_id};
use support::r9::{Router, write_pin};
use support::r9log::{MAC, TestLog, secret};
use support::sender::{Receiver, SenderHost};
use support::station::{FakeStation, HOST_NATIVE_MAIL, Pump};
use support::{Sandbox, within};

const ACCOUNT: &str = "acct-native-mail";
/// The receiving host (the runtime under test).
const HOST: &str = "host-native-mail";
/// Another host of the account, with a `host_enc_key` of its own: a
/// phone's object for it is misrouted in this host's native mailbox.
const OTHER_HOST: &str = "host-native-other";
/// A native member holding `control`: the phone of these tests.
const PHONE: &str = "dev-phone";
/// Another native member holding `control`.
const TABLET: &str = "dev-tablet";
/// A native member without `control` (`view` only).
const VIEWER: &str = "dev-viewer";
/// The seeds of the hosts' keys.
const HOST_SEED: &str = "native mail host";
const HOST_ENC_SEED: &str = "native mail host enc";
const OTHER_SEED: &str = "native mail other host";
const OTHER_ENC_SEED: &str = "native mail other host enc";
/// A fake Station's origin where no runtime runs (the rig's is its relay
/// setting, [`Rig::origin`]).
const STATION: &str = "http://127.0.0.1:1";
const MIN: u64 = 60_000;
const HOUR: u64 = 60 * MIN;
/// The debug hook's features: `host.delegated` brings `host.native_mail`
/// (designs/offline-tasks.md §3.1).
const DELEGATED: &str = "host.delegated";
/// Delegated host work with native mail off (the behaviour before it).
const NO_NATIVE_MAIL: &str = "host.delegated,-host.native_mail";
/// What a native's task waits with while the native mailbox holds it
/// (§3.7: its part closed, or its own inbox row waiting).
const MAILBOX_WAIT: &str = "waiting for the Station's mailbox";
const BEHIND: &str = "waiting for an earlier task on this session";
/// A task that completed at its turn's end with its final text as its
/// answer (designs/task-results.md §1.4).
const TURN_DONE: &str = "turn done; its final answer is the reply";
const CANCELLED: &str = "cancelled before submission";
/// A refused mailbox sync's backoff on the host's monotonic clock (§11.4's
/// 30 s), and a margin.
const PAST_BACKOFF: u64 = 31_000;
/// The host the clients name.
const IDS: HostIds = HostIds {
    account: ACCOUNT,
    host: HOST,
};

/// The account's device list: the Mac, this host (trust generation 1) and
/// its `host_enc_key` entry, another host and its key, the phone and the
/// tablet (`control`, `view`) and the viewer (`view`).
fn device_list() -> TestLog {
    let mut log = TestLog::genesis(ACCOUNT, &secret("native mail astation"));
    let host_seed = secret(HOST_SEED);
    log.add_host(HOST, 1, &host_seed);
    let me = SenderHost::new(&log, HOST, 1, &host_seed).with_enc(&secret(HOST_ENC_SEED));
    log.append(MAC, me.enc_key_action());
    let other_seed = secret(OTHER_SEED);
    log.add_host(OTHER_HOST, 1, &other_seed);
    let other = SenderHost::new(&log, OTHER_HOST, 1, &other_seed).with_enc(&secret(OTHER_ENC_SEED));
    log.append(MAC, other.enc_key_action());
    log.add_native(PHONE, &["control", "view"]);
    log.add_native(TABLET, &["control", "view"]);
    log.add_native(VIEWER, &["view"]);
    log
}

struct Rig {
    sandbox: Sandbox,
    astation: FakeAstation,
    /// The account's device list: pinned at the start, then grown where
    /// the test says.
    log: TestLog,
    station: Arc<Mutex<FakeStation>>,
    /// The Station online on its own ([`Rig::online`]).
    pump: Mutex<Option<Pump>>,
    clock: HostClock,
    runtime: Option<Child>,
    /// The host's link (the fake's connection number), the newest.
    link: Cell<u64>,
    fake: PathBuf,
    /// The debug hook's features (`ATEM_TEST_HOST_FEATURES`; none: unset,
    /// as in every release build).
    features: Option<&'static str>,
}

impl Rig {
    /// A verified host whose pinned list is [`device_list`], agent hosting
    /// on (the profile and route `backend` for the Mac, the phone and the
    /// tablet; natives' tasks name the implied route `direct`), its
    /// encryption key the one the list sets, the runtime running with the
    /// debug hook's `features`. The fake Station holds the same list and
    /// requires the host's relay proof at connect; it answers only
    /// once a test puts it online ([`Rig::online`]).
    fn start(features: Option<&'static str>) -> Rig {
        let rig = Rig::prepared(features);
        rig.with_runtime()
    }

    /// [`Rig::start`], with `marker` (a fault or hold) in the faults
    /// directory before the runtime starts.
    fn start_with(features: Option<&'static str>, marker: &str) -> Rig {
        let rig = Rig::prepared(features);
        rig.fault(marker);
        rig.with_runtime()
    }

    fn prepared(features: Option<&'static str>) -> Rig {
        let sandbox = Sandbox::new();
        write_verified_pairing(&sandbox.config(), ACCOUNT, HOST, 1);
        let log = device_list();
        write_pin(&sandbox.config(), &log, HOST, 1, &secret(HOST_SEED));
        // The key the host would make, set by the list's entry (only a key
        // the committed list set opens mail).
        SenderHost::write_enc_key(&sandbox.config(), 1, &secret(HOST_ENC_SEED));
        let fake = sandbox.dir.path().join("fake");
        std::fs::create_dir_all(&fake).unwrap();
        let bin = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/approvals/fake-agent.py");
        let env_file = sandbox.dir.path().join("provider.json");
        private(
            &env_file,
            &json!({"CLAUDE_CLI_BIN": bin, "FAKE_DIR": fake}).to_string(),
        );
        let principals = [
            format!("member:{MAC}"),
            format!("member:{PHONE}"),
            format!("member:{TABLET}"),
        ];
        private(
            &sandbox.config().join("runtime.toml"),
            &hosting_toml(&sandbox.home, &env_file, &principals),
        );
        std::fs::create_dir_all(sandbox.dir.path().join("faults")).unwrap();
        // A paired host connects only through the relay (the owner's
        // decision of 2026-12-20): Astation's fake is its relay identity
        // room too, the Station's challenge at connect.
        let astation = FakeAstation::start_with_relay();
        // Made before the runtime: it takes the host's calls from the start.
        let mut station = FakeStation::new(&astation, &astation.relay_base(), &log, HOST, 1);
        station.silence_heads(true);
        let clock = HostClock::start(sandbox.dir.path(), "host-clock");
        Rig {
            sandbox,
            astation,
            log,
            station: Arc::new(Mutex::new(station)),
            pump: Mutex::new(None),
            clock,
            runtime: None,
            link: Cell::new(0),
            fake,
            features,
        }
    }

    /// The runtime started, its link authenticated; the Station requires
    /// its proof there from now on.
    fn with_runtime(mut self) -> Rig {
        self.runtime = Some(self.spawn());
        self.link.set(self.next_link(0));
        let atem_id = support::station::atem_id(&self.sandbox.config());
        self.station().require_relay_proof(ASTATION, &atem_id);
        self
    }

    /// The relay setting the rig gives the runtime (Astation's fake, its
    /// relay identity room): the selected Station's origin, normalized, so
    /// the fake Station's: the host's own Station.
    fn origin(&self) -> String {
        self.astation.relay_base()
    }

    /// `atem runtime` with the rig's hooks, its output appended to
    /// `runtime.log`.
    fn spawn(&self) -> Child {
        let output = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.sandbox.dir.path().join("runtime.log"))
            .unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_atem"));
        command.env_clear();
        if let Some(features) = self.features {
            command.env("ATEM_TEST_HOST_FEATURES", features);
        }
        // A killed runtime's socket file and state dump aren't the new one's.
        let _ = std::fs::remove_file(self.sandbox.config().join("runtime.socket"));
        let _ = std::fs::remove_file(self.dump_file());
        command
            .arg("runtime")
            .env("ATEM_TEST_PTY_FAULTS", self.faults())
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.sandbox.home)
            .env("ATEM_SERVICE", "off")
            .env("XDG_RUNTIME_DIR", &self.sandbox.run)
            .env("ASTATION_WS", &self.astation.url)
            .env("ASTATION_RELAY_URL", self.origin())
            .env("ATEM_TEST_STATE_DUMP", self.dump_file())
            .env("ATEM_TEST_HOST_CLOCK", &self.clock.path)
            .env("ATEM_TEST_NO_INIT_LIMIT", "1")
            .stdin(Stdio::null())
            .stdout(output.try_clone().unwrap())
            .stderr(output)
            .spawn()
            .unwrap()
    }

    /// The runtime's next link after `after`: the one Astation
    /// authenticated.
    fn next_link(&self, after: u64) -> u64 {
        loop {
            match self.astation.events.recv_timeout(WAIT) {
                Ok(Event::Authenticated(link)) if link > after => break link,
                Ok(_) => {}
                Err(_) => panic!(
                    "the runtime's link never authenticated\n{}",
                    self.runtime_log()
                ),
            }
        }
    }

    fn link(&self) -> u64 {
        self.link.get()
    }

    /// The faults' directory (`ATEM_TEST_PTY_FAULTS`).
    fn faults(&self) -> PathBuf {
        self.sandbox.dir.path().join("faults")
    }

    /// Puts marker `name` (a crash point, used once, or a hold).
    fn fault(&self, name: &str) {
        private(&self.faults().join(name), "");
    }

    /// Removes the hold `name`.
    fn release(&self, name: &str) {
        std::fs::remove_file(self.faults().join(name)).unwrap();
    }

    fn station(&self) -> MutexGuard<'_, FakeStation> {
        self.station.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The fake Station online from now on, as a Station is: a thread
    /// answers every call of the host's newest link, challenges a new link
    /// for its proof and announces `heads` (on a proved link at once, then
    /// every second). Then waits for the gate ([`Rig::gate_open`]).
    fn online(&self) {
        self.station().silence_heads(false);
        *self.pump.lock().unwrap() = Some(Pump::start(self.station.clone()));
        self.gate_open();
    }

    /// The Station answers nothing more until a test says again.
    fn offline(&self) {
        drop(self.pump.lock().unwrap().take());
        self.station().silence_heads(true);
    }

    /// Waits until the host's own Station's gate is open (its feed read to
    /// the announced head, the device list holding the announced head), and
    /// its native mailbox's part with it when native mail runs (§3.7:
    /// announced on the Station's `heads` and read to its head).
    fn gate_open(&self) {
        self.within("the host's own Station's gate", || {
            let station = self.dump()["station"].clone();
            let native = station["native_part"].as_str();
            station["feed"]["open"] == true
                && station["list_part"] == true
                && native.is_none_or(|part| part == "open")
        });
    }

    fn dump_file(&self) -> PathBuf {
        self.sandbox.dir.path().join("state.json")
    }

    /// The host's state after its last pass (the debug state dump).
    fn dump(&self) -> Value {
        std::fs::read(self.dump_file())
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or(Value::Null)
    }

    /// The native mailbox client's state (`MailboxClient::dump`).
    fn native(&self) -> Value {
        self.dump()["station"]["native_mailbox"].clone()
    }

    /// Natives' native mailbox part, as the gate reads it.
    fn native_part(&self) -> Value {
        self.dump()["station"]["native_part"].clone()
    }

    /// Waits for two passes of the broker begun after now.
    fn two_passes(&self) {
        let pass = |rig: &Rig| rig.dump()["pass"].as_u64().unwrap_or(0);
        let now = pass(self);
        self.within("two passes", || pass(self) >= now + 2);
    }

    fn runtime_log(&self) -> String {
        std::fs::read_to_string(self.sandbox.dir.path().join("runtime.log")).unwrap_or_default()
    }

    /// Waits up to a minute for `done`; a timeout shows the host's Station
    /// state and the end of its log.
    #[track_caller]
    fn within(&self, what: &str, mut done: impl FnMut() -> bool) {
        let deadline = Instant::now() + WAIT;
        while !done() {
            if Instant::now() >= deadline {
                let log = self.runtime_log();
                let tail: Vec<_> = log.lines().rev().take(30).collect();
                let station = self.dump()["station"].clone();
                panic!(
                    "timed out waiting for {what}\nnative mailbox: {}\nnative part: {}\nlog (newest first):\n{}",
                    station["native_mailbox"],
                    station["native_part"],
                    tail.join("\n")
                );
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// A router on the host's link (drop it before the runtime restarts: it
    /// takes the link's events).
    fn router(&self) -> Router<'_> {
        Router::on(&self.astation, self.link())
    }

    /// `device`'s channel (a native member of the list).
    fn dev(&self, r: &mut Router, device: &str) -> Dev {
        Dev::new(r, IDS, &self.log, device, false)
    }

    /// `object`, put by its phone through the Station (its HTTPS carrier):
    /// stored, its position in this host's native mailbox.
    #[track_caller]
    fn put(&self, object: &SignedObject) -> u64 {
        Phone::put_stored(&mut self.station(), object)
    }

    /// `object` stored in this host's native mailbox with no intake check
    /// (a Station that skips its checks, §2.5): its position.
    fn store(&self, object: &SignedObject) -> u64 {
        self.station().store_native(object)
    }

    /// `device`'s task `t` (`work_enqueue`'s `task`) through the implied
    /// route `direct`, sealed from the rig's list as it is now.
    fn task_object(&self, device: &str, t: &Value) -> SignedObject {
        Phone::new(device).task(&self.log.log, HOST, "direct", 1, t)
    }

    /// The host's native `mailbox_done`s so far: `(link, mailbox_id,
    /// position)`.
    fn native_dones(&self) -> Vec<(u64, String, u64)> {
        self.station()
            .native_calls()
            .into_iter()
            .filter_map(|(link, call)| match call {
                MailboxToStation::Done(done) => Some((link, done.mailbox_id, done.position)),
                _ => None,
            })
            .collect()
    }

    /// The host-work store, if the runtime made it.
    fn store_db(&self) -> Option<rusqlite::Connection> {
        open_db(&self.sandbox.config().join("runtime/host-work.sqlite"))
    }

    /// The host-work store (made by the runtime).
    fn db(&self) -> rusqlite::Connection {
        self.store_db().expect("the host-work store")
    }

    /// Rows of `table` (none without the store or the table).
    fn count(&self, table: &str) -> u64 {
        self.store_db().map_or(0, |db| count_in(&db, table))
    }

    /// The native inbox's rows: `(device_id, object_id, kind)`, in order.
    fn inbox(&self) -> Vec<(String, String, String)> {
        self.store_db().map_or_else(Vec::new, |db| inbox_of(&db))
    }

    /// The native mailbox's refusal rows: `(reason, device_id, object_id)`,
    /// in order.
    fn refused(&self) -> Vec<(String, Option<String>, Option<String>)> {
        let Some(db) = self.store_db() else {
            return Vec::new();
        };
        let Ok(mut q) = db
            .prepare("SELECT reason, device_id, object_id FROM native_mailbox_refused ORDER BY n")
        else {
            return Vec::new();
        };
        q.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    /// The stored native cursor: `(mailbox_id, position)`.
    fn cursor(&self) -> Option<(String, u64)> {
        self.store_db()?
            .query_row(
                "SELECT mailbox_id, cursor FROM native_mailbox_cursor WHERE one=1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .ok()
    }

    /// The native dones the store owes: `(mailbox_id, position)`.
    fn owed(&self) -> Vec<(String, u64)> {
        let Some(db) = self.store_db() else {
            return Vec::new();
        };
        let Ok(mut q) =
            db.prepare("SELECT mailbox_id, position FROM native_mailbox_dones ORDER BY 1, 2")
        else {
            return Vec::new();
        };
        q.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    /// Whether the host-work store holds a record of task `tid`.
    fn has_task(&self, tid: &Value) -> bool {
        self.store_db().is_some_and(|db| {
            db.query_row(
                "SELECT count(*) FROM work WHERE id=?1",
                [tid.as_str().unwrap()],
                |r| r.get::<_, i64>(0),
            )
            .is_ok_and(|n| n == 1)
        })
    }

    /// The runtime is killed (`SIGKILL`); its workers live on.
    fn kill(&mut self) {
        self.sandbox.track();
        let mut child = self.runtime.take().unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
    }

    /// The runtime killed itself at a crash point (`SIGKILL`), and its link
    /// ended: everything it sent has reached the fakes.
    fn died(&mut self) {
        use std::os::unix::process::ExitStatusExt;
        self.sandbox.track();
        let deadline = Instant::now() + WAIT;
        let status = loop {
            if let Some(status) = self.runtime.as_mut().unwrap().try_wait().unwrap() {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "the crash point never fired\n{}",
                self.runtime_log()
            );
            std::thread::sleep(Duration::from_millis(20));
        };
        self.runtime = None;
        assert_eq!(status.signal(), Some(libc::SIGKILL), "{status:?}");
        let sender = self.astation.sender();
        let link = self.link();
        within("the link's end", || sender.ended(link));
    }

    /// A runtime again (after it died or was killed), on a new link; the
    /// Station, online or not, requires its proof there.
    fn start_again(&mut self) {
        self.runtime = Some(self.spawn());
        let link = self.next_link(self.link());
        self.link.set(link);
    }
}

impl HostRig for Rig {
    fn config_dir(&self) -> PathBuf {
        self.sandbox.config()
    }

    fn fake_dir(&self) -> PathBuf {
        self.fake.clone()
    }
}

impl Drop for Rig {
    /// The runtime stopped; then, after every scenario that passed, the
    /// check each shares (row 8 review, I2): the host never called its
    /// native mailbox on a link that hadn't announced `host.native_mail`
    /// (the fake Station's count, after it read every call the runtime
    /// sent before its link ended).
    fn drop(&mut self) {
        drop(self.pump.get_mut().unwrap().take());
        self.sandbox.track();
        if let Some(mut child) = self.runtime.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if std::thread::panicking() {
            return;
        }
        let sender = self.astation.sender();
        let link = self.link();
        within("the runtime's link to end", || sender.ended(link));
        let mut station = self.station.lock().unwrap_or_else(|e| e.into_inner());
        station.serve_latest();
        assert_eq!(
            station.native_calls_unannounced(),
            0,
            "a native mailbox call on a link that hadn't announced host.native_mail"
        );
    }
}

/// A host-work store at `path`, if there is one.
fn open_db(path: &std::path::Path) -> Option<rusqlite::Connection> {
    use rusqlite::OpenFlags;
    if !path.exists() {
        return None;
    }
    let db = rusqlite::Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .ok()?;
    db.busy_timeout(Duration::from_secs(5)).unwrap();
    Some(db)
}

fn count_in(db: &rusqlite::Connection, table: &str) -> u64 {
    db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
        .unwrap_or(0)
}

fn inbox_of(db: &rusqlite::Connection) -> Vec<(String, String, String)> {
    let Ok(mut q) =
        db.prepare("SELECT device_id, object_id, kind FROM native_mailbox_inbox ORDER BY n")
    else {
        return Vec::new();
    };
    q.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// The native mailbox's tables (and admission's) in a store.
fn native_tables(db: &rusqlite::Connection) -> i64 {
    db.query_row(
        "SELECT count(*) FROM sqlite_master WHERE type='table' AND name GLOB 'native_*'",
        [],
        |r| r.get(0),
    )
    .unwrap()
}

fn host() -> Value {
    IDS.json()
}

fn work(dev: &mut Dev, r: &mut Router, tid: &Value) -> Value {
    dev.request(r, json!({"op":"work_query","host":host(),"task_id":tid}))
}

fn reply_query(dev: &mut Dev, r: &mut Router, tid: &Value) -> Value {
    dev.request(r, json!({"op":"reply_query","host":host(),"task_id":tid}))
}

/// `dev` enqueues `t` over its channel through the implied route `direct`
/// (as a phone re-sends what the mailbox may also carry, §3.8): the reply.
fn enqueue_direct(dev: &mut Dev, r: &mut Router, t: &Value) -> Value {
    dev.request(
        r,
        json!({"op":"work_enqueue","host":host(),"route_id":"direct","route_revision":1,
            "task":t}),
    )
}

/// Waits until the host has a record of task `tid` (a mailbox's task is
/// stored only at its admission), then until it is stored in `state`,
/// with `detail`.
#[track_caller]
fn wait_task(rig: &Rig, tid: &Value, state: &str, detail: &str) {
    rig.within("the task's record", || rig.has_task(tid));
    wait_stored(rig, tid, state, detail);
}

/// The ends of task `tid`'s attempts, in order.
fn ends(rig: &Rig, tid: &Value) -> Vec<Option<String>> {
    attempts(rig, tid).into_iter().map(|(_, end)| end).collect()
}

/// The fake agent's turn ends with the text `answer` as its last message.
fn answer_turn(rig: &Rig, tid: &Value, answer: &str) {
    complete_turn_with(rig, tid, &json!([{"type": "text", "text": answer}]));
}

/// The host's list head `seq`, as pinned and committed.
fn list_head(rig: &Rig) -> u64 {
    let path = rig.sandbox.config().join("pairing/membership.json");
    let state: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    state["head"]["seq"].as_u64().unwrap()
}

// ── The fake Station's native mailbox ──

/// The fake Station takes a phone's puts by the shared core's check
/// (designs/offline-tasks.md §2.2, `native_put_check`; no runtime): the
/// phone's task is stored at the next position of this host's native
/// mailbox, its native mailbox's own id, never host senders'; the same
/// bytes again are `mailbox_stored` and stored once (idempotency on
/// `(device_id, id)` by `object_hash`), other bytes under that key
/// `id_reused`; `forbidden` for a forged object, a native without
/// `control`, a device the list doesn't hold and a host's own object (an
/// `atem-envelope`: a phone puts natives' objects only); a phone's object
/// for another host goes to that host's native mailbox; `expired` on the
/// Station's clock; bytes the shared reader refuses get no frame (the
/// carrier's own refusal).
#[test]
fn the_fake_station_takes_natives_puts_by_the_shared_check() {
    let astation = FakeAstation::start();
    let log = device_list();
    let mut station = FakeStation::new(&astation, STATION, &log, HOST, 1);
    let phone = Phone::new(PHONE);
    let now = support::r9log::host_now().wall_ms;
    let launch = json!({"session_id": "ses-aaaaaaaaaaaa", "process_gen": uuid()});
    let t = support::delegated::task_until(IDS, &launch, "FAKE_TASK", now + HOUR);
    let object = phone.task(&log.log, HOST, "direct", 1, &t);
    assert_eq!(Phone::put_stored(&mut station, &object), 1);
    assert_eq!(Phone::put(&mut station, &object), Put::Stored, "again");
    assert_eq!(station.native_positions(), [1], "stored once");
    assert_ne!(station.native_mailbox_id(), station.mailbox_id());
    assert!(
        station.mailbox_positions().is_empty(),
        "never host senders'"
    );
    // Another object under the same id.
    let reused = phone.seal_with_id(
        &log.log,
        HOST,
        &object_id(&object),
        &NativePlain::Cancel {
            task_id: t["task_id"].as_str().unwrap().into(),
        },
        now + HOUR,
    );
    assert_eq!(
        Phone::put(&mut station, &reused),
        Put::Refused(PutRefusal::IdReused)
    );
    let cancel = NativePlain::Cancel { task_id: uuid() };
    let forbidden = [
        phone.forged(&log.log, HOST, &cancel, now + HOUR),
        Phone::new(VIEWER).seal_with_id(&log.log, HOST, &uuid(), &cancel, now + HOUR),
        // A device the Station's list doesn't hold.
        Phone::new("dev-stranger").seal_with_id(&log.log, HOST, &uuid(), &cancel, now + HOUR),
        {
            let sender = SenderHost::new(&log, OTHER_HOST, 1, &secret(OTHER_SEED));
            let to = Receiver::other(HOST, 1, HOST_ENC_SEED);
            sender.request(&to, log.log.head(), "a host's object")
        },
    ];
    for object in &forbidden {
        assert_eq!(
            Phone::put(&mut station, object),
            Put::Refused(PutRefusal::Forbidden)
        );
    }
    // For another host: in its native mailbox, never this host's.
    let elsewhere = phone.for_other_host(&log.log, OTHER_HOST, &cancel, now + HOUR);
    assert_eq!(Phone::put(&mut station, &elsewhere), Put::Stored);
    assert_eq!(station.native_positions(), [1]);
    assert_eq!(station.native_position_of(&object_id(&elsewhere)), None);
    // Expired on the Station's clock.
    let late = phone.cancel(&log.log, HOST, &uuid());
    station.station_time(now + 2 * HOUR);
    assert_eq!(
        Phone::put(&mut station, &late),
        Put::Refused(PutRefusal::Expired)
    );
    assert_eq!(
        station.put_native(b"{\"type\":\"relay\",\"op\":\"mailbox_put\"}"),
        None
    );
    assert_eq!(station.native_calls_unannounced(), 0);
}

/// Astation's answer (b) to the owed dones at a re-verify (#120
/// 7808168877), as the fake Station keeps it: a `mailbox_done` naming the
/// host's own native mailbox at an earlier trust generation than its
/// link's association is served (the object removed, the done answered;
/// the same answer again when nothing is there), on a link of the same
/// account only (one the fake associates with another account is
/// refused); never a `mailbox_sync` of it, never a done of another host's
/// mailbox, nor of a later generation's from an older link.
#[test]
fn the_fake_station_takes_a_done_for_an_earlier_generation_of_the_same_host() {
    use atem_client::host_mail::mailbox::{MailboxDone, MailboxSync, MailboxToHost};
    let astation = FakeAstation::start();
    let log = device_list();
    let mut station = FakeStation::new(&astation, STATION, &log, HOST, 1);
    let phone = Phone::new(PHONE);
    let now = support::r9log::host_now().wall_ms;
    let cancel = |id: String| NativePlain::Cancel { task_id: id };
    for _ in 0..2 {
        let object = phone.seal_with_id(&log.log, HOST, &uuid(), &cancel(uuid()), now + HOUR);
        assert_eq!(Phone::put(&mut station, &object), Put::Stored);
    }
    let elsewhere = phone.for_other_host(&log.log, OTHER_HOST, &cancel(uuid()), now + HOUR);
    assert_eq!(Phone::put(&mut station, &elsewhere), Put::Stored);
    let old = station.native_mailbox_id_at(HOST, 1);
    // The host verified again: links from 10 on are trust generation 2's.
    station.reassociate(2, 10);
    let new = station.native_mailbox_id_at(HOST, 2);
    assert_ne!(old, new);
    let done = |mailbox_id: &str, position: u64| {
        MailboxToStation::Done(MailboxDone {
            request_id: uuid(),
            mailbox_id: mailbox_id.into(),
            position,
        })
    };
    let read = |answer: Option<String>| MailboxToHost::decode(answer.unwrap().as_bytes()).unwrap();
    let refused = |answer: Option<String>| {
        matches!(
            read(answer),
            MailboxToHost::DoneRefused { .. } | MailboxToHost::SyncRefused { .. }
        )
    };
    // Another account's link: refused, nothing removed.
    station.serve_other_account(true);
    assert!(refused(station.mailbox_answer(10, done(&old, 1))));
    assert_eq!(station.native_positions_at(HOST, 1), [1, 2]);
    station.serve_other_account(false);
    // The same account: served, and the same again.
    for _ in 0..2 {
        match read(station.mailbox_answer(10, done(&old, 1))) {
            MailboxToHost::DoneResult(result) => {
                assert_eq!(
                    (result.mailbox_id.as_str(), result.position),
                    (old.as_str(), 1)
                )
            }
            other => panic!("not served: {other:?}"),
        }
    }
    assert_eq!(station.native_positions_at(HOST, 1), [2]);
    // Never a sync of it.
    let sync = MailboxToStation::Sync(MailboxSync {
        request_id: uuid(),
        mailbox_id: old.clone(),
        after: 0,
    });
    assert!(refused(station.mailbox_answer(10, sync)));
    // Never another host's mailbox, nor a later generation's from an older
    // link.
    assert_eq!(station.native_positions_at(OTHER_HOST, 1), [1]);
    let other_host = station.native_mailbox_id_at(OTHER_HOST, 1);
    assert!(refused(station.mailbox_answer(10, done(&other_host, 1))));
    assert_eq!(station.native_positions_at(OTHER_HOST, 1), [1]);
    assert!(refused(station.mailbox_answer(5, done(&new, 1))));
    let earlier: Vec<bool> = station.earlier_dones().iter().map(|d| d.3).collect();
    assert_eq!(earlier, [false, true, true]);
}

// ── A task while the host is down (§3.2, §3.3, §3.6) ──

/// §8 row 8: the phone's task to a session of the host is put while the
/// host's runtime is down (its worker lives on). Started again, the host
/// proves itself to its Station, announces `host.native_mail`, reads its
/// native mailbox and marks the object done (the Station keeps nothing),
/// admits the task (a delegated task of the phone's, on the implied route
/// `direct`, its admission naming the mailbox object it came in), and runs
/// it on the fake agent once its gate opens; at its turn's end it completes
/// with its answer. The phone, back on a channel, reads it with
/// `work_query` and `reply_query`. One attempt, the prompt written once.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_task_put_while_the_host_is_down_runs_at_start_and_completes_with_its_answer() {
    let mut rig = Rig::start(Some(DELEGATED));
    rig.online();
    let launch = {
        let mut r = rig.router();
        let mut phone = rig.dev(&mut r, PHONE);
        let launch = phone.session(&mut r, &rig);
        phone.close(&mut r);
        launch
    };
    rig.kill();
    let t = task(IDS, &launch, "NATIVE_WHILE_DOWN", HOUR);
    let tid = &t["task_id"];
    let object = rig.task_object(PHONE, &t);
    assert_eq!(rig.put(&object), 1);
    let mailbox_id = rig.station().native_mailbox_id();
    let signed_seq = rig.log.log.head().seq;
    rig.start_again();
    in_turn(&rig, tid, "NATIVE_WHILE_DOWN");
    answer_turn(&rig, tid, "NATIVE_ANSWER");
    wait_stored(&rig, tid, "completed", TURN_DONE);
    // What the host holds: a delegated task of the phone's, its mailbox
    // provenance, nothing left in the inbox, the object claimed and done.
    let admitted = record(&rig, tid);
    assert_eq!(
        admitted["principal"],
        format!("member:{PHONE}"),
        "{admitted}"
    );
    assert_eq!(admitted["route_id"], "direct", "{admitted}");
    assert_eq!(
        admitted["delegated"]["mailbox"],
        json!({"object_id": object_id(&object), "signed_seq": signed_seq}),
        "{admitted}"
    );
    assert!(rig.inbox().is_empty());
    assert!(rig.refused().is_empty(), "{:?}", rig.refused());
    assert_eq!(rig.count("native_mailbox_claims"), 1);
    assert_eq!(rig.cursor(), Some((mailbox_id.clone(), 1)));
    rig.within("the done answered", || rig.owed().is_empty());
    // What the Station holds: nothing; one done, on the new link.
    assert!(rig.station().native_positions().is_empty());
    assert_eq!(rig.native_dones(), [(rig.link(), mailbox_id, 1)]);
    assert_eq!(rig.station().native_calls_unannounced(), 0);
    // The phone reads it over a channel.
    let mut r = rig.router();
    let mut phone = rig.dev(&mut r, PHONE);
    let status = work(&mut phone, &mut r, tid);
    assert_eq!(
        (
            &status["result"]["work"]["state"],
            &status["result"]["work"]["detail"]
        ),
        (&json!("completed"), &json!(TURN_DONE)),
        "{status}"
    );
    let read = reply_query(&mut phone, &mut r, tid);
    assert_eq!(read["result"]["reply"]["text"], "NATIVE_ANSWER", "{read}");
    assert_eq!(input(&rig).matches("NATIVE_WHILE_DOWN").count(), 1);
    assert_eq!(ends(&rig, tid), [Some("started".to_string())]);
}

/// The task hint (designs/offline-tasks.md §4.4, §8 row 9;
/// `host.task_hints`, with `host.delegated`): a task put through the
/// native mailbox while
/// the host runs gets its `hint_id` at admission, and the phone, its
/// sender, alone gets a sealed `task_status` hint at its admission and one
/// at its settling (`completed`), under the same `hint_id`, the second
/// later; nothing of the task in clear.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_task_put_through_the_native_mailbox_is_hinted_to_its_sender() {
    use atem_client::push::{TASK_KIND, TaskHint, Verifier};
    use atem_client::session::host_work::{TASK_HINTS_FEATURE, WorkState};
    let rig = Rig::start(Some("host.delegated"));
    rig.online();
    let mut r = rig.router();
    let mut phone = rig.dev(&mut r, PHONE);
    assert!(
        phone
            .a
            .welcome()
            .features
            .iter()
            .any(|f| f == TASK_HINTS_FEATURE)
    );
    let launch = phone.session(&mut r, &rig);
    phone.close(&mut r);
    let t = task(IDS, &launch, "NATIVE_HINTED", HOUR);
    let tid = &t["task_id"];
    rig.put(&rig.task_object(PHONE, &t));
    in_turn(&rig, tid, "NATIVE_HINTED");
    answer_turn(&rig, tid, "NATIVE_HINT_ANSWER");
    wait_stored(&rig, tid, "completed", TURN_DONE);
    let hint_id: String = rig
        .db()
        .query_row(
            "SELECT hint_id FROM work WHERE id=?1",
            [tid.as_str().unwrap()],
            |row| row.get(0),
        )
        .unwrap();
    // The relay's messages on the link: every task hint, once each.
    let mut hints: Vec<TaskHint> = Vec::new();
    let deadline = Instant::now() + WAIT;
    while !hints.iter().any(|h| {
        h.open(&rig.log.keys, &support::r9log::enc(PHONE), PHONE)
            .unwrap()
            .state
            == WorkState::Completed
    }) {
        let left = deadline.saturating_duration_since(Instant::now());
        let message = r.other_within(left).expect("the settling's task hint");
        if message["type"] != "relay" || message["op"] != "push_hint" {
            continue;
        }
        assert!(!message.to_string().contains(tid.as_str().unwrap()));
        for h in message["hints"].as_array().unwrap() {
            if h["body"]["kind"] != TASK_KIND {
                continue;
            }
            let object = SignedObject::parse(h.to_string().as_bytes()).unwrap();
            let hint = TaskHint::verify(&object, &rig.log.log, rig.clock.wall(), Verifier::Client)
                .unwrap();
            if !hints.iter().any(|seen| seen.identity() == hint.identity()) {
                hints.push(hint);
            }
        }
    }
    let opened: Vec<_> = hints
        .iter()
        .map(|h| {
            h.open(&rig.log.keys, &support::r9log::enc(PHONE), PHONE)
                .unwrap()
        })
        .collect();
    assert_eq!(hints.len(), 2, "{opened:?}");
    assert!(
        hints
            .iter()
            .all(|h| h.device_id() == PHONE && h.key().hint_id == hint_id)
    );
    assert!(opened.iter().all(|p| p.task_id == tid.as_str().unwrap()));
    assert!(!opened[0].state.terminal(), "{opened:?}");
    assert_eq!(opened[1].state, WorkState::Completed);
    assert_eq!(opened[1].detail, TURN_DONE);
    assert!(hints[1].created_at() > hints[0].created_at());
}

// ── Stops (§3.5) ──

/// §3.5, §3.7: the phone's `cancel` put behind its task while the host is
/// down. Started again, the host reads the task's page and admits it, and
/// the Station holds the cancel's page: the native mailbox not read to its
/// head, the task waits `blocked`, `waiting for the Station's mailbox`,
/// never attempted. The cancel's page read, the cancel admitted: the task
/// is `cancelled` and never runs. Then an early cancel: the phone's
/// `cancel` of a task the host doesn't have yet, put first, is kept as an
/// early stop (`native_stops`), and the task put after it is cancelled at
/// its admission; it never runs and the early stop is used up.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_cancel_put_before_its_task_is_admitted_stops_it() {
    let mut rig = Rig::start(Some(DELEGATED));
    rig.online();
    let launch = {
        let mut r = rig.router();
        let mut phone = rig.dev(&mut r, PHONE);
        phone.session(&mut r, &rig)
    };
    rig.offline();
    rig.kill();
    let phone = Phone::new(PHONE);
    let t = task(IDS, &launch, "NATIVE_CANCELLED", HOUR);
    let tid = &t["task_id"];
    rig.put(&rig.task_object(PHONE, &t));
    rig.put(&phone.cancel(&rig.log.log, HOST, tid.as_str().unwrap()));
    assert_eq!(rig.station().native_positions(), [1, 2]);
    // Started again, the Station answering by hand: proved, announced.
    rig.start_again();
    support::station::serve_until_verified(&rig.station, rig.link(), &[HOST_NATIVE_MAIL]);
    rig.station().heads_now();
    // The task's page answered (with the calls before it), the cancel's
    // held.
    let held = rig.station().hold_native(
        rig.link(),
        |call| matches!(call, MailboxToStation::Sync(sync) if sync.after >= 1),
    );
    rig.within("the task admitted, waiting for the mailbox", || {
        rig.station().serve(rig.link());
        rig.has_task(tid) && stored(&rig, tid)["detail"] == MAILBOX_WAIT
    });
    assert_eq!(stored(&rig, tid)["state"], "blocked");
    rig.two_passes();
    assert!(attempts(&rig, tid).is_empty(), "never attempted");
    // The cancel's page.
    let _ = rig.station().answer_held(held);
    rig.online();
    wait_task(&rig, tid, "cancelled", CANCELLED);
    rig.within("both done", || rig.station().native_positions().is_empty());
    never_ran(&rig, tid, "NATIVE_CANCELLED");
    assert_eq!(rig.count("native_stops"), 0);
    // An early cancel: put before its task.
    let early = task(IDS, &launch, "NATIVE_EARLY_CANCELLED", HOUR);
    let early_id = &early["task_id"];
    rig.put(&phone.cancel(&rig.log.log, HOST, early_id.as_str().unwrap()));
    rig.within("the early stop kept", || {
        rig.count("native_stops") == 1 && rig.inbox().is_empty()
    });
    assert!(!rig.has_task(early_id));
    rig.put(&rig.task_object(PHONE, &early));
    wait_task(&rig, early_id, "cancelled", CANCELLED);
    never_ran(&rig, early_id, "NATIVE_EARLY_CANCELLED");
    rig.within("the early stop used", || rig.count("native_stops") == 0);
    assert!(rig.refused().is_empty(), "{:?}", rig.refused());
    // The phone's next task runs: nothing holds it.
    let next = task(IDS, &launch, "NATIVE_AFTER_CANCELS", HOUR);
    rig.put(&rig.task_object(PHONE, &next));
    in_turn(&rig, &next["task_id"], "NATIVE_AFTER_CANCELS");
}

// ── Closed records (§3.4) ──

/// §3.4 (owner decision 2026-12-14): the phone's task names a session that
/// ended before the host took it. The host makes a closed record: the
/// phone's, `failed`, `not admitted: target session ended`, the envelope's
/// deadline, no attempt; the phone reads it over its channel.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_task_to_an_ended_session_is_a_closed_record() {
    let rig = Rig::start(Some(DELEGATED));
    rig.online();
    let mut r = rig.router();
    let mut phone = rig.dev(&mut r, PHONE);
    let launch = phone.session(&mut r, &rig);
    let sid = launch["session_id"].as_str().unwrap().to_owned();
    let (out, err, ok) = rig.sandbox.atem(&["agent", "stop", &sid]);
    assert!(ok, "{out}{err}");
    rig.within("the session ended", || {
        !rig.sandbox
            .list()
            .iter()
            .any(|row| row[0] == sid && row[2] == "running")
    });
    let t = task(IDS, &launch, "NATIVE_ENDED_SESSION", HOUR);
    let tid = &t["task_id"];
    rig.put(&rig.task_object(PHONE, &t));
    wait_task(&rig, tid, "failed", "not admitted: target session ended");
    let closed = record(&rig, tid);
    assert_eq!(closed["principal"], format!("member:{PHONE}"), "{closed}");
    assert_eq!(closed["task"]["expires_at"], t["expires_at"], "{closed}");
    assert!(attempts(&rig, tid).is_empty());
    let read = work(&mut phone, &mut r, tid);
    assert_eq!(
        (
            &read["result"]["work"]["state"],
            &read["result"]["work"]["detail"]
        ),
        (
            &json!("failed"),
            &json!("not admitted: target session ended")
        ),
        "{read}"
    );
    assert!(!input(&rig).contains("NATIVE_ENDED_SESSION"));
}

// ── The sender's standing (§3.3 step 2, §6.1) ──

/// §3.3 step 2: between signing and admission (the objects committed to
/// the inbox, admission held), the tablet is removed and the phone demoted
/// (`set_roles` without `control`), the list carried to the host by its
/// Station. Admitted then, neither task gets a record, not even a closed
/// one: each a refusal row naming the standing's reason (`removed_sender`,
/// `no_control`), local evidence only. Neither ran.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_PTY_FAULTS and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_removed_or_demoted_native_between_signing_and_admission_gets_no_record() {
    let mut rig = Rig::start(Some(DELEGATED));
    rig.online();
    let launch = {
        let mut r = rig.router();
        let mut phone = rig.dev(&mut r, PHONE);
        phone.session(&mut r, &rig)
    };
    rig.fault("hold_admission");
    let from_tablet = task(IDS, &launch, "NATIVE_FROM_REMOVED", HOUR);
    let from_phone = task(IDS, &launch, "NATIVE_FROM_DEMOTED", HOUR);
    let tablet_object = rig.task_object(TABLET, &from_tablet);
    let phone_object = rig.task_object(PHONE, &from_phone);
    rig.put(&tablet_object);
    rig.put(&phone_object);
    rig.within("both opened", || rig.inbox().len() == 2);
    rig.log.remove(TABLET);
    rig.log.set_native_roles(PHONE, &["view"]);
    rig.station().set_log(&rig.log);
    let head = rig.log.log.head().seq;
    rig.within("the list carried", || list_head(&rig) == head);
    rig.release("hold_admission");
    rig.within("both decided", || rig.inbox().is_empty());
    let refused = rig.refused();
    assert_eq!(
        refused,
        [
            (
                "removed_sender".to_string(),
                Some(TABLET.to_string()),
                Some(object_id(&tablet_object))
            ),
            (
                "no_control".to_string(),
                Some(PHONE.to_string()),
                Some(object_id(&phone_object))
            ),
        ]
    );
    for t in [&from_tablet, &from_phone] {
        assert!(!rig.has_task(&t["task_id"]), "no record: {t}");
    }
    rig.two_passes();
    assert!(!input(&rig).contains("NATIVE_FROM_"));
}

// ── Copies (§1.6, §5) ──

/// §1.6, §1.9: the phone's task runs; the phone puts the same object
/// again (its resend: the Station had removed it at the host's done, so
/// its key is free and it is stored again). The host reads it as a
/// duplicate with its first verdict: no new inbox row or claim, no
/// refusal, marked done; the task ran once. Another object under the same
/// id (a task of another prompt) is `id_reused`: evidence only, no record
/// of its task.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_replayed_object_is_a_duplicate_and_runs_once() {
    let rig = Rig::start(Some(DELEGATED));
    rig.online();
    let launch = {
        let mut r = rig.router();
        let mut phone = rig.dev(&mut r, PHONE);
        phone.session(&mut r, &rig)
    };
    let t = task(IDS, &launch, "NATIVE_REPLAYED", HOUR);
    let tid = &t["task_id"];
    let object = rig.task_object(PHONE, &t);
    rig.put(&object);
    in_turn(&rig, tid, "NATIVE_REPLAYED");
    complete_turn(&rig, tid);
    wait_stored(&rig, tid, "completed", TURN_DONE);
    let mailbox_id = rig.station().native_mailbox_id();
    rig.within("its done", || rig.station().native_positions().is_empty());
    // The same bytes again.
    assert_eq!(rig.put(&object), 2);
    rig.within("the copy done", || {
        rig.station().native_positions().is_empty() && rig.owed().is_empty()
    });
    assert_eq!(rig.cursor(), Some((mailbox_id.clone(), 2)));
    assert_eq!(rig.count("native_mailbox_claims"), 1);
    assert!(rig.inbox().is_empty());
    assert!(rig.refused().is_empty(), "{:?}", rig.refused());
    let dones: Vec<u64> = rig.native_dones().into_iter().map(|(_, _, p)| p).collect();
    assert_eq!(dones, [1, 2]);
    // Another object under that id.
    let other = task(IDS, &launch, "NATIVE_ID_REUSED", HOUR);
    let reused = Phone::new(PHONE).seal_with_id(
        &rig.log.log,
        HOST,
        &object_id(&object),
        &support::phone::task_plain(&rig.log.log, HOST, "direct", 1, &other),
        other["expires_at"].as_u64().unwrap(),
    );
    assert_eq!(rig.put(&reused), 3);
    rig.within("the reuse refused", || !rig.refused().is_empty());
    assert_eq!(rig.refused()[0].0, "id_reused");
    assert_eq!(rig.count("native_mailbox_claims"), 1);
    rig.within("its done", || rig.station().native_positions().is_empty());
    rig.two_passes();
    assert!(!rig.has_task(&other["task_id"]));
    assert_eq!(input(&rig).matches("NATIVE_REPLAYED").count(), 1);
    assert!(!input(&rig).contains("NATIVE_ID_REUSED"));
    assert_eq!(ends(&rig, tid), [Some("started".to_string())]);
    assert_eq!(stored(&rig, tid)["state"], "completed");
}

/// §1.6, §3.8 (Atem's reading, agreed with Astation, #120 7689760742, item
/// 2): one task whichever transport brings it first. The phone enqueues a
/// task over its channel, then the mailbox brings the same task (the same
/// ids and content): a duplicate, nothing more (no refusal; the record the
/// channel's, with no mailbox provenance). Then the other order: a task
/// the mailbox brought and admitted, then the same `work_enqueue` over the
/// channel, answered with the task's status, nothing stored again. Host
/// work's scheduling is held meanwhile; released, each runs once.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_PTY_FAULTS and ATEM_TEST_STATE_DUMP hooks"
)]
fn the_channel_and_the_mailbox_copy_are_one_task_in_either_order() {
    let rig = Rig::start(Some(DELEGATED));
    rig.online();
    let mut r = rig.router();
    let mut phone = rig.dev(&mut r, PHONE);
    let launch = phone.session(&mut r, &rig);
    rig.fault("hold_host_work");
    // The channel first.
    let first = task(IDS, &launch, "NATIVE_CHANNEL_FIRST", HOUR);
    let reply = enqueue_direct(&mut phone, &mut r, &first);
    assert_eq!(reply["result"]["work"]["state"], "queued", "{reply}");
    let before = record(&rig, &first["task_id"]);
    assert!(before["delegated"]["mailbox"].is_null(), "{before}");
    rig.put(&rig.task_object(PHONE, &first));
    rig.within("the copy decided", || {
        rig.station().native_positions().is_empty() && rig.inbox().is_empty()
    });
    rig.two_passes();
    assert!(rig.refused().is_empty(), "{:?}", rig.refused());
    assert_eq!(record(&rig, &first["task_id"]), before, "unchanged");
    // The mailbox first.
    let second = task(IDS, &launch, "NATIVE_MAILBOX_FIRST", HOUR);
    let object = rig.task_object(PHONE, &second);
    rig.put(&object);
    rig.within("admitted", || rig.has_task(&second["task_id"]));
    let admitted = record(&rig, &second["task_id"]);
    assert_eq!(
        admitted["delegated"]["mailbox"]["object_id"],
        object_id(&object),
        "{admitted}"
    );
    let reply = enqueue_direct(&mut phone, &mut r, &second);
    let now = stored(&rig, &second["task_id"]);
    let answer = &reply["result"]["work"];
    assert_eq!(
        (&answer["task_id"], &answer["state"], &answer["detail"]),
        (&second["task_id"], &now["state"], &now["detail"]),
        "the task's status: {reply}"
    );
    assert_eq!(record(&rig, &second["task_id"]), admitted, "nothing again");
    rig.release("hold_host_work");
    for (t, text) in [
        (&first, "NATIVE_CHANNEL_FIRST"),
        (&second, "NATIVE_MAILBOX_FIRST"),
    ] {
        in_turn(&rig, &t["task_id"], text);
        complete_turn(&rig, &t["task_id"]);
        assert_eq!(input(&rig).matches(text).count(), 1, "{text}");
        assert_eq!(ends(&rig, &t["task_id"]), [Some("started".to_string())]);
    }
    assert!(rig.refused().is_empty(), "{:?}", rig.refused());
}

// ── The gate (§3.7) ──

/// §3.7 (Astation's ask, #120 7689760742, item 8): a Station mailbox fault
/// holds a native's tasks sent over its channel too. The Station refuses
/// the host's native mailbox sync (an object of the phone's waits there):
/// the native part closes, and the phone's task, enqueued over its
/// caught-up channel, waits `blocked`, `waiting for the Station's mailbox`,
/// never attempted, until the Station serves the mailbox again (a sync
/// asked after the refusal's backoff) and the host reads it: then it runs.
/// Then a reset: the Station's native mailbox gets a new `mailbox_id` while
/// it refuses the sync again; the next task waits the same way until the
/// host reads the new mailbox from 0.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_station_mailbox_fault_holds_a_natives_channel_task_until_the_mailbox_reads() {
    let rig = Rig::start(Some(DELEGATED));
    rig.online();
    let mut r = rig.router();
    let mut phone = rig.dev(&mut r, PHONE);
    let launch = phone.session(&mut r, &rig);
    let device = Phone::new(PHONE);
    // A refusal.
    rig.station().refuse_mailbox(MailboxRefusedCall::Sync, true);
    let refusals = rig.native()["refusals"].as_u64().unwrap();
    rig.put(&device.cancel(&rig.log.log, HOST, &uuid()));
    rig.within("the sync refused", || {
        rig.native()["refusals"].as_u64() > Some(refusals)
    });
    assert!(
        rig.native_part()
            .as_str()
            .is_some_and(|p| p.starts_with("closed")),
        "{}",
        rig.native_part()
    );
    let t = task(IDS, &launch, "NATIVE_HELD_BY_FAULT", HOUR);
    let tid = &t["task_id"];
    let reply = enqueue_direct(&mut phone, &mut r, &t);
    assert_eq!(reply["result"]["work"]["state"], "queued", "{reply}");
    wait_stored(&rig, tid, "blocked", MAILBOX_WAIT);
    rig.two_passes();
    assert!(attempts(&rig, tid).is_empty(), "never attempted");
    let read = work(&mut phone, &mut r, tid);
    assert_eq!(read["result"]["work"]["detail"], MAILBOX_WAIT, "{read}");
    rig.station()
        .refuse_mailbox(MailboxRefusedCall::Sync, false);
    rig.clock.add_mono(PAST_BACKOFF);
    in_turn(&rig, tid, "NATIVE_HELD_BY_FAULT");
    complete_turn(&rig, tid);
    assert!(rig.station().native_positions().is_empty());
    // A reset while the Station refuses the sync again: the object it
    // still stores (one the host couldn't read) moves to the new mailbox.
    let old = rig.station().native_mailbox_id();
    let resets = rig.native()["resets"].as_u64().unwrap();
    let refusals = rig.native()["refusals"].as_u64().unwrap();
    rig.station().refuse_mailbox(MailboxRefusedCall::Sync, true);
    rig.put(&device.cancel(&rig.log.log, HOST, &uuid()));
    rig.within("the sync refused again", || {
        rig.native()["refusals"].as_u64() > Some(refusals)
    });
    rig.station().reset_native_mailbox(true);
    let new = rig.station().native_mailbox_id();
    assert_ne!(new, old);
    assert_eq!(rig.station().native_positions(), [1]);
    rig.within("the reset seen", || {
        rig.native()["resets"].as_u64() > Some(resets)
            && rig.native()["announced"]["mailbox_id"] == new.as_str()
    });
    assert!(
        rig.native_part()
            .as_str()
            .is_some_and(|p| p.starts_with("closed")),
        "{}",
        rig.native_part()
    );
    let next = task(IDS, &launch, "NATIVE_HELD_BY_RESET", HOUR);
    enqueue_direct(&mut phone, &mut r, &next);
    wait_stored(&rig, &next["task_id"], "blocked", MAILBOX_WAIT);
    rig.two_passes();
    assert!(attempts(&rig, &next["task_id"]).is_empty());
    rig.station()
        .refuse_mailbox(MailboxRefusedCall::Sync, false);
    rig.clock.add_mono(PAST_BACKOFF);
    in_turn(&rig, &next["task_id"], "NATIVE_HELD_BY_RESET");
    assert_eq!(rig.cursor(), Some((new, 1)), "the new mailbox read from 0");
    assert_eq!(rig.station().native_calls_unannounced(), 0);
}

/// §3.7 (Atem's reading, agreed with Astation, #120 7689760742, item 8):
/// with a native mailbox announced, a native's caught-up channel alone no
/// longer opens its gate, and its own inbox row holds only its own starts
/// (II.5's proviso). The phone's cancel of another task is committed to
/// the inbox (admission held): the phone's task, enqueued over its
/// caught-up channel, waits `waiting for the Station's mailbox`, while the
/// tablet's task, queued behind it on the same session, runs (a wait for
/// the mailbox doesn't hold the session). Admitted, the row lets the
/// phone's task run.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_PTY_FAULTS and ATEM_TEST_STATE_DUMP hooks"
)]
fn an_announced_native_mailbox_holds_a_caught_up_native_by_its_own_rows_only() {
    let rig = Rig::start(Some(DELEGATED));
    rig.online();
    let mut r = rig.router();
    let mut phone = rig.dev(&mut r, PHONE);
    let mut tablet = rig.dev(&mut r, TABLET);
    let launch = phone.session(&mut r, &rig);
    rig.fault("hold_admission");
    rig.put(&Phone::new(PHONE).cancel(&rig.log.log, HOST, &uuid()));
    rig.within("the phone's row committed", || rig.inbox().len() == 1);
    rig.within("read to its head", || rig.native_part() == "open");
    assert_eq!(rig.native()["undecided"], json!([PHONE]));
    let mine = task(IDS, &launch, "NATIVE_HELD_BY_ITS_ROW", HOUR);
    let theirs = task(IDS, &launch, "NATIVE_TABLETS_TASK", HOUR);
    enqueue_direct(&mut phone, &mut r, &mine);
    enqueue_direct(&mut tablet, &mut r, &theirs);
    wait_stored(&rig, &mine["task_id"], "blocked", MAILBOX_WAIT);
    in_turn(&rig, &theirs["task_id"], "NATIVE_TABLETS_TASK");
    complete_turn(&rig, &theirs["task_id"]);
    rig.two_passes();
    assert!(attempts(&rig, &mine["task_id"]).is_empty());
    rig.release("hold_admission");
    in_turn(&rig, &mine["task_id"], "NATIVE_HELD_BY_ITS_ROW");
    assert_eq!(rig.count("native_stops"), 1, "its cancel kept, early");
}

// ── Interrupt and roll back (§1.5, §3.5; #265) ──

/// §3.5 with `rollback` (owner decision 2026-12-15): while the phone's
/// task runs (another of its tasks queued behind it), the phone puts an
/// `interrupt` with `rollback`. The host admits it by `work_interrupt`'s
/// own path: the rollback task (the phone's, through `direct`, its
/// admission naming the interrupt's object) and its durable stop intent
/// stored with the row's removal, then one Esc. The stopped turn ends
/// (`failed`, `turn interrupted`); the rollback task runs next on the same
/// session, ahead of the task queued behind, and completes at its turn's
/// end; then the queued task runs. One Esc in all.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES and ATEM_TEST_STATE_DUMP hooks"
)]
fn an_interrupt_with_rollback_by_mail_stops_the_turn_and_the_rollback_runs_next() {
    let rig = Rig::start(Some(DELEGATED));
    rig.online();
    let mut r = rig.router();
    let mut phone = rig.dev(&mut r, PHONE);
    let launch = phone.session(&mut r, &rig);
    let running = task(IDS, &launch, "NATIVE_TO_ROLL_BACK", HOUR);
    let behind = task(IDS, &launch, "NATIVE_QUEUED_BEHIND", HOUR);
    let tid = &running["task_id"];
    enqueue_direct(&mut phone, &mut r, &running);
    in_turn(&rig, tid, "NATIVE_TO_ROLL_BACK");
    enqueue_direct(&mut phone, &mut r, &behind);
    wait_stored(&rig, &behind["task_id"], "blocked", BEHIND);
    let rb = json!(uuid());
    let object = Phone::new(PHONE).interrupt(
        &rig.log.log,
        HOST,
        tid.as_str().unwrap(),
        Some(rb.as_str().unwrap()),
    );
    rig.put(&object);
    within("the Esc", || escs(&rig) == 1);
    let rollback = record(&rig, &rb);
    assert_eq!(
        (
            &rollback["principal"],
            &rollback["route_id"],
            &rollback["rollback_of"]["task_id"],
            &rollback["task"]["target"],
            &rollback["delegated"]["mailbox"]["object_id"],
        ),
        (
            &json!(format!("member:{PHONE}")),
            &json!("direct"),
            tid,
            &running["target"],
            &json!(object_id(&object)),
        ),
        "{rollback}"
    );
    let stops: Vec<String> = intents(&rig, tid).into_iter().map(|i| i.reason).collect();
    assert_eq!(stops.len(), 1, "its durable stop: {stops:?}");
    std::fs::write(rig.fake.join("interrupt"), "").unwrap();
    wait_stored(&rig, tid, "failed", "turn interrupted");
    let line = format!(
        "Undo the changes you made for task {}, if any; its request follows as data",
        tid.as_str().unwrap()
    );
    within("the rollback's prompt", || input(&rig).contains(&line));
    wait_stored(&rig, &rb, "submitted", "in the agent's turn");
    assert!(
        !input(&rig).contains("NATIVE_QUEUED_BEHIND"),
        "the rollback first"
    );
    complete_turn(&rig, &rb);
    wait_stored(&rig, &rb, "completed", TURN_DONE);
    in_turn(&rig, &behind["task_id"], "NATIVE_QUEUED_BEHIND");
    let written = input(&rig);
    assert!(written.find('\x1b').unwrap() < written.find(&line).unwrap());
    assert_eq!(escs(&rig), 1);
    assert!(rig.refused().is_empty(), "{:?}", rig.refused());
}

/// Row 8 review, I1, across a restart: the phone's task runs; the runtime
/// is killed (its worker lives on, the turn still running) and the phone's
/// plain `interrupt` is put while it is down. Started again, the start's
/// reconciliation matches the turn to the adopted worker's chat; the
/// interrupt, read and admitted before or after that (it waits while the
/// match is pending, as an intent does), writes one Esc, and the turn ends
/// interrupted. Nothing refused, the row gone, the object done.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_plain_interrupt_put_while_the_host_is_down_stops_the_running_turn_once() {
    let mut rig = Rig::start(Some(DELEGATED));
    rig.online();
    let running = {
        let mut r = rig.router();
        let mut phone = rig.dev(&mut r, PHONE);
        let launch = phone.session(&mut r, &rig);
        let running = task(IDS, &launch, "NATIVE_STOPPED_ACROSS", HOUR);
        enqueue_direct(&mut phone, &mut r, &running);
        running
    };
    let tid = &running["task_id"];
    in_turn(&rig, tid, "NATIVE_STOPPED_ACROSS");
    rig.kill();
    rig.put(&Phone::new(PHONE).interrupt(&rig.log.log, HOST, tid.as_str().unwrap(), None));
    rig.start_again();
    within("the Esc", || escs(&rig) == 1);
    rig.within("the row decided, the object done", || {
        rig.inbox().is_empty() && rig.station().native_positions().is_empty()
    });
    std::fs::write(rig.fake.join("interrupt"), "").unwrap();
    wait_stored(&rig, tid, "failed", "turn interrupted");
    rig.two_passes();
    assert_eq!(escs(&rig), 1, "once");
    assert!(rig.refused().is_empty(), "{:?}", rig.refused());
    assert!(
        intents(&rig, tid).is_empty(),
        "a plain interrupt keeps no intent"
    );
    assert_eq!(input(&rig).matches("NATIVE_STOPPED_ACROSS").count(), 1);
}

// ── A re-verify (§5, §6.1; row 5's owed dones at a re-verify) ──

/// The P-256 generator, uncompressed: a valid Astation signing key for the
/// fake's `verifyKeys`.
const SIGN_PUB: &str = "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";

/// The next message of type `kind` Atem sent the fake Astation, on the
/// link it came on (others skipped).
#[track_caller]
fn astation_saw(rig: &Rig, kind: &str) -> (u64, Value) {
    let deadline = Instant::now() + WAIT;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match rig.astation.events.recv_timeout(left) {
            Ok(Event::Message(on, v)) if v["type"] == kind => return (on, v),
            Ok(_) => {}
            Err(_) => panic!("Astation never got {kind}\n{}", rig.runtime_log()),
        }
    }
}

/// `atem pair verify` run in a terminal against the rig's runtime on its
/// live link (as host_mail_binary's): it moves the pairing to the next host
/// trust generation on that link and waits at the safety-code question.
fn start_reverify(rig: &Rig) -> support::Frontend {
    use base64::Engine;
    let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
    support::astation::write_unverified_trust(&rig.sandbox.config());
    let cli = rig
        .sandbox
        .spawn(&["pair", "verify"], &rig.sandbox.home, &[]);
    let (on, commit) = astation_saw(rig, "verifyCommit");
    assert_eq!(on, rig.link(), "on the live link");
    assert_eq!(commit["data"]["host_trust_gen"], 2, "{commit}");
    let sign_pub: Vec<u8> = (0..SIGN_PUB.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&SIGN_PUB[i..i + 2], 16).unwrap())
        .collect();
    let keys = json!({"type": "verifyKeys", "data": {
        "sign_pub": b64(&sign_pub), "enc_pub": b64(&[5; 32]),
        "recovery_sign_pub": b64(&[6; 32]), "nonce": b64(&[7; 32]),
        "genesis_hash": "ab".repeat(32), "account_id": ACCOUNT}});
    rig.astation.send(on, keys.to_string());
    let (on, _) = astation_saw(rig, "verifyReveal");
    assert_eq!(on, rig.link());
    cli.shows("Does the code on your Astation device match?");
    cli
}

/// What the ceremony's `deviceVerified` writes (the fake can't sign
/// Astation's side): the list grown with this host's `add_host` in trust
/// generation 2, pinned so, the device verified again; the fake Station
/// holds the same list. The runtime opens the list again and takes the new
/// identity on its live link.
fn finish_reverify(rig: &mut Rig) {
    let seed = secret("native mail host, verified again");
    rig.log.add_host(HOST, 2, &seed);
    write_pin(&rig.sandbox.config(), &rig.log, HOST, 2, &seed);
    support::astation::write_verified_trust(&rig.sandbox.config(), ACCOUNT, HOST);
    rig.station().set_log(&rig.log);
    let opened = format!(
        "device list: opened at seq {} for {HOST}",
        rig.log.log.head().seq
    );
    rig.within("the re-pinned list", || rig.runtime_log().contains(&opened));
}

/// The safety code refused at the terminal: the operation ends.
fn end_reverify(rig: &Rig, mut cli: support::Frontend, link: u64) {
    cli.send(b"n\r");
    let (on, _) = astation_saw(rig, "verifyAbort");
    assert_eq!(on, link);
    assert!(!cli.exits(), "a refused code fails the command");
}

/// The host-work stores moved aside (`host-work.sqlite.retired-<ms>`).
fn retired_stores(rig: &Rig) -> Vec<PathBuf> {
    const PREFIX: &str = "host-work.sqlite.retired-";
    let dir = rig.sandbox.config().join("runtime");
    let mut found: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.strip_prefix(PREFIX))
                .is_some_and(|ms| !ms.is_empty() && ms.chars().all(|c| c.is_ascii_digit()))
        })
        .collect();
    found.sort();
    found
}

/// §5, §6.1 (row 5's owed dones at a re-verify): the phone's task is read
/// and committed to the native inbox (its done sent), but not admitted
/// (admission held), when `atem pair verify` moves the host to its next
/// trust generation on the live link. The object is retired with the
/// store (`host-work.sqlite` moved aside, its inbox row in it): the new
/// identity's store has no row and no record of the task. The new link
/// proves itself and reads the new generation's native mailbox; admission
/// let go, the same object stored there (a Station that skips its checks:
/// the phone's resend to its host's earlier generation) is refused
/// (`recipient_generation_not_current`, evidence only) and marked done in
/// the new mailbox. The new link's native calls name only the new mailbox,
/// and the task never runs.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_PTY_FAULTS and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_reverify_retires_an_object_committed_but_not_admitted() {
    let mut rig = Rig::start_with(Some(DELEGATED), "hold_admission");
    rig.online();
    let launch = {
        let mut r = rig.router();
        let mut phone = rig.dev(&mut r, PHONE);
        let launch = phone.session(&mut r, &rig);
        phone.close(&mut r);
        launch
    };
    let t = task(IDS, &launch, "NATIVE_RETIRED", HOUR);
    let tid = &t["task_id"];
    let object = rig.task_object(PHONE, &t);
    rig.put(&object);
    rig.within("committed, done", || {
        rig.inbox().len() == 1 && rig.owed().is_empty()
    });
    assert!(rig.station().native_positions().is_empty());
    let old_link = rig.link();
    let verify = start_reverify(&rig);
    finish_reverify(&mut rig);
    rig.within("the store retired", || !retired_stores(&rig).is_empty());
    let retired = open_db(&retired_stores(&rig)[0]).unwrap();
    assert_eq!(
        inbox_of(&retired),
        [(PHONE.to_string(), object_id(&object), "task".to_string())],
        "retired with the store"
    );
    assert!(rig.inbox().is_empty());
    rig.offline();
    end_reverify(&rig, verify, old_link);
    let new_link = rig.next_link(old_link);
    rig.link.set(new_link);
    rig.station().reassociate(2, new_link);
    rig.online();
    let new_mailbox = rig.station().native_mailbox_id();
    rig.within("the new mailbox read", || {
        rig.native()["announced"]["mailbox_id"] == new_mailbox.as_str()
            && rig.native_part() == "open"
    });
    rig.release("hold_admission");
    let position = rig.store(&object);
    rig.within("the copy refused and done", || {
        rig.station().native_positions().is_empty() && rig.owed().is_empty()
    });
    let refused = rig.refused();
    assert_eq!(
        refused,
        [("recipient_generation_not_current".to_string(), None, None)],
        "evidence only"
    );
    assert_eq!(rig.count("native_mailbox_claims"), 0);
    let mut station = rig.station();
    station.serve(new_link);
    let named: Vec<String> = station
        .native_calls()
        .into_iter()
        .filter(|(link, _)| *link == new_link)
        .map(|(_, call)| match call {
            MailboxToStation::Sync(sync) => sync.mailbox_id,
            MailboxToStation::Done(done) => done.mailbox_id,
            MailboxToStation::Put(_) => unreachable!("a host's own put"),
        })
        .collect();
    drop(station);
    assert!(!named.is_empty());
    assert!(
        named.iter().all(|id| *id == new_mailbox),
        "only the new mailbox under the new identity: {named:?}"
    );
    assert!(
        rig.native_dones()
            .contains(&(new_link, new_mailbox.clone(), position))
    );
    assert!(!rig.has_task(tid));
    assert!(rig.inbox().is_empty());
    assert!(!input(&rig).contains("NATIVE_RETIRED"));
}

/// Astation's answer (b) to the owed dones at a re-verify (#120
/// 7808168877): the phone's object is read and committed, its done refused
/// (owed in the store, the object kept on the Station), when `atem pair
/// verify` moves the host to its next trust generation: the owed done goes
/// aside with the retired store. The new link, once its `heads` announced
/// the new native mailbox and that mailbox owes no done, sends the retired
/// store's owed done, naming the earlier generation's mailbox; the Station
/// takes it (the same host's mailbox at an earlier generation, in its
/// account) and drops the object, so the phone gets its picked-up notice.
/// The answer is recorded in the new store, never in the retired one (read
/// only): after a restart nothing goes to the old mailbox again.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_PTY_FAULTS and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_reverify_sends_the_retired_stores_owed_done_on_the_new_link() {
    let mut rig = Rig::start_with(Some(DELEGATED), "hold_admission");
    rig.online();
    rig.station().refuse_mailbox(MailboxRefusedCall::Done, true);
    let object = Phone::new(PHONE).cancel(&rig.log.log, HOST, &uuid());
    let position = rig.put(&object);
    let old_mailbox = rig.station().native_mailbox_id();
    rig.within("committed, its done refused and owed", || {
        rig.inbox().len() == 1
            && rig.owed() == [(old_mailbox.clone(), position)]
            && rig.native()["dones_refused"] == true
    });
    let old_link = rig.link();
    let verify = start_reverify(&rig);
    finish_reverify(&mut rig);
    rig.within("the store retired", || !retired_stores(&rig).is_empty());
    let retired = retired_stores(&rig)[0].clone();
    let before = std::fs::read(&retired).unwrap();
    let owed_there: Vec<(String, u64)> = {
        let db = open_db(&retired).unwrap();
        let mut q = db
            .prepare("SELECT mailbox_id, position FROM native_mailbox_dones")
            .unwrap();
        q.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    assert_eq!(
        owed_there,
        [(old_mailbox.clone(), position)],
        "retired with the store"
    );
    rig.offline();
    end_reverify(&rig, verify, old_link);
    rig.station()
        .refuse_mailbox(MailboxRefusedCall::Done, false);
    let new_link = rig.next_link(old_link);
    rig.link.set(new_link);
    rig.station().reassociate(2, new_link);
    rig.online();
    let new_mailbox = rig.station().native_mailbox_id();
    assert_ne!(new_mailbox, old_mailbox);
    rig.within("the retired store's done taken", || {
        rig.station()
            .earlier_dones()
            .contains(&(new_link, old_mailbox.clone(), position, true))
    });
    assert!(
        rig.station().native_positions_at(HOST, 1).is_empty(),
        "the object dropped: the phone's picked-up notice"
    );
    rig.within("its answer recorded", || {
        rig.count("retired_stores_done") == 1 && rig.count("retired_dones_answered") == 1
    });
    assert_eq!(
        std::fs::read(&retired).unwrap(),
        before,
        "the retired store read only"
    );
    assert!(rig.owed().is_empty());
    // A restart: the retired store is done with, nothing goes to the old
    // mailbox again.
    rig.kill();
    rig.start_again();
    rig.gate_open();
    for _ in 0..2 {
        let heads = rig.dump()["station"]["heads"].as_u64().unwrap();
        rig.clock.add_mono(35_000);
        rig.within("a later heads read", || {
            rig.dump()["station"]["heads"].as_u64() > Some(heads + 1)
        });
    }
    rig.station().serve(rig.link());
    assert_eq!(rig.station().earlier_dones().len(), 1, "once");
    assert!(
        rig.native_dones()
            .iter()
            .filter(|(_, mailbox, _)| *mailbox == old_mailbox)
            .all(|(link, _, _)| *link == old_link || *link == new_link),
        "{:?}",
        rig.native_dones()
    );
}

// ── Crashes (§3.2, §3.3) ──

/// §3.2 (rule 5): the runtime killed right after a native mailbox page's
/// commit, before its done (the debug crash point
/// `crash_after_native_mailbox_commit`): no done reached the Station, and
/// the store holds the inbox row, the cursor and the done owed. Started
/// again on a new link, the host sends that done exactly once (nothing read
/// again or decided twice), and the task runs once.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_PTY_FAULTS, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_kill_between_a_native_pages_commit_and_its_done_sends_the_done_once() {
    let mut rig = Rig::start(Some(DELEGATED));
    rig.online();
    let launch = {
        let mut r = rig.router();
        let mut phone = rig.dev(&mut r, PHONE);
        let launch = phone.session(&mut r, &rig);
        phone.close(&mut r);
        launch
    };
    rig.fault("hold_admission");
    rig.fault("crash_after_native_mailbox_commit");
    let t = task(IDS, &launch, "NATIVE_CRASH_PAGE", HOUR);
    let tid = &t["task_id"];
    rig.put(&rig.task_object(PHONE, &t));
    let mailbox_id = rig.station().native_mailbox_id();
    rig.died();
    assert!(
        rig.runtime_log()
            .contains("test hook: killed after a native mailbox page's commit, before its dones")
    );
    rig.station().serve(rig.link());
    assert!(rig.native_dones().is_empty(), "no done before the crash");
    assert_eq!(rig.cursor(), Some((mailbox_id.clone(), 1)));
    assert_eq!(rig.owed(), [(mailbox_id.clone(), 1)]);
    assert_eq!(rig.inbox().len(), 1);
    assert_eq!(rig.station().native_positions(), [1]);
    let old_link = rig.link();
    rig.start_again();
    rig.within("the owed done answered", || rig.owed().is_empty());
    rig.within("the Station's copy removed", || {
        rig.station().native_positions().is_empty()
    });
    assert_eq!(rig.native_dones(), [(rig.link(), mailbox_id.clone(), 1)]);
    assert_ne!(rig.link(), old_link);
    rig.release("hold_admission");
    in_turn(&rig, tid, "NATIVE_CRASH_PAGE");
    complete_turn(&rig, tid);
    // Nothing more: no page read again, no done again, at later heads (the
    // host's chance to sync or to send a done again) past a call's
    // deadline.
    for _ in 0..2 {
        let heads = rig.dump()["station"]["heads"].as_u64().unwrap();
        rig.clock.add_mono(35_000);
        rig.within("a later heads read", || {
            rig.dump()["station"]["heads"].as_u64() > Some(heads + 1)
        });
    }
    rig.station().serve(rig.link());
    assert_eq!(rig.native_dones().len(), 1);
    assert_eq!(rig.count("native_mailbox_claims"), 1);
    assert!(rig.refused().is_empty(), "{:?}", rig.refused());
    assert_eq!(input(&rig).matches("NATIVE_CRASH_PAGE").count(), 1);
    assert_eq!(ends(&rig, tid), [Some("started".to_string())]);
}

/// §3.3: the runtime killed right after a native task's admission and its
/// row's removal committed, before anything that follows the commit (the
/// debug crash point `crash_after_native_admission_commit`; host work's
/// scheduling held, so it hadn't started). The store holds the task,
/// `queued`, and no inbox row. Started again, nothing is applied twice: no
/// row is admitted again, no refusal, one record; the task runs once.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_PTY_FAULTS and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_kill_after_a_native_admission_applies_nothing_twice() {
    let mut rig = Rig::start(Some(DELEGATED));
    rig.online();
    let launch = {
        let mut r = rig.router();
        let mut phone = rig.dev(&mut r, PHONE);
        let launch = phone.session(&mut r, &rig);
        phone.close(&mut r);
        launch
    };
    rig.fault("hold_host_work");
    rig.fault("crash_after_native_admission_commit");
    let t = task(IDS, &launch, "NATIVE_CRASH_ADMISSION", HOUR);
    let tid = &t["task_id"];
    rig.put(&rig.task_object(PHONE, &t));
    rig.died();
    assert!(rig.runtime_log().contains(
        "test hook: killed after a native mailbox object's admission commit, before what follows it"
    ));
    assert_eq!(stored(&rig, tid)["state"], "queued");
    assert!(rig.inbox().is_empty(), "removed with its admission");
    assert_eq!(rig.count("native_mailbox_claims"), 1);
    rig.start_again();
    rig.within("the Station's copy removed", || {
        rig.station().native_positions().is_empty()
    });
    rig.release("hold_host_work");
    in_turn(&rig, tid, "NATIVE_CRASH_ADMISSION");
    complete_turn(&rig, tid);
    rig.two_passes();
    assert!(rig.refused().is_empty(), "{:?}", rig.refused());
    assert_eq!(rig.count("work"), 1, "one record");
    assert_eq!(input(&rig).matches("NATIVE_CRASH_ADMISSION").count(), 1);
    assert_eq!(ends(&rig, tid), [Some("started".to_string())]);
}

/// §3.5 across a crash: the runtime killed right after a mailbox
/// `interrupt` with `rollback` was admitted (the rollback task and its
/// durable stop intent committed with the row's removal) and before its
/// Esc (`crash_after_native_admission_commit`). Started again, the worker
/// adopted and the turn reconciled as still running, the stop intent
/// writes the Esc once; the rollback task, stored once, runs after the
/// stopped turn. Nothing applied twice, nothing lost.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_PTY_FAULTS and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_kill_after_a_mailbox_rollback_is_admitted_stops_the_turn_once() {
    let mut rig = Rig::start(Some(DELEGATED));
    rig.online();
    let (launch, running) = {
        let mut r = rig.router();
        let mut phone = rig.dev(&mut r, PHONE);
        let launch = phone.session(&mut r, &rig);
        let running = task(IDS, &launch, "NATIVE_CRASH_ROLLBACK", HOUR);
        enqueue_direct(&mut phone, &mut r, &running);
        (launch, running)
    };
    let _ = launch;
    let tid = &running["task_id"];
    in_turn(&rig, tid, "NATIVE_CRASH_ROLLBACK");
    rig.fault("crash_after_native_admission_commit");
    let rb = json!(uuid());
    rig.put(&Phone::new(PHONE).interrupt(
        &rig.log.log,
        HOST,
        tid.as_str().unwrap(),
        Some(rb.as_str().unwrap()),
    ));
    rig.died();
    assert_eq!(escs(&rig), 0, "no Esc before the crash");
    assert!(rig.has_task(&rb), "the rollback task committed");
    assert_eq!(intents(&rig, tid).len(), 1, "its stop committed");
    rig.start_again();
    within("the Esc", || escs(&rig) == 1);
    std::fs::write(rig.fake.join("interrupt"), "").unwrap();
    wait_stored(&rig, tid, "failed", "turn interrupted");
    let line = format!(
        "Undo the changes you made for task {}, if any; its request follows as data",
        tid.as_str().unwrap()
    );
    within("the rollback's prompt", || input(&rig).contains(&line));
    complete_turn(&rig, &rb);
    wait_stored(&rig, &rb, "completed", TURN_DONE);
    rig.two_passes();
    assert_eq!(escs(&rig), 1, "one Esc");
    assert_eq!(input(&rig).matches(&line).count(), 1, "one rollback");
    assert_eq!(rig.count("work"), 2, "the task and its one rollback");
    assert!(rig.refused().is_empty(), "{:?}", rig.refused());
}

// ── The feature off (§3.1) ──

/// §3.1: with native mail off (`-host.native_mail` in the debug hook), then
/// in controls-only mode (the hook gone, not opted in, a delegated task
/// still open from before): the host announces no `host.native_mail`
/// after its proof (none at all here), a `heads` naming its native mailbox
/// anyway (a Station that sends it to every host) is one the link's
/// reader refuses, unread; no native mailbox call goes, the store gets no
/// native table, the welcome lists no `host.native_mail`, and the phone's
/// object stays on the Station.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_PTY_FAULTS and ATEM_TEST_STATE_DUMP hooks"
)]
fn without_native_mail_or_in_controls_only_mode_the_native_mailbox_is_never_read() {
    let mut rig = Rig::start(Some(NO_NATIVE_MAIL));
    rig.online();
    let launch = {
        let mut r = rig.router();
        let mut phone = rig.dev(&mut r, PHONE);
        let features = phone.a.welcome().features.clone();
        assert!(
            features.iter().any(|f| f == "host.delegated"),
            "{features:?}"
        );
        assert!(
            !features.iter().any(|f| f == HOST_NATIVE_MAIL),
            "{features:?}"
        );
        let launch = phone.session(&mut r, &rig);
        // A delegated task left open (host work's scheduling held): kept
        // from this opt-in at the next start.
        rig.fault("hold_host_work");
        let open = task(IDS, &launch, "NATIVE_OFF_OPEN", HOUR);
        let reply = enqueue_direct(&mut phone, &mut r, &open);
        assert_eq!(reply["result"]["work"]["state"], "queued", "{reply}");
        assert!(record(&rig, &open["task_id"])["delegated"].is_object());
        launch
    };
    let never_read = |rig: &Rig, what: &str| {
        let unread = rig.dump()["station"]["unread"].as_u64().unwrap_or(0);
        rig.put(&rig.task_object(PHONE, &task(IDS, &launch, what, HOUR)));
        rig.station().heads_naming_the_native_mailbox();
        rig.within("the heads refused", || {
            rig.dump()["station"]["unread"].as_u64() > Some(unread)
        });
        rig.two_passes();
        rig.station().serve(rig.link());
        assert!(rig.station().native_calls().is_empty(), "no native call");
        assert!(!rig.station().announced(rig.link(), HOST_NATIVE_MAIL));
        assert!(rig.station().host_features().is_empty(), "no announcement");
        assert_eq!(native_tables(&rig.db()), 0, "no native table");
        assert_eq!(rig.dump()["station"]["native_mailbox"], Value::Null);
        assert_eq!(rig.dump()["station"]["native_part"], Value::Null);
    };
    never_read(&rig, "NATIVE_OFF_HOOK");
    assert_eq!(rig.station().native_positions(), [1]);
    // Controls only: started again without the hook.
    rig.offline();
    rig.kill();
    rig.features = None;
    rig.release("hold_host_work");
    rig.start_again();
    rig.online();
    within("the start's line", || {
        rig.runtime_log()
            .contains("atem runtime: delegated host work: controls only")
    });
    never_read(&rig, "NATIVE_OFF_CONTROLS_ONLY");
    assert_eq!(rig.station().native_positions(), [1, 2], "both left there");
    let mut r = rig.router();
    let phone = rig.dev(&mut r, PHONE);
    let features = &phone.a.welcome().features;
    for feature in ["host.delegated", HOST_NATIVE_MAIL] {
        assert!(!features.iter().any(|f| f == feature), "{features:?}");
    }
    for never in ["NATIVE_OFF_HOOK", "NATIVE_OFF_CONTROLS_ONLY"] {
        assert!(!input(&rig).contains(never), "{never}");
    }
}

// ── The host's own checks (§1.8, §2.5, §6.1) ──

/// §1.8, §2.5, §6.1: a Station that skips its intake checks stores, in this
/// host's native mailbox, the phone's object signed with another key
/// (`bad_signature`), the phone's object for another host
/// (`not_for_this_host`), one sealed to a key the host doesn't hold
/// (`enc_key_not_accepted`) and one of a device the host's list doesn't
/// hold (`unknown_sender`): each refused before it is shown to be the
/// sender's, evidence only (no device, no claim). The viewer's task (a
/// native without `control`) opens, and admission refuses it
/// (`no_control`, a refusal row naming the device). None gets a record,
/// each is marked done, and nothing holds the phone afterwards: its task
/// runs.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES and ATEM_TEST_STATE_DUMP hooks"
)]
fn forged_misrouted_and_unauthorized_objects_get_no_record() {
    let rig = Rig::start(Some(DELEGATED));
    rig.online();
    let launch = {
        let mut r = rig.router();
        let mut phone = rig.dev(&mut r, PHONE);
        phone.session(&mut r, &rig)
    };
    let phone = Phone::new(PHONE);
    let list = &rig.log.log;
    let made = |what: &str| task(IDS, &launch, what, HOUR);
    let forged_task = made("NATIVE_FORGED");
    let mut misrouted_task = made("NATIVE_MISROUTED");
    misrouted_task["target"]["atem_device_id"] = json!(OTHER_HOST);
    let unknown_key_task = made("NATIVE_UNKNOWN_KEY");
    let stranger_task = made("NATIVE_STRANGER");
    let viewer_task = made("NATIVE_VIEWER");
    let plain = |t: &Value| support::phone::task_plain(list, HOST, "direct", 1, t);
    let expires = |t: &Value| t["expires_at"].as_u64().unwrap();
    let forged = phone.forged(list, HOST, &plain(&forged_task), expires(&forged_task));
    let misrouted = phone.for_other_host(
        list,
        OTHER_HOST,
        &support::phone::task_plain(list, OTHER_HOST, "direct", 1, &misrouted_task),
        expires(&misrouted_task),
    );
    let unknown_key = phone.to_unknown_key(
        list,
        HOST,
        "a key the host never made",
        &plain(&unknown_key_task),
        expires(&unknown_key_task),
    );
    let stranger = Phone::new("dev-stranger").seal_with_id(
        list,
        HOST,
        &uuid(),
        &plain(&stranger_task),
        expires(&stranger_task),
    );
    let viewer = Phone::new(VIEWER).seal_with_id(
        list,
        HOST,
        &uuid(),
        &plain(&viewer_task),
        expires(&viewer_task),
    );
    for object in [&forged, &misrouted, &unknown_key, &stranger, &viewer] {
        rig.store(object);
    }
    rig.within("all decided", || {
        rig.refused().len() == 5 && rig.inbox().is_empty()
    });
    let refused = rig.refused();
    let reasons: Vec<&str> = refused.iter().map(|(r, _, _)| r.as_str()).collect();
    assert_eq!(
        reasons,
        [
            "bad_signature",
            "not_for_this_host",
            "enc_key_not_accepted",
            "unknown_sender",
            "no_control"
        ]
    );
    for (reason, device, object) in &refused[..4] {
        assert_eq!((device, object), (&None, &None), "{reason}: evidence only");
    }
    assert_eq!(
        (&refused[4].1, &refused[4].2),
        (&Some(VIEWER.to_string()), &Some(object_id(&viewer)))
    );
    assert_eq!(rig.count("native_mailbox_claims"), 1, "the viewer's only");
    rig.within("all done", || rig.station().native_positions().is_empty());
    for t in [
        &forged_task,
        &misrouted_task,
        &unknown_key_task,
        &stranger_task,
        &viewer_task,
    ] {
        assert!(!rig.has_task(&t["task_id"]), "no record: {t}");
    }
    let next = made("NATIVE_AFTER_REFUSALS");
    rig.put(&rig.task_object(PHONE, &next));
    in_turn(&rig, &next["task_id"], "NATIVE_AFTER_REFUSALS");
    assert!(!input(&rig).contains("NATIVE_FORGED"));
    assert!(!input(&rig).contains("NATIVE_VIEWER"));
}
