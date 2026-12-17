//! Unlock custody's plumbing in the real runtime (#234, the custody plan's
//! row 7), behind its debug-only gate (`ATEM_TEST_HOST_FEATURES=host.unlock`)
//! on a verified host with a pinned device list and no delegated opt-in
//! (agent hosting off): the local link's proxied route proof through
//! Astation's `:8080` (the fake Station requires it), the delegated clock,
//! the Station link's device-list fetch and custody puts without the control
//! feeds (handed their copies by the debug hook `ATEM_TEST_CUSTODY_PUTS`
//! until the rotation driver, row 9), answered by the fake Station's
//! custody slots (tests/support/station.rs, the shared core's reference
//! store); the same on a routed relay link and beside delegated work; and,
//! with the gate off, none of it. The host's state is read from the debug
//! state dump and its store; its monotonic clock is moved on the debug host
//! clock, never by waiting.
#![cfg(target_os = "linux")]
mod support;

use atem_client::custody::{CustodyObject, Outcome};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, mpsc};
use std::time::{Duration, Instant};
use support::astation::{ASTATION, Event, FakeAstation, RelayEvent, Reply, write_verified_pairing};
use support::delegated::{WAIT, hosting_toml, private, replace};
use support::host_clock::HostClock;
use support::r9::write_pin;
use support::r9log::{MAC, TestLog, secret};
use support::station::{FakeStation, HOST_NATIVE_MAIL};
use support::{Sandbox, within};

const ACCOUNT: &str = "acct-custody-plumbing";
const HOST: &str = "host-custody-plumbing";
/// The local link's relay setting (refused: the link is Astation's
/// `:8080`); the selected Station's origin is this, normalized.
const NO_RELAY: &str = "http://127.0.0.1:1";
/// The custody puts' window for an answer (`sync::SYNC_TIMEOUT_MS`).
const PUT_DEADLINE: u64 = 35_000;

/// How the host reaches its Station.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Via {
    /// Astation's local link: the Station requires the proxied proof.
    Local,
    /// The relay, routed on the host's route proof, no Astation (§R9.7b).
    Routed,
}

fn host_seed() -> [u8; 32] {
    secret("custody plumbing host")
}

struct Rig {
    sandbox: Sandbox,
    astation: FakeAstation,
    relay_events: Option<mpsc::Receiver<RelayEvent>>,
    /// The account's device list: pinned at the start, then grown where the
    /// Station has more.
    log: TestLog,
    station: Arc<Mutex<FakeStation>>,
    clock: HostClock,
    runtime: Option<Child>,
    link: u64,
    via: Via,
    relay_url: String,
    /// `ATEM_TEST_HOST_FEATURES`, if set.
    hook: Option<&'static str>,
}

impl Rig {
    /// A verified host whose pinned list is the Mac (a custodian) and this
    /// host, agent hosting off, the runtime started with `hook`.
    fn start(via: Via, hook: Option<&'static str>) -> Rig {
        Rig::with(via, hook, true, false)
    }

    /// [`Rig::start`], its list pinned only with `pinned` (else the test
    /// pins it, [`Rig::pin`]), and agent hosting on with `hosting` (a
    /// profile and a route for the Mac, the fake Claude).
    fn with(via: Via, hook: Option<&'static str>, pinned: bool, hosting: bool) -> Rig {
        let sandbox = Sandbox::new();
        write_verified_pairing(&sandbox.config(), ACCOUNT, HOST, 1);
        let mut log = TestLog::genesis(ACCOUNT, &secret("custody plumbing astation"));
        log.add_host(HOST, 1, &host_seed());
        if pinned {
            write_pin(&sandbox.config(), &log, HOST, 1, &host_seed());
        }
        if hosting {
            let fake = sandbox.dir.path().join("fake");
            std::fs::create_dir_all(&fake).unwrap();
            let bin = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/approvals/fake-agent.py");
            let env_file = sandbox.dir.path().join("provider.json");
            private(
                &env_file,
                &json!({"CLAUDE_CLI_BIN": bin, "FAKE_DIR": fake}).to_string(),
            );
            private(
                &sandbox.config().join("runtime.toml"),
                &hosting_toml(&sandbox.home, &env_file, &[format!("member:{MAC}")]),
            );
        }
        let head = log.log.head();
        let head = json!({"seq": head.seq, "hash": head.hash.to_hex()});
        let (astation, relay_events) = match via {
            Via::Local => (FakeAstation::start(), None),
            Via::Routed => {
                let (relay, events) = FakeAstation::start_relay(move |_| Reply::Ok {
                    host_id: HOST.into(),
                    head: head.clone(),
                });
                (relay, Some(events))
            }
        };
        let relay_url = match via {
            Via::Local => NO_RELAY.to_owned(),
            Via::Routed => astation.url.clone(),
        };
        // Made before the runtime: it takes the host's calls from the
        // start; its `heads` only when a test says.
        let mut station = FakeStation::new(&astation, &relay_url, &log, HOST, 1);
        station.silence_heads(true);
        let clock = HostClock::start(sandbox.dir.path(), "host-clock");
        std::fs::create_dir_all(sandbox.dir.path().join("puts")).unwrap();
        let mut rig = Rig {
            sandbox,
            astation,
            relay_events,
            log,
            station: Arc::new(Mutex::new(station)),
            clock,
            runtime: None,
            link: 0,
            via,
            relay_url,
            hook,
        };
        rig.runtime = Some(rig.spawn());
        rig.link = rig.next_link(0);
        rig
    }

    /// Pins the test's device list while the runtime runs (as a
    /// verification does).
    fn pin(&self) {
        write_pin(&self.sandbox.config(), &self.log, HOST, 1, &host_seed());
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
        if let Some(hook) = self.hook {
            command.env("ATEM_TEST_HOST_FEATURES", hook);
        }
        let local = match self.via {
            Via::Local => self.astation.url.clone(),
            Via::Routed => "ws://127.0.0.1:1/ws".into(),
        };
        command
            .arg("runtime")
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.sandbox.home)
            .env("XDG_RUNTIME_DIR", &self.sandbox.run)
            .env("ASTATION_WS", local)
            .env("ASTATION_RELAY_URL", &self.relay_url)
            .env("ATEM_TEST_STATE_DUMP", self.dump_file())
            .env("ATEM_TEST_HOST_CLOCK", &self.clock.path)
            .env("ATEM_TEST_CUSTODY_PUTS", self.puts())
            .stdin(Stdio::null())
            .stdout(output.try_clone().unwrap())
            .stderr(output)
            .spawn()
            .unwrap()
    }

    /// The runtime's next link after `after` (a connection number): the
    /// one Astation authenticated, or the one the relay routed.
    fn next_link(&self, after: u64) -> u64 {
        let deadline = Instant::now() + WAIT;
        let left = || deadline.saturating_duration_since(Instant::now());
        match self.via {
            Via::Local => loop {
                match self.astation.events.recv_timeout(left()) {
                    Ok(Event::Authenticated(link)) if link > after => break link,
                    Ok(_) if !left().is_zero() => {}
                    _ => panic!("the runtime's link never authenticated"),
                }
            },
            Via::Routed => loop {
                match self.relay_events.as_ref().unwrap().recv_timeout(left()) {
                    Ok(RelayEvent::Proof { link, .. }) if link > after => break link,
                    Ok(_) if !left().is_zero() => {}
                    _ => panic!("no route proof"),
                }
            },
        }
    }

    /// The custody puts hook's directory.
    fn puts(&self) -> PathBuf {
        self.sandbox.dir.path().join("puts")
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

    fn runtime_log(&self) -> String {
        std::fs::read_to_string(self.sandbox.dir.path().join("runtime.log")).unwrap_or_default()
    }

    fn station(&self) -> MutexGuard<'_, FakeStation> {
        self.station.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Waits up to a minute for `done`, the Station serving the host's
    /// link meanwhile; a timeout shows the host's Station state and the
    /// end of its log.
    #[track_caller]
    fn serve_until(&self, what: &str, mut done: impl FnMut(&Rig) -> bool) {
        let deadline = Instant::now() + WAIT;
        loop {
            self.station().serve(self.link);
            if done(self) {
                return;
            }
            if Instant::now() >= deadline {
                let log = self.runtime_log();
                let tail: Vec<_> = log.lines().rev().take(30).collect();
                panic!(
                    "timed out waiting for {what}\nstation: {}\nlog (newest first):\n{}",
                    self.dump()["station"],
                    tail.join("\n")
                );
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// The Station requires the host's proxy-kind route proof on the
    /// local link, and serves it until that proof verified (and the host
    /// announced `announced`).
    fn prove_local(&self, announced: &[&str]) {
        let atem_id = support::station::atem_id(&self.sandbox.config());
        self.station().require_proof(ASTATION, &atem_id);
        support::station::serve_until_verified(&self.station, self.link, announced);
    }

    /// The Station's `heads` on the host's link now (its feed's head and its
    /// device list's).
    fn heads(&self) {
        let mut station = self.station();
        station.serve(self.link);
        station.heads_now();
    }

    /// The pinned device list's head `seq`, as written.
    fn head(&self) -> u64 {
        let path = self.sandbox.config().join("pairing/membership.json");
        let state: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        state["head"]["seq"].as_u64().unwrap()
    }

    /// The Station's list grows by a native member; announced, and served
    /// until the host's own fetch brought its list there.
    fn grow_and_fetch(&mut self) {
        self.log.add_native("dev-tablet", &["view"]);
        let seq = self.log.log.head().seq;
        self.station().set_log(&self.log);
        self.heads();
        self.serve_until(&format!("the host's list at {seq}"), |rig| {
            rig.head() >= seq
        });
    }

    /// This host's copy for the Mac at `epoch`, at the Station's head.
    fn copy(&self, epoch: u64) -> CustodyObject {
        self.log.custody_copy(HOST, 1, &host_seed(), MAC, epoch)
    }

    /// `copy` handed to the custody puts hook as `put-<n>.json`.
    fn hand(&self, n: u32, copy: &CustodyObject) {
        let text = String::from_utf8(copy.to_bytes()).unwrap();
        replace(&self.puts().join(format!("put-{n}.json")), &text);
    }

    /// The hook's `done` lines so far.
    fn done(&self) -> Vec<Value> {
        std::fs::read_to_string(self.puts().join("done"))
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    /// The `op` of every Station call the host sent so far, as its bytes
    /// name it (a call that doesn't read included: `"?"`).
    fn ops(&self) -> Vec<String> {
        self.station()
            .sent()
            .iter()
            .map(|bytes| {
                serde_json::from_str::<Value>(bytes)
                    .ok()
                    .and_then(|v| v["op"].as_str().map(str::to_owned))
                    .unwrap_or_else(|| "?".into())
            })
            .collect()
    }

    /// The Station's list grows by a native member and is announced now
    /// (the host fetches it only where its Station link runs).
    fn grow_and_announce(&mut self) {
        self.log.add_native("dev-tablet", &["view"]);
        self.station().set_log(&self.log);
        self.heads();
    }

    /// The Station challenges the host's local link (it requires the
    /// proxied proof) and the link's next round trip shows what the host
    /// answered: here, that it answered nothing.
    #[track_caller]
    fn challenge_unanswered(&self) {
        let atem_id = support::station::atem_id(&self.sandbox.config());
        self.station().require_proof(ASTATION, &atem_id);
        self.station().serve(self.link);
        // The challenge went before this round trip: anything the host
        // would have answered is on the link before its reply.
        self.round_trip();
        self.station().serve(self.link);
        assert!(self.station().proofs().is_empty(), "no proof");
        within("the ignored challenge's line", || {
            self.runtime_log()
                .contains("a host_challenge on a link that isn't a relay identity link was ignored")
        });
    }

    /// A round trip on the host's link: a session `hello` the host must
    /// answer (an r9 host refuses it, `unsupported_version`), sent again
    /// each second until its answer comes back. Whatever the host sent for
    /// an earlier message on the link came before that answer.
    #[track_caller]
    fn round_trip(&self) {
        let deadline = Instant::now() + WAIT;
        loop {
            let id = uuid::Uuid::new_v4().to_string();
            let hello = json!({"type": "session",
                "data": {"v": 1, "op": "hello", "id": id, "revision": 8}});
            self.astation.send(self.link, hello.to_string());
            let answered = Instant::now() + Duration::from_secs(1);
            while let Ok(event) = self
                .astation
                .events
                .recv_timeout(answered.saturating_duration_since(Instant::now()))
            {
                if let Event::Message(link, reply) = event
                    && link == self.link
                    && reply["type"] == "session"
                    && reply["data"]["re"] == id.as_str()
                {
                    return;
                }
            }
            assert!(
                Instant::now() < deadline,
                "the host never answered a hello\n{}",
                self.runtime_log()
            );
        }
    }

    /// The host-work store, if it exists.
    fn db(&self) -> Option<rusqlite::Connection> {
        let path = self.sandbox.config().join("runtime/host-work.sqlite");
        path.exists()
            .then(|| rusqlite::Connection::open(path).unwrap())
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.sandbox.track();
        if let Some(mut child) = self.runtime.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Rows of `sql` (a count) in `db`.
fn count(db: &rusqlite::Connection, sql: &str) -> i64 {
    db.query_row(sql, [], |r| r.get(0)).unwrap()
}

/// The custody plan's row 7, on Astation's local link with the gate on and
/// no delegated opt-in: the host answers the Station's challenge Astation's
/// proxy forwards with a proxy-kind proof (a): the fake Station's verifier
/// of that kind takes it. Its Station link runs for custody alone (c): at a
/// `heads` naming a newer list head it fetches the list, a copy handed in
/// goes as `custody_put` and the fake Station's slot answers `stored`
/// (written to the hook's `done`); an answer lost on its way leaves the
/// put unanswered: retired after 35 s on the host's clock, it goes again at
/// the next `heads` and is answered `unchanged`. No `control_sync` or
/// `control_ack` goes, for the feed the `heads` name included. The
/// delegated clock is built (b): the store holds its row and no control
/// table.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_CUSTODY_PUTS and ATEM_TEST_STATE_DUMP hooks"
)]
fn custody_runs_on_the_local_link_without_the_control_feeds() {
    let mut rig = Rig::start(Via::Local, Some("host.unlock"));
    // (a) The proxied proof: verified by the Station, no announcement.
    rig.prove_local(&[]);
    let proofs = rig.station().proofs().to_vec();
    assert!(proofs.last().unwrap().verdict.is_ok(), "{proofs:?}");
    assert!(
        rig.station().host_features().is_empty(),
        "nothing announced"
    );

    // (c) The device list's part: fetched up to the announced head.
    rig.grow_and_fetch();
    assert_eq!(rig.ops(), ["membership_fetch"]);

    // A copy put and stored.
    let epoch1 = rig.copy(1);
    rig.hand(1, &epoch1);
    rig.serve_until("the put answered", |rig| rig.done().len() == 1);
    let done = rig.done();
    assert_eq!(done[0]["outcome"], "stored", "{done:?}");
    assert_eq!(done[0]["host_id"], HOST);
    assert_eq!(done[0]["device_id"], MAC);
    assert_eq!(
        CustodyObject::parse(done[0]["stored"].as_str().unwrap().as_bytes()).unwrap(),
        epoch1
    );
    assert_eq!(
        rig.station().custody_slot(HOST, MAC),
        Some(epoch1.to_bytes())
    );
    assert!(!rig.puts().join("put-1.json").exists(), "taken");

    // A lost answer: the slot moved, the host heard nothing; retired after
    // 35 s, put again at the next `heads`: `unchanged`.
    rig.station().lose_custody_results(1);
    let epoch2 = rig.copy(2);
    rig.hand(2, &epoch2);
    rig.serve_until("the put stored, its answer lost", |rig| {
        rig.station().custody_answers().len() == 2
    });
    assert_eq!(
        rig.station().custody_slot(HOST, MAC),
        Some(epoch2.to_bytes())
    );
    rig.clock.add_mono(PUT_DEADLINE);
    rig.serve_until("the put retired", |rig| {
        rig.dump()["station"]["custody"]["timeouts"] == 1
    });
    assert_eq!(rig.done().len(), 1, "nothing put again before a heads");
    rig.heads();
    rig.serve_until("the put again", |rig| rig.done().len() == 2);
    assert_eq!(rig.done()[1]["outcome"], "unchanged", "{:?}", rig.done());
    let answers = rig.station().custody_answers().to_vec();
    assert_eq!(
        answers.iter().map(|(_, r)| r.outcome).collect::<Vec<_>>(),
        [Outcome::Stored, Outcome::Stored, Outcome::Unchanged]
    );
    assert_ne!(answers[1].1.request_id, answers[2].1.request_id);

    // Nothing of the control feeds: every call the host sent is the
    // fetch or a put (no `control_sync`, `control_ack` or mailbox call, for
    // the feed the `heads` name included), no feed state.
    let station = rig.dump()["station"].clone();
    assert_eq!(station["feeds"], false, "{station}");
    assert_eq!(station["custody"]["answered"], 2, "{station}");
    assert_eq!(
        rig.ops(),
        [
            "membership_fetch",
            "custody_put",
            "custody_put",
            "custody_put"
        ]
    );
    // (b) The delegated clock, with agent hosting off: its row, and no
    // control table.
    let db = rig.db().expect("the host-work store, opened for custody");
    rig.serve_until("the clock's row", |_| {
        count(&db, "SELECT count(*) FROM clock") == 1
    });
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM sqlite_master WHERE name LIKE 'control%'"
        ),
        0
    );
    // `atem status` has no `Control feeds:` line: none runs.
    let (out, err, _) = rig.sandbox.atem(&["status"]);
    assert!(out.contains("Local agents:"), "{out}{err}");
    assert!(!out.contains("Control feeds:"), "{out}");
    let log = rig.runtime_log();
    assert!(log.contains("host.unlock on"), "{log}");
    assert!(log.contains("delegated host work: off"), "{log}");
    assert!(
        !log.contains("Station message(s) the reader refused"),
        "{log}"
    );
}

/// The custody plan's row 7(c) on a routed relay link (§R9.7b, no
/// Astation): the Station link runs for custody there too, a copy put and
/// stored.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_CUSTODY_PUTS and ATEM_TEST_STATE_DUMP hooks"
)]
fn custody_puts_go_on_a_routed_link() {
    let mut rig = Rig::start(Via::Routed, Some("host.unlock"));
    rig.grow_and_fetch();
    let epoch1 = rig.copy(1);
    rig.hand(1, &epoch1);
    rig.serve_until("the put answered", |rig| rig.done().len() == 1);
    assert_eq!(rig.done()[0]["outcome"], "stored");
    assert_eq!(
        rig.station().custody_slot(HOST, MAC),
        Some(epoch1.to_bytes())
    );
    assert_eq!(rig.dump()["station"]["link"]["kind"], "routed");
    assert_eq!(rig.ops(), ["membership_fetch", "custody_put"]);
}

/// "Whether or not delegated work is opted in": beside `host.delegated`
/// with agent hosting on (the control feeds on, its Station link reading
/// the feed), the feed still syncs and the gate opens, and custody's puts
/// still go and are answered on the same link.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_CUSTODY_PUTS and ATEM_TEST_STATE_DUMP hooks"
)]
fn custody_puts_go_beside_delegated_work() {
    let rig = Rig::with(Via::Local, Some("host.delegated,host.unlock"), true, true);
    rig.prove_local(&[HOST_NATIVE_MAIL]);
    rig.heads();
    let epoch1 = rig.copy(1);
    rig.hand(1, &epoch1);
    rig.serve_until("the put answered and the feed read", |rig| {
        let station = rig.dump()["station"].clone();
        rig.done().len() == 1 && station["feed"]["open"] == true && station["list_part"] == true
    });
    assert_eq!(rig.done()[0]["outcome"], "stored");
    assert_eq!(rig.dump()["station"]["feeds"], true);
    let ops = rig.ops();
    assert!(ops.iter().any(|op| op == "control_sync"), "{ops:?}");
    assert_eq!(ops.iter().filter(|op| *op == "custody_put").count(), 1);
}

/// The gate off (as in every release build until the cutover): on the same
/// host nothing of row 7 runs. The local link ignores the Station's
/// forwarded challenge (no proof, as before), no Station call goes (a
/// `heads` naming a newer list head fetches nothing), the hook's put file
/// is never taken, the bridge has no Station link, and no host-work store
/// or delegated clock is made with agent hosting off.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_CUSTODY_PUTS and ATEM_TEST_STATE_DUMP hooks"
)]
fn with_the_gate_off_nothing_of_custody_runs() {
    let mut rig = Rig::start(Via::Local, None);
    nothing_of_custody(&mut rig);
}

/// What a host where custody doesn't run does on its local link: the
/// Station's forwarded challenge ignored, a `heads` naming a newer list head
/// fetching nothing, a put file never taken, no Station link, no store.
fn nothing_of_custody(rig: &mut Rig) {
    rig.challenge_unanswered();
    rig.grow_and_announce();
    let copy = rig.copy(1);
    rig.hand(1, &copy);
    rig.round_trip();
    rig.station().serve(rig.link);
    assert!(rig.station().sent().is_empty(), "no Station call");
    assert!(rig.puts().join("put-1.json").exists(), "never taken");
    assert!(rig.dump()["station"].is_null(), "no Station link");
    assert!(rig.db().is_none(), "no store, no clock");
}

/// The gate on but no device list pinned: custody doesn't run (it is a
/// pinned host's): the local link has no route, so the Station's forwarded
/// challenge is ignored and nothing is proved; no Station call, link,
/// store or clock; the put file left.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_CUSTODY_PUTS and ATEM_TEST_STATE_DUMP hooks"
)]
fn custody_needs_a_pinned_list() {
    let mut rig = Rig::with(Via::Local, Some("host.unlock"), false, false);
    nothing_of_custody(&mut rig);
}

/// The custody plan's row 7(a), "re-evaluated when a list is pinned": a
/// local link that connected before its host pinned a list has no route,
/// so it ignores the Station's challenge; once the list is pinned (as a
/// verification does, mid-run) it reconnects once, and the new link
/// proves its route through Astation's proxy, the Station link runs and a
/// copy is put and stored.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_CUSTODY_PUTS and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_local_link_from_before_a_pin_reconnects_once_and_proves() {
    let mut rig = Rig::with(Via::Local, Some("host.unlock"), false, false);
    rig.challenge_unanswered();
    let before = rig.link;
    rig.pin();
    within("the list opened", || {
        rig.runtime_log().contains("device list: opened at seq")
    });
    rig.link = rig.next_link(before);
    support::station::serve_until_verified(&rig.station, rig.link, &[]);
    rig.heads();
    let epoch1 = rig.copy(1);
    rig.hand(1, &epoch1);
    rig.serve_until("the put answered", |rig| rig.done().len() == 1);
    assert_eq!(rig.done()[0]["outcome"], "stored");
    assert_eq!(rig.station().sent_on(before), Vec::<String>::new());
    let log = rig.runtime_log();
    assert_eq!(
        log.matches("local link reconnecting to prove its route through Astation's proxy")
            .count(),
        1,
        "{log}"
    );
}
