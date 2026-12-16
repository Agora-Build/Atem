//! The host's Station calls in the real runtime (host-work-v1 §11.4; the
//! delegated host-work design I.5.2, I.5.8, I.6.5; session-v1 R9.3): its
//! own device-list fetch and the sync of its own Station's control feed
//! over its one link, and the revocation gate they open, against the fake
//! Station (tests/support/station.rs), behind the debug-only
//! `host.delegated` hook (step 4's Decision 11). A temp profile with a
//! pinned device list and agent hosting on (`runtime.toml`: a profile and a
//! route for the Mac, the phone and the service, the fake Claude); the
//! fake Astation as the local link, or as the relay with Astation in the
//! room or routing the link on its host route proof (§R9.7b); encrypted r9
//! clients through `atem-client`; the host's state read from the debug
//! state dump, its store and `atem status`; its clocks moved on the debug
//! host clock, never by waiting. The fake Station answers only when a test
//! says (its own `heads` silenced), so every call and page is the test's,
//! unless the test puts it online as a Station is ([`Rig::online`]).
#![cfg(target_os = "linux")]
mod support;

use atem_client::connect::{Event as ClientEvent, Identity};
use atem_client::control::relay::MAX_RELAY_MESSAGE_BYTES;
use atem_client::control::{
    AckResult, CallRefused, ControlAck, ControlAction, ControlSync, ControlSyncResult, FeedEntry,
    MembershipFetch, MembershipFetchResult, RefusalCode, RefusedCall, RelayError, ToStation,
};
use atem_client::membership::ServiceScope;
use serde_json::{Value, json};
use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, mpsc};
use std::time::{Duration, Instant};
use support::astation::{
    ASTATION, AuthReply, Event, FakeAstation, RelayEvent, Reply, write_verified_pairing,
};
use support::delegated::WAIT;
use support::delegated::{
    Dev, HostIds, HostRig, all_intents, complete_turn, enqueue, enqueue_data, escs, host_db,
    hosting_toml, in_turn, input, intents, never_ran, private, record, refused_hello, replace,
    stored, take_over, task, uuid, wait_stored,
};
use support::host_clock::HostClock;
use support::r9::{Router, write_pin};
use support::r9log::{self, MAC, TestLog, auth, secret};
use support::station::{FakeStation, Held, OTHER_ACCOUNT, ProofSeen, Pump, StaleFeed};
use support::{Sandbox, within};

const ACCOUNT: &str = "acct-control-feed";
const HOST: &str = "host-control-feed";
const PHONE: &str = "dev-phone";
/// The service the tests launch sessions with; delegated only while the
/// fake Station's feed covers it.
const SVC: &str = "svc-work";
/// [`SVC`]'s ops in [`Rig::full`].
const SVC_OPS: [&str; 5] = ["launch", "message", "notify", "prompt", "view"];
/// The local link's relay setting (refused: the link is Astation's
/// `:8080`); the selected Station's origin is this, normalized.
const NO_RELAY: &str = "http://127.0.0.1:1";
const MIN: u64 = 60_000;
const HOUR: u64 = 60 * MIN;
/// What a delegated task waits with while its sender's gate is closed.
const GATE_CLOSED: &str = "revocations not yet checked";
const BEHIND: &str = "waiting for an earlier task on this session";
/// What a held sender's task waits with (§11.6 "Details").
const PAUSED: &str = "paused";
const REVOKED: &str = "sender revoked";
/// The feed part's reasons, as `atem status` gives them (`sync::Closed`).
const REFUSED: &str = "Station refused feed access (forbidden); retrying";
const RESET: &str = "the control feed was reset; reading it again from position 0";
const UNANSWERED: &str =
    "a control_sync went unanswered for 35 s; asked again with a new request id";
const CLOCK_AHEAD: &str = "Station clock ahead of this host";
const NO_HEADS_60S: &str = "no heads from the Station for 60 s";
/// The Station faults' reasons (`sync::fault_text`).
const MALFORMED: &str = "Station sent a page the reader refused (malformed)";
const OTHER_AFTER: &str =
    "Station sent a page that doesn't answer its call (another position asked after)";
const OTHER_FEED: &str = "Station sent a page that doesn't answer its call (another feed)";
const OTHER_ORIGIN: &str = "Station sent a page that doesn't answer its call (another origin)";
const UNSOLICITED: &str = "Station sent a page for a call this host never made";
/// The stored control state that doesn't read (`HostBridge::feeds_status`).
const DAMAGED: &str = "the stored control state doesn't read; no delegated task starts. Restore ";
/// The host's deadline for a `control_sync` (`sync::SYNC_TIMEOUT_MS`: the
/// Station's 30 s and a 5 s grace).
const SYNC_DEADLINE: u64 = 35_000;
/// The runtime.log lines only the Station link and the control feeds
/// write, by their exact patterns: the sync's alerts (`sync.rs`) and the
/// feed store's evidence lines (`feeds.rs`, "… an hour per source") end
/// alike; the link's refusals and unread messages (`station.rs`); the
/// bridge's mark and page failures (`feed_pass.rs`) and fetch results not
/// carried (`host_bridge.rs`); the delegated clock's cap; the
/// acknowledgments' failures (`feed_pass.rs`, Task 36).
const STATION_LINES: [&str; 9] = [
    "; at most one such line an hour",
    "atem runtime: the Station refused this host's ",
    " Station message(s) the reader refused were dropped",
    "atem runtime: a control feed's reset couldn't be marked",
    "atem runtime: a control feed page couldn't be applied",
    " device-list fetch result(s) not carried",
    "Station clock ahead of this host",
    " control acknowledgment(s) couldn't be marked sent",
    " control acknowledgment(s) the shared builder refused",
];
/// The host the clients name.
const IDS: HostIds = HostIds {
    account: ACCOUNT,
    host: HOST,
};

/// How the host reaches its Station.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Via {
    /// Astation's local link (`ASTATION_WS`).
    Local,
    /// The relay, Astation authenticating the link in the room.
    Relay,
    /// The relay, routed on the host's route proof, no Astation (§R9.7b).
    Routed,
}

impl Via {
    fn kind(self) -> &'static str {
        match self {
            Via::Local => "local",
            Via::Relay => "relay",
            Via::Routed => "routed",
        }
    }
}

struct Rig {
    sandbox: Sandbox,
    /// The fake Astation (`Local`) or relay (`Relay`, `Routed`).
    astation: FakeAstation,
    relay_events: Option<mpsc::Receiver<RelayEvent>>,
    /// The account's device list: pinned at the start, then grown where the
    /// Station has more.
    log: TestLog,
    station: Arc<Mutex<FakeStation>>,
    /// The Station online on its own ([`Rig::online`]).
    pump: Mutex<Option<Pump>>,
    clock: HostClock,
    runtime: Option<Child>,
    /// The host's link (the fake's connection number), the newest.
    link: Cell<u64>,
    via: Via,
    delegated: bool,
    /// The runtime's relay setting: the host's own Station's origin.
    relay_url: String,
    /// The fake agent's directory.
    fake: PathBuf,
}

impl Rig {
    /// A verified host whose pinned list is the Mac, this host and (with
    /// `phone`) a native member; `delegated`: the `host.delegated` hook on.
    /// The fake Station holds the same list until the test grows it.
    fn start(via: Via, delegated: bool, phone: bool) -> Rig {
        Rig::with(via, delegated, phone, None)
    }

    /// [`Rig::start`] with `host.delegated` on, the phone and [`SVC`]
    /// ([`SVC_OPS`], for four hours).
    fn full(via: Via) -> Rig {
        Rig::with(via, true, true, Some(&SVC_OPS))
    }

    /// [`Rig::full`], [`SVC`]'s grant holding `ops` instead.
    fn full_ops(via: Via, ops: &[&str]) -> Rig {
        Rig::with(via, true, true, Some(ops))
    }

    /// `service`: [`SVC`] enrolled with these ops.
    fn with(via: Via, delegated: bool, phone: bool, service: Option<&[&str]>) -> Rig {
        let sandbox = Sandbox::new();
        write_verified_pairing(&sandbox.config(), ACCOUNT, HOST, 1);
        let host_seed = secret("control feed host");
        let mut log = TestLog::genesis(ACCOUNT, &secret("control feed astation"));
        log.add_host(HOST, 1, &host_seed);
        if phone {
            log.add_native(PHONE, &["control", "view"]);
        }
        if let Some(ops) = service {
            log.enroll_service(
                SVC,
                &ServiceScope::new([HOST]).ops(ops.iter().copied()),
                r9log::host_now().wall_ms + 4 * HOUR,
            );
        }
        write_pin(&sandbox.config(), &log, HOST, 1, &host_seed);
        // Agent hosting on: the feeds load and sync only with it.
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
            format!("service:{SVC}"),
        ];
        private(
            &sandbox.config().join("runtime.toml"),
            &hosting_toml(&sandbox.home, &env_file, &principals),
        );
        let head = log.log.head();
        let head = json!({"seq": head.seq, "hash": head.hash.to_hex()});
        let (astation, relay_events) = match via {
            Via::Local => (FakeAstation::start(), None),
            Via::Relay => {
                let (relay, events) = FakeAstation::start_relay(|_| Reply::AstationFirst {
                    ok: None,
                    reply_first: false,
                });
                (relay, Some(events))
            }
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
            Via::Relay | Via::Routed => astation.url.clone(),
        };
        // Made before the runtime: it takes the host's calls from the start.
        // Its heads only when a test says ([`Rig::announce`]): its heartbeat
        // (30 s, on the real clock) would ask for the host.
        let mut station = FakeStation::new(&astation, &relay_url, &log, HOST, 1);
        station.silence_heads(true);
        let clock = HostClock::start(sandbox.dir.path(), "host-clock");
        let mut rig = Rig {
            sandbox,
            astation,
            relay_events,
            log,
            station: Arc::new(Mutex::new(station)),
            pump: Mutex::new(None),
            clock,
            runtime: None,
            link: Cell::new(0),
            via,
            delegated,
            relay_url,
            fake,
        };
        rig.runtime = Some(rig.spawn());
        rig.link.set(rig.next_link(0));
        rig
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
        if self.delegated {
            command.env("ATEM_TEST_HOST_FEATURES", "host.delegated");
        }
        let local = match self.via {
            Via::Local => self.astation.url.clone(),
            Via::Relay | Via::Routed => "ws://127.0.0.1:1/ws".into(),
        };
        // A killed runtime's socket file and state dump aren't the new one's.
        let _ = std::fs::remove_file(self.sandbox.config().join("runtime.socket"));
        let _ = std::fs::remove_file(self.dump_file());
        // The broker faults and crash points (`ATEM_TEST_PTY_FAULTS`):
        // nothing acts until a test puts a marker there ([`Rig::fault`]).
        std::fs::create_dir_all(self.faults()).unwrap();
        command
            .arg("runtime")
            .env("ATEM_TEST_PTY_FAULTS", self.faults())
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.sandbox.home)
            .env("XDG_RUNTIME_DIR", &self.sandbox.run)
            .env("ASTATION_WS", local)
            .env("ASTATION_RELAY_URL", &self.relay_url)
            .env("ATEM_TEST_STATE_DUMP", self.dump_file())
            .env("ATEM_TEST_HOST_CLOCK", &self.clock.path)
            .env("ATEM_TEST_NO_INIT_LIMIT", "1")
            .stdin(Stdio::null())
            .stdout(output.try_clone().unwrap())
            .stderr(output)
            .spawn()
            .unwrap()
    }

    /// The runtime's next link after `after` (a connection number): the
    /// one Astation authenticated, or the one the relay routed.
    fn next_link(&self, after: u64) -> u64 {
        // One deadline in all: the link's other messages never extend it.
        let deadline = Instant::now() + WAIT;
        let left = || deadline.saturating_duration_since(Instant::now());
        match self.via {
            Via::Local | Via::Relay => loop {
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

    /// The runtime is killed (`SIGKILL`); its workers live on.
    fn kill(&mut self) {
        self.sandbox.track();
        let mut child = self.runtime.take().expect("a runtime");
        child.kill().unwrap();
        child.wait().unwrap();
    }

    /// The runtime killed itself (a crash point, [`Rig::fault`]): it exited
    /// on `SIGKILL` (within a minute: a crash point that never fired fails
    /// the test, never hangs it).
    fn died(&mut self) {
        use std::os::unix::process::ExitStatusExt;
        self.sandbox.track();
        let child = self.runtime.as_mut().expect("a runtime");
        let mut status = None;
        within("the runtime to die", || {
            status = child.try_wait().unwrap();
            status.is_some()
        });
        self.runtime = None;
        let status = status.unwrap();
        assert_eq!(status.signal(), Some(libc::SIGKILL), "{status:?}");
    }

    /// The broker faults' directory (`ATEM_TEST_PTY_FAULTS`).
    fn faults(&self) -> PathBuf {
        self.sandbox.dir.path().join("faults")
    }

    /// Arms the broker fault or crash point `name` (its marker; a crash
    /// point is used once).
    fn fault(&self, name: &str) {
        private(&self.faults().join(name), "");
    }

    /// A runtime again (after [`Rig::kill`]), on a new link.
    fn start_again(&mut self) {
        self.runtime = Some(self.spawn());
        let link = self.next_link(self.link.get());
        self.link.set(link);
    }

    fn link(&self) -> u64 {
        self.link.get()
    }

    /// The host's own Station's origin (exact, as normalized).
    fn origin(&self) -> String {
        self.relay_url.clone()
    }

    fn runtime_log(&self) -> String {
        std::fs::read_to_string(self.sandbox.dir.path().join("runtime.log")).unwrap_or_default()
    }

    /// The pinned device list's head `seq`, as written.
    fn head(&self) -> u64 {
        list_head(&self.sandbox.config())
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

    /// Waits up to a minute for `done`; a timeout shows the host's Station
    /// state and the end of its log.
    #[track_caller]
    fn within(&self, what: &str, mut done: impl FnMut() -> bool) {
        let deadline = Instant::now() + WAIT;
        while !done() {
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

    /// Waits for the host's Station state to satisfy `done`.
    #[track_caller]
    fn until_station(&self, what: &str, done: impl Fn(&Value) -> bool) -> Value {
        let mut last = Value::Null;
        self.within(what, || {
            last = self.dump()["station"].clone();
            done(&last)
        });
        last
    }

    /// The feed sync's part of the Station state (`FeedSync::dump`).
    fn feed(&self) -> Value {
        self.dump()["station"]["feed"].clone()
    }

    /// Waits for the feed sync's state to satisfy `done`.
    #[track_caller]
    fn until_feed(&self, what: &str, done: impl Fn(&Value) -> bool) -> Value {
        self.until_station(what, |s| done(&s["feed"]))["feed"].clone()
    }

    /// The feed read so far: its cursor, if the host read the announced
    /// feed (or any).
    fn cursor(&self) -> Option<u64> {
        self.feed()["synced"]["cursor"].as_u64()
    }

    /// The host's own Station's gate: its feed part and its device-list
    /// part (design I.5.8).
    fn gate_open(&self) -> bool {
        let station = self.dump()["station"].clone();
        station["feed"]["open"] == true && station["list_part"] == true
    }

    /// A round trip on the host's link that a release build observes too
    /// (no state dump): a session `hello` the host must answer (an r9 host
    /// with a pinned list refuses it, `unsupported_version`), sent again
    /// each second until its answer comes back. The link is one ordered
    /// socket: whatever the host sent for an earlier message on it (a
    /// `host_route` for a challenge) came before that answer, so once the
    /// answer is here the fake Station's tap holds it too.
    #[track_caller]
    fn round_trip(&self) {
        let deadline = Instant::now() + WAIT;
        loop {
            let id = uuid();
            let hello = json!({"type": "session",
                "data": {"v": 1, "op": "hello", "id": id, "revision": 8}});
            self.astation.send(self.link(), hello.to_string());
            let answered = Instant::now() + Duration::from_secs(1);
            while let Ok(event) = self
                .astation
                .events
                .recv_timeout(answered.saturating_duration_since(Instant::now()))
            {
                if let Event::Message(link, reply) = event
                    && link == self.link()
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

    /// Waits for two passes of the broker begun after now.
    fn two_passes(&self) {
        let pass = |rig: &Rig| rig.dump()["pass"].as_u64().unwrap_or(0);
        let now = pass(self);
        within("two passes", || pass(self) >= now + 2);
    }

    fn station(&self) -> MutexGuard<'_, FakeStation> {
        self.station.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// As a real Station does, the Station serves the host's local link
    /// once the host proved on it which host it is, through Astation's
    /// proxy, and announced what it runs: its `heads` then carry the host's
    /// native mailbox, which natives' gate reads (designs/offline-tasks.md
    /// §3.7: a native's task never starts while the host can't tell whether
    /// one is announced). For the tests whose native member's tasks start
    /// at the Station's gate.
    fn prove_local(&self) {
        let atem_id = support::station::atem_id(&self.sandbox.config());
        self.station()
            .require_proof(support::astation::ASTATION, &atem_id);
        support::station::serve_until_verified(
            &self.station,
            self.link(),
            &[support::station::HOST_NATIVE_MAIL],
        );
    }

    /// The Station answers what the host asked so far, then announces its
    /// heads on the host's link now.
    fn announce(&self) {
        let mut station = self.station();
        station.serve(self.link());
        station.heads_now();
    }

    /// The Station serves the host's link until `done`.
    #[track_caller]
    fn serve_until(&self, what: &str, done: impl Fn(&Rig) -> bool) {
        self.within(what, || {
            self.station().serve(self.link());
            done(self)
        });
    }

    /// The Station serves the link until the host's list reaches `seq`.
    #[track_caller]
    fn serve_until_head(&self, seq: u64) {
        self.serve_until(&format!("the host's list at {seq}"), |rig| {
            rig.head() >= seq
        });
        assert_eq!(self.head(), seq);
    }

    /// The Station announces (a second apart on the host's clock) and
    /// serves until the host's own Station's gate is open: whatever the
    /// host still has to read again (a reset, the start's recovery). Only
    /// for a gate known closed before (a dump from before the `heads` would
    /// show one open already).
    #[track_caller]
    fn open_gate(&self) {
        let deadline = Instant::now() + WAIT;
        loop {
            for _ in 0..10 {
                self.station().serve(self.link());
                if self.gate_open() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            assert!(
                Instant::now() < deadline,
                "the gate never opened: {}",
                self.dump()["station"]
            );
            self.clock.add_mono(1_000);
            self.announce();
        }
    }

    /// The Station's feed covers [`SVC`] (a `cover` at its next position),
    /// announced and served until the host read it and the gate is open
    /// (the cursor at the cover: a dump from before the `heads` may show
    /// the gate open already).
    fn cover_and_open(&self) {
        let at = self.append(SVC, ControlAction::Cover);
        self.clock.add_mono(1_000);
        self.announce();
        self.serve_until("the cover read", |rig| {
            rig.cursor() == Some(at) && rig.gate_open()
        });
    }

    /// A record of the Station's about `service:<service>`, stored at the
    /// feed's next position (announced only when the test says).
    fn append(&self, service: &str, action: ControlAction) -> u64 {
        let mut station = self.station();
        let record = station.record_for(service, action);
        station.append(record)
    }

    /// The Station online on its own from now on, as a Station is
    /// ([`Pump`]): every call answered at once, `heads` every second and at
    /// once for a stored record; then waits until the gate is open.
    fn online(&self) {
        self.station().silence_heads(false);
        *self.pump.lock().unwrap() = Some(Pump::start(self.station.clone()));
        within("the host's own Station's gate", || self.gate_open());
    }

    /// The host's Station calls so far, as the shared reader reads them.
    fn calls(&self) -> Vec<ToStation> {
        self.station()
            .sent()
            .iter()
            .map(|bytes| ToStation::decode(bytes.as_bytes()).unwrap())
            .collect()
    }

    /// The host's device-list fetches so far (its feed syncs aside).
    fn fetches(&self) -> Vec<ToStation> {
        self.calls()
            .into_iter()
            .filter(|call| matches!(call, ToStation::MembershipFetch(_)))
            .collect()
    }

    /// The host's feed syncs so far, each `request_id` checked (a
    /// lowercase UUID v4, none twice: wire rule 11) and blanked, as
    /// [`Rig::sync`] writes them.
    fn syncs(&self) -> Vec<ControlSync> {
        let syncs: Vec<ControlSync> = self
            .calls()
            .into_iter()
            .filter_map(|call| match call {
                ToStation::ControlSync(sync) => Some(sync),
                _ => None,
            })
            .collect();
        let ids: std::collections::BTreeSet<_> = syncs.iter().map(|s| &s.request_id).collect();
        assert_eq!(ids.len(), syncs.len(), "a fresh id per call: {syncs:?}");
        syncs.into_iter().map(blank).collect()
    }

    /// A `control_sync` of the served feed (as now) after `after`, its
    /// `request_id` blanked ([`blank`]).
    fn sync(&self, after: u64) -> ControlSync {
        ControlSync {
            request_id: String::new(),
            origin: self.origin(),
            feed_id: Some(self.station().feed_id().to_string()),
            after,
        }
    }

    /// `atem status`'s `Control feeds:` line, until it starts with
    /// `expected` (the runtime's look is passive and may lag a pass).
    #[track_caller]
    fn status_feeds(&self, expected: &str) -> String {
        let deadline = Instant::now() + WAIT;
        // Every distinct line seen, in order (with when), for the failure.
        let started = Instant::now();
        let mut seen: Vec<(u128, String)> = Vec::new();
        loop {
            let (out, err, _) = self.sandbox.atem(&["status"]);
            let last = out
                .lines()
                .find_map(|l| l.strip_prefix("Control feeds:"))
                .map(|v| v.trim().to_string())
                .unwrap_or_else(|| format!("(no line) {out}{err}"));
            if last.starts_with(expected) {
                return last;
            }
            if seen.last().is_none_or(|(_, l)| *l != last) {
                seen.push((started.elapsed().as_millis(), last));
            }
            // The lines seen, and the Station state, in the failure.
            assert!(
                Instant::now() < deadline,
                "timed out waiting for Control feeds: {expected}\nseen (ms, line): {seen:#?}\nstation: {}",
                self.dump()["station"]
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// This host's `atem_id`, as its config.toml keeps it (its connect
    /// resolved it: the relay link's URL and both links' route proofs).
    fn atem_id(&self) -> String {
        let text = std::fs::read_to_string(self.sandbox.config().join("config.toml")).unwrap();
        let value: toml::Value = toml::from_str(&text).unwrap();
        value["atem_id"].as_str().expect("an atem_id").to_owned()
    }

    /// The host's first `host_route` on `link` among the fake Station's
    /// proofs from `after` on, the Station serving that link meanwhile (at
    /// most a minute).
    #[track_caller]
    fn proof_seen(&self, link: u64, after: usize) -> ProofSeen {
        let mut found = None;
        self.within(&format!("a route proof on connection {link}"), || {
            let mut station = self.station();
            station.serve(link);
            found = station.proofs()[after..]
                .iter()
                .find(|proof| proof.link == link)
                .cloned();
            found.is_some()
        });
        found.unwrap()
    }

    /// `atem status` has no `Control feeds:` line (the hook off: as main).
    fn status_feeds_absent(&self) {
        let (out, err, _) = self.sandbox.atem(&["status"]);
        assert!(out.contains("Local agents:"), "{out}{err}");
        assert!(!out.contains("Control feeds:"), "{out}");
    }

    /// The host-work store (`runtime/host-work.sqlite`).
    fn db(&self) -> rusqlite::Connection {
        host_db(self)
    }

    /// `principal`'s stored control part (`control_principals`).
    fn part(&self, principal: &str) -> Option<String> {
        self.db()
            .query_row(
                "SELECT part FROM control_principals WHERE principal=?1",
                [principal],
                |r| r.get(0),
            )
            .ok()
    }

    /// Writes `part` as `principal`'s stored control part (the runtime
    /// killed).
    fn set_part(&self, principal: &str, part: &str) {
        let n = self
            .db()
            .execute(
                "UPDATE control_principals SET part=?2 WHERE principal=?1",
                [principal, part],
            )
            .unwrap();
        assert_eq!(n, 1, "{principal}'s part");
    }

    /// The reset marks (`control_resets`: origin, the feed whose read from
    /// 0 began, "" before).
    fn reset_marks(&self) -> Vec<(String, String)> {
        let db = self.db();
        let Ok(mut q) = db.prepare("SELECT origin, restarted FROM control_resets") else {
            return Vec::new();
        };
        q.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    /// The reasons of the records kept as evidence, in order.
    fn evidence(&self) -> Vec<String> {
        let db = self.db();
        let Ok(mut q) = db.prepare("SELECT reason FROM control_evidence ORDER BY n") else {
            return Vec::new();
        };
        q.query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    /// The delegated clock's floor as stored (the `clock` record's).
    fn floor(&self) -> Value {
        let state: String = self
            .db()
            .query_row("SELECT state FROM clock WHERE id=1", [], |r| r.get(0))
            .unwrap();
        serde_json::from_str::<Value>(&state).unwrap()["floor"].clone()
    }

    /// The stored floor as what it predicts less the boot-time counter
    /// (ns): a Station time that raises it moves this up; the time passing
    /// leaves it, and a follow-down moves it down (written whenever the
    /// clock next writes its record, so a stored floor may change with no
    /// new Station time: only "never up" says it didn't advance).
    fn floor_offset(&self) -> i128 {
        let floor = self.floor();
        let value = i128::from(floor["value_ms"].as_u64().expect("a floor")) * 1_000_000;
        value - i128::from(floor["boot_ns"].as_u64().expect("a floor"))
    }

    /// What no refusal may move (§11.4 "Refusals"): the feed's cursor, the
    /// device list, the control state, its evidence and reset marks, the
    /// records' effects (the tasks' states, the interrupt intents; the
    /// clock floor: [`Rig::floor_offset`]), the host's acknowledgments'
    /// book and the Station's ledger of them.
    fn unmoved(&self) -> Unmoved {
        let pinned: Value = serde_json::from_slice(
            &std::fs::read(self.sandbox.config().join("pairing/membership.json")).unwrap(),
        )
        .unwrap();
        let db = self.db();
        let mut q = db
            .prepare("SELECT principal, part FROM control_principals ORDER BY principal")
            .unwrap();
        let parts = q
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        let mut q = db
            .prepare("SELECT id, state FROM work ORDER BY rowid")
            .unwrap();
        let tasks = q
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        Unmoved {
            synced: self.feed()["synced"].clone(),
            list: pinned["head"].clone(),
            parts,
            evidence: self.evidence(),
            resets: self.reset_marks(),
            tasks,
            intents: all_intents(self),
            acks: self.ack_rows(),
            ledger: self.station().acks().to_json(),
        }
    }

    /// The host's acknowledgments' book as stored (`control_acks`, Task
    /// 36): each result's record id, effects and last send (link
    /// generation, `D`), in the order written; none without the table.
    fn ack_rows(&self) -> Vec<(String, String, Option<i64>, Option<i64>)> {
        let db = self.db();
        let Ok(mut q) =
            db.prepare("SELECT key, effects, sent_gen, sent_ms FROM control_acks ORDER BY rowid")
        else {
            return Vec::new();
        };
        q.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }
}

/// `sync` with its `request_id` checked (a lowercase UUID v4) and blanked,
/// to compare with [`Rig::sync`].
fn blank(sync: ControlSync) -> ControlSync {
    let id = uuid::Uuid::parse_str(&sync.request_id).expect("a UUID");
    assert_eq!(id.get_version_num(), 4, "{}", sync.request_id);
    assert_eq!(id.hyphenated().to_string(), sync.request_id, "lowercase");
    ControlSync {
        request_id: String::new(),
        ..sync
    }
}

/// The `control_sync` the fake Station holds, as [`blank`] gives it.
#[track_caller]
fn sync_of(held: &Held) -> ControlSync {
    match held.call() {
        Ok(ToStation::ControlSync(sync)) => blank(sync),
        other => panic!("not a control_sync: {other:?}"),
    }
}

/// The `request_id` of the `control_sync` the fake Station holds.
#[track_caller]
fn request_id(held: &Held) -> String {
    match held.call() {
        Ok(ToStation::ControlSync(sync)) => sync.request_id,
        other => panic!("not a control_sync: {other:?}"),
    }
}

/// What a refusal must leave as it was ([`Rig::unmoved`]).
#[derive(Debug, PartialEq)]
struct Unmoved {
    synced: Value,
    list: Value,
    parts: Vec<(String, String)>,
    evidence: Vec<String>,
    resets: Vec<(String, String)>,
    /// The records' effects (design I.5.5): the tasks' states and the
    /// interrupt intents.
    tasks: Vec<(String, String)>,
    intents: Vec<(String, String)>,
    /// The host's acknowledgments' book (Task 36: what it owes, and when
    /// each result last went) and the Station's reference ledger of them.
    acks: Vec<(String, String, Option<i64>, Option<i64>)>,
    ledger: Value,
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
    fn drop(&mut self) {
        drop(self.pump.get_mut().unwrap().take());
        self.sandbox.track();
        if let Some(mut child) = self.runtime.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// The head `seq` of the device list pinned in `config`, as written.
fn list_head(config: &Path) -> u64 {
    let path = config.join("pairing/membership.json");
    let state: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    state["head"]["seq"].as_u64().unwrap()
}

fn fetch(after: u64) -> ToStation {
    ToStation::MembershipFetch(MembershipFetch { after })
}

/// The host's next device-list fetch on `link`, answered; its feed syncs
/// and acknowledgments on the way answered too.
fn next_fetch(station: &mut FakeStation, link: u64) -> ToStation {
    loop {
        let call = station.next_call(link).unwrap();
        if matches!(call, ToStation::MembershipFetch(_)) {
            return call;
        }
    }
}

/// Astation's `auth_required` on the host's link again: Astation
/// re-authenticates it (a routed link: authenticates it, its upgrade), a
/// new link generation on the same socket (a new challenge: one answered
/// is spent).
fn reauthenticate(rig: &Rig, n: u8) {
    let generation = rig.dump()["station"]["link"]["gen"].as_u64().unwrap();
    auth_required_again(rig, n);
    rig.until_station("the next link generation", |s| {
        s["link"]["gen"].as_u64() > Some(generation)
    });
}

/// Astation's `auth_required` on the host's link again, with challenge `n`
/// (a new one: one answered is spent), answered as the fake's `auth` says.
fn auth_required_again(rig: &Rig, n: u8) {
    let transport = match rig.via {
        Via::Local => "lan",
        Via::Relay | Via::Routed => "relay",
    };
    let challenge = json!({"type": "statusUpdate", "data": {"status": "auth_required",
        "data": {"astation_id": ASTATION, "challenge": format!("{n:x}").repeat(64),
                 "transport": transport, "protocol": "2"}}});
    rig.astation.send(rig.link(), challenge.to_string());
}

// ── r9 clients and their tasks ──

/// Task `tid`'s admission record (`None`: v1).
fn admission(rig: &Rig, tid: &Value) -> Value {
    record(rig, tid)["delegated"].clone()
}

// ── The host's own device-list fetch (Task 30) ──

/// session-v1 R9.3, design I.5.8: announced a device-list head beyond its
/// own, the host fetches the entries after its head over its link and
/// applies them as any carriage, with the carriage's own verification and
/// effects: its list grows, and an attachment's channel gets
/// `membership_head` (`R9Host::carried`).
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES and ATEM_TEST_STATE_DUMP hooks"
)]
fn fetch_applies_entries_as_a_carriage() {
    let mut rig = Rig::start(Via::Local, true, true);
    let mut router = Router::on(&rig.astation, rig.link());
    let mut phone = router
        .connect("ph", &rig.log, HOST, &Identity::native(PHONE, auth(PHONE)))
        .expect("the phone");
    assert_eq!(rig.head(), 3);

    rig.log.add_native("dev-tablet", &["view"]);
    rig.station().set_log(&rig.log);
    rig.announce();
    rig.serve_until_head(4);
    assert_eq!(rig.fetches(), [fetch(3)]);
    let pinned: Value = serde_json::from_slice(
        &std::fs::read(rig.sandbox.config().join("pairing/membership.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(pinned["head"]["hash"], rig.log.log.head().hash.to_hex());

    // The carriage's effects reach the live attachment.
    let seen = (0..20).find_map(|_| {
        router
            .events("ph", &mut phone)
            .ok()?
            .into_iter()
            .find_map(|e| match e {
                ClientEvent::MembershipHead { re: None, head, .. } => Some(head.seq),
                _ => None,
            })
    });
    assert_eq!(seen, Some(4));
    // Current now: no further call.
    let station = rig.until_station("the fetch settled", |s| s["fetch"]["in_flight"].is_null());
    assert_eq!(station["fetch"]["results"], 1);
}

/// R9.3: a carriage is at most 64 entries (and the result 256 KiB), so a
/// host further behind fetches again from its new head while it is behind
/// the announced head, until it reaches it.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES and ATEM_TEST_STATE_DUMP hooks"
)]
fn fetch_again_while_behind_the_announced_head() {
    let mut rig = Rig::start(Via::Local, true, true);
    let mut n = 0;
    rig.log.grow(|log, head| {
        n += 1;
        (n <= 66).then(|| {
            let scope = atem_client::membership::ServiceScope::new([HOST]).ops(["view"]);
            log.service_body(head, &format!("svc-{n}"), &scope).unwrap()
        })
    });
    assert_eq!(rig.log.log.head().seq, 69);
    rig.station().set_log(&rig.log);
    // Announced once: the host's second fetch is its own.
    rig.announce();
    rig.serve_until_head(69);
    assert_eq!(rig.fetches(), [fetch(3), fetch(67)]);
}

/// Decision 20, §11.4 "Refusals": a `membership_fetch_refused` advances
/// nothing (the list's head stays, nothing is applied) and correlates no
/// request; the host fetches again at the next heads only after 30
/// seconds (on its clock), and at once on the next link generation. One
/// runtime.log line an hour.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_STATE_DUMP and ATEM_TEST_HOST_CLOCK hooks"
)]
fn fetch_refused_advances_nothing_and_retries() {
    let mut rig = Rig::start(Via::Local, true, true);
    rig.log.add_native("dev-tablet", &["view"]);
    rig.station().set_log(&rig.log);
    rig.station().refuse(RefusedCall::MembershipFetch, true);
    let link = rig.link();
    rig.station().on_link(link);
    rig.station().heads_now();
    assert_eq!(next_fetch(&mut rig.station(), link), fetch(3));
    let station = rig.until_station("the refusal", |s| s["refusals"]["membership_fetch"] == 1);
    assert!(station["fetch"]["in_flight"].is_null(), "{station}");
    assert_eq!(rig.head(), 3, "nothing advanced");

    // The next heads, within 30 s: no fetch.
    let heads = station["heads"].as_u64().unwrap();
    rig.station().heads_now();
    let station = rig.until_station("the next heads", |s| s["heads"] == heads + 1);
    assert!(station["fetch"]["in_flight"].is_null(), "{station}");
    assert_eq!(station["fetch"]["backoff"], true);
    rig.station().serve(link);
    assert_eq!(rig.fetches(), [fetch(3)]);

    // 30 s later on the host's clock: the next heads fetches again.
    rig.station().refuse(RefusedCall::MembershipFetch, false);
    rig.clock.add_mono(30_000);
    rig.station().heads_now();
    rig.serve_until_head(4);
    assert_eq!(rig.fetches(), [fetch(3), fetch(3)]);

    // Refused again; Astation authenticates the link again (the next link
    // generation, at once): it fetches at once, the backoff gone with the
    // old generation.
    rig.log.add_native("dev-laptop", &["view"]);
    rig.station().set_log(&rig.log);
    rig.station().refuse(RefusedCall::MembershipFetch, true);
    // The fetches a heads starts: at most one a second (I1).
    rig.clock.add_mono(1_000);
    rig.station().heads_now();
    assert_eq!(next_fetch(&mut rig.station(), link), fetch(4));
    rig.until_station("the second refusal", |s| {
        s["refusals"]["membership_fetch"] == 2
    });
    rig.station().refuse(RefusedCall::MembershipFetch, false);
    reauthenticate(&rig, 0xc);
    // The new generation keeps the fetch's pacing (a second after the last
    // fetch a heads started).
    rig.clock.add_mono(1_000);
    rig.announce();
    rig.serve_until_head(5);
    assert_eq!(rig.fetches().last(), Some(&fetch(4)));

    // One runtime.log line for both refusals (an hour apart at most).
    let lines = rig
        .runtime_log()
        .matches("the Station refused this host's membership_fetch (forbidden)")
        .count();
    assert_eq!(lines, 1, "{}", rig.runtime_log());
}

/// §11.4 "Transport", design I.5.8: the fetch runs over whichever link the
/// host has: Astation's local link, the relay with Astation in the room,
/// and a routed relay link with no Astation (§R9.7b, where relay messages
/// already pass). The Station link is the selected Station's normalized
/// origin.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES and ATEM_TEST_STATE_DUMP hooks"
)]
fn fetch_runs_on_relay_local_and_routed_links() {
    for via in [Via::Local, Via::Relay, Via::Routed] {
        let mut rig = Rig::start(via, true, true);
        rig.log.add_native("dev-tablet", &["view"]);
        rig.station().set_log(&rig.log);
        rig.announce();
        rig.serve_until_head(4);
        assert_eq!(rig.fetches(), [fetch(3)], "{via:?}");
        let station = rig.until_station("the link", |s| !s["link"].is_null());
        assert_eq!(station["link"]["kind"], rig.via.kind(), "{via:?}");
        assert_eq!(station["link"]["origin"], rig.origin(), "{via:?}");
    }
}

/// Decision 21 (§11.4 "Bounds"): a `membership_fetch_result` over 256 KiB
/// is dropped unread, like any relay message over the bound; the host
/// keeps waiting for its fetch, and a result within the bound is applied.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_fetch_result_over_256_kib_is_dropped_unread() {
    let mut rig = Rig::start(Via::Local, true, true);
    let mut big = 0;
    rig.log.grow(|log, head| {
        big += 1;
        (big <= 64).then(|| log.near_max_service(head, big))
    });
    rig.station().set_log(&rig.log);
    let link = rig.link();
    // Heads: the host asks; the fake doesn't answer yet.
    rig.announce();
    rig.until_station("the fetch", |s| s["fetch"]["in_flight"] == 3);

    // Every entry after 3 in one result: valid but for its size.
    let head = rig.log.log.head();
    let entries: Vec<Value> = rig.log.entries[3..]
        .iter()
        .map(|e| e.object().to_json())
        .collect();
    let oversize = json!({"type": "relay", "op": "membership_fetch_result",
        "head": {"seq": head.seq, "hash": head.hash.to_hex()}, "entries": entries})
    .to_string();
    assert!(
        oversize.len() > MAX_RELAY_MESSAGE_BYTES,
        "{}",
        oversize.len()
    );
    assert_eq!(
        MembershipFetchResult::decode(oversize.as_bytes()),
        Err(atem_client::control::RelayError::TooLarge)
    );
    rig.astation.send(link, oversize);
    within("the drop", || {
        rig.runtime_log()
            .contains("relay message(s) dropped (over 256 KiB")
    });
    let station = rig.dump()["station"].clone();
    assert_eq!(station["fetch"]["in_flight"], 3, "still waiting: {station}");
    assert_eq!(station["fetch"]["results"], 0);
    // Never read by the Station link: its reader would count it unread.
    assert_eq!(station["unread"], 0, "{station}");
    assert_eq!(rig.head(), 3, "nothing applied");

    // The Station answers within the bound: applied, then the rest.
    rig.serve_until_head(67);
}

/// Decision 11 (hook off = main): with `host.delegated` off the host makes
/// no Station call, agent hosting on or not and whatever its link: heads
/// announcing a newer device list and a feed are read and dropped, as
/// today, on Astation's local link and on a routed relay link (§R9.7b,
/// where today's relay is the peer). No Station state, no feed state.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_STATE_DUMP hook"
)]
fn no_station_call_without_host_delegated() {
    for via in [Via::Local, Via::Routed] {
        let mut rig = Rig::start(via, false, true);
        let link = rig.link();
        let mut router = Router::on(&rig.astation, link);
        let mut phone = router
            .connect("ph", &rig.log, HOST, &Identity::native(PHONE, auth(PHONE)))
            .expect("the phone");
        rig.log.add_native("dev-tablet", &["view"]);
        {
            let mut station = rig.station();
            station.set_log(&rig.log);
            let record = station.record_for(SVC, ControlAction::Cover);
            station.append(record);
        }
        rig.announce();
        // The heads were read: a `push_ack` sent after them was (its line).
        router.send_raw(json!({"type": "relay", "op": "push_ack", "acks": []}).to_string());
        within("the push_ack", || {
            rig.runtime_log()
                .contains("a push_ack acknowledged nothing pending")
        });
        // Anything the host sent then is on the link before this reply.
        let sessions = router.list("ph", &mut phone);
        assert!(sessions.is_empty(), "{sessions:?}");
        assert!(rig.station().serve(link).is_empty(), "{via:?}");
        assert!(rig.station().sent().is_empty(), "{via:?}");
        assert_eq!(rig.head(), 3);
        assert!(rig.dump()["station"].is_null(), "no Station state");
        rig.status_feeds_absent();
        // No new table, row or log line (Task 34 review m1): the store has
        // no control table and no delegated clock, and runtime.log no line
        // of the Station link's.
        let db = rig.db();
        let tables: i64 = db
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE name LIKE 'control%'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(tables, 0, "{via:?}: no control tables");
        let rows: i64 = db
            .query_row("SELECT count(*) FROM clock", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 0, "{via:?}: no clock row");
        let log = rig.runtime_log();
        for line in STATION_LINES {
            assert!(!log.contains(line), "{via:?}: {line:?} in {log}");
        }
    }
}

// ── The feed sync and the revocation gate (Tasks 33, 34) ──

/// The host's Station calls equal the shared vectors' bytes (PR 2's
/// `r9-vectors-station-calls.json`), byte for byte: its `membership_fetch`
/// (case `membership_fetch`, a host whose list is at `seq` 2), and every
/// `control_sync` it makes (the fake's feed named as the vectors name it):
/// the first read of a feed it never read (case
/// `control_sync_with_feed_id_from_0`: `after: 0`, the feed named), a
/// continuation (case `control_sync_with_feed_id`: `after: 2`), and the
/// read from 0 after the Station rolled the feed back under the same
/// `feed_id` (§11.4 "Resets": `control_sync_with_feed_id_from_0` again).
/// Only the calls' bytes are
/// pinned here: that the read from 0 goes unpaced once its mark is written
/// is pinned by `sync_tests` (the host clock can't be frozen here, so a
/// call held back by the 1 s pace would still arrive within the wait). The
/// vectors' origin is the dev Station's, never contacted
/// here: the host's own (the rig's relay setting) takes its place, every
/// other byte the vectors'. `control_sync_without_feed_id` is a call the
/// host never makes (it names the announced feed, §11.4 "Only the
/// announced feed").
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES and ATEM_TEST_STATE_DUMP hooks"
)]
fn the_hosts_station_calls_match_the_goldens() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("designs/protocol/fixtures/r9-vectors-station-calls.json");
    let vectors: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let case = |name: &str| {
        vectors["calls"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == name)
            .unwrap_or_else(|| panic!("the {name} case"))
            .clone()
    };
    let fetch_case = case("membership_fetch");
    assert_eq!(fetch_case["fields"], json!({"after": 2}));
    let from_0 = case("control_sync_with_feed_id_from_0");
    let after_2 = case("control_sync_with_feed_id");
    assert_eq!(from_0["fields"]["after"], 0);
    assert_eq!(after_2["fields"]["after"], 2);
    for field in ["feed_id", "origin"] {
        assert_eq!(from_0["fields"][field], after_2["fields"][field], "{field}");
    }
    let golden_feed = after_2["fields"]["feed_id"].as_str().unwrap().to_string();
    let golden_origin = after_2["fields"]["origin"].as_str().unwrap().to_string();
    // A case's wire with the host's origin and `request_id` (its own,
    // fresh for every call: wire rule 11).
    let sync_wire = |case: &Value, request_id: &str| {
        let wire = case["wire"].as_str().unwrap();
        let golden_id = case["fields"]["request_id"].as_str().unwrap();
        let origin_field = format!("\"origin\":\"{golden_origin}\"");
        let id_field = format!("\"request_id\":\"{golden_id}\"");
        assert_eq!(wire.matches(&origin_field).count(), 1, "{wire}");
        assert_eq!(wire.matches(&id_field).count(), 1, "{wire}");
        wire.replace(&origin_field, &format!("\"origin\":\"{NO_RELAY}\""))
            .replace(&id_field, &format!("\"request_id\":\"{request_id}\""))
    };

    let mut rig = Rig::start(Via::Local, true, false);
    assert_eq!(rig.head(), 2);
    {
        let mut station = rig.station();
        station.name_feed(&golden_feed);
        for _ in 0..2 {
            let record = station.record_for(SVC, ControlAction::Cover);
            station.append(record);
        }
    }
    rig.log.add_native("dev-tablet", &["view"]);
    rig.station().set_log(&rig.log);
    // Its first heads: the fetch after 2, the feed read from 0.
    rig.announce();
    rig.serve_until("the list at 3, the feed read to 2", |rig| {
        rig.head() == 3 && rig.cursor() == Some(2)
    });
    // A record more: the read after 2.
    rig.append(SVC, ControlAction::Cover);
    rig.clock.add_mono(1_000);
    rig.announce();
    rig.serve_until("the feed read to 3", |rig| rig.cursor() == Some(3));
    // Rolled back under the same feed_id: read again from 0 (unpaced, as
    // `sync_tests` pins; here only its bytes).
    rig.station().truncate(1);
    rig.announce();
    rig.serve_until("the read from 0", |rig| {
        rig.cursor() == Some(1) && rig.reset_marks().is_empty() && rig.gate_open()
    });
    // Each call's own id: a lowercase UUID v4 ([`blank`] checks it), none
    // twice ([`Rig::syncs`]). Its acks of what it read (Task 36) aside:
    // their wire is the shared builder's (`ControlAck::to_json`).
    let sent: Vec<String> = rig
        .station()
        .sent()
        .into_iter()
        .filter(|bytes| {
            !matches!(
                ToStation::decode(bytes.as_bytes()),
                Ok(ToStation::ControlAck(_))
            )
        })
        .collect();
    let ids: Vec<String> = sent
        .iter()
        .filter_map(|bytes| match ToStation::decode(bytes.as_bytes()) {
            Ok(ToStation::ControlSync(sync)) => {
                let id = sync.request_id.clone();
                blank(sync);
                Some(id)
            }
            _ => None,
        })
        .collect();
    assert_eq!(ids.len(), 3, "{sent:?}");
    assert_eq!(
        sent,
        [
            fetch_case["wire"].as_str().unwrap().to_string(),
            sync_wire(&from_0, &ids[0]),
            sync_wire(&after_2, &ids[1]),
            sync_wire(&from_0, &ids[2]),
        ]
    );
    // And as the shared reader reads them.
    let feed = Some(golden_feed);
    let syncs: Vec<_> = rig
        .syncs()
        .into_iter()
        .map(|s| (s.feed_id, s.after))
        .collect();
    assert_eq!(
        syncs,
        [(feed.clone(), 0), (feed.clone(), 2), (feed, 0)],
        "{syncs:?}"
    );
}

/// I.5.8, §11.4 "The gate", §11.6 "Details" (VII.A tests 14 and 15's
/// gate): an unstarted remote task of a delegated sender waits `blocked`,
/// `revocations not yet checked`, until the host's own Station's gate
/// opens, and never earlier: not at the Station's `heads`, only once the
/// feed they announce is read to its head (its page, answered by the
/// Station). A native member's task (the phone, its own channel gone)
/// waits for the host's own Station's gate; a service's for the gate of
/// its current coverage's origin, closed again when no `heads` came for 60
/// seconds and opened by the next one. `atem status` says why. The host
/// proved itself on the link and read its native mailbox first (the
/// Station's first `heads` carry it): natives' gate needs it
/// (designs/offline-tasks.md §3.7), even behind a caught-up channel.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_remote_task_waits_revocations_not_yet_checked_until_the_gate_opens() {
    let rig = Rig::full(Via::Local);
    rig.prove_local();
    // Proved, no `heads` yet: the feed part and the native mailbox's part
    // (designs/offline-tasks.md §3.7) wait for them, as `atem status` says.
    let line = rig.status_feeds(&format!("{GATE_CLOSED} (waiting for the Station's heads)"));
    assert!(
        line.contains("the native mailbox not checked (waiting for the Station's heads)"),
        "{line}"
    );
    // The Station's first `heads`: the host reads its native mailbox (the
    // Station answering) and the feed (empty) from its start, the sync
    // held unanswered: the gate stays closed.
    let held = {
        let mut station = rig.station();
        station.on_link(rig.link());
        station.heads_now();
        station.hold_call(rig.link())
    };
    assert_eq!(sync_of(&held), rig.sync(0));
    rig.serve_until("the native mailbox read", |rig| {
        rig.dump()["station"]["native_part"] == "open"
    });
    let mut r = Router::on(&rig.astation, rig.link());
    // Services wait for the host's first complete read of its Station's
    // feed (ruling T35d, B). The phone, a native member whose channel
    // caught the host up (I.5.8: no gate for it then), launches the session
    // and keeps it busy.
    let mut phone = Dev::new(&mut r, IDS, &rig.log, PHONE, false);
    let launch = phone.session(&mut r, &rig);
    let busy = task(IDS, &launch, "GATE_BUSY", HOUR);
    enqueue(&mut phone, &mut r, &busy);
    in_turn(&rig, &busy["task_id"], "GATE_BUSY");
    // The phone's next task (a native member: delegated); the phone goes.
    let native = task(IDS, &launch, "GATE_NATIVE", HOUR);
    enqueue(&mut phone, &mut r, &native);
    assert_eq!(
        admission(&rig, &native["task_id"])["principal"],
        format!("member:{PHONE}")
    );
    // Once the host dropped its channel: until a close reaches the host,
    // the phone's caught-up channel would pass its gate (I.5.8, "Native
    // senders"; C1b flake, its siblings).
    let open = rig.dump()["channels"].as_u64().unwrap();
    phone.close(&mut r);
    rig.within("the phone's channel closed", || {
        rig.dump()["channels"].as_u64() == Some(open - 1)
    });
    complete_turn(&rig, &busy["task_id"]);
    wait_stored(&rig, &native["task_id"], "blocked", GATE_CLOSED);
    // Asked and not answered: still closed.
    rig.two_passes();
    assert!(!rig.gate_open(), "{}", rig.dump()["station"]);
    assert_eq!(stored(&rig, &native["task_id"])["detail"], GATE_CLOSED);
    never_ran(&rig, &native["task_id"], "GATE_NATIVE");
    // Reading the feed: "(0 of 0)", or "again since the start" when the
    // start's recovery (which closes every Station's gate until its feed is
    // read again) came after the link (a slow start under load).
    rig.status_feeds(&format!("{GATE_CLOSED} (reading the control feed"));
    // The page: the gate opens, the task runs.
    rig.station().answer_held(held).unwrap();
    in_turn(&rig, &native["task_id"], "GATE_NATIVE");
    complete_turn(&rig, &native["task_id"]);
    rig.status_feeds(&format!("revocations checked ({NO_RELAY})"));

    // A feed covering the service from now on: its tasks are delegated,
    // waiting for its coverage's origin's gate.
    let mut svc = Dev::new(&mut r, IDS, &rig.log, SVC, true);
    rig.cover_and_open();
    // No heads for 60 s on the host's clock: the gate closes.
    rig.clock.add_mono(61_000);
    rig.until_feed("60 s without heads", |f| f["closed"] == NO_HEADS_60S);
    let covered = task(IDS, &launch, "GATE_SERVICE", HOUR);
    enqueue(&mut svc, &mut r, &covered);
    let admitted = admission(&rig, &covered["task_id"]);
    assert_eq!(
        admitted["principal"],
        format!("service:{SVC}"),
        "{admitted}"
    );
    assert_eq!(admitted["feed"]["origin"], NO_RELAY, "{admitted}");
    wait_stored(&rig, &covered["task_id"], "blocked", GATE_CLOSED);
    rig.status_feeds(&format!("{GATE_CLOSED} ({NO_HEADS_60S})"));
    rig.two_passes();
    never_ran(&rig, &covered["task_id"], "GATE_SERVICE");
    // The Station's next heads (the feed read to its head already): open.
    rig.announce();
    in_turn(&rig, &covered["task_id"], "GATE_SERVICE");
}

/// §11.4 "One feed per account", §11.1 (`wrong_account`), session-v1 R9.3:
/// a Station that serves another account's data on the host's link (its
/// heads, its feed and its device list, a feed and a list ahead of the
/// host's) gets nothing applied. Its feed is read (a new `feed_id`: a
/// reset), but every record of it is another account's: kept as evidence
/// (`wrong_account`), the service's own control state untouched, though
/// the records name the same service, signed with its key, a revoke among
/// them. Its device list is fetched, and nothing of it applies or freezes
/// the host's list; the gate stays closed (the host's list doesn't hold the
/// announced head) and the service's task waits. Served the host's own
/// account again, the host reads its own feed from 0 and the task runs:
/// the other account's revoke stopped nothing.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn another_accounts_records_apply_nothing() {
    let rig = Rig::full(Via::Local);
    let mut r = Router::on(&rig.astation, rig.link());
    rig.cover_and_open();
    let mut svc = Dev::new(&mut r, IDS, &rig.log, SVC, true);
    let launch = svc.session(&mut r, &rig);
    let principal = format!("service:{SVC}");
    let part = rig.part(&principal).expect("the cover's part");
    let pinned = rig.unmoved().list;
    assert!(rig.evidence().is_empty());

    // Another account's list, two entries ahead of this host's.
    let mut other = TestLog::genesis(OTHER_ACCOUNT, &secret("another account's astation"));
    other.add_host(HOST, 1, &secret("another account's host"));
    for n in 0..4 {
        other.add_native(&format!("dev-other-{n}"), &["view"]);
    }
    assert_eq!(other.log.head().seq, 6);
    {
        let mut station = rig.station();
        station.serve_other_account(true);
        station.set_log(&other);
        let cover = station.record_for(SVC, ControlAction::Cover);
        station.append(cover);
        let revoke = station.record_for(
            SVC,
            ControlAction::Revoke {
                interrupt_running: true,
            },
        );
        station.append(revoke);
    }
    rig.clock.add_mono(1_000);
    rig.announce();
    let other_feed = rig.station().feed_id().to_string();
    rig.serve_until("the other account's feed read", |rig| {
        let station = rig.dump()["station"].clone();
        station["fetch"]["results"] == 1
            && station["feed"]["synced"] == json!({"feed_id": other_feed, "cursor": 2})
    });
    // Both kept as evidence (the store writes evidence at most once a
    // minute: the first now, the count in memory).
    assert_eq!(rig.evidence(), ["wrong_account"]);
    rig.status_feeds(&format!(
        "{GATE_CLOSED} (device list behind the Station's head (4 of 6)); 2 kept as evidence, 0 pending"
    ));
    assert_eq!(rig.part(&principal).as_deref(), Some(part.as_str()));
    assert!(rig.fetches().contains(&fetch(4)), "{:?}", rig.fetches());
    // The host's own list, as pinned, not frozen.
    assert_eq!(rig.unmoved().list, pinned);
    let membership = rig.dump()["membership"].clone();
    assert_eq!(membership["frozen"], false, "{membership}");
    assert_eq!(membership["faulted"], false, "{membership}");
    assert!(
        !rig.sandbox
            .config()
            .join("pairing/membership.freeze")
            .exists()
    );
    // The gate stays closed: the service's task waits, never cancelled.
    let t = task(IDS, &launch, "OTHER_ACCOUNT_REVOKE", HOUR);
    enqueue(&mut svc, &mut r, &t);
    wait_stored(&rig, &t["task_id"], "blocked", GATE_CLOSED);
    assert!(!rig.gate_open());

    // The host's own account again: its own feed read from 0, the gate
    // open, the task runs.
    rig.station().serve_other_account(false);
    rig.open_gate();
    in_turn(&rig, &t["task_id"], "OTHER_ACCOUNT_REVOKE");
    assert_eq!(rig.part(&principal).as_deref(), Some(part.as_str()));
    assert_eq!(rig.unmoved().list, pinned);
}

/// Decision 20, §11.4 "Refusals" (all three, each answering the host's
/// own call: the `control_ack_refused` a real ack's, Task 34 review item 2):
/// a `control_sync_refused`, a `membership_fetch_refused` and a
/// `control_ack_refused` each close the host's own Station's gate and
/// advance nothing: no feed cursor, no device-list head, no clock floor, no
/// control state, evidence or reset mark, and neither the host's
/// acknowledgments' book nor the Station's ledger (Task 36: the refused ack
/// counted nothing). The next `heads` within the
/// 30-second backoff asks nothing and opens nothing; the gate stays closed,
/// and `atem status` says the Station refused. Past the backoff the next
/// `heads` asks again, and the gate opens only with a page asked then
/// (the resynchronization), even when the cursor already held the head.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn each_refusal_keeps_the_gate_closed_and_advances_nothing() {
    for call in [
        RefusedCall::ControlSync,
        RefusedCall::MembershipFetch,
        RefusedCall::ControlAck,
    ] {
        let mut rig = Rig::full(Via::Local);
        rig.cover_and_open();
        let link = rig.link();
        let name = match call {
            RefusedCall::ControlSync => "control_sync",
            RefusedCall::MembershipFetch => "membership_fetch",
            RefusedCall::ControlAck => "control_ack",
        };
        // Something to refuse, and what it would have moved.
        rig.clock.add_mono(1_000);
        match call {
            RefusedCall::ControlSync => {
                rig.append(SVC, ControlAction::Hold);
            }
            RefusedCall::MembershipFetch => {
                rig.log.add_native("dev-tablet", &["view"]);
                rig.station().set_log(&rig.log);
            }
            // Something to acknowledge, in force (its result kept to be
            // sent again): read, its ack the one refused.
            RefusedCall::ControlAck => {
                rig.append(
                    SVC,
                    ControlAction::Revoke {
                        interrupt_running: false,
                    },
                );
            }
        }
        rig.station().refuse(call, true);
        let held = {
            let mut station = rig.station();
            station.on_link(link);
            station.heads_now();
            match call {
                // The page answered, its ack held.
                RefusedCall::ControlAck => {
                    let sync = station.hold_call(link);
                    station.answer_held(sync).unwrap();
                    station.hold_ack(link)
                }
                _ => station.hold_call(link),
            }
        };
        rig.two_passes();
        let before = rig.unmoved();
        let floor = rig.floor_offset();
        let acks = rig.station().acks_sent().len();
        rig.station().answer_held(held).unwrap();
        let station = rig.until_station("the refusal", |s| s["refusals"][name] == 1);
        assert_eq!(station["feed"]["closed"], REFUSED, "{name}: {station}");
        assert!(!rig.gate_open(), "{name}");
        assert_eq!(rig.unmoved(), before, "{name}");
        assert!(rig.floor_offset() <= floor, "{name}: the floor advanced");
        rig.status_feeds(&format!("{GATE_CLOSED} ({REFUSED})"));
        let sent = rig.station().sent().len();

        // The next heads within the backoff: nothing asked, still closed.
        let heads = station["heads"].as_u64().unwrap();
        rig.clock.add_mono(1_000);
        rig.station().heads_now();
        rig.until_station("the next heads", |s| s["heads"] == heads + 1);
        rig.two_passes();
        rig.station().serve(link);
        assert_eq!(rig.station().sent().len(), sent, "{name}: nothing asked");
        assert_eq!(rig.feed()["closed"], REFUSED, "{name}");
        assert_eq!(rig.unmoved().synced, before.synced, "{name}");

        // Past the backoff: asked again, and open with that page (after an
        // ack's refusal, a record more, whose result isn't sent on that
        // connection).
        if call == RefusedCall::ControlAck {
            rig.append("svc-late", ControlAction::Cover);
        }
        rig.station().refuse(call, false);
        rig.clock.add_mono(30_000);
        rig.announce();
        rig.serve_until(&format!("{name}: open again"), |rig| rig.gate_open());
        let syncs = rig.syncs();
        let last = syncs.last().unwrap();
        // The revoke was read before its ack's refusal.
        let read = if call == RefusedCall::ControlAck {
            2
        } else {
            1
        };
        assert_eq!(last, &rig.sync(read), "{name}: {syncs:?}");
        assert!(rig.station().sent().len() > sent, "{name}");
        match call {
            RefusedCall::ControlSync => assert_eq!(rig.cursor(), Some(2)),
            RefusedCall::MembershipFetch => assert_eq!(rig.head(), 5),
            RefusedCall::ControlAck => {
                rig.serve_until("the late record read", |rig| rig.cursor() == Some(3));
                rig.two_passes();
                rig.station().serve(link);
                // Nothing more acknowledged on that connection (the held
                // ack was the last).
                assert_eq!(rig.station().acks_sent().len(), acks, "{name}");
                assert!(rig.dump()["station"]["acks"]["held"] == true);
            }
        }
    }
}

/// Decision 20, §11.4 "Refusals" (the half Task 34's review found
/// untested at binary level): a `membership_fetch_refused` or a
/// `control_ack_refused` closes the gate but leaves the `control_sync` in
/// flight live; its page applies (its records, the cursor) and ends
/// nothing: it was asked before the refusal, so the gate stays closed. After
/// a `control_ack_refused` the page's result isn't sent on that connection
/// (Task 36); after a `membership_fetch_refused` it is.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_refusal_of_another_call_leaves_the_sync_live_and_its_page_ends_nothing() {
    for call in [RefusedCall::MembershipFetch, RefusedCall::ControlAck] {
        let rig = Rig::full(Via::Local);
        rig.cover_and_open();
        let link = rig.link();
        let name = match call {
            RefusedCall::MembershipFetch => "membership_fetch",
            _ => "control_ack",
        };
        let at = rig.append(SVC, ControlAction::Hold);
        rig.clock.add_mono(1_000);
        let held = {
            let mut station = rig.station();
            station.heads_now();
            station.hold_call(link)
        };
        assert_eq!(sync_of(&held), rig.sync(1), "{name}");
        let acks = rig.station().acks_sent().len();
        rig.astation.send(
            link,
            CallRefused {
                call,
                code: RefusalCode::Forbidden,
            }
            .to_json()
            .unwrap()
            .to_string(),
        );
        let station = rig.until_station("the refusal", |s| s["refusals"][name] == 1);
        assert_eq!(station["feed"]["closed"], REFUSED, "{name}");
        assert_eq!(
            station["feed"]["in_flight"]["request_id"],
            request_id(&held),
            "{name}: the sync call still live"
        );
        // Its page applies, and ends nothing.
        rig.station().answer_held(held).unwrap();
        rig.until_feed("the page applied", |f| f["synced"]["cursor"] == at);
        rig.two_passes();
        rig.station().serve(link);
        assert_eq!(rig.feed()["closed"], REFUSED, "{name}");
        assert!(!rig.gate_open(), "{name}");
        let sent = rig.station().acks_sent().len();
        match call {
            RefusedCall::ControlAck => assert_eq!(sent, acks, "{name}: held"),
            _ => assert_eq!(sent, acks + 1, "{name}: the hold's result"),
        }
    }
}

/// Task 36 (§11.4 "Acknowledgments", "What the Station counts"; the
/// reference ledger, `AckLedger`, the fake Station's): the host reads a
/// service's own `revoke` with `interrupt_running` and acknowledges it,
/// and the ledger counts each effect once for the host (its revocation,
/// the interrupt) and makes its reports (`revocation_applied`, `revoked`).
/// The result sent again (on a new connection; 10 minutes on `D`) and a
/// re-signed copy's (`duplicate`) count nothing twice and make no report
/// more; the ledger refuses none of the host's acks.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn the_reference_ledger_counts_each_effect_once() {
    let rig = Rig::full(Via::Local);
    rig.cover_and_open();
    let link = rig.link();
    let revoke = ControlAction::Revoke {
        interrupt_running: true,
    };
    let at = rig.append(SVC, revoke);
    rig.clock.add_mono(1_000);
    rig.announce();
    let done = |rig: &Rig| rig.station().acks().to_json()["done"].clone();
    let pending = |rig: &Rig| rig.station().acks().to_json()["pending"].clone();
    rig.serve_until("the revoke counted", |rig| {
        rig.cursor() == Some(at) && done(rig).as_array().is_some_and(|d| d.len() == 2)
    });
    let counted = done(&rig);
    let effects: Vec<&str> = counted
        .as_array()
        .unwrap()
        .iter()
        .map(|d| {
            assert_eq!(d["host"], HOST);
            assert_eq!(d["principal"], format!("service:{SVC}"));
            d["effect"].as_str().unwrap()
        })
        .collect();
    assert_eq!(effects, ["revocation", "interrupt"], "{counted}");
    let reports = pending(&rig);
    let kinds: Vec<&str> = reports
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["report_id"].as_str().unwrap().split(':').next().unwrap())
        .collect();
    assert_eq!(kinds, ["revocation_applied", "revoked"], "{reports}");
    let first = rig.station().acks_sent();
    let revoke_id = match &first.last().unwrap().results[..] {
        [atem_client::control::AckResult::Record { record_id, .. }] => record_id.clone(),
        other => panic!("the revoke's result: {other:?}"),
    };
    let sent_again = |rig: &Rig, before: usize| {
        rig.serve_until("the revoke's result sent again", |rig| {
            rig.station().acks_sent()[before..].iter().any(|ack| {
                ack.results.iter().any(|r| {
                    matches!(r, atem_client::control::AckResult::Record { record_id, .. } if *record_id == revoke_id)
                })
            })
        });
    };
    // A new connection: sent again (once the Station's `heads` came on
    // it, §11.4 "Only after the link's `heads`"); nothing counted twice.
    let before = rig.station().acks_sent().len();
    reauthenticate(&rig, 0xa);
    rig.announce();
    sent_again(&rig, before);
    assert_eq!(
        (done(&rig), pending(&rig)),
        (counted.clone(), reports.clone())
    );
    // Ten minutes on `D`, the same connection: sent again.
    let before = rig.station().acks_sent().len();
    rig.clock.add_mono(10 * MIN);
    sent_again(&rig, before);
    assert_eq!(
        (done(&rig), pending(&rig)),
        (counted.clone(), reports.clone())
    );
    // A re-signed copy: `duplicate` for both effects; nothing counted.
    let copy = rig.append(SVC, revoke);
    rig.clock.add_mono(1_000);
    rig.announce();
    rig.serve_until("the copy read", |rig| rig.cursor() == Some(copy));
    rig.serve_until("its ack read", |rig| {
        rig.station()
            .acks_sent()
            .iter()
            .any(|ack| ack.cursor == copy && !ack.results.is_empty())
    });
    let copied = rig
        .station()
        .acks_sent()
        .into_iter()
        .find(|ack| ack.cursor == copy && !ack.results.is_empty())
        .unwrap();
    let results: Vec<&str> = copied
        .results
        .iter()
        .flat_map(|r| match r {
            atem_client::control::AckResult::Record { effects, .. } => {
                effects.iter().map(|e| e.result.code()).collect::<Vec<_>>()
            }
            _ => Vec::new(),
        })
        .collect();
    assert!(results.contains(&"duplicate"), "{copied:?}");
    assert_eq!((done(&rig), pending(&rig)), (counted, reports));
    assert!(rig.station().ack_refusals().is_empty());
    let _ = link;
}

/// VII.A test 16 (design I.5.8, session-v1 R9.7b): a routed host, no
/// Astation online, syncs its own Station's feed over its routed relay link
/// and applies a revocation. The Station online as a Station is: it covers
/// the service, the gate opens (`atem status` says so), the service's
/// session runs a task and queues another; the Station's revoke (no
/// interrupt) cancels the queued one, `sender revoked`, never run, and the
/// running turn goes on to its end.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_routed_host_syncs_the_feed_and_opens_the_gate() {
    let rig = Rig::full(Via::Routed);
    let mut r = Router::on(&rig.astation, rig.link());
    rig.append(SVC, ControlAction::Cover);
    rig.online();
    let station = rig.until_station("the routed link", |s| s["link"]["kind"] == "routed");
    assert_eq!(station["link"]["origin"], rig.origin(), "{station}");
    assert_eq!(rig.cursor(), Some(1));
    rig.status_feeds(&format!("revocations checked ({})", rig.origin()));
    let mut svc = Dev::new(&mut r, IDS, &rig.log, SVC, true);
    let launch = svc.session(&mut r, &rig);
    let first = task(IDS, &launch, "ROUTED_FIRST", HOUR);
    let second = task(IDS, &launch, "ROUTED_SECOND", HOUR);
    for t in [&first, &second] {
        enqueue(&mut svc, &mut r, t);
        assert_eq!(
            admission(&rig, &t["task_id"])["feed"]["origin"],
            rig.origin()
        );
    }
    in_turn(&rig, &first["task_id"], "ROUTED_FIRST");
    wait_stored(&rig, &second["task_id"], "blocked", BEHIND);
    // The Station revokes the service: the host reads it on its routed link.
    rig.append(
        SVC,
        ControlAction::Revoke {
            interrupt_running: false,
        },
    );
    wait_stored(&rig, &second["task_id"], "cancelled", REVOKED);
    // Cancelled in the record's own transaction, so the store may show it
    // before the pass's state dump does the cursor.
    within("the cursor past the revoke", || rig.cursor() == Some(2));
    assert_eq!(rig.dump()["station"]["link"]["kind"], "routed");
    // The running turn goes on (no interrupt) and ends on its own.
    assert_eq!(stored(&rig, &first["task_id"])["state"], "submitted");
    complete_turn(&rig, &first["task_id"]);
    never_ran(&rig, &second["task_id"], "ROUTED_SECOND");
    assert!(rig.syncs().iter().all(|s| s.origin == rig.origin()));
}

/// The routed rig with the service's session and its task of `prompt` in
/// its turn, a second of its tasks behind it: the router, the service's
/// client, the session's id, the two tasks.
fn routed_turn<'r>(rig: &'r Rig, prompt: &str) -> (Router<'r>, Dev, String, Value, Value) {
    let mut r = Router::on(&rig.astation, rig.link());
    rig.append(SVC, ControlAction::Cover);
    rig.online();
    rig.until_station("the routed link", |s| s["link"]["kind"] == "routed");
    let mut svc = Dev::new(&mut r, IDS, &rig.log, SVC, true);
    let launch = svc.session(&mut r, rig);
    let sid = launch["session_id"].as_str().unwrap().to_string();
    let first = task(IDS, &launch, prompt, HOUR);
    let second = task(IDS, &launch, &format!("{prompt}_BEHIND"), HOUR);
    for t in [&first, &second] {
        enqueue(&mut svc, &mut r, t);
    }
    in_turn(rig, &first["task_id"], prompt);
    wait_stored(rig, &second["task_id"], "blocked", BEHIND);
    (r, svc, sid, first, second)
}

/// The phone, a native member holding `control`, has taken `sid`'s lease
/// over: the host's interrupt revoked it (`lease_changed`, `revoked`).
#[track_caller]
fn takeover_revoked(phone: &mut Dev, r: &mut Router) {
    let changed = phone.wait(r, |v| {
        v["op"] == "lease_changed" && v["reason"] == "revoked"
    });
    assert_eq!(changed["reason"], "revoked", "{changed}");
}

/// VII.A test 3, its interrupt half (design I.5.5 step 3, I.5.7; Task 34
/// review), on a routed host (VII.A test 16): the phone, a native member
/// holding `control`, has taken the session's lease over from the service's
/// running turn when the Station revokes the service with
/// `interrupt_running: true`. The host cancels the service's queued task,
/// writes an interrupt intent (reason `revoke`) for the running one,
/// revokes the phone's takeover and writes the Esc on its own authority,
/// once; a later `interrupt_running` record adds nothing. The turn, ended
/// interrupted, reads `turn interrupted`.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_routed_hosts_revoke_with_interrupt_running_interrupts_the_turn_after_a_takeover() {
    let rig = Rig::full(Via::Routed);
    let (mut r, _svc, sid, first, second) = routed_turn(&rig, "INTERRUPTED_ROUTED");
    let mut phone = Dev::new(&mut r, IDS, &rig.log, PHONE, false);
    take_over(&mut phone, &mut r, &sid);
    assert_eq!(escs(&rig), 0);
    rig.append(
        SVC,
        ControlAction::Revoke {
            interrupt_running: true,
        },
    );
    wait_stored(&rig, &second["task_id"], "cancelled", REVOKED);
    let tid = &first["task_id"];
    within("the revoke's interrupt", || {
        intents(&rig, tid)
            .first()
            .is_some_and(|i| i.delivered_turn.is_some())
    });
    let stored_intents = intents(&rig, tid);
    let [intent] = stored_intents.as_slice() else {
        panic!("one intent: {stored_intents:?}");
    };
    assert_eq!(
        (
            intent.attempt_id.as_str(),
            intent.reason.as_str(),
            intent.revocation.is_some()
        ),
        (
            stored(&rig, tid)["receipt_id"].as_str().unwrap(),
            "revoke",
            true
        )
    );
    within("the Esc", || escs(&rig) == 1);
    takeover_revoked(&mut phone, &mut r);
    // A later `interrupt_running` record: nothing more.
    let later = rig.append(SVC, ControlAction::InterruptRunning { revoke_seq: None });
    within("the later record read", || rig.cursor() >= Some(later));
    rig.two_passes();
    assert_eq!(intents(&rig, tid).len(), 1);
    assert_eq!(escs(&rig), 1);
    std::fs::write(rig.fake.join("interrupt"), "").unwrap();
    wait_stored(&rig, tid, "failed", "turn interrupted");
    assert_eq!(escs(&rig), 1);
    never_ran(&rig, &second["task_id"], "INTERRUPTED_ROUTED_BEHIND");
    assert_eq!(rig.dump()["station"]["link"]["kind"], "routed");
}

/// VII.A test 3 (design I.5.5 step 3): on a routed host, the Station's
/// revoke without `interrupt_running` leaves the service's running turn
/// alone (no intent, no Esc); the phone takes the session's lease over;
/// then the Station's later `interrupt_running` record writes the intent,
/// revokes the takeover and interrupts the turn, once.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_later_interrupt_running_record_interrupts_a_routed_hosts_turn_after_a_takeover() {
    let rig = Rig::full(Via::Routed);
    let (mut r, _svc, sid, first, second) = routed_turn(&rig, "LATER_INTERRUPT_ROUTED");
    rig.append(
        SVC,
        ControlAction::Revoke {
            interrupt_running: false,
        },
    );
    wait_stored(&rig, &second["task_id"], "cancelled", REVOKED);
    rig.two_passes();
    let tid = &first["task_id"];
    assert!(intents(&rig, tid).is_empty());
    assert_eq!(escs(&rig), 0);
    assert_eq!(stored(&rig, tid)["state"], "submitted");
    let mut phone = Dev::new(&mut r, IDS, &rig.log, PHONE, false);
    take_over(&mut phone, &mut r, &sid);
    rig.append(SVC, ControlAction::InterruptRunning { revoke_seq: None });
    within("the later record's interrupt", || {
        intents(&rig, tid)
            .first()
            .is_some_and(|i| i.reason == "revoke" && i.delivered_turn.is_some())
    });
    within("the Esc", || escs(&rig) == 1);
    takeover_revoked(&mut phone, &mut r);
    rig.two_passes();
    assert_eq!(escs(&rig), 1);
    std::fs::write(rig.fake.join("interrupt"), "").unwrap();
    wait_stored(&rig, tid, "failed", "turn interrupted");
    assert_eq!(intents(&rig, tid).len(), 1);
}

/// Rulings T35c (review I1, I2) and T35d (A): what a revoked service and a
/// native get from the host's r9 engine across restarts, in three states
/// of the control state. Loaded: the revoked service's `hello` is refused
/// (`unauthorized`, `revoked`), from the stored state alone (the last run's
/// memory is gone). Damaged: every service's is `busy` (`revocations not
/// yet checked`), as host work answers it. Started with hosting paused: the
/// store keeps a control state of this identity, which loads anyway, so the
/// revoked service is refused as revoked. The phone, a native member, is
/// admitted in all three.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_revoked_service_is_refused_across_restarts_and_every_service_is_busy_while_unchecked() {
    let mut rig = Rig::full(Via::Local);
    let principal = format!("service:{SVC}");
    let busy = (
        "busy".to_string(),
        Some("revocations not yet checked".to_string()),
    );
    rig.cover_and_open();
    let at = rig.append(
        SVC,
        ControlAction::Revoke {
            interrupt_running: false,
        },
    );
    rig.clock.add_mono(1_000);
    rig.announce();
    rig.serve_until("the revoke read", |rig| rig.cursor() == Some(at));
    let revoked = rig.part(&principal).unwrap();
    // Loaded, after a restart.
    rig.kill();
    rig.start_again();
    within("the feeds loaded", || rig.cursor() == Some(at));
    {
        let mut r = Router::on(&rig.astation, rig.link());
        assert_eq!(
            refused_hello(&mut r, IDS, &rig.log, SVC, true),
            ("unauthorized".to_string(), Some("revoked".to_string()))
        );
        Dev::new(&mut r, IDS, &rig.log, PHONE, false);
    }
    // Damaged.
    rig.kill();
    rig.set_part(&principal, "{damaged");
    rig.start_again();
    rig.status_feeds(DAMAGED);
    {
        let mut r = Router::on(&rig.astation, rig.link());
        assert_eq!(refused_hello(&mut r, IDS, &rig.log, SVC, true), busy);
        Dev::new(&mut r, IDS, &rig.log, PHONE, false);
    }
    // Repaired, and started with hosting paused: the store keeps a control
    // state of this identity, which loads anyway (ruling T35d, A).
    rig.kill();
    rig.set_part(&principal, &revoked);
    let toml = rig.sandbox.config().join("runtime.toml");
    let hosting = std::fs::read_to_string(&toml).unwrap();
    replace(&toml, "version = 2\nenabled = maybe\n");
    rig.start_again();
    within("the pause", || {
        rig.runtime_log()
            .contains("agent hosting is off until it is fixed")
    });
    within("the feeds loaded while paused", || rig.cursor() == Some(at));
    {
        let mut r = Router::on(&rig.astation, rig.link());
        assert_eq!(
            refused_hello(&mut r, IDS, &rig.log, SVC, true),
            ("unauthorized".to_string(), Some("revoked".to_string()))
        );
        Dev::new(&mut r, IDS, &rig.log, PHONE, false);
    }
    // Hosting back: loaded, refused as revoked again.
    replace(&toml, &hosting);
    within("the feeds loaded", || rig.cursor() == Some(at));
    let mut r = Router::on(&rig.astation, rig.link());
    assert_eq!(
        refused_hello(&mut r, IDS, &rig.log, SVC, true),
        ("unauthorized".to_string(), Some("revoked".to_string()))
    );
}

/// Ruling T35d, A: with `host.delegated` on, a host that keeps no control
/// state (hosting never configured: no `runtime.toml`, no store) refuses
/// no service: its `hello` is admitted as on main, the phone's too.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_host_that_keeps_no_control_state_refuses_no_service() {
    let mut rig = Rig::full(Via::Local);
    rig.kill();
    std::fs::remove_file(rig.sandbox.config().join("runtime.toml")).unwrap();
    // The store, if the first run made one before the kill.
    for name in [
        "host-work.sqlite",
        "host-work.sqlite-wal",
        "host-work.sqlite-shm",
    ] {
        let _ = std::fs::remove_file(rig.sandbox.config().join("runtime").join(name));
    }
    rig.start_again();
    rig.two_passes();
    let mut r = Router::on(&rig.astation, rig.link());
    Dev::new(&mut r, IDS, &rig.log, SVC, true);
    Dev::new(&mut r, IDS, &rig.log, PHONE, false);
    assert!(
        !rig.sandbox
            .config()
            .join("runtime/host-work.sqlite")
            .exists(),
        "no store made"
    );
}

/// VII.A test 18 (design I.6.5, §11.4 "Station time"): a `heads` with a
/// `station_time` a year ahead moves no clock floor, closes the gate of
/// its origin and raises one owner alert ("Station clock ahead of this
/// host", one runtime.log line); a page a year ahead (its records still
/// apply) and repeated `heads` add none, and `atem status` says why. No
/// task expires: a service's task due in an hour waits, as it would with
/// the floor a year ahead never. A `heads` within the cap opens the gate
/// again, and the task runs.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_station_clock_a_year_ahead_closes_the_gate_alerts_once_and_expires_nothing() {
    let rig = Rig::full(Via::Local);
    let mut r = Router::on(&rig.astation, rig.link());
    rig.cover_and_open();
    let mut svc = Dev::new(&mut r, IDS, &rig.log, SVC, true);
    let launch = svc.session(&mut r, &rig);
    let floor = rig.floor_offset();
    let wall = r9log::host_now().wall_ms;
    let ahead = |rig: &Rig| rig.runtime_log().matches(CLOCK_AHEAD).count();
    assert_eq!(ahead(&rig), 0);

    // The Station's clock a year ahead.
    let year = 365 * 24 * HOUR;
    rig.station().station_time(r9log::host_now().wall_ms + year);
    rig.clock.add_mono(1_000);
    rig.announce();
    rig.until_feed("the clock beyond the cap", |f| f["closed"] == CLOCK_AHEAD);
    assert!(rig.floor_offset() <= floor, "the floor doesn't move");
    let t = task(IDS, &launch, "A_YEAR_AHEAD", HOUR);
    enqueue(&mut svc, &mut r, &t);
    wait_stored(&rig, &t["task_id"], "blocked", GATE_CLOSED);
    // A page a year ahead: its record applies; and heads again.
    rig.append("svc-other", ControlAction::Cover);
    rig.clock.add_mono(1_000);
    rig.announce();
    rig.serve_until("the page a year ahead", |rig| rig.cursor() == Some(2));
    for _ in 0..3 {
        rig.clock.add_mono(1_000);
        rig.announce();
    }
    rig.two_passes();
    assert_eq!(rig.feed()["closed"], CLOCK_AHEAD);
    assert!(rig.floor_offset() <= floor, "the floor doesn't move");
    let value = rig.floor()["value_ms"].as_u64().unwrap();
    assert!(value <= wall + MIN, "not the Station's time: {value}");
    assert_eq!(ahead(&rig), 1, "one alert: {}", rig.runtime_log());
    rig.status_feeds(&format!("{GATE_CLOSED} ({CLOCK_AHEAD})"));
    assert_eq!(
        stored(&rig, &t["task_id"])["state"],
        "blocked",
        "not expired"
    );
    never_ran(&rig, &t["task_id"], "A_YEAR_AHEAD");

    // A heads within the cap: open again, the task runs.
    rig.station().station_time(r9log::host_now().wall_ms);
    rig.clock.add_mono(1_000);
    rig.announce();
    in_turn(&rig, &t["task_id"], "A_YEAR_AHEAD");
    assert_eq!(ahead(&rig), 1);
}

/// VII.A test 10, part 1 (design I.5.2, §11.4 "Resets"): the Station
/// restored from a backup mints a new feed whose snapshot carries its
/// current effective state. The host's call for the old feed, in flight at
/// the restore, is refused (`control_sync_refused`, wire rule 11 as
/// Astation decided on #164: the refusal's backoff, nothing asked before
/// it), or, from a Station that breaks that rule (`StaleFeed::ServeCurrent`),
/// answered on the new feed: a page that doesn't answer its call, a Station
/// fault, nothing of it applied; the next `heads` announces the new feed, a
/// reset read from 0 at once. Either way the gate stays closed (`atem
/// status` says why) until the new feed is read from 0 to its head, and no
/// stop is lost: the service held on the old feed stays held through the
/// snapshot, its task paused, until the new feed releases it.
///
/// Part 2 (ruling T33c, the reset mark across a whole-runtime crash): the
/// Station rolls its feed back under the same `feed_id`; the runtime is
/// killed after the reset's mark is written and before its read from 0
/// completes; the feed regrows past the old cursor with other records, a
/// revoke among them. The restarted host reads the feed from 0 (never
/// after its old cursor), its gate closed until then, and applies the
/// revoke: the service's queued task is cancelled, never run.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_station_restored_from_backup_resyncs_from_its_snapshot() {
    for mode in [StaleFeed::Refuse, StaleFeed::ServeCurrent] {
        restored_from_backup(mode);
    }
    rolled_back_across_a_crash();
}

fn restored_from_backup(mode: StaleFeed) {
    let rig = Rig::full(Via::Local);
    let link = rig.link();
    let mut r = Router::on(&rig.astation, link);
    rig.cover_and_open();
    let mut svc = Dev::new(&mut r, IDS, &rig.log, SVC, true);
    let launch = svc.session(&mut r, &rig);
    // A hold: the service's task waits, paused. Enqueued before the hold
    // is read (a held service has no channel: its hold fences it), host
    // work's scheduling held meanwhile so it stays queued.
    let held_task = task(IDS, &launch, "HELD_THROUGH_THE_RESTORE", HOUR);
    queued_before_the_hold(&rig, &mut svc, &mut r, &held_task);
    rig.append(SVC, ControlAction::Hold);
    rig.clock.add_mono(1_000);
    rig.announce();
    rig.serve_until("the hold read", |rig| rig.cursor() == Some(2));
    resume_host_work(&rig);
    wait_stored(&rig, &held_task["task_id"], "blocked", PAUSED);
    // A record more: the host's call for it in flight when the Station is
    // restored from a backup.
    rig.append("svc-other", ControlAction::Cover);
    rig.clock.add_mono(1_000);
    let call = {
        let mut station = rig.station();
        station.on_link(link);
        station.heads_now();
        station.hold_call(link)
    };
    let old = rig.station().feed_id().to_string();
    assert_eq!(sync_of(&call), rig.sync(2));
    {
        let mut station = rig.station();
        station.stale_feed(mode);
        station.reset();
        assert_ne!(station.feed_id(), old);
        // The snapshot: the service's cover and hold, signed anew.
        let actions: Vec<_> = station
            .records()
            .iter()
            .map(|(_, r)| r.action().name())
            .collect();
        assert_eq!(actions, ["cover", "hold", "cover"], "{mode:?}");
        station.answer_held(call).unwrap();
    }
    let expected = match mode {
        StaleFeed::Refuse => REFUSED,
        StaleFeed::ServeCurrent => OTHER_FEED,
    };
    rig.until_feed("the old call's answer", |f| f["closed"] == expected);
    rig.status_feeds(&format!("{GATE_CLOSED} ({expected})"));
    assert_eq!(rig.cursor(), Some(2), "{mode:?}: nothing of it applied");
    let call = match mode {
        StaleFeed::Refuse => {
            // The next heads (the new feed) within the backoff: nothing
            // asked.
            let sent = rig.station().sent().len();
            rig.clock.add_mono(1_000);
            rig.station().heads_now();
            rig.two_passes();
            rig.station().serve(link);
            assert_eq!(rig.station().sent().len(), sent, "{mode:?}");
            assert!(!rig.gate_open());
            // Past it: the new feed is read from 0; closed until it is.
            rig.clock.add_mono(30_000);
            let mut station = rig.station();
            station.heads_now();
            station.hold_call(link)
        }
        StaleFeed::ServeCurrent => {
            // The next heads announces the new feed: a reset, read from 0
            // at once once marked (a fault's pause holds paced calls only).
            rig.clock.add_mono(1_000);
            let mut station = rig.station();
            station.heads_now();
            station.hold_call(link)
        }
    };
    assert_eq!(sync_of(&call), rig.sync(0));
    rig.two_passes();
    // (A refusal's or a fault's reason stands until a page asked after it
    // reads.)
    assert_eq!(rig.feed()["closed"], expected, "{mode:?}");
    assert_eq!(rig.feed()["reset"]["durable"], true, "{mode:?}");
    assert!(!rig.gate_open());
    rig.status_feeds(&format!("{GATE_CLOSED} ({expected})"));
    rig.station().answer_held(call).unwrap();
    rig.serve_until("the snapshot read", |rig| rig.gate_open());
    let new = rig.station().feed_id().to_string();
    assert_eq!(
        rig.feed()["synced"],
        json!({"feed_id": new, "cursor": 3}),
        "{mode:?}"
    );
    assert!(rig.reset_marks().is_empty());
    // No stop lost: the hold carried over.
    rig.two_passes();
    wait_stored(&rig, &held_task["task_id"], "blocked", PAUSED);
    never_ran(&rig, &held_task["task_id"], "HELD_THROUGH_THE_RESTORE");
    // The new feed releases it.
    rig.append(SVC, ControlAction::Release);
    rig.clock.add_mono(1_000);
    rig.announce();
    rig.serve_until("the release read", |rig| rig.cursor() == Some(4));
    in_turn(&rig, &held_task["task_id"], "HELD_THROUGH_THE_RESTORE");
}

fn rolled_back_across_a_crash() {
    let mut rig = Rig::full(Via::Local);
    let feed;
    let t;
    {
        let link = rig.link();
        let mut r = Router::on(&rig.astation, link);
        rig.cover_and_open();
        let mut svc = Dev::new(&mut r, IDS, &rig.log, SVC, true);
        let launch = svc.session(&mut r, &rig);
        rig.append(SVC, ControlAction::Hold);
        rig.append(SVC, ControlAction::Release);
        rig.clock.add_mono(1_000);
        rig.announce();
        rig.serve_until("the feed read to 3", |rig| {
            rig.cursor() == Some(3) && rig.gate_open()
        });
        // The hold fenced the service's channel though the release came in
        // the same read (host-work-v1 §11.1): it is admitted afresh.
        let mut svc = Dev::new(&mut r, IDS, &rig.log, SVC, true);
        feed = rig.station().feed_id().to_string();
        // Rolled back to 1 under the same feed_id: marked, then read from 0.
        rig.station().truncate(1);
        let call = {
            let mut station = rig.station();
            station.heads_now();
            station.hold_call(link)
        };
        assert_eq!(sync_of(&call), rig.sync(0));
        assert_eq!(rig.reset_marks(), [(NO_RELAY.to_string(), String::new())]);
        t = task(IDS, &launch, "AFTER_THE_ROLLBACK", HOUR);
        enqueue(&mut svc, &mut r, &t);
        wait_stored(&rig, &t["task_id"], "blocked", GATE_CLOSED);
        // Killed with its read from 0 unanswered.
        drop(call);
    }
    rig.kill();
    assert_eq!(rig.reset_marks(), [(NO_RELAY.to_string(), String::new())]);
    // The feed regrows past the old cursor (3), a revoke at 2.
    rig.append(
        SVC,
        ControlAction::Revoke {
            interrupt_running: false,
        },
    );
    rig.append("svc-other", ControlAction::Cover);
    rig.append("svc-third", ControlAction::Cover);
    assert_eq!(rig.station().feed_id(), feed);
    rig.start_again();
    let link = rig.link();
    // The restarted host reads it from 0: the mark it found.
    let call = {
        let mut station = rig.station();
        station.on_link(link);
        station.heads_now();
        station.hold_call(link)
    };
    assert_eq!(sync_of(&call), rig.sync(0));
    rig.two_passes();
    assert!(!rig.gate_open());
    assert_eq!(rig.feed()["closed"], RESET, "{}", rig.feed());
    rig.status_feeds(&format!("{GATE_CLOSED} ({RESET})"));
    wait_stored(&rig, &t["task_id"], "blocked", GATE_CLOSED);
    rig.station().answer_held(call).unwrap();
    wait_stored(&rig, &t["task_id"], "cancelled", REVOKED);
    rig.open_gate();
    assert_eq!(rig.cursor(), Some(4));
    assert!(rig.reset_marks().is_empty());
    never_ran(&rig, &t["task_id"], "AFTER_THE_ROLLBACK");
    assert!(
        rig.syncs().iter().skip(3).all(|s| s.after != 3),
        "never read after the old cursor: {:?}",
        rig.syncs()
    );
}

/// Task 32 review I1 (ruling T32b), whole runtime: a stored control part
/// that doesn't read fails the feeds' load at the next start. The service
/// is then `busy` (never v1: its revocation, hold and coverage can't be
/// checked): since ruling T35c its `hello` already (`revocations not yet
/// checked`), so no request of it reaches host work (whose own `busy`, with
/// nothing stored, is the bridge's tests'); `atem status` names the way
/// out. The row repaired and the runtime started again, the same service
/// is what its control state says: covered, so delegated.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_damaged_control_part_keeps_a_services_requests_busy_until_repaired() {
    let mut rig = Rig::full(Via::Local);
    let principal = format!("service:{SVC}");
    let launch = {
        let mut r = Router::on(&rig.astation, rig.link());
        rig.cover_and_open();
        let mut svc = Dev::new(&mut r, IDS, &rig.log, SVC, true);
        svc.session(&mut r, &rig)
    };
    let part = rig.part(&principal).expect("the cover's part");
    rig.kill();
    rig.set_part(&principal, r#"{"damaged":"#);
    rig.start_again();
    {
        let mut r = Router::on(&rig.astation, rig.link());
        within("the load's refusal", || {
            rig.runtime_log()
                .contains("the stored control state doesn't read")
        });
        rig.announce();
        assert_eq!(
            refused_hello(&mut r, IDS, &rig.log, SVC, true),
            (
                "busy".to_string(),
                Some("revocations not yet checked".to_string())
            )
        );
        let line = rig.status_feeds(DAMAGED);
        assert!(
            line.contains("host-work.sqlite from a backup, or pair this host again"),
            "{line}"
        );
    }
    rig.kill();
    rig.set_part(&principal, &part);
    rig.start_again();
    let mut r = Router::on(&rig.astation, rig.link());
    rig.open_gate();
    let mut svc = Dev::new(&mut r, IDS, &rig.log, SVC, true);
    let t = task(IDS, &launch, "AFTER_THE_REPAIR", HOUR);
    enqueue(&mut svc, &mut r, &t);
    let admitted = admission(&rig, &t["task_id"]);
    assert_eq!(admitted["principal"], principal, "{admitted}");
    assert_eq!(admitted["feed"]["origin"], NO_RELAY, "{admitted}");
    in_turn(&rig, &t["task_id"], "AFTER_THE_REPAIR");
}

/// Task 33 review I1, whole runtime (the gate never opens on an unread
/// page): the link drops while hosting runs (and stays down a while:
/// Astation refuses the next authentication), hosting pauses (a
/// `runtime.toml` that doesn't load), the link comes back, and the Station
/// has rolled its feed back under the same `feed_id`. The sync runs in the
/// pause: the feed is read again from 0, and the gate opens only once that
/// read lowered the cursor (never at the old cursor 3).
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_reset_read_in_a_pause_after_the_link_dropped_lowers_the_cursor_first() {
    let rig = Rig::full(Via::Local);
    rig.cover_and_open();
    rig.append("svc-other", ControlAction::Cover);
    rig.append("svc-third", ControlAction::Cover);
    rig.clock.add_mono(1_000);
    rig.announce();
    rig.serve_until("the feed read to 3", |rig| {
        rig.cursor() == Some(3) && rig.gate_open()
    });
    // The link drops, hosting on, and stays down.
    *rig.astation.auth.lock().unwrap() = AuthReply::Deny("not now".into());
    let dropped = rig.link();
    rig.astation.close(dropped);
    rig.until_station("the link down", |s| s["link"].is_null());
    rig.two_passes();
    // Hosting pauses.
    replace(
        &rig.sandbox.config().join("runtime.toml"),
        "version = 2\nenabled = maybe\n",
    );
    within("the pause", || {
        rig.runtime_log()
            .contains("agent hosting is off until it is fixed")
    });
    // The link comes back (Astation's next authentication: 30 s on).
    *rig.astation.auth.lock().unwrap() = AuthReply::Authenticated;
    let link = rig.next_link(dropped);
    rig.link.set(link);
    rig.until_station("the link back", |s| !s["link"].is_null());
    // The Station rolled its feed back to 1 under the same feed_id.
    rig.station().truncate(1);
    rig.clock.add_mono(1_000);
    let call = {
        let mut station = rig.station();
        station.on_link(link);
        station.heads_now();
        station.hold_call(link)
    };
    assert_eq!(sync_of(&call), rig.sync(0));
    rig.two_passes();
    assert!(!rig.gate_open());
    assert_eq!(rig.cursor(), Some(3));
    rig.station().answer_held(call).unwrap();
    // Whenever the gate is open, the cursor is the rolled-back head.
    within("the gate open at the read from 0", || {
        let station = rig.dump()["station"].clone();
        let open = station["feed"]["open"] == true && station["list_part"] == true;
        if open {
            assert_eq!(station["feed"]["synced"]["cursor"], 1, "{station}");
        }
        open
    });
    assert!(rig.reset_marks().is_empty());
    // Hosting stayed paused throughout.
    assert!(
        !rig.runtime_log().contains("runtime.toml is valid again"),
        "{}",
        rig.runtime_log()
    );
}

/// Ruling C1b-a (wire rule 11; Astation's "same-cursor retries" and
/// "reordered old replies"): a `control_sync` unanswered for 35 seconds is
/// retired, the Station-fault alert goes, `atem status` says so, and the
/// host asks again at once at the same cursor with a fresh `request_id`;
/// so again 35 seconds later. The Station's late answers to the retired
/// calls, the newer first, are drained: nothing of them applies and the
/// gate stays closed. The live call's page applies and the gate opens.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn same_cursor_retries_apply_only_the_live_ids_page() {
    let rig = Rig::full(Via::Local);
    let link = rig.link();
    rig.cover_and_open();
    let principal = format!("service:{SVC}");
    let covered = rig.part(&principal).unwrap();
    rig.append(SVC, ControlAction::Hold);
    rig.clock.add_mono(1_000);
    let a = {
        let mut station = rig.station();
        station.heads_now();
        station.hold_call(link)
    };
    assert_eq!(sync_of(&a), rig.sync(1));
    // Unanswered for 35 s: retired; asked again at once, a fresh id.
    rig.clock.add_mono(SYNC_DEADLINE + 1_000);
    let b = rig.station().hold_call(link);
    assert_eq!(sync_of(&b), rig.sync(1));
    assert_ne!(request_id(&a), request_id(&b));
    rig.until_feed("the timeout", |f| f["timeouts"] == 1);
    assert_eq!(rig.feed()["closed"], UNANSWERED);
    rig.status_feeds(&format!("{GATE_CLOSED} ({UNANSWERED})"));
    within("the alert", || {
        rig.runtime_log().contains(&format!(
            "a control_sync to {NO_RELAY} went unanswered for 35 s"
        ))
    });
    // B unanswered too (the Station's heads keep coming): C.
    rig.clock.add_mono(1_000);
    rig.station().heads_now();
    rig.clock.add_mono(SYNC_DEADLINE);
    let c = rig.station().hold_call(link);
    assert_eq!(sync_of(&c), rig.sync(1));
    assert_ne!(request_id(&c), request_id(&b));
    // The late answers, reordered: B's, then A's. Drained.
    rig.station().answer_held(b).unwrap();
    rig.station().answer_held(a).unwrap();
    rig.until_feed("both drained", |f| f["drained"] == 2);
    rig.two_passes();
    assert_eq!(
        rig.part(&principal),
        Some(covered.clone()),
        "nothing applied"
    );
    assert_eq!(rig.cursor(), Some(1));
    assert_eq!(rig.feed()["faults"], 0);
    assert!(!rig.gate_open());
    // The live call's page: applied, the gate opens.
    rig.station().answer_held(c).unwrap();
    rig.until_feed("the live page", |f| f["synced"]["cursor"] == 2);
    assert_ne!(rig.part(&principal), Some(covered), "the hold applied");
    rig.serve_until("open again", |rig| rig.gate_open());
    assert_eq!(rig.feed()["drained"], 2);
}

/// Ruling C1b-a, probes F and G at binary level (Astation's "same-socket
/// re-authentication"): Astation re-authenticates the host's link (a new
/// link generation on the same socket) while a `control_sync` is in
/// flight. The call is retired; the new generation asks at its `heads`
/// with a fresh id; the old call's page, arriving after, is drained. Pages
/// of at most 64 records never carry the host past a revoke (F), and a
/// rollback found on the new generation is read from 0 at once, the old
/// continuation's page (from the regrown feed) never taken for it (G). The
/// revokes apply; the service's queued task is cancelled, never run.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_reauthentication_mid_read_never_reads_past_a_revoke() {
    // F: 64-record pages, the revoke on the third.
    {
        let rig = Rig::full(Via::Local);
        let link = rig.link();
        let mut r = Router::on(&rig.astation, link);
        rig.cover_and_open();
        let mut svc = Dev::new(&mut r, IDS, &rig.log, SVC, true);
        let launch = svc.session(&mut r, &rig);
        for n in 0..128 {
            rig.append(&format!("svc-filler-{n}"), ControlAction::Cover);
        }
        rig.append(
            SVC,
            ControlAction::Revoke {
                interrupt_running: false,
            },
        );
        rig.append("svc-last", ControlAction::Cover);
        rig.clock.add_mono(1_000);
        let first = {
            let mut station = rig.station();
            station.heads_now();
            station.hold_call(link)
        };
        assert_eq!(sync_of(&first), rig.sync(1));
        rig.station().answer_held(first).unwrap();
        let old = rig.station().hold_call(link);
        assert_eq!(sync_of(&old), rig.sync(65));
        let t = task(IDS, &launch, "PAST_THE_REVOKE", HOUR);
        enqueue(&mut svc, &mut r, &t);
        wait_stored(&rig, &t["task_id"], "blocked", GATE_CLOSED);
        // Re-authenticated mid-read: the new generation asks afresh.
        reauthenticate(&rig, 0xd);
        assert_eq!(rig.feed()["in_flight"], Value::Null, "retired");
        rig.clock.add_mono(1_000);
        let new = {
            let mut station = rig.station();
            station.heads_now();
            station.hold_call(link)
        };
        assert_eq!(sync_of(&new), rig.sync(65));
        assert_ne!(request_id(&new), request_id(&old));
        // The old call's page: drained.
        rig.station().answer_held(old).unwrap();
        rig.until_feed("the old page drained", |f| f["drained"] == 1);
        assert_eq!(rig.cursor(), Some(65));
        assert!(!rig.gate_open());
        // The new call's page, then the rest.
        rig.station().answer_held(new).unwrap();
        rig.serve_until("read to the head", |rig| {
            rig.cursor() == Some(131) && rig.gate_open()
        });
        wait_stored(&rig, &t["task_id"], "cancelled", REVOKED);
        let afters: Vec<_> = rig.syncs().iter().map(|s| s.after).collect();
        assert_eq!(afters, [0, 1, 65, 65, 129], "{afters:?}");
        assert_eq!(rig.feed()["faults"], 0);
        never_ran(&rig, &t["task_id"], "PAST_THE_REVOKE");
    }
    // G: a rollback found on the new generation; the old continuation's
    // page from the regrown feed.
    {
        let rig = Rig::full(Via::Local);
        let link = rig.link();
        let mut r = Router::on(&rig.astation, link);
        rig.cover_and_open();
        let mut svc = Dev::new(&mut r, IDS, &rig.log, SVC, true);
        let launch = svc.session(&mut r, &rig);
        rig.append("svc-other", ControlAction::Cover);
        rig.append("svc-third", ControlAction::Cover);
        rig.clock.add_mono(1_000);
        rig.announce();
        rig.serve_until("the feed read to 3", |rig| rig.cursor() == Some(3));
        rig.append("svc-fourth", ControlAction::Cover);
        rig.append("svc-fifth", ControlAction::Cover);
        rig.clock.add_mono(1_000);
        let old = {
            let mut station = rig.station();
            station.heads_now();
            station.hold_call(link)
        };
        assert_eq!(sync_of(&old), rig.sync(3));
        let t = task(IDS, &launch, "PAST_THE_ROLLBACK", HOUR);
        enqueue(&mut svc, &mut r, &t);
        wait_stored(&rig, &t["task_id"], "blocked", GATE_CLOSED);
        // The Station rolls back to 1; re-authenticated (a new link
        // generation for the Station link; the service's channel, its
        // host identity unchanged, is kept: session-v1 R9.7a lifecycle
        // 6); the rollback found and read from 0 at once.
        rig.station().truncate(1);
        reauthenticate(&rig, 0xe);
        rig.clock.add_mono(1_000);
        let new = {
            let mut station = rig.station();
            station.heads_now();
            station.hold_call(link)
        };
        assert_eq!(sync_of(&new), rig.sync(0), "the read from 0");
        assert_eq!(rig.reset_marks(), [(NO_RELAY.to_string(), String::new())]);
        rig.until_feed("the reset", |f| f["closed"] == RESET);
        // Regrown with other records, a revoke at 2; then the old call's
        // page: drained.
        rig.append(
            SVC,
            ControlAction::Revoke {
                interrupt_running: false,
            },
        );
        rig.append("svc-new-3", ControlAction::Cover);
        rig.append("svc-new-4", ControlAction::Cover);
        rig.append("svc-new-5", ControlAction::Cover);
        rig.station().answer_held(old).unwrap();
        rig.until_feed("the old page drained", |f| f["drained"] == 1);
        assert_eq!(rig.cursor(), Some(3));
        assert_eq!(rig.reset_marks(), [(NO_RELAY.to_string(), String::new())]);
        // The read from 0.
        rig.station().answer_held(new).unwrap();
        rig.serve_until("read from 0", |rig| {
            rig.reset_marks().is_empty() && rig.gate_open()
        });
        wait_stored(&rig, &t["task_id"], "cancelled", REVOKED);
        let afters: Vec<_> = rig.syncs().iter().map(|s| s.after).collect();
        assert_eq!(afters, [0, 1, 3, 0], "{afters:?}");
        assert_eq!(rig.cursor(), Some(5));
        never_ran(&rig, &t["task_id"], "PAST_THE_ROLLBACK");
    }
}

/// Ruling C1b-a (Astation's "routed upgrade"): a routed host (no Astation
/// in the room) has a `control_sync` in flight when Astation authenticates
/// its routed link: a new link generation on the same socket. The call is
/// retired, and its page, arriving after, is drained; the new generation
/// asks again at its `heads` with a fresh id, and its gate opens only once
/// that page is read.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_routed_upgrade_retires_the_call_and_asks_afresh() {
    let rig = Rig::full(Via::Routed);
    let link = rig.link();
    rig.cover_and_open();
    assert_eq!(rig.dump()["station"]["link"]["kind"], "routed");
    let principal = format!("service:{SVC}");
    let covered = rig.part(&principal).unwrap();
    rig.append(SVC, ControlAction::Hold);
    rig.clock.add_mono(1_000);
    let old = {
        let mut station = rig.station();
        station.heads_now();
        station.hold_call(link)
    };
    assert_eq!(sync_of(&old), rig.sync(1));
    // Astation authenticates the routed link.
    reauthenticate(&rig, 0xa);
    let station = rig.until_station("the upgrade", |s| s["link"]["kind"] == "relay");
    assert_eq!(station["feed"]["in_flight"], Value::Null, "retired");
    rig.clock.add_mono(1_000);
    let new = {
        let mut station = rig.station();
        station.heads_now();
        station.hold_call(link)
    };
    assert_eq!(sync_of(&new), rig.sync(1));
    assert_ne!(request_id(&new), request_id(&old));
    // The old call's page: drained.
    rig.station().answer_held(old).unwrap();
    rig.until_feed("the old page drained", |f| f["drained"] == 1);
    assert_eq!(rig.part(&principal), Some(covered.clone()));
    assert!(!rig.gate_open());
    // The new call's page: read; open.
    rig.station().answer_held(new).unwrap();
    rig.serve_until("open", |rig| rig.cursor() == Some(2) && rig.gate_open());
    assert_ne!(rig.part(&principal), Some(covered));
    assert_eq!(rig.dump()["station"]["link"]["kind"], "relay");
}

/// Ruling C1b-a (Astation's "a reset between call and result"): the Station
/// rolls its feed back under the same id while the host's continuation is
/// in flight, and answers it: its `head` below the echoed `after`, with no
/// record. A reset: the host writes its durable mark, never moves the
/// cursor on that page, and reads the feed from 0 at once (the gate closed
/// until done: the read reaches the head the next `heads` announces).
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_reset_between_call_and_result_is_read_from_0() {
    let rig = Rig::full(Via::Local);
    let link = rig.link();
    rig.cover_and_open();
    rig.append("svc-other", ControlAction::Cover);
    rig.append("svc-third", ControlAction::Cover);
    rig.clock.add_mono(1_000);
    rig.announce();
    rig.serve_until("the feed read to 3", |rig| {
        rig.cursor() == Some(3) && rig.gate_open()
    });
    rig.append("svc-fourth", ControlAction::Cover);
    rig.clock.add_mono(1_000);
    let call = {
        let mut station = rig.station();
        station.heads_now();
        station.hold_call(link)
    };
    assert_eq!(sync_of(&call), rig.sync(3));
    // Rolled back to 1 (no heads), then the call answered: head 1, after 3.
    rig.station().truncate(1);
    let from_0 = {
        let mut station = rig.station();
        station.answer_held(call).unwrap();
        station.hold_call(link)
    };
    assert_eq!(sync_of(&from_0), rig.sync(0), "the read from 0, at once");
    assert_eq!(rig.reset_marks(), [(NO_RELAY.to_string(), String::new())]);
    assert_eq!(rig.cursor(), Some(3), "never moved on that page");
    rig.until_feed("the reset", |f| f["closed"] == RESET);
    assert!(!rig.gate_open());
    // The read from 0, read up to the head announced next.
    rig.station().answer_held(from_0).unwrap();
    rig.serve_until("the read from 0", |rig| rig.cursor() == Some(1));
    rig.clock.add_mono(30_000);
    rig.open_gate();
    assert_eq!(rig.cursor(), Some(1));
    assert!(rig.reset_marks().is_empty());
}

/// Ruling C1b-a (Astation's "mismatched echoes"): a page carrying the live
/// call's id that doesn't answer it (another `after`, feed or origin) is a
/// Station fault: nothing of it applies (the revoke it carries included),
/// the gate stays closed with the fault's alert, and `atem status` says
/// which echo. The call is retired: the Station's own page for it,
/// arriving after, is drained; past the 30-second pause the call goes
/// again with a fresh id. A page with an id the host never sent is
/// unsolicited, a fault too, and the live call stays live: its page
/// applies (the revoke: the queued task is cancelled), and a page asked
/// after the fault opens the gate.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn mismatched_echoes_and_unsolicited_pages_apply_nothing() {
    let rig = Rig::full(Via::Local);
    let link = rig.link();
    let mut r = Router::on(&rig.astation, link);
    rig.cover_and_open();
    let mut svc = Dev::new(&mut r, IDS, &rig.log, SVC, true);
    let launch = svc.session(&mut r, &rig);
    let principal = format!("service:{SVC}");
    let covered = rig.part(&principal).unwrap();
    // A turn of the service's runs: what the revoke's interrupt would stop
    // (c1b review: no page that doesn't answer interrupts it).
    let running = task(IDS, &launch, "RUNNING_PAST_A_MISMATCH", HOUR);
    enqueue(&mut svc, &mut r, &running);
    in_turn(&rig, &running["task_id"], "RUNNING_PAST_A_MISMATCH");
    let nothing_interrupted = |rig: &Rig, what: &str| {
        assert!(all_intents(rig).is_empty(), "{what}: no intent");
        assert_eq!(escs(rig), 0, "{what}: no interrupt");
        assert_eq!(
            stored(rig, &running["task_id"])["state"],
            "submitted",
            "{what}"
        );
    };
    rig.append(
        SVC,
        ControlAction::Revoke {
            interrupt_running: true,
        },
    );
    // The Station's page for the held call, as the builder writes it, then
    // `edit`ed.
    let page_for = |held: &Held, edit: &dyn Fn(&mut ControlSyncResult)| {
        let ToStation::ControlSync(call) = held.call().unwrap() else {
            panic!("a control_sync");
        };
        let station = rig.station();
        let records: Vec<FeedEntry> = station
            .records()
            .into_iter()
            .filter(|(seq, _)| *seq > call.after)
            .map(|(seq, record)| FeedEntry::new(seq, record))
            .collect();
        let mut page = ControlSyncResult {
            request_id: call.request_id,
            origin: rig.origin(),
            feed_id: station.feed_id().to_string(),
            after: call.after,
            head: 2,
            station_time: r9log::host_now().wall_ms,
            records,
        };
        edit(&mut page);
        page.to_json().unwrap().to_string()
    };
    let t = task(IDS, &launch, "BEHIND_A_MISMATCH", HOUR);
    let cases = [
        ("after", OTHER_AFTER),
        ("feed", OTHER_FEED),
        ("origin", OTHER_ORIGIN),
    ];
    for (n, (what, text)) in cases.into_iter().enumerate() {
        let edit = |p: &mut ControlSyncResult| match what {
            "after" => p.after = 0,
            "feed" => p.feed_id = uuid(),
            _ => p.origin = "https://station-other.test".into(),
        };
        let n = n as u64 + 1;
        rig.clock.add_mono(if n == 1 { 1_000 } else { 30_000 });
        let held = {
            let mut station = rig.station();
            station.heads_now();
            station.hold_call(link)
        };
        assert_eq!(sync_of(&held), rig.sync(1), "{what}");
        rig.astation.send(link, page_for(&held, &edit));
        rig.until_feed(&format!("the {what} fault"), |f| f["faults"] == n);
        let feed = rig.feed();
        assert_eq!(feed["closed"], text, "{what}");
        assert_eq!(feed["in_flight"], Value::Null, "{what}: retired");
        assert_eq!(rig.cursor(), Some(1), "{what}");
        assert_eq!(rig.part(&principal), Some(covered.clone()), "{what}");
        assert!(!rig.gate_open());
        rig.status_feeds(&format!("{GATE_CLOSED} ({text})"));
        if n == 1 {
            enqueue(&mut svc, &mut r, &t);
            wait_stored(&rig, &t["task_id"], "blocked", GATE_CLOSED);
            within("the fault alert", || {
                rig.runtime_log().contains(OTHER_AFTER)
            });
        }
        nothing_interrupted(&rig, what);
        // The Station's own page for it, late: drained.
        rig.station().answer_held(held).unwrap();
        rig.until_feed(&format!("{what}: drained"), |f| f["drained"] == n);
        assert_eq!(rig.part(&principal), Some(covered.clone()), "{what}");
        rig.two_passes();
        nothing_interrupted(&rig, &format!("{what}: drained"));
    }
    // An id never sent: unsolicited; the live call kept.
    rig.clock.add_mono(30_000);
    let held = {
        let mut station = rig.station();
        station.heads_now();
        station.hold_call(link)
    };
    rig.astation
        .send(link, page_for(&held, &|p| p.request_id = uuid()));
    rig.until_feed("the unsolicited page", |f| f["unsolicited"] == 1);
    assert_eq!(rig.feed()["closed"], UNSOLICITED);
    assert_eq!(rig.feed()["in_flight"]["after"], 1, "the live call kept");
    assert_eq!(rig.part(&principal), Some(covered));
    rig.status_feeds(&format!("{GATE_CLOSED} ({UNSOLICITED})"));
    rig.two_passes();
    nothing_interrupted(&rig, "unsolicited");
    // Its own page: the revoke applies, with its interrupt; a page asked
    // after the fault opens the gate.
    rig.station().answer_held(held).unwrap();
    wait_stored(&rig, &t["task_id"], "cancelled", REVOKED);
    within("the revoke's interrupt", || escs(&rig) == 1);
    let stored_intents = intents(&rig, &running["task_id"]);
    assert_eq!(stored_intents.len(), 1, "{stored_intents:?}");
    rig.serve_until("open again", |rig| rig.gate_open());
    assert_eq!(rig.cursor(), Some(2));
    never_ran(&rig, &t["task_id"], "BEHIND_A_MISMATCH");
}

/// Wire rule 11, ruling C1b-a: a page holding a record at or below its own
/// `after` doesn't read: the reader refuses it (`malformed`), a Station
/// fault. Nothing of it applies (the revoke it carries included), the
/// cursor stays, the gate stays closed with the fault's alert, and `atem
/// status` says why. Its id can't be read, so it is taken as the live
/// call's answer: that call is retired, and the Station's own page for it,
/// arriving after, is drained. Past the 30-second pause the call goes
/// again with a fresh id, and its page applies the revoke.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_page_that_doesnt_read_applies_nothing_and_retires_the_call() {
    let rig = Rig::full(Via::Local);
    let link = rig.link();
    let mut r = Router::on(&rig.astation, link);
    rig.cover_and_open();
    let mut svc = Dev::new(&mut r, IDS, &rig.log, SVC, true);
    let launch = svc.session(&mut r, &rig);
    let principal = format!("service:{SVC}");
    let covered = rig.part(&principal).unwrap();
    rig.append(
        SVC,
        ControlAction::Revoke {
            interrupt_running: false,
        },
    );
    rig.clock.add_mono(1_000);
    let call = {
        let mut station = rig.station();
        station.heads_now();
        station.hold_call(link)
    };
    assert_eq!(sync_of(&call), rig.sync(1));
    // Its id and `after`, records 1 and 2 (1 at its `after`): written by
    // hand, the builder refuses it.
    let page = {
        let station = rig.station();
        let records: Vec<Value> = station
            .records()
            .into_iter()
            .map(|(seq, record)| json!({"feed_seq": seq, "record": FeedEntry::new(seq, record).raw()}))
            .collect();
        json!({"type": "relay", "op": "control_sync_result", "request_id": request_id(&call),
            "origin": rig.origin(), "feed_id": station.feed_id(), "after": 1, "head": 2,
            "station_time": r9log::host_now().wall_ms, "records": records})
        .to_string()
    };
    assert_eq!(
        ControlSyncResult::decode(page.as_bytes()),
        Err(RelayError::Malformed("feed_seq"))
    );
    rig.astation.send(link, page);
    rig.until_feed("the fault", |f| f["faults"] == 1);
    assert_eq!(rig.feed()["closed"], MALFORMED);
    assert_eq!(rig.feed()["in_flight"], Value::Null, "retired");
    assert_eq!(rig.cursor(), Some(1));
    assert_eq!(rig.part(&principal), Some(covered.clone()));
    assert!(!rig.gate_open());
    rig.status_feeds(&format!("{GATE_CLOSED} ({MALFORMED})"));
    within("the fault alert", || rig.runtime_log().contains(MALFORMED));
    let t = task(IDS, &launch, "BEHIND_A_FAULT", HOUR);
    enqueue(&mut svc, &mut r, &t);
    wait_stored(&rig, &t["task_id"], "blocked", GATE_CLOSED);
    // The Station's own page for it: drained.
    rig.station().answer_held(call).unwrap();
    rig.until_feed("drained", |f| f["drained"] == 1);
    assert_eq!(rig.part(&principal), Some(covered));
    // Past the pause: asked again, the revoke applies.
    rig.clock.add_mono(30_000);
    rig.announce();
    rig.serve_until("the revoke read", |rig| rig.cursor() == Some(2));
    wait_stored(&rig, &t["task_id"], "cancelled", REVOKED);
    assert_eq!(rig.syncs().last(), Some(&rig.sync(1)));
    never_ran(&rig, &t["task_id"], "BEHIND_A_FAULT");
}

/// Ruling C1b-a (Astation's "late refusal"): a refusal names a call kind,
/// never a request, so a `control_sync_refused` the Station meant for a
/// retired call retires the live one. That costs liveness only: the live
/// call's page, arriving after, is drained, nothing applies, and the gate
/// stays closed (`atem status` says the Station refused) until a call
/// asked past the backoff, with a fresh id, is read.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_late_refusal_retires_the_live_call_and_costs_liveness_only() {
    let rig = Rig::full(Via::Local);
    let link = rig.link();
    rig.cover_and_open();
    let principal = format!("service:{SVC}");
    let covered = rig.part(&principal).unwrap();
    rig.append(SVC, ControlAction::Hold);
    rig.clock.add_mono(1_000);
    let a = {
        let mut station = rig.station();
        station.heads_now();
        station.hold_call(link)
    };
    // A unanswered for 35 s: B asked.
    rig.clock.add_mono(SYNC_DEADLINE + 1_000);
    let b = rig.station().hold_call(link);
    assert_eq!(sync_of(&b), rig.sync(1));
    assert_ne!(request_id(&a), request_id(&b));
    // A's refusal, late: it retires B.
    rig.astation.send(
        link,
        CallRefused {
            call: RefusedCall::ControlSync,
            code: RefusalCode::Forbidden,
        }
        .to_json()
        .unwrap()
        .to_string(),
    );
    rig.until_station("the refusal", |s| s["refusals"]["control_sync"] == 1);
    assert_eq!(rig.feed()["in_flight"], Value::Null);
    // B's page: drained.
    rig.station().answer_held(b).unwrap();
    rig.until_feed("B's page drained", |f| f["drained"] == 1);
    assert_eq!(rig.part(&principal), Some(covered.clone()));
    assert_eq!(rig.feed()["closed"], REFUSED);
    assert!(!rig.gate_open());
    rig.status_feeds(&format!("{GATE_CLOSED} ({REFUSED})"));
    drop(a);
    // Past the backoff: a fresh call, read; open.
    rig.clock.add_mono(30_000);
    rig.announce();
    rig.serve_until("open again", |rig| rig.gate_open());
    assert_ne!(rig.part(&principal), Some(covered), "the hold applied");
    assert_eq!(rig.syncs().last(), Some(&rig.sync(1)));
}

// ── VII.A against the fake Station (Task 37) ──

/// The id of the record at `seq` of the fake Station's served feed.
fn record_id_at(rig: &Rig, seq: u64) -> String {
    let station = rig.station();
    let records = station.records();
    let (_, record) = records
        .iter()
        .find(|(at, _)| *at == seq)
        .unwrap_or_else(|| panic!("no record at {seq}"));
    record.record_id().to_owned()
}

/// A record of the Station's about `service`, stored at the feed's next
/// position (announced only when the test says): its position and id.
fn append_id(rig: &Rig, service: &str, action: ControlAction) -> (u64, String) {
    let at = rig.append(service, action);
    (at, record_id_at(rig, at))
}

/// What the Station's reference ledger counted of the host's results:
/// (principal, effect, record id), in order, each for the host.
fn counted(rig: &Rig) -> Vec<(String, String, String)> {
    rig.station().acks().to_json()["done"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| {
            assert_eq!(d["host"], HOST, "{d}");
            let text = |k: &str| d[k].as_str().unwrap().to_string();
            (text("principal"), text("effect"), text("record_id"))
        })
        .collect()
}

/// The effects and results of `record_id` in `ack`, as wire codes.
fn result_in(ack: &ControlAck, record_id: &str) -> Option<Vec<(String, String)>> {
    ack.results.iter().find_map(|r| match r {
        AckResult::Record {
            record_id: id,
            effects,
        } if id == record_id => Some(
            effects
                .iter()
                .map(|e| (e.effect.code().to_string(), e.result.code().to_string()))
                .collect(),
        ),
        _ => None,
    })
}

/// How many of the host's acks the Station read so far carry a result for
/// `record_id`.
fn acks_naming(rig: &Rig, record_id: &str) -> usize {
    rig.station()
        .acks_sent()
        .iter()
        .filter(|ack| result_in(ack, record_id).is_some())
        .count()
}

/// The host's next ack on `link` carrying a result for `record_id`, held
/// uncounted (the acks before it counted, every call answered): the held
/// ack and what it says.
fn hold_ack_of(rig: &Rig, link: u64, record_id: &str) -> (Held, ControlAck) {
    loop {
        let held = rig.station().hold_ack(link);
        let Ok(ToStation::ControlAck(ack)) = held.call() else {
            panic!("not an ack");
        };
        if result_in(&ack, record_id).is_some() {
            return (held, ack);
        }
        rig.station().answer_held(held).unwrap();
    }
}

/// The host's own Station's feed cursor as stored (`control_feeds`), none
/// before the feed was read.
fn stored_cursor(rig: &Rig) -> Option<u64> {
    rig.db()
        .query_row(
            "SELECT cursor FROM control_feeds WHERE origin=?1",
            [rig.origin()],
            |r| r.get::<_, i64>(0),
        )
        .ok()
        .map(|c| c as u64)
}

/// The host's book row for `record_id` (`control_acks`): its effects and
/// whether a send of it is marked; none without one.
fn ack_row(rig: &Rig, record_id: &str) -> Option<(String, bool)> {
    rig.db()
        .query_row(
            "SELECT effects, sent_gen IS NOT NULL FROM control_acks WHERE key=?1",
            [record_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .ok()
}

/// The tasks the host's store holds (their ids).
fn task_ids(rig: &Rig) -> Vec<String> {
    let db = rig.db();
    let mut q = db.prepare("SELECT id FROM work ORDER BY rowid").unwrap();
    q.query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// Host-work's scheduling held (`hold_host_work`), then `svc` enqueues `t`:
/// it stays `queued` until [`resume_host_work`], so a hold read meanwhile
/// finds it unstarted (a held service can't enqueue after its hold: the
/// hold fences its channel, host-work-v1 §11.1).
fn queued_before_the_hold(rig: &Rig, svc: &mut Dev, r: &mut Router, t: &Value) {
    rig.fault("hold_host_work");
    rig.two_passes();
    assert_eq!(enqueue(svc, r, t)["state"], "queued");
}

/// Host-work's scheduling goes on (`hold_host_work` removed).
fn resume_host_work(rig: &Rig) {
    std::fs::remove_file(rig.faults().join("hold_host_work")).unwrap();
}

/// VII.A test 3, its first half (design I.3.3 "Revocation", I.5.5 steps 1
/// and 2; host-work-v1 §11.1, "The effects on tasks, as built in step 4"):
/// the Station revokes the covered service without `interrupt_running`
/// while its task's turn runs, a second of its tasks and the phone's task
/// queued behind it. The service's queued task is cancelled (`sender
/// revoked`), never run; its running turn is left alone (no intent, no
/// Esc) and finishes. That task then completes at its turn's end with its
/// answer (designs/task-results.md §1.4: a revoke leaves a started turn
/// alone, and its end completes the task), and its deadline passing later
/// changes nothing. The phone's task, another sender's, runs
/// once the turn ends. The revoke's result reaches the Station only once
/// the service is fenced (Task 36 review note 3, as its re-review worded
/// it: on the wire the `control_ack` may precede the channel's `close`
/// within one pass, but nothing of the service's is admitted once the ack
/// went): a task it sends when the Station holds the ack is never stored,
/// its channel closes after `unauthorized`, `revoked`, and its next
/// `hello` is refused so. The ledger counts the revocation once,
/// `applied`.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn revoke_without_interrupt_lets_the_running_turn_finish() {
    let rig = Rig::full(Via::Local);
    rig.prove_local();
    let link = rig.link();
    let mut r = Router::on(&rig.astation, link);
    rig.cover_and_open();
    let mut svc = Dev::new(&mut r, IDS, &rig.log, SVC, true);
    let launch = svc.session(&mut r, &rig);
    let mut phone = Dev::new(&mut r, IDS, &rig.log, PHONE, false);
    let running = task(IDS, &launch, "REVOKED_TURN_RUNS", HOUR);
    let queued = task(IDS, &launch, "REVOKED_QUEUED", HOUR);
    let other = task(IDS, &launch, "ANOTHER_SENDERS", HOUR);
    enqueue(&mut svc, &mut r, &running);
    enqueue(&mut svc, &mut r, &queued);
    enqueue(&mut phone, &mut r, &other);
    in_turn(&rig, &running["task_id"], "REVOKED_TURN_RUNS");
    for t in [&queued, &other] {
        wait_stored(&rig, &t["task_id"], "blocked", BEHIND);
    }
    // The revoke: its page answered, its result's ack held.
    let (at, revoke) = append_id(
        &rig,
        SVC,
        ControlAction::Revoke {
            interrupt_running: false,
        },
    );
    rig.clock.add_mono(1_000);
    let sync = {
        let mut station = rig.station();
        station.heads_now();
        station.hold_call(link)
    };
    assert_eq!(sync_of(&sync), rig.sync(1));
    rig.station().answer_held(sync).unwrap();
    let (held, ack) = hold_ack_of(&rig, link, &revoke);
    assert_eq!(
        result_in(&ack, &revoke).unwrap(),
        [("revocation".to_string(), "applied".to_string())]
    );
    assert_eq!(ack.cursor, at);
    // The service fenced by then: a task it sends now is never stored.
    let late = task(IDS, &launch, "SENT_AFTER_THE_ACK", HOUR);
    svc.send(&mut r, enqueue_data(IDS, &late));
    let (seen, _) = svc.until_closed(&mut r);
    let fence = seen
        .iter()
        .find(|v| v["code"] == "unauthorized")
        .unwrap_or_else(|| panic!("no fence: {seen:?}"));
    assert_eq!(fence["detail"], "revoked", "{fence}");
    rig.two_passes();
    let late_id = late["task_id"].as_str().unwrap().to_string();
    assert!(
        !task_ids(&rig).contains(&late_id),
        "a revoked request stored"
    );
    assert_eq!(
        refused_hello(&mut r, IDS, &rig.log, SVC, true),
        ("unauthorized".to_string(), Some("revoked".to_string()))
    );
    // The ack counted: the revocation, once.
    rig.station().answer_held(held).unwrap();
    let principal = format!("service:{SVC}");
    assert_eq!(
        counted(&rig),
        [(principal.clone(), "revocation".to_string(), revoke.clone())]
    );
    // The queued task cancelled; the running turn left alone.
    wait_stored(&rig, &queued["task_id"], "cancelled", REVOKED);
    let tid = &running["task_id"];
    assert!(intents(&rig, tid).is_empty(), "no intent");
    assert_eq!(escs(&rig), 0, "no interrupt");
    assert_eq!(stored(&rig, tid)["state"], "submitted");
    // It finishes and completes with its answer; the phone's task runs
    // then.
    complete_turn(&rig, tid);
    wait_stored(
        &rig,
        tid,
        "completed",
        "turn done; its final answer is the reply",
    );
    in_turn(&rig, &other["task_id"], "ANOTHER_SENDERS");
    complete_turn(&rig, &other["task_id"]);
    // Past its deadline it stays so: completed, never expired.
    rig.clock.add_mono(HOUR + MIN);
    rig.two_passes();
    assert_eq!(stored(&rig, tid)["state"], "completed");
    never_ran(&rig, &queued["task_id"], "REVOKED_QUEUED");
    let text = input(&rig);
    for prompt in ["REVOKED_TURN_RUNS", "ANOTHER_SENDERS"] {
        assert_eq!(text.matches(prompt).count(), 1, "{prompt}");
    }
    assert!(!text.contains("SENT_AFTER_THE_ACK"));
    assert_eq!(escs(&rig), 0);
    // Nothing counted twice, none refused.
    rig.station().serve(rig.link());
    assert_eq!(
        counted(&rig),
        [(principal, "revocation".to_string(), revoke)]
    );
    assert!(rig.station().ack_refusals().is_empty());
}

/// VII.A test 3, its second half (design I.5.5 step 3, I.5.7; session-v1
/// R9.14 item 5), on a host whose Station link is Astation's own (the
/// routed twins are above): the phone, a native member holding `control`,
/// takes the session's lease over from the covered service's running turn;
/// the Station then revokes the service with `interrupt_running: true`.
/// Its queued task is cancelled; an intent (`revoke`) is written for the
/// running attempt and carried out with host authority: the phone's lease
/// is revoked (`lease_changed`, `revoked`) and one Esc written. The turn
/// ends interrupted: `turn interrupted`. The ledger counts the revocation
/// and the interrupt, once each. A restart writes no second Esc (the
/// intent is done), and the service stays refused.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn revoke_with_interrupt_after_a_native_takeover() {
    let mut rig = Rig::full(Via::Local);
    let principal = format!("service:{SVC}");
    let (first, second, revoke) = {
        let mut r = Router::on(&rig.astation, rig.link());
        rig.cover_and_open();
        let mut svc = Dev::new(&mut r, IDS, &rig.log, SVC, true);
        let launch = svc.session(&mut r, &rig);
        let sid = launch["session_id"].as_str().unwrap().to_string();
        let first = task(IDS, &launch, "TAKEN_OVER_TURN", HOUR);
        let second = task(IDS, &launch, "TAKEN_OVER_BEHIND", HOUR);
        for t in [&first, &second] {
            enqueue(&mut svc, &mut r, t);
        }
        in_turn(&rig, &first["task_id"], "TAKEN_OVER_TURN");
        wait_stored(&rig, &second["task_id"], "blocked", BEHIND);
        let mut phone = Dev::new(&mut r, IDS, &rig.log, PHONE, false);
        take_over(&mut phone, &mut r, &sid);
        assert_eq!(escs(&rig), 0);
        let (at, revoke) = append_id(
            &rig,
            SVC,
            ControlAction::Revoke {
                interrupt_running: true,
            },
        );
        rig.clock.add_mono(1_000);
        rig.announce();
        rig.serve_until("the revoke read", |rig| rig.cursor() == Some(at));
        wait_stored(&rig, &second["task_id"], "cancelled", REVOKED);
        let tid = &first["task_id"];
        within("the revoke's interrupt", || {
            intents(&rig, tid)
                .first()
                .is_some_and(|i| i.delivered_turn.is_some())
        });
        let stored_intents = intents(&rig, tid);
        let [intent] = stored_intents.as_slice() else {
            panic!("one intent: {stored_intents:?}");
        };
        assert_eq!(
            (intent.reason.as_str(), intent.revocation.as_deref()),
            ("revoke", Some(revoke.as_str()))
        );
        assert_eq!(
            intent.attempt_id,
            stored(&rig, tid)["receipt_id"].as_str().unwrap()
        );
        within("the Esc", || escs(&rig) == 1);
        takeover_revoked(&mut phone, &mut r);
        // Counted: the revocation and its interrupt, each once.
        rig.serve_until("both effects counted", |rig| counted(rig).len() == 2);
        assert_eq!(
            counted(&rig),
            [
                (principal.clone(), "revocation".to_string(), revoke.clone()),
                (principal.clone(), "interrupt".to_string(), revoke.clone()),
            ]
        );
        std::fs::write(rig.fake.join("interrupt"), "").unwrap();
        wait_stored(&rig, tid, "failed", "turn interrupted");
        within("the intent done", || intents(&rig, tid)[0].done);
        (first, second, revoke)
    };
    // A restart: the intent stays done, no second Esc; still refused.
    rig.kill();
    rig.start_again();
    rig.open_gate();
    rig.two_passes();
    let mut r = Router::on(&rig.astation, rig.link());
    assert_eq!(
        refused_hello(&mut r, IDS, &rig.log, SVC, true),
        ("unauthorized".to_string(), Some("revoked".to_string()))
    );
    assert_eq!(escs(&rig), 1);
    assert_eq!(intents(&rig, &first["task_id"]).len(), 1);
    assert_eq!(
        stored(&rig, &first["task_id"])["detail"],
        "turn interrupted"
    );
    never_ran(&rig, &second["task_id"], "TAKEN_OVER_BEHIND");
    assert_eq!(input(&rig).matches("TAKEN_OVER_TURN").count(), 1);
    rig.serve_until("the results sent again", |rig| {
        acks_naming(rig, &revoke) >= 2
    });
    assert_eq!(counted(&rig).len(), 2, "nothing counted twice");
    assert!(rig.station().ack_refusals().is_empty());
}

/// VII.A test 4, its first half (design I.5.8 "When the gate closes",
/// I.3.3 "Host cut off from its control feed"): the host goes offline (its
/// link drops, and Astation refuses it for a while) with the covered
/// service's task in its turn and another of its tasks queued behind it.
/// Meanwhile the Station revokes the service and the turn ends: the queued
/// task doesn't start (`revocations not yet checked`, the gate closed with
/// the link). Back online, the gate stays closed until the host read the
/// revoke, whose page cancels the queued task (`sender revoked`): it never
/// started. The turn that ended completed its task (designs/task-results.md
/// §1.4), and the revocation is counted once.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn revoke_while_offline_then_reconnect_never_starts() {
    let rig = Rig::full(Via::Local);
    let dropped = rig.link();
    let (running, queued) = {
        let mut r = Router::on(&rig.astation, dropped);
        rig.cover_and_open();
        let mut svc = Dev::new(&mut r, IDS, &rig.log, SVC, true);
        let launch = svc.session(&mut r, &rig);
        let running = task(IDS, &launch, "OFFLINE_RUNNING", HOUR);
        let queued = task(IDS, &launch, "OFFLINE_QUEUED", HOUR);
        for t in [&running, &queued] {
            enqueue(&mut svc, &mut r, t);
        }
        in_turn(&rig, &running["task_id"], "OFFLINE_RUNNING");
        wait_stored(&rig, &queued["task_id"], "blocked", BEHIND);
        (running, queued)
    };
    // Offline, and kept so.
    *rig.astation.auth.lock().unwrap() = AuthReply::Deny("not now".into());
    rig.astation.close(dropped);
    rig.until_station("the link down", |s| s["link"].is_null());
    // Meanwhile: the Station's revoke, and the turn ends.
    let (at, revoke) = append_id(
        &rig,
        SVC,
        ControlAction::Revoke {
            interrupt_running: false,
        },
    );
    complete_turn(&rig, &running["task_id"]);
    wait_stored(&rig, &queued["task_id"], "blocked", GATE_CLOSED);
    rig.two_passes();
    assert!(rig.dump()["station"]["link"].is_null(), "still offline");
    never_ran(&rig, &queued["task_id"], "OFFLINE_QUEUED");
    // Back online: closed until the revoke is read.
    *rig.astation.auth.lock().unwrap() = AuthReply::Authenticated;
    let link = rig.next_link(dropped);
    rig.link.set(link);
    rig.until_station("the link back", |s| !s["link"].is_null());
    rig.clock.add_mono(1_000);
    let call = {
        let mut station = rig.station();
        station.on_link(link);
        station.heads_now();
        station.hold_call(link)
    };
    assert_eq!(sync_of(&call), rig.sync(at - 1));
    rig.two_passes();
    assert!(!rig.gate_open());
    assert_eq!(stored(&rig, &queued["task_id"])["detail"], GATE_CLOSED);
    never_ran(&rig, &queued["task_id"], "OFFLINE_QUEUED");
    rig.station().answer_held(call).unwrap();
    wait_stored(&rig, &queued["task_id"], "cancelled", REVOKED);
    rig.serve_until("open again", |rig| rig.gate_open());
    never_ran(&rig, &queued["task_id"], "OFFLINE_QUEUED");
    // The running turn finished: its task completed at its end.
    assert_eq!(stored(&rig, &running["task_id"])["state"], "completed");
    assert_eq!(input(&rig).matches("OFFLINE_RUNNING").count(), 1);
    rig.serve_until("the revocation counted", |rig| !counted(rig).is_empty());
    assert_eq!(
        counted(&rig),
        [(format!("service:{SVC}"), "revocation".to_string(), revoke)]
    );
}

/// VII.A test 4, its second half ("Kill the runtime during the sync and
/// repeat"; Task 35 review, notes for Task 37: no partial cursor, tasks or
/// intents; a restart with a damaged control state and a revoked service
/// holding a pre-cover v1 task): the runtime is killed (`SIGKILL`) during
/// the sync that brings a revoke of the service, three times. The phone's
/// task is in its turn; behind it wait a task of the service's admitted
/// before its cover (v1) and a delegated one. The kills: with the `control_sync`
/// in flight; while the revoke's page is applied (crash point
/// `crash_during_record_application`, the record's effects written in the
/// open transaction); and right after that page's commit, before its
/// followups (the fence) and its acknowledgment (crash point
/// `crash_after_page_commit`). The first two leave nothing of the page:
/// the stored cursor, the service's control part, the tasks, the intents
/// and the book as they were, nothing counted. The third leaves all of it:
/// the cursor past the revoke, the service revoked, the delegated task
/// cancelled, the revoke's result owed, unsent. Started again with that
/// control state damaged: the service's `hello` is `busy`, and when the
/// phone's turn ends the service's v1 task isn't dispatched (it waits for a
/// channel the service can't get). Repaired: the revoke's result goes once
/// (counted once, its row marked sent) and the service's `hello` is refused
/// as revoked. The revoke's fence, lost with the third run, is written at
/// the load (Task 37 review I1): the v1 task ends as without the crash
/// (`failed`, `sender's authority changed`, §11.1) and holds its session no
/// more, so a later task of the phone's runs there. Neither queued task
/// ever ran; the turn ran once.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_HOST_CLOCK, ATEM_TEST_PTY_FAULTS and ATEM_TEST_STATE_DUMP hooks"
)]
fn kill_during_the_sync_and_repeat() {
    let mut rig = Rig::full(Via::Local);
    rig.prove_local();
    let principal = format!("service:{SVC}");
    let (launch, running, v1, queued, covered, at, revoke) = {
        let mut r = Router::on(&rig.astation, rig.link());
        // The feed read once (empty): services are admitted.
        rig.open_gate();
        let mut svc = Dev::new(&mut r, IDS, &rig.log, SVC, true);
        let launch = svc.session(&mut r, &rig);
        let mut phone = Dev::new(&mut r, IDS, &rig.log, PHONE, false);
        let running = task(IDS, &launch, "SYNC_KILLED_RUNNING", HOUR);
        enqueue(&mut phone, &mut r, &running);
        in_turn(&rig, &running["task_id"], "SYNC_KILLED_RUNNING");
        // Before its cover the service's task keeps v1.
        let v1 = task(IDS, &launch, "SYNC_KILLED_V1", HOUR);
        enqueue(&mut svc, &mut r, &v1);
        assert!(admission(&rig, &v1["task_id"]).is_null(), "v1");
        wait_stored(&rig, &v1["task_id"], "blocked", BEHIND);
        // Covered: its next task is delegated.
        rig.cover_and_open();
        let queued = task(IDS, &launch, "SYNC_KILLED_QUEUED", HOUR);
        enqueue(&mut svc, &mut r, &queued);
        assert_eq!(admission(&rig, &queued["task_id"])["principal"], principal);
        wait_stored(&rig, &queued["task_id"], "blocked", BEHIND);
        let covered = rig.part(&principal).unwrap();
        let (at, revoke) = append_id(
            &rig,
            SVC,
            ControlAction::Revoke {
                interrupt_running: false,
            },
        );
        (launch, running, v1, queued, covered, at, revoke)
    };
    let waits = |rig: &Rig, t: &Value, prompt: &str, when: &str| {
        assert_eq!(stored(rig, &t["task_id"])["state"], "blocked", "{when}");
        never_ran(rig, &t["task_id"], prompt);
    };
    // Nothing of the revoke's page: what a death before its commit leaves.
    let nothing_of_the_page = |rig: &Rig, when: &str| {
        assert_eq!(stored_cursor(rig), Some(at - 1), "{when}");
        assert_eq!(rig.part(&principal), Some(covered.clone()), "{when}");
        waits(rig, &queued, "SYNC_KILLED_QUEUED", when);
        waits(rig, &v1, "SYNC_KILLED_V1", when);
        assert!(all_intents(rig).is_empty(), "{when}");
        assert!(ack_row(rig, &revoke).is_none(), "{when}");
        assert!(
            counted(rig)
                .iter()
                .all(|(_, effect, _)| effect != "revocation"),
            "{when}"
        );
    };
    // The host's next sync on its link: held.
    let asked = |rig: &Rig| {
        let link = rig.link();
        rig.clock.add_mono(1_000);
        let call = {
            let mut station = rig.station();
            station.on_link(link);
            station.heads_now();
            station.hold_call(link)
        };
        assert_eq!(sync_of(&call), rig.sync(at - 1));
        call
    };
    // 1. Killed with the call in flight.
    let call = asked(&rig);
    rig.kill();
    drop(call);
    nothing_of_the_page(&rig, "the call in flight");
    // 2. Killed while the page is applied.
    rig.fault("crash_during_record_application");
    rig.start_again();
    let call = asked(&rig);
    assert!(!rig.gate_open());
    rig.station().answer_held(call).unwrap();
    rig.died();
    nothing_of_the_page(&rig, "during the application");
    // 3. Killed after the page's commit.
    rig.fault("crash_after_page_commit");
    rig.start_again();
    let call = asked(&rig);
    rig.station().answer_held(call).unwrap();
    rig.died();
    assert_eq!(stored_cursor(&rig), Some(at));
    let revoked = rig.part(&principal).unwrap();
    assert_ne!(revoked, covered);
    let status = stored(&rig, &queued["task_id"]);
    assert_eq!(
        (&status["state"], &status["detail"]),
        (&json!("cancelled"), &json!(REVOKED))
    );
    waits(&rig, &v1, "SYNC_KILLED_V1", "after the commit");
    assert_eq!(
        ack_row(&rig, &revoke),
        Some((
            r#"[{"effect":"revocation","result":"applied"}]"#.to_string(),
            false
        ))
    );
    assert!(counted(&rig).is_empty(), "{:?}", counted(&rig));
    // 4. Started with that control state damaged: the service is busy, and
    // its v1 task isn't dispatched when the turn ends.
    rig.set_part(&principal, "{damaged");
    rig.start_again();
    rig.status_feeds(DAMAGED);
    {
        let mut r = Router::on(&rig.astation, rig.link());
        assert_eq!(
            refused_hello(&mut r, IDS, &rig.log, SVC, true),
            (
                "busy".to_string(),
                Some("revocations not yet checked".to_string())
            )
        );
    }
    complete_turn(&rig, &running["task_id"]);
    rig.two_passes();
    waits(&rig, &v1, "SYNC_KILLED_V1", "damaged");
    assert!(counted(&rig).is_empty());
    // 5. Repaired: the result goes once; the service stays refused.
    rig.kill();
    rig.set_part(&principal, &revoked);
    rig.start_again();
    rig.open_gate();
    rig.serve_until("the revocation counted", |rig| !counted(rig).is_empty());
    within("its row marked sent", || {
        ack_row(&rig, &revoke).is_some_and(|(_, sent)| sent)
    });
    assert_eq!(
        counted(&rig),
        [(principal.clone(), "revocation".to_string(), revoke.clone())]
    );
    let mut r = Router::on(&rig.astation, rig.link());
    assert_eq!(
        refused_hello(&mut r, IDS, &rig.log, SVC, true),
        ("unauthorized".to_string(), Some("revoked".to_string()))
    );
    // The v1 task ends as without the crash (§11.1: the revoke's fence ends
    // it), the fence written at the load (its followup was lost with the
    // run), and holds its session no more: a later task runs.
    wait_stored(&rig, &v1["task_id"], "failed", "sender's authority changed");
    never_ran(&rig, &v1["task_id"], "SYNC_KILLED_V1");
    let mut phone = Dev::new(&mut r, IDS, &rig.log, PHONE, false);
    let later = task(IDS, &launch, "AFTER_THE_FENCE", HOUR);
    enqueue(&mut phone, &mut r, &later);
    in_turn(&rig, &later["task_id"], "AFTER_THE_FENCE");
    complete_turn(&rig, &later["task_id"]);
    assert_eq!(input(&rig).matches("SYNC_KILLED_RUNNING").count(), 1);
    never_ran(&rig, &queued["task_id"], "SYNC_KILLED_QUEUED");
    never_ran(&rig, &v1["task_id"], "SYNC_KILLED_V1");
    assert_eq!(acks_naming(&rig, &revoke), 1);
    assert!(rig.station().ack_refusals().is_empty());
}

/// The session host's durable control state of `principal` (the
/// journal's `principals` file: `<len> <crc> <json>`): `control` and
/// `control_gen`.
fn control_state(rig: &Rig, principal: &str) -> Option<(bool, u64)> {
    let path = rig.sandbox.config().join("runtime/journal/principals");
    let text = std::fs::read_to_string(path).ok()?;
    let json = text.splitn(3, ' ').nth(2)?.trim_end();
    let file: Value = serde_json::from_str(json).ok()?;
    let p = file["principals"].get(principal)?;
    Some((p["control"].as_bool()?, p["control_gen"].as_u64()?))
}

/// What a held service's `hello` and its closed attachments get
/// (host-work-v1 §11.1, session-v1 R9.11).
fn paused() -> (String, Option<String>) {
    ("busy".to_string(), Some(PAUSED.to_string()))
}

/// Item 7 of Astation's review of the delegated build (#120, 2026-11-14;
/// host-work-v1 §11.1, session-v1 R9.11), in the real runtime: a hold
/// fences the covered service's session-v1, reversibly.
/// - **Queued and direct input.** The service's prompt, accepted with the
///   lease before the hold (held back from dispatch by `hold_dispatch`, then
///   let go with nothing to pump the queue), and the new prompt and the raw
///   input it sends on its old channel after the hold, never reach the
///   agent, though its lease was renewed just before the hold (unfenced, it
///   would still stand, and the new prompt would pump the queue). The
///   phone's prompt then pumps it (a takeover if a lease is left), so a
///   prompt still queued would be written before it. The held prompt's
///   receipt reads `rejected`, `control revoked`.
/// - **The existing attachment** was closed after `busy`, `paused`.
/// - **A new `hello`** is refused `busy`, `paused`; the phone (a native) is
///   admitted throughout.
/// - **Release.** A fresh `hello` is admitted and may take the lease;
///   nothing of before comes back (the old prompt stays rejected, unwritten).
/// - **Crash and reload.** Held again, the runtime is killed after the
///   hold's commit, before the pass that fences (crash point
///   `crash_after_page_commit`): the service's control state still grants
///   `control`. Restarted, the fence is written at the load, before any
///   service is admitted: its first `hello` is refused, `busy` (the control
///   state unchecked until the load, `paused` after it), and its control
///   state is fenced (`control: false`, `control_gen` raised by one, once).
///   A release admits it again.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_PTY_FAULTS and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_hold_fences_the_services_session_v1_until_its_release_and_across_a_crash() {
    let mut rig = Rig::full_ops(
        Via::Local,
        &["launch", "message", "notify", "prompt", "terminal", "view"],
    );
    let principal = format!("service:{SVC}");
    let hold_dispatch = rig.faults().join("hold_dispatch");
    {
        let mut r = Router::on(&rig.astation, rig.link());
        rig.cover_and_open();
        let mut svc = Dev::new(&mut r, IDS, &rig.log, SVC, true);
        let launch = svc.session(&mut r, &rig);
        let sid = launch["session_id"].as_str().unwrap().to_string();
        svc.list(&mut r, &sid);
        // Its prompt, accepted with the lease, held back from dispatch.
        private(&hold_dispatch, "");
        rig.two_passes();
        let queued = uuid();
        let accepted = svc.request(
            &mut r,
            json!({"op":"submit","binding":svc.read(&sid),"kind":"prompt","request_id":queued,
                "acquire":true,"payload":{"text":"QUEUED_BEFORE_THE_HOLD"}}),
        );
        assert_eq!(
            (&accepted["op"], &accepted["state"]),
            (&json!("receipt"), &json!("accepted")),
            "{accepted}"
        );
        let mut lease = svc.read(&sid);
        lease["lease_epoch"] = accepted["lease"]["lease_epoch"].clone();
        assert!(lease["lease_epoch"].is_u64(), "{accepted}");
        // Its terminal stream, for raw input.
        svc.send_family(
            &mut r,
            "terminal",
            json!({"v":1,"op":"subscribe","terminal_id":sid,
                "generation":launch["process_gen"],"binding":svc.read(&sid)}),
        );
        let stream = svc.wait(&mut r, |v| v["op"] == "attached")["stream_id"].clone();
        // The dispatch let go before the hold: nothing pumps the queue yet,
        // so the prompt waits `accepted`, unwritten.
        std::fs::remove_file(&hold_dispatch).unwrap();
        rig.two_passes();
        let accepted_state = json!({"state": "accepted", "detail": null});
        assert_eq!(rig.dump()["receipts"][&queued], accepted_state);
        // Its lease renewed just before the hold: without a fence it would
        // stand through what follows (15 s).
        let renewed = svc.request(&mut r, json!({"op":"renew","binding":lease}));
        assert_eq!(renewed["op"], "lease", "{renewed}");
        // The hold, read.
        let at = rig.append(SVC, ControlAction::Hold);
        rig.clock.add_mono(1_000);
        rig.announce();
        rig.serve_until("the hold read", |rig| rig.cursor() == Some(at));
        // On its old channel, after the hold: a new prompt under its lease,
        // then direct input. Unfenced, both would go in: the prompt pumping
        // the queue (its held prompt first, pasted before the input).
        svc.send(
            &mut r,
            json!({"op":"submit","binding":lease,"kind":"prompt","request_id":uuid(),
                "payload":{"text":"SECOND_AFTER_THE_HOLD"}}),
        );
        svc.send_family(
            &mut r,
            "terminal",
            json!({"v":1,"op":"input","terminal_id":sid,"generation":launch["process_gen"],
                "stream_id":stream,"sequence":0,"bytes":"RElSRUNUX0FGVEVSX1RIRV9IT0xE",
                "binding":lease}),
        );
        // The queue pumps: the phone's prompt goes in (with `acquire`, or a
        // takeover if a lease is left: one a missing fence would leave),
        // behind anything still queued.
        let mut phone = Dev::new(&mut r, IDS, &rig.log, PHONE, false);
        phone.list(&mut r, &sid);
        let mut submit = json!({"op":"submit","binding":phone.read(&sid),"kind":"prompt",
            "request_id":uuid(),"acquire":true,"payload":{"text":"PHONE_AFTER_THE_HOLD"}});
        let mut pumped = phone.request(&mut r, submit.clone());
        if pumped["code"] == "lease_held" {
            submit["request_id"] = json!(uuid());
            submit["takeover"] = json!(true);
            submit["expected_controller"] = pumped["controller"].clone();
            pumped = phone.request(&mut r, submit);
        }
        assert_eq!(pumped["state"], "accepted", "{pumped}");
        let held = [
            "QUEUED_BEFORE_THE_HOLD",
            "DIRECT_AFTER_THE_HOLD",
            "SECOND_AFTER_THE_HOLD",
        ];
        // The phone's prompt, or the held prompt before it: the queue's
        // order.
        within("the phone's prompt, or the held one", || {
            let text = input(&rig);
            text.contains("PHONE_AFTER_THE_HOLD") || text.contains(held[0])
        });
        let text = input(&rig);
        let written: Vec<&str> = held.into_iter().filter(|h| text.contains(h)).collect();
        assert!(
            written.is_empty(),
            "written after the hold: {written:?} in {text:?}"
        );
        assert!(text.contains("PHONE_AFTER_THE_HOLD"), "{text:?}");
        let rejected = json!({"state": "rejected", "detail": "control revoked"});
        let deadline = Instant::now() + WAIT;
        loop {
            let seen = rig.dump()["receipts"][&queued].clone();
            if seen == rejected {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the held prompt's receipt: {seen}"
            );
            std::thread::sleep(Duration::from_millis(40));
        }
        assert!(stored_tasks_none(&rig), "no host-work task was made");
        // The phone gives the lease back; its turn ends.
        let mut binding = phone.read(&sid);
        binding["lease_epoch"] = pumped["lease"]["lease_epoch"].clone();
        let released = phone.request(&mut r, json!({"op":"release","binding":binding}));
        assert_eq!(released["op"], "lease_released", "{released}");
        std::fs::write(rig.fake.join("complete"), "").unwrap();
        // The existing attachment: closed after `busy`, `paused`.
        let (seen, reason) = svc.until_closed(&mut r);
        assert!(
            seen.iter()
                .any(|v| v["op"] == "error" && v["code"] == "busy" && v["detail"] == PAUSED),
            "{seen:?}"
        );
        assert!(reason.is_some(), "{seen:?}");
        // A new hello: `busy`, `paused`; a native is admitted.
        assert_eq!(refused_hello(&mut r, IDS, &rig.log, SVC, true), paused());
        Dev::new(&mut r, IDS, &rig.log, PHONE, false);
        // Released: a fresh hello, which may take the lease; nothing of
        // before runs.
        let at = rig.append(SVC, ControlAction::Release);
        rig.clock.add_mono(1_000);
        rig.announce();
        rig.serve_until("the release read", |rig| rig.cursor() == Some(at));
        let mut svc = Dev::new(&mut r, IDS, &rig.log, SVC, true);
        svc.list(&mut r, &sid);
        let lease = svc.request(
            &mut r,
            json!({"op":"acquire","binding":svc.read(&sid),"takeover":false}),
        );
        assert_eq!(lease["op"], "lease", "{lease}");
        rig.two_passes();
        assert_eq!(rig.dump()["receipts"][&queued], rejected);
        assert!(!input(&rig).contains("QUEUED_BEFORE_THE_HOLD"));
    }
    // Crash and reload: held again, killed after the hold's commit.
    let (control, generation) = control_state(&rig, &principal).expect("its control state");
    assert!(control, "welcomed again with control");
    rig.fault("crash_after_page_commit");
    let at = rig.append(SVC, ControlAction::Hold);
    let link = rig.link();
    rig.clock.add_mono(1_000);
    let call = {
        let mut station = rig.station();
        station.on_link(link);
        station.heads_now();
        station.hold_call(link)
    };
    rig.station().answer_held(call).unwrap();
    rig.died();
    assert_eq!(stored_cursor(&rig), Some(at), "the hold committed");
    assert_eq!(
        control_state(&rig, &principal),
        Some((true, generation)),
        "its fence not written"
    );
    rig.start_again();
    rig.until_station("the Station link", |s| !s["link"].is_null());
    let mut r = Router::on(&rig.astation, rig.link());
    // Never admitted: unchecked until the load, held after it.
    let first = refused_hello(&mut r, IDS, &rig.log, SVC, true);
    assert!(
        first == paused() || first == ("busy".to_string(), Some(GATE_CLOSED.to_string())),
        "{first:?}"
    );
    within("the feeds loaded", || rig.cursor() == Some(at));
    assert_eq!(refused_hello(&mut r, IDS, &rig.log, SVC, true), paused());
    assert_eq!(
        control_state(&rig, &principal),
        Some((false, generation + 1)),
        "fenced at the load"
    );
    Dev::new(&mut r, IDS, &rig.log, PHONE, false);
    // Released: admitted again, the fence written once.
    rig.open_gate();
    let at = rig.append(SVC, ControlAction::Release);
    rig.clock.add_mono(1_000);
    rig.announce();
    rig.serve_until("the release read", |rig| rig.cursor() == Some(at));
    Dev::new(&mut r, IDS, &rig.log, SVC, true);
    assert_eq!(
        control_state(&rig, &principal).map(|(_, g)| g),
        Some(generation + 1),
        "once"
    );
}

/// No host-work task in the store (a session-v1 prompt is none).
fn stored_tasks_none(rig: &Rig) -> bool {
    task_ids(rig).is_empty()
}

/// Station B, the host's other Station in [`relay_switch_waits_for_the_new_feed`].
const OTHER_STATION: &str = "http://127.0.0.1:2";

/// VII.A test 10, part 2 (design I.5.2, I.5.8; §11.4 "Only the announced
/// feed"; Task 36 review notes 7 and 8): the host's relay changes to
/// another Station, B (the selection changed and the runtime restarted).
/// Station A had held the covered service, whose task waits paused, and
/// revoked another (that own revoke's result kept for resending). B's feed
/// is the account's at B: its snapshot covers and holds the service anew,
/// and covers 70 other services. Until B's feed is read from 0 to its head
/// the gate stays closed and the held task waits; no stop is lost: once
/// read it is still paused, and it runs only when B releases it. A's
/// results never go to B: B's acks name B's records only, and A's rows
/// leave the book. After a restart, B gets every result the book holds
/// again in acks of at most 64 results naming one cursor, all taken by its
/// ledger, none refused.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn relay_switch_waits_for_the_new_feed() {
    let mut rig = Rig::full(Via::Local);
    // Station A: covers the service and holds it; covers and revokes
    // another.
    let (held, a_ids, other_revoke) = {
        let mut r = Router::on(&rig.astation, rig.link());
        rig.cover_and_open();
        let mut svc = Dev::new(&mut r, IDS, &rig.log, SVC, true);
        let launch = svc.session(&mut r, &rig);
        // Enqueued before the hold is read (a held service has no channel:
        // its hold fences it), host work's scheduling held meanwhile.
        let held = task(IDS, &launch, "HELD_ACROSS_THE_SWITCH", HOUR);
        queued_before_the_hold(&rig, &mut svc, &mut r, &held);
        append_id(&rig, "svc-other", ControlAction::Cover);
        append_id(&rig, SVC, ControlAction::Hold);
        let (at, other_revoke) = append_id(
            &rig,
            "svc-other",
            ControlAction::Revoke {
                interrupt_running: false,
            },
        );
        rig.clock.add_mono(1_000);
        rig.announce();
        rig.serve_until("A's feed read", |rig| {
            rig.cursor() == Some(at) && acks_naming(rig, &other_revoke) >= 1
        });
        resume_host_work(&rig);
        wait_stored(&rig, &held["task_id"], "blocked", PAUSED);
        let a_ids: Vec<String> = (1..=at).map(|seq| record_id_at(&rig, seq)).collect();
        (held, a_ids, other_revoke)
    };
    assert!(
        ack_row(&rig, &other_revoke).is_some(),
        "A's own revoke's result kept"
    );
    // The switch: Station B, its feed the account's snapshot there.
    rig.kill();
    let mut b = FakeStation::new(&rig.astation, OTHER_STATION, &rig.log, HOST, 1);
    b.silence_heads(true);
    for action in [ControlAction::Cover, ControlAction::Hold] {
        let record = b.record_for(SVC, action);
        b.append(record);
    }
    for n in 0..70 {
        let record = b.record_for(&format!("svc-bulk-{n}"), ControlAction::Cover);
        b.append(record);
    }
    let head = 72;
    rig.station = Arc::new(Mutex::new(b));
    rig.relay_url = OTHER_STATION.into();
    rig.start_again();
    rig.until_station("the link to B", |s| s["link"]["origin"] == OTHER_STATION);
    rig.two_passes();
    assert!(!rig.gate_open());
    assert_eq!(stored(&rig, &held["task_id"])["state"], "blocked");
    rig.status_feeds(GATE_CLOSED);
    // B's feed read from 0, the gate closed until its head.
    let link = rig.link();
    rig.clock.add_mono(1_000);
    let call = {
        let mut station = rig.station();
        station.on_link(link);
        station.heads_now();
        station.hold_call(link)
    };
    assert_eq!(sync_of(&call), rig.sync(0));
    rig.two_passes();
    assert!(!rig.gate_open());
    never_ran(&rig, &held["task_id"], "HELD_ACROSS_THE_SWITCH");
    rig.station().answer_held(call).unwrap();
    rig.serve_until("B's feed read", |rig| {
        rig.cursor() == Some(head) && rig.gate_open()
    });
    // No stop lost.
    rig.two_passes();
    wait_stored(&rig, &held["task_id"], "blocked", PAUSED);
    never_ran(&rig, &held["task_id"], "HELD_ACROSS_THE_SWITCH");
    // A's results never go to B, and leave the book.
    within("A's rows gone", || {
        rig.station().serve(link);
        a_ids.iter().all(|id| ack_row(&rig, id).is_none())
    });
    let b_ids: Vec<String> = (1..=head).map(|seq| record_id_at(&rig, seq)).collect();
    let check_b_acks = |rig: &Rig| {
        for ack in rig.station().acks_sent() {
            assert_eq!(ack.origin, OTHER_STATION);
            for result in &ack.results {
                let AckResult::Record { record_id, .. } = result else {
                    panic!("no entry results in step 4");
                };
                assert!(b_ids.contains(record_id), "not B's: {record_id}");
                assert!(!a_ids.contains(record_id), "A's sent to B: {record_id}");
            }
        }
    };
    check_b_acks(&rig);
    // A restart: what the book holds goes again, in acks of at most 64
    // naming one cursor.
    let before = rig.station().acks_sent().len();
    rig.kill();
    rig.start_again();
    // B's `heads` on the new link, which the acks wait for (§11.4 "Only
    // after the link's `heads`").
    rig.until_station("the link to B again", |s| {
        s["link"]["origin"] == OTHER_STATION
    });
    rig.announce();
    rig.serve_until("B's results again", |rig| {
        let acks = rig.station().acks_sent();
        let again: std::collections::BTreeSet<String> = acks[before..]
            .iter()
            .flat_map(|ack| ack.results.iter())
            .filter_map(|r| match r {
                AckResult::Record { record_id, .. } => Some(record_id.clone()),
                _ => None,
            })
            .collect();
        again.len() == b_ids.len()
    });
    let acks = rig.station().acks_sent();
    let again: Vec<&ControlAck> = acks[before..]
        .iter()
        .filter(|ack| !ack.results.is_empty())
        .collect();
    assert!(again.len() >= 2, "{}", again.len());
    assert!(again.iter().all(|ack| ack.results.len() <= 64));
    assert!(
        again.iter().all(|ack| ack.cursor == head),
        "{:?}",
        again.iter().map(|a| a.cursor).collect::<Vec<_>>()
    );
    check_b_acks(&rig);
    assert!(rig.station().ack_refusals().is_empty());
    // B releases the service: its task runs.
    rig.open_gate();
    let at = rig.append(SVC, ControlAction::Release);
    rig.clock.add_mono(1_000);
    rig.announce();
    rig.serve_until("the release read", |rig| rig.cursor() == Some(at));
    in_turn(&rig, &held["task_id"], "HELD_ACROSS_THE_SWITCH");
    assert_eq!(input(&rig).matches("HELD_ACROSS_THE_SWITCH").count(), 1);
}

// ── A re-verify on a live link (Astation's item 15 on #120) ──

/// The relay's record of the host route proof the runtime sent on
/// connection `link` (§R9.7b): (nonce, room, its `atem_id`, the message).
type Proof = ([u8; 32], String, String, String);

/// The host route proof on connection `link`, as the fake relay saw it
/// (the proofs of other connections skipped).
#[track_caller]
fn proof_on(rig: &Rig, link: u64) -> Proof {
    let events = rig.relay_events.as_ref().expect("a relay");
    let deadline = Instant::now() + WAIT;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match events.recv_timeout(left) {
            Ok(RelayEvent::Proof {
                link: on,
                query,
                nonce,
                room,
                message,
            }) if on == link => {
                let atem_id = query
                    .iter()
                    .find(|(k, _)| k == "atem_id")
                    .map(|(_, v)| v.clone())
                    .expect("the link's atem_id");
                return (nonce, room, atem_id, message);
            }
            Ok(_) => {}
            Err(_) => panic!("no route proof on connection {link}\n{}", rig.runtime_log()),
        }
    }
}

/// `proof` checked by the relay's shared verifier against `log`: the head
/// it was made at.
fn route_head(
    log: &TestLog,
    proof: &Proof,
) -> Result<u64, atem_client::host_route::HostRouteRefusal> {
    let (nonce, room, atem_id, message) = proof;
    atem_client::host_route::verify_host_route_message(
        &log.log,
        message.as_bytes(),
        nonce,
        room,
        atem_id,
    )
    .map(|route| {
        assert_eq!(route.host_id, HOST);
        route.head.seq
    })
}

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

/// `atem pair verify` run in a terminal against the rig's runtime (its
/// trust state unverified first, so the ceremony runs) on the runtime's
/// live link. Before its `verifyCommit` the operation moves the pairing to
/// the next host trust generation on that link (`OpCall::Rebind`); the
/// fake answers with its keys, and the operation waits at the safety-code
/// question, with no deadline, until the test answers it
/// ([`end_reverify`]).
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
    cli.shows("Does the code on your Mac match?");
    cli
}

/// The safety code refused at the terminal: the operation ends
/// (`verifyAbort` on the link it ran on).
fn end_reverify(rig: &Rig, mut cli: support::Frontend, link: u64) {
    cli.send(b"n\r");
    let (on, _) = astation_saw(rig, "verifyAbort");
    assert_eq!(on, link);
    assert!(!cli.exits(), "a refused code fails the command");
}

/// What the ceremony's `deviceVerified` writes, as the fake can't sign
/// Astation's side: the device list grown with this host's `add_host` in
/// trust generation 2 (a fresh `host_channel_key`), pinned so, and the
/// device verified again; the fake Station holds the same list. The
/// runtime opens the list again and takes the new identity on its live
/// link.
fn finish_reverify(rig: &mut Rig) {
    let seed = secret("control feed host, verified again");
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

/// Astation's item 15 (#120): `atem pair verify` on a live relay link
/// (Astation in the room; the link's route proof made at connect) while a
/// `control_sync` and an ack are held. The ceremony moves the pairing to
/// the next host trust generation on that link and pins the list grown
/// with the host's new `add_host` (the fake can't sign Astation's side, so
/// the test writes what `deviceVerified` applies). The host never relabels
/// the old association the new identity's: its call is retired, the
/// delayed page drained (nothing applies to the new identity's fresh
/// store), and nothing more is asked or acknowledged on that link. The
/// delayed ack reaches a Station that ended the old association: refused,
/// metadata-free, nothing counted. Once the operation ends the link
/// reconnects, once: a new connection, authenticated again, whose new
/// route proof verifies against the grown list (the old one no longer
/// does: its key isn't the host's now). Under it the feed is read from 0
/// with a fresh id, and only then the gate opens; its acks are trust
/// generation 2's, and the revoke is counted once.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_reverify_on_a_live_link_starts_a_fresh_authenticated_link_generation() {
    use atem_client::control::AckRefusal;
    let mut rig = Rig::full(Via::Relay);
    let old_link = rig.link();
    // Every connection the fake takes, whatever event a helper skips:
    // its numbers only grow.
    let connections = rig.astation.sender();
    assert_eq!(
        connections.latest(),
        Some(old_link),
        "the runtime's one link"
    );
    let old_proof = proof_on(&rig, old_link);
    let old_head = rig.log.log.head().seq;
    assert_eq!(route_head(&rig.log, &old_proof), Ok(old_head));
    rig.cover_and_open();
    // The revoke's result, held by the Station uncounted.
    let (_, revoke_id) = append_id(
        &rig,
        SVC,
        ControlAction::Revoke {
            interrupt_running: false,
        },
    );
    rig.clock.add_mono(1_000);
    rig.announce();
    let (held_ack, ack) = hold_ack_of(&rig, old_link, &revoke_id);
    assert_eq!(ack.host_trust_gen, 1);
    // The next page's call, held.
    rig.append("svc-third", ControlAction::Cover);
    rig.clock.add_mono(1_000);
    let held_call = {
        let mut station = rig.station();
        station.heads_now();
        station.hold_call(old_link)
    };
    assert_eq!(sync_of(&held_call), rig.sync(2));
    let old_id = request_id(&held_call);
    let old_gen = rig.dump()["station"]["link"]["gen"].clone();
    // `atem pair verify` on the live link.
    let verify = start_reverify(&rig);
    finish_reverify(&mut rig);
    rig.until_feed("the old association ended", |f| f["identity_moves"] == 1);
    let feed = rig.feed();
    assert_eq!(feed["identity_moved"], true, "{feed}");
    assert_eq!(feed["in_flight"], Value::Null, "retired");
    assert_eq!(
        feed["closed"],
        "this host's identity changed; waiting for a link authenticated under it"
    );
    assert_eq!(
        rig.dump()["station"]["link"]["gen"],
        old_gen,
        "the same link"
    );
    // The old delayed result: drained.
    let drained = feed["drained"].as_u64().unwrap();
    rig.station().answer_held(held_call).unwrap();
    rig.until_feed("the old page drained", |f| {
        f["drained"].as_u64() == Some(drained + 1)
    });
    assert_eq!(rig.feed()["faults"], 0);
    assert_eq!(stored_cursor(&rig), None, "the new store took nothing");
    assert!(!rig.gate_open());
    // The old delayed ack: the Station ended the old association.
    rig.station().reassociate(2, old_link + 1);
    rig.station().answer_held(held_ack).unwrap();
    rig.until_station("the old ack refused", |s| s["refusals"]["control_ack"] == 1);
    assert!(matches!(
        rig.station().ack_refusals(),
        [AckRefusal::NotTheLink]
    ));
    assert!(
        !counted(&rig).iter().any(|(_, _, id)| *id == revoke_id),
        "nothing counted"
    );
    // Nothing more on the old association, its `heads` included.
    let sent_before = rig.station().sent_on(old_link).len();
    rig.clock.add_mono(2_000);
    rig.station().heads_now();
    rig.two_passes();
    rig.station().serve(old_link);
    assert_eq!(rig.station().sent_on(old_link).len(), sent_before);
    assert!(!rig.gate_open());
    // The operation ends: the link reconnects, once.
    end_reverify(&rig, verify, old_link);
    let new_link = rig.next_link(old_link);
    assert_eq!(new_link, old_link + 1, "no other connection between");
    rig.link.set(new_link);
    let new_proof = proof_on(&rig, new_link);
    assert_eq!(route_head(&rig.log, &new_proof), Ok(old_head + 1));
    assert_eq!(
        route_head(&rig.log, &old_proof),
        Err(atem_client::host_route::HostRouteRefusal::BadSignature),
        "the old link's proof isn't the host's now"
    );
    assert!(
        rig.runtime_log()
            .contains("this host's identity changed on its Astation link; reconnecting")
    );
    // Its full read from 0, then the gate opens.
    rig.clock.add_mono(1_000);
    let from_0 = {
        let mut station = rig.station();
        station.on_link(new_link);
        station.heads_now();
        station.hold_call(new_link)
    };
    assert_eq!(sync_of(&from_0), rig.sync(0));
    assert_ne!(request_id(&from_0), old_id);
    rig.two_passes();
    assert!(!rig.gate_open(), "closed until the read");
    rig.station().answer_held(from_0).unwrap();
    rig.serve_until("the new store read", |rig| {
        rig.cursor() == Some(3)
            && rig.gate_open()
            && counted(rig).iter().any(|(_, _, id)| *id == revoke_id)
    });
    let acks: Vec<ControlAck> = rig
        .station()
        .sent_on(new_link)
        .iter()
        .filter_map(|bytes| match ToStation::decode(bytes.as_bytes()) {
            Ok(ToStation::ControlAck(ack)) => Some(ack),
            _ => None,
        })
        .collect();
    assert!(!acks.is_empty());
    assert!(acks.iter().all(|ack| ack.host_trust_gen == 2));
    assert_eq!(
        counted(&rig)
            .iter()
            .filter(|(_, _, id)| *id == revoke_id)
            .count(),
        1
    );
    assert_eq!(rig.station().ack_refusals().len(), 1);
    // Once: no third connection, over the whole test (the fake's own
    // count, a connection that never authenticated included), after 2 s
    // more for a late one; and the new socket was never marked moved.
    let quiet = Instant::now() + Duration::from_secs(2);
    while let Ok(event) = rig
        .astation
        .events
        .recv_timeout(quiet.saturating_duration_since(Instant::now()))
    {
        assert!(
            !matches!(event, Event::Authenticated(n) if n > new_link),
            "reconnected again"
        );
    }
    assert_eq!(
        connections.latest(),
        Some(new_link),
        "two connections in all"
    );
    assert_eq!(rig.feed()["identity_moves"], 1, "{}", rig.feed());
    assert_eq!(rig.feed()["identity_moved"], false, "{}", rig.feed());
}

/// Hook off = main: the same re-verify on a live relay link keeps the link.
/// As on main, the runtime takes the new identity on the socket the old one
/// authenticated, its route proof made under the old one (which no longer
/// verifies against the grown list).
#[test]
fn with_the_hook_off_a_reverify_keeps_the_link_as_main_does() {
    let mut rig = Rig::start(Via::Relay, false, false);
    let old_link = rig.link();
    let old_proof = proof_on(&rig, old_link);
    let verify = start_reverify(&rig);
    finish_reverify(&mut rig);
    end_reverify(&rig, verify, old_link);
    let quiet = Instant::now() + Duration::from_secs(3);
    while let Ok(event) = rig
        .astation
        .events
        .recv_timeout(quiet.saturating_duration_since(Instant::now()))
    {
        assert!(
            !matches!(event, Event::Authenticated(n) if n > old_link),
            "reconnected\n{}",
            rig.runtime_log()
        );
    }
    assert!(!rig.runtime_log().contains("this host's identity changed"));
    assert_eq!(
        route_head(&rig.log, &old_proof),
        Err(atem_client::host_route::HostRouteRefusal::BadSignature),
        "the live link's proof isn't the host's now"
    );
}

/// A relay route that retires itself reconnects its link once, with the
/// hook off too (session-v1 R9.7b, a fresh challenge on the same
/// connection; relay routes are release behaviour, #217's review L2): the
/// relay link's first proof gets no verdict while Astation, in the room,
/// authenticates the link, and a re-verify on the live link pins the list
/// grown with the host's new `host_channel_key`, the link kept (as main
/// does). 65 s after the proof the relay challenges again on the same
/// socket: the route finds another identity than its first proof's, answers
/// nothing (one line) and retires itself, and the runtime drops that link
/// once. The new connection proves its route under the new key (its proof
/// verifies against the grown list; the old one no longer does), and
/// nothing reconnects again. On the real clock (the route's times are the
/// monotonic clock's): about 70 s.
#[test]
fn a_fresh_relay_challenge_under_a_new_host_channel_key_reconnects_once() {
    let mut rig = Rig::start(Via::Relay, false, false);
    let old_link = rig.link();
    let connections = rig.astation.sender();
    let old_proof = proof_on(&rig, old_link);
    let proved = Instant::now();
    let verify = start_reverify(&rig);
    finish_reverify(&mut rig);
    end_reverify(&rig, verify, old_link);
    // The Station's fresh challenge 65 s after the proof, on the same
    // socket (nothing reconnected before it).
    sleep_until(proved + Duration::from_millis(65_500));
    assert_eq!(connections.latest(), Some(old_link), "the same socket");
    rig.astation.send(
        old_link,
        atem_client::host_route::HostChallenge::new(ASTATION)
            .to_json()
            .to_string(),
    );
    let new_link = rig.next_link(old_link);
    assert_eq!(new_link, old_link + 1, "no other connection between");
    let new_proof = proof_on(&rig, new_link);
    assert_eq!(
        route_head(&rig.log, &new_proof),
        Ok(rig.log.log.head().seq),
        "under the new key"
    );
    assert_eq!(
        route_head(&rig.log, &old_proof),
        Err(atem_client::host_route::HostRouteRefusal::BadSignature),
        "the old link's proof isn't the host's now"
    );
    let log = rig.runtime_log();
    assert_eq!(
        log.matches("host_challenge not answered: this host's identity changed on this link")
            .count(),
        1,
        "{log}"
    );
    assert_eq!(
        log.matches("this host's identity changed on its Astation link; reconnecting")
            .count(),
        1,
        "{log}"
    );
    // Once: no third connection.
    let quiet = Instant::now() + Duration::from_secs(3);
    while let Ok(event) = rig
        .astation
        .events
        .recv_timeout(quiet.saturating_duration_since(Instant::now()))
    {
        assert!(
            !matches!(event, Event::Authenticated(n) if n > new_link),
            "reconnected again\n{}",
            rig.runtime_log()
        );
    }
    assert_eq!(connections.latest(), Some(new_link));
}

// ── Which host is calling, through Astation's local proxy (design I.5.8) ──

/// The runtime.log line of a local link's challenge ignored once the
/// host's identity changed on its socket (`route.rs`).
const IDENTITY_IGNORED: &str = "host_challenge ignored: this host's identity changed on this link";

/// Design I.5.8, "Which host is calling", through Astation's local `:8080`
/// proxy (session-v1 R9.7b, Atem's reading for a local link; behind
/// `host.delegated`), on a real local transport: a Station that requires a
/// fresh host-key challenge proof sends its challenge through the fake
/// Astation's authenticated local link; the host answers it with the relay
/// link's proof (the relay room, the pairing's Astation id, and its
/// `atem_id`), which the Station verifies with the shared verifier against
/// its own device list; only then does the Station serve the link's calls,
/// and the feed is read to its head and the gate opens. The verdict leaves
/// the link Astation's local link. Then a re-verify on the live link
/// retires the old proof (a fresh challenge on the old socket gets no
/// answer, and nothing more is asked there); once the operation ends the
/// link reconnects, once, the new socket proves itself under the new
/// identity (the old proof no longer verifies: its key isn't the host's
/// now), and the new identity's store reads the feed from 0 before the
/// gate opens.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn through_astations_local_proxy_the_host_proves_itself_to_a_station_that_requires_it() {
    use atem_client::host_route::{
        HostRouteRefusal, RouteKind, verify_host_route_message, verify_host_route_message_as,
    };
    let mut rig = Rig::full(Via::Local);
    let old_link = rig.link();
    let atem_id = rig.atem_id();
    rig.station().require_proof(ASTATION, &atem_id);
    // The Station's challenge, through Astation's local link.
    rig.station().on_link(old_link);
    // The host answers; the Station verifies it against its own list.
    let old_proof = rig.proof_seen(old_link, 0);
    let old_head = rig.log.log.head();
    let route = old_proof.verdict.clone().expect("the Station verified it");
    assert_eq!((route.host_id.as_str(), route.head), (HOST, old_head));
    // A proxy proof: the relay's verifier refuses it, so whoever holds the
    // host's local link can't route a relay connection as this host with it.
    assert_eq!(
        verify_host_route_message(
            &rig.log.log,
            old_proof.message.as_bytes(),
            &old_proof.nonce.unwrap(),
            ASTATION,
            &atem_id,
        )
        .map(|_| ()),
        Err(HostRouteRefusal::Malformed("type")),
        "never a relay route"
    );
    assert!(rig.station().sent().is_empty(), "no call before the proof");
    assert!(!rig.gate_open());
    // Only then the calls: the feed read to its head, the gate open.
    rig.cover_and_open();
    assert!(
        rig.runtime_log().contains(&format!(
            "host_route ok at head {} through Astation's local link",
            old_head.seq
        )),
        "{}",
        rig.runtime_log()
    );
    assert_eq!(
        rig.dump()["station"]["link"]["kind"],
        "local",
        "never routed"
    );
    // A re-verify on the live link.
    let verify = start_reverify(&rig);
    finish_reverify(&mut rig);
    rig.until_feed("the old association ended", |f| f["identity_moves"] == 1);
    // The old proof is retired: a fresh challenge on the old socket gets
    // no answer, and nothing more is asked there.
    let seen = rig.station().proofs().len();
    let sent_before = rig.station().sent_on(old_link).len();
    rig.station().challenge(old_link);
    rig.within("the challenge ignored", || {
        rig.runtime_log().contains(IDENTITY_IGNORED)
    });
    rig.clock.add_mono(2_000);
    rig.station().heads_now();
    rig.two_passes();
    rig.station().serve(old_link);
    assert_eq!(rig.station().proofs().len(), seen, "nothing answered there");
    assert_eq!(rig.station().sent_on(old_link).len(), sent_before);
    assert!(!rig.gate_open());
    // The operation ends: the link reconnects, once.
    end_reverify(&rig, verify, old_link);
    let new_link = rig.next_link(old_link);
    assert_eq!(new_link, old_link + 1, "no other connection between");
    rig.link.set(new_link);
    rig.station().reassociate(2, new_link);
    // The new socket proves itself under the new identity.
    rig.station().on_link(new_link);
    let new_proof = rig.proof_seen(new_link, seen);
    assert_eq!(
        new_proof.verdict.as_ref().map(|route| route.head.seq),
        Ok(old_head.seq + 1)
    );
    assert_eq!(
        verify_host_route_message_as(
            RouteKind::Proxy,
            &rig.log.log,
            old_proof.message.as_bytes(),
            &old_proof.nonce.unwrap(),
            ASTATION,
            &atem_id,
        )
        .map(|_| ()),
        Err(HostRouteRefusal::BadSignature),
        "the old link's proof isn't the host's now"
    );
    // The new identity's store reads the feed from 0, then the gate opens.
    rig.clock.add_mono(1_000);
    let from_0 = {
        let mut station = rig.station();
        station.heads_now();
        station.hold_call(new_link)
    };
    assert_eq!(sync_of(&from_0), rig.sync(0));
    rig.two_passes();
    assert!(!rig.gate_open(), "closed until the read");
    rig.station().answer_held(from_0).unwrap();
    rig.serve_until("the new store read", |rig| {
        rig.cursor() == Some(1) && rig.gate_open()
    });
    assert_eq!(
        rig.station().proofs().len(),
        seen + 1,
        "one proof per socket"
    );
}

/// The Station refusing the local link's proof (here: another `atem_id`
/// than it expects): the link is kept, since it is owner-present
/// Astation's (no reconnect, one runtime.log line), and the Station
/// refuses the link's calls as before, so the gate stays closed and `atem
/// status` says why.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_refused_local_proof_keeps_the_link_and_its_calls_are_refused() {
    use atem_client::host_route::HostRouteRefusal;
    let rig = Rig::full(Via::Local);
    let link = rig.link();
    rig.station().require_proof(ASTATION, "another-atem-id");
    rig.station().on_link(link);
    let proof = rig.proof_seen(link, 0);
    assert_eq!(proof.verdict, Err(HostRouteRefusal::AtemIdMismatch));
    rig.within("the refusal's line", || {
        rig.runtime_log().contains(
            "host_route refused through Astation's local link: atem_id_mismatch; the link stays",
        )
    });
    // The Station's calls on the link: refused, the gate closed.
    rig.announce();
    rig.serve_until("the link's call refused", |rig| {
        rig.dump()["station"]["refusals"]["control_sync"].as_u64() >= Some(1)
    });
    rig.status_feeds(&format!("{GATE_CLOSED} ({REFUSED})"));
    assert!(!rig.gate_open());
    assert_eq!(rig.dump()["station"]["link"]["kind"], "local");
    // Kept: no other connection.
    let quiet = Instant::now() + Duration::from_secs(2);
    while let Ok(event) = rig
        .astation
        .events
        .recv_timeout(quiet.saturating_duration_since(Instant::now()))
    {
        assert!(
            !matches!(event, Event::Authenticated(n) if n > link),
            "reconnected\n{}",
            rig.runtime_log()
        );
    }
    assert_eq!(rig.astation.sender().latest(), Some(link));
}

/// Hook off = main: a challenge Astation's proxy forwards on the local link
/// is ignored as on main (its runtime.log line), nothing answered. Observed
/// through the link itself, so a release build runs it too: a round trip
/// after the challenge on the same ordered socket ([`Rig::round_trip`]),
/// then nothing reached the fake Station.
#[test]
fn with_the_hook_off_a_local_link_ignores_the_stations_challenge_as_main_does() {
    let rig = Rig::start(Via::Local, false, false);
    let atem_id = rig.atem_id();
    rig.station().require_proof(ASTATION, &atem_id);
    rig.station().on_link(rig.link());
    rig.round_trip();
    rig.within("the challenge ignored", || {
        rig.runtime_log()
            .contains("a host_challenge on a link that isn't a relay identity link was ignored")
    });
    rig.station().serve(rig.link());
    assert!(rig.station().proofs().is_empty(), "nothing answered");
    assert!(!rig.runtime_log().contains("host_challenge answered"));
}

// ── A fresh challenge on the same local authentication (B-1) ──

/// The Station's text when it suspends the account (III.5).
const SUSPENDED_TEXT: &str = "service suspended: account disabled at Agora.Build";
/// The route's line for a proof whose verdict never came (`route.rs`).
const UNANSWERED_PROOF: &str =
    "host_route proof unanswered for 35 s; a fresh challenge is answered from 30 s after that";

/// Waits, on the real clock, until `at`.
fn sleep_until(at: Instant) {
    std::thread::sleep(at.saturating_duration_since(Instant::now()));
}

/// B-1 through Astation's `:8080` proxy (the delegated host-work design
/// III.5), recovered on the same local authentication (session-v1 R9.7b,
/// agreed with Astation, #120 7237859171): the Station, the account
/// suspended, refuses the local link's first proof `service_suspended`; a
/// challenge it sends at once is ignored (within 30 s of that verdict).
/// Restored, it sends a fresh challenge 30 s after the verdict on the same
/// socket; the host answers, the proof verifies, the next page reads and
/// the gate opens. Meanwhile no reconnect (the same socket and the same
/// Astation authentication) and the phone's r9 channel on the link stays
/// open. On the real clock: the route's 30 s is the monotonic clock's,
/// which the debug host clock doesn't move.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_local_proof_refused_service_suspended_recovers_on_a_fresh_challenge_30_s_later() {
    let rig = Rig::full(Via::Local);
    let link = rig.link();
    let atem_id = rig.atem_id();
    let mut r = Router::on(&rig.astation, link);
    let mut phone = Dev::new_via(&mut r, "direct", IDS, &rig.log, PHONE, false);
    {
        let mut station = rig.station();
        station.require_proof(ASTATION, &atem_id);
        station.suspend_at_proof(SUSPENDED_TEXT);
        station.on_link(link);
    }
    // B-1: the proof verified, and the Station refused it for the account.
    let refused = rig.proof_seen(link, 0);
    assert_eq!(
        refused.verdict.as_ref().map(|route| route.host_id.as_str()),
        Ok(HOST)
    );
    rig.within("the suspension's line", || {
        rig.runtime_log().contains(
            "host_route refused through Astation's local link: service_suspended; the link stays",
        )
    });
    let verdict_seen = Instant::now();
    let generation = rig.dump()["station"]["link"]["gen"].clone();
    // A challenge at once: ignored, never queued.
    rig.station().challenge(link);
    rig.within("the early challenge ignored", || {
        rig.runtime_log().contains(
            "host_challenge ignored: within 30 s of the verdict on this authentication's proof",
        )
    });
    rig.station().serve(link);
    assert_eq!(rig.station().proofs().len(), 1, "nothing answered early");
    assert!(!rig.gate_open());
    // Restored: a fresh challenge 30 s after the verdict, the same socket.
    rig.station().restore();
    sleep_until(verdict_seen + Duration::from_millis(30_500));
    rig.station().challenge(link);
    let fresh = rig.proof_seen(link, 1);
    let route = fresh.verdict.clone().expect("the Station verified it");
    assert_eq!(
        (route.host_id.as_str(), route.head),
        (HOST, rig.log.log.head())
    );
    rig.within("the ok's line", || {
        rig.runtime_log().contains(&format!(
            "host_route ok at head {} through Astation's local link",
            route.head.seq
        ))
    });
    // The next page reads and the gate opens.
    rig.cover_and_open();
    // No reconnect: the same socket and Astation authentication.
    assert_eq!(rig.astation.sender().latest(), Some(link));
    let station_link = rig.dump()["station"]["link"].clone();
    assert_eq!(station_link["gen"], generation, "the same authentication");
    assert_eq!(station_link["kind"], "local");
    // The phone's channel on the link is still open.
    phone.send(&mut r, json!({"op": "list"}));
    phone.wait(&mut r, |v| v["op"] == "sessions");
    assert_eq!(rig.station().proofs().len(), 2, "one proof at a time");
}

/// A lost verdict on Astation's local link (Atem's reading, for
/// Astation's confirmation): the Station verifies the link's first proof
/// but its verdict never reaches the host (the forwarding attempt held:
/// the link's calls stay refused). 35 s after the proof the host counts it
/// unanswered (one line, from the pass's own check: nothing came on the
/// link); a fresh challenge within 30 s of that mark is ignored, and one
/// from then is answered, its verdict comes, the next page reads and the
/// gate opens. Never two proofs outstanding, no reconnect. On the real
/// clock.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_local_proof_whose_verdict_is_lost_counts_as_unanswered_after_35_s() {
    let rig = Rig::full(Via::Local);
    let link = rig.link();
    let atem_id = rig.atem_id();
    let challenged = Instant::now();
    {
        let mut station = rig.station();
        station.require_proof(ASTATION, &atem_id);
        station.lose_verdicts(1);
        station.on_link(link);
    }
    let first = rig.proof_seen(link, 0);
    let proof_seen = Instant::now();
    assert!(first.verdict.is_ok(), "{:?}", first.verdict);
    rig.within("the proof unanswered", || {
        rig.runtime_log().contains(UNANSWERED_PROOF)
    });
    assert!(
        challenged.elapsed() >= Duration::from_secs(35),
        "unanswered after {:?}",
        challenged.elapsed()
    );
    // Within 30 s of that mark: ignored.
    rig.station().challenge(link);
    rig.within("the early challenge ignored", || {
        rig.runtime_log().contains(
            "host_challenge ignored: within 30 s of this authentication's proof counting as unanswered",
        )
    });
    rig.station().serve(link);
    assert_eq!(rig.station().proofs().len(), 1, "nothing answered early");
    assert!(!rig.gate_open());
    // From 30 s after the mark: answered, and this verdict comes.
    sleep_until(proof_seen + Duration::from_millis(65_500));
    rig.station().challenge(link);
    let fresh = rig.proof_seen(link, 1);
    assert!(fresh.verdict.is_ok(), "{:?}", fresh.verdict);
    rig.cover_and_open();
    assert_eq!(rig.station().proofs().len(), 2, "one proof at a time");
    assert_eq!(rig.astation.sender().latest(), Some(link), "no reconnect");
    assert_eq!(
        rig.runtime_log().matches(UNANSWERED_PROOF).count(),
        1,
        "logged once"
    );
}

/// Hook off = main, the fresh challenge included (release builds run it
/// too): a local link answers no challenge, so none of the new rule is
/// reachable: a Station's verdict sent anyway, a fresh challenge 30 s after
/// it and 35 s with no verdict get no proof and no line of the local
/// route's. Observed through the link (a round trip after each challenge).
#[test]
fn with_the_hook_off_a_local_link_answers_no_fresh_challenge_either() {
    let rig = Rig::start(Via::Local, false, false);
    let atem_id = rig.atem_id();
    rig.station().require_proof(ASTATION, &atem_id);
    rig.station().on_link(rig.link());
    rig.round_trip();
    let refused = atem_client::host_route::RelayReply::suspended(SUSPENDED_TEXT).unwrap();
    rig.astation.send(rig.link(), refused.to_json().to_string());
    let sent = Instant::now();
    rig.round_trip();
    sleep_until(sent + Duration::from_millis(30_500));
    rig.station().challenge(rig.link());
    rig.round_trip();
    sleep_until(sent + Duration::from_millis(36_000));
    rig.round_trip();
    rig.station().serve(rig.link());
    assert!(rig.station().proofs().is_empty(), "nothing answered");
    let log = rig.runtime_log();
    for never in [
        "host_challenge answered",
        "through Astation's local link",
        "this authentication's proof",
        "proof unanswered",
    ] {
        assert!(!log.contains(never), "{never}\n{log}");
    }
}

// ── A fresh challenge on the same relay connection ──

/// A lost verdict on the relay (session-v1 R9.7b, agreed with Astation,
/// #120 7273981239; the Station's side, Astation PR #268): the relay
/// link's first proof gets no verdict (the Station's admission
/// temporarily unavailable) while Astation, in the room, authenticates
/// the link, and the Station, which serves a link only once a relay proof
/// verified on it, announces nothing: the gate stays closed. 35 s after
/// the proof the host counts it unanswered (one line, from the link's
/// reader: nothing came on the link); a challenge within 30 s of that mark
/// is ignored. 65 s after the proof the Station challenges again on the
/// same socket: the host answers with a relay proof, which verifies; its
/// `host_route_ok` is taken, the Station announces its heads, the host
/// reads the feed and the gate opens. No reconnect (one connection, the
/// same link generation, still Astation's), and the phone's r9 channel on
/// the link stays open. On the real clock (the route's times are the
/// monotonic clock's, which the debug host clock doesn't move): about 70 s.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_relay_proof_whose_verdict_is_lost_recovers_on_a_fresh_challenge_and_the_gate_opens() {
    let rig = Rig::full(Via::Relay);
    let link = rig.link();
    let first = proof_on(&rig, link);
    let proved = Instant::now();
    let head = rig.log.log.head();
    assert_eq!(route_head(&rig.log, &first), Ok(head.seq));
    let atem_id = rig.atem_id();
    assert_eq!(first.2, atem_id);
    let mut r = Router::on(&rig.astation, link);
    let mut phone = Dev::new(&mut r, IDS, &rig.log, PHONE, false);
    {
        let mut station = rig.station();
        station.require_relay_proof(ASTATION, &atem_id);
        station.on_link(link);
    }
    let generation =
        rig.until_station("the Station link", |s| !s["link"].is_null())["link"]["gen"].clone();
    rig.within("the proof unanswered", || {
        rig.runtime_log().contains(UNANSWERED_PROOF)
    });
    assert!(
        proved.elapsed() >= Duration::from_secs(30),
        "unanswered after {:?}",
        proved.elapsed()
    );
    // Within 30 s of that mark: ignored, never queued.
    rig.station().challenge(link);
    rig.within("the early challenge ignored", || {
        rig.runtime_log().contains(
            "host_challenge ignored: within 30 s of this link's proof counting as unanswered",
        )
    });
    rig.station().serve(link);
    assert!(rig.station().proofs().is_empty(), "nothing answered early");
    assert!(rig.station().sent().is_empty(), "no call before a proof");
    assert!(!rig.gate_open());
    // 65 s after the proof: a fresh challenge on the same socket, answered
    // with a relay proof, which verifies.
    sleep_until(proved + Duration::from_millis(65_500));
    rig.station().challenge(link);
    let fresh = rig.proof_seen(link, 0);
    let route = fresh.verdict.clone().expect("the Station verified it");
    assert_eq!((route.host_id.as_str(), route.head), (HOST, head));
    rig.within("the ok's line", || {
        rig.runtime_log()
            .contains(&format!("host_route ok at head {}", head.seq))
    });
    // The Station serves the link: the feed read, the gate open.
    rig.cover_and_open();
    // No reconnect: the same socket and link generation, still Astation's.
    assert_eq!(rig.astation.sender().latest(), Some(link));
    let station_link = rig.dump()["station"]["link"].clone();
    assert_eq!(station_link["gen"], generation, "the same link generation");
    assert_eq!(station_link["kind"], "relay");
    // The phone's channel on the link is still open.
    phone.send(&mut r, json!({"op": "list"}));
    phone.wait(&mut r, |v| v["op"] == "sessions");
    assert_eq!(rig.station().proofs().len(), 1, "one fresh proof");
    assert_eq!(
        rig.runtime_log().matches(UNANSWERED_PROOF).count(),
        1,
        "logged once"
    );
}

// ── An identity change while Astation authenticates the link again ──

/// Astation's item 15 (#120) across a re-authentication, on the relay
/// (Astation in the room) and on Astation's local `:8080` link (the
/// Station requiring the host's proof through its proxy). `atem pair
/// verify` on the live link moves the pairing to trust generation 2 before
/// its `verifyCommit` (`OpCall::Rebind`); the code is refused, so the
/// ceremony ends with no new list or key, and nothing reads the host's
/// identity again on the live link: it hasn't moved. Then Astation
/// authenticates the link again and holds its answer (the link offline,
/// its Station link down), and in that window the trust generation alone
/// moves: the device list re-pinned in trust generation 2 with the same
/// `host_channel_key` (the same account, device, genesis and key; on the
/// relay the old socket's proof still verifies against the grown list)
/// and the device verified again, as a `deviceVerified` still in flight
/// leaves them. The move counts against the re-authenticating socket.
/// Once Astation answers, the link comes back on that socket with the
/// Station's `heads` right behind it (and on the local link a fresh
/// challenge): nothing is asked, acknowledged or proved there, and the link
/// reconnects once, after Astation's answer. The new
/// socket proves itself at the grown list's head and the new identity's
/// store reads the feed from 0 before the gate opens; its acks are trust
/// generation 2's.
fn an_identity_moving_in_a_reauthentication_window(via: Via) {
    let mut rig = Rig::full(via);
    let old_link = rig.link();
    let connections = rig.astation.sender();
    let old_head = rig.log.log.head().seq;
    let seed = secret("control feed host");
    let old_proof = match via {
        Via::Relay => Some(proof_on(&rig, old_link)),
        _ => {
            let atem_id = rig.atem_id();
            rig.station().require_proof(ASTATION, &atem_id);
            rig.station().on_link(old_link);
            assert!(rig.proof_seen(old_link, 0).verdict.is_ok());
            None
        }
    };
    rig.cover_and_open();
    let verify = start_reverify(&rig);
    end_reverify(&rig, verify, old_link);
    rig.two_passes();
    assert_eq!(rig.feed()["identity_moves"], 0, "{}", rig.feed());
    // Astation authenticates the link again, its answer held: the window.
    *rig.astation.auth.lock().unwrap() = AuthReply::Withhold;
    auth_required_again(&rig, 0xc);
    rig.until_station("the Station link down", |s| s["link"].is_null());
    // The trust generation alone moves in the window.
    rig.log.add_host(HOST, 2, &seed);
    write_pin(&rig.sandbox.config(), &rig.log, HOST, 2, &seed);
    support::astation::write_verified_trust(&rig.sandbox.config(), ACCOUNT, HOST);
    rig.station().set_log(&rig.log);
    let opened = format!("device list: opened at seq {} for {HOST}", old_head + 1);
    rig.within("the re-pinned list", || rig.runtime_log().contains(&opened));
    let feed = rig.until_feed("the move, in the window", |f| f["identity_moves"] == 1);
    assert_eq!(feed["identity_moved"], true, "{feed}");
    assert!(
        rig.dump()["station"]["link"].is_null(),
        "still in the window"
    );
    // Astation answers: the link back on the same socket, the Station's
    // `heads` right behind.
    *rig.astation.auth.lock().unwrap() = AuthReply::Authenticated;
    let sent_before = rig.station().sent_on(old_link).len();
    // Through Astation's local link the Station challenges the old socket
    // again, right behind the answer (read with it, before the pass that
    // reconnects): never answered there.
    let answer = support::astation::authenticated().to_string();
    match via {
        Via::Local => rig.station().challenge_behind(old_link, answer),
        _ => rig.astation.send(old_link, answer),
    }
    rig.station().heads_now();
    // The link reconnects, once, after Astation's answer.
    let new_link = rig.next_link(old_link);
    assert_eq!(new_link, old_link + 1, "no other connection between");
    assert!(
        rig.runtime_log()
            .contains("this host's identity changed on its Astation link; reconnecting")
    );
    rig.station().serve(old_link);
    assert_eq!(
        rig.station().sent_on(old_link).len(),
        sent_before,
        "nothing asked or acknowledged on the old association"
    );
    if via == Via::Local {
        rig.within("the old socket's challenge ignored", || {
            rig.runtime_log().contains(IDENTITY_IGNORED)
        });
    }
    rig.link.set(new_link);
    rig.station().reassociate(2, new_link);
    // The new socket proves itself at the grown list's head.
    match old_proof {
        Some(old_proof) => {
            let new_proof = proof_on(&rig, new_link);
            assert_eq!(route_head(&rig.log, &new_proof), Ok(old_head + 1));
            assert_eq!(
                route_head(&rig.log, &old_proof),
                Ok(old_head),
                "the same key: the old proof alone doesn't tell"
            );
            rig.station().on_link(new_link);
        }
        None => {
            let seen = rig.station().proofs().len();
            rig.station().on_link(new_link);
            let new_proof = rig.proof_seen(new_link, seen);
            assert_eq!(
                new_proof.verdict.as_ref().map(|route| route.head.seq),
                Ok(old_head + 1)
            );
            assert_eq!(
                rig.station()
                    .proofs()
                    .iter()
                    .filter(|proof| proof.link == old_link)
                    .count(),
                1,
                "one proof on the old socket: the challenge after the window unanswered"
            );
        }
    }
    // The new identity's store reads the feed from 0, then the gate opens.
    rig.clock.add_mono(1_000);
    let from_0 = {
        let mut station = rig.station();
        station.heads_now();
        station.hold_call(new_link)
    };
    assert_eq!(sync_of(&from_0), rig.sync(0));
    rig.two_passes();
    assert!(!rig.gate_open(), "closed until the read");
    rig.station().answer_held(from_0).unwrap();
    rig.serve_until("the new store read", |rig| {
        rig.cursor() == Some(1) && rig.gate_open()
    });
    let acks: Vec<ControlAck> = rig
        .station()
        .sent_on(new_link)
        .iter()
        .filter_map(|bytes| match ToStation::decode(bytes.as_bytes()) {
            Ok(ToStation::ControlAck(ack)) => Some(ack),
            _ => None,
        })
        .collect();
    assert!(!acks.is_empty());
    assert!(acks.iter().all(|ack| ack.host_trust_gen == 2), "{acks:?}");
    // Once: no third connection, after 2 s more for a late one.
    let quiet = Instant::now() + Duration::from_secs(2);
    while let Ok(event) = rig
        .astation
        .events
        .recv_timeout(quiet.saturating_duration_since(Instant::now()))
    {
        assert!(
            !matches!(event, Event::Authenticated(n) if n > new_link),
            "reconnected again"
        );
    }
    assert_eq!(
        connections.latest(),
        Some(new_link),
        "two connections in all"
    );
    assert_eq!(rig.feed()["identity_moves"], 1, "{}", rig.feed());
    assert_eq!(rig.feed()["identity_moved"], false, "{}", rig.feed());
}

/// [`an_identity_moving_in_a_reauthentication_window`] on the relay.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_trust_generation_moving_while_astation_reauthenticates_the_relay_link_reconnects_it() {
    an_identity_moving_in_a_reauthentication_window(Via::Relay);
}

/// [`an_identity_moving_in_a_reauthentication_window`] on Astation's local
/// link.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_trust_generation_moving_while_astation_reauthenticates_the_local_link_reconnects_it() {
    an_identity_moving_in_a_reauthentication_window(Via::Local);
}
