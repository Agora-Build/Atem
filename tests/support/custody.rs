//! What the unlock custody binary tests share (#234; the custody plan's
//! rows 7 and 9: `tests/custody_plumbing_binary.rs`,
//! `tests/custody_binary.rs`): a verified host with a pinned device list
//! (the Mac a custodian), its keys pinned in `cred/state.json` and a sealed
//! file under [`OLD_KID`], the real cred agent started on its profile and
//! unlocked with that file's key (`load_unlocked`, as a verification
//! does), and the real runtime (custody runs in every build since the
//! cutover, the custody plan's row 13, on a host with a pinned list),
//! reaching a fake Station
//! (tests/support/station.rs, the shared core's reference custody store)
//! through the relay identity room with Astation in it (the relay route
//! proof required) or a routed relay link. The host's state is read from the debug state dump,
//! the agent's from its own `custody_status`; the host clock is the debug
//! one, moved by the tests, never waited for.
use super::Sandbox;
use super::astation::{
    ASTATION, AuthReply, Ceremony, Event, FakeAstation, RelayEvent, Reply, write_verified_pairing,
};
use super::delegated::{WAIT, hosting_toml, private, replace};
use super::host_clock::HostClock;
use super::r9::write_pin;
use super::r9log::{TestLog, secret};
use super::station::FakeStation;
use atem_client::account_key::SignedStatement;
use atem_client::custody::CustodyObject;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use std::io::{BufRead, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, mpsc};
use std::time::{Duration, Instant};

pub const ACCOUNT: &str = "acct-custody";
pub const HOST: &str = "host-custody";
/// The custody puts' window for an answer (`sync::SYNC_TIMEOUT_MS`).
pub const PUT_DEADLINE: u64 = 35_000;
/// A day of the host clock.
pub const DAY: u64 = 86_400_000;
/// The sealed file the host starts with, and its key.
pub const OLD_KID: &str = "0a1b2c3d";
pub const OLD_KEY: [u8; 32] = [0x64; 32];

/// This device's keys (pinned by the verification, held by the agent).
const DEVICE: [u8; 32] = [0x61; 32];
const DEVICE_SIGN: [u8; 32] = [0x62; 32];

/// The host's unlock-auth seed: `TestLog::custody_copy`'s for this host, so
/// its copies (a forgery's) name the same key.
fn unlock_seed() -> [u8; 32] {
    secret(&format!("{HOST} unlock auth"))
}

pub fn host_seed() -> [u8; 32] {
    secret("custody host")
}

/// How the host reaches its Station.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Via {
    /// Astation as a paired host meets it (one fake,
    /// `FakeAstation::start_with_relay`): the relay identity room with
    /// Astation in it, the Station's challenge at connect (a paired host
    /// connects only through the relay: the owner's decision of
    /// 2026-12-20), and its local link, which only an unpaired host's
    /// `atem pair` (or a host with no list pinned) uses.
    Astation,
    /// The relay, routed on the host's route proof, no Astation (§R9.7b).
    Routed,
}

/// How a rig starts.
#[derive(Clone, Debug)]
pub struct Setup {
    pub via: Via,
    /// The list is pinned at the start (else the test pins it).
    pub pinned: bool,
    /// A `runtime.toml` with a profile (the fake
    /// Claude).
    pub hosting: bool,
    /// The cred agent started and unlocked.
    pub agent: bool,
    /// Native managers besides the Mac (P-256: custodians).
    pub managers: Vec<&'static str>,
    /// An unpaired profile that `atem pair` pairs (the custody plan's row
    /// 12): no pairing, keys, pin or link at the start; its `atem_id` is
    /// `HOST`, Astation grants a pairing's session, and the test runs the
    /// ceremony and gives the Station the account's list.
    pub pairing: bool,
    /// The host trust generation the Station associates the host's links
    /// with.
    pub generation: u64,
    /// A host paired before unlock custody (the custody plan's row 13): its
    /// keys and pins with no custody state in `cred/state.json`.
    pub before_custody: bool,
}

impl Setup {
    /// A pinned list, the agent unlocked, through `via`.
    pub fn custody(via: Via) -> Setup {
        Setup {
            via,
            pinned: true,
            hosting: false,
            agent: true,
            managers: Vec::new(),
            pairing: false,
            generation: 1,
            before_custody: false,
        }
    }

    /// An unpaired profile `atem pair` pairs in
    /// `generation` through Astation's local link (`Setup::pairing`); the
    /// paired host then connects through the relay.
    pub fn pairing(generation: u64) -> Setup {
        Setup {
            via: Via::Astation,
            pinned: false,
            hosting: false,
            agent: false,
            managers: Vec::new(),
            pairing: true,
            generation,
            before_custody: false,
        }
    }
}

pub struct Rig {
    pub sandbox: Sandbox,
    pub astation: FakeAstation,
    relay_events: Option<mpsc::Receiver<RelayEvent>>,
    /// The account's device list: pinned at the start, then grown where the
    /// Station has more.
    pub log: TestLog,
    pub station: Arc<Mutex<FakeStation>>,
    pub clock: HostClock,
    runtime: Option<Child>,
    agent: Option<Child>,
    pub link: u64,
    pub via: Via,
    relay_url: String,
}

/// The runtime.log lines of the reconnects of its relay link the runtime
/// makes by itself so that the link proves its route (the App's
/// `route_reconnect_due` and `identity_reconnect_due`).
const RECONNECTS: [&str; 2] = [
    "atem runtime: r9: relay link reconnecting to prove its route",
    "atem runtime: this host's identity changed on its Astation link; reconnecting",
];

impl Rig {
    pub fn start(setup: Setup) -> Rig {
        let sandbox = Sandbox::new();
        let mut log = TestLog::genesis(ACCOUNT, &secret("custody astation"));
        if setup.pairing {
            assert_eq!(setup.via, Via::Astation, "a pairing rig is Astation's");
            // Top-level keys first: the sandbox's config opens a table.
            let path = sandbox.config().join("config.toml");
            let text = std::fs::read_to_string(&path).unwrap();
            std::fs::write(&path, format!("atem_id = \"{HOST}\"\n{text}")).unwrap();
        } else {
            write_verified_pairing(&sandbox.config(), ACCOUNT, HOST, 1);
            log.add_host(HOST, 1, &host_seed());
            for device in &setup.managers {
                log.add_native(device, &["control", "manage", "view"]);
            }
            if setup.pinned {
                write_pin(&sandbox.config(), &log, HOST, 1, &host_seed());
            }
            write_custody_keys(&sandbox, setup.before_custody);
        }
        if setup.hosting {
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
                &hosting_toml(&sandbox.home, &env_file),
            );
        }
        let head = log.log.head();
        let head = json!({"seq": head.seq, "hash": head.hash.to_hex()});
        let (astation, relay_events) = match setup.via {
            Via::Astation => {
                let astation = FakeAstation::start_with_relay();
                if setup.pairing {
                    // `atem pair`'s pairing-code `auth` is granted a session.
                    *astation.auth.lock().unwrap() = AuthReply::Grant {
                        session_id: "session-1".into(),
                        token: "token-1".into(),
                    };
                }
                (astation, None)
            }
            Via::Routed => {
                let (relay, events) = FakeAstation::start_relay(move |_| Reply::Ok {
                    host_id: HOST.into(),
                    head: head.clone(),
                });
                (relay, Some(events))
            }
        };
        let relay_url = match setup.via {
            Via::Astation => astation.relay_base(),
            Via::Routed => astation.url.clone(),
        };
        // Made before the runtime: it takes the host's calls from the
        // start; its `heads` only when a test says.
        let mut station = FakeStation::new(&astation, &relay_url, &log, HOST, setup.generation);
        station.silence_heads(true);
        let clock = HostClock::start(sandbox.dir.path(), "host-clock");
        for dir in ["faults", "membership"] {
            std::fs::create_dir_all(sandbox.dir.path().join(dir)).unwrap();
        }
        let mut rig = Rig {
            sandbox,
            astation,
            relay_events,
            log,
            station: Arc::new(Mutex::new(station)),
            clock,
            runtime: None,
            agent: None,
            link: 0,
            via: setup.via,
            relay_url,
        };
        if setup.agent {
            rig.start_agent();
            rig.unlock();
        }
        rig.runtime = Some(rig.spawn());
        if setup.pairing {
            // An unpaired runtime has no link until `atem pair` makes one,
            // and `atem pair` must find this runtime: with none listening it
            // starts its own, which knows no fake Astation.
            let socket = rig.sandbox.config().join("runtime.socket");
            let deadline = Instant::now() + WAIT;
            while !socket.exists() {
                assert!(Instant::now() < deadline, "the runtime never listened");
                std::thread::sleep(Duration::from_millis(20));
            }
        } else {
            rig.link = rig.next_link(0);
        }
        rig
    }

    /// Pins the test's device list while the runtime runs (as a
    /// verification does).
    pub fn pin(&self) {
        write_pin(&self.sandbox.config(), &self.log, HOST, 1, &host_seed());
    }

    /// `atem runtime` with the rig's hooks, its output appended to
    /// `runtime.log`; it reads credentials from `station.json` when that is
    /// written by then.
    fn spawn(&self) -> Child {
        let output = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.sandbox.dir.path().join("runtime.log"))
            .unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_atem"));
        command.env_clear();
        let local = match self.via {
            Via::Astation => self.astation.url.clone(),
            Via::Routed => "ws://127.0.0.1:1/ws".into(),
        };
        let credentials = self.sandbox.config().join("station.json");
        if credentials.exists() {
            command.env("ATEM_TEST_CRED_STATION", credentials);
        }
        command
            .arg("runtime")
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.sandbox.home)
            .env("ATEM_SERVICE", "off")
            .env("XDG_RUNTIME_DIR", &self.sandbox.run)
            .env("ASTATION_WS", local)
            .env("ASTATION_RELAY_URL", &self.relay_url)
            .env("ATEM_TEST_STATE_DUMP", self.dump_file())
            .env("ATEM_TEST_HOST_CLOCK", &self.clock.path)
            .env("ATEM_TEST_PTY_FAULTS", self.faults())
            .env("ATEM_TEST_MEMBERSHIP_FAULTS", self.membership_dir())
            .stdin(Stdio::null())
            .stdout(output.try_clone().unwrap())
            .stderr(output)
            .spawn()
            .unwrap()
    }

    /// The runtime's debug faults' directory (its crash points' markers).
    pub fn faults(&self) -> PathBuf {
        self.sandbox.dir.path().join("faults")
    }

    /// The device-list hooks' directory (`carry.json`).
    pub fn membership_dir(&self) -> PathBuf {
        self.sandbox.dir.path().join("membership")
    }

    /// Arms the runtime crash point `name` (used once).
    pub fn arm(&self, name: &str) {
        private(&self.faults().join(name), "");
    }

    /// Waits for the runtime to die at an armed crash point, then starts it
    /// again (the cred agent, another process, goes on) and waits for its
    /// new link.
    pub fn restart_after_crash(&mut self, point: &str) {
        let mut child = self.runtime.take().expect("a runtime");
        let deadline = Instant::now() + WAIT;
        loop {
            self.station().serve(self.link);
            if child.try_wait().unwrap().is_some() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the runtime never reached {point}\n{}",
                self.log_tail()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            self.runtime_log()
                .contains(&format!("test hook: killed {point}")),
            "{}",
            self.log_tail()
        );
        self.runtime = Some(self.spawn());
        self.link = self.next_link(self.link);
    }

    /// Kills the runtime (SIGKILL) and starts it again (the cred agent, another
    /// process, goes on), then waits for its new link.
    pub fn restart_runtime(&mut self) {
        self.stop_runtime();
        self.start_runtime();
    }

    /// Kills the runtime (SIGKILL); the cred agent goes on.
    pub fn stop_runtime(&mut self) {
        if let Some(mut child) = self.runtime.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    /// Starts the runtime (after `stop_runtime`) and waits for its link.
    pub fn start_runtime(&mut self) {
        self.start_without_link();
        self.until_linked();
    }

    /// Starts the runtime alone: Astation can't be reached
    /// ([`FakeAstation::reachable`]).
    pub fn start_without_link(&mut self) {
        self.runtime = Some(self.spawn());
    }

    /// Waits for the runtime's new link.
    pub fn until_linked(&mut self) {
        self.link = self.next_link(self.link);
    }

    /// What the Station answers this host of itself from now on: no
    /// credential, and `lock` as its newest lock statement. For a runtime that
    /// starts after the first one.
    pub fn station_has(&self, lock: Option<&SignedStatement>) {
        let mut device = json!({"v": 1, "directory": null, "grants": []});
        if let Some(lock) = lock {
            device["lock"] = lock.to_json();
        }
        replace(
            &self.sandbox.config().join("station.json"),
            &json!({"device": [device]}).to_string(),
        );
    }

    /// Writes a plain `device_keys` file (a fresh pairing's, before its
    /// first custody rotation): its content isn't read by custody.
    pub fn write_plain_keys(&self) {
        private(
            &super::profile::CredPaths::in_dir(&self.sandbox.config()).device_keys,
            "{}",
        );
    }

    /// Whether the plain `device_keys` file is on disk.
    pub fn plain_keys(&self) -> bool {
        super::profile::CredPaths::in_dir(&self.sandbox.config())
            .device_keys
            .exists()
    }

    /// The rotations begun so far, by runtime.log (`(epoch, reason)` text).
    pub fn begun(&self) -> Vec<String> {
        self.custody_lines()
            .into_iter()
            .filter(|l| l.contains(") begun ("))
            .collect()
    }

    /// The runtime's next link after `after` (a connection number): the
    /// one Astation authenticated, or the one the relay routed.
    pub fn next_link(&self, after: u64) -> u64 {
        let deadline = Instant::now() + WAIT;
        let left = || deadline.saturating_duration_since(Instant::now());
        match self.via {
            Via::Astation => loop {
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

    pub fn dump_file(&self) -> PathBuf {
        self.sandbox.dir.path().join("state.json")
    }

    /// The host's state after its last pass (the debug state dump).
    pub fn dump(&self) -> Value {
        std::fs::read(self.dump_file())
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or(Value::Null)
    }

    pub fn runtime_log(&self) -> String {
        std::fs::read_to_string(self.sandbox.dir.path().join("runtime.log")).unwrap_or_default()
    }

    /// The runtime.log lines unlock custody wrote.
    pub fn custody_lines(&self) -> Vec<String> {
        self.runtime_log()
            .lines()
            // Each line starts with a UTC time (`2026-12-22T19:14:01.520Z `).
            .filter_map(|l| {
                l.split_once(' ')
                    .map_or(l, |(_, rest)| rest)
                    .strip_prefix("atem runtime: unlock custody: ")
            })
            .map(str::to_string)
            .collect()
    }

    fn log_tail(&self) -> String {
        let log = self.runtime_log();
        let tail: Vec<_> = log.lines().rev().take(30).collect();
        format!(
            "custody: {}\nstation: {}\nlog (newest first):\n{}",
            self.dump()["custody"],
            self.dump()["station"],
            tail.join("\n")
        )
    }

    pub fn station(&self) -> MutexGuard<'_, FakeStation> {
        self.station.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Waits up to a minute for `done`, the Station serving the host's
    /// link meanwhile; a timeout shows the host's custody and Station state
    /// and the end of its log.
    #[track_caller]
    pub fn serve_until(&self, what: &str, mut done: impl FnMut(&Rig) -> bool) {
        let deadline = Instant::now() + WAIT;
        loop {
            self.station().serve(self.link);
            if done(self) {
                return;
            }
            if Instant::now() >= deadline {
                panic!("timed out waiting for {what}\n{}", self.log_tail());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Serves the host's link for `ms`, for what must not happen.
    pub fn serve_for(&self, ms: u64) {
        let deadline = Instant::now() + Duration::from_millis(ms);
        while Instant::now() < deadline {
            self.station().serve(self.link);
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// The Station requires the host's relay route proof (the paired
    /// host's link, the relay identity room's challenge at connect), and
    /// serves the link until that proof verified (and the host announced
    /// `announced`).
    pub fn prove(&self, announced: &[&str]) {
        let atem_id = super::station::atem_id(&self.sandbox.config());
        self.station().require_relay_proof(ASTATION, &atem_id);
        super::station::serve_until_verified(&self.station, self.link, announced);
    }

    /// The Station serves the host's relay link until its route proof
    /// verified (at most a minute): on the rig's link, or on a later one
    /// the runtime reconnected to by itself, the rig's link from then on.
    /// For a link the runtime brought up itself after a pairing. A pass
    /// that reads the pin while the pairing still writes it (its key there,
    /// the list not yet) takes the host as paired with a list that doesn't
    /// open: the local link gives way at once, and the relay link that
    /// follows can't answer its challenge. Once the list opens, the runtime
    /// reconnects that link, once, to prove its route (session-v1 R9.7b),
    /// and says so in runtime.log ([`RECONNECTS`], with the identity
    /// reconnect of host-work-v1 §11.4). A proof on a later link with no
    /// such line fails, with the log.
    #[track_caller]
    pub fn serve_until_proved(&mut self) {
        let deadline = Instant::now() + WAIT;
        loop {
            let proved = {
                let mut station = self.station();
                station.serve(self.link);
                let links: Vec<u64> = station.proofs().iter().map(|p| p.link).collect();
                links
                    .into_iter()
                    .rev()
                    .find(|link| *link >= self.link && station.verified(*link))
            };
            if let Some(link) = proved {
                if link != self.link {
                    let log = self.runtime_log();
                    assert!(
                        RECONNECTS.iter().any(|line| log.contains(line)),
                        "the route was proved on connection {link}, not on {}, and the runtime reconnected for no reason of its own\n{}",
                        self.link,
                        self.log_tail()
                    );
                    self.link = link;
                }
                return;
            }
            assert!(
                Instant::now() < deadline,
                "no relay link from connection {} on proved its route: proofs {:?}\n{}",
                self.link,
                self.station().proofs(),
                self.log_tail()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// The Station's `heads` on the host's link now (its feed's head and its
    /// device list's).
    pub fn heads(&self) {
        let mut station = self.station();
        station.serve(self.link);
        station.heads_now();
    }

    /// The pinned device list's head `seq`, as written.
    pub fn head(&self) -> u64 {
        let path = self.sandbox.config().join("pairing/membership.json");
        let state: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        state["head"]["seq"].as_u64().unwrap()
    }

    /// The Station's list is the test's now, announced, and served until
    /// the host's own fetch brought its list there.
    pub fn announce_and_fetch(&self) {
        let seq = self.log.log.head().seq;
        self.station().set_log(&self.log);
        // Announced again each half second: the host paces the fetches a
        // `heads` starts (one a second), as the Station repeats its `heads`.
        let mut next = Instant::now();
        self.serve_until(&format!("the host's list at {seq}"), |rig| {
            if Instant::now() >= next {
                rig.heads();
                next = Instant::now() + Duration::from_millis(500);
            }
            rig.head() >= seq
        });
    }

    /// The `op` of every Station call the host sent so far, as its bytes
    /// name it (a call that doesn't read included: `"?"`).
    pub fn ops(&self) -> Vec<String> {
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

    /// How many custody puts the host sent so far.
    pub fn puts(&self) -> usize {
        self.ops().iter().filter(|op| *op == "custody_put").count()
    }

    /// The custody answers the Station made so far, by outcome.
    pub fn outcomes(&self) -> Vec<String> {
        self.station()
            .custody_answers()
            .iter()
            .map(|(_, r)| r.outcome.as_str().to_string())
            .collect()
    }

    /// The copy the Station holds for `device`.
    pub fn slot(&self, device: &str) -> Option<CustodyObject> {
        self.station()
            .custody_slot(HOST, device)
            .map(|bytes| CustodyObject::parse(&bytes).unwrap())
    }

    /// `device`'s read of its copy at the Station, with its own `enc_key`
    /// (the shared core's reader, at the Station's list): the key it opens.
    pub fn open(&self, device: &str) -> [u8; 32] {
        let bytes = self
            .station()
            .custody_slot(HOST, device)
            .expect("a copy for the custodian");
        let opened = atem_client::custody::read_copy(
            &bytes,
            &self.log.log,
            device,
            None,
            self.clock.wall(),
            &self.log.keys,
            &super::r9log::enc(device),
        )
        .unwrap_or_else(|refusal| panic!("{device} can't open its copy: {refusal:?}"));
        *opened.storage_key
    }

    /// The host-work store, if it exists.
    pub fn db(&self) -> Option<rusqlite::Connection> {
        super::open_store(&self.sandbox.config().join("runtime/host-work.sqlite"))
    }

    // ------------------------------------------------- the cred agent

    /// Starts the cred agent on the sandbox's profile and waits for its
    /// socket, its output kept in `cred-agent.log`: an agent that exits
    /// without its socket answering fails the test at once, with why.
    pub fn start_agent(&mut self) {
        let log = self.sandbox.dir.path().join("cred-agent.log");
        let output = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log)
            .unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_atem"))
            .arg("cred-agent")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.sandbox.home)
            .env("ATEM_SERVICE", "off")
            .env("XDG_RUNTIME_DIR", &self.sandbox.run)
            .stdin(Stdio::null())
            .stdout(output.try_clone().unwrap())
            .stderr(output)
            .spawn()
            .unwrap();
        self.agent = Some(child);
        let socket = super::profile::agent_sock(&self.sandbox.run);
        let deadline = Instant::now() + WAIT;
        loop {
            // Asked before the socket: an agent that exits because another
            // one serves the profile leaves that one answering.
            let exited = self.agent.as_mut().unwrap().try_wait().unwrap();
            if UnixStream::connect(&socket).is_ok() {
                return;
            }
            assert!(
                exited.is_none() && Instant::now() < deadline,
                "the cred agent's socket never answered (the agent {}); its output:\n{}\nthe runtime's state and log:\n{}",
                exited.map_or("still runs".into(), |status| format!("exited, {status}")),
                std::fs::read_to_string(&log).unwrap_or_default(),
                self.log_tail()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Stops the cred agent (its keys and its live rotation go with it).
    pub fn stop_agent(&mut self) {
        if let Some(mut child) = self.agent.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    /// One request to the agent, its reply line.
    pub fn ask(&self, request: Value) -> Value {
        let socket = super::profile::agent_sock(&self.sandbox.run);
        let stream = UnixStream::connect(&socket).expect("the cred agent");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut line = request.to_string();
        line.push('\n');
        (&stream).write_all(line.as_bytes()).unwrap();
        let mut reply = String::new();
        std::io::BufReader::new(&stream)
            .read_line(&mut reply)
            .unwrap();
        serde_json::from_str(&reply).unwrap()
    }

    /// The agent unlocked with the current file's key, as a verification
    /// or an unlock leaves it.
    pub fn unlock(&self) {
        self.unlock_with(OLD_KID, &OLD_KEY);
    }

    pub fn unlock_with(&self, kid: &str, key: &[u8; 32]) {
        let loaded = self.ask(json!({
            "op": "load_unlocked", "v": 2, "device_id": HOST,
            "device": STANDARD.encode(DEVICE), "device_sign": STANDARD.encode(DEVICE_SIGN),
            "unlock_auth": STANDARD.encode(unlock_seed()), "storage_kid": kid,
            "storage_key": STANDARD.encode(key),
        }));
        assert_eq!(loaded["ok"], true, "{loaded}");
    }

    /// The agent's `custody_status` reply.
    pub fn custody_status(&self) -> Value {
        let status = self.ask(json!({"op": "custody_status", "v": 2}));
        assert_eq!(status["ok"], true, "{status}");
        status["reply"].clone()
    }

    /// Serves until the agent's last complete rotation is `epoch` and the
    /// runtime said so (its line comes once it read the agent's answer).
    #[track_caller]
    pub fn until_complete(&self, epoch: u64) {
        let of_epoch = format!("custody epoch {epoch} (");
        let said = |l: &String| l.starts_with(&of_epoch) && l.contains(") complete");
        self.serve_until(&format!("custody epoch {epoch} complete"), |rig| {
            rig.custody_status()["last_complete"]["epoch"] == epoch
                && rig.custody_lines().iter().any(said)
        });
    }

    /// The storage kid of the cred file `name` (`device_keys.sealed`,
    /// `.next`, `.prev`), if it exists.
    pub fn kid_of(&self, name: &str) -> Option<String> {
        let path = self.sandbox.config().join("cred").join(name);
        let text = std::fs::read_to_string(path).ok()?;
        let value: Value = serde_json::from_str(&text).ok()?;
        value["storage_kid"].as_str().map(str::to_string)
    }

    /// `atem status`'s `Custody:` line, if it shows one.
    pub fn status_custody(&self) -> Option<String> {
        let (out, err, _) = self.sandbox.atem(&["status"]);
        assert!(out.contains("Local agents:"), "{out}{err}");
        out.lines()
            .find_map(|l| l.strip_prefix("Custody:"))
            .map(|l| l.trim().to_string())
    }

    /// `atem status`'s `Custody:` line once it satisfies `want`, waited
    /// for (a passive look at a busy runtime may miss its 500 ms).
    #[track_caller]
    pub fn custody_line(&self, what: &str, want: impl Fn(&str) -> bool) -> String {
        let mut line = None;
        self.serve_until(&format!("atem status: {what}"), |rig| {
            line = rig.status_custody().filter(|l| want(l));
            line.is_some()
        });
        line.unwrap()
    }

    /// Moves the host's clocks (wall, monotonic and so `D`) a day on.
    pub fn a_day_later(&self) {
        self.clock.advance(DAY);
    }

    /// A carriage of `entries` applied as the runtime's own fetch (the
    /// device-list hook), and the line it wrote.
    pub fn carry(&self, entries: Vec<Value>) -> String {
        let carried = self.membership_dir().join("carried");
        let _ = std::fs::remove_file(&carried);
        replace(
            &self.membership_dir().join("carry.json"),
            &json!({"entries": entries}).to_string(),
        );
        let mut line = String::new();
        self.serve_until("the carriage applied", |_| {
            line = std::fs::read_to_string(&carried).unwrap_or_default();
            line.ends_with('\n')
        });
        line
    }
}

/// The next message of type `kind` the runtime sent the fake Astation, and
/// its link; the types of the messages before it go to `seen`.
#[track_caller]
fn astation_saw(rig: &Rig, kind: &str, seen: &mut Vec<String>) -> (u64, Value) {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match rig.astation.events.recv_timeout(left) {
            Ok(Event::Message(link, value)) if value["type"] == kind => return (link, value),
            Ok(Event::Message(_, value)) => {
                seen.push(value["type"].as_str().unwrap_or_default().to_owned())
            }
            Ok(_) => {}
            Err(_) => panic!("Astation never got {kind} (got {seen:?})"),
        }
    }
}

/// `atem pair` through the real binary on the rig's unpaired profile (the
/// custody plan's row 12): the
/// pairing-code link Astation grants, the ceremony on it (the account's
/// list grown with this host's `add_host` and `host_enc_key`), the codes
/// confirmed, the certificate sent; then the Station serves the account's
/// list and requires the relay proof, and the runtime's next link that
/// proves its route becomes the rig's: the operation's local link is
/// dropped once it ended (a paired host connects only through the relay:
/// the owner's decision of 2026-12-20), and the relay link proves its route
/// at connect. Another link Astation authenticates may come in between
/// under load (a local one, which never proves), so the rig's link is the
/// first relay link after the pairing's that Astation authenticated; the
/// runtime may still reconnect it once to prove its route, and
/// [`Rig::serve_until_proved`] then moves the rig's link to the one that
/// proves. The CLI, the reveal, and the types of what the runtime sent
/// Astation meanwhile.
pub fn pair(
    rig: &mut Rig,
    ceremony: &mut Ceremony,
    env: &[(&str, &str)],
) -> (super::Frontend, Value, Vec<String>) {
    let mut cli = rig.sandbox.spawn(&["pair"], &rig.sandbox.home, env);
    let mut seen = Vec::new();
    let (link, commit) = astation_saw(rig, "verifyCommit", &mut seen);
    rig.astation
        .send(link, ceremony.verify_keys(&commit["data"]).to_string());
    let (_, reveal) = astation_saw(rig, "verifyReveal", &mut seen);
    let (certificate, _) = ceremony
        .device_verified(&reveal["data"], true)
        .unwrap_or_else(|e| panic!("Astation refuses the reveal: {e}"));
    cli.shows("Does the code on your Astation device match? Type y or n:");
    cli.send(b"y\r");
    rig.astation.send(link, certificate.to_string());
    std::mem::swap(&mut rig.log, &mut ceremony.log);
    rig.station().set_log(&rig.log);
    rig.station().require_relay_proof(ASTATION, HOST);
    let deadline = Instant::now() + Duration::from_secs(60);
    let relay_links = rig.astation.relay_nonces();
    rig.link = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match rig.astation.events.recv_timeout(left) {
            // A relay identity room's link: the Station's challenge went
            // there at connect, its nonce kept until the Station judged a
            // proof answering it.
            Ok(Event::Authenticated(n))
                if n > link
                    && (relay_links.lock().unwrap().contains_key(&n)
                        || rig.station().proofs().iter().any(|p| p.link == n)) =>
            {
                break n;
            }
            Ok(Event::Message(_, value)) => {
                seen.push(value["type"].as_str().unwrap_or_default().to_owned())
            }
            Ok(_) => {}
            Err(_) => panic!(
                "the runtime's relay link never came up after the pairing\n{}\n{}",
                cli.written(),
                rig.runtime_log()
            ),
        }
    };
    (cli, reveal, seen)
}

/// An earlier pairing's leftovers on an unpaired profile (the custody plan's
/// row 12): `pairing/trust_gen` at `trust_gen` (`atem unpair` keeps it), a
/// sealed file under [`OLD_KID`], its unlock-auth key, a `.prev`, the keys'
/// pins in `cred/state.json`, and, with `alarm`, a custody alarm of that
/// generation. The key files' paths and bytes.
pub fn write_old_keys(sandbox: &Sandbox, trust_gen: u64, alarm: bool) -> Vec<(PathBuf, Vec<u8>)> {
    let pairing = super::profile::ProfilePaths::in_dir(&sandbox.config()).pairing;
    let dir = pairing.record.parent().unwrap();
    std::fs::create_dir_all(dir).unwrap();
    std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    std::fs::write(&pairing.trust_gen, format!("{trust_gen}\n")).unwrap();
    write_custody_keys(sandbox, false);
    let cred = super::profile::CredPaths::in_dir(&sandbox.config());
    if alarm {
        let mut trust: Value =
            serde_json::from_slice(&std::fs::read(&cred.trust).unwrap()).unwrap();
        trust["custody"] = json!({"v": 1, "alarm": {
            "code": "never_written", "host_trust_gen": trust_gen, "raised_at": 1_700_000_000_000u64}});
        private(&cred.trust, &trust.to_string());
    }
    private(&cred.unlock_auth_key, "old unlock-auth key");
    private(&cred.device_keys_prev, "old prev");
    [
        &cred.device_keys_sealed,
        &cred.unlock_auth_key,
        &cred.device_keys_prev,
    ]
    .into_iter()
    .map(|path| (path.clone(), std::fs::read(path).unwrap()))
    .collect()
}

/// The profile's custody keys: this device's keys pinned by the verified
/// Astation (`cred/state.json`, in the list's account, as `HOST`, its
/// custody state started), and the current sealed file's header under
/// [`OLD_KID`] (custody reads only its kid; the agent is unlocked with
/// `load_unlocked`).
fn write_custody_keys(sandbox: &Sandbox, before_custody: bool) {
    let cred = super::profile::CredPaths::in_dir(&sandbox.config());
    std::fs::create_dir_all(&cred.dir).unwrap();
    std::fs::set_permissions(
        &cred.dir,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let device_pub =
        x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(DEVICE)).to_bytes();
    let ed = |seed: &[u8; 32]| {
        ed25519_dalek::SigningKey::from_bytes(seed)
            .verifying_key()
            .to_bytes()
    };
    let mut trust = json!({
        "version": 1,
        "astations": {ASTATION: {
            "device_id": HOST, "data_account": ACCOUNT, "sign_gen": 1,
            "astation_sign_pub": "", "astation_enc_pub": "", "recovery_sign_pub": "",
            "device_pub": STANDARD.encode(device_pub),
            "device_sign_pub": STANDARD.encode(ed(&DEVICE_SIGN)),
            "unlock_auth_pub": STANDARD.encode(ed(&unlock_seed())),
            "safety_code": "AAAA-BBBB-CCCC", "transcript": ""
        }},
        "pending": {},
        // As every pairing since the cutover starts it (the custody plan's
        // row 13): the keys are custody's.
        "custody": {"v": 1}
    });
    if before_custody {
        trust.as_object_mut().unwrap().remove("custody");
    }
    private(&cred.trust, &trust.to_string());
    private(
        &cred.device_keys_sealed,
        &json!({"version": 1, "device_id": HOST, "storage_kid": OLD_KID,
            "nonce": "AAAA", "ciphertext": "AAAA"})
        .to_string(),
    );
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.sandbox.track();
        if let Some(mut child) = self.runtime.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.stop_agent();
    }
}
