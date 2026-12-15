//! `host_features` (#120 7428460136, agreed with Astation): with
//! `host.senders` on (the `[host_senders] enabled = true` opt-in, or the
//! debug hook's `host.senders`) a host announces it on a connection right
//! after each route proof the Station verified there, and the Station takes
//! it only on a link whose latest proof verified; a new challenge or proof,
//! a refusal, a suspension and the link's end retire it, and the Station's
//! `heads` carry the host's own mailbox only on a link that announced it
//! (host-work-v1 §11.5 rule 6). Against the fake Station
//! (tests/support/station.rs): first the fake itself, a raw client playing
//! the host on Astation's local link; then the real runtime on the relay
//! with Astation in the room, on a routed relay link and through
//! Astation's local proxy, a fresh proof on the same connection, a refused
//! proof, a suspended proof (these with the debug hook, so debug builds
//! only), and in every build: the hook off and not opted in (the host
//! never announces and no `heads` carries its mailbox), the opt-in through
//! `runtime.toml` turned on and off across restarts (`host_senders_status`
//! read each time), the `[delegated]` opt-in alone (`host.delegated`
//! without `host.senders` or an announcement, a native member's tasks run
//! with its channel closed; opted out again, off or controls only), a host
//! that never opted in (host work v1, no Station control call) and an
//! opted-out host that keeps a revoke.
#![cfg(target_os = "linux")]
mod support;

use atem_client::control::{Accept, Heads};
use atem_client::host_features::HostFeatures;
use atem_client::host_route::{
    HostChallenge, HostRouteBody, RelayReply, RouteKind, host_route_message, sign_host_route_as,
};
use atem_client::{KeyId, SoftwareKeys};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, mpsc};
use std::time::{Duration, Instant};
use support::astation::{ASTATION, Event, FakeAstation, RelayEvent, Reply, write_verified_pairing};
use support::delegated::{
    Dev, HostIds, HostRig, WAIT, attempts, complete_turn, enqueue, hosting_toml, in_turn, input,
    private, record, stored, task,
};
use support::host_clock::HostClock;
use support::r9::{Router, client_ms, write_pin};
use support::r9log::{MAC, TestLog, auth, secret};
use support::station::{FakeStation, FeaturesSeen, FeaturesTaken, Pump, serve_until_verified};
use support::{Sandbox, within};
use tokio_tungstenite::tungstenite::{self, Message as WsMessage, stream::MaybeTlsStream};

const ACCOUNT: &str = "acct-host-features";
const HOST: &str = "host-features";
/// The host's `host_channel_key` seed.
const HOST_SEED: &str = "host features host";
/// The local link's relay setting (refused: the link is Astation's
/// `:8080`); the selected Station's origin is this, normalized.
const NO_RELAY: &str = "http://127.0.0.1:1";
/// The Station's text when it suspends the account (III.5).
const TEXT: &str = "service suspended: account disabled at Agora.Build";
/// The service the opt-out tests enroll (a Station's integration), and the
/// host the clients name.
const SVC: &str = "svc-features";
/// A second service, revoked only once the host opted out.
const LATER: &str = "svc-later";
const IDS: HostIds = HostIds {
    account: ACCOUNT,
    host: HOST,
};

/// The announcement a host with `host.senders` sends.
fn senders() -> String {
    HostFeatures::senders().to_json()
}

/// `host_features` taken from `link`, as the host sent it.
fn recorded(link: u64) -> FeaturesSeen {
    FeaturesSeen {
        link,
        message: senders(),
        taken: FeaturesTaken::Recorded,
    }
}

// ── The fake Station itself ──

/// The host's side of Astation's local link, played by the test: an
/// authenticated raw client of the fake Astation.
struct RawHost {
    ws: tungstenite::WebSocket<MaybeTlsStream<std::net::TcpStream>>,
    link: u64,
}

impl RawHost {
    fn connect(astation: &FakeAstation) -> RawHost {
        let (ws, _) = tungstenite::connect(astation.url.as_str()).unwrap();
        let MaybeTlsStream::Plain(stream) = ws.get_ref() else {
            unreachable!("ws://")
        };
        stream.set_read_timeout(Some(WAIT)).unwrap();
        let mut host = RawHost { ws, link: 0 };
        assert!(host.text().contains("auth_required"));
        let auth = json!({"type": "statusUpdate", "data": {"status": "auth", "data": {}}});
        host.send(auth.to_string());
        assert!(host.text().contains("authenticated"));
        host.link = astation.sender().latest().unwrap();
        within("the link authenticated", || {
            astation.sender().authenticated(host.link)
        });
        host
    }

    fn send(&mut self, text: String) {
        self.ws.send(WsMessage::Text(text)).unwrap();
    }

    fn text(&mut self) -> String {
        loop {
            match self.ws.read().unwrap() {
                WsMessage::Text(text) => return text,
                WsMessage::Close(_) => panic!("the link closed"),
                _ => {}
            }
        }
    }

    /// The Station's next message, a `host_challenge`.
    fn challenge(&mut self) -> HostChallenge {
        let text = self.text();
        HostChallenge::parse(text.as_bytes()).unwrap_or_else(|e| panic!("{text}: {e}"))
    }

    /// The Station's next message, its verdict on a proof.
    fn verdict(&mut self) -> RelayReply {
        let text = self.text();
        RelayReply::parse(text.as_bytes())
            .unwrap_or_else(|| panic!("not a verdict: {text}"))
            .unwrap()
    }

    /// The Station's next message, `heads`: the mailbox it names.
    fn heads(&mut self) -> Option<String> {
        let text = self.text();
        Heads::decode_with(
            text.as_bytes(),
            Accept {
                mailbox: true,
                native_mailbox: false,
            },
        )
        .unwrap_or_else(|e| panic!("not heads: {text}: {e}"))
        .mailbox
        .map(|m| m.mailbox_id)
    }

    /// The host's proof of the proxy kind for `challenge`, at `log`'s head,
    /// naming `atem_id`.
    fn prove(&mut self, log: &TestLog, challenge: &HostChallenge, atem_id: &str) {
        let mut keys = SoftwareKeys::new();
        let key = KeyId::new("host_key");
        keys.insert_ed25519(key.clone(), &secret(HOST_SEED));
        let body = HostRouteBody::at(&log.log, HOST, atem_id, challenge);
        let proof = sign_host_route_as(RouteKind::Proxy, &keys, &key, &body).unwrap();
        self.send(host_route_message(&proof).to_string());
    }
}

/// The fake Station on its own (no runtime), a raw client playing the host
/// on Astation's local link: a `host_features` before any proof, or one the
/// shared reader refuses, is ignored (kept as ignored); after a verified
/// proof it is taken and the link's `heads` name the host's mailbox (a
/// list without `host.senders` is taken but announces nothing); a fresh
/// challenge retires it until the next verified proof; after a refused or
/// a suspended proof it is ignored; a suspension retires it; one from
/// another link than the proved one is ignored; and the link's end retires
/// it.
#[test]
fn the_fake_station_takes_host_features_only_after_a_verified_proof() {
    const ATEM_ID: &str = "host-features-1a2b3c4d";
    let astation = FakeAstation::start();
    let mut log = TestLog::genesis(ACCOUNT, &secret("host features astation"));
    log.add_host(HOST, 1, &secret(HOST_SEED));
    let mut station = FakeStation::new(&astation, NO_RELAY, &log, HOST, 1);
    station.silence_heads(true);
    station.require_proof(ASTATION, ATEM_ID);
    let mut host = RawHost::connect(&astation);
    let link = host.link;
    let mailbox_id = station.mailbox_id();
    // The Station's challenge, once Astation authenticated the link.
    station.on_link(link);
    let challenge = host.challenge();
    // Before any proof: ignored, and no mailbox in `heads`.
    host.send(senders());
    let invalid = r#"{"type":"relay","op":"host_features","v":2,"features":["host.senders"]}"#;
    host.send(invalid.into());
    within("both read", || {
        station.serve(link);
        station.host_features().len() == 2
    });
    assert_eq!(
        station.host_features()[0].taken,
        FeaturesTaken::NotProved,
        "before any proof"
    );
    assert_eq!(
        station.host_features()[1].taken,
        FeaturesTaken::Invalid("malformed")
    );
    assert!(!station.announced(link) && !station.verified(link));
    station.heads_now();
    assert_eq!(host.heads(), None);
    // A verified proof: taken, and `heads` name the mailbox.
    host.prove(&log, &challenge, ATEM_ID);
    within("the proof read", || {
        station.serve(link);
        station.verified(link)
    });
    assert!(matches!(host.verdict(), RelayReply::Ok { .. }));
    // A list without `host.senders` is taken and announces nothing.
    host.send(HostFeatures::new(&["host.future"]).unwrap().to_json());
    host.send(senders());
    within("both read", || {
        station.serve(link);
        station.host_features().len() == 4
    });
    assert!(
        station.host_features()[2..]
            .iter()
            .all(|seen| seen.taken == FeaturesTaken::Recorded)
    );
    assert!(station.announced(link));
    station.heads_now();
    assert_eq!(host.heads(), Some(mailbox_id.clone()));
    // A fresh challenge retires it: no mailbox, and an announcement now is
    // ignored, until the next proof verified.
    station.challenge(link);
    let challenge = host.challenge();
    assert!(!station.announced(link) && !station.verified(link));
    station.heads_now();
    assert_eq!(host.heads(), None);
    host.send(senders());
    within("read", || {
        station.serve(link);
        station.host_features().len() == 5
    });
    assert_eq!(station.host_features()[4].taken, FeaturesTaken::NotProved);
    host.prove(&log, &challenge, ATEM_ID);
    host.send(senders());
    within("read", || {
        station.serve(link);
        station.host_features().len() == 6
    });
    assert!(matches!(host.verdict(), RelayReply::Ok { .. }));
    assert_eq!(station.host_features()[5], recorded(link));
    station.heads_now();
    assert_eq!(host.heads(), Some(mailbox_id.clone()));
    // A refused proof (another `atem_id` than the Station expects).
    station.require_proof(ASTATION, "another-atem-id");
    station.challenge(link);
    let challenge = host.challenge();
    host.prove(&log, &challenge, ATEM_ID);
    host.send(senders());
    within("read", || {
        station.serve(link);
        station.host_features().len() == 7
    });
    assert_eq!(
        host.verdict(),
        RelayReply::Refused {
            code: "atem_id_mismatch".into()
        }
    );
    assert_eq!(station.host_features()[6].taken, FeaturesTaken::NotProved);
    assert!(!station.announced(link));
    station.heads_now();
    assert_eq!(host.heads(), None);
    // Verified again, then a suspension (on Astation's local link: the
    // notice, the link kept) retires it.
    station.require_proof(ASTATION, ATEM_ID);
    station.challenge(link);
    let challenge = host.challenge();
    host.prove(&log, &challenge, ATEM_ID);
    host.send(senders());
    within("read", || {
        station.serve(link);
        station.host_features().len() == 8
    });
    assert!(matches!(host.verdict(), RelayReply::Ok { .. }));
    assert!(station.announced(link));
    station.suspend(TEXT, &[]);
    assert!(host.text().contains("service_suspended"), "the notice");
    assert!(!station.announced(link) && !station.verified(link));
    station.heads_now();
    assert_eq!(host.heads(), None);
    // A suspended proof: ignored after it too.
    station.challenge(link);
    let challenge = host.challenge();
    host.prove(&log, &challenge, ATEM_ID);
    host.send(senders());
    within("read", || {
        station.serve(link);
        station.host_features().len() == 9
    });
    assert_eq!(host.verdict(), RelayReply::suspended(TEXT).unwrap());
    assert_eq!(station.host_features()[8].taken, FeaturesTaken::NotProved);
    // Restored: a fresh proof, taken again.
    station.restore();
    station.challenge(link);
    let challenge = host.challenge();
    host.prove(&log, &challenge, ATEM_ID);
    host.send(senders());
    within("read", || {
        station.serve(link);
        station.host_features().len() == 10
    });
    assert!(matches!(host.verdict(), RelayReply::Ok { .. }));
    assert_eq!(station.host_features()[9], recorded(link));
    // Another link's announcement: no proof there, ignored; the first link
    // keeps its own.
    let mut other = RawHost::connect(&astation);
    other.send(senders());
    within("read", || {
        station.serve(link);
        station.host_features().len() == 11
    });
    assert_eq!(
        station.host_features()[10],
        FeaturesSeen {
            link: other.link,
            message: senders(),
            taken: FeaturesTaken::NotProved,
        }
    );
    assert!(!station.announced(other.link));
    assert!(station.announced(link));
    // The link's end retires it.
    drop(host);
    within("the link's end", || !station.announced(link));
    assert!(!station.verified(link));
    assert!(station.sent().is_empty(), "no Station call among them");
}

// ── The real runtime ──

/// How the host reaches its Station.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Via {
    /// The relay, Astation authenticating the link in the room.
    Relay,
    /// The relay, routed on the host's route proof, no Astation (§R9.7b).
    Routed,
    /// Astation's local link (`ASTATION_WS`), through its `:8080` proxy.
    Local,
}

impl Via {
    /// The kind of the host's Station link, as its state dump names it.
    fn kind(self) -> &'static str {
        match self {
            Via::Relay => "relay",
            Via::Routed => "routed",
            Via::Local => "local",
        }
    }
}

/// The debug-only hook's features the runtime runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Hook {
    /// None (as every release build).
    Off,
    /// `host.delegated,host.senders`.
    Senders,
}

struct Rig {
    sandbox: Sandbox,
    astation: FakeAstation,
    relay_events: Option<mpsc::Receiver<RelayEvent>>,
    station: Arc<Mutex<FakeStation>>,
    clock: HostClock,
    runtime: Option<Child>,
    link: u64,
    via: Via,
    hook: Hook,
    relay_url: String,
    log: TestLog,
}

impl HostRig for Rig {
    fn config_dir(&self) -> PathBuf {
        self.sandbox.config()
    }

    fn fake_dir(&self) -> PathBuf {
        self.sandbox.dir.path().join("fake")
    }
}

impl Rig {
    /// A verified host whose pinned list is the Mac and this host, agent
    /// hosting on, the runtime running `hook`; the fake Station (its own
    /// `heads` silenced) holds the same list and requires no proof until
    /// the test says ([`Rig::require`]). On the relay its challenge at
    /// connect is the Station's: the fake Station answers the proof.
    fn start(via: Via, hook: Hook) -> Rig {
        Rig::with(via, hook, false, None)
    }

    /// [`Rig::start`]; with `service`, [`SVC`] and [`LATER`] enrolled on the
    /// list (all ops, four hours), [`SVC`] a principal of the route beside
    /// the Mac; with
    /// `host_senders`, `runtime.toml` says `[host_senders] enabled` so.
    fn with(via: Via, hook: Hook, service: bool, host_senders: Option<bool>) -> Rig {
        Rig::opted(via, hook, service, &config_with("", host_senders))
    }

    /// [`Rig::with`], `runtime.toml` ending with `opt_in` (its opt-in
    /// sections, if any).
    fn opted(via: Via, hook: Hook, service: bool, opt_in: &str) -> Rig {
        let sandbox = Sandbox::new();
        write_verified_pairing(&sandbox.config(), ACCOUNT, HOST, 1);
        let host_seed = secret(HOST_SEED);
        let mut log = TestLog::genesis(ACCOUNT, &secret("host features astation"));
        log.add_host(HOST, 1, &host_seed);
        if service {
            for id in [SVC, LATER] {
                log.enroll_service(
                    id,
                    &atem_client::membership::ServiceScope::new([HOST])
                        .ops(["launch", "message", "notify", "prompt", "view"]),
                    support::r9log::host_now().wall_ms + 4 * 3_600_000,
                );
            }
        }
        write_pin(&sandbox.config(), &log, HOST, 1, &host_seed);
        let fake = sandbox.dir.path().join("fake");
        std::fs::create_dir_all(&fake).unwrap();
        let bin = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/approvals/fake-agent.py");
        let env_file = sandbox.dir.path().join("provider.json");
        private(
            &env_file,
            &json!({"CLAUDE_CLI_BIN": bin, "FAKE_DIR": fake}).to_string(),
        );
        let mut principals = vec![format!("member:{MAC}")];
        if service {
            principals.push(format!("service:{SVC}"));
        }
        private(
            &sandbox.config().join("runtime.toml"),
            &format!(
                "{}{opt_in}",
                hosting_toml(&sandbox.home, &env_file, &principals)
            ),
        );
        let (astation, relay_events) = match via {
            Via::Local => (FakeAstation::start(), None),
            Via::Relay | Via::Routed => {
                let astation = via == Via::Relay;
                let (relay, events) =
                    FakeAstation::start_relay(move |_| Reply::Station { astation });
                (relay, Some(events))
            }
        };
        let relay_url = match via {
            Via::Local => NO_RELAY.to_owned(),
            Via::Relay | Via::Routed => astation.url.clone(),
        };
        let mut station = FakeStation::new(&astation, &relay_url, &log, HOST, 1);
        station.silence_heads(true);
        let clock = HostClock::start(sandbox.dir.path(), "host-clock");
        let mut rig = Rig {
            sandbox,
            astation,
            relay_events,
            station: Arc::new(Mutex::new(station)),
            clock,
            runtime: None,
            link: 0,
            via,
            hook,
            relay_url,
            log,
        };
        rig.runtime = Some(rig.spawn());
        rig.link = rig.next_link();
        rig
    }

    /// `atem runtime` with the rig's hook, its output appended to
    /// `runtime.log`.
    fn spawn(&self) -> Child {
        let output = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.sandbox.dir.path().join("runtime.log"))
            .unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_atem"));
        command.env_clear();
        // Only `Hook::Senders` sets the debug hook's variable; its tests
        // are ignored in release builds, which compile the hook out.
        if self.hook == Hook::Senders {
            command.env("ATEM_TEST_HOST_FEATURES", "host.delegated,host.senders");
        }
        let local = match self.via {
            Via::Local => self.astation.url.clone(),
            Via::Relay | Via::Routed => "ws://127.0.0.1:1/ws".into(),
        };
        let faults = self.sandbox.dir.path().join("faults");
        std::fs::create_dir_all(&faults).unwrap();
        command
            .arg("runtime")
            .env("ATEM_TEST_PTY_FAULTS", faults)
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

    /// The runtime stopped (`SIGTERM`, a clean exit), `runtime.toml`'s
    /// `[host_senders]` set to `host_senders`, and started again, on its
    /// new link.
    fn restart(&mut self, host_senders: bool) {
        self.restart_opted(&config_with("", Some(host_senders)));
    }

    /// [`Rig::restart`], `runtime.toml`'s opt-in sections (`[host_senders]`,
    /// `[delegated]`) replaced by `opt_in`.
    fn restart_opted(&mut self, opt_in: &str) {
        let mut child = self.runtime.take().unwrap();
        assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGTERM) }, 0);
        assert!(child.wait().unwrap().success());
        let path = self.sandbox.config().join("runtime.toml");
        let text = std::fs::read_to_string(&path).unwrap();
        let base = text.split("\n[host_senders]").next().unwrap();
        let base = base.split("\n[delegated]").next().unwrap();
        private(&path, &format!("{base}{opt_in}"));
        self.runtime = Some(self.spawn());
        self.link = self.next_link();
    }

    /// The host-work store, read as it is (`runtime/host-work.sqlite`).
    fn db(&self) -> rusqlite::Connection {
        let db = rusqlite::Connection::open(
            self.sandbox
                .config()
                .join("runtime")
                .join("host-work.sqlite"),
        )
        .unwrap();
        db.busy_timeout(Duration::from_secs(5)).unwrap();
        db
    }

    /// The host's Station calls on its link so far, as the shared reader
    /// reads them, the Station serving the link first.
    fn calls(&self) -> Vec<atem_client::control::ToStation> {
        let mut station = self.station();
        station.serve(self.link);
        station
            .sent_on(self.link)
            .iter()
            .map(|bytes| atem_client::control::ToStation::decode(bytes.as_bytes()).unwrap())
            .collect()
    }

    /// The runtime's link: the one Astation authenticated, or the one the
    /// relay took the proof of (routed).
    fn next_link(&self) -> u64 {
        let deadline = Instant::now() + WAIT;
        let left = || deadline.saturating_duration_since(Instant::now());
        match self.via {
            Via::Local | Via::Relay => loop {
                match self.astation.events.recv_timeout(left()) {
                    Ok(Event::Authenticated(link)) => break link,
                    Ok(_) if !left().is_zero() => {}
                    _ => panic!("the runtime's link never authenticated"),
                }
            },
            Via::Routed => loop {
                match self.relay_events.as_ref().unwrap().recv_timeout(left()) {
                    Ok(RelayEvent::Proof { link, .. }) => break link,
                    Ok(_) if !left().is_zero() => {}
                    _ => panic!("no route proof\n{}", self.runtime_log()),
                }
            },
        }
    }

    /// The Station requires the host's proof of the link's kind, for the
    /// relay room (the paired Astation's id) and the host's `atem_id`.
    fn require(&self) {
        let atem_id = support::station::atem_id(&self.sandbox.config());
        let mut station = self.station();
        match self.via {
            Via::Local => station.require_proof(ASTATION, &atem_id),
            Via::Relay | Via::Routed => station.require_relay_proof(ASTATION, &atem_id),
        }
    }

    fn station(&self) -> MutexGuard<'_, FakeStation> {
        self.station.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn runtime_log(&self) -> String {
        std::fs::read_to_string(self.sandbox.dir.path().join("runtime.log")).unwrap_or_default()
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

    /// Waits for two passes of the broker begun after now.
    fn two_passes(&self) {
        let pass = |rig: &Rig| rig.dump()["pass"].as_u64().unwrap_or(0);
        let now = pass(self);
        self.within("two passes", || pass(self) >= now + 2);
    }

    /// The Station answers what the host sent so far, then announces its
    /// `heads` on the host's link; waits until the host read them, and
    /// returns the mailbox the host then holds as announced (none: the
    /// `heads` named none).
    #[track_caller]
    fn heads(&self) -> Option<String> {
        let before = self.dump()["station"]["heads"].as_u64().unwrap_or(0);
        {
            let mut station = self.station();
            station.serve(self.link);
            station.heads_now();
        }
        let mut station = Value::Null;
        self.within("the heads read", || {
            station = self.dump()["station"].clone();
            station["heads"].as_u64() > Some(before)
        });
        station["mailbox"]["announced"]["mailbox_id"]
            .as_str()
            .map(str::to_owned)
    }

    /// The host's first `host_route` on its link among the fake Station's
    /// proofs from `after` on, the Station serving the link meanwhile.
    #[track_caller]
    fn proof_seen(&self, after: usize) -> support::station::ProofSeen {
        let mut found = None;
        self.within("a route proof", || {
            let mut station = self.station();
            station.serve(self.link);
            found = station.proofs()[after..]
                .iter()
                .find(|proof| proof.link == self.link)
                .cloned();
            found.is_some()
        });
        found.unwrap()
    }

    /// A round trip on the host's link that a release build observes too:
    /// a session `hello` the host must answer (an r9 host with a pinned
    /// list refuses it, `unsupported_version`), or on a routed link, which
    /// carries no session message (r9 channels only, §R9.7b), a channel
    /// `frame` for a handle the host doesn't hold, answered `close`
    /// `unknown_channel` (§R9.7a); sent again each second, a new id or
    /// handle each time, until its answer comes back. The link is one
    /// ordered socket: what the host sent before that answer (a
    /// `host_features` after a verdict) reached the fake Station's tap
    /// first.
    #[track_caller]
    fn round_trip(&self) {
        let deadline = Instant::now() + WAIT;
        loop {
            let id = uuid::Uuid::new_v4().to_string();
            let ask = if self.via == Via::Routed {
                json!({"type": "channel", "event": "frame",
                    "channel": format!("rt-{id}"), "frame": {}})
            } else {
                json!({"type": "session",
                    "data": {"v": 1, "op": "hello", "id": id, "revision": 8}})
            };
            let answers = |reply: &Value| {
                if self.via == Via::Routed {
                    reply["type"] == "channel"
                        && reply["event"] == "close"
                        && reply["channel"] == format!("rt-{id}").as_str()
                } else {
                    reply["type"] == "session" && reply["data"]["re"] == id.as_str()
                }
            };
            self.astation.send(self.link, ask.to_string());
            let answered = Instant::now() + Duration::from_secs(1);
            while let Ok(event) = self
                .astation
                .events
                .recv_timeout(answered.saturating_duration_since(Instant::now()))
            {
                if let Event::Message(link, reply) = event
                    && link == self.link
                    && answers(&reply)
                {
                    return;
                }
            }
            assert!(
                Instant::now() < deadline,
                "the host never answered the round trip\n{}",
                self.runtime_log()
            );
        }
    }
}

#[test]
fn ordinary_host_opt_in_retires_live_status_and_mailbox_on_restart() {
    use atem_client::connect::{Event as ClientEvent, Identity};
    use atem_client::session::host_senders_status::{FEATURE, State};
    let mut rig = Rig::start(Via::Relay, Hook::Off);
    rig.require();
    let config = rig.sandbox.config().join("runtime.toml");
    let base = std::fs::read_to_string(&config).unwrap();
    // Preserve a valid host and project consent through both restarts.
    let (profiles, routes) = base.split_once("[[routes]]").unwrap();
    let routes = routes.replace(
        &format!("principals = [\"member:{MAC}\"]"),
        &format!("principals = [\"member:{MAC}\", \"project:acceptance\", \"host:peer\"]"),
    );
    let base = format!("{profiles}[[routes]]{routes}");
    support::delegated::replace(&config, &base);
    let mut last_runtime = None;
    for (index, state) in [State::Disabled, State::Enabled, State::Disabled]
        .into_iter()
        .enumerate()
    {
        let enabled = state == State::Enabled;
        if index != 0 {
            let mut child = rig.runtime.take().unwrap();
            // The normal shutdown boundary for this isolated runtime.
            assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGTERM) }, 0);
            assert!(child.wait().unwrap().success());
            private(
                &config,
                &format!("{base}\n[host_senders]\nenabled = {enabled}\n"),
            );
            rig.runtime = Some(rig.spawn());
            rig.link = rig.next_link();
        }
        serve_until_verified(&rig.station, rig.link, enabled);
        rig.round_trip();
        assert_eq!(rig.station().announced(rig.link), enabled);
        let mut router = Router::on(&rig.astation, rig.link);
        let mut manager = router
            .connect("status", &rig.log, HOST, &Identity::native(MAC, auth(MAC)))
            .unwrap();
        let welcome = manager.welcome();
        assert!(welcome.features.iter().any(|f| f == FEATURE));
        assert_eq!(
            welcome.features.iter().any(|f| f == "host.senders"),
            enabled
        );
        // Opted out, `host.delegated` goes with it (#227 review I2).
        assert_eq!(
            welcome.features.iter().any(|f| f == "host.delegated"),
            enabled
        );
        assert_ne!(last_runtime.as_deref(), Some(welcome.runtime_gen.as_str()));
        last_runtime = Some(welcome.runtime_gen.clone());
        let (id, frame) = manager.host_senders_status(client_ms()).unwrap();
        let events = router.round("status", &mut manager, &frame).unwrap();
        assert!(matches!(
            &events[..],
            [ClientEvent::HostSendersStatus(result)] if result.re == id && result.state == state
        ));
        router.close("status");
    }
}

/// `runtime.toml`'s opt-in for delegated tasks alone (the owner's
/// decision, 2026-12-13).
const DELEGATED: &str = "\n[delegated]\nenabled = true\n";

/// Whether the host-work store still marks its control state never read
/// in full (`control_unread`; none before the table is made).
fn never_read(rig: &Rig) -> Option<bool> {
    rig.db()
        .query_row("SELECT EXISTS(SELECT 1 FROM control_unread)", [], |r| {
            r.get(0)
        })
        .ok()
}

/// The owner's decision, 2026-12-13, every build: `[delegated] enabled =
/// true` alone turns on delegated host work without host senders. The
/// start's line names it; the host reads its Station's feed (a
/// `control_sync`, the feed read in full) and announces nothing after its
/// verified proof; its welcome lists `host.delegated` but not
/// `host.senders`, and `host_senders_status` answers `disabled`. Started
/// again opted out, its store keeping nothing (the feed read in full, no
/// task), it runs host work v1 (`off`): no `host.delegated`, no Station
/// control call.
#[test]
fn the_delegated_opt_in_alone_runs_delegated_work_without_host_senders() {
    use atem_client::connect::{Event as ClientEvent, Identity};
    use atem_client::control::ToStation;
    use atem_client::session::host_senders_status::{FEATURE, State};
    let mut rig = Rig::opted(Via::Relay, Hook::Off, false, DELEGATED);
    rig.require();
    serve_until_verified(&rig.station, rig.link, false);
    assert!(
        rig.runtime_log().contains(
            "atem runtime: delegated host work: on (opted in: runtime.toml [delegated] enabled = true)"
        ),
        "{}",
        rig.runtime_log()
    );
    rig.within("the feed read in full", || {
        {
            let mut station = rig.station();
            station.serve(rig.link);
            station.heads_now();
        }
        never_read(&rig) == Some(false)
    });
    assert!(
        rig.calls()
            .iter()
            .any(|call| matches!(call, ToStation::ControlSync(_))),
        "{:?}",
        rig.calls()
    );
    let features = |rig: &Rig, delegated: bool| {
        rig.round_trip();
        assert!(!rig.station().announced(rig.link));
        assert!(
            rig.station().host_features().is_empty(),
            "{:?}",
            rig.station().host_features()
        );
        let mut router = Router::on(&rig.astation, rig.link);
        pace();
        let mut manager = router
            .connect("status", &rig.log, HOST, &Identity::native(MAC, auth(MAC)))
            .unwrap();
        let features = manager.welcome().features.clone();
        for (feature, listed) in [
            ("host.work", true),
            (FEATURE, true),
            ("host.delegated", delegated),
            ("host.senders", false),
        ] {
            assert_eq!(
                features.iter().any(|f| f == feature),
                listed,
                "{feature}: {features:?}"
            );
        }
        let (id, frame) = manager.host_senders_status(client_ms()).unwrap();
        let events = router.round("status", &mut manager, &frame).unwrap();
        assert!(matches!(
            &events[..],
            [ClientEvent::HostSendersStatus(result)]
                if result.re == id && result.state == State::Disabled
        ));
        router.close("status");
    };
    features(&rig, true);

    // The fake Station keeps its calls per link (`sent_on`): from here on
    // `calls` reads only the restarted runtime's new link.
    let before = rig.link;
    rig.restart_opted("");
    assert_ne!(rig.link, before, "a new link");
    serve_until_verified(&rig.station, rig.link, false);
    assert!(
        rig.runtime_log().contains(
            "atem runtime: delegated host work: off (not opted in; nothing kept from an earlier opt-in)"
        ),
        "{}",
        rig.runtime_log()
    );
    rig.station().heads_now();
    features(&rig, false);
    assert!(rig.calls().is_empty(), "{:?}", rig.calls());
}

/// The owner's decision, 2026-12-13, every build, without the debug hook:
/// on a host with `[delegated] enabled = true` alone, a native member's
/// tasks are delegated and run while its channel is closed (VII.A test 1,
/// which delegated_binary runs behind the hook): the Mac enqueues two and
/// goes while the first runs; the second starts and ends with no channel
/// of the Mac open, the Station online opening the gate. Each ran once, on
/// one attempt, and completed at its turn's end (designs/task-results.md
/// §1.4). Two more of its tasks are still open at the restart (the third
/// running, the fourth queued behind it): started again opted out, they
/// keep the control feeds only (controls only).
#[test]
fn a_native_members_task_runs_with_its_channel_closed_on_a_delegated_only_host() {
    let mut rig = Rig::opted(Via::Relay, Hook::Off, false, DELEGATED);
    rig.require();
    serve_until_verified(&rig.station, rig.link, false);
    rig.station().silence_heads(false);
    let pump = Pump::start(rig.station.clone());
    let mut router = Router::on(&rig.astation, rig.link);
    pace();
    let mut mac = Dev::new(&mut router, IDS, &rig.log, MAC, false);
    let launch = mac.session(&mut router, &rig);
    let first = task(IDS, &launch, "DELEGATED_ONLY_FIRST", 3_600_000);
    let second = task(IDS, &launch, "DELEGATED_ONLY_SECOND", 3_600_000);
    let third = task(IDS, &launch, "DELEGATED_ONLY_THIRD", 3_600_000);
    let fourth = task(IDS, &launch, "DELEGATED_ONLY_FOURTH", 3_600_000);
    for t in [&first, &second, &third, &fourth] {
        assert_eq!(enqueue(&mut mac, &mut router, t)["state"], "queued");
        assert!(
            record(&rig, &t["task_id"])["delegated"].is_object(),
            "a delegated task"
        );
    }
    in_turn(&rig, &first["task_id"], "DELEGATED_ONLY_FIRST");
    // The Mac goes while the first task runs.
    mac.close(&mut router);
    complete_turn(&rig, &first["task_id"]);
    in_turn(&rig, &second["task_id"], "DELEGATED_ONLY_SECOND");
    complete_turn(&rig, &second["task_id"]);
    let text = input(&rig);
    for t in [&first, &second] {
        let prompt = t["prompt"].as_str().unwrap();
        assert_eq!(text.matches(prompt).count(), 1, "{prompt}");
        let ends: Vec<_> = attempts(&rig, &t["task_id"])
            .into_iter()
            .map(|(_, end)| end)
            .collect();
        assert_eq!(ends, [Some("started".to_string())]);
        assert_eq!(stored(&rig, &t["task_id"])["state"], "completed");
    }
    // The third runs (its turn never ends here), the fourth waits behind it.
    in_turn(&rig, &third["task_id"], "DELEGATED_ONLY_THIRD");
    assert_ne!(stored(&rig, &fourth["task_id"])["state"], "completed");
    drop(pump);

    rig.restart_opted("");
    within("the start's line", || {
        rig.runtime_log().contains(
            "atem runtime: delegated host work: controls only (not opted in; kept from an earlier opt-in: control-feed enforcement for 0 revoked/held services, 2 delegated tasks finishing)",
        )
    });
}

/// The host answers one channel `init` a second on a link (§R9.7
/// "Limits"; a release build has no hook lifting it): waits that long
/// before a channel that must be admitted.
fn pace() {
    std::thread::sleep(Duration::from_millis(1_100));
}

/// A service's `hello` on a fresh channel: its refusal (code, detail), or
/// `None` when admitted (the channel closed again). One the init limit
/// refuses (`busy`, no detail) is tried again by the callers' loops.
fn service_hello(router: &mut Router, log: &TestLog, id: &str) -> Option<(String, Option<String>)> {
    let handle = uuid::Uuid::new_v4().to_string();
    let identity = atem_client::connect::Identity::service(id, auth(id));
    match router.connect(&handle, log, HOST, &identity) {
        Ok(_) => {
            router.close(&handle);
            None
        }
        Err(refused) => Some(refused),
    }
}

/// `base` (`runtime.toml` without `[host_senders]`) and, with
/// `host_senders`, the section saying it.
fn config_with(base: &str, host_senders: Option<bool>) -> String {
    match host_senders {
        Some(enabled) => format!("{base}\n[host_senders]\nenabled = {enabled}\n"),
        None => base.to_owned(),
    }
}

/// #227 review I2, every build: a host that never opted in, its store
/// keeping nothing of delegated work, runs host work v1. Its link reads no
/// Station `heads` for itself: no `control_sync` for a record its feed
/// holds, no `membership_fetch` for a head beyond its list. Its welcome
/// lists neither `host.delegated` nor `host.senders`, services are
/// admitted, its store has no control table, and runtime.log says why.
#[test]
fn a_never_opted_in_host_runs_v1_and_makes_no_station_control_call() {
    use atem_client::control::ControlAction;
    let mut rig = Rig::with(Via::Relay, Hook::Off, true, None);
    rig.require();
    serve_until_verified(&rig.station, rig.link, false);
    rig.log.add_native("dev-tablet", &["view"]);
    {
        let mut station = rig.station();
        station.set_log(&rig.log);
        let record = station.record_for(SVC, ControlAction::Cover);
        station.append(record);
        station.heads_now();
    }
    // What the host sent after reading the heads reached the Station before
    // the answer to a round trip after them; a second, a second later.
    rig.round_trip();
    std::thread::sleep(Duration::from_secs(1));
    rig.station().heads_now();
    rig.round_trip();
    assert!(rig.calls().is_empty(), "{:?}", rig.calls());
    let mut router = Router::on(&rig.astation, rig.link);
    pace();
    let mac = Dev::new(&mut router, IDS, &rig.log, MAC, false);
    let features = &mac.a.welcome().features;
    assert!(
        features.iter().any(|f| f == "host.work"),
        "hosting is on: {features:?}"
    );
    for feature in ["host.delegated", "host.senders"] {
        assert!(!features.iter().any(|f| f == feature), "{features:?}");
    }
    pace();
    Dev::new(&mut router, IDS, &rig.log, SVC, true);
    let tables: i64 = rig
        .db()
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE name LIKE 'control%'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(tables, 0, "no control table");
    assert!(
        rig.runtime_log().contains(
            "atem runtime: delegated host work: off (not opted in; nothing kept from an earlier opt-in)"
        ),
        "{}",
        rig.runtime_log()
    );
    assert!(rig.calls().is_empty(), "{:?}", rig.calls());
}

/// #227 review I2 (the owner's decision, 2026-12-06), every build: a host
/// opted in through `runtime.toml` reads its Station's feed, which revokes
/// a service; started again opted out, it keeps only the control feeds'
/// enforcement for what its store keeps: the revoked service stays refused
/// (`unauthorized`, `revoked`) and the host goes on reading its feed (a
/// later revoke of another service, read with a `control_sync` on its new
/// link, refuses that one too), while its welcome lists neither
/// `host.delegated` nor `host.senders` and a native member's new task is
/// v1 (no admission record). runtime.log names what is kept.
#[test]
fn an_opted_out_host_keeps_a_revoke_and_its_feed_and_admits_new_tasks_v1() {
    use atem_client::control::{ControlAction, ToStation};
    let mut rig = Rig::with(Via::Relay, Hook::Off, true, Some(true));
    rig.require();
    serve_until_verified(&rig.station, rig.link, true);
    let revoked = |rig: &Rig| -> bool {
        rig.db()
            .query_row(
                "SELECT part FROM control_principals WHERE principal=?1",
                [format!("service:{SVC}")],
                |r| r.get::<_, String>(0),
            )
            .is_ok_and(|part| part.contains("\"revoked_by\""))
    };
    {
        let mut station = rig.station();
        for action in [
            ControlAction::Cover,
            ControlAction::Revoke {
                interrupt_running: false,
            },
        ] {
            let record = station.record_for(SVC, action);
            station.append(record);
        }
    }
    rig.within("the revoke read", || {
        {
            let mut station = rig.station();
            station.serve(rig.link);
            station.heads_now();
        }
        revoked(&rig)
    });
    {
        let mut router = Router::on(&rig.astation, rig.link);
        pace();
        let mac = Dev::new(&mut router, IDS, &rig.log, MAC, false);
        let features = &mac.a.welcome().features;
        assert!(
            features.iter().any(|f| f == "host.delegated"),
            "{features:?}"
        );
    }

    rig.restart(false);
    within("the start's line", || {
        rig.runtime_log().contains(
            "atem runtime: delegated host work: controls only (not opted in; kept from an earlier opt-in: control-feed enforcement for 1 revoked/held service, 0 delegated tasks finishing)",
        )
    });
    serve_until_verified(&rig.station, rig.link, false);
    let mut router = Router::on(&rig.astation, rig.link);
    // Refused `busy` until the stored control state loads, then revoked.
    let refused = (String::from("unauthorized"), Some(String::from("revoked")));
    within("the revoke enforced", || {
        let answer = service_hello(&mut router, &rig.log, SVC);
        assert!(answer.is_some(), "a revoked service admitted");
        answer == Some(refused.clone())
    });
    pace();
    Dev::new(&mut router, IDS, &rig.log, LATER, true);
    {
        let mut station = rig.station();
        let record = station.record_for(
            LATER,
            ControlAction::Revoke {
                interrupt_running: false,
            },
        );
        station.append(record);
    }
    rig.within("a control_sync on the new link", || {
        rig.station().heads_now();
        rig.calls()
            .iter()
            .any(|call| matches!(call, ToStation::ControlSync(_)))
    });
    within("the later revoke enforced", || {
        rig.station().serve(rig.link);
        service_hello(&mut router, &rig.log, LATER) == Some(refused.clone())
    });
    pace();
    let mut mac = Dev::new(&mut router, IDS, &rig.log, MAC, false);
    let features = mac.a.welcome().features.clone();
    assert!(features.iter().any(|f| f == "host.work"), "{features:?}");
    for feature in ["host.delegated", "host.senders"] {
        assert!(!features.iter().any(|f| f == feature), "{features:?}");
    }
    let launch = mac.session(&mut router, &rig);
    let new = task(IDS, &launch, "V1_AFTER_OPT_OUT", 60_000);
    enqueue(&mut mac, &mut router, &new);
    let record: String = rig
        .db()
        .query_row(
            "SELECT record FROM work WHERE id=?1",
            [new["task_id"].as_str().unwrap()],
            |r| r.get(0),
        )
        .unwrap();
    let record: Value = serde_json::from_str(&record).unwrap();
    assert!(record["delegated"].is_null(), "a v1 task: {record}");
    within("the revoke still enforced", || {
        service_hello(&mut router, &rig.log, SVC) == Some(refused.clone())
    });
}

/// Brief C (the removal: agreed with Astation, #120 7450924202; the
/// acknowledgments: Atem's own condition, stricter than that answer), every
/// build: a revoked service keeps an opted-out host reading its Station's feed
/// only until a manager removes that service from the device list and the
/// revoke's results are delivered. Opted in, the host reads the Station's
/// revoke (a service's own, issued 26 hours ago: its resends end at once,
/// §11.4) and its book holds nothing more for it; the list then removes the
/// service (the host's own fetch, committed). Started again opted out, the host
/// runs host work v1 (`off`), makes no Station control call, and keeps the
/// revoke's part as it was.
#[test]
fn a_revoked_service_removed_from_the_device_list_lets_an_opted_out_host_run_v1() {
    use atem_client::control::ControlAction;
    let mut rig = Rig::with(Via::Relay, Hook::Off, true, Some(true));
    rig.require();
    serve_until_verified(&rig.station, rig.link, true);
    let principal = format!("service:{SVC}");
    let part = |rig: &Rig| -> Option<String> {
        rig.db()
            .query_row(
                "SELECT part FROM control_principals WHERE principal=?1",
                [&principal],
                |r| r.get(0),
            )
            .ok()
    };
    let owed = |rig: &Rig| -> i64 {
        rig.db()
            .query_row(
                "SELECT count(*) FROM control_acks WHERE principal=?1",
                [&principal],
                |r| r.get(0),
            )
            .unwrap_or(-1)
    };
    {
        let mut station = rig.station();
        let now = support::r9log::host_now().wall_ms;
        station.station_time(now - 26 * 3_600_000);
        let record = station.record_for(
            SVC,
            ControlAction::Revoke {
                interrupt_running: false,
            },
        );
        station.station_time(now);
        station.append(record);
    }
    rig.within("the revoke read and its results delivered", || {
        {
            let mut station = rig.station();
            station.serve(rig.link);
            station.heads_now();
        }
        part(&rig).is_some_and(|p| p.contains("\"revoked_by\"")) && owed(&rig) == 0
    });
    let revoked = part(&rig).unwrap();
    // A manager removes the service; the host fetches and commits it.
    rig.log.remove(SVC);
    rig.station().set_log(&rig.log);
    let head = rig.log.log.head().seq;
    let committed = |rig: &Rig| {
        let path = rig.sandbox.config().join("pairing/membership.json");
        std::fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .and_then(|v| v["head"]["seq"].as_u64())
            == Some(head)
    };
    rig.within("the removal committed", || {
        {
            let mut station = rig.station();
            station.serve(rig.link);
            station.heads_now();
        }
        committed(&rig)
    });

    rig.restart(false);
    within("the start's line", || {
        rig.runtime_log()
            .lines()
            .rfind(|l| l.contains("atem runtime: delegated host work: "))
            == Some(
                "atem runtime: delegated host work: off (not opted in; nothing kept from an earlier opt-in)",
            )
    });
    rig.station().heads_now();
    rig.round_trip();
    std::thread::sleep(Duration::from_secs(1));
    rig.station().heads_now();
    rig.round_trip();
    assert!(rig.calls().is_empty(), "{:?}", rig.calls());
    assert_eq!(
        part(&rig).as_deref(),
        Some(revoked.as_str()),
        "kept as it was"
    );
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

/// Waits, on the real clock, until `at`.
fn sleep_until(at: Instant) {
    std::thread::sleep(at.saturating_duration_since(Instant::now()));
}

/// On `via`, with `host.senders`: the host announces it once, right after
/// the Station verified its proof on that link (the exact agreed bytes,
/// taken: never before the verdict, which it would be ignored for); the
/// Station's `heads` then carry the host's own mailbox, and the host reads
/// it there.
fn announces_after_its_verified_proof(via: Via) {
    let rig = Rig::start(via, Hook::Senders);
    rig.require();
    serve_until_verified(&rig.station, rig.link, true);
    {
        let mut station = rig.station();
        assert_eq!(station.host_features(), [recorded(rig.link)]);
        assert!(
            station
                .proofs()
                .iter()
                .any(|proof| proof.link == rig.link && proof.verdict.is_ok())
        );
        assert!(station.announced(rig.link));
    }
    let mailbox_id = rig.station().mailbox_id();
    assert_eq!(rig.heads(), Some(mailbox_id), "{via:?}");
    assert_eq!(rig.dump()["station"]["link"]["kind"], via.kind());
    // Once: nothing more after two passes, and a round trip on the link
    // after them, so whatever the host sent before its answer reached the
    // Station's tap.
    rig.two_passes();
    rig.round_trip();
    rig.station().serve(rig.link);
    assert_eq!(rig.station().host_features().len(), 1, "{via:?}");
}

#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES and ATEM_TEST_STATE_DUMP hooks"
)]
fn on_the_relay_the_host_announces_host_senders_after_its_verified_proof() {
    announces_after_its_verified_proof(Via::Relay);
}

#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES and ATEM_TEST_STATE_DUMP hooks"
)]
fn on_a_routed_relay_link_the_host_announces_host_senders_after_its_verified_proof() {
    announces_after_its_verified_proof(Via::Routed);
}

#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES and ATEM_TEST_STATE_DUMP hooks"
)]
fn through_astations_local_proxy_the_host_announces_host_senders_after_its_verified_proof() {
    announces_after_its_verified_proof(Via::Local);
}

/// A fresh proof on the same connection, through Astation's local proxy
/// (the relay never challenges a routed link again): the Station's fresh
/// challenge 30 s after the verdict retires the announcement, and its
/// `heads` right behind it name no mailbox (the host holds none); the host
/// proves again, announces again on the same socket, and the mailbox's
/// head is back. No reconnect. On the real clock (the route's 30 s is the
/// monotonic clock's): about 31 s.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_fresh_proof_on_the_same_connection_retires_the_announcement_until_announced_again() {
    let rig = Rig::start(Via::Local, Hook::Senders);
    rig.require();
    serve_until_verified(&rig.station, rig.link, true);
    let verdict_seen = Instant::now();
    let mailbox_id = rig.station().mailbox_id();
    assert_eq!(rig.heads(), Some(mailbox_id.clone()));
    // 30 s after the verdict, the Station's fresh challenge with its heads
    // right behind it.
    sleep_until(verdict_seen + Duration::from_millis(30_500));
    let before = rig.dump()["station"]["heads"].as_u64().unwrap();
    {
        let mut station = rig.station();
        station.challenge(rig.link);
        assert!(!station.announced(rig.link), "retired at the challenge");
        station.heads_now();
    }
    rig.within("the heads without the mailbox read", || {
        let station = rig.dump()["station"].clone();
        station["heads"].as_u64() > Some(before) && station["mailbox"]["announced"].is_null()
    });
    // Proved again and announced again, on the same socket.
    serve_until_verified(&rig.station, rig.link, true);
    assert_eq!(rig.heads(), Some(mailbox_id));
    let station = rig.station();
    assert_eq!(
        station.host_features(),
        [recorded(rig.link), recorded(rig.link)]
    );
    let proofs: Vec<_> = station.proofs().iter().map(|p| p.link).collect();
    assert_eq!(proofs, [rig.link, rig.link]);
    assert!(station.proofs().iter().all(|p| p.verdict.is_ok()));
    drop(station);
    assert_eq!(
        rig.astation.sender().latest(),
        Some(rig.link),
        "no reconnect"
    );
}

/// A refused proof (the Station expects another `atem_id`) through
/// Astation's local proxy: the host announces nothing, the Station records
/// nothing, and its `heads` name no mailbox.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_refused_proof_gets_no_announcement_and_no_mailbox_head() {
    let rig = Rig::start(Via::Local, Hook::Senders);
    rig.station().require_proof(ASTATION, "another-atem-id");
    rig.station().on_link(rig.link);
    let proof = rig.proof_seen(0);
    assert!(proof.verdict.is_err(), "{:?}", proof.verdict);
    rig.within("the refusal's line", || {
        rig.runtime_log().contains(
            "host_route refused through Astation's local link: atem_id_mismatch; the link stays",
        )
    });
    rig.two_passes();
    rig.round_trip();
    assert_eq!(rig.heads(), None);
    let mut station = rig.station();
    assert!(station.host_features().is_empty(), "nothing announced");
    assert!(!station.announced(rig.link) && !station.verified(rig.link));
}

/// A suspended proof (B-1 through Astation's local proxy: the proof
/// verified, the account suspended): the host announces nothing and the
/// Station's `heads` name no mailbox. Restored, the Station's fresh
/// challenge 30 s after that verdict is proved, the host announces, and the
/// mailbox's head comes. On the real clock: about 31 s.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_suspended_proof_gets_no_announcement_until_a_fresh_proof_verifies() {
    let rig = Rig::start(Via::Local, Hook::Senders);
    rig.require();
    {
        let mut station = rig.station();
        station.suspend_at_proof(TEXT);
        station.on_link(rig.link);
    }
    let refused = rig.proof_seen(0);
    assert!(
        refused.verdict.is_ok(),
        "it verified: {:?}",
        refused.verdict
    );
    rig.within("the suspension's line", || {
        rig.runtime_log().contains(
            "host_route refused through Astation's local link: service_suspended; the link stays",
        )
    });
    let verdict_seen = Instant::now();
    rig.two_passes();
    rig.round_trip();
    assert_eq!(rig.heads(), None);
    assert!(
        rig.station().host_features().is_empty(),
        "nothing announced"
    );
    // Restored: the fresh challenge 30 s after the verdict.
    rig.station().restore();
    sleep_until(verdict_seen + Duration::from_millis(30_500));
    rig.station().challenge(rig.link);
    serve_until_verified(&rig.station, rig.link, true);
    assert_eq!(rig.station().host_features(), [recorded(rig.link)]);
    let mailbox_id = rig.station().mailbox_id();
    assert_eq!(rig.heads(), Some(mailbox_id));
}

/// Hook off and not opted in (nothing sets the hook's variable): on the
/// relay the Station verifies the host's proof and the host sends no
/// `host_features` after it; through Astation's local proxy the host
/// answers no challenge at all. The Station records nothing and its
/// `heads` never carry the host's mailbox. Observed through the link (a
/// round trip after the verdict), so a release build runs it too.
#[test]
fn with_the_hook_off_the_host_never_announces_host_senders() {
    let rig = Rig::start(Via::Relay, Hook::Off);
    rig.require();
    serve_until_verified(&rig.station, rig.link, false);
    rig.round_trip();
    {
        let mut station = rig.station();
        station.serve(rig.link);
        assert!(station.host_features().is_empty(), "nothing announced");
        assert!(station.verified(rig.link) && !station.announced(rig.link));
    }
    let rig = Rig::start(Via::Local, Hook::Off);
    rig.require();
    rig.station().on_link(rig.link);
    rig.round_trip();
    let mut station = rig.station();
    station.serve(rig.link);
    assert!(station.proofs().is_empty(), "no challenge answered");
    assert!(station.host_features().is_empty(), "nothing announced");
    assert!(!station.announced(rig.link));
}
