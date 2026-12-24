//! `host_features` (#120 7428460136, agreed with Astation): a paired host
//! announces `host.senders` and `host.native_mail`, in one message, on a
//! connection right after each route proof the Station verified there, and
//! the Station takes it only on a link whose latest proof verified; a new
//! challenge or proof, a refusal, a suspension and the link's end retire
//! it, and the Station's `heads` carry the host's own mailbox only on a
//! link that announced `host.senders` (host-work-v1 §11.5 rule 6), its
//! native mailbox only on one that announced `host.native_mail`
//! (designs/offline-tasks.md §2.4). Against the fake Station
//! (tests/support/station.rs): first the fake itself, a raw client playing
//! the host on a link Astation authenticated; then the real runtime on the
//! relay with Astation in the room and on a routed relay link (its debug
//! state dump read, so debug builds only), and in every build: what a
//! paired host runs from its start (the welcome's features,
//! `host_senders_status`, the control feed and the native mailbox read, the
//! host encryption key), across a restart and with hosting paused, and a
//! native member's tasks run with its channel closed.
#![cfg(target_os = "linux")]
mod support;

use atem_client::control::{Accept, Heads};
use atem_client::host_features::HostFeatures;
use atem_client::host_route::{
    HostChallenge, HostRouteBody, RelayReply, host_route_message, sign_host_route,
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
use support::station::{
    FakeStation, FeaturesSeen, FeaturesTaken, HOST_NATIVE_MAIL, HOST_SENDERS, Pump,
    serve_until_verified,
};
use support::{Sandbox, within};
use tokio_tungstenite::tungstenite::{self, Message as WsMessage, stream::MaybeTlsStream};

const ACCOUNT: &str = "acct-host-features";
const HOST: &str = "host-features";
/// The host's `host_channel_key` seed.
const HOST_SEED: &str = "host features host";
/// The fake Station's origin when no runtime reaches it (the fake
/// Station's own test).
const NO_RELAY: &str = "http://127.0.0.1:1";
/// The Station's text when it suspends the account (III.5).
const TEXT: &str = "service suspended: account disabled at Agora.Build";
/// The host the clients name.
const IDS: HostIds = HostIds {
    account: ACCOUNT,
    host: HOST,
};

/// An announcement listing `host.senders` alone (the raw host's).
fn senders() -> String {
    HostFeatures::senders().to_json()
}

/// An announcement listing `names`, in one message.
fn listing(names: &[&str]) -> String {
    HostFeatures::new(names).unwrap().to_json()
}

/// The announcement a runtime sends: `host.senders` and `host.native_mail` in one message (designs/offline-tasks.md §2.4, §3.1).
fn both() -> String {
    listing(&[HOST_SENDERS, HOST_NATIVE_MAIL])
}

/// `host_features` taken from `link`, as `message`.
fn recorded_as(link: u64, message: String) -> FeaturesSeen {
    FeaturesSeen {
        link,
        message,
        taken: FeaturesTaken::Recorded,
    }
}

/// `host_features` listing `host.senders` alone taken from `link` (the raw
/// host's).
fn recorded(link: u64) -> FeaturesSeen {
    recorded_as(link, senders())
}

// ── The fake Station itself ──

/// The host's side of a link Astation authenticated, played by the test:
/// an authenticated raw client of the fake Astation, the Station's
/// challenges and verdicts on it as in the relay identity room.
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

    /// The Station's next message, `heads`: the host senders' mailbox it
    /// names.
    fn heads(&mut self) -> Option<String> {
        let (mailbox, native) = self.mailboxes();
        assert_eq!(native, None, "no native mailbox announced");
        mailbox
    }

    /// The Station's next message, `heads`: the host senders' mailbox and
    /// the native mailbox it names.
    fn mailboxes(&mut self) -> (Option<String>, Option<String>) {
        let text = self.text();
        let heads = Heads::decode_with(
            text.as_bytes(),
            Accept {
                mailbox: true,
                native_mailbox: true,
            },
        )
        .unwrap_or_else(|e| panic!("not heads: {text}: {e}"));
        (
            heads.mailbox.map(|m| m.mailbox_id),
            heads.native_mailbox.map(|m| m.mailbox_id),
        )
    }

    /// The host's relay route proof for `challenge`, at `log`'s head,
    /// naming `atem_id`.
    fn prove(&mut self, log: &TestLog, challenge: &HostChallenge, atem_id: &str) {
        let mut keys = SoftwareKeys::new();
        let key = KeyId::new("host_key");
        keys.insert_ed25519(key.clone(), &secret(HOST_SEED));
        let body = HostRouteBody::at(&log.log, HOST, atem_id, challenge);
        let proof = sign_host_route(&keys, &key, &body).unwrap();
        self.send(host_route_message(&proof).to_string());
    }
}

/// The fake Station on its own (no runtime), a raw client playing the host
/// on a link Astation authenticated, which the Station keeps through a
/// suspension: a `host_features` before any proof, or one the
/// shared reader refuses, is ignored (kept as ignored); after a verified
/// proof it is taken and the link's `heads` name the host's mailbox (a
/// list without `host.senders` is taken but announces nothing); a fresh
/// challenge retires it until the next verified proof; after a refused or
/// a suspended proof it is ignored; a suspension retires it; one from
/// another link than the proved one is ignored; per name, the latest one
/// taken says what the link announced (`host.native_mail`: `heads` name
/// the native mailbox, an id of its own); and the link's end retires it.
#[test]
fn the_fake_station_takes_host_features_only_after_a_verified_proof() {
    const ATEM_ID: &str = "host-features-1a2b3c4d";
    let astation = FakeAstation::start();
    let mut log = TestLog::genesis(ACCOUNT, &secret("host features astation"));
    log.add_host(HOST, 1, &secret(HOST_SEED));
    let mut station = FakeStation::new(&astation, NO_RELAY, &log, HOST, 1);
    station.silence_heads(true);
    station.require_relay_proof(ASTATION, ATEM_ID);
    let mut host = RawHost::connect(&astation);
    let link = host.link;
    let mailbox_id = station.mailbox_id();
    // The Station's challenge on the link.
    station.on_link(link);
    station.challenge(link);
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
    assert!(!station.announced(link, HOST_SENDERS) && !station.verified(link));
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
    assert!(station.announced(link, HOST_SENDERS));
    station.heads_now();
    assert_eq!(host.heads(), Some(mailbox_id.clone()));
    // A fresh challenge retires it: no mailbox, and an announcement now is
    // ignored, until the next proof verified.
    station.challenge(link);
    let challenge = host.challenge();
    assert!(!station.announced(link, HOST_SENDERS) && !station.verified(link));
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
    station.require_relay_proof(ASTATION, "another-atem-id");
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
    assert!(!station.announced(link, HOST_SENDERS));
    station.heads_now();
    assert_eq!(host.heads(), None);
    // Verified again, then a suspension (the notice, the link kept)
    // retires it.
    station.require_relay_proof(ASTATION, ATEM_ID);
    station.challenge(link);
    let challenge = host.challenge();
    host.prove(&log, &challenge, ATEM_ID);
    host.send(senders());
    within("read", || {
        station.serve(link);
        station.host_features().len() == 8
    });
    assert!(matches!(host.verdict(), RelayReply::Ok { .. }));
    assert!(station.announced(link, HOST_SENDERS));
    station.suspend(TEXT, &[]);
    assert!(host.text().contains("service_suspended"), "the notice");
    assert!(!station.announced(link, HOST_SENDERS) && !station.verified(link));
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
    assert!(!station.announced(other.link, HOST_SENDERS));
    assert!(station.announced(link, HOST_SENDERS));
    // Both names in one message (designs/offline-tasks.md §2.4): each
    // announced, `heads` naming both mailboxes, each its own; native mail
    // alone then: the host senders' mailbox goes from `heads`.
    let native_id = station.native_mailbox_id();
    assert_ne!(native_id, mailbox_id);
    host.send(listing(&[HOST_SENDERS, HOST_NATIVE_MAIL]));
    host.send(listing(&[HOST_NATIVE_MAIL]));
    within("read", || {
        station.serve(link);
        station.host_features().len() == 13
    });
    assert_eq!(
        station.host_features()[11],
        recorded_as(link, listing(&[HOST_SENDERS, HOST_NATIVE_MAIL]))
    );
    assert!(station.announced(link, HOST_NATIVE_MAIL));
    assert!(
        !station.announced(link, HOST_SENDERS),
        "the latest replaces"
    );
    station.heads_now();
    assert_eq!(host.mailboxes(), (None, Some(native_id.clone())));
    host.send(both());
    within("read", || {
        station.serve(link);
        station.host_features().len() == 14
    });
    station.heads_now();
    assert_eq!(host.mailboxes(), (Some(mailbox_id), Some(native_id)));
    // The link's end retires it.
    drop(host);
    within("the link's end", || {
        !station.announced(link, HOST_SENDERS) && !station.announced(link, HOST_NATIVE_MAIL)
    });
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
}

impl Via {
    /// The kind of the host's Station link, as its state dump names it.
    fn kind(self) -> &'static str {
        match self {
            Via::Relay => "relay",
            Via::Routed => "routed",
        }
    }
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
    /// hosting on, the runtime running; the fake Station (its own
    /// `heads` silenced) holds the same list and requires no proof until
    /// the test says ([`Rig::require`]). On the relay its challenge at
    /// connect is the Station's: the fake Station answers the proof.
    fn start(via: Via) -> Rig {
        let sandbox = Sandbox::new();
        write_verified_pairing(&sandbox.config(), ACCOUNT, HOST, 1);
        let host_seed = secret(HOST_SEED);
        let mut log = TestLog::genesis(ACCOUNT, &secret("host features astation"));
        log.add_host(HOST, 1, &host_seed);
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
        private(
            &sandbox.config().join("runtime.toml"),
            &hosting_toml(&sandbox.home, &env_file, &[format!("member:{MAC}")]),
        );
        let astation_in_the_room = via == Via::Relay;
        let (astation, relay_events) = FakeAstation::start_relay(move |_| Reply::Station {
            astation: astation_in_the_room,
        });
        let relay_events = Some(relay_events);
        let relay_url = astation.url.clone();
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
            relay_url,
            log,
        };
        rig.runtime = Some(rig.spawn());
        rig.link = rig.next_link();
        rig
    }

    /// `atem runtime` with the debug hooks, its output appended to
    /// `runtime.log`.
    fn spawn(&self) -> Child {
        let output = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.sandbox.dir.path().join("runtime.log"))
            .unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_atem"));
        command.env_clear();
        // A paired host never connects locally: no local Astation.
        let local = "ws://127.0.0.1:1/ws";
        let faults = self.sandbox.dir.path().join("faults");
        std::fs::create_dir_all(&faults).unwrap();
        command
            .arg("runtime")
            .env("ATEM_TEST_PTY_FAULTS", faults)
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.sandbox.home)
            .env("ATEM_SERVICE", "off")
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

    /// The runtime stopped (`SIGTERM`, a clean exit) and started again, on
    /// its new link.
    fn restart(&mut self) {
        let mut child = self.runtime.take().unwrap();
        assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGTERM) }, 0);
        assert!(child.wait().unwrap().success());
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

    /// The host's Station calls on its link so far (§11.4's; the mailbox
    /// calls are [`Rig::native_calls`]'s), as the shared reader reads them,
    /// the Station serving the link first.
    fn calls(&self) -> Vec<atem_client::control::ToStation> {
        let mut station = self.station();
        station.serve(self.link);
        station
            .sent_on(self.link)
            .iter()
            .filter(|bytes| {
                atem_client::host_mail::mailbox::MailboxToStation::decode(bytes.as_bytes()).is_err()
            })
            .map(|bytes| atem_client::control::ToStation::decode(bytes.as_bytes()).unwrap())
            .collect()
    }

    /// The host's calls of its native mailbox on its link so far
    /// (designs/offline-tasks.md §3.2), the Station serving the link first.
    fn native_calls(&self) -> Vec<atem_client::host_mail::mailbox::MailboxToStation> {
        let mut station = self.station();
        station.serve(self.link);
        station
            .native_calls()
            .into_iter()
            .filter(|(link, _)| *link == self.link)
            .map(|(_, call)| call)
            .collect()
    }

    /// The runtime's link: the one Astation authenticated, or the one the
    /// relay took the proof of (routed).
    fn next_link(&self) -> u64 {
        let deadline = Instant::now() + WAIT;
        let left = || deadline.saturating_duration_since(Instant::now());
        match self.via {
            Via::Relay => loop {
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
        station.require_relay_proof(ASTATION, &atem_id);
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

/// Whether the host-work store still marks its control state never read
/// in full (`control_unread`; none before the table is made).
fn never_read(rig: &Rig) -> Option<bool> {
    rig.db()
        .query_row("SELECT EXISTS(SELECT 1 FROM control_unread)", [], |r| {
            r.get(0)
        })
        .ok()
}

/// Every build, no setting: a paired host reads its Station's control feed
/// in full (a `control_sync`) and its native mailbox once it announced both
/// names (once, the exact bytes) after its verified proof. Its welcome lists
/// `host.delegated`, `host.senders`, `host.native_mail` and
/// `host.task_hints`, and `host_senders_status` answers `enabled`. The host
/// encryption key, made at its start (pinned before the key existed), goes
/// to a manager asking for it (its `enc_sig` verified with the host's
/// `host_key`), and `atem status` shows it as `Host key:`. A restart keeps
/// all of it, the key too. Started with hosting paused, the host still
/// announces both, `host_senders_status` answers `paused` and the welcome
/// lists no host work.
#[test]
fn a_paired_host_runs_delegated_work_and_host_messaging() {
    use atem_client::connect::{Event as ClientEvent, Identity};
    use atem_client::control::ToStation;
    use atem_client::host_mail::mailbox::MailboxToStation;
    use atem_client::session::host_senders_status::{FEATURE, State};
    let mut rig = Rig::start(Via::Relay);
    rig.require();
    serve_until_verified(&rig.station, rig.link, &[HOST_SENDERS, HOST_NATIVE_MAIL]);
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
    // Its native mailbox read: a sync naming the mailbox the Station
    // announced.
    let native = rig.station().native_mailbox_id();
    rig.within("its native mailbox read", || {
        rig.station().heads_now();
        rig.native_calls()
            .iter()
            .any(|call| matches!(call, MailboxToStation::Sync(sync) if sync.mailbox_id == native))
    });
    let key_file = rig.sandbox.config().join("pairing/host_enc_key");
    let made = std::fs::read(&key_file).expect("made at start");
    let mut last_runtime = String::new();
    let mut runs = |rig: &Rig, hosting: bool| {
        rig.round_trip();
        {
            let station = rig.station();
            let seen: Vec<FeaturesSeen> = station
                .host_features()
                .iter()
                .filter(|seen| seen.link == rig.link)
                .cloned()
                .collect();
            assert_eq!(seen, [recorded_as(rig.link, both())], "once, both");
        }
        let mut router = Router::on(&rig.astation, rig.link);
        pace();
        let mut manager = router
            .connect("status", &rig.log, HOST, &Identity::native(MAC, auth(MAC)))
            .unwrap();
        let welcome = manager.welcome();
        assert_ne!(last_runtime, welcome.runtime_gen);
        last_runtime = welcome.runtime_gen.clone();
        let features = welcome.features.clone();
        assert!(features.iter().any(|f| f == FEATURE), "{features:?}");
        for feature in [
            "host.work",
            "host.delegated",
            "host.senders",
            "host.native_mail",
            "host.task_hints",
        ] {
            assert_eq!(
                features.iter().any(|f| f == feature),
                hosting,
                "{feature}: {features:?}"
            );
        }
        let (id, frame) = manager.host_senders_status(client_ms()).unwrap();
        let events = router.round("status", &mut manager, &frame).unwrap();
        let state = match hosting {
            true => State::Enabled,
            false => State::Paused,
        };
        assert!(matches!(
            &events[..],
            [ClientEvent::HostSendersStatus(result)] if result.re == id && result.state == state
        ));
        if hosting {
            let (id, frame) = manager.send_host_enc_key_get(client_ms()).unwrap();
            let events = router.round("status", &mut manager, &frame).unwrap();
            let [ClientEvent::Family(family)] = &events[..] else {
                panic!("one answer: {events:?}");
            };
            let answer =
                atem_client::session::r9::HostEncKey::from_data(family.data.as_ref().unwrap())
                    .unwrap();
            assert!(answer.answers(&id, HOST, 1));
            let host_key = rig.log.log.host(HOST).unwrap().host_key.clone();
            atem_client::membership::verify_host_enc_sig(
                &host_key,
                ACCOUNT,
                &rig.log.log.genesis_hash(),
                HOST,
                1,
                answer.enc_key.as_32().unwrap(),
                &answer.enc_sig,
            )
            .expect("enc_sig verifies");
            let file: Value = serde_json::from_slice(&std::fs::read(&key_file).unwrap()).unwrap();
            assert_eq!(
                file["current"]["pub"],
                atem_client::encoding::b64u(answer.enc_key.as_bytes())
            );
        }
        router.close("status");
        let (status, _, _) = rig.sandbox.atem(&["status"]);
        assert!(
            status.lines().any(|l| l.starts_with("Host key:")),
            "{status}"
        );
        assert_eq!(std::fs::read(&key_file).unwrap(), made, "the same key");
    };
    runs(&rig, true);
    rig.restart();
    serve_until_verified(&rig.station, rig.link, &[HOST_SENDERS, HOST_NATIVE_MAIL]);
    runs(&rig, true);
    let config = rig.sandbox.config().join("runtime.toml");
    let text = std::fs::read_to_string(&config).unwrap();
    let paused = text.replacen("enabled = true", "enabled = false", 1);
    assert_ne!(text, paused);
    support::delegated::replace(&config, &paused);
    rig.restart();
    serve_until_verified(&rig.station, rig.link, &[HOST_SENDERS, HOST_NATIVE_MAIL]);
    runs(&rig, false);
}

/// Every build: a native member's tasks are delegated and run while its
/// channel is closed (VII.A test 1, which delegated_binary runs with the
/// debug hooks): the Mac enqueues four and goes while the first runs; the
/// others start and end with no channel of the Mac open, the Station online
/// opening the gate, the runtime restarted while the third runs. Each ran
/// once, on one attempt, and completed at its turn's end
/// (designs/task-results.md §1.4).
#[test]
fn a_native_members_tasks_run_with_its_channel_closed() {
    let mut rig = Rig::start(Via::Relay);
    rig.require();
    serve_until_verified(&rig.station, rig.link, &[HOST_SENDERS, HOST_NATIVE_MAIL]);
    rig.station().silence_heads(false);
    let _pump = Pump::start(rig.station.clone());
    let mut router = Router::on(&rig.astation, rig.link);
    pace();
    let mut mac = Dev::new(&mut router, IDS, &rig.log, MAC, false);
    let launch = mac.session(&mut router, &rig);
    let tasks = [
        "FEATURES_FIRST",
        "FEATURES_SECOND",
        "FEATURES_THIRD",
        "FEATURES_FOURTH",
    ]
    .map(|prompt| (prompt, task(IDS, &launch, prompt, 3_600_000)));
    for (_, t) in &tasks {
        assert_eq!(enqueue(&mut mac, &mut router, t)["state"], "queued");
        assert!(
            record(&rig, &t["task_id"])["delegated"].is_object(),
            "a delegated task"
        );
    }
    in_turn(&rig, &tasks[0].1["task_id"], tasks[0].0);
    // The Mac goes while the first task runs.
    mac.close(&mut router);
    for (index, (prompt, t)) in tasks.iter().enumerate() {
        in_turn(&rig, &t["task_id"], prompt);
        if index == 2 {
            rig.restart();
        }
        complete_turn(&rig, &t["task_id"]);
    }
    let text = input(&rig);
    for (prompt, t) in &tasks {
        assert_eq!(text.matches(prompt).count(), 1, "{prompt}");
        let ends: Vec<_> = attempts(&rig, &t["task_id"])
            .into_iter()
            .map(|(_, end)| end)
            .collect();
        assert_eq!(ends, [Some("started".to_string())]);
        assert_eq!(stored(&rig, &t["task_id"])["state"], "completed");
    }
}

/// The host answers one channel `init` a second on a link (§R9.7
/// "Limits"; a release build has no hook lifting it): waits that long
/// before a channel that must be admitted.
fn pace() {
    std::thread::sleep(Duration::from_millis(1_100));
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

/// On `via`: the host announces `host.senders` once, right after
/// the Station verified its proof on that link, with `host.native_mail` in
/// the same message (the exact bytes, taken: never before the verdict,
/// which it would be ignored for); the Station's `heads` then carry the
/// host's own mailbox and its native mailbox, and the host reads them
/// there.
fn announces_after_its_verified_proof(via: Via) {
    let rig = Rig::start(via);
    rig.require();
    serve_until_verified(&rig.station, rig.link, &[HOST_SENDERS, HOST_NATIVE_MAIL]);
    {
        let mut station = rig.station();
        assert_eq!(station.host_features(), [recorded_as(rig.link, both())]);
        assert!(
            station
                .proofs()
                .iter()
                .any(|proof| proof.link == rig.link && proof.verdict.is_ok())
        );
        assert!(station.announced(rig.link, HOST_SENDERS));
        assert!(station.announced(rig.link, HOST_NATIVE_MAIL));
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
    ignore = "needs the debug ATEM_TEST_STATE_DUMP hook"
)]
fn on_the_relay_the_host_announces_host_senders_after_its_verified_proof() {
    announces_after_its_verified_proof(Via::Relay);
}

#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_STATE_DUMP hook"
)]
fn on_a_routed_relay_link_the_host_announces_host_senders_after_its_verified_proof() {
    announces_after_its_verified_proof(Via::Routed);
}
