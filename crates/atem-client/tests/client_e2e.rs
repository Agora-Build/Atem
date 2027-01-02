//! The r9 client machines used the way apps will, through the public API
//! only, over real loopback sockets (TCP on 127.0.0.1 and Unix socket
//! pairs, 4-byte length-prefixed frames). The host is a test host built
//! from the crate's responder role and host-side pieces
//! (`support/host.rs`; the real runtime host is Task 7). The relay for
//! pushes and restores is a socket peer running the crate's reference
//! relay ledger, or the fake log/envelope store of `support`. Keys and log
//! L are the r9 test vectors. One shared test clock drives both ends.
mod support;

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use atem_client::canonical::StrictValue;
use atem_client::channel::HostAccept;
use atem_client::channel::wire::{Frame, parse_frame};
use atem_client::connect::{Attached, ConnectError, Connector, Event, Identity, NextStep};
use atem_client::membership::publish::AppendReply;
use atem_client::membership::{Entry, Head, Member, MemberKind, Membership, Role};
use atem_client::principal::{ClientKind, Permission};
use atem_client::push::{
    self, DeviceClass, Hint, HintBook, HintPlain, RecipientInfo, RelayLedger, Verdict, Verifier,
};
use atem_client::restore::{Enrollment, Freshness, RestoreError, RestoreFlow, UserNotice};
use atem_client::session::client::ReplyOutcome;
use atem_client::session::files::{ChatFile, FileState};
use atem_client::session::wire::{
    self, Deliver, Envelope, Op, ReceiptKind, ReceiptState, SessionMessage,
};
use atem_client::{KeyId, SignedObject};
use serde_json::{Value, json};
use support::host::{HostConn, HostCore, HostSession};
use support::*;

const WALL: u64 = 1_793_264_001_000;
/// The group `SES_A` belongs to: the first of the two the vector
/// `SV7_groups` scopes svc-discord to.
const GROUP_A: &str = "3f0c9a52-7d1e-4b8a-9c46-2e5d8f71a0b3";
/// The group `SES_B` belongs to, which no scope of the vectors names.
const GROUP_C: &str = "c5e2a1f8-93b4-4d07-8a6e-0f4b7d2c9e15";
const SES_A: &str = "ses-aaaaaaaaaaaa";
const SES_B: &str = "ses-bbbbbbbbbbbb";

// ------------------------------------------------------------- transport

fn send(stream: &mut impl Write, frame: &[u8]) -> bool {
    let len = u32::try_from(frame.len()).unwrap().to_be_bytes();
    stream.write_all(&len).is_ok() && stream.write_all(frame).is_ok() && stream.flush().is_ok()
}

fn recv(stream: &mut impl Read) -> Option<Vec<u8>> {
    let mut len = [0u8; 4];
    stream.read_exact(&mut len).ok()?;
    let mut frame = vec![0u8; u32::from_be_bytes(len) as usize];
    stream.read_exact(&mut frame).ok()?;
    Some(frame)
}

/// One end of a connection: writes go out at once, reads arrive through a
/// reader thread (so a test can wait for "nothing more").
struct Wire {
    tx: Box<dyn Write + Send>,
    rx: Receiver<Vec<u8>>,
}

impl Wire {
    fn new<S: Read + Write + Send + 'static>(stream: S, reader: S) -> Wire {
        let (tx, rx) = mpsc::channel();
        let mut reader = reader;
        thread::spawn(move || {
            while let Some(frame) = recv(&mut reader) {
                if tx.send(frame).is_err() {
                    break;
                }
            }
        });
        Wire {
            tx: Box::new(stream),
            rx,
        }
    }

    fn tcp(stream: TcpStream) -> Wire {
        let reader = stream.try_clone().unwrap();
        Wire::new(stream, reader)
    }

    fn unix(stream: UnixStream) -> Wire {
        let reader = stream.try_clone().unwrap();
        Wire::new(stream, reader)
    }

    fn send(&mut self, frame: &[u8]) {
        assert!(send(&mut self.tx, frame), "the peer is gone");
    }

    fn recv(&self) -> Option<Vec<u8>> {
        self.rx.recv_timeout(Duration::from_secs(5)).ok()
    }

    /// The next frame within `ms`, or `None` (nothing came, or closed).
    fn try_recv(&self, ms: u64) -> Option<Vec<u8>> {
        self.rx.recv_timeout(Duration::from_millis(ms)).ok()
    }
}

// ----------------------------------------------------------------- world

/// The shared clock, the test host and its server.
struct World {
    v: Vectors,
    book: Book,
    clock: Arc<Mutex<Clock>>,
    core: Arc<Mutex<HostCore>>,
}

fn log_of(v: &Vectors, labels: &[&str], clock: &Clock) -> Membership {
    Membership::verify_chain(ACCOUNT, &genesis_hash(), &v.entries(labels), &clock.now)
        .unwrap()
        .membership
}

const L: [&str; 6] = ["E1", "E2", "E3", "E4", "E5", "E6"];

/// A service's scope narrowed to `SES_A`'s group, as a `set_roles` whose
/// scope lists it would (the stand-in host's `authority_override`).
fn scope_to_group_a(authority: &mut atem_client::principal::Authority) {
    if authority.client_kind == ClientKind::Service
        && let Some(scope) = authority.scope.as_mut()
    {
        scope.groups = Some(vec![GROUP_A.into()]);
    }
}

impl World {
    fn new(host_labels: &[&str]) -> World {
        let v = Vectors::load();
        let book = Book::load();
        let clock = Clock::at(WALL);
        let log = log_of(&v, host_labels, &clock);
        let seed = unhex32(
            book.keys["host-a"]["host_key"]["secret_hex"]
                .as_str()
                .unwrap(),
        );
        let sessions = vec![
            HostSession {
                session_id: SES_A.into(),
                process_gen: "22222222-2222-4222-8222-222222222222".into(),
                group: Some(GROUP_A.into()),
            },
            HostSession {
                session_id: SES_B.into(),
                process_gen: "33333333-3333-4333-8333-333333333333".into(),
                group: Some(GROUP_C.into()),
            },
        ];
        let core = HostCore::new(log, clock.now.clone(), &seed, sessions);
        World {
            v,
            book,
            clock: Arc::new(Mutex::new(clock)),
            core: Arc::new(Mutex::new(core)),
        }
    }

    fn mono(&self) -> u64 {
        self.clock.lock().unwrap().now.mono_ms
    }

    fn advance(&self, ms: u64) {
        self.clock.lock().unwrap().advance(ms);
        self.sync();
    }

    fn set_wall(&self, wall: u64) {
        self.clock.lock().unwrap().set_wall(wall);
        self.sync();
    }

    /// The host sees the clock and runs its timers.
    fn sync(&self) {
        let now = self.clock.lock().unwrap().now.clone();
        let mut core = self.core.lock().unwrap();
        core.now = now;
        core.tick();
    }

    fn log(&self, labels: &[&str]) -> Membership {
        log_of(&self.v, labels, &self.clock.lock().unwrap())
    }

    /// Serves one connection: a host thread reading frames from `wire`.
    fn serve(&self, mut wire: Wire) {
        let core = self.core.clone();
        let clock = self.clock.clone();
        thread::spawn(move || {
            let mut conn = HostConn::new(&mut core.lock().unwrap());
            loop {
                let frame = wire.try_recv(10);
                let mut core = core.lock().unwrap();
                core.now = clock.lock().unwrap().now.clone();
                let out = match frame {
                    Some(f) => conn.on_frame(&mut core, &f),
                    None => {
                        core.tick();
                        conn.poll(&mut core)
                    }
                };
                drop(core);
                for f in &out.frames {
                    if !send(&mut wire.tx, f) {
                        return;
                    }
                }
                if out.close {
                    return; // dropping the wire closes the transport
                }
            }
        });
    }

    /// A TCP connection to the host.
    fn tcp(&self) -> Wire {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        self.serve(Wire::tcp(server));
        Wire::tcp(client)
    }

    /// A Unix socket pair to the host.
    fn unix(&self) -> Wire {
        let (a, b) = UnixStream::pair().unwrap();
        self.serve(Wire::unix(b));
        Wire::unix(a)
    }
}

/// A device: its verified log and identity, the platform keys (the test
/// book), and its connection.
struct Device<'w> {
    world: &'w World,
    log: Membership,
    identity: Identity,
}

impl<'w> Device<'w> {
    fn native(world: &'w World, id: &str, log: Membership) -> Self {
        Device {
            world,
            log,
            identity: Identity::native(id, world.book.auth(id)),
        }
    }

    fn service(world: &'w World, id: &str, log: Membership) -> Self {
        Device {
            world,
            log,
            identity: Identity::service(id, world.book.auth(id)),
        }
    }

    fn browser(world: &'w World, grant: SignedObject, log: Membership) -> Self {
        Device {
            world,
            log,
            identity: Identity::browser(grant, KeyId::new("browser/auth")).unwrap(),
        }
    }

    /// The handshake and the welcome over `wire`.
    fn connect(&self, wire: &mut Wire) -> Result<Attached, ConnectError> {
        self.connect_with(wire, &Connector::new("host-a"))
    }

    fn connect_with(
        &self,
        wire: &mut Wire,
        connector: &Connector,
    ) -> Result<Attached, ConnectError> {
        let (connecting, init) = connector.start(&self.log, self.world.mono())?;
        wire.send(&init);
        let accept = wire.recv().expect("accept");
        let (await_welcome, finish) = connecting.on_accept(
            &accept,
            &self.log,
            &self.world.book.provider,
            &self.identity,
            self.world.mono(),
        )?;
        wire.send(&finish);
        let first = wire.recv().expect("the first record");
        await_welcome.on_frame(&first, &self.log, self.world.mono())
    }
}

/// Sends `frame` and collects events until `done` says so (or 5 s).
fn exchange(
    attached: &mut Attached,
    wire: &mut Wire,
    frame: &[u8],
    now: u64,
    done: impl Fn(&[Event]) -> bool,
) -> Vec<Event> {
    wire.send(frame);
    let mut events = Vec::new();
    while !done(&events) {
        let f = wire.recv().expect("a reply");
        events.extend(attached.on_frame(&f, now).expect("a record"));
    }
    events
}

fn has_receipt(events: &[Event], state: ReceiptState) -> bool {
    events.iter().any(
        |e| matches!(e, Event::Session(m) if matches!(&m.op, Op::Receipt(r) if r.state == state)),
    )
}

fn error_code(events: &[Event]) -> Option<String> {
    events.iter().find_map(|e| match e {
        Event::Error(err) | Event::Fenced(err) => Some(err.code.clone()),
        Event::Session(m) => match &m.op {
            Op::Error { code, .. } => Some(
                serde_json::to_value(code)
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .to_owned(),
            ),
            _ => None,
        },
        _ => None,
    })
}

fn family_error(events: &[Event]) -> Option<String> {
    events.iter().find_map(|e| match e {
        Event::Family(f) => f
            .data
            .as_ref()
            .and_then(|d| d["code"].as_str())
            .map(str::to_owned),
        _ => None,
    })
}

fn refused(result: Result<Attached, ConnectError>) -> (String, Option<String>) {
    match result {
        Err(ConnectError::Refused { error, .. }) => (error.code, error.detail),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// Lists and returns the session ids the registry holds.
fn list(attached: &mut Attached, wire: &mut Wire, now: u64) -> Vec<String> {
    let (_, frame) = attached.list(now).unwrap();
    exchange(attached, wire, &frame, now, |e| {
        e.iter().any(|e| matches!(e, Event::Registry(_)))
    });
    attached.registry().session_ids()
}

fn grant_vector() -> SignedObject {
    SignedObject::parse(
        load("r9-vectors-browser-grant")["grant"]
            .to_string()
            .as_bytes(),
    )
    .unwrap()
}

// ----------------------------------------------------------------- tests

/// A phone and a desktop (native), a Discord-style bot (service) and a
/// browser (grant) each connect, hello, get welcomed, list sessions, take a
/// lease, submit a prompt and see receipts; the bot is refused outside its
/// scope and after its expiry; the browser grant is refused when tampered
/// with or expired, and fenced when revoked.
#[test]
fn a_phone_a_desktop_a_bot_and_a_browser_use_the_host() {
    let world = World::new(&L);
    world.core.lock().unwrap().authority_override = Some(scope_to_group_a);
    let log = world.log(&L);
    let now = || world.mono();

    // The phone (P-256 native manager) over TCP.
    let phone = Device::native(&world, "dev-phone", log.clone());
    let mut pw = world.tcp();
    let mut p = phone.connect(&mut pw).unwrap();
    let w = p.welcome().clone();
    assert_eq!(w.revision, 9);
    assert_eq!(w.principal, "member:dev-phone");
    assert_eq!(w.client_kind, ClientKind::Native);
    assert_eq!(w.permissions, vec![Permission::Control, Permission::View]);
    assert_eq!(w.head, log.head());
    assert!(w.pending_recovery.is_empty());
    assert_eq!(w.channel_id, p.channel_id());
    assert_eq!(p.fetch_to(&log), None);
    assert_eq!(list(&mut p, &mut pw, now()), vec![SES_A, SES_B]);
    let (_, frame) = p.acquire(SES_A, false, now()).unwrap();
    let ev = exchange(&mut p, &mut pw, &frame, now(), |e| {
        e.iter().any(|e| matches!(e, Event::Lease { .. }))
    });
    assert!(ev.contains(&Event::Lease {
        session_id: SES_A.into(),
        outcome: ReplyOutcome::Applied
    }));
    assert!(p.lease(SES_A).unwrap().controls(now()));
    let (_, frame) = p
        .submit_prompt(
            SES_A,
            "bbbbbbbb-0000-4000-8000-000000000001",
            "npm test",
            &[],
            None,
            now(),
        )
        .unwrap();
    let ev = exchange(&mut p, &mut pw, &frame, now(), |e| {
        has_receipt(e, ReceiptState::Completed)
    });
    assert!(has_receipt(&ev, ReceiptState::Accepted));
    let (_, frame) = p
        .receipt_query(
            SES_A,
            &["bbbbbbbb-0000-4000-8000-000000000001".into()],
            now(),
            None,
        )
        .unwrap();
    let ev = exchange(&mut p, &mut pw, &frame, now(), |e| {
        e.iter()
            .any(|e| matches!(e, Event::Session(m) if matches!(m.op, Op::Receipts { .. })))
    });
    assert!(ev.iter().any(|e| matches!(e, Event::Session(m)
        if matches!(&m.op, Op::Receipts { receipts } if receipts[0].state == ReceiptState::Completed))));
    let (_, frame) = p.release(SES_A, now()).unwrap();
    let ev = exchange(&mut p, &mut pw, &frame, now(), |e| {
        e.iter().any(|e| matches!(e, Event::Lease { .. }))
    });
    assert!(
        ev.iter()
            .any(|e| matches!(e, Event::Session(m) if matches!(m.op, Op::LeaseReleased {})))
    );
    assert!(!p.lease(SES_A).unwrap().controls(now()));

    // The desktop (the Mac) over a Unix socket: an acquiring Send.
    let mac = Device::native(&world, "dev-mac", log.clone());
    let mut mw = world.unix();
    let mut m = mac.connect(&mut mw).unwrap();
    assert_eq!(m.welcome().principal, "member:dev-mac");
    list(&mut m, &mut mw, now());
    let (_, frame) = m
        .submit_prompt(
            SES_B,
            "bbbbbbbb-0000-4000-8000-000000000002",
            "status?",
            &[],
            None,
            now(),
        )
        .unwrap();
    let ev = exchange(&mut m, &mut mw, &frame, now(), |e| {
        has_receipt(e, ReceiptState::Completed)
    });
    assert!(ev.iter().any(|e| matches!(e, Event::Session(msg)
        if matches!(&msg.op, Op::Receipt(r) if r.state == ReceiptState::Accepted && r.lease.is_some()))));
    assert!(
        m.lease(SES_B).unwrap().controls(now()),
        "the Send granted the lease"
    );

    // The bot (Ed25519 service) over TCP: scope and ops.
    let bot = Device::service(&world, "svc-discord", log.clone());
    let mut bw = world.tcp();
    let mut b = bot.connect(&mut bw).unwrap();
    let w = b.welcome().clone();
    assert_eq!(w.client_kind, ClientKind::Service);
    assert_eq!(w.principal, "service:svc-discord");
    assert_eq!(w.permissions, vec![Permission::Control, Permission::View]);
    assert_eq!(w.authorization_ms_left, 86_400_000);
    let scope = w.scope.unwrap();
    assert_eq!(
        atem_client::principal::op_names(&scope.ops),
        ["interrupt", "prompt", "view"]
    );
    assert_eq!(list(&mut b, &mut bw, now()), vec![SES_A], "only its group");
    let (_, frame) = b
        .submit_prompt(
            SES_A,
            "bbbbbbbb-0000-4000-8000-000000000003",
            "status?",
            &[],
            None,
            now(),
        )
        .unwrap();
    let ev = exchange(&mut b, &mut bw, &frame, now(), |e| {
        has_receipt(e, ReceiptState::Completed)
    });
    assert!(has_receipt(&ev, ReceiptState::Accepted));
    // Outside its scope: no terminal op, no other group's session.
    let binding = serde_json::to_value(b.binding(SES_A, now()).unwrap()).unwrap();
    let input = json!({"type": "terminal", "data": {"v": 1, "op": "input",
        "terminal_id": SES_A, "generation": "22222222-2222-4222-8222-222222222222",
        "stream_id": "dddddddd-0000-4000-8000-000000000001", "sequence": 0, "bytes": "eA==",
        "binding": binding}});
    let frame = b.send(&input, now()).unwrap();
    let ev = exchange(&mut b, &mut bw, &frame, now(), |e| !e.is_empty());
    assert_eq!(family_error(&ev).as_deref(), Some("forbidden"));
    // A session it can't see isn't in its registry: no binding to name it;
    // naming it anyway (a target learnt elsewhere) is unknown_session.
    assert!(b.binding(SES_B, now()).is_none());
    let forged = json!({"target": p.target(SES_B).unwrap(),
        "attachment_gen": b.welcome().attachment_gen});
    let open = json!({"type": "agentChat", "data": {"v": 1, "op": "open",
        "conversationId": "cccccccc-0000-4000-8000-000000000001", "agentId": SES_B,
        "binding": forged}});
    let frame = b.send(&open, now()).unwrap();
    let ev = exchange(&mut b, &mut bw, &frame, now(), |e| !e.is_empty());
    assert_eq!(family_error(&ev).as_deref(), Some("unknown_session"));
    // The same in the registry's lease ops and in receipts (§R9.6): an
    // acquire, or a receipt_query for the Mac's receipt on that session,
    // is unknown_session, never a lease or a receipt.
    for data in [
        json!({"v": 1, "op": "acquire", "id": "aaaaaaaa-0000-4000-8000-0000000000b1",
               "binding": forged, "takeover": false}),
        json!({"v": 1, "op": "receipt_query", "id": "aaaaaaaa-0000-4000-8000-0000000000b2",
               "binding": forged, "request_ids": ["bbbbbbbb-0000-4000-8000-000000000002"]}),
    ] {
        let frame = b
            .send(&json!({"type": "session", "data": data}), now())
            .unwrap();
        let ev = exchange(&mut b, &mut bw, &frame, now(), |e| !e.is_empty());
        assert_eq!(
            error_code(&ev).as_deref(),
            Some("unknown_session"),
            "{data}"
        );
    }
    // A query on its own session doesn't leak another session's receipt.
    let (_, frame) = b
        .receipt_query(
            SES_A,
            &["bbbbbbbb-0000-4000-8000-000000000002".into()],
            now(),
            None,
        )
        .unwrap();
    let ev = exchange(&mut b, &mut bw, &frame, now(), |e| {
        e.iter()
            .any(|e| matches!(e, Event::Session(m) if matches!(m.op, Op::Receipts { .. })))
    });
    assert!(ev.iter().any(|e| matches!(e, Event::Session(m)
        if matches!(&m.op, Op::Receipts { receipts } if receipts.is_empty()))));
    // Without the approval op, a seen is forbidden (no cards for it).
    let (_, frame) = b
        .approval_seen(SES_A, "8c3e9d6b-1f40-4b52-8dae-4f5a6b7c8d9e", now())
        .unwrap();
    let ev = exchange(&mut b, &mut bw, &frame, now(), |e| !e.is_empty());
    assert_eq!(error_code(&ev).as_deref(), Some("forbidden"));

    // The browser (WebCrypto P-256 grant from the phone), Unix socket.
    let browser = Device::browser(&world, grant_vector(), log.clone());
    let mut rw = world.unix();
    let mut r = browser.connect(&mut rw).unwrap();
    let w = r.welcome().clone();
    assert_eq!(w.client_kind, ClientKind::Browser);
    assert_eq!(w.principal, "browser:7b2d8c5a-0e3f-4a41-9c9d-3e4f5a6b7c8d");
    assert_eq!(w.permissions, vec![Permission::View]);
    assert_eq!(w.authorization_ms_left, 3_599_000);
    assert_eq!(list(&mut r, &mut rw, now()), vec![SES_A]);
    let (_, frame) = r.acquire(SES_A, false, now()).unwrap();
    let ev = exchange(&mut r, &mut rw, &frame, now(), |e| {
        e.iter().any(|e| matches!(e, Event::Lease { .. }))
    });
    assert_eq!(error_code(&ev).as_deref(), Some("forbidden"));
    assert!(!r.lease(SES_A).unwrap().controls(now()));

    // The phone revokes the grant: the browser is fenced at once.
    let (_, frame) = p
        .revoke_grant("7b2d8c5a-0e3f-4a41-9c9d-3e4f5a6b7c8d", now())
        .unwrap();
    let ev = exchange(&mut p, &mut pw, &frame, now(), |e| {
        e.iter().any(|e| matches!(e, Event::GrantRevoked { .. }))
    });
    assert!(!ev.is_empty());
    let fence = rw.recv().unwrap();
    let ev = r.on_frame(&fence, now()).unwrap();
    assert!(matches!(&ev[..], [Event::Fenced(e)] if e.detail.as_deref() == Some("grant revoked")));
    assert!(r.is_closed());
    let mut rw2 = world.tcp();
    assert_eq!(
        refused(browser.connect(&mut rw2)),
        ("unauthorized".into(), Some("grant revoked".into()))
    );

    // A tampered grant (ops widened, the signature left) is invalid.
    let mut tampered = load("r9-vectors-browser-grant")["grant"].clone();
    tampered["body"]["ops"] = json!(["prompt", "view"]);
    tampered["body"]["grant_id"] = json!("7b2d8c5a-0e3f-4a41-9c9d-3e4f5a6b7c8e");
    let tampered = SignedObject::parse(tampered.to_string().as_bytes()).unwrap();
    let forged = Device::browser(&world, tampered, log.clone());
    let mut fw = world.tcp();
    assert_eq!(
        refused(forged.connect(&mut fw)),
        ("unauthorized".into(), Some("invalid grant".into()))
    );

    // Time passes: the browser's hour ends, then the bot's 90 days.
    world.set_wall(1_793_267_600_000);
    let mut ew = world.tcp();
    let browser_again = Device::browser(&world, grant_vector(), log.clone());
    // (The revocation was journaled until the grant's expiry: it is gone
    // now, and the grant is refused for its expiry.)
    assert!(world.core.lock().unwrap().revoked.is_empty());
    assert_eq!(
        refused(browser_again.connect(&mut ew)),
        ("unauthorized".into(), Some("expired".into()))
    );
    world.set_wall(1_794_992_004_000);
    let fence = bw.recv().unwrap();
    let ev = b.on_frame(&fence, now()).unwrap();
    assert!(matches!(&ev[..], [Event::Fenced(e)] if e.detail.as_deref() == Some("expired")));
    let mut bw2 = world.unix();
    assert_eq!(
        refused(bot.connect(&mut bw2)),
        ("unauthorized".into(), Some("expired".into()))
    );
    // The natives never expire.
    let mut pw2 = world.tcp();
    assert!(phone.connect(&mut pw2).is_ok());
}

/// A sender asks what became of its message when the session is no longer in
/// the list (session-v1 §6): with the `process_gen` it was sent to. In the
/// list, the session's own is used, whatever is given.
#[test]
fn a_receipt_query_reaches_a_session_out_of_the_list() {
    let world = World::new(&L);
    let log = world.log(&L);
    let now = || world.mono();
    let phone = Device::native(&world, "dev-phone", log);
    let rid = "bbbbbbbb-0000-4000-8000-0000000000e1";
    let query = |p: &mut Attached, wire: &mut Wire, process_gen: &str| {
        let (_, frame) = p
            .receipt_query(SES_A, &[rid.into()], now(), Some(process_gen))
            .unwrap();
        let ev = exchange(p, wire, &frame, now(), |e| {
            e.iter()
                .any(|e| matches!(e, Event::Session(m) if matches!(m.op, Op::Receipts { .. })))
        });
        ev.iter()
            .find_map(|e| match e {
                Event::Session(SessionMessage {
                    op: Op::Receipts { receipts },
                    ..
                }) => Some(receipts.iter().map(|r| r.state).collect::<Vec<_>>()),
                _ => None,
            })
            .unwrap()
    };
    let mut wire = world.tcp();
    let mut p = phone.connect(&mut wire).unwrap();
    list(&mut p, &mut wire, now());
    let sent_to = p.target(SES_A).unwrap().process_gen;
    let (_, frame) = p
        .submit_prompt(SES_A, rid, "npm test", &[], None, now())
        .unwrap();
    exchange(&mut p, &mut wire, &frame, now(), |e| {
        has_receipt(e, ReceiptState::Completed)
    });
    let other = "99999999-9999-4999-8999-999999999999";
    assert_eq!(query(&mut p, &mut wire, other), [ReceiptState::Completed]);

    // A new connection that has no list: the host answers for that target.
    let mut wire = world.tcp();
    let mut p = phone.connect(&mut wire).unwrap();
    assert!(p.target(SES_A).is_none());
    assert_eq!(
        p.receipt_query(SES_A, &[rid.into()], now(), None).err(),
        Some(ConnectError::Request("unknown session"))
    );
    assert_eq!(
        query(&mut p, &mut wire, &sent_to),
        [ReceiptState::Completed]
    );
    assert!(query(&mut p, &mut wire, other).is_empty());
}

/// Claude's questions (session-v1 §6a): an answer is checked against its card
/// while the client holds it, and nothing is sent that doesn't fit; without
/// the card the host is asked, which says what became of it.
#[test]
fn an_answer_is_checked_against_its_card() {
    let world = World::new(&L);
    let phone = Device::native(&world, "dev-phone", world.log(&L));
    let vectors = load("session/approvals-v1");
    let example = vectors["read"][0]["message"].to_string();
    let Ok(Envelope::Session(m)) = wire::decode(example.as_bytes()) else {
        panic!("{example}");
    };
    let Op::ApprovalRequest(mut card) = m.op else {
        panic!("{example}");
    };
    let id = card.approval_id.clone();
    let now = || world.mono();
    let mut wire = world.tcp();
    let mut p = phone.connect(&mut wire).unwrap();
    list(&mut p, &mut wire, now());
    card.process_gen = p.target(SES_A).unwrap().process_gen;
    world.core.lock().unwrap().cards = vec![card.clone()];
    let (_, frame) = p.list(now()).unwrap();
    exchange(&mut p, &mut wire, &frame, now(), |e| {
        let card =
            |e: &Event| matches!(e, Event::Session(m) if matches!(m.op, Op::ApprovalRequest(_)));
        e.iter().any(card)
    });
    assert_eq!(p.registry().pending_approval(&id), Some(&card));

    let mut submit = |p: &mut Attached, decision: &str, answers: Option<Value>| {
        let mut payload = json!({"approval_id": id, "decision": decision});
        if let Some(answers) = answers {
            payload["answers"] = answers;
        }
        let rid = "bbbbbbbb-0000-4000-8000-0000000000f7";
        p.submit(SES_A, ReceiptKind::Approval, rid, payload, now())
    };
    let refused = |why| Some(ConnectError::Request(why));
    let first = || Some(json!([{"options": [0]}]));
    assert_eq!(
        submit(&mut p, "allow_once", None).err(),
        refused("a question needs an answer")
    );
    assert_eq!(
        submit(&mut p, "answer", Some(json!([{"options": [2]}]))).err(),
        refused("no such option")
    );
    assert_eq!(
        submit(&mut p, "answer", None).err(),
        refused("invalid approval answer")
    );
    let (_, frame) = submit(&mut p, "answer", first()).unwrap();
    exchange(&mut p, &mut wire, &frame, now(), |e| {
        has_receipt(e, ReceiptState::Completed)
    });
    // Answered: the card is gone, here and at the host, which is asked again.
    assert_eq!(p.registry().pending_approval(&id), None);
    assert!(submit(&mut p, "answer", first()).is_ok());
}

/// `chat.queue` (session-v1 §6): a prompt marked `deliver: "queue"` goes
/// only to a host listing the feature, and a hand-built one too (`send`);
/// the receipt a working agent gives it (`delivered while busy`, no
/// `result`) reads as any other.
#[test]
fn a_queue_prompt_goes_only_to_a_host_listing_it() {
    let world = World::new(&L);
    let log = world.log(&L);
    let now = || world.mono();
    let phone = Device::native(&world, "dev-phone", log);
    let mut wire = world.tcp();
    let mut p = phone.connect(&mut wire).unwrap();
    assert!(p.welcome().features.iter().any(|f| f == "chat.queue"));
    list(&mut p, &mut wire, now());
    let (_, frame) = p
        .submit_prompt(
            SES_A,
            "bbbbbbbb-0000-4000-8000-0000000000f1",
            "also run the linter",
            &[],
            Some(Deliver::Queue),
            now(),
        )
        .unwrap();
    let ev = exchange(&mut p, &mut wire, &frame, now(), |e| {
        has_receipt(e, ReceiptState::Completed)
    });
    assert!(ev.iter().any(|e| matches!(e, Event::Session(m)
        if matches!(&m.op, Op::Receipt(r) if r.state == ReceiptState::Completed
            && r.detail.as_deref() == Some("delivered while busy") && r.result.is_none()))));
    // A hand-built one names a mode whose feature the welcome lists: one
    // nobody defines isn't, so it is never sent.
    let binding = serde_json::to_value(p.binding(SES_A, now()).unwrap()).unwrap();
    let hand_built = |deliver: &str| {
        json!({"type": "session", "data": {"v": 1, "op": "submit",
            "id": "11111111-1111-4111-8111-0000000000f9", "binding": binding,
            "request_id": "bbbbbbbb-0000-4000-8000-0000000000f9", "kind": "prompt",
            "payload": {"text": "x"}, "deliver": deliver}})
    };
    assert_eq!(
        p.send(&hand_built("later"), now()).err(),
        Some(ConnectError::Request("host feature not available"))
    );
    // A host without it is never sent the mark: refused before anything is
    // sealed, and the channel carries on.
    world.core.lock().unwrap().welcome_override =
        Some(|w| w.features.retain(|f| f != "chat.queue"));
    let mut wire = world.tcp();
    let mut p = phone.connect(&mut wire).unwrap();
    list(&mut p, &mut wire, now());
    assert_eq!(
        p.submit_prompt(
            SES_A,
            "bbbbbbbb-0000-4000-8000-0000000000f2",
            "also run the linter",
            &[],
            Some(Deliver::Queue),
            now(),
        )
        .err(),
        Some(ConnectError::Request("host feature not available"))
    );
    let binding = serde_json::to_value(p.binding(SES_A, now()).unwrap()).unwrap();
    let hand_built = json!({"type": "session", "data": {"v": 1, "op": "submit",
        "id": "11111111-1111-4111-8111-0000000000fa", "binding": binding,
        "request_id": "bbbbbbbb-0000-4000-8000-0000000000fa", "kind": "prompt",
        "payload": {"text": "x"}, "acquire": true, "deliver": "queue"}});
    assert_eq!(
        p.send(&hand_built, now()).err(),
        Some(ConnectError::Request("host feature not available"))
    );
    // (The first connection still holds SES_A's lease.)
    let (_, frame) = p
        .submit_prompt(
            SES_B,
            "bbbbbbbb-0000-4000-8000-0000000000f3",
            "also run the linter",
            &[],
            None,
            now(),
        )
        .unwrap();
    let ev = exchange(&mut p, &mut wire, &frame, now(), |e| {
        has_receipt(e, ReceiptState::Completed)
    });
    assert!(ev.iter().any(|e| matches!(e, Event::Session(m)
        if matches!(&m.op, Op::Receipt(r) if r.detail.as_deref() == Some("done")))));
}

/// Files in chat (session-v1 §6 "Files"): a phone opens a file, sends its
/// two pieces (opening it again between them, as after a lost connection),
/// and names it in a prompt without text once the host says `ready`. Each
/// answer arrives as `file_state`, a refusal as an error, `files_not_ready`
/// with the ids of the files that aren't there.
#[test]
fn a_phone_sends_a_file_and_names_it_in_a_prompt() {
    let world = World::new(&L);
    let now = || world.mono();
    let phone = Device::native(&world, "dev-phone", world.log(&L));
    let mut wire = world.tcp();
    let mut p = phone.connect(&mut wire).unwrap();
    list(&mut p, &mut wire, now());
    /// The host's answer to `request` (a refused acquiring submit's comes
    /// after its lease's).
    fn answer(
        p: &mut Attached,
        wire: &mut Wire,
        request: Result<(String, Vec<u8>), ConnectError>,
        now: u64,
    ) -> Event {
        let (id, frame) = request.unwrap();
        let answer = exchange(p, wire, &frame, now, |e| !e.is_empty())
            .pop()
            .unwrap();
        let re = match &answer {
            Event::Session(m) => m.re.clone(),
            Event::Error(e) => e.re.clone(),
            other => panic!("{other:?}"),
        };
        assert_eq!(re, Some(id));
        answer
    }
    fn state(event: Event) -> (u64, bool) {
        match event {
            Event::Session(m) => match m.op {
                Op::FileState(FileState {
                    received, ready, ..
                }) => (received, ready),
                other => panic!("{other:?}"),
            },
            other => panic!("{other:?}"),
        }
    }
    fn error(event: Event) -> (String, Vec<String>) {
        match event {
            Event::Error(e) => (e.code, e.file_ids),
            other => panic!("{other:?}"),
        }
    }

    let pieces: [&[u8]; 2] = [&[7; 90_000], b"the end"];
    let whole = pieces.concat();
    let file = ChatFile {
        file_id: "eeeeeeee-0000-4000-8000-000000000001".into(),
        name: "report.pdf".into(),
        size: whole.len() as u64,
        digest: atem_client::canonical::sha256_hex(&whole),
        media_type: "application/pdf".into(),
    };
    let id = file.file_id.clone();
    let open = p.send_file_open(SES_A, &file, now());
    assert_eq!(state(answer(&mut p, &mut wire, open, now())), (0, false));
    let put = p.send_file_put(SES_A, &id, 0, pieces[0], now());
    assert_eq!(
        state(answer(&mut p, &mut wire, put, now())),
        (90_000, false)
    );
    // Opened again: where to go on. A piece from anywhere else is refused.
    let open = p.send_file_open(SES_A, &file, now());
    assert_eq!(
        state(answer(&mut p, &mut wire, open, now())),
        (90_000, false)
    );
    let put = p.send_file_put(SES_A, &id, 0, pieces[0], now());
    assert_eq!(
        error(answer(&mut p, &mut wire, put, now())),
        ("invalid_request".into(), vec![])
    );

    // A prompt that names it before it is there, beside one never opened.
    let unknown = "eeeeeeee-0000-4000-8000-000000000002".to_string();
    let named = [id.clone(), unknown.clone()];
    let request = "bbbbbbbb-0000-4000-8000-0000000000e1";
    let submit = p.submit_prompt(SES_A, request, "", &named, None, now());
    assert_eq!(
        error(answer(&mut p, &mut wire, submit, now())),
        ("files_not_ready".into(), named.to_vec())
    );
    let put = p.send_file_put(SES_A, &id, 90_000, pieces[1], now());
    assert_eq!(state(answer(&mut p, &mut wire, put, now())), (90_007, true));
    let submit = p.submit_prompt(SES_A, request, "", &named, None, now());
    assert_eq!(
        error(answer(&mut p, &mut wire, submit, now())),
        ("files_not_ready".into(), vec![unknown])
    );
    // Nothing was accepted: the same request id, with the file alone.
    let (_, frame) = p
        .submit_prompt(SES_A, request, "", &named[..1], None, now())
        .unwrap();
    let ev = exchange(&mut p, &mut wire, &frame, now(), |e| {
        has_receipt(e, ReceiptState::Completed)
    });
    assert!(has_receipt(&ev, ReceiptState::Accepted));

    // Another of the account's devices reads it back.
    let mac = Device::native(&world, "dev-mac", world.log(&L));
    let mut mac_wire = world.tcp();
    let mut m = mac.connect(&mut mac_wire).unwrap();
    list(&mut m, &mut mac_wire, now());
    let get = m.send_file_get(SES_A, &id, 0, now());
    let Event::Session(piece) = answer(&mut m, &mut mac_wire, get, now()) else {
        panic!("no piece")
    };
    let Op::FileData {
        file_id,
        offset,
        data,
    } = piece.op
    else {
        panic!("{piece:?}")
    };
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(data)
        .unwrap();
    assert_eq!((file_id, offset), (id.clone(), 0));
    assert_eq!(atem_client::canonical::sha256_hex(&bytes), file.digest);
    let refusals = [
        (id.as_str(), 90_007, "invalid_request"),
        ("eeeeeeee-0000-4000-8000-000000000009", 0, "file_gone"),
    ];
    for (file_id, offset, code) in refusals {
        let get = m.send_file_get(SES_A, file_id, offset, now());
        let refused = error(answer(&mut m, &mut mac_wire, get, now()));
        assert_eq!(refused, (code.into(), vec![]));
    }

    // Bytes that aren't the file named, and a file dropped.
    let other = ChatFile {
        file_id: "eeeeeeee-0000-4000-8000-000000000003".into(),
        size: 3,
        ..file.clone()
    };
    let open = p.send_file_open(SES_A, &other, now());
    assert_eq!(state(answer(&mut p, &mut wire, open, now())), (0, false));
    let put = p.send_file_put(SES_A, &other.file_id, 0, b"abc", now());
    assert_eq!(
        error(answer(&mut p, &mut wire, put, now())),
        ("digest_mismatch".into(), vec![])
    );
    let dropped = p.send_file_drop(SES_A, &other.file_id, now());
    assert_eq!(state(answer(&mut p, &mut wire, dropped, now())), (0, false));

    // What the host would refuse isn't sent.
    let refused = |what| Some(ConnectError::Request(what));
    let bad = ChatFile {
        name: "../x".into(),
        ..file
    };
    let open = p.send_file_open(SES_A, &bad, now());
    assert_eq!(open.err(), refused("invalid file"));
    for piece in [vec![], vec![0; 96 * 1024 + 1]] {
        let put = p.send_file_put(SES_A, &id, 0, &piece, now());
        assert_eq!(put.err(), refused("invalid piece"));
    }
    let twice = [id.clone(), id];
    let submit = p.submit_prompt(SES_A, request, "x", &twice, None, now());
    assert_eq!(submit.err(), refused("invalid files"));
}

/// A phone carries a suffix (E7: it removes the bot); the host applies it
/// before judging the phone, fences the bot's open channel, and the bot's
/// next connection is refused `removed`. A device whose log is behind
/// learns the host's newer head from the welcome (fetch, never adopt).
#[test]
fn a_carried_removal_refuses_the_removed_devices_next_connection() {
    let world = World::new(&L);
    let now = || world.mono();
    let bot = Device::service(&world, "svc-discord", world.log(&L));
    let mut bw = world.tcp();
    let mut b = bot.connect(&mut bw).unwrap();

    let phone = Device::native(
        &world,
        "dev-phone",
        world.log(&["E1", "E2", "E3", "E4", "E5", "E6", "E7"]),
    );
    let mut pw = world.unix();
    let p = phone.connect(&mut pw).unwrap();
    assert_eq!(p.carriage().entries, vec![world.v.object("E7")]);
    assert_eq!(p.welcome().head, world.v.head("E7"));
    assert_eq!(world.core.lock().unwrap().log.head(), world.v.head("E7"));
    // The bot's open channel is fenced.
    let fence = bw.recv().unwrap();
    let ev = b.on_frame(&fence, now()).unwrap();
    assert!(matches!(&ev[..], [Event::Fenced(e)] if e.detail.as_deref() == Some("removed")));
    // Its next connection is refused, whatever log it holds.
    let mut bw2 = world.tcp();
    let (code, detail) = refused(bot.connect(&mut bw2));
    assert_eq!(
        (code.as_str(), detail.as_deref()),
        ("unauthorized", Some("removed"))
    );
    // The Mac, still at E6: the welcome's head is beyond its log; it
    // fetches and verifies, its log untouched by the connection.
    let mac_log = world.log(&L);
    let mac = Device::native(&world, "dev-mac", mac_log.clone());
    let mut mw = world.tcp();
    let m = mac.connect(&mut mw).unwrap();
    assert_eq!(m.fetch_to(&mac_log), Some(world.v.head("E7")));
    assert_eq!(mac.log, mac_log);
}

/// A welcome that contradicts what the client verified is refused and the
/// channel dropped: another revision, channel, principal or kind, a head
/// behind the signed `accept`, or another entry at a seq the client holds
/// on the chain it shares with the host. (A real man in the middle can't
/// forge one, the records being bound to `th4`: this is a misbehaving
/// host.) And a `need_before` beyond the widest window stops the client
/// instead of looping.
#[test]
fn a_contradicting_welcome_is_refused() {
    let world = World::new(&L);
    let log = world.log(&L);
    let phone = Device::native(&world, "dev-phone", log.clone());
    type Rewrite = fn(&mut atem_client::session::r9::Welcome);
    let cases: [(Rewrite, &str); 8] = [
        (|w| w.host_trust_gen = 2, "host"),
        (|w| w.atem_device_id = "host-b".into(), "host"),
        (|w| w.revision = 8, "revision"),
        (|w| w.channel_id = "00".repeat(16), "channel_id"),
        (|w| w.principal = "member:dev-mac".into(), "principal"),
        (
            |w| w.client_kind = atem_client::principal::ClientKind::Service,
            "principal",
        ),
        (|w| w.head.seq = 5, "head"),
        (|w| w.head.hash = atem_client::Hash32([7; 32]), "head"),
    ];
    for (rewrite, why) in cases {
        world.core.lock().unwrap().welcome_override = Some(rewrite);
        let mut wire = world.tcp();
        assert_eq!(
            phone.connect(&mut wire).err(),
            Some(ConnectError::BadWelcome(why))
        );
    }
    // A head beyond the client's own on its chain is fine: it fetches.
    world.core.lock().unwrap().welcome_override = Some(|w| {
        w.head.seq = 9;
    });
    let mut wire = world.tcp();
    let attached = phone.connect(&mut wire).unwrap();
    assert_eq!(attached.fetch_to(&log).map(|h| h.seq), Some(9));
    world.core.lock().unwrap().welcome_override = None;

    // A host that keeps answering need_before at the genesis: the client
    // stops with DivergenceTooDeep rather than reconnect forever.
    let diverged = Membership::verify_chain(
        ACCOUNT,
        &genesis_hash(),
        &world.v.entries(&["E1", "E2", "E3", "E4", "E5", "C6_ipad"]),
        &world.clock.lock().unwrap().now,
    );
    // C6_ipad (the iPad's add at seq 6, valid before E6 removed it): a
    // device holding it diverges from the host at seq 6.
    let device = Device::native(&world, "dev-phone", diverged.unwrap().membership);
    let mut wire = world.tcp();
    let next = NextStep::Reconnect {
        need_before: Some(1),
    };
    assert!(matches!(
        device.connect_with(&mut wire, &Connector::after("host-a", &next)),
        Err(ConnectError::Carry(_))
    ));
    // Its first connection carries the one-entry window, which the host
    // ignores (the iPad was removed): it is admitted, and its welcome's
    // head is the host's E6, which it can't place: it fetches.
    let mut wire = world.tcp();
    let attached = device.connect(&mut wire).unwrap();
    assert_eq!(attached.carriage().entries, vec![world.v.object("C6_ipad")]);
    assert_eq!(attached.fetch_to(&device.log), Some(world.v.head("E6")));
}

/// The welcome's `verifier` through the connect path (R9.2 "How a verifier
/// reports itself"; Atem's proposal, for Astation's agreement): a host's
/// inventory is read into the attachment's welcome, a host sending none
/// gives `None`, and a malformed one (or `null`) refuses the welcome: the
/// client never attaches (`Malformed("verifier")`).
#[test]
fn a_welcome_carries_the_hosts_verifier() {
    use atem_client::membership::VerifierInventory;
    let world = World::new(&L);
    let phone = Device::native(&world, "dev-phone", world.log(&L));

    world.core.lock().unwrap().welcome_override =
        Some(|w| w.verifier = Some(VerifierInventory::ours()));
    let mut wire = world.tcp();
    let attached = phone.connect(&mut wire).unwrap();
    assert_eq!(
        attached.welcome().verifier(),
        Some(&VerifierInventory::ours())
    );
    // A newer host's, unlike the client's own: read as sent.
    fn newer() -> VerifierInventory {
        let mut actions: Vec<String> = atem_client::membership::known_actions()
            .iter()
            .map(|a| a.to_string())
            .collect();
        actions.push("later_action".into());
        actions.sort();
        VerifierInventory::new(3, actions).unwrap()
    }
    world.core.lock().unwrap().welcome_override = Some(|w| w.verifier = Some(newer()));
    let mut wire = world.tcp();
    let attached = phone.connect(&mut wire).unwrap();
    assert_eq!(attached.welcome().verifier(), Some(&newer()));
    assert_ne!(newer(), VerifierInventory::ours());

    world.core.lock().unwrap().welcome_override = None;
    let mut wire = world.tcp();
    let attached = phone.connect(&mut wire).unwrap();
    assert_eq!(attached.welcome().verifier(), None);

    type Rewrite = fn(&mut Value);
    let malformed: [Rewrite; 3] = [
        |w| w["data"]["verifier"] = json!({"version": 2, "actions": ["remove", "add"]}),
        |w| w["data"]["verifier"] = Value::Null,
        |w| w["data"]["verifier"] = json!({"version": 2, "actions": ["add"], "rules": "x"}),
    ];
    for rewrite in malformed {
        world.core.lock().unwrap().welcome_json_override = Some(rewrite);
        let mut wire = world.tcp();
        assert_eq!(
            phone.connect(&mut wire).err(),
            Some(ConnectError::Malformed("verifier"))
        );
    }
    world.core.lock().unwrap().welcome_json_override = None;
}

// ------------------------------------------------------------------ push

/// The relay end of the host's link: runs the reference ledger, answers
/// `push_ack`s (unless told to drop the next one), and hands provider
/// pushes to the test.
struct Relay {
    ledger: Arc<Mutex<RelayLedger>>,
    log: Membership,
    drop_next_ack: bool,
}

impl Relay {
    /// One relay message from the host; returns the `push_ack` (if sent).
    fn receive(&mut self, message: &Value, now: u64) -> (Vec<Verdict>, Option<Value>) {
        let mut verdicts = Vec::new();
        let mut acks = Vec::new();
        let mut ledger = self.ledger.lock().unwrap();
        match message["op"].as_str().unwrap() {
            "push_hint" => {
                for h in message["hints"].as_array().unwrap() {
                    let o = SignedObject::parse(h.to_string().as_bytes()).unwrap();
                    let (v, id) = ledger.receive_hint(&o, &self.log, now);
                    verdicts.push(v);
                    acks.extend(id);
                }
            }
            "push_seen" => {
                let o = SignedObject::parse(message["seen"].to_string().as_bytes()).unwrap();
                let (v, id) = ledger.receive_seen(&o, &self.log, now);
                verdicts.push(v);
                acks.extend(id);
            }
            other => panic!("relay op {other}"),
        }
        if std::mem::take(&mut self.drop_next_ack) {
            return (verdicts, None);
        }
        (verdicts, Some(push::push_ack(&acks)))
    }
}

fn devices(id: &str) -> RecipientInfo {
    RecipientInfo {
        class: if id == "dev-mac" {
            DeviceClass::Desktop
        } else {
            DeviceClass::Mobile
        },
        connected: false,
        immediate_mobile: false,
    }
}

/// Moves the relay's clock to `to`, firing every wake-up on the way.
fn run_until(ledger: &Mutex<RelayLedger>, from: u64, to: u64) -> Vec<push::Push> {
    let mut now = from;
    let mut out = Vec::new();
    loop {
        let mut l = ledger.lock().unwrap();
        out.extend(l.due(now, &devices));
        match l.next_wake(now, &devices) {
            Some(w) if w > now && w <= to => now = w,
            _ => break,
        }
    }
    out.extend(ledger.lock().unwrap().due(to, &devices));
    out
}

/// Push end to end: the host signs and seals hints over its link (a
/// socket) to the relay, which acknowledges them; the phone gets its open
/// hint from the relay (a socket) and opens tool and summary with its own
/// enc_key; the schedule fires at exact boundaries from the signed
/// created_at, after a late receipt and across a failover; the phone's seen
/// (from a foreground card, over its channel) suppresses the mobile stage;
/// a seen of another process generation suppresses nothing; a seen after
/// resolution reopens nothing; a lost push_ack leads to a resend.
#[test]
fn push_hints_seen_and_the_schedule_end_to_end() {
    let world = World::new(&L);
    let log = world.log(&L);
    let now = || world.mono();
    let c = WALL; // created_at: the host's wall clock at the approval
    // The host's link to the relay and the relay's to the phone: sockets.
    let (host_link, relay_end) = UnixStream::pair().unwrap();
    let mut host_link = Wire::unix(host_link);
    let mut relay_end = Wire::unix(relay_end);
    let (to_phone, phone_push) = UnixStream::pair().unwrap();
    let mut to_phone = Wire::unix(to_phone);
    let phone_push = Wire::unix(phone_push);
    let ledger = Arc::new(Mutex::new(RelayLedger::new()));
    let mut relay = Relay {
        ledger: ledger.clone(),
        log: log.clone(),
        drop_next_ack: false,
    };
    // What the host has sent to the relay goes over the link.
    let flush = |world: &World, link: &mut Wire| {
        let sent: Vec<Value> = std::mem::take(&mut world.core.lock().unwrap().relay_sent);
        for m in &sent {
            link.send(m.to_string().as_bytes());
        }
        sent.len()
    };
    let relay_step =
        |relay: &mut Relay, relay_end: &mut Wire, to_phone: &mut Wire, at: u64| -> Vec<Verdict> {
            let mut verdicts = Vec::new();
            while let Some(m) = relay_end.try_recv(100) {
                let message: Value = serde_json::from_slice(&m).unwrap();
                let (v, ack) = relay.receive(&message, at);
                verdicts.extend(v);
                if let Some(ack) = ack {
                    relay_end.send(ack.to_string().as_bytes());
                }
                // Forward the phone's own open hint to it (the provider path).
                if message["op"] == "push_hint" {
                    for h in message["hints"].as_array().unwrap() {
                        if h["body"]["recipient"]["device_id"] == "dev-phone" {
                            to_phone.send(h.to_string().as_bytes());
                        }
                    }
                }
            }
            verdicts
        };
    let deliver_acks = |world: &World, link: &mut Wire| {
        while let Some(a) = link.try_recv(100) {
            let ack: Value = serde_json::from_slice(&a).unwrap();
            world
                .core
                .lock()
                .unwrap()
                .outbox
                .on_ack(&push::parse_push_ack(&ack));
        }
    };

    // The phone is connected (it will send the seen).
    let phone = Device::native(&world, "dev-phone", log.clone());
    let mut pw = world.tcp();
    let mut p = phone.connect(&mut pw).unwrap();
    list(&mut p, &mut pw, now());

    // 1. The approval: two sealed hints (Mac and phone), one message.
    let plain = HintPlain {
        tool: "Bash".into(),
        summary: "npm test".into(),
    };
    let ap = "8c3e9d6b-1f40-4b52-8dae-4f5a6b7c8d9e";
    world.core.lock().unwrap().open_approval(SES_A, ap, &plain);
    assert_eq!(flush(&world, &mut host_link), 1);
    let verdicts = relay_step(&mut relay, &mut relay_end, &mut to_phone, c);
    assert_eq!(verdicts, vec![Verdict::Accepted, Verdict::Accepted]);
    deliver_acks(&world, &mut host_link);
    assert_eq!(
        world.core.lock().unwrap().outbox.len(),
        0,
        "both hints acked"
    );
    // The phone opens its own hint (tool and summary sealed to its key);
    // the Mac's is not for it.
    let bytes = phone_push.recv().unwrap();
    let object = SignedObject::parse(&bytes).unwrap();
    let hint = Hint::verify(&object, &log, c, Verifier::Client).unwrap();
    let mut book = HintBook::new();
    assert_eq!(book.offer(hint.clone()), Ok(push::Accepted::Accepted));
    assert_eq!(book.offer(hint.clone()), Ok(push::Accepted::Idempotent));
    assert_eq!(
        hint.open(
            &world.book.provider,
            &KeyId::new("dev-phone/enc"),
            "dev-phone"
        )
        .unwrap(),
        plain
    );
    assert!(
        hint.open(&world.book.provider, &KeyId::new("dev-mac/enc"), "dev-mac")
            .is_err()
    );
    // A tampered hint fails its signature.
    let mut tampered = object.to_json();
    tampered["body"]["created_at"] = json!(c - 1000);
    let tampered = SignedObject::parse(tampered.to_string().as_bytes()).unwrap();
    assert_eq!(
        Hint::verify(&tampered, &log, c, Verifier::Client),
        Err(push::Refusal::BadSignature)
    );

    // 2. The schedule at exact boundaries: desktop at 0 s, nothing at
    // 59.999 s, the mobile stage at 60 s.
    let pushes = run_until(&ledger, c, c);
    assert_eq!(pushes.len(), 1);
    assert_eq!(
        (pushes[0].device_id.as_str(), pushes[0].kind),
        ("dev-mac", "desktop_os")
    );
    assert!(run_until(&ledger, c, c + 59_999).is_empty());
    let pushes = run_until(&ledger, c + 59_999, c + 60_000);
    assert_eq!(pushes.len(), 1);
    assert_eq!(
        (
            pushes[0].device_id.as_str(),
            pushes[0].kind,
            pushes[0].due_at
        ),
        ("dev-phone", "mobile", c + 60_000)
    );
    assert!(
        run_until(&ledger, c + 60_000, c + 600_000).is_empty(),
        "each stage once"
    );

    // 3. The guard: a 75 s approval's mobile stage lands on expires − 15 s
    // and is never sent; 75.001 s, sent at 60 s.
    for (lifetime, sent) in [(75_000u64, false), (75_001, true)] {
        let l = Mutex::new(RelayLedger::new());
        let key = push::ApprovalKey::new(
            &log,
            "host-a",
            1,
            SES_A,
            "22222222-2222-4222-8222-222222222222",
            &format!("6c1d3e5f-7081-4293-a4b5-{lifetime:012}"),
        );
        let core = world.core.lock().unwrap();
        let o = push::open_hint(
            &core.keys,
            &core.host_key,
            &key,
            c,
            c + lifetime,
            "dev-phone",
            &world.book.public("dev-phone/enc"),
            &plain,
        )
        .unwrap();
        drop(core);
        assert_eq!(
            l.lock().unwrap().receive_hint(&o, &log, c).0,
            Verdict::Accepted
        );
        let pushes = run_until(&l, c, c + lifetime + 300_000);
        assert_eq!(
            pushes.iter().any(|p| p.kind == "mobile"),
            sent,
            "{lifetime}"
        );
    }

    // 4. A late receipt (30 s) and a failover: the desktop stage at
    // receipt, the mobile one still at created_at + 60 s, once, from the
    // replica that took over the shared store.
    let store = Arc::new(Mutex::new(RelayLedger::new()));
    let key = push::ApprovalKey::new(
        &log,
        "host-a",
        1,
        SES_A,
        "22222222-2222-4222-8222-222222222222",
        "7d2e4f60-8192-43a4-b5c6-d7e8f90a1b23",
    );
    let hints: Vec<SignedObject> = {
        let core = world.core.lock().unwrap();
        ["dev-mac", "dev-phone"]
            .iter()
            .map(|d| {
                push::open_hint(
                    &core.keys,
                    &core.host_key,
                    &key,
                    c,
                    c + 600_000,
                    d,
                    &world.book.public(&format!("{d}/enc")),
                    &plain,
                )
                .unwrap()
            })
            .collect()
    };
    for h in &hints {
        assert_eq!(
            store.lock().unwrap().receive_hint(h, &log, c + 30_000).0,
            Verdict::Accepted
        );
    }
    let r1 = run_until(&store, c + 30_000, c + 30_000);
    assert_eq!(r1.len(), 1);
    assert_eq!((r1[0].kind, r1[0].due_at), ("desktop_os", c + 30_000));
    // r1 fails at c + 45 s; r2 resumes from the shared store; both replicas
    // ticking at once still send the mobile stage only once.
    let r2_store = store.clone();
    let r2 = thread::spawn(move || run_until(&r2_store, c + 45_000, c + 60_000));
    let r1_late = run_until(&store, c + 45_000, c + 60_000);
    let r2 = r2.join().unwrap();
    let all: Vec<_> = r1_late.iter().chain(r2.iter()).collect();
    assert_eq!(all.len(), 1, "sent once across replicas");
    assert_eq!((all[0].kind, all[0].due_at), ("mobile", c + 60_000));
    assert_eq!(
        store
            .lock()
            .unwrap()
            .receive_hint(&hints[1], &log, c + 61_000)
            .0,
        Verdict::Idempotent
    );

    // 5. A seen from the phone suppresses the mobile stage; the first
    // push_ack is lost, so the host resends the same bytes after 10 s.
    let ap2 = "9a1b2c3d-4e5f-4061-8273-8495a6b7c8d9";
    world.core.lock().unwrap().open_approval(SES_A, ap2, &plain);
    flush(&world, &mut host_link);
    relay_step(&mut relay, &mut relay_end, &mut to_phone, c);
    deliver_acks(&world, &mut host_link);
    phone_push.try_recv(100);
    let (_, frame) = p.approval_seen(SES_A, ap2, now()).unwrap();
    let ev = exchange(&mut p, &mut pw, &frame, now(), |e| {
        e.iter().any(|e| matches!(e, Event::Seen { .. }))
    });
    assert!(!ev.is_empty());
    assert_eq!(flush(&world, &mut host_link), 1, "push_seen sent");
    let first_seen = relay_end.recv().unwrap();
    relay.drop_next_ack = true;
    let (v, ack) = relay.receive(&serde_json::from_slice(&first_seen).unwrap(), c + 20_000);
    assert_eq!(v, vec![Verdict::Applied]);
    assert!(ack.is_none(), "the ack is lost");
    // A repeated seen is answered, never re-signed or resent at once.
    let (_, frame) = p.approval_seen(SES_A, ap2, now()).unwrap();
    exchange(&mut p, &mut pw, &frame, now(), |e| {
        e.iter().any(|e| matches!(e, Event::Seen { .. }))
    });
    assert_eq!(flush(&world, &mut host_link), 0);
    world.advance(10_000);
    assert_eq!(flush(&world, &mut host_link), 1, "resent after 10 s");
    let resent = relay_end.recv().unwrap();
    assert_eq!(resent, first_seen, "the same signed bytes");
    let (v, ack) = relay.receive(&serde_json::from_slice(&resent).unwrap(), c + 30_000);
    assert_eq!(v, vec![Verdict::Idempotent]);
    relay_end.send(ack.unwrap().to_string().as_bytes());
    deliver_acks(&world, &mut host_link);
    world.advance(30_000);
    assert_eq!(flush(&world, &mut host_link), 0, "acked: nothing more");
    let ap2_pushes: Vec<_> = run_until(&ledger, c, c + 600_000)
        .into_iter()
        .filter(|p| p.collapse_id == ap2)
        .collect();
    assert_eq!(
        ap2_pushes.len(),
        1,
        "the desktop stage only: the seen suppressed mobile"
    );
    assert_eq!(ap2_pushes[0].kind, "desktop_os");

    // 6. A seen from another process generation suppresses nothing.
    let other = push::ApprovalKey::new(
        &log,
        "host-a",
        1,
        SES_A,
        "33333333-3333-4333-8333-333333333333",
        ap,
    );
    let foreign = {
        let core = world.core.lock().unwrap();
        push::seen(
            &core.keys,
            &core.host_key,
            &other,
            c,
            "dev-phone",
            c + 20_000,
        )
        .unwrap()
    };
    let l = Mutex::new(RelayLedger::new());
    for h in &hints {
        l.lock().unwrap().receive_hint(h, &log, c);
    }
    assert_eq!(
        l.lock().unwrap().receive_seen(&foreign, &log, c).0,
        Verdict::Pending
    );
    let pushes = run_until(&l, c, c + 600_000);
    assert!(pushes.iter().any(|p| p.kind == "mobile"), "still sent");

    // 7. After resolution a seen reopens nothing; the resolved replaces the
    // delivered notifications.
    world
        .core
        .lock()
        .unwrap()
        .close_approval(ap, "answered_terminal");
    flush(&world, &mut host_link);
    relay_step(&mut relay, &mut relay_end, &mut to_phone, c + 70_000);
    let replaced: BTreeSet<String> = run_until(&ledger, c + 70_000, c + 70_000)
        .into_iter()
        .filter(|p| p.kind == "replace" && p.collapse_id == ap)
        .map(|p| p.device_id)
        .collect();
    assert_eq!(
        replaced,
        ["dev-mac".to_string(), "dev-phone".to_string()].into()
    );
    let late_seen = {
        let core = world.core.lock().unwrap();
        push::seen(
            &core.keys,
            &core.host_key,
            hint.key(),
            c,
            "dev-phone",
            c + 71_000,
        )
        .unwrap()
    };
    assert_eq!(
        ledger
            .lock()
            .unwrap()
            .receive_seen(&late_seen, &log, c + 71_000)
            .0,
        Verdict::IgnoredAfterResolved
    );
    assert!(
        run_until(&ledger, c + 71_000, c + 900_000)
            .iter()
            .all(|p| p.collapse_id != ap)
    );
    // And the phone's own book: the resolved dominates the open it holds.
    let resolved = {
        let core = world.core.lock().unwrap();
        push::resolved_hint(
            &core.keys,
            &core.host_key,
            hint.key(),
            c,
            c + 600_000,
            "answered_terminal",
            c + 70_000,
        )
        .unwrap()
    };
    let resolved = Hint::verify(&resolved, &log, c + 70_000, Verifier::Client).unwrap();
    assert_eq!(book.offer(resolved), Ok(push::Accepted::Accepted));
    assert_eq!(book.offer(hint), Ok(push::Accepted::IgnoredAfterResolved));
}

// --------------------------------------------------------------- restore

/// The relay for a restore: serves the log, the envelope and the CAS
/// append over a socket (JSON requests).
fn relay_server(log: Vec<SignedObject>, blob: String) -> (Wire, thread::JoinHandle<Vec<Value>>) {
    let (client, server) = UnixStream::pair().unwrap();
    let handle = thread::spawn(move || {
        let mut wire = Wire::unix(server);
        let mut relay = FakeRelay::with_log(log);
        let mut appended = Vec::new();
        while let Some(req) = wire.try_recv(2_000) {
            let req: Value = serde_json::from_slice(&req).unwrap();
            let reply = match req["op"].as_str().unwrap() {
                "log" => {
                    json!({"entries": relay.after(0).iter().map(SignedObject::to_json).collect::<Vec<_>>()})
                }
                "blob" => json!({"blob": blob}),
                "append" => {
                    let entry = SignedObject::parse(req["entry"].to_string().as_bytes()).unwrap();
                    let expected = Head::from_json(&req["expected"]).unwrap();
                    let r = relay.append(&entry, expected);
                    appended.push(req["entry"].clone());
                    json!({"status": r.status()})
                }
                _ => break,
            };
            wire.send(reply.to_string().as_bytes());
        }
        appended
    });
    (Wire::unix(client), handle)
}

fn ask(wire: &mut Wire, req: Value) -> Value {
    wire.send(req.to_string().as_bytes());
    serde_json::from_slice(&wire.recv().unwrap()).unwrap()
}

/// The restoring device's init/accept with a host over a real socket (an
/// `init` needs no membership: it pins the host from the fetched chain).
fn host_head(world: &World, fetched: &Membership) -> HostAccept {
    let mut wire = world.tcp();
    let (_, init) = Connector::new("host-a")
        .start(fetched, world.mono())
        .unwrap();
    wire.send(&init);
    let accept = wire.recv().unwrap();
    assert!(matches!(parse_frame(&accept), Ok(Frame::Accept(_))));
    HostAccept::from_messages(
        &StrictValue::parse(&init, usize::MAX).unwrap(),
        &StrictValue::parse(&accept, usize::MAX).unwrap(),
    )
    .unwrap()
}

/// What a new phone does: fetch the log and envelope from the relay,
/// confirm with each reachable host, restore, publish.
fn restore_from(
    world: &World,
    kit: &str,
    relay_log: &[&str],
    blob: &Value,
    hosts: &[&World],
) -> (RestoreFlow, Result<Vec<String>, RestoreError>, Vec<Value>) {
    let objects: Vec<SignedObject> = relay_log.iter().map(|l| world.v.object(l)).collect();
    let (mut relay, handle) = relay_server(objects, blob.to_string());
    let entries: Vec<Entry> = ask(&mut relay, json!({"op": "log"}))["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| Entry::parse_bytes(e.to_string().as_bytes()).unwrap())
        .collect();
    let blob = ask(&mut relay, json!({"op": "blob"}))["blob"]
        .as_str()
        .unwrap()
        .to_owned();
    let entry = &world.book.keys[kit];
    let mut flow = RestoreFlow::read(
        &unhex32(entry["R_hex"].as_str().unwrap()),
        ACCOUNT,
        genesis_hash(),
        &hex16(entry["kit_tag_hex"].as_str().unwrap()),
    )
    .unwrap();
    let now = world.clock.lock().unwrap().now.clone();
    // The chain as fetched names the hosts to ask (their keys come from it).
    let fetched = Membership::verify_chain(ACCOUNT, &genesis_hash(), &entries, &now)
        .ok()
        .map(|v| v.membership);
    let heads: Vec<HostAccept> = match &fetched {
        Some(f) => hosts.iter().map(|h| host_head(h, f)).collect(),
        None => Vec::new(),
    };
    let result = flow
        .attempt(&entries, blob.as_bytes(), &heads, &now)
        .map(|r| r.keys.iter().map(|k| k.kid.clone()).collect::<Vec<_>>());
    if result.is_ok() {
        let member = Member {
            device_id: "dev-newmac".into(),
            auth_key: world.book.public("dev-newmac/auth"),
            kind: MemberKind::Native {
                enc_key: world.book.public("dev-newmac/enc"),
                roles: [Role::Control, Role::Manage, Role::View].into(),
            },
        };
        let (entry, expected) = flow.enroll(member, now.wall_ms).unwrap();
        let reply = ask(
            &mut relay,
            json!({"op": "append", "entry": entry.object().to_json(), "expected": expected.to_json()}),
        );
        assert_eq!(reply["status"], 200);
        assert!(matches!(
            flow.append_reply(AppendReply::Stored, &now),
            Ok(Enrollment::Published { .. })
        ));
    }
    relay.send(json!({"op": "bye"}).to_string().as_bytes());
    let appended = handle.join().unwrap();
    (flow, result, appended)
}

/// A new phone restores K from its Recovery Kit over a simulated relay,
/// confirmed by a host-signed head over a real handshake, and publishes its
/// recovery_add on that head; a rolled-back backup, a substitute chain, a
/// stale head, no host reachable and a remaining deferral are refused or
/// withheld, with nothing stored or published.
#[test]
fn a_new_phone_restores_k_from_the_kit() {
    let recovery = load("r9-vectors-recovery");
    let rotated = &recovery["k_backup_rotated"]["wire"];
    let older = &recovery["k_backup"]["wire"];
    let full = ["E1", "E2", "E3", "E4", "E5", "E6", "KB7", "KB8"];

    // Restored: the host at KB8 confirms the relay's log.
    let host = World::new(&full);
    let (flow, result, appended) = restore_from(&host, "recovery", &full, rotated, &[&host]);
    assert_eq!(result.unwrap(), ["7a3c9e10", "b982533d", "1f2e3d4c"]);
    assert!(flow.k_stored());
    assert_eq!(flow.freshness(), Some(Freshness::HostConfirmed));
    assert!(
        !flow.may_rotate_k("dev-newmac"),
        "pending: rotates nothing yet"
    );
    assert_eq!(appended.len(), 1);
    assert_eq!(appended[0]["body"]["action"], "recovery_add");
    assert_eq!(appended[0]["body"]["seq"], 9);
    assert_eq!(
        appended[0]["body"]["prev_hash"],
        host.v.hash("KB8").to_hex()
    );

    // A rolled-back backup (an older authentic envelope).
    let (flow, result, appended) = restore_from(&host, "recovery", &full, older, &[&host]);
    assert_eq!(result, Err(RestoreError::BackupHashMismatch));
    assert!(!flow.k_stored() && appended.is_empty());

    // A substitute chain under the kit's account: refused by the kit's
    // genesis anchor before any head is asked for.
    let sub = load("r9-vectors-recovery")["substitute_chain"]["backup"]["wire"].clone();
    let (flow, result, appended) =
        restore_from(&host, "recovery", &["SUB1", "SUB2", "SUB3"], &sub, &[]);
    assert_eq!(result, Err(RestoreError::GenesisMismatch));
    assert!(!flow.k_stored() && appended.is_empty());

    // A stale head: the relay serves L + KB7 while the host signed KB8.
    let (flow, result, appended) = restore_from(
        &host,
        "recovery",
        &["E1", "E2", "E3", "E4", "E5", "E6", "KB7"],
        older,
        &[&host],
    );
    assert_eq!(result, Err(RestoreError::LogBehindHost));
    assert!(flow.refetch() && !flow.k_stored() && appended.is_empty());

    // No host reachable: withheld, and the user is told why.
    let (flow, result, appended) = restore_from(&host, "recovery", &full, rotated, &[]);
    assert!(matches!(result, Err(RestoreError::Withheld { .. })));
    assert_eq!(
        flow.user_notice(),
        Some(UserNotice::WaitingForHost {
            hosts: vec!["host-a".into()]
        })
    );
    assert!(!flow.k_stored() && !flow.may_seal_backup("dev-newmac") && appended.is_empty());

    // A remaining deferral: the relay's log goes on past an entry signed by
    // a recovery still pending (N8 after R7), and the host only confirms
    // R7: the restore waits instead of going on with the prefix.
    let pending_host = World::new(&["E1", "E2", "E3", "E4", "E5", "E6", "R7"]);
    let (flow, result, appended) = restore_from(
        &pending_host,
        "recovery",
        &["E1", "E2", "E3", "E4", "E5", "E6", "R7", "N8"],
        rotated,
        &[&pending_host],
    );
    assert!(
        matches!(result, Err(RestoreError::Withheld { .. })),
        "{result:?}"
    );
    assert!(!flow.k_stored() && appended.is_empty());
}

/// The revoked-grant journal holds 256 unexpired revocations and refuses
/// the next one with `busy` rather than evicting one: 256 junk
/// `revoke_grant`s from a member with control (here the bot, which §R9.6
/// allows to revoke) can't re-enable a real revoked grant. Ids drop out at
/// their grant's expiry. A request the authority map doesn't know (a
/// second `hello` inside the channel) is refused, never let through.
#[test]
fn junk_revocations_cannot_reenable_a_revoked_grant() {
    let world = World::new(&L);
    let log = world.log(&L);
    let now = || world.mono();
    let browser = Device::browser(&world, grant_vector(), log.clone());
    let mut rw = world.tcp();
    let mut r = browser.connect(&mut rw).unwrap();
    let phone = Device::native(&world, "dev-phone", log.clone());
    let mut pw = world.tcp();
    let mut p = phone.connect(&mut pw).unwrap();
    let (_, frame) = p
        .revoke_grant("7b2d8c5a-0e3f-4a41-9c9d-3e4f5a6b7c8d", now())
        .unwrap();
    exchange(&mut p, &mut pw, &frame, now(), |e| {
        e.iter().any(|e| matches!(e, Event::GrantRevoked { .. }))
    });
    let fence = rw.recv().unwrap();
    assert!(matches!(
        &r.on_frame(&fence, now()).unwrap()[..],
        [Event::Fenced(_)]
    ));
    // The bot floods the journal: 255 more fit, the 256th is busy.
    let bot = Device::service(&world, "svc-discord", log.clone());
    let mut bw = world.unix();
    let mut b = bot.connect(&mut bw).unwrap();
    let mut busy = 0;
    for i in 0..256 {
        let (_, frame) = b
            .revoke_grant(&format!("00000000-0000-4000-8000-{i:012}"), now())
            .unwrap();
        let ev = exchange(&mut b, &mut bw, &frame, now(), |e| !e.is_empty());
        match &ev[..] {
            [Event::GrantRevoked { .. }] => {}
            [Event::Error(e)] if e.code == "busy" => busy += 1,
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(busy, 1, "only the 257th revocation is refused");
    assert_eq!(world.core.lock().unwrap().revoked.len(), 256);
    let mut rw2 = world.tcp();
    assert_eq!(
        refused(browser.connect(&mut rw2)),
        ("unauthorized".into(), Some("grant revoked".into()))
    );
    // A second hello inside the channel isn't a request the map knows.
    let hello = json!({"type": "session", "data": {"v": 1, "op": "hello",
        "id": "aaaaaaaa-0000-4000-8000-0000000000c1", "revision": 9}});
    let frame = p.send(&hello, now()).unwrap();
    let ev = exchange(&mut p, &mut pw, &frame, now(), |e| !e.is_empty());
    assert_eq!(error_code(&ev).as_deref(), Some("invalid_request"));
    // At the grant's expiry its revocation drops out (the grant is refused
    // for its expiry then); the junk ids stay until their own (1 h 5 min).
    world.set_wall(1_793_267_600_000);
    assert_eq!(world.core.lock().unwrap().revoked.len(), 255);
    world.advance(3_900_001);
    assert!(world.core.lock().unwrap().revoked.is_empty());
}

/// `host_enc_key_get` (delegated host-work design II.4.1): a native
/// manager gets the host's `{enc_key, enc_sig}` over its channel, to draft
/// the `host_enc_key` entry. Sent only to a host that advertised
/// `host.senders`, and its answer taken only for that request, from that
/// host at its trust generation.
mod host_enc_key_get {
    use super::*;
    use atem_client::membership::{Action, check_change, verify_host_enc_sig};
    use atem_client::session::host_work::{NATIVE_MAIL_FEATURE, SENDERS_FEATURE};
    use atem_client::session::r9::{HostEncKey, host_enc_key_get};
    use support::host::HOST_ENC_PUB;

    const MINE: &str = "aaaaaaaa-0000-4000-8000-0000000000f3";

    fn advertise_senders(world: &World) {
        world.core.lock().unwrap().welcome_override =
            Some(|w| w.features.push(SENDERS_FEATURE.into()));
    }

    /// One `id` is one pending request, across the two request maps a
    /// channel keeps (host work, `host_enc_key_get`): an id waiting in one
    /// is refused in the other, so an `error{re}` can only ever name one
    /// request.
    #[test]
    fn an_id_pending_in_one_request_map_is_refused_in_the_other() {
        use atem_client::session::host_work::WORK_FEATURE;
        const SHARED: &str = "aaaaaaaa-0000-4000-8000-0000000000f4";
        let world = World::new(&L);
        let now = || world.mono();
        world.core.lock().unwrap().welcome_override = Some(|w| {
            w.features.push(SENDERS_FEATURE.into());
            w.features.push(WORK_FEATURE.into());
        });
        let phone = Device::native(&world, "dev-phone", world.log(&L));
        let mut wire = world.tcp();
        let mut attached = phone.connect(&mut wire).unwrap();
        let w = attached.welcome().clone();
        let work_query = json!({"type": "session", "data": {
            "v": 1, "id": SHARED, "op": "work_query",
            "task_id": "aaaaaaaa-0000-4000-8000-0000000000f5",
            "host": {"account_id": w.account_id, "atem_device_id": w.atem_device_id,
                     "host_trust_gen": w.host_trust_gen},
        }});
        // A host_enc_key_get holds the id: host work refuses it.
        attached.send(&host_enc_key_get(SHARED), now()).unwrap();
        assert_eq!(
            attached.send(&work_query, now()).err(),
            Some(ConnectError::Request("duplicate host work message id"))
        );
        // A host-work request holds another: host_enc_key_get refuses it.
        let other = "aaaaaaaa-0000-4000-8000-0000000000f6";
        let mut query = work_query.clone();
        query["data"]["id"] = json!(other);
        attached.send(&query, now()).unwrap();
        assert_eq!(
            attached.send(&host_enc_key_get(other), now()).err(),
            Some(ConnectError::Request("duplicate host enc key id"))
        );
    }

    /// The `host_enc_key` a family event carries, if it is one.
    fn answer_of(events: &[Event]) -> Option<HostEncKey> {
        events.iter().find_map(|e| match e {
            Event::Family(f) => f
                .data
                .as_ref()
                .filter(|d| d["op"] == "host_enc_key")
                .map(|d| HostEncKey::from_data(d).expect("a host_enc_key")),
            _ => None,
        })
    }

    /// A host that doesn't advertise `host.senders` is never sent the op,
    /// by the method or by the generic `send`: nothing is sealed, so the
    /// channel carries on.
    #[test]
    fn client_refuses_without_feature() {
        let world = World::new(&L);
        let now = || world.mono();
        let mac = Device::native(&world, "dev-mac", world.log(&L));
        let mut wire = world.tcp();
        let mut attached = mac.connect(&mut wire).unwrap();
        assert_eq!(
            attached.send_host_enc_key_get(now()).err(),
            Some(ConnectError::Request("host feature not available"))
        );
        assert_eq!(
            attached.send(&host_enc_key_get(MINE), now()).err(),
            Some(ConnectError::Request("host feature not available"))
        );
        assert_eq!(list(&mut attached, &mut wire, now()), vec![SES_A, SES_B]);
    }

    /// designs/offline-tasks.md §3.1: `host.native_mail` brings the host
    /// encryption key, so a host listing it without `host.senders` is sent
    /// the op, by the method and by the generic `send`, and its answer is
    /// taken.
    #[test]
    fn a_host_listing_native_mail_alone_is_sent_the_op() {
        let world = World::new(&L);
        let now = || world.mono();
        world.core.lock().unwrap().welcome_override =
            Some(|w| w.features.push(NATIVE_MAIL_FEATURE.into()));
        let mac = Device::native(&world, "dev-mac", world.log(&L));
        let mut wire = world.tcp();
        let mut attached = mac.connect(&mut wire).unwrap();
        let features = &attached.welcome().features;
        assert!(
            !features.iter().any(|f| f == SENDERS_FEATURE),
            "{features:?}"
        );
        let (id, frame) = attached.send_host_enc_key_get(now()).unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            answer_of(e).is_some()
        });
        let answer = answer_of(&events).unwrap();
        assert_eq!(answer.re, id);
        assert_eq!(answer.enc_key.as_bytes(), HOST_ENC_PUB);
        let frame = attached.send(&host_enc_key_get(MINE), now()).unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            answer_of(e).is_some()
        });
        assert_eq!(answer_of(&events).unwrap().re, MINE);
    }

    /// The answer is everything a manager needs to draft the entry: the
    /// host's key and its `enc_sig`, which verifies with the `host_key` of
    /// the host's newest `add_host` in the manager's own log, and an action
    /// the drafting guard takes.
    #[test]
    fn the_answer_drafts_the_entry() {
        let world = World::new(&L);
        let now = || world.mono();
        advertise_senders(&world);
        let log = world.log(&L);
        let mac = Device::native(&world, "dev-mac", log.clone());
        let mut wire = world.tcp();
        let mut attached = mac.connect(&mut wire).unwrap();
        let (id, frame) = attached.send_host_enc_key_get(now()).unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            answer_of(e).is_some()
        });
        let answer = answer_of(&events).unwrap();
        let w = attached.welcome();
        assert!(answer.answers(&id, &w.atem_device_id, w.host_trust_gen));
        assert_eq!(answer.enc_key.as_bytes(), HOST_ENC_PUB);
        let host = log.host(&answer.host_id).expect("a current host");
        assert_eq!(host.host_trust_gen, answer.host_trust_gen);
        assert_eq!(
            verify_host_enc_sig(
                &host.host_key,
                log.account_id(),
                &log.genesis_hash(),
                &answer.host_id,
                answer.host_trust_gen,
                &HOST_ENC_PUB,
                &answer.enc_sig,
            ),
            Ok(())
        );
        let action = answer.action(false, WALL).unwrap();
        assert!(matches!(action, Action::HostEncKey { .. }));
        assert_eq!(check_change(&log, &action, WALL), Ok(()));
        // The generic `send` is checked like the method: a hand-built
        // request goes, and its answer is taken; its id is busy until then.
        let message = host_enc_key_get(MINE);
        let frame = attached.send(&message, now()).unwrap();
        assert_eq!(
            attached.send(&message, now()).err(),
            Some(ConnectError::Request("duplicate host enc key id"))
        );
        let mut bad = message.clone();
        bad["data"]["extra"] = json!(1);
        assert_eq!(
            attached.send(&bad, now()).err(),
            Some(ConnectError::Request("not a host_enc_key_get message"))
        );
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            answer_of(e).is_some()
        });
        assert_eq!(answer_of(&events).unwrap().re, MINE);
        assert!(
            attached.send(&message, now()).is_ok(),
            "answered: free again"
        );
    }

    /// An answer to nothing the client asked, or from another host or
    /// trust generation than the channel's, is a malformed host message.
    #[test]
    fn an_answer_that_answers_nothing_asked_is_refused() {
        type Rewrite = fn(&mut HostEncKey);
        let cases: [(Rewrite, &str); 3] = [
            (
                |a| a.re = "aaaaaaaa-0000-4000-8000-0000000000f1".into(),
                "another request",
            ),
            (|a| a.host_id = "host-b".into(), "another host"),
            (|a| a.host_trust_gen += 1, "another trust generation"),
        ];
        for (rewrite, why) in cases {
            let world = World::new(&L);
            let now = || world.mono();
            advertise_senders(&world);
            world.core.lock().unwrap().host_enc_key_override = Some(rewrite);
            let mac = Device::native(&world, "dev-mac", world.log(&L));
            let mut wire = world.tcp();
            let mut attached = mac.connect(&mut wire).unwrap();
            let (_, frame) = attached.send_host_enc_key_get(now()).unwrap();
            wire.send(&frame);
            let reply = wire.recv().expect("a reply");
            assert_eq!(
                attached.on_frame(&reply, now()).err(),
                Some(ConnectError::Malformed("unbound host enc key")),
                "{why}"
            );
        }
    }

    /// At most 64 requests wait for their answers; an answer, or an error
    /// naming the request, frees its place.
    #[test]
    fn outstanding_requests_are_bounded_and_answers_clear_them() {
        let world = World::new(&L);
        let now = || world.mono();
        advertise_senders(&world);
        let log = world.log(&L);
        let drain = |attached: &mut Attached, wire: &mut Wire, n: usize| {
            for _ in 0..n {
                let reply = wire.recv().expect("a reply");
                attached.on_frame(&reply, now()).unwrap();
            }
        };
        let mac = Device::native(&world, "dev-mac", log.clone());
        let mut wire = world.tcp();
        let mut attached = mac.connect(&mut wire).unwrap();
        for _ in 0..64 {
            let (_, frame) = attached.send_host_enc_key_get(now()).unwrap();
            wire.send(&frame);
        }
        assert_eq!(
            attached.send_host_enc_key_get(now()).err(),
            Some(ConnectError::Request("too many host enc key requests"))
        );
        drain(&mut attached, &mut wire, 64);
        let (_, frame) = attached.send_host_enc_key_get(now()).unwrap();
        wire.send(&frame);
        drain(&mut attached, &mut wire, 1);
        // Refused by the host (a service is no native): an error with `re`
        // frees the place too.
        let bot = Device::service(&world, "svc-discord", log);
        let mut wire = world.tcp();
        let mut attached = bot.connect(&mut wire).unwrap();
        for _ in 0..64 {
            let (_, frame) = attached.send_host_enc_key_get(now()).unwrap();
            wire.send(&frame);
        }
        drain(&mut attached, &mut wire, 64);
        let (_, frame) = attached.send_host_enc_key_get(now()).unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            error_code(e).is_some()
        });
        assert_eq!(error_code(&events).as_deref(), Some("forbidden"));
    }
}

/// `host_enc_key_new` (the routine rotation of a host's encryption key,
/// agreed with Astation on 2026-11-23, #120 comment 7089435308): a native
/// manager asks the host for a new, pending key. Sent only to a host that
/// advertised `host.senders`; its answer taken only for that request (its
/// `id` and `request_id`), from that host at its trust generation, never
/// a get's answer, and never as one.
mod host_enc_key_new {
    use super::*;
    use atem_client::membership::{Action, check_change, verify_host_enc_sig};
    use atem_client::session::host_work::{NATIVE_MAIL_FEATURE, SENDERS_FEATURE};
    use atem_client::session::r9::{HostEncKey, host_enc_key_get, host_enc_key_new};
    use support::host::HOST_ENC_PENDING_PUB;

    const MINE: &str = "aaaaaaaa-0000-4000-8000-0000000000f8";
    const RETRY: &str = "aaaaaaaa-0000-4000-8000-0000000000f9";

    fn advertise_senders(world: &World) {
        world.core.lock().unwrap().welcome_override =
            Some(|w| w.features.push(SENDERS_FEATURE.into()));
    }

    fn answer_of(events: &[Event]) -> Option<HostEncKey> {
        events.iter().find_map(|e| match e {
            Event::Family(f) => f
                .data
                .as_ref()
                .filter(|d| d["op"] == "host_enc_key")
                .map(|d| HostEncKey::from_data(d).expect("a host_enc_key")),
            _ => None,
        })
    }

    /// Without `host.senders` advertised, nothing is sealed.
    #[test]
    fn client_refuses_without_feature() {
        let world = World::new(&L);
        let now = || world.mono();
        let mac = Device::native(&world, "dev-mac", world.log(&L));
        let mut wire = world.tcp();
        let mut attached = mac.connect(&mut wire).unwrap();
        assert_eq!(
            attached.send_host_enc_key_new(MINE, now()).err(),
            Some(ConnectError::Request("host feature not available"))
        );
        assert_eq!(
            attached.send(&host_enc_key_new(RETRY, MINE), now()).err(),
            Some(ConnectError::Request("host feature not available"))
        );
        assert_eq!(list(&mut attached, &mut wire, now()), vec![SES_A, SES_B]);
    }

    /// designs/offline-tasks.md §3.1: a host listing `host.native_mail`
    /// without `host.senders` is sent the op too, by the method and by the
    /// generic `send`.
    #[test]
    fn a_host_listing_native_mail_alone_is_sent_the_op() {
        let world = World::new(&L);
        let now = || world.mono();
        world.core.lock().unwrap().welcome_override =
            Some(|w| w.features.push(NATIVE_MAIL_FEATURE.into()));
        let mac = Device::native(&world, "dev-mac", world.log(&L));
        let mut wire = world.tcp();
        let mut attached = mac.connect(&mut wire).unwrap();
        assert!(
            !attached
                .welcome()
                .features
                .iter()
                .any(|f| f == SENDERS_FEATURE)
        );
        let (id, frame) = attached.send_host_enc_key_new(MINE, now()).unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            answer_of(e).is_some()
        });
        let w = attached.welcome().clone();
        let answer = answer_of(&events).unwrap();
        assert!(answer.answers_new(&id, MINE, &w.atem_device_id, w.host_trust_gen));
        assert_eq!(answer.enc_key.as_bytes(), HOST_ENC_PENDING_PUB);
        assert!(attached.send(&host_enc_key_new(RETRY, MINE), now()).is_ok());
    }

    /// Two managers (here the Mac and a retry under a fresh `id`) get the
    /// same pending key, each answer echoing its own request; the key's
    /// `enc_sig` verifies and drafts a rotation the drafting guard takes.
    #[test]
    fn each_answer_echoes_its_own_request() {
        let world = World::new(&L);
        let now = || world.mono();
        advertise_senders(&world);
        let log = world.log(&L);
        let mac = Device::native(&world, "dev-mac", log.clone());
        let mut wire = world.tcp();
        let mut attached = mac.connect(&mut wire).unwrap();
        let (id, frame) = attached.send_host_enc_key_new(MINE, now()).unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            answer_of(e).is_some()
        });
        let first = answer_of(&events).unwrap();
        let w = attached.welcome().clone();
        assert!(first.answers_new(&id, MINE, &w.atem_device_id, w.host_trust_gen));
        assert_eq!(first.enc_key.as_bytes(), HOST_ENC_PENDING_PUB);
        let host = log.host(&first.host_id).unwrap();
        assert_eq!(
            verify_host_enc_sig(
                &host.host_key,
                log.account_id(),
                &log.genesis_hash(),
                &first.host_id,
                first.host_trust_gen,
                &HOST_ENC_PENDING_PUB,
                &first.enc_sig,
            ),
            Ok(())
        );
        let action = first.action(false, WALL).unwrap();
        assert!(matches!(action, Action::HostEncKey { .. }));
        assert_eq!(check_change(&log, &action, WALL), Ok(()));
        // A retry of the same change under a fresh id (a lost answer), the
        // generic `send` checked like the method.
        let message = host_enc_key_new(RETRY, MINE);
        let frame = attached.send(&message, now()).unwrap();
        assert_eq!(
            attached.send(&message, now()).err(),
            Some(ConnectError::Request("duplicate host enc key id"))
        );
        let mut bad = message.clone();
        bad["data"]["request_id"] = json!("not-a-uuid");
        assert_eq!(
            attached.send(&bad, now()).err(),
            Some(ConnectError::Request("not a host_enc_key_new message"))
        );
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            answer_of(e).is_some()
        });
        let again = answer_of(&events).unwrap();
        assert!(again.answers_new(RETRY, MINE, &w.atem_device_id, w.host_trust_gen));
        assert_eq!(again.enc_key, first.enc_key);
        // Another manager's request: the same key, its own ids echoed.
        let phone = Device::native(&world, "dev-phone", log);
        let mut wire = world.tcp();
        let mut other = phone.connect(&mut wire).unwrap();
        let theirs = "aaaaaaaa-0000-4000-8000-0000000000fa";
        let (id, frame) = other.send_host_enc_key_new(theirs, now()).unwrap();
        let events = exchange(&mut other, &mut wire, &frame, now(), |e| {
            answer_of(e).is_some()
        });
        let answer = answer_of(&events).unwrap();
        assert!(answer.answers_new(&id, theirs, &w.atem_device_id, w.host_trust_gen));
        assert_eq!(answer.enc_key, first.enc_key);
    }

    /// An answer whose `request_id` isn't the request's, a get's answer to a
    /// new request and a new key's answer to a get are malformed host
    /// messages.
    #[test]
    fn an_answer_to_another_request_is_refused() {
        type Rewrite = fn(&mut HostEncKey);
        let cases: [(Rewrite, bool, &str); 3] = [
            (
                |a| a.request_id = Some("aaaaaaaa-0000-4000-8000-0000000000f1".into()),
                true,
                "another request_id",
            ),
            (|a| a.request_id = None, true, "a get's answer"),
            (
                |a| a.request_id = Some(MINE.into()),
                false,
                "a new key's answer to a get",
            ),
        ];
        for (rewrite, new, why) in cases {
            let world = World::new(&L);
            let now = || world.mono();
            advertise_senders(&world);
            world.core.lock().unwrap().host_enc_key_override = Some(rewrite);
            let mac = Device::native(&world, "dev-mac", world.log(&L));
            let mut wire = world.tcp();
            let mut attached = mac.connect(&mut wire).unwrap();
            let frame = if new {
                attached.send_host_enc_key_new(MINE, now()).unwrap().1
            } else {
                attached.send_host_enc_key_get(now()).unwrap().1
            };
            wire.send(&frame);
            let reply = wire.recv().expect("a reply");
            assert_eq!(
                attached.on_frame(&reply, now()).err(),
                Some(ConnectError::Malformed("unbound host enc key")),
                "{why}"
            );
        }
    }

    /// A pending new request's `id` is busy in every request map, and a
    /// get's in this one: one id, one pending request.
    #[test]
    fn its_id_is_one_pending_request() {
        let world = World::new(&L);
        let now = || world.mono();
        advertise_senders(&world);
        let mac = Device::native(&world, "dev-mac", world.log(&L));
        let mut wire = world.tcp();
        let mut attached = mac.connect(&mut wire).unwrap();
        attached
            .send(&host_enc_key_new(RETRY, MINE), now())
            .unwrap();
        assert_eq!(
            attached.send(&host_enc_key_get(RETRY), now()).err(),
            Some(ConnectError::Request("duplicate host enc key id"))
        );
        attached.send(&host_enc_key_get(MINE), now()).unwrap();
        assert_eq!(
            attached.send(&host_enc_key_new(MINE, RETRY), now()).err(),
            Some(ConnectError::Request("duplicate host enc key id"))
        );
    }
}

/// Unlock custody's ops (e2e-encryption.md "Unlock custody (#234)"; the
/// wire agreed with Astation, #234 7777373284): a custodian fetches the
/// request of an unlock its hint named (`unlock_get` → `unlock_pending`) and
/// answers it (`unlock_answer` → `unlock_result`). Sent only to a host that
/// advertised `host.unlock`; each answer taken only for its own request,
/// from the host the channel reaches.
mod unlock_ops {
    use super::*;
    use atem_client::custody::unlock::{DeniedCode, GrantWire};
    use atem_client::push::UnlockPlain;
    use atem_client::session::unlock::{
        AnswerBody, Denied, UNLOCK_FEATURE, UnlockPending, UnlockResult, unlock_answer, unlock_get,
    };
    use support::host::{StandInUnlock, unlock_asked};

    const UNLOCK: &str = "3f2a9c4e-8b1d-4e6f-9a7b-2c5d8e1f4a6b";
    const OTHER: &str = "7c1e5a2b-9d3f-4a8e-b6c4-1f2e3d4c5b6a";
    const MINE: &str = "aaaaaaaa-0000-4000-8000-0000000000fa";
    /// The stand-in's unlock is open until then (on the host's wall clock).
    const EXPIRES: u64 = WALL + 300_000;

    /// What the custodian opened from its hint: the request's hash.
    fn hinted() -> UnlockPlain {
        UnlockPlain {
            request_hash: atem_client::Hash32::of(&request()),
        }
    }

    fn request() -> Vec<u8> {
        unlock_asked("for-epoch-2").request
    }

    /// The host lists `host.unlock` and asks about `UNLOCK`.
    fn serve_unlock(world: &World) {
        serve_this(world, unlock_asked("for-epoch-2"));
    }

    /// [`serve_unlock`], with the request `unlock`.
    fn serve_this(world: &World, unlock: StandInUnlock) {
        let mut core = world.core.lock().unwrap();
        core.welcome_override = Some(|w| w.features.push(UNLOCK_FEATURE.into()));
        core.unlock_listed = true;
        core.unlock_memo.asked(UNLOCK, EXPIRES);
        core.unlocks.insert(UNLOCK.into(), unlock);
    }

    fn denied(code: DeniedCode) -> AnswerBody {
        AnswerBody::Denied(Denied::new(code, "refused by the custodian").unwrap())
    }

    fn grant() -> AnswerBody {
        AnswerBody::Grant(GrantWire {
            statement: vec![1; 200],
            signature: vec![2; 64],
            encapped_key: vec![3; 32],
            ciphertext: vec![4; 48],
        })
    }

    fn pending_of(events: &[Event]) -> Option<UnlockPending> {
        events.iter().find_map(|e| match e {
            Event::Family(f) => f
                .data
                .as_ref()
                .filter(|d| d["op"] == "unlock_pending")
                .map(|d| UnlockPending::from_data(d).expect("an unlock_pending")),
            _ => None,
        })
    }

    fn result_of(events: &[Event]) -> Option<UnlockResult> {
        events.iter().find_map(|e| match e {
            Event::Family(f) => f
                .data
                .as_ref()
                .filter(|d| d["op"] == "unlock_result")
                .map(|d| UnlockResult::from_data(d).expect("an unlock_result")),
            _ => None,
        })
    }

    /// A host that doesn't advertise `host.unlock` is never sent the ops, by
    /// the methods or by the generic `send`: nothing is sealed. Sent anyway
    /// (an unchecked seal), the host refuses them `unsupported_version`.
    #[test]
    fn client_refuses_without_feature() {
        let world = World::new(&L);
        let now = || world.mono();
        let mac = Device::native(&world, "dev-mac", world.log(&L));
        let mut wire = world.tcp();
        let mut attached = mac.connect(&mut wire).unwrap();
        let none = Some(ConnectError::Request("host feature not available"));
        assert_eq!(
            attached.send_unlock_get(UNLOCK, &hinted(), now()).err(),
            none
        );
        assert_eq!(
            attached.send_unlock_answer(UNLOCK, &grant(), now()).err(),
            none
        );
        assert_eq!(
            attached.send(&unlock_get(MINE, UNLOCK), now()).err(),
            Some(ConnectError::Request(
                "an unlock_get needs its hint: use send_unlock_get"
            ))
        );
        assert_eq!(
            attached
                .send(&unlock_answer(MINE, UNLOCK, &grant()), now())
                .err(),
            none
        );
        let frame = attached
            .seal_unchecked(&unlock_get(MINE, UNLOCK), now())
            .unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            error_code(e).is_some()
        });
        assert_eq!(error_code(&events).as_deref(), Some("unsupported_version"));
        assert_eq!(list(&mut attached, &mut wire, now()), vec![SES_A, SES_B]);
    }

    /// A custodian fetches the request, checks it against its hint's
    /// `request_hash`, and answers: a recorded refusal, then the owner's
    /// denial, which ends the unlock; a resend gets its first outcome; once
    /// ended, another answer is `ended` and a fetch `stale_target`.
    #[test]
    fn a_custodian_fetches_and_answers() {
        let world = World::new(&L);
        let now = || world.mono();
        serve_unlock(&world);
        let phone = Device::native(&world, "dev-phone", world.log(&L));
        let mut wire = world.tcp();
        let mut attached = phone.connect(&mut wire).unwrap();
        assert!(
            attached
                .welcome()
                .features
                .iter()
                .any(|f| f == UNLOCK_FEATURE)
        );

        let (id, frame) = attached.send_unlock_get(UNLOCK, &hinted(), now()).unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            pending_of(e).is_some()
        });
        let pending = pending_of(&events).unwrap();
        assert_eq!(
            (pending.re.as_str(), pending.unlock_id.as_str()),
            (id.as_str(), UNLOCK)
        );
        assert_eq!(pending.request, request());
        assert!(pending.matches(&UnlockPlain {
            request_hash: atem_client::Hash32::of(&request())
        }));

        let (id, frame) = attached
            .send_unlock_answer(UNLOCK, &denied(DeniedCode::NoCustody), now())
            .unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            result_of(e).is_some()
        });
        let result = result_of(&events).unwrap();
        assert_eq!(result.re, id);
        assert_eq!(result.outcome.as_str(), "recorded");

        let owner = denied(DeniedCode::OwnerDenied);
        let (_, frame) = attached.send_unlock_answer(UNLOCK, &owner, now()).unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            result_of(e).is_some()
        });
        assert_eq!(result_of(&events).unwrap().outcome.as_str(), "accepted");
        // The result was lost: the same answer again (a fresh id) gets its
        // first outcome, never `ended`.
        let (id, frame) = attached.send_unlock_answer(UNLOCK, &owner, now()).unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            result_of(e).is_some()
        });
        let result = result_of(&events).unwrap();
        assert_eq!(
            (result.re.as_str(), result.outcome.as_str()),
            (id.as_str(), "accepted")
        );
        // Another answer now: the unlock ended.
        let (_, frame) = attached
            .send_unlock_answer(UNLOCK, &grant(), now())
            .unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            result_of(e).is_some()
        });
        assert_eq!(result_of(&events).unwrap().outcome.as_str(), "ended");
        let (_, frame) = attached.send_unlock_get(UNLOCK, &hinted(), now()).unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            error_code(e).is_some()
        });
        assert_eq!(error_code(&events).as_deref(), Some("stale_target"));
        // An unlock the host doesn't know.
        let (_, frame) = attached
            .send_unlock_answer(OTHER, &denied(DeniedCode::Time), now())
            .unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            error_code(e).is_some()
        });
        assert_eq!(error_code(&events).as_deref(), Some("stale_target"));
    }

    /// Only a custodian at the host's head: a service is refused by the
    /// channel's check; a native member that isn't one by the host's.
    #[test]
    fn only_a_custodian_is_answered() {
        let world = World::new(&L);
        let now = || world.mono();
        serve_unlock(&world);
        let log = world.log(&L);
        let bot = Device::service(&world, "svc-discord", log.clone());
        let mut wire = world.tcp();
        let mut attached = bot.connect(&mut wire).unwrap();
        let (_, frame) = attached.send_unlock_get(UNLOCK, &hinted(), now()).unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            error_code(e).is_some()
        });
        assert_eq!(error_code(&events).as_deref(), Some("forbidden"));
        // dev-phone demoted at the host's head (a native without `manage`).
        {
            let mut core = world.core.lock().unwrap();
            let demoted = core.log.draft(
                "dev-mac",
                WALL,
                &atem_client::membership::Action::SetRoles {
                    device_id: "dev-phone".into(),
                    change: atem_client::membership::RolesChange::Native(
                        [Role::Control, Role::View].into_iter().collect(),
                    ),
                },
            );
            let entry =
                SignedObject::sign(&world.book.provider, &KeyId::new("dev-mac/auth"), demoted)
                    .unwrap();
            let now = core.now.clone();
            let next = core.log.evaluate_objects(&[entry], &now).next;
            core.log = next;
        }
        let phone = Device::native(&world, "dev-phone", log);
        let mut wire = world.tcp();
        let mut attached = phone.connect(&mut wire).unwrap();
        let (_, frame) = attached
            .send_unlock_answer(UNLOCK, &denied(DeniedCode::NoCustody), now())
            .unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            error_code(e).is_some()
        });
        assert_eq!(error_code(&events).as_deref(), Some("forbidden"));
    }

    /// The generic `send` is checked like the methods: a hand-built answer
    /// goes and its result is taken; its id is busy until then; a message
    /// the host would refuse is never sealed; an `unlock_get` goes only
    /// through its method, with its hint.
    #[test]
    fn hand_built_requests_are_read_as_the_host_reads_them() {
        let world = World::new(&L);
        let now = || world.mono();
        serve_unlock(&world);
        let mac = Device::native(&world, "dev-mac", world.log(&L));
        let mut wire = world.tcp();
        let mut attached = mac.connect(&mut wire).unwrap();
        // An unlock_get has no hint when hand-built: refused, nothing
        // sealed (its answer must be checked against the hint).
        assert_eq!(
            attached.send(&unlock_get(MINE, UNLOCK), now()).err(),
            Some(ConnectError::Request(
                "an unlock_get needs its hint: use send_unlock_get"
            ))
        );
        let message = unlock_answer(MINE, UNLOCK, &denied(DeniedCode::Time));
        let frame = attached.send(&message, now()).unwrap();
        assert_eq!(
            attached.send(&message, now()).err(),
            Some(ConnectError::Request("duplicate unlock id"))
        );
        let mut bad = unlock_answer(MINE, UNLOCK, &grant());
        bad["data"]["denied"] = json!({"code": "no_custody", "reason": "x"});
        assert_eq!(
            attached.send(&bad, now()).err(),
            Some(ConnectError::Request("not an unlock_answer message"))
        );
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            result_of(e).is_some()
        });
        assert_eq!(result_of(&events).unwrap().re, MINE);
        assert!(
            attached.send(&message, now()).is_ok(),
            "answered: free again"
        );
    }

    /// An answer to nothing the client asked (another request, another
    /// unlock) is a malformed host message.
    #[test]
    fn an_answer_that_answers_nothing_asked_is_refused() {
        type Pending = fn(&mut UnlockPending);
        let cases: [(Pending, &str); 2] = [
            (
                |p| p.re = "aaaaaaaa-0000-4000-8000-0000000000f1".into(),
                "another request",
            ),
            (|p| p.unlock_id = OTHER.into(), "another unlock"),
        ];
        for (rewrite, why) in cases {
            let world = World::new(&L);
            let now = || world.mono();
            serve_unlock(&world);
            world.core.lock().unwrap().unlock_pending_override = Some(rewrite);
            let mac = Device::native(&world, "dev-mac", world.log(&L));
            let mut wire = world.tcp();
            let mut attached = mac.connect(&mut wire).unwrap();
            let (_, frame) = attached.send_unlock_get(UNLOCK, &hinted(), now()).unwrap();
            wire.send(&frame);
            let reply = wire.recv().expect("a reply");
            assert_eq!(
                attached.on_frame(&reply, now()).err(),
                Some(ConnectError::Malformed("unbound unlock answer")),
                "{why}"
            );
        }
        type Result_ = fn(&mut UnlockResult);
        let cases: [(Result_, &str); 2] = [
            (
                |r| r.re = "aaaaaaaa-0000-4000-8000-0000000000f1".into(),
                "another request",
            ),
            (|r| r.unlock_id = OTHER.into(), "another unlock"),
        ];
        for (rewrite, why) in cases {
            let world = World::new(&L);
            let now = || world.mono();
            serve_unlock(&world);
            world.core.lock().unwrap().unlock_result_override = Some(rewrite);
            let mac = Device::native(&world, "dev-mac", world.log(&L));
            let mut wire = world.tcp();
            let mut attached = mac.connect(&mut wire).unwrap();
            let (_, frame) = attached
                .send_unlock_answer(UNLOCK, &denied(DeniedCode::Time), now())
                .unwrap();
            wire.send(&frame);
            let reply = wire.recv().expect("a reply");
            assert_eq!(
                attached.on_frame(&reply, now()).err(),
                Some(ConnectError::Malformed("unbound unlock answer")),
                "{why}"
            );
        }
    }

    /// M2 (row 4's review): the core checks a fetched request against the
    /// hint's `request_hash`; a request the hint didn't announce is a
    /// malformed host message, never handed to the app.
    #[test]
    fn a_request_the_hint_didnt_announce_is_refused() {
        let world = World::new(&L);
        let now = || world.mono();
        serve_unlock(&world);
        let mac = Device::native(&world, "dev-mac", world.log(&L));
        let mut wire = world.tcp();
        let mut attached = mac.connect(&mut wire).unwrap();
        let other = UnlockPlain {
            request_hash: atem_client::Hash32::of(b"another request"),
        };
        let (_, frame) = attached.send_unlock_get(UNLOCK, &other, now()).unwrap();
        wire.send(&frame);
        let reply = wire.recv().expect("a reply");
        assert_eq!(
            attached.on_frame(&reply, now()).err(),
            Some(ConnectError::Malformed("not the hinted request"))
        );
    }

    /// The request must be of the host the channel is to, whatever the hint
    /// announced: a host that hands out another host's is never answered.
    #[test]
    fn a_request_of_another_host_is_refused() {
        for (request, why) in [
            (
                unlock_asked("other-host").request,
                "an unlock_pending of another host",
            ),
            (
                b"no statement".to_vec(),
                "an unlock_pending whose request doesn't read",
            ),
        ] {
            let world = World::new(&L);
            let now = || world.mono();
            let hinted = UnlockPlain {
                request_hash: atem_client::Hash32::of(&request),
            };
            serve_this(
                &world,
                StandInUnlock {
                    request,
                    ..unlock_asked("for-epoch-2")
                },
            );
            let mac = Device::native(&world, "dev-mac", world.log(&L));
            let mut wire = world.tcp();
            let mut attached = mac.connect(&mut wire).unwrap();
            let (_, frame) = attached.send_unlock_get(UNLOCK, &hinted, now()).unwrap();
            wire.send(&frame);
            let reply = wire.recv().expect("a reply");
            assert_eq!(
                attached.on_frame(&reply, now()).err(),
                Some(ConnectError::Malformed(why))
            );
        }
    }

    /// I1 (row 4's review): after a grant ended the unlock and the host
    /// dropped its run, the unlock stays known until its expiry + 300 s: a
    /// resend of the grant gets `accepted`, another custodian's answer
    /// `ended`; from then, `stale_target`.
    #[test]
    fn an_ended_unlock_stays_known_until_its_expiry_plus_300_s() {
        let world = World::new(&L);
        serve_unlock(&world);
        let answer = |link: &mut Attached, wire: &mut Wire, body: &AnswerBody| {
            let (_, frame) = link.send_unlock_answer(UNLOCK, body, world.mono()).unwrap();
            let events = exchange(link, wire, &frame, world.mono(), |e| {
                result_of(e).is_some() || error_code(e).is_some()
            });
            result_of(&events)
                .map(|r| r.outcome.as_str().to_owned())
                .or_else(|| error_code(&events))
                .unwrap()
        };
        let mac = Device::native(&world, "dev-mac", world.log(&L));
        let mut wire = world.tcp();
        let mut mac_link = mac.connect(&mut wire).unwrap();
        assert_eq!(answer(&mut mac_link, &mut wire, &grant()), "accepted");
        // The host's run ended and was dropped: only its memo knows it now.
        world.core.lock().unwrap().unlocks.remove(UNLOCK);
        world.advance(200_000);
        assert_eq!(answer(&mut mac_link, &mut wire, &grant()), "accepted");
        let phone = Device::native(&world, "dev-phone", world.log(&L));
        let mut phone_wire = world.tcp();
        let mut phone_link = phone.connect(&mut phone_wire).unwrap();
        assert_eq!(
            answer(&mut phone_link, &mut phone_wire, &denied(DeniedCode::Time)),
            "ended"
        );
        // Just before expires_at + 300 s, still the first outcomes.
        world.set_wall(EXPIRES + 299_999);
        assert_eq!(answer(&mut mac_link, &mut wire, &grant()), "accepted");
        // From then: unknown.
        world.set_wall(EXPIRES + 300_000);
        assert_eq!(answer(&mut mac_link, &mut wire, &grant()), "stale_target");
    }

    /// At most 64 requests wait for their answers; an answer, or an error
    /// naming the request, frees its place.
    #[test]
    fn outstanding_requests_are_bounded_and_answers_clear_them() {
        let world = World::new(&L);
        let now = || world.mono();
        serve_unlock(&world);
        let mac = Device::native(&world, "dev-mac", world.log(&L));
        let mut wire = world.tcp();
        let mut attached = mac.connect(&mut wire).unwrap();
        for _ in 0..64 {
            let (_, frame) = attached.send_unlock_get(UNLOCK, &hinted(), now()).unwrap();
            wire.send(&frame);
        }
        assert_eq!(
            attached.send_unlock_get(UNLOCK, &hinted(), now()).err(),
            Some(ConnectError::Request("too many unlock requests"))
        );
        for _ in 0..64 {
            let reply = wire.recv().expect("a reply");
            attached.on_frame(&reply, now()).unwrap();
        }
        // Refused (an unknown unlock): the error frees the place too.
        for _ in 0..64 {
            let (_, frame) = attached.send_unlock_get(OTHER, &hinted(), now()).unwrap();
            wire.send(&frame);
        }
        for _ in 0..64 {
            let reply = wire.recv().expect("a reply");
            attached.on_frame(&reply, now()).unwrap();
        }
        assert!(attached.send_unlock_get(UNLOCK, &hinted(), now()).is_ok());
    }
}

/// The `host.creds` ops on the client (designs/credentials.md "Requests",
/// "Unlock"): a custodian reads the open access requests, answers one,
/// sends a lock statement and begins an unlock. Sent only to a host that
/// advertised `host.creds`; each answer taken only for its own request.
mod creds_ops {
    use super::*;
    use atem_client::KeyProvider;
    use atem_client::account_key::SignedStatement;
    use atem_client::credentials::{CredRequest, HostLock, REQUEST_LIFETIME_MS};
    use atem_client::session::creds::{
        CREDS_FEATURE, CredAnswer, CredAnswerOutcome, CredAnswerResult, CredCause, CredChanged,
        CredRequestsResult, CredState, CredsRequest, HostLockResult, LockState,
    };
    use atem_client::session::unlock::UnlockPending;
    use support::host::{StandInCreds, StandInUnlock, unlock_asked};

    const ASKED: &str = "3f2a9c4e-8b1d-4e6f-9a7b-2c5d8e1f4a6b";
    const OTHER: &str = "7c1e5a2b-9d3f-4a8e-b6c4-1f2e3d4c5b6a";
    const MINE: &str = "aaaaaaaa-0000-4000-8000-0000000000fa";

    fn asked(request_id: &str, created_at: u64) -> CredRequest {
        CredRequest {
            request_id: request_id.into(),
            reference: "FISH_AUDIO_DEMO_KEY".into(),
            why: "Run the audio test".into(),
            session_id: None,
            group_id: None,
            repo: None,
            created_at,
            expires_at: created_at + REQUEST_LIFETIME_MS,
        }
    }

    /// The host lists `host.creds`, with two requests open.
    fn serve(world: &World) {
        let mut core = world.core.lock().unwrap();
        core.welcome_override = Some(|w| w.features.push(CREDS_FEATURE.into()));
        core.creds = Some(StandInCreds {
            open: vec![asked(ASKED, WALL - 2_000), asked(OTHER, WALL - 1_000)],
            ..StandInCreds::default()
        });
    }

    /// A lock statement of the host's, signed by the member `signer`.
    fn lock(world: &World, signer: &str, counter: u64) -> SignedStatement {
        let lock = HostLock::new(HostLock {
            account: world.core.lock().unwrap().log.account_id().into(),
            signer: signer.into(),
            host_id: "host-a".into(),
            counter,
            locked: true,
            auto: true,
            time: WALL,
        })
        .unwrap();
        let signature = world
            .book
            .provider
            .sign(&KeyId::new(format!("{signer}/auth")), &lock.signing_input())
            .unwrap();
        SignedStatement {
            statement: lock.encode(),
            signature,
        }
    }

    /// The `data` of the host's answer, once one came.
    fn answer(events: &[Event]) -> Option<&Value> {
        events.iter().find_map(|e| match e {
            Event::Family(f) if f.family == "session" => f.data.as_ref(),
            _ => None,
        })
    }

    /// Sends a frame; the answer's `data`, or the error's code.
    fn ask(
        attached: &mut Attached,
        wire: &mut Wire,
        frame: &[u8],
        now: u64,
    ) -> Result<Value, String> {
        let events = exchange(attached, wire, frame, now, |e| {
            answer(e).is_some() || error_code(e).is_some()
        });
        match answer(&events) {
            Some(data) => Ok(data.clone()),
            None => Err(error_code(&events).unwrap()),
        }
    }

    /// A host that doesn't advertise `host.creds` is never sent the ops, by
    /// the methods or by the generic `send`: nothing is sealed. Sent anyway
    /// (an unchecked seal), the host refuses them `unsupported_version`.
    #[test]
    fn client_refuses_without_feature() {
        let world = World::new(&L);
        let now = || world.mono();
        let mac = Device::native(&world, "dev-mac", world.log(&L));
        let mut wire = world.tcp();
        let mut attached = mac.connect(&mut wire).unwrap();
        let none = Some(ConnectError::Request("host feature not available"));
        assert_eq!(attached.send_cred_requests(now()).err(), none);
        assert_eq!(
            attached
                .send_cred_answer(ASKED, CredAnswer::Denied, now())
                .err(),
            none
        );
        let statement = lock(&world, "dev-mac", 1);
        assert_eq!(attached.send_host_lock(&statement, now()).err(), none);
        assert_eq!(attached.send_unlock_begin(now()).err(), none);
        let message = CredsRequest::Requests { id: MINE.into() }.to_json();
        assert_eq!(attached.send(&message, now()).err(), none);
        let frame = attached.seal_unchecked(&message, now()).unwrap();
        assert_eq!(
            ask(&mut attached, &mut wire, &frame, now()),
            Err("unsupported_version".to_owned())
        );
    }

    /// The requests, an answer to one, a second answer (`ended`), a lock
    /// statement and the same one again, and the unlock begun.
    #[test]
    fn a_custodian_reads_answers_locks_and_begins() {
        let world = World::new(&L);
        let now = || world.mono();
        serve(&world);
        let phone = Device::native(&world, "dev-phone", world.log(&L));
        let mut wire = world.tcp();
        let mut attached = phone.connect(&mut wire).unwrap();

        let (id, frame) = attached.send_cred_requests(now()).unwrap();
        let data = ask(&mut attached, &mut wire, &frame, now()).unwrap();
        let read = CredRequestsResult::from_data(&data).unwrap();
        assert_eq!(read.re, id);
        assert_eq!(
            read.requests,
            vec![asked(ASKED, WALL - 2_000), asked(OTHER, WALL - 1_000)]
        );

        for (answer, outcome) in [
            (CredAnswer::Session, CredAnswerOutcome::Recorded),
            (CredAnswer::Denied, CredAnswerOutcome::Ended),
        ] {
            let (id, frame) = attached.send_cred_answer(ASKED, answer, now()).unwrap();
            let data = ask(&mut attached, &mut wire, &frame, now()).unwrap();
            let read = CredAnswerResult::from_data(&data).unwrap();
            assert_eq!(
                (read.re.as_str(), read.request_id.as_str(), read.outcome),
                (id.as_str(), ASKED, outcome)
            );
        }
        assert_eq!(
            world.core.lock().unwrap().creds.as_ref().unwrap().answered,
            vec![(ASKED.to_owned(), CredAnswer::Session)]
        );

        for (counter, newest) in [(4, 4), (3, 4)] {
            let statement = lock(&world, "dev-phone", counter);
            let (id, frame) = attached.send_host_lock(&statement, now()).unwrap();
            let data = ask(&mut attached, &mut wire, &frame, now()).unwrap();
            let read = HostLockResult::from_data(&data).unwrap();
            assert_eq!((read.re, read.counter), (id, newest));
        }
        // Another host's signature: refused by the host.
        let mut forged = lock(&world, "dev-phone", 5);
        forged.signature = lock(&world, "dev-mac", 5).signature;
        let (_, frame) = attached.send_host_lock(&forged, now()).unwrap();
        assert_eq!(
            ask(&mut attached, &mut wire, &frame, now()),
            Err("invalid_request".to_owned())
        );

        // Unlocked: nothing to begin. Locked: the host's open unlock.
        let (_, frame) = attached.send_unlock_begin(now()).unwrap();
        assert_eq!(
            ask(&mut attached, &mut wire, &frame, now()),
            Err("stale_target".to_owned())
        );
        world.core.lock().unwrap().creds.as_mut().unwrap().unlock =
            Some((OTHER.into(), unlock_asked("for-epoch-2")));
        let (id, frame) = attached.send_unlock_begin(now()).unwrap();
        let data = ask(&mut attached, &mut wire, &frame, now()).unwrap();
        let read = UnlockPending::from_data(&data).unwrap();
        assert_eq!(
            (read.re.as_str(), read.unlock_id.as_str()),
            (id.as_str(), OTHER)
        );
    }

    /// An `unlock_begin`'s request must be of the host the channel is to: no
    /// hint names it, and a host that hands out another host's would have
    /// that one's key released on its own channel.
    #[test]
    fn a_request_of_another_host_is_refused() {
        for (request, why) in [
            (
                unlock_asked("other-host").request,
                "an unlock_pending of another host",
            ),
            (
                b"no statement".to_vec(),
                "an unlock_pending whose request doesn't read",
            ),
        ] {
            let world = World::new(&L);
            let now = || world.mono();
            serve(&world);
            let unlock = StandInUnlock {
                request,
                ..unlock_asked("for-epoch-2")
            };
            world.core.lock().unwrap().creds.as_mut().unwrap().unlock =
                Some((OTHER.into(), unlock));
            let mac = Device::native(&world, "dev-mac", world.log(&L));
            let mut wire = world.tcp();
            let mut attached = mac.connect(&mut wire).unwrap();
            let (_, frame) = attached.send_unlock_begin(now()).unwrap();
            wire.send(&frame);
            let reply = wire.recv().expect("a reply");
            assert_eq!(
                attached.on_frame(&reply, now()).err(),
                Some(ConnectError::Malformed(why))
            );
        }
    }

    /// The host's lock state: in the welcome, then in a `cred_changed` that
    /// comes before the answer the client waits for, which stays awaited. One
    /// that isn't a `cred` state is a malformed host message.
    #[test]
    fn the_hosts_lock_state_is_welcomed_and_changes() {
        const LATER: u64 = WALL + 1_000;
        fn changed(d: &mut Value) {
            let cred = CredState {
                since: LATER,
                cause: CredCause::Command,
                ..locked()
            };
            *d = CredChanged::new(cred).unwrap().to_json()["data"].clone();
        }
        fn locked() -> CredState {
            CredState {
                state: LockState::Locked,
                since: WALL,
                cause: CredCause::Start,
                by: None,
                lock: 0,
                defaults: vec![],
                tools: None,
            }
        }
        let world = World::new(&L);
        let now = || world.mono();
        serve(&world);
        {
            let mut core = world.core.lock().unwrap();
            core.welcome_override = Some(|w| {
                w.features.push(CREDS_FEATURE.into());
                w.cred = Some(locked());
            });
            core.creds_answer_override = Some(changed);
        }
        let mac = Device::native(&world, "dev-mac", world.log(&L));
        let mut wire = world.tcp();
        let mut attached = mac.connect(&mut wire).unwrap();
        assert_eq!(attached.welcome().cred, Some(locked()));
        let state = |events: &[Event]| {
            events.iter().find_map(|e| match e {
                Event::CredChanged(cred) => Some(cred.clone()),
                _ => None,
            })
        };
        let (id, frame) = attached.send_cred_requests(now()).unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            state(e).is_some()
        });
        let cred = state(&events).unwrap();
        assert_eq!((cred.since, cred.cause), (LATER, CredCause::Command));
        // The request still waits for its answer.
        let again = CredsRequest::Requests { id }.to_json();
        assert_eq!(
            attached.send(&again, now()).err(),
            Some(ConnectError::Request("duplicate host.creds request id"))
        );

        world.core.lock().unwrap().creds_answer_override = Some(|d| {
            changed(d);
            d["cred"]["state"] = json!("unlocked");
        });
        let (_, frame) = attached.send_cred_requests(now()).unwrap();
        wire.send(&frame);
        let reply = wire.recv().expect("a reply");
        assert!(matches!(
            attached.on_frame(&reply, now()).err(),
            Some(ConnectError::Malformed(_))
        ));
    }

    /// Only a custodian at the host's head, as for `unlock_get`: a service
    /// is refused by the channel's check.
    #[test]
    fn only_a_custodian_is_answered() {
        let world = World::new(&L);
        let now = || world.mono();
        serve(&world);
        let bot = Device::service(&world, "svc-discord", world.log(&L));
        let mut wire = world.tcp();
        let mut attached = bot.connect(&mut wire).unwrap();
        let (_, frame) = attached.send_cred_requests(now()).unwrap();
        assert_eq!(
            ask(&mut attached, &mut wire, &frame, now()),
            Err("forbidden".to_owned())
        );
        let (_, frame) = attached.send_unlock_begin(now()).unwrap();
        assert_eq!(
            ask(&mut attached, &mut wire, &frame, now()),
            Err("forbidden".to_owned())
        );
    }

    /// The generic `send` is checked like the methods: a hand-built request
    /// goes and its answer is taken; its id is busy until then; a message
    /// the host would refuse is never sealed. At most 64 wait at once.
    #[test]
    fn hand_built_requests_are_read_as_the_host_reads_them() {
        let world = World::new(&L);
        let now = || world.mono();
        serve(&world);
        let mac = Device::native(&world, "dev-mac", world.log(&L));
        let mut wire = world.tcp();
        let mut attached = mac.connect(&mut wire).unwrap();
        let message = CredsRequest::Requests { id: MINE.into() }.to_json();
        let mut bad = message.clone();
        bad["data"]["group_id"] = json!(ASKED);
        assert_eq!(
            attached.send(&bad, now()).err(),
            Some(ConnectError::Request("not a cred_requests message"))
        );
        let frame = attached.send(&message, now()).unwrap();
        assert_eq!(
            attached.send(&message, now()).err(),
            Some(ConnectError::Request("duplicate host.creds request id"))
        );
        let data = ask(&mut attached, &mut wire, &frame, now()).unwrap();
        assert_eq!(data["re"], MINE);
        let mut frames = Vec::new();
        for _ in 0..64 {
            frames.push(attached.send_cred_requests(now()).unwrap().1);
        }
        assert_eq!(
            attached.send_cred_requests(now()).err(),
            Some(ConnectError::Request("too many host.creds requests"))
        );
        ask(&mut attached, &mut wire, &frames[0], now()).unwrap();
        assert!(attached.send_cred_requests(now()).is_ok());
    }

    /// An answer to nothing the client asked (another request, another
    /// access request, another op's answer) is a malformed host message.
    #[test]
    fn an_answer_that_answers_nothing_asked_is_refused() {
        type Rewrite = fn(&mut Value);
        let another: Rewrite = |d| d["re"] = json!(MINE);
        let cases: [(&str, Rewrite, &str, &str); 7] = [
            ("cred_requests", another, "another request", "host.creds"),
            ("cred_answer", another, "another request", "host.creds"),
            (
                "cred_answer",
                |d| d["request_id"] = json!(OTHER),
                "another access request",
                "host.creds",
            ),
            ("host_lock", another, "another request", "host.creds"),
            (
                "host_lock",
                |d| {
                    *d = json!({"v": 1, "op": "cred_requests_result", "id": d["id"], "re": d["re"],
                        "requests": []})
                },
                "another op",
                "host.creds",
            ),
            ("unlock_begin", another, "another request", "unlock"),
            (
                "unlock_begin",
                |d| {
                    *d = json!({"v": 1, "op": "host_lock_result", "id": d["id"], "re": d["re"],
                        "counter": 1})
                },
                "another op",
                "host.creds",
            ),
        ];
        for (op, rewrite, why, family) in cases {
            let world = World::new(&L);
            let now = || world.mono();
            serve(&world);
            {
                let mut core = world.core.lock().unwrap();
                core.creds_answer_override = Some(rewrite);
                core.creds.as_mut().unwrap().unlock =
                    Some((OTHER.into(), unlock_asked("for-epoch-2")));
            }
            let mac = Device::native(&world, "dev-mac", world.log(&L));
            let mut wire = world.tcp();
            let mut attached = mac.connect(&mut wire).unwrap();
            let statement = lock(&world, "dev-mac", 1);
            let (_, frame) = match op {
                "cred_requests" => attached.send_cred_requests(now()),
                "cred_answer" => attached.send_cred_answer(ASKED, CredAnswer::Host, now()),
                "host_lock" => attached.send_host_lock(&statement, now()),
                _ => attached.send_unlock_begin(now()),
            }
            .unwrap();
            wire.send(&frame);
            let reply = wire.recv().expect("a reply");
            let expected = match family {
                "unlock" => "unbound unlock answer",
                _ => "unbound host.creds answer",
            };
            assert_eq!(
                attached.on_frame(&reply, now()).err(),
                Some(ConnectError::Malformed(expected)),
                "{op}: {why}"
            );
        }
    }
}

mod key_ops {
    use super::*;
    use atem_client::account_key::{KGrantWire, KeyMode, KeyNeed, KeySigned, SignedStatement};
    use atem_client::account_key::{key_grant_request, key_state_request, sign_key_statement};
    use atem_client::session::keys::{
        ItemOutcome, KEYS_FEATURE, KeyInfo, KeyPutResult, key_get, key_put,
    };
    use support::host::StandInKeys;
    use support::keys::{HOST, KID1, KID2, KeysChain, host_device_secret, k_of};

    const MINE: &str = "aaaaaaaa-0000-4000-8000-0000000000fb";

    /// The host serves `host.keys` at the keys chain's head 11 (`KID2`
    /// current, dev-phone demoted), its cred agent holding no key yet.
    fn serve_keys(world: &World, chain: &KeysChain) {
        let mut core = world.core.lock().unwrap();
        core.welcome_override = Some(|w| w.features.push(KEYS_FEATURE.into()));
        core.keys_listed = true;
        core.log = chain.at(11).clone();
        core.key_agent = Some(StandInKeys::new(ACCOUNT, host_device_secret()));
    }

    fn info_of(events: &[Event]) -> Option<KeyInfo> {
        events.iter().find_map(|e| match e {
            Event::Family(f) => f
                .data
                .as_ref()
                .filter(|d| d["op"] == "key_info")
                .map(|d| KeyInfo::from_data(d).expect("a key_info")),
            _ => None,
        })
    }

    fn result_of(events: &[Event]) -> Option<KeyPutResult> {
        events.iter().find_map(|e| match e {
            Event::Family(f) => f
                .data
                .as_ref()
                .filter(|d| d["op"] == "key_put_result")
                .map(|d| KeyPutResult::from_data(d).expect("a key_put_result")),
            _ => None,
        })
    }

    fn signed_state(chain: &KeysChain, mode: KeyMode, kid: &str) -> SignedStatement {
        let request = key_state_request(chain.at(11), "dev-mac", mode, kid).unwrap();
        match sign_key_statement(&chain.book.provider, &KeyId::new("dev-mac/auth"), &request)
            .unwrap()
        {
            KeySigned::State(s) => s,
            _ => unreachable!(),
        }
    }

    fn signed_grant(chain: &KeysChain, info: &KeyInfo, kid: &str) -> KGrantWire {
        let request = key_grant_request(
            chain.at(11),
            "dev-mac",
            &info.host(ACCOUNT),
            kid,
            &k_of(kid),
        )
        .unwrap();
        match sign_key_statement(&chain.book.provider, &KeyId::new("dev-mac/auth"), &request)
            .unwrap()
        {
            KeySigned::Grant(g) => g,
            _ => unreachable!(),
        }
    }

    /// A host that doesn't advertise `host.keys` is never sent the ops, by
    /// the methods or by the generic `send`: nothing is sealed. Sent anyway
    /// (an unchecked seal), the host refuses them `unsupported_version`.
    #[test]
    fn client_refuses_without_feature() {
        let world = World::new(&L);
        let now = || world.mono();
        let mac = Device::native(&world, "dev-mac", world.log(&L));
        let mut wire = world.tcp();
        let mut attached = mac.connect(&mut wire).unwrap();
        let none = Some(ConnectError::Request("host feature not available"));
        assert_eq!(attached.send_key_get(now()).err(), none);
        let state = SignedStatement {
            statement: vec![1; 10],
            signature: vec![2; 64],
        };
        assert_eq!(attached.send_key_put(Some(&state), &[], now()).err(), none);
        assert_eq!(attached.send(&key_get(MINE), now()).err(), none);
        assert_eq!(
            attached
                .send(&key_put(MINE, Some(&state), &[]), now())
                .err(),
            none
        );
        let frame = attached.seal_unchecked(&key_get(MINE), now()).unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            error_code(e).is_some()
        });
        assert_eq!(error_code(&events).as_deref(), Some("unsupported_version"));
    }

    /// A custodian asks what the host holds and needs, puts a state and a
    /// grant for the current kid, and the host's needs are met; a resend
    /// after a lost result is judged again: `duplicate`.
    #[test]
    fn a_custodian_gets_and_puts() {
        let chain = KeysChain::build();
        let world = World::new(&L);
        let now = || world.mono();
        serve_keys(&world, &chain);
        let mac = Device::native(&world, "dev-mac", chain.at(11).clone());
        let mut wire = world.tcp();
        let mut attached = mac.connect(&mut wire).unwrap();
        let (id, frame) = attached.send_key_get(now()).unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            info_of(e).is_some()
        });
        let info = info_of(&events).unwrap();
        assert_eq!(info.re, id);
        assert_eq!(info.device_id, HOST);
        assert_eq!(info.current_kid.as_deref(), Some(KID2));
        assert_eq!(info.lacking.as_deref(), Some(KID2));
        assert_eq!(info.need, Some(KeyNeed::Grant));
        assert_eq!(info.head, chain.at(11).head());

        let state = signed_state(&chain, KeyMode::Enabling, KID2);
        let grants = [
            signed_grant(&chain, &info, KID2),
            signed_grant(&chain, &info, KID1),
        ];
        let (id, frame) = attached.send_key_put(Some(&state), &grants, now()).unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            result_of(e).is_some()
        });
        let result = result_of(&events).unwrap();
        assert_eq!(result.re, id);
        assert_eq!(result.state.unwrap().outcome, ItemOutcome::Applied);
        let outcomes: Vec<_> = result.grants.iter().map(|g| g.outcome).collect();
        assert_eq!(outcomes, [ItemOutcome::Applied, ItemOutcome::Applied]);

        let (_, frame) = attached.send_key_get(now()).unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            info_of(e).is_some()
        });
        let info = info_of(&events).unwrap();
        assert_eq!(info.held, [KID2, KID1]);
        assert_eq!(info.lacking, None);
        assert_eq!(info.need, None);
        assert_eq!(info.state.unwrap().mode, KeyMode::Enabling);

        // The same items again (a lost result): duplicates.
        let (_, frame) = attached.send_key_put(Some(&state), &grants, now()).unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            result_of(e).is_some()
        });
        let result = result_of(&events).unwrap();
        assert_eq!(result.state.unwrap().outcome, ItemOutcome::Duplicate);
        assert!(
            result
                .grants
                .iter()
                .all(|g| g.outcome == ItemOutcome::Duplicate)
        );
        // The current kid's `on` with one signature bit flipped: refused
        // `bad_signature`, with its code.
        let on = signed_state(&chain, KeyMode::On, KID2);
        let mut flipped = on.clone();
        flipped.signature[5] ^= 1;
        let (_, frame) = attached.send_key_put(Some(&flipped), &[], now()).unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            result_of(e).is_some()
        });
        let item = result_of(&events).unwrap().state.unwrap();
        assert_eq!(item.outcome, ItemOutcome::Refused);
        assert_eq!(item.code.map(|c| c.as_str()), Some("bad_signature"));
    }

    /// Only a custodian at the host's head: a service is refused by the
    /// channel's check, a demoted native by the host's; a cred agent that
    /// isn't there is `busy`.
    #[test]
    fn only_a_custodian_is_answered() {
        let chain = KeysChain::build();
        let world = World::new(&L);
        let now = || world.mono();
        serve_keys(&world, &chain);
        let bot = Device::service(&world, "svc-discord", chain.at(11).clone());
        let mut wire = world.tcp();
        let mut attached = bot.connect(&mut wire).unwrap();
        let (_, frame) = attached.send_key_get(now()).unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            error_code(e).is_some()
        });
        assert_eq!(error_code(&events).as_deref(), Some("forbidden"));
        let phone = Device::native(&world, "dev-phone", chain.at(11).clone());
        let mut wire = world.tcp();
        let mut attached = phone.connect(&mut wire).unwrap();
        let (_, frame) = attached.send_key_get(now()).unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            error_code(e).is_some()
        });
        assert_eq!(error_code(&events).as_deref(), Some("forbidden"));
        world.core.lock().unwrap().key_agent = None;
        let mac = Device::native(&world, "dev-mac", chain.at(11).clone());
        let mut wire = world.tcp();
        let mut attached = mac.connect(&mut wire).unwrap();
        let (_, frame) = attached.send_key_get(now()).unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            error_code(e).is_some()
        });
        assert_eq!(error_code(&events).as_deref(), Some("busy"));
    }

    /// A `key_info` that names another device than the welcome's is a
    /// malformed host message: a grant is never sealed to it.
    #[test]
    fn a_key_info_of_another_device_is_refused() {
        let chain = KeysChain::build();
        let world = World::new(&L);
        let now = || world.mono();
        serve_keys(&world, &chain);
        world.core.lock().unwrap().key_info_override = Some(|i| i.device_id = "host-b".into());
        let mac = Device::native(&world, "dev-mac", chain.at(11).clone());
        let mut wire = world.tcp();
        let mut attached = mac.connect(&mut wire).unwrap();
        let (_, frame) = attached.send_key_get(now()).unwrap();
        wire.send(&frame);
        let reply = wire.recv().unwrap();
        assert_eq!(
            attached.on_frame(&reply, now()).err(),
            Some(ConnectError::Malformed("a key_info of another device"))
        );
    }

    /// The generic `send` is checked like the methods: a hand-built request
    /// goes and its answer is taken; its id is busy until then; a message
    /// the host would refuse is never sealed.
    #[test]
    fn hand_built_requests_are_read_as_the_host_reads_them() {
        let chain = KeysChain::build();
        let world = World::new(&L);
        let now = || world.mono();
        serve_keys(&world, &chain);
        let mac = Device::native(&world, "dev-mac", chain.at(11).clone());
        let mut wire = world.tcp();
        let mut attached = mac.connect(&mut wire).unwrap();
        let frame = attached.send(&key_get(MINE), now()).unwrap();
        assert_eq!(
            attached.send(&key_get(MINE), now()).err(),
            Some(ConnectError::Request("duplicate key request id"))
        );
        assert_eq!(
            attached
                .send(
                    &key_put("aaaaaaaa-0000-4000-8000-0000000000fc", None, &[]),
                    now()
                )
                .err(),
            Some(ConnectError::Request("no item"))
        );
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            info_of(e).is_some()
        });
        assert_eq!(info_of(&events).unwrap().re, MINE);
        // Answered: the id is free again.
        assert!(attached.send(&key_get(MINE), now()).is_ok());
    }
}

/// `work_interrupt` (designs/messages-and-tasks.md §4.2) on the client: a
/// request of `host.work`, sent only to a host that advertised it, read as
/// the host reads it, and tracked until the host answers.
mod work_interrupt_op {
    use super::*;
    use atem_client::session::host_work::{INTERRUPT_ROLLBACK_FEATURE, WORK_FEATURE};

    const MINE: &str = "aaaaaaaa-0000-4000-8000-0000000000e1";
    const TASK: &str = "aaaaaaaa-0000-4000-8000-0000000000e2";
    const ROLLBACK: &str = "aaaaaaaa-0000-4000-8000-0000000000f1";

    /// The message an app builds, for the host `attached` is on.
    fn message(attached: &Attached, id: &str) -> Value {
        let w = attached.welcome();
        json!({"type": "session", "data": {
            "v": 1, "id": id, "op": "work_interrupt", "task_id": TASK,
            "host": {
                "account_id": w.account_id,
                "atem_device_id": w.atem_device_id,
                "host_trust_gen": w.host_trust_gen,
            },
        }})
    }

    fn with_rollback(attached: &Attached, id: &str, rollback: &str) -> Value {
        let mut m = message(attached, id);
        m["data"]["rollback"] = json!({"task_id": rollback});
        m
    }

    /// A host that doesn't advertise `host.work` is never sent it: the
    /// request fails before anything is sealed, so the channel carries on
    /// (its next record is the next in sequence).
    #[test]
    fn client_refuses_without_feature() {
        let world = World::new(&L);
        let log = world.log(&L);
        let now = || world.mono();
        let phone = Device::native(&world, "dev-phone", log);
        let mut wire = world.tcp();
        let mut attached = phone.connect(&mut wire).unwrap();
        assert!(
            !attached
                .welcome()
                .features
                .iter()
                .any(|f| f == WORK_FEATURE)
        );
        let sent = message(&attached, MINE);
        assert_eq!(
            attached.send(&sent, now()).err(),
            Some(ConnectError::Request("host feature not available"))
        );
        assert_eq!(list(&mut attached, &mut wire, now()), vec![SES_A, SES_B]);

        // With the feature the same message goes (the host's own reading of
        // it first), once while it waits for its answer.
        world.core.lock().unwrap().welcome_override =
            Some(|w| w.features.push(WORK_FEATURE.into()));
        let mut wire = world.tcp();
        let mut attached = phone.connect(&mut wire).unwrap();
        let interrupt = message(&attached, MINE);
        attached.send(&interrupt, now()).unwrap();
        assert_eq!(
            attached.send(&interrupt, now()).err(),
            Some(ConnectError::Request("duplicate host work message id"))
        );
        // Refused for what they are: another host's, or not what the host
        // would read.
        let mut stale = message(&attached, "aaaaaaaa-0000-4000-8000-0000000000e4");
        stale["data"]["host"]["host_trust_gen"] = json!(99);
        assert_eq!(
            attached.send(&stale, now()).err(),
            Some(ConnectError::Request("stale host target"))
        );
        let mut extra = message(&attached, "aaaaaaaa-0000-4000-8000-0000000000e6");
        extra["data"]["detail"] = json!("x");
        assert_eq!(
            attached.send(&extra, now()).err(),
            Some(ConnectError::Request("invalid_request"))
        );
    }

    /// `work_interrupt` with `rollback`: sent only to a host whose welcome
    /// lists `host.interrupt_rollback` beside `host.work`; refused before
    /// anything is sealed otherwise, while the same interrupt without
    /// `rollback` goes. A `rollback` naming the interrupted task itself is
    /// no request the host reads.
    #[test]
    fn a_rollback_goes_only_to_a_host_listing_it() {
        let world = World::new(&L);
        let log = world.log(&L);
        let now = || world.mono();
        let phone = Device::native(&world, "dev-phone", log);
        world.core.lock().unwrap().welcome_override =
            Some(|w| w.features.push(WORK_FEATURE.into()));
        let mut wire = world.tcp();
        let mut attached = phone.connect(&mut wire).unwrap();
        let asked = with_rollback(&attached, MINE, ROLLBACK);
        assert_eq!(
            attached.send(&asked, now()).err(),
            Some(ConnectError::Request("host feature not available"))
        );
        attached.send(&message(&attached, MINE), now()).unwrap();

        world.core.lock().unwrap().welcome_override = Some(|w| {
            w.features
                .extend([WORK_FEATURE, INTERRUPT_ROLLBACK_FEATURE].map(String::from))
        });
        let mut wire = world.tcp();
        let mut attached = phone.connect(&mut wire).unwrap();
        let itself = with_rollback(&attached, "aaaaaaaa-0000-4000-8000-0000000000f2", TASK);
        assert_eq!(
            attached.send(&itself, now()).err(),
            Some(ConnectError::Request("invalid_request"))
        );
        let asked = with_rollback(&attached, MINE, ROLLBACK);
        attached.send(&asked, now()).unwrap();
        assert_eq!(
            attached.send(&asked, now()).err(),
            Some(ConnectError::Request("duplicate host work message id"))
        );
    }
}

/// Agent workspaces (feature `host.workspaces`, designs/agent-workspaces.md
/// §4) on the client: `host_launch` (with its required `workspace`, in each
/// of its three forms), `workspace_list` and `workspace_browse` under the
/// `launch` op, `workspace_delete` under `view`; each sent only to a host
/// that lists the feature, read as the host reads it, tracked until the
/// host answers, and its result taken only when it reads and answers. The
/// host here is a stand-in (two roots, two workspaces); what a caller may
/// list, browse, launch into or delete is the runtime's.
mod workspace_ops {
    use super::*;
    use atem_client::session::workspace::{BrowseEntry, WORKSPACES_FEATURE, WorkspaceInfo};

    const WS_A: &str = "ws-aaaaaaaaaaaa";
    const WS_B: &str = "ws-bbbbbbbbbbbb";
    const REQUEST: &str = "aaaaaaaa-0000-4000-8000-0000000000e0";

    /// The message an app builds, for the host `attached` is on: `op` with
    /// `fields` beside its `v`, `id`, `op` and `host`.
    fn message(attached: &Attached, id: &str, op: &str, fields: Value) -> Value {
        let w = attached.welcome();
        let mut data = json!({
            "v": 1, "id": id, "op": op,
            "host": {
                "account_id": w.account_id,
                "atem_device_id": w.atem_device_id,
                "host_trust_gen": w.host_trust_gen,
            },
        });
        for (k, v) in fields.as_object().unwrap() {
            data[k] = v.clone();
        }
        json!({"type": "session", "data": data})
    }

    fn launch(attached: &Attached, id: &str, workspace: Value) -> Value {
        message(
            attached,
            id,
            "host_launch",
            json!({"request_id": REQUEST, "profile_id": "backend", "profile_revision": 1,
                "expires_at": WALL + 600_000, "workspace": workspace}),
        )
    }

    fn advertise(world: &World) {
        world.core.lock().unwrap().welcome_override =
            Some(|w| w.features.push(WORKSPACES_FEATURE.into()));
    }

    /// The `host_work_result` body of `kind` a family event carries, if any.
    fn result_of(events: &[Event], kind: &str) -> Option<Value> {
        events.iter().find_map(|e| match e {
            Event::Family(f) => f
                .data
                .as_ref()
                .filter(|d| d["op"] == "host_work_result" && d["result"]["kind"] == kind)
                .map(|d| d["result"].clone()),
            _ => None,
        })
    }

    /// Sends `message` and waits for its result of `kind` (or an error).
    fn ask(
        attached: &mut Attached,
        wire: &mut Wire,
        message: &Value,
        now: u64,
        kind: &str,
    ) -> Result<Value, String> {
        let frame = attached.send(message, now).unwrap();
        let events = exchange(attached, wire, &frame, now, |e| {
            result_of(e, kind).is_some() || error_code(e).is_some()
        });
        result_of(&events, kind).ok_or_else(|| error_code(&events).unwrap())
    }

    /// Agent sign-in and models (designs/agent-auth.md §3, §5): a launch
    /// with `auth` or `model` and the three new ops go only to a host listing
    /// `host.agent_options` (a launch also `host.workspaces`), a model switch
    /// only to one listing `session.model`, and only with a model name.
    #[test]
    fn agent_options_and_model_switches_need_their_features() {
        use atem_client::session::host_work::AGENT_OPTIONS_FEATURE;
        use atem_client::session::revision::SESSION_MODEL;
        let id = "aaaaaaaa-0000-4000-8000-0000000000e9";
        let asks = |attached: &Attached| {
            let mut with_auth = launch(attached, id, json!({"id": WS_A}));
            with_auth["data"]["auth"] = json!("oauth");
            let mut with_model = launch(attached, id, json!({"id": WS_A}));
            with_model["data"]["model"] = json!("opus[1m]");
            vec![
                with_auth,
                with_model,
                message(attached, id, "host_agent_options", json!({})),
                message(
                    attached,
                    id,
                    "host_launch_report",
                    json!({"request_id": REQUEST}),
                ),
                message(
                    attached,
                    id,
                    "host_launch_sign_in",
                    json!({"request_id": REQUEST, "action": "start", "kind": "claudeai"}),
                ),
            ]
        };

        // `host.workspaces` alone, and no `session.model`.
        let world = World::new(&L);
        world.core.lock().unwrap().welcome_override = Some(|w| {
            w.features.push(WORKSPACES_FEATURE.into());
            w.features.retain(|f| f != SESSION_MODEL);
        });
        let now = || world.mono();
        let phone = Device::native(&world, "dev-phone", world.log(&L));
        let mut wire = world.tcp();
        let mut attached = phone.connect(&mut wire).unwrap();
        for sent in asks(&attached) {
            assert_eq!(
                attached.send(&sent, now()).err(),
                Some(ConnectError::Request("host feature not available")),
                "{sent}"
            );
        }
        assert_eq!(list(&mut attached, &mut wire, now()), vec![SES_A, SES_B]);
        let request = "bbbbbbbb-0000-4000-8000-0000000000e9";
        assert_eq!(
            attached.submit_model(SES_A, request, "opus", now()).err(),
            Some(ConnectError::Request("host feature not available"))
        );
        let switch = json!({"type": "session", "data": {"v": 1, "op": "submit", "id": id,
            "binding": attached.binding(SES_A, now()).unwrap(), "request_id": request,
            "kind": "model", "payload": {"model": "opus"}}});
        assert_eq!(
            attached.send(&switch, now()).err(),
            Some(ConnectError::Request("host feature not available"))
        );
        assert!(
            attached
                .send(&launch(&attached, id, json!({"id": WS_A})), now())
                .is_ok()
        );

        // Both hosting features, and `session.model`.
        let world = World::new(&L);
        world.core.lock().unwrap().welcome_override = Some(|w| {
            w.features.push(WORKSPACES_FEATURE.into());
            w.features.push(AGENT_OPTIONS_FEATURE.into());
        });
        let now = || world.mono();
        let phone = Device::native(&world, "dev-phone", world.log(&L));
        let mut wire = world.tcp();
        let mut attached = phone.connect(&mut wire).unwrap();
        assert!(
            attached
                .welcome()
                .features
                .iter()
                .any(|f| f == SESSION_MODEL)
        );
        // Listed first: what follows is sealed but never sent.
        assert_eq!(list(&mut attached, &mut wire, now()), vec![SES_A, SES_B]);
        for (i, mut sent) in asks(&attached).into_iter().enumerate() {
            sent["data"]["id"] = json!(format!("aaaaaaaa-0000-4000-8000-0000000001{i:02}"));
            assert!(attached.send(&sent, now()).is_ok(), "{sent}");
        }
        for bad in ["", "opus 4", "opus!"] {
            assert_eq!(
                attached.submit_model(SES_A, request, bad, now()).err(),
                Some(ConnectError::Request("invalid model name")),
                "{bad}"
            );
        }
        assert!(attached.submit_model(SES_A, request, "opus", now()).is_ok());
    }

    /// A host that doesn't list `host.workspaces` is never sent any of the
    /// four requests (a launch included): each fails before anything is
    /// sealed, so the channel carries on.
    #[test]
    fn client_refuses_without_feature() {
        let world = World::new(&L);
        let log = world.log(&L);
        let now = || world.mono();
        let phone = Device::native(&world, "dev-phone", log);
        let mut wire = world.tcp();
        let mut attached = phone.connect(&mut wire).unwrap();
        assert!(
            !attached
                .welcome()
                .features
                .iter()
                .any(|f| f == WORKSPACES_FEATURE)
        );
        let id = "aaaaaaaa-0000-4000-8000-0000000000e1";
        for sent in [
            launch(&attached, id, json!({"id": WS_A})),
            message(&attached, id, "workspace_list", json!({})),
            message(
                &attached,
                id,
                "workspace_browse",
                json!({"root": "~/Dev", "path": ""}),
            ),
            message(
                &attached,
                id,
                "workspace_delete",
                json!({"request_id": REQUEST, "workspace_id": WS_B}),
            ),
        ] {
            assert_eq!(
                attached.send(&sent, now()).err(),
                Some(ConnectError::Request("host feature not available")),
                "{sent}"
            );
        }
        assert_eq!(list(&mut attached, &mut wire, now()), vec![SES_A, SES_B]);
    }

    /// A native member holding `control` lists the workspaces (all, and
    /// one root's), browses a root, and launches into a workspace in each
    /// form; what the host wouldn't read is refused before sealing.
    #[test]
    fn a_native_with_control_lists_browses_and_launches() {
        let world = World::new(&L);
        advertise(&world);
        let log = world.log(&L);
        let now = || world.mono();
        let phone = Device::native(&world, "dev-phone", log);
        let mut wire = world.tcp();
        let mut attached = phone.connect(&mut wire).unwrap();

        let all = message(
            &attached,
            "aaaaaaaa-0000-4000-8000-0000000000e2",
            "workspace_list",
            json!({}),
        );
        let frame = attached.send(&all, now()).unwrap();
        assert_eq!(
            attached.send(&all, now()).err(),
            Some(ConnectError::Request("duplicate host work message id"))
        );
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            result_of(e, "workspaces").is_some()
        });
        let listed = result_of(&events, "workspaces").unwrap();
        assert_eq!(listed["roots"], json!(["~/Dev", "~/atem-workspaces"]));
        assert_eq!(listed["more"], false);
        assert_eq!(
            listed["repos"],
            json!([{"repo": "github.com/agora-build/atem", "refs": ["main", "release/*"]}])
        );
        let workspaces: Vec<WorkspaceInfo> =
            serde_json::from_value(listed["workspaces"].clone()).unwrap();
        assert_eq!(
            workspaces.iter().map(|w| w.id.as_str()).collect::<Vec<_>>(),
            [WS_A, WS_B]
        );
        assert_eq!(workspaces[0].sessions, [SES_A]);

        let one_root = message(
            &attached,
            "aaaaaaaa-0000-4000-8000-0000000000e3",
            "workspace_list",
            json!({"root": "~/atem-workspaces"}),
        );
        let listed = ask(&mut attached, &mut wire, &one_root, now(), "workspaces").unwrap();
        assert_eq!(listed["workspaces"].as_array().unwrap().len(), 1);
        assert_eq!(listed["workspaces"][0]["id"], WS_B);

        let browse = message(
            &attached,
            "aaaaaaaa-0000-4000-8000-0000000000e4",
            "workspace_browse",
            json!({"root": "~/Dev", "path": ""}),
        );
        let browsed = ask(&mut attached, &mut wire, &browse, now(), "browse").unwrap();
        let entries: Vec<BrowseEntry> = serde_json::from_value(browsed["entries"].clone()).unwrap();
        assert_eq!(
            entries.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
            ["atem", "notes"]
        );
        assert_eq!(entries[0].workspace_id.as_deref(), Some(WS_A));
        // A root the host doesn't have: its `forbidden`.
        let elsewhere = message(
            &attached,
            "aaaaaaaa-0000-4000-8000-0000000000e5",
            "workspace_browse",
            json!({"root": "/etc", "path": ""}),
        );
        assert_eq!(
            ask(&mut attached, &mut wire, &elsewhere, now(), "browse"),
            Err("forbidden".into())
        );

        // A launch into a recorded workspace, an existing directory, and
        // one to create (an empty directory, a worktree).
        for (n, workspace) in [
            json!({"id": WS_A}),
            json!({"root": "~/Dev", "path": "notes"}),
            json!({"create": {}}),
            json!({"create": {"repo": "github.com/agora-build/atem", "ref": {"branch": "main"},
                "branch": "fix/login"}}),
        ]
        .into_iter()
        .enumerate()
        {
            let sent = launch(
                &attached,
                &format!("aaaaaaaa-0000-4000-8000-0000000000f{n}"),
                workspace,
            );
            let started = ask(&mut attached, &mut wire, &sent, now(), "launch").unwrap();
            assert_eq!(started["launch"]["request_id"], REQUEST);
            assert_eq!(started["launch"]["state"], "starting");
        }

        // Refused before sealing.
        let id = "aaaaaaaa-0000-4000-8000-0000000000e6";
        let mut no_workspace = launch(&attached, id, json!({"id": WS_A}));
        no_workspace["data"]
            .as_object_mut()
            .unwrap()
            .remove("workspace");
        for (what, sent) in [
            ("a launch without a workspace", no_workspace),
            (
                "an id and a path",
                launch(
                    &attached,
                    id,
                    json!({"id": WS_A, "root": "~/Dev", "path": "a"}),
                ),
            ),
            (
                "a path out of its root",
                launch(&attached, id, json!({"root": "~/Dev", "path": "../etc"})),
            ),
            (
                "a commit",
                launch(
                    &attached,
                    id,
                    json!({"create": {"repo": "github.com/agora-build/atem",
                        "ref": {"commit": "0123456789abcdef"}}}),
                ),
            ),
            (
                "a clone url",
                launch(
                    &attached,
                    id,
                    json!({"create": {"url": "git@evil.example:x.git"}}),
                ),
            ),
            (
                "the root by another name",
                launch(&attached, id, json!({"root": "~/Dev", "path": "."})),
            ),
            (
                "a hidden directory",
                launch(&attached, id, json!({"root": "~", "path": ".ssh"})),
            ),
            (
                "a control character",
                launch(&attached, id, json!({"root": "~/Dev", "path": "a\nb"})),
            ),
            (
                "a name with a path",
                launch(
                    &attached,
                    id,
                    json!({"create": {"root": "~/Dev", "path": "a", "name": "a"}}),
                ),
            ),
            (
                "a browse out of its root",
                message(
                    &attached,
                    id,
                    "workspace_browse",
                    json!({"root": "~/Dev", "path": ".."}),
                ),
            ),
            (
                "a hidden directory to browse",
                message(
                    &attached,
                    id,
                    "workspace_browse",
                    json!({"root": "~/Dev", "path": "atem/.git"}),
                ),
            ),
            (
                "discard false",
                message(
                    &attached,
                    id,
                    "workspace_delete",
                    json!({"request_id": REQUEST, "workspace_id": WS_B, "discard": false}),
                ),
            ),
            (
                "a session id to delete",
                message(
                    &attached,
                    id,
                    "workspace_delete",
                    json!({"request_id": REQUEST, "workspace_id": SES_A}),
                ),
            ),
        ] {
            assert_eq!(
                attached.send(&sent, now()).err(),
                Some(ConnectError::Request("invalid_request")),
                "{what}"
            );
        }
        let mut stale = message(&attached, id, "workspace_list", json!({}));
        stale["data"]["host"]["host_trust_gen"] = json!(99);
        assert_eq!(
            attached.send(&stale, now()).err(),
            Some(ConnectError::Request("stale host target"))
        );
    }

    /// `workspace_delete` is in the `view` op: a service without `launch`
    /// (`svc-discord`: `interrupt`, `prompt`, `view`) deletes a workspace
    /// Atem created, but can't list, browse or launch (`forbidden`, the one
    /// authority check); granted `launch`, it lists.
    #[test]
    fn delete_needs_only_view() {
        let world = World::new(&L);
        advertise(&world);
        let log = world.log(&L);
        let now = || world.mono();
        let bot = Device::service(&world, "svc-discord", log.clone());
        let mut wire = world.tcp();
        let mut attached = bot.connect(&mut wire).unwrap();
        let delete = message(
            &attached,
            "aaaaaaaa-0000-4000-8000-0000000000e7",
            "workspace_delete",
            json!({"request_id": REQUEST, "workspace_id": WS_B, "discard": true}),
        );
        let deleted = ask(
            &mut attached,
            &mut wire,
            &delete,
            now(),
            "workspace_deleted",
        )
        .unwrap();
        assert_eq!(
            deleted,
            json!({"kind": "workspace_deleted", "request_id": REQUEST, "workspace_id": WS_B})
        );
        // The owner's own directory: the host's `forbidden`.
        let owners = message(
            &attached,
            "aaaaaaaa-0000-4000-8000-0000000000e8",
            "workspace_delete",
            json!({"request_id": REQUEST, "workspace_id": WS_A}),
        );
        assert_eq!(
            ask(
                &mut attached,
                &mut wire,
                &owners,
                now(),
                "workspace_deleted"
            ),
            Err("forbidden".into())
        );
        for (n, sent) in [
            message(
                &attached,
                "aaaaaaaa-0000-4000-8000-0000000000e9",
                "workspace_list",
                json!({}),
            ),
            message(
                &attached,
                "aaaaaaaa-0000-4000-8000-0000000000ea",
                "workspace_browse",
                json!({"root": "~/Dev", "path": ""}),
            ),
            launch(
                &attached,
                "aaaaaaaa-0000-4000-8000-0000000000eb",
                json!({"create": {}}),
            ),
        ]
        .iter()
        .enumerate()
        {
            assert_eq!(
                ask(&mut attached, &mut wire, sent, now(), "-"),
                Err("forbidden".into()),
                "{n}"
            );
        }

        let world = World::new(&L);
        advertise(&world);
        world.core.lock().unwrap().authority_override = Some(|a| {
            a.scope
                .as_mut()
                .expect("a service's scope")
                .ops
                .insert(atem_client::principal::Op::Launch);
        });
        let bot = Device::service(&world, "svc-discord", world.log(&L));
        let mut wire = world.tcp();
        let mut attached = bot.connect(&mut wire).unwrap();
        let all = message(
            &attached,
            "aaaaaaaa-0000-4000-8000-0000000000ec",
            "workspace_list",
            json!({}),
        );
        assert!(ask(&mut attached, &mut wire, &all, world.mono(), "workspaces").is_ok());
    }

    /// A result that answers nothing asked (a list asked for one root naming
    /// a workspace under another, a browse of another directory, a deletion
    /// of another workspace, another launch) is refused as any unbound
    /// result; one the reader refuses (out of order, `null`, a field it
    /// doesn't have) is no result.
    #[test]
    fn a_result_that_answers_nothing_is_refused() {
        let (unbound, invalid) = ("unbound host work result", "invalid host work result");
        let list_root = |a: &Attached| {
            message(
                a,
                "aaaaaaaa-0000-4000-8000-0000000000d1",
                "workspace_list",
                json!({"root": "~/atem-workspaces"}),
            )
        };
        let list_all = |a: &Attached| {
            message(
                a,
                "aaaaaaaa-0000-4000-8000-0000000000d1",
                "workspace_list",
                json!({}),
            )
        };
        let browse = |a: &Attached| {
            message(
                a,
                "aaaaaaaa-0000-4000-8000-0000000000d1",
                "workspace_browse",
                json!({"root": "~/Dev", "path": ""}),
            )
        };
        let delete = |a: &Attached| {
            message(
                a,
                "aaaaaaaa-0000-4000-8000-0000000000d1",
                "workspace_delete",
                json!({"request_id": REQUEST, "workspace_id": WS_B}),
            )
        };
        let launching = |a: &Attached| {
            launch(
                a,
                "aaaaaaaa-0000-4000-8000-0000000000d1",
                json!({"id": WS_A}),
            )
        };
        type Build = fn(&Attached) -> Value;
        for (what, build, rewrite, refused) in [
            (
                "a workspace under another root",
                list_root as Build,
                (|b: &mut Value| b["workspaces"][0]["root"] = json!("~/Dev")) as fn(&mut Value),
                unbound,
            ),
            (
                "workspaces out of order",
                list_all,
                |b| b["workspaces"].as_array_mut().unwrap().reverse(),
                invalid,
            ),
            (
                "a workspace twice",
                list_all,
                |b| {
                    let first = b["workspaces"][0].clone();
                    b["workspaces"][1] = first;
                },
                invalid,
            ),
            (
                "a null reason",
                list_all,
                |b| b["workspaces"][0]["reason"] = Value::Null,
                invalid,
            ),
            (
                "a repo's url",
                list_all,
                |b| b["repos"][0]["url"] = json!("git@github.com:Agora-Build/Atem.git"),
                invalid,
            ),
            (
                "more without a full list",
                list_all,
                |b| b["more"] = json!(true),
                invalid,
            ),
            (
                "a browse without more",
                browse,
                |b| {
                    b.as_object_mut().unwrap().remove("more");
                },
                invalid,
            ),
            (
                "an entry with a control character",
                browse,
                |b| b["entries"][0]["name"] = json!("atem\u{1b}[2J"),
                invalid,
            ),
            (
                "a browse of another directory",
                browse,
                |b| b["path"] = json!("atem"),
                unbound,
            ),
            (
                "a hidden entry",
                browse,
                |b| b["entries"][0]["name"] = json!(".git"),
                invalid,
            ),
            (
                "entries out of order",
                browse,
                |b| b["entries"].as_array_mut().unwrap().reverse(),
                invalid,
            ),
            (
                "another workspace deleted",
                delete,
                |b| b["workspace_id"] = json!(WS_A),
                unbound,
            ),
            (
                "another request's deletion",
                delete,
                |b| b["request_id"] = json!("aaaaaaaa-0000-4000-8000-0000000000ff"),
                unbound,
            ),
            (
                "another launch",
                launching,
                |b| b["launch"]["request_id"] = json!("aaaaaaaa-0000-4000-8000-0000000000ff"),
                unbound,
            ),
        ] {
            let world = World::new(&L);
            advertise(&world);
            world.core.lock().unwrap().workspace_result_override = Some(rewrite);
            let log = world.log(&L);
            let now = || world.mono();
            let phone = Device::native(&world, "dev-phone", log);
            let mut wire = world.tcp();
            let mut attached = phone.connect(&mut wire).unwrap();
            let frame = attached.send(&build(&attached), now()).unwrap();
            wire.send(&frame);
            let reply = wire.recv().expect("a reply");
            assert_eq!(
                attached.on_frame(&reply, now()).err(),
                Some(ConnectError::Malformed(refused)),
                "{what}"
            );
        }
    }
}

/// v0.20.0's item requests (designs/messages-and-tasks.md §4.2, §9, §12):
/// `work_resume`, `work_done` and `activity_list`, and `work_cancel`,
/// `work_query`, `message_query` and `work_interrupt` sent by their own
/// methods, `message_publish` sent by the generic `send`, go only to a host
/// that lists their feature, each tracked until an answer bound to it
/// comes; `activity_changed` is read once a list was answered on the
/// attachment. The stand-in's answers are the test's (`HostCore::items`).
mod item_ops {
    use super::*;
    use atem_client::session::host_work::{HostTarget, INTERRUPT_ROLLBACK_FEATURE, WORK_FEATURE};
    use atem_client::session::items::{
        ACTIVITY_FEATURE, Activity, ActivityChanged, Aim, Content, EndedBy, Entry, EntryFrom,
        EntryTo, Item, Kind, LiveSession, MESSAGES_FEATURE, Message, Reason, Request, Response,
        ResultBody, SCHEDULES_FEATURE, Schedule, ScheduleAct, ScheduleAgent, ScheduleAnswer,
        ScheduleChanged, ScheduleFields, ScheduleState, Status, Target, Timing,
    };

    const MINE: &str = "aaaaaaaa-0000-4000-8000-0000000000a0";
    const TASK: &str = "aaaaaaaa-0000-4000-8000-0000000000a1";
    const OTHER: &str = "aaaaaaaa-0000-4000-8000-0000000000a2";
    const DECISION: &str = "aaaaaaaa-0000-4000-8000-0000000000a3";
    const ANSWER: &str = "aaaaaaaa-0000-4000-8000-0000000000a4";
    const GROUP: &str = "aaaaaaaa-0000-4000-8000-0000000000a5";
    const MESSAGE: &str = "aaaaaaaa-0000-4000-8000-0000000000a6";
    const ROLLBACK: &str = "aaaaaaaa-0000-4000-8000-0000000000a7";
    const AT: u64 = 1_793_264_005_000;

    /// The host lists the requests' features and answers with `items`.
    fn serve(world: &World, items: fn(&Value, &str, &str) -> Vec<Value>) {
        let mut core = world.core.lock().unwrap();
        core.welcome_override = Some(|w| {
            w.features.extend(
                [
                    WORK_FEATURE,
                    ACTIVITY_FEATURE,
                    MESSAGES_FEATURE,
                    INTERRUPT_ROLLBACK_FEATURE,
                    SCHEDULES_FEATURE,
                ]
                .map(String::from),
            )
        });
        core.items = Some(items);
    }

    fn host_of(attached: &Attached) -> HostTarget {
        let w = attached.welcome();
        HostTarget {
            account_id: w.account_id.clone(),
            atem_device_id: w.atem_device_id.clone(),
            host_trust_gen: w.host_trust_gen,
        }
    }

    fn answer(data: &Value, attachment_gen: &str, channel_id: &str, result: ResultBody) -> Value {
        Response {
            id: ANSWER.into(),
            re: data["id"].as_str().unwrap().into(),
            host: serde_json::from_value(data["host"].clone()).unwrap(),
            attachment_gen: attachment_gen.into(),
            channel_id: channel_id.into(),
            result,
        }
        .to_json()
    }

    fn status(task_id: &str, status: Status) -> ResultBody {
        ResultBody::Item(Item::new(task_id, Kind::Task, status, None, 7, AT).unwrap())
    }

    /// A task's status with its reason.
    fn reasoned(task_id: &str, status: Status, reason: Reason) -> ResultBody {
        ResultBody::Item(Item::new(task_id, Kind::Task, status, Some(reason), 8, AT).unwrap())
    }

    fn message(id: &str, status: Status, reason: Option<Reason>) -> Item {
        Item::new(id, Kind::Message, status, reason, 2, AT).unwrap()
    }

    /// A message to `astation` as a member device reads it: with its
    /// content.
    fn message_read(id: &str) -> ResultBody {
        let content = Content {
            text: "The build is green; say when to tag.".into(),
            context: Vec::new(),
            from_session: Some(SES_A.into()),
        };
        ResultBody::Item(
            message(id, Status::Consumed, None)
                .with_content(content)
                .unwrap(),
        )
    }

    fn entry(seq: u64, group: Option<&str>) -> Entry {
        Entry::new(
            seq,
            TASK,
            Kind::Task,
            group,
            EntryFrom {
                sender: "member:dev-phone".into(),
                session: None,
            },
            EntryTo::Host {
                host_id: "host-a".into(),
                sessions: vec![SES_A.into()],
            },
            Status::Working,
            None,
            4,
            AT,
            AT,
        )
        .unwrap()
    }

    fn change(seq: u64, group: Option<&str>) -> Value {
        ActivityChanged {
            id: ANSWER.into(),
            entry: entry(seq, group),
        }
        .to_json()
    }

    /// A decision's task as it then stands; the named item's status for a
    /// cancel, a query and an interrupt; one entry after the cursor, and
    /// the change after it.
    fn honest(data: &Value, attachment_gen: &str, channel_id: &str) -> Vec<Value> {
        let task = data["task_id"].as_str().unwrap_or_default();
        let result = match data["op"].as_str() {
            Some("work_resume") => status(task, Status::Delivered),
            Some("work_done") => status(task, Status::Completed),
            Some("work_query") => status(task, Status::Working),
            Some("work_cancel") if task == MESSAGE => {
                ResultBody::Item(message(task, Status::Cancelled, Some(Reason::BySender)))
            }
            Some("work_cancel") => reasoned(task, Status::Cancelled, Reason::ByOwner),
            Some("work_interrupt") => reasoned(task, Status::Paused, Reason::Interrupted),
            Some("message_publish") => ResultBody::Item(message(
                data["message"]["message_id"].as_str().unwrap(),
                Status::Delivered,
                None,
            )),
            Some("message_query") => message_read(data["message_id"].as_str().unwrap()),
            _ => {
                let after = data["after"].as_u64().unwrap();
                let group = data["group_id"].as_str();
                let page = Activity::new(vec![entry(after + 1, group)], after + 1, false);
                return vec![
                    answer(
                        data,
                        attachment_gen,
                        channel_id,
                        ResultBody::Activity(page.unwrap()),
                    ),
                    change(after + 2, group),
                ];
            }
        };
        vec![answer(data, attachment_gen, channel_id, result)]
    }

    /// A message to the agents of a group.
    fn publish(host: &HostTarget) -> Request {
        let aim = Aim::Group {
            group_id: GROUP.into(),
            repo: None,
            session: None,
        };
        let message = Message {
            message_id: MESSAGE.into(),
            workflow_id: DECISION.into(),
            sender: "member:dev-phone".into(),
            created_at: AT,
            expires_at: AT + 60_000,
            target: Target::new(host.clone(), aim).unwrap(),
            text: "The contract changed.".into(),
            context: Vec::new(),
        };
        Request::message_publish(MINE, host, message)
    }

    /// The `session` message of `op` a family event carries, if any.
    fn family(events: &[Event], op: &str) -> Option<Value> {
        events.iter().find_map(|e| match e {
            Event::Family(f) => f.data.clone().filter(|d| d["op"] == op),
            _ => None,
        })
    }

    /// A host that lists neither feature is never sent the requests, by the
    /// methods or by the generic `send`: nothing is sealed, so the channel
    /// carries on. One that lists `host.work` alone is sent a decision, not
    /// the list.
    #[test]
    fn client_refuses_without_feature() {
        let world = World::new(&L);
        let now = || world.mono();
        let phone = Device::native(&world, "dev-phone", world.log(&L));
        let mut wire = world.tcp();
        let mut attached = phone.connect(&mut wire).unwrap();
        let none = Some(ConnectError::Request("host feature not available"));
        assert_eq!(attached.send_work_resume(TASK, DECISION, now()).err(), none);
        assert_eq!(attached.send_work_done(TASK, DECISION, now()).err(), none);
        assert_eq!(attached.send_activity_list(None, 0, now()).err(), none);
        assert_eq!(attached.send_work_cancel(TASK, now()).err(), none);
        assert_eq!(attached.send_work_query(TASK, now()).err(), none);
        assert_eq!(attached.send_message_query(MESSAGE, now()).err(), none);
        assert_eq!(attached.send_work_interrupt(TASK, None, now()).err(), none);
        let host = host_of(&attached);
        for request in [
            Request::work_resume(MINE, &host, TASK, DECISION),
            Request::work_done(MINE, &host, TASK, DECISION),
            Request::activity_list(MINE, &host, Some(GROUP), 0),
            publish(&host),
        ] {
            assert_eq!(attached.send(&request.to_json(), now()).err(), none);
        }
        assert_eq!(list(&mut attached, &mut wire, now()), vec![SES_A, SES_B]);

        world.core.lock().unwrap().welcome_override =
            Some(|w| w.features.push(WORK_FEATURE.into()));
        let mut wire = world.tcp();
        let mut attached = phone.connect(&mut wire).unwrap();
        assert_eq!(attached.send_activity_list(None, 0, now()).err(), none);
        attached.send_work_done(TASK, DECISION, now()).unwrap();
        // `host.work` alone: a cancel, a query and an interrupt go; a
        // message's query needs `host.messages`, an interrupt's rollback
        // `host.interrupt_rollback`.
        assert_eq!(attached.send_message_query(MESSAGE, now()).err(), none);
        assert_eq!(
            attached
                .send_work_interrupt(TASK, Some(ROLLBACK), now())
                .err(),
            none
        );
        attached.send_work_cancel(TASK, now()).unwrap();
        attached.send_work_query(TASK, now()).unwrap();
        attached.send_work_interrupt(TASK, None, now()).unwrap();
    }

    /// A cancel, a query, a message's query and an interrupt sent by their
    /// own methods are checked as the host reads them and answered with the
    /// named item's status; a message's query brings a message's content.
    #[test]
    fn a_cancel_a_query_and_an_interrupt_are_answered_with_the_items_status() {
        let world = World::new(&L);
        serve(&world, honest);
        let now = || world.mono();
        let phone = Device::native(&world, "dev-phone", world.log(&L));
        let mut wire = world.tcp();
        let mut attached = phone.connect(&mut wire).unwrap();

        let invalid = Some(ConnectError::Request("invalid_request"));
        assert_eq!(attached.send_work_cancel("task-1", now()).err(), invalid);
        assert_eq!(attached.send_work_query("task-1", now()).err(), invalid);
        assert_eq!(
            attached.send_message_query("message-1", now()).err(),
            invalid
        );
        for rollback in [TASK, "undo-1"] {
            assert_eq!(
                attached
                    .send_work_interrupt(TASK, Some(rollback), now())
                    .err(),
                invalid,
                "{rollback}"
            );
        }

        let host = host_of(&attached);
        let answered = |attached: &mut Attached,
                        wire: &mut Wire,
                        sent: (String, Vec<u8>),
                        request: Request|
         -> Item {
            let (id, frame) = sent;
            let events = exchange(attached, wire, &frame, world.mono(), |e| {
                family(e, "host_work_result").is_some()
            });
            let response =
                Response::from_data(&family(&events, "host_work_result").unwrap()).unwrap();
            assert_eq!(response.re, id);
            // The request as the method built it, under the id it drew.
            let mut asked = request.to_json();
            asked["data"]["id"] = json!(id);
            let asked = Request::from_data(&asked["data"]).unwrap();
            assert!(response.answers(&asked), "{asked:?}");
            let ResultBody::Item(item) = response.result else {
                panic!("an item");
            };
            item
        };

        let sent = attached.send_work_cancel(TASK, now()).unwrap();
        let item = answered(
            &mut attached,
            &mut wire,
            sent,
            Request::work_cancel(MINE, &host, TASK),
        );
        assert_eq!(
            (item.id(), item.kind(), item.status(), item.reason()),
            (TASK, Kind::Task, Status::Cancelled, Some(&Reason::ByOwner))
        );
        // A cancel names a message by its id too.
        let sent = attached.send_work_cancel(MESSAGE, now()).unwrap();
        let item = answered(
            &mut attached,
            &mut wire,
            sent,
            Request::work_cancel(MINE, &host, MESSAGE),
        );
        assert_eq!(
            (item.id(), item.kind(), item.status(), item.reason()),
            (
                MESSAGE,
                Kind::Message,
                Status::Cancelled,
                Some(&Reason::BySender)
            )
        );
        let sent = attached.send_work_query(TASK, now()).unwrap();
        let item = answered(
            &mut attached,
            &mut wire,
            sent,
            Request::work_query(MINE, &host, TASK),
        );
        assert_eq!(
            (item.id(), item.kind(), item.status()),
            (TASK, Kind::Task, Status::Working)
        );
        let asked = publish(&host);
        let sent = attached.send(&asked.to_json(), now()).unwrap();
        let item = answered(&mut attached, &mut wire, (MINE.into(), sent), asked);
        assert_eq!(
            (item.id(), item.kind(), item.status(), item.content()),
            (MESSAGE, Kind::Message, Status::Delivered, None)
        );
        let sent = attached.send_message_query(MESSAGE, now()).unwrap();
        let item = answered(
            &mut attached,
            &mut wire,
            sent,
            Request::message_query(MINE, &host, MESSAGE),
        );
        assert_eq!(
            (item.id(), item.kind(), item.status()),
            (MESSAGE, Kind::Message, Status::Consumed)
        );
        let content = item.content().expect("the message's content");
        assert_eq!(content.text, "The build is green; say when to tag.");
        assert_eq!(content.from_session.as_deref(), Some(SES_A));
        for rollback in [None, Some(ROLLBACK)] {
            let sent = attached.send_work_interrupt(TASK, rollback, now()).unwrap();
            let item = answered(
                &mut attached,
                &mut wire,
                sent,
                Request::work_interrupt(MINE, &host, TASK, rollback),
            );
            assert_eq!(
                (item.id(), item.status(), item.reason()),
                (TASK, Status::Paused, Some(&Reason::Interrupted))
            );
        }
    }

    /// An answer to one of the four that isn't its request's fails the
    /// record: another item's status, the rollback task's for an
    /// interrupt, a message's content for a cancel, a task's status for a
    /// message's query, and host work's own `task` shape, which the typed
    /// sends never read.
    #[test]
    fn an_answer_to_the_four_not_bound_to_its_request_is_refused() {
        type Serve = fn(&Value, &str, &str) -> Vec<Value>;
        let another_item: Serve =
            |data, gen_, channel| vec![answer(data, gen_, channel, status(OTHER, Status::Working))];
        let rollback_task: Serve = |data, gen_, channel| {
            vec![answer(
                data,
                gen_,
                channel,
                status(ROLLBACK, Status::Delivered),
            )]
        };
        let content: Serve =
            |data, gen_, channel| vec![answer(data, gen_, channel, message_read(MESSAGE))];
        let a_task: Serve = |data, gen_, channel| {
            vec![answer(
                data,
                gen_,
                channel,
                status(MESSAGE, Status::Delivered),
            )]
        };
        let host_works: Serve = |data, gen_, channel| {
            let mut sent = answer(data, gen_, channel, status(TASK, Status::Working));
            sent["data"]["result"] = json!({"kind": "task", "task": {"task_id": TASK}});
            vec![sent]
        };
        type Send = fn(&mut Attached, u64) -> (String, Vec<u8>);
        let cancel: Send = |a, now| a.send_work_cancel(TASK, now).unwrap();
        let cancel_message: Send = |a, now| a.send_work_cancel(MESSAGE, now).unwrap();
        let query: Send = |a, now| a.send_work_query(TASK, now).unwrap();
        let message_query: Send = |a, now| a.send_message_query(MESSAGE, now).unwrap();
        let interrupt: Send = |a, now| a.send_work_interrupt(TASK, Some(ROLLBACK), now).unwrap();
        let unbound = "unbound host work result";
        for (what, items, send, refused) in [
            ("another item for a cancel", another_item, cancel, unbound),
            ("another item for a query", another_item, query, unbound),
            (
                "the rollback task's status",
                rollback_task,
                interrupt,
                unbound,
            ),
            (
                "a message's content for a cancel",
                content,
                cancel_message,
                unbound,
            ),
            (
                "a task's status for a message's query",
                a_task,
                message_query,
                unbound,
            ),
            ("host work's task shape", host_works, query, "kind"),
        ] {
            let world = World::new(&L);
            serve(&world, items);
            let phone = Device::native(&world, "dev-phone", world.log(&L));
            let mut wire = world.tcp();
            let mut attached = phone.connect(&mut wire).unwrap();
            let (_, frame) = send(&mut attached, world.mono());
            wire.send(&frame);
            let reply = wire.recv().expect("a reply");
            assert_eq!(
                attached.on_frame(&reply, world.mono()).err(),
                Some(ConnectError::Malformed(refused)),
                "{what}"
            );
        }
    }

    /// A decision is checked as the host reads it, sent once while it waits,
    /// and answered with the task's status; the answer ends the wait.
    #[test]
    fn a_decision_is_answered_with_the_tasks_status() {
        let world = World::new(&L);
        serve(&world, honest);
        let now = || world.mono();
        let phone = Device::native(&world, "dev-phone", world.log(&L));
        let mut wire = world.tcp();
        let mut attached = phone.connect(&mut wire).unwrap();

        let invalid = Some(ConnectError::Request("invalid_request"));
        assert_eq!(
            attached.send_work_resume(TASK, "again", now()).err(),
            invalid
        );
        assert_eq!(
            attached.send_work_done("task-1", DECISION, now()).err(),
            invalid
        );
        let host = host_of(&attached);
        let mut built = Request::work_resume(MINE, &host, TASK, DECISION).to_json();
        built["data"]["detail"] = json!("try again");
        assert_eq!(attached.send(&built, now()).err(), invalid);
        let stale = HostTarget {
            host_trust_gen: host.host_trust_gen + 1,
            ..host.clone()
        };
        let other_gen = Request::work_resume(MINE, &stale, TASK, DECISION);
        assert_eq!(
            attached.send(&other_gen.to_json(), now()).err(),
            Some(ConnectError::Request("stale host target"))
        );

        let request = Request::work_resume(MINE, &host, TASK, DECISION);
        let frame = attached.send(&request.to_json(), now()).unwrap();
        assert_eq!(
            attached.send(&request.to_json(), now()).err(),
            Some(ConnectError::Request("duplicate host work message id"))
        );
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            family(e, "host_work_result").is_some()
        });
        let response = Response::from_data(&family(&events, "host_work_result").unwrap()).unwrap();
        assert!(response.answers(&request));
        let ResultBody::Item(item) = &response.result else {
            panic!("an item");
        };
        assert_eq!(
            (item.id(), item.status(), item.n()),
            (TASK, Status::Delivered, 7)
        );
        // Answered: its id waits for nothing any more.
        attached.send(&request.to_json(), now()).unwrap();

        let mut wire = world.tcp();
        let mut attached = phone.connect(&mut wire).unwrap();
        let (id, frame) = attached.send_work_done(TASK, DECISION, now()).unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            family(e, "host_work_result").is_some()
        });
        let response = Response::from_data(&family(&events, "host_work_result").unwrap()).unwrap();
        assert_eq!(response.re, id);
        assert_eq!(response.result, status(TASK, Status::Completed));
    }

    /// An answer that isn't its request's (another task's status, another
    /// attachment's result, a page for a decision) fails the record.
    #[test]
    fn an_answer_not_bound_to_its_request_is_refused() {
        let another_task: fn(&Value, &str, &str) -> Vec<Value> = |data, gen_, channel| {
            vec![answer(
                data,
                gen_,
                channel,
                status(OTHER, Status::Delivered),
            )]
        };
        let another_attachment: fn(&Value, &str, &str) -> Vec<Value> = |data, _, channel| {
            vec![answer(
                data,
                ANSWER,
                channel,
                status(TASK, Status::Delivered),
            )]
        };
        let a_page: fn(&Value, &str, &str) -> Vec<Value> = |data, gen_, channel| {
            let page = Activity::new(Vec::new(), 0, false).unwrap();
            vec![answer(data, gen_, channel, ResultBody::Activity(page))]
        };
        let not_an_item: fn(&Value, &str, &str) -> Vec<Value> = |data, gen_, channel| {
            let mut sent = answer(data, gen_, channel, status(TASK, Status::Delivered));
            sent["data"]["result"]["item"]["status"] = json!("failed");
            vec![sent]
        };
        for (what, items, refused) in [
            (
                "another task's status",
                another_task,
                "unbound host work result",
            ),
            (
                "another attachment's result",
                another_attachment,
                "unbound host work result",
            ),
            ("a page", a_page, "unbound host work result"),
            ("a status no item has", not_an_item, "status"),
        ] {
            let world = World::new(&L);
            serve(&world, items);
            let now = || world.mono();
            let phone = Device::native(&world, "dev-phone", world.log(&L));
            let mut wire = world.tcp();
            let mut attached = phone.connect(&mut wire).unwrap();
            let (_, frame) = attached.send_work_resume(TASK, DECISION, now()).unwrap();
            wire.send(&frame);
            let reply = wire.recv().expect("a reply");
            assert_eq!(
                attached.on_frame(&reply, now()).err(),
                Some(ConnectError::Malformed(refused)),
                "{what}"
            );
        }
    }

    /// The list's page, then the host's `activity_changed`: both `session`
    /// family events. A page that doesn't follow the cursor asked with is
    /// refused.
    #[test]
    fn the_activity_list_then_its_changes() {
        let world = World::new(&L);
        serve(&world, honest);
        let now = || world.mono();
        let mac = Device::native(&world, "dev-mac", world.log(&L));
        let mut wire = world.tcp();
        let mut attached = mac.connect(&mut wire).unwrap();
        let (id, frame) = attached.send_activity_list(Some(GROUP), 41, now()).unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            family(e, "activity_changed").is_some()
        });
        let response = Response::from_data(&family(&events, "host_work_result").unwrap()).unwrap();
        assert_eq!(response.re, id);
        let ResultBody::Activity(page) = &response.result else {
            panic!("a page");
        };
        assert_eq!((page.next(), page.more()), (42, false));
        assert_eq!(page.entries(), [entry(42, Some(GROUP))]);
        let changed =
            ActivityChanged::from_data(&family(&events, "activity_changed").unwrap()).unwrap();
        assert_eq!(changed.entry, entry(43, Some(GROUP)));

        let behind: fn(&Value, &str, &str) -> Vec<Value> = |data, gen_, channel| {
            let page = Activity::new(vec![entry(41, None)], 41, false).unwrap();
            vec![answer(data, gen_, channel, ResultBody::Activity(page))]
        };
        world.core.lock().unwrap().items = Some(behind);
        let mut wire = world.tcp();
        let mut attached = mac.connect(&mut wire).unwrap();
        let (_, frame) = attached.send_activity_list(None, 41, now()).unwrap();
        wire.send(&frame);
        let reply = wire.recv().expect("a reply");
        assert_eq!(
            attached.on_frame(&reply, now()).err(),
            Some(ConnectError::Malformed("unbound host work result"))
        );
    }

    /// An answer and a change are known by their op as it decodes, however
    /// the host's JSON writes it.
    #[test]
    fn an_op_written_with_escapes_is_the_op() {
        let escaped: fn(&Value, &str, &str) -> Vec<Value> = |data, gen_, channel| {
            honest(data, gen_, channel)
                .iter()
                .map(|m| {
                    let text = m.to_string();
                    let text = text.replace("\"host_work_result\"", r#""host\u005fwork_result""#);
                    json!(text.replace("\"activity_changed\"", r#""activity\u005fchanged""#))
                })
                .collect()
        };
        let world = World::new(&L);
        serve(&world, escaped);
        let now = || world.mono();
        let mac = Device::native(&world, "dev-mac", world.log(&L));
        let mut wire = world.tcp();
        let mut attached = mac.connect(&mut wire).unwrap();
        let (_, frame) = attached.send_activity_list(None, 0, now()).unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            family(e, "activity_changed").is_some()
        });
        assert!(family(&events, "host_work_result").is_some());
    }

    /// Before a list was answered on the attachment no `activity_changed`
    /// is read: it is a message the client doesn't know. After one, a
    /// change that doesn't read fails the record with why.
    #[test]
    fn a_change_is_read_only_after_a_list() {
        let early: fn(&Value, &str, &str) -> Vec<Value> = |data, gen_, channel| {
            vec![
                answer(data, gen_, channel, status(TASK, Status::Delivered)),
                change(1, None),
            ]
        };
        let world = World::new(&L);
        serve(&world, early);
        let now = || world.mono();
        let mac = Device::native(&world, "dev-mac", world.log(&L));
        let mut wire = world.tcp();
        let mut attached = mac.connect(&mut wire).unwrap();
        let (_, frame) = attached.send_work_resume(TASK, DECISION, now()).unwrap();
        wire.send(&frame);
        let reply = wire.recv().expect("the answer");
        assert!(
            family(
                &attached.on_frame(&reply, now()).unwrap(),
                "host_work_result"
            )
            .is_some()
        );
        let reply = wire.recv().expect("the change");
        assert_eq!(
            attached.on_frame(&reply, now()).err(),
            Some(ConnectError::Malformed("not a session-family message"))
        );

        let bad: fn(&Value, &str, &str) -> Vec<Value> = |data, gen_, channel| {
            let mut sent = honest(data, gen_, channel);
            sent[1]["data"]["entry"]["seq"] = json!(0);
            sent
        };
        world.core.lock().unwrap().items = Some(bad);
        let mut wire = world.tcp();
        let mut attached = mac.connect(&mut wire).unwrap();
        let (_, frame) = attached.send_activity_list(None, 0, now()).unwrap();
        wire.send(&frame);
        let reply = wire.recv().expect("the page");
        assert!(
            family(
                &attached.on_frame(&reply, now()).unwrap(),
                "host_work_result"
            )
            .is_some()
        );
        let reply = wire.recv().expect("the change");
        assert_eq!(
            attached.on_frame(&reply, now()).err(),
            Some(ConnectError::Malformed("seq"))
        );
    }

    const SCHEDULE: &str = "aaaaaaaa-0000-4000-8000-0000000000a8";
    const SCHEDULE_TEXT: &str = "Run the tests and say what failed.";
    const DAY: u64 = 86_400_000;
    const TIMING: Timing = Timing {
        every_ms: DAY,
        length_ms: 14 * DAY,
        first_at: None,
    };

    fn live_session() -> LiveSession {
        LiveSession {
            session_id: SES_A.into(),
            process_gen: GROUP.into(),
        }
    }

    /// What the host's `schedule_act` answers: a person ended it.
    fn ended() -> ScheduleState {
        let by = EndedBy::Member("dev-phone".into());
        ScheduleState::Ended { at: AT + 1, by }
    }

    fn schedule(schedule_id: &str, rev: u64, state: ScheduleState) -> Schedule {
        let next_at = (state == ScheduleState::Active).then_some(AT + DAY);
        Schedule::new(ScheduleFields {
            schedule_id: schedule_id.into(),
            rev,
            sender: "dev-phone".into(),
            agent: ScheduleAgent {
                provider: "claude".into(),
                cwd_label: "Atem".into(),
                session: Some(live_session()),
            },
            text: SCHEDULE_TEXT.into(),
            every_ms: DAY,
            length_ms: 14 * DAY,
            run_ms: DAY,
            starts_at: AT,
            ends_at: AT + 14 * DAY,
            state,
            asks_renewal: false,
            may_renew: false,
            next_at,
            waits: None,
            done: 0,
            failed: 0,
            missed: 0,
            failures: 0,
            last: None,
            last_missed: None,
        })
        .unwrap()
    }

    fn schedule_changed(rev: u64) -> Value {
        ScheduleChanged {
            id: ANSWER.into(),
            schedule: schedule(SCHEDULE, rev, ScheduleState::Active),
        }
        .to_json()
    }

    /// One schedule at `rev` 1, and the change after the list; the schedule
    /// a get, a put or an act names, with the next `rev`.
    fn scheduler(data: &Value, attachment_gen: &str, channel_id: &str) -> Vec<Value> {
        let named = |rev, state| schedule(data["schedule_id"].as_str().unwrap(), rev, state);
        let next = data["rev"].as_u64().unwrap_or_default() + 1;
        let result = match data["op"].as_str() {
            Some("schedule_get") => ResultBody::Schedule(Box::new(
                ScheduleAnswer::whole(named(1, ScheduleState::Active), SCHEDULE_TEXT, Vec::new())
                    .unwrap(),
            )),
            Some("schedule_put") => ResultBody::Schedule(Box::new(ScheduleAnswer::new(named(
                next,
                ScheduleState::Active,
            )))),
            Some("schedule_act") => {
                ResultBody::Schedule(Box::new(ScheduleAnswer::new(named(next, ended()))))
            }
            _ => {
                let all = vec![schedule(SCHEDULE, 1, ScheduleState::Active)];
                return vec![
                    answer(data, attachment_gen, channel_id, ResultBody::Schedules(all)),
                    schedule_changed(2),
                ];
            }
        };
        vec![answer(data, attachment_gen, channel_id, result)]
    }

    /// The four requests of schedules go only to a host that lists
    /// `host.schedules`, checked as the host reads them.
    #[test]
    fn the_schedule_requests_need_their_feature_and_their_fields() {
        let world = World::new(&L);
        world.core.lock().unwrap().welcome_override = Some(|w| {
            w.features
                .extend([WORK_FEATURE, ACTIVITY_FEATURE].map(String::from))
        });
        let now = || world.mono();
        let phone = Device::native(&world, "dev-phone", world.log(&L));
        let mut wire = world.tcp();
        let mut attached = phone.connect(&mut wire).unwrap();
        let refused = |a: &mut Attached, schedule_id: &str, why: &'static str| {
            let why = Some(ConnectError::Request(why));
            let (text, run_ms) = (SCHEDULE_TEXT, TIMING.every_ms);
            let make = (Some(TIMING), Some(live_session()));
            assert_eq!(a.send_schedule_get(schedule_id, now()).err(), why);
            assert_eq!(
                a.send_schedule_put(schedule_id, MINE, 0, text, run_ms, make.0, make.1, now())
                    .err(),
                why
            );
            assert_eq!(
                a.send_schedule_act(schedule_id, MINE, 1, ScheduleAct::End, now())
                    .err(),
                why
            );
        };
        refused(&mut attached, SCHEDULE, "host feature not available");
        assert_eq!(
            attached.send_schedule_list(now()).err(),
            Some(ConnectError::Request("host feature not available"))
        );
        let built = Request::schedule_list(MINE, &host_of(&attached));
        assert_eq!(
            attached.send(&built.to_json(), now()).err(),
            Some(ConnectError::Request("host feature not available"))
        );

        serve(&world, scheduler);
        let mut wire = world.tcp();
        let mut attached = phone.connect(&mut wire).unwrap();
        refused(&mut attached, "schedule-1", "invalid_request");
        let invalid = Some(ConnectError::Request("invalid_request"));
        // A new schedule without its session, and a change with one.
        for (rev, session) in [(0, None), (1, Some(live_session()))] {
            assert_eq!(
                attached
                    .send_schedule_put(
                        SCHEDULE,
                        MINE,
                        rev,
                        SCHEDULE_TEXT,
                        DAY,
                        Some(TIMING),
                        session,
                        now()
                    )
                    .err(),
                invalid,
                "rev {rev}"
            );
        }
    }

    /// The list, then the host's `schedule_changed`: both `session` family
    /// events. A get, a put and an act are answered with their schedule.
    #[test]
    fn the_schedules_then_their_changes() {
        let world = World::new(&L);
        serve(&world, scheduler);
        let now = || world.mono();
        let phone = Device::native(&world, "dev-phone", world.log(&L));
        let mut wire = world.tcp();
        let mut attached = phone.connect(&mut wire).unwrap();
        let (id, frame) = attached.send_schedule_list(now()).unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            family(e, "schedule_changed").is_some()
        });
        let response = Response::from_data(&family(&events, "host_work_result").unwrap()).unwrap();
        assert_eq!(response.re, id);
        assert_eq!(
            response.result,
            ResultBody::Schedules(vec![schedule(SCHEDULE, 1, ScheduleState::Active)])
        );
        let changed =
            ScheduleChanged::from_data(&family(&events, "schedule_changed").unwrap()).unwrap();
        assert_eq!(changed.schedule.rev, 2);

        let mut answered = |(id, frame): (String, Vec<u8>), attached: &mut Attached| {
            let events = exchange(attached, &mut wire, &frame, world.mono(), |e| {
                family(e, "host_work_result").is_some()
            });
            let response =
                Response::from_data(&family(&events, "host_work_result").unwrap()).unwrap();
            assert_eq!(response.re, id);
            match response.result {
                ResultBody::Schedule(answer) => *answer,
                other => panic!("a schedule: {other:?}"),
            }
        };
        let sent = attached.send_schedule_get(SCHEDULE, now()).unwrap();
        let one = answered(sent, &mut attached);
        assert_eq!(
            (one.text(), one.runs()),
            (Some(SCHEDULE_TEXT), Some(&[][..]))
        );
        let sent = attached
            .send_schedule_put(
                SCHEDULE,
                MINE,
                0,
                SCHEDULE_TEXT,
                DAY,
                Some(TIMING),
                Some(live_session()),
                now(),
            )
            .unwrap();
        let made = answered(sent, &mut attached);
        assert_eq!((made.schedule().rev, made.text()), (1, None));
        let sent = attached
            .send_schedule_act(SCHEDULE, DECISION, 2, ScheduleAct::End, now())
            .unwrap();
        let answer = answered(sent, &mut attached);
        let schedule = answer.schedule();
        assert_eq!((schedule.rev, &schedule.state), (3, &ended()));
    }

    /// An answer that isn't its request's fails the record: another
    /// schedule, one whose `rev` a change didn't move, one without its text
    /// for a get, and a list for one.
    #[test]
    fn an_answer_for_another_schedule_is_refused() {
        type Serve = fn(&Value, &str, &str) -> Vec<Value>;
        type Send = fn(&mut Attached, u64) -> (String, Vec<u8>);
        let another: Serve = |data, gen_, channel| {
            let mut data = data.clone();
            data["schedule_id"] = json!(OTHER);
            scheduler(&data, gen_, channel)
        };
        let not_moved: Serve = |data, gen_, channel| {
            let mut data = data.clone();
            data["rev"] = json!(data["rev"].as_u64().unwrap() - 1);
            scheduler(&data, gen_, channel)
        };
        let no_text: Serve = |data, gen_, channel| {
            let mut data = data.clone();
            data["op"] = json!("schedule_act");
            scheduler(&data, gen_, channel)
        };
        let list: Serve = |data, gen_, channel| {
            let mut data = data.clone();
            data["op"] = json!("schedule_list");
            scheduler(&data, gen_, channel)
        };
        let get: Send = |a, now| a.send_schedule_get(SCHEDULE, now).unwrap();
        let put: Send = |a, now| {
            a.send_schedule_put(SCHEDULE, MINE, 3, SCHEDULE_TEXT, DAY, None, None, now)
                .unwrap()
        };
        let act: Send = |a, now| {
            a.send_schedule_act(SCHEDULE, MINE, 3, ScheduleAct::Pause, now)
                .unwrap()
        };
        for (what, items, send) in [
            ("another schedule for a get", another, get),
            ("another schedule for a put", another, put),
            ("another schedule for an act", another, act),
            ("the rev a put was sent with", not_moved, put),
            ("the rev an act was sent with", not_moved, act),
            ("no text for a get", no_text, get),
            ("a list for a get", list, get),
        ] {
            let world = World::new(&L);
            serve(&world, items);
            let phone = Device::native(&world, "dev-phone", world.log(&L));
            let mut wire = world.tcp();
            let mut attached = phone.connect(&mut wire).unwrap();
            let (_, frame) = send(&mut attached, world.mono());
            wire.send(&frame);
            let reply = wire.recv().expect("a reply");
            assert_eq!(
                attached.on_frame(&reply, world.mono()).err(),
                Some(ConnectError::Malformed("unbound host work result")),
                "{what}"
            );
        }
    }

    /// Before a list was answered on the attachment no `schedule_changed` is
    /// read, not even after an activity list: it is a message the client
    /// doesn't know. After one, a change that doesn't read fails the record
    /// with why.
    #[test]
    fn a_schedules_change_is_read_only_after_a_list() {
        let early: fn(&Value, &str, &str) -> Vec<Value> = |data, gen_, channel| {
            let mut sent = match data["op"].as_str() {
                Some("activity_list") => honest(data, gen_, channel),
                _ => scheduler(data, gen_, channel),
            };
            sent.truncate(1);
            sent.push(schedule_changed(2));
            sent
        };
        type Send = fn(&mut Attached, u64) -> (String, Vec<u8>);
        let activity: Send = |a, now| a.send_activity_list(None, 0, now).unwrap();
        let get: Send = |a, now| a.send_schedule_get(SCHEDULE, now).unwrap();
        for (what, send) in [("an activity list", activity), ("a get", get)] {
            let world = World::new(&L);
            serve(&world, early);
            let phone = Device::native(&world, "dev-phone", world.log(&L));
            let mut wire = world.tcp();
            let mut attached = phone.connect(&mut wire).unwrap();
            let (_, frame) = send(&mut attached, world.mono());
            wire.send(&frame);
            let reply = wire.recv().expect("the answer");
            let events = attached.on_frame(&reply, world.mono()).unwrap();
            assert!(family(&events, "host_work_result").is_some(), "{what}");
            let reply = wire.recv().expect("the change");
            assert_eq!(
                attached.on_frame(&reply, world.mono()).err(),
                Some(ConnectError::Malformed("not a session-family message")),
                "{what}"
            );
        }

        let bad: fn(&Value, &str, &str) -> Vec<Value> = |data, gen_, channel| {
            let mut sent = scheduler(data, gen_, channel);
            sent[1]["data"]["schedule"]["rev"] = json!(0);
            sent
        };
        let world = World::new(&L);
        serve(&world, bad);
        let phone = Device::native(&world, "dev-phone", world.log(&L));
        let mut wire = world.tcp();
        let mut attached = phone.connect(&mut wire).unwrap();
        let (_, frame) = attached.send_schedule_list(world.mono()).unwrap();
        wire.send(&frame);
        let reply = wire.recv().expect("the list");
        let events = attached.on_frame(&reply, world.mono()).unwrap();
        assert!(family(&events, "host_work_result").is_some());
        let reply = wire.recv().expect("the change");
        assert_eq!(
            attached.on_frame(&reply, world.mono()).err(),
            Some(ConnectError::Malformed("rev"))
        );
    }

    /// A host's `load` (session-v1 R9.18), which answers nothing, is handed
    /// up whole and ends no wait. One that doesn't read fails the record with
    /// why.
    #[test]
    fn a_hosts_load_is_handed_up() {
        fn load(memory: Value) -> Value {
            json!({"type": "session", "data": {
                "v": 1, "op": "load", "id": ANSWER, "cpu": 12, "cpu_long": false,
                "memory": memory, "disks": {SES_A: 84},
            }})
        }
        let world = World::new(&L);
        serve(&world, |data, gen_, channel| {
            let mut sent = honest(data, gen_, channel);
            sent.insert(0, load(json!(43)));
            sent
        });
        let now = || world.mono();
        let mac = Device::native(&world, "dev-mac", world.log(&L));
        let mut wire = world.tcp();
        let mut attached = mac.connect(&mut wire).unwrap();
        let (_, frame) = attached.send_work_resume(TASK, DECISION, now()).unwrap();
        wire.send(&frame);
        let reply = wire.recv().expect("the load");
        let events = attached.on_frame(&reply, now()).unwrap();
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(
            family(&events, "load").as_ref(),
            Some(&load(json!(43))["data"])
        );
        let reply = wire.recv().expect("the answer");
        let events = attached.on_frame(&reply, now()).unwrap();
        assert!(family(&events, "host_work_result").is_some());

        world.core.lock().unwrap().items = Some(|_, _, _| vec![load(json!(101))]);
        let (_, frame) = attached.send_work_resume(TASK, DECISION, now()).unwrap();
        wire.send(&frame);
        let reply = wire.recv().expect("the load");
        assert_eq!(
            attached.on_frame(&reply, now()).err(),
            Some(ConnectError::Malformed("memory"))
        );
    }

    /// The host's error ends the wait: the same id may go again. (The
    /// stand-in host, like today's runtime, doesn't know the ops.)
    #[test]
    fn an_error_ends_the_wait() {
        let world = World::new(&L);
        world.core.lock().unwrap().welcome_override = Some(|w| {
            w.features
                .extend([WORK_FEATURE, ACTIVITY_FEATURE].map(String::from))
        });
        let now = || world.mono();
        let phone = Device::native(&world, "dev-phone", world.log(&L));
        let mut wire = world.tcp();
        let mut attached = phone.connect(&mut wire).unwrap();
        let request = Request::activity_list(MINE, &host_of(&attached), None, 0);
        let frame = attached.send(&request.to_json(), now()).unwrap();
        assert_eq!(
            attached.send(&request.to_json(), now()).err(),
            Some(ConnectError::Request("duplicate host work message id"))
        );
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            error_code(e).is_some()
        });
        assert_eq!(error_code(&events).as_deref(), Some("invalid_request"));
        attached.send(&request.to_json(), now()).unwrap();
    }
}

/// The owner's commands on the client (session-v1 R9.19): the statement built
/// for this connection, sent only to a host that lists `host.commands`, each
/// answer taken only for its own request, and the host's events handed up.
/// The stand-in's answers are the test's (`HostCore::items`).
mod commands_ops {
    use super::*;
    use atem_client::channel::Principal;
    use atem_client::commands::{Command, CommandKind, CommandRequest, verify_command};
    use atem_client::principal::{COMMAND_OPS, Op as ScopeOp};
    use atem_client::session::commands::{
        COMMANDS_FEATURE, CommandChanged, CommandRuns, CommandText, Commands, CommandsRequest, Run,
        RunState,
    };

    const RUN: &str = "aaaaaaaa-0000-4000-8000-0000000000c1";
    const OTHER: &str = "aaaaaaaa-0000-4000-8000-0000000000c2";

    type Answers = fn(&Value, &str, &str) -> Vec<Value>;

    /// The host lists `host.commands` and answers with `answers`.
    fn serve(world: &World, answers: Answers) {
        let mut core = world.core.lock().unwrap();
        core.welcome_override = Some(|w| w.features.push(COMMANDS_FEATURE.into()));
        core.items = Some(answers);
    }

    fn run(run_id: &str, text: &str, state: RunState) -> Run {
        Run {
            run_id: run_id.into(),
            device_id: "dev-mac".into(),
            text: text.into(),
            started_at: WALL,
            ended_at: (state != RunState::Running).then_some(WALL + 1),
            elapsed_ms: 1,
            state,
            size: 3,
        }
    }

    /// What a host says to each request: the switch as asked; a run that
    /// starts, after an event of another one; the list; a stopped run; and
    /// three bytes of output.
    fn honest(data: &Value, _: &str, _: &str) -> Vec<Value> {
        let message = json!({"type": "session", "data": data});
        let request = CommandsRequest::decode(message.to_string().as_bytes()).unwrap();
        let re = Some(request.id());
        match &request {
            CommandsRequest::Set { on, .. } => vec![Commands::new(re, on.is_some()).to_json()],
            CommandsRequest::Open { id, session_id } => {
                let runs = match session_id {
                    Some(_) => vec![run(RUN, "ls", RunState::Exited(0))],
                    None => Vec::new(),
                };
                let runs = CommandRuns::new(id, session_id.as_deref(), runs).unwrap();
                vec![runs.to_json()]
            }
            CommandsRequest::Run { signed, .. } => {
                let command = Command::parse(&signed.statement).unwrap();
                let CommandKind::Run(asked) = command.kind else {
                    panic!("a run");
                };
                let other = run(OTHER, "make", RunState::TimedOut);
                let started = run(&command.run_id, &asked.text, RunState::Running);
                vec![
                    CommandChanged::new(None, &asked.session_id, other)
                        .unwrap()
                        .to_json(),
                    CommandChanged::new(re, &asked.session_id, started)
                        .unwrap()
                        .to_json(),
                ]
            }
            CommandsRequest::Stop {
                session_id, run_id, ..
            } => {
                let run = run(run_id, "ls", RunState::Stopped);
                vec![CommandChanged::new(re, session_id, run).unwrap().to_json()]
            }
            CommandsRequest::Read {
                id, run_id, from, ..
            } => vec![
                CommandText::new(id, run_id, *from, "ok\n".into())
                    .unwrap()
                    .to_json(),
            ],
        }
    }

    /// The `data` of the host's messages.
    fn messages(events: &[Event]) -> Vec<&Value> {
        events
            .iter()
            .filter_map(|e| match e {
                Event::Family(f) if f.family == "session" => f.data.as_ref(),
                _ => None,
            })
            .collect()
    }

    /// Sends a request; the messages up to its answer.
    fn ask(
        attached: &mut Attached,
        wire: &mut Wire,
        (id, frame): (String, Vec<u8>),
        now: u64,
    ) -> Vec<Value> {
        let events = exchange(attached, wire, &frame, now, |e| {
            messages(e).iter().any(|data| data["re"] == id)
        });
        messages(&events).into_iter().cloned().collect()
    }

    fn sign(
        world: &World,
        device: &str,
        request: &CommandRequest,
    ) -> atem_client::account_key::SignedStatement {
        use atem_client::KeyProvider;
        let signature = world
            .book
            .provider
            .sign(&world.book.auth(device), request.signing_input())
            .unwrap();
        request.finish(&signature).unwrap()
    }

    /// The text of the refusal of a request that wasn't sent or built.
    #[track_caller]
    fn refusal<T>(got: Result<T, ConnectError>) -> &'static str {
        match got {
            Err(ConnectError::Request(why)) => why,
            Err(other) => panic!("{other:?}"),
            Ok(_) => panic!("not refused"),
        }
    }

    /// Nothing is built for, or sent to, a host that doesn't list the
    /// feature.
    #[test]
    fn client_refuses_without_feature() {
        const NONE: &str = "host feature not available";
        let world = World::new(&L);
        let now = || world.mono();
        let log = world.log(&L);
        let mac = Device::native(&world, "dev-mac", log.clone());
        let mut wire = world.tcp();
        let mut attached = mac.connect(&mut wire).unwrap();
        list(&mut attached, &mut wire, now());
        assert_eq!(refusal(attached.commands_on_request(&log, now())), NONE);
        assert_eq!(
            refusal(attached.command_run_request(&log, SES_A, "ls", now())),
            NONE
        );
        assert_eq!(
            refusal(attached.chat_command_request(&log, SES_A, "!ls", now())),
            NONE
        );
        let unsigned = atem_client::account_key::SignedStatement {
            statement: Vec::new(),
            signature: Vec::new(),
        };
        assert_eq!(
            refusal(attached.submit_chat_command(&unsigned, now())),
            NONE
        );
        assert_eq!(refusal(attached.send_commands_set(None, now())), NONE);
        assert_eq!(
            refusal(attached.send_command_open(Some(SES_A), now())),
            NONE
        );
        assert_eq!(refusal(attached.send_command_stop(SES_A, RUN, now())), NONE);
        assert_eq!(
            refusal(attached.send_command_read(SES_A, RUN, 0, now())),
            NONE
        );
        let request = CommandsRequest::Open {
            id: OTHER.into(),
            session_id: None,
        };
        assert_eq!(refusal(attached.send(&request.to_json(), now())), NONE);
    }

    /// The switch, a run, its output, its stop and its session's list; an
    /// event between them is handed up as it comes.
    #[test]
    fn a_device_turns_commands_on_and_runs_one() {
        let world = World::new(&L);
        serve(&world, honest);
        let now = || world.mono();
        let log = world.log(&L);
        let mac = Device::native(&world, "dev-mac", log.clone());
        let mut wire = world.tcp();
        let mut attached = mac.connect(&mut wire).unwrap();
        assert_eq!(
            refusal(attached.command_run_request(&log, SES_A, "ls", now())),
            "unknown session"
        );
        list(&mut attached, &mut wire, now());

        // The switch: for this host and this connection.
        let request = attached.commands_on_request(&log, now()).unwrap();
        let on = sign(&world, "dev-mac", &request);
        let principal = Principal::Native {
            device_id: "dev-mac".into(),
        };
        let command =
            verify_command(&log, &principal, "host-a", attached.channel_id(), &on).unwrap();
        assert_eq!(command.kind, CommandKind::On);
        let sent = attached.send_commands_set(Some(&on), now()).unwrap();
        let got = ask(&mut attached, &mut wire, sent, now());
        assert!(Commands::from_data(&got[0]).unwrap().on);

        // A run: the statement holds the session's process_gen, a new run_id,
        // the text as it was given, and how long ago the welcome came.
        let text = "cargo test\n\tnaïve";
        let at = now();
        let build = |at| attached.command_run_request(&log, SES_A, text, at).unwrap();
        let request = build(at);
        let run_id = request.statement().run_id.clone();
        assert_ne!(run_id, command.run_id);
        let CommandKind::Run(asked) = request.statement().kind.clone() else {
            panic!("a run");
        };
        assert_eq!(
            (
                asked.session_id.as_str(),
                asked.process_gen.as_str(),
                asked.text.as_str()
            ),
            (SES_A, "22222222-2222-4222-8222-222222222222", text)
        );
        let again = build(at + 7_000);
        assert_ne!(again.statement().run_id, run_id);
        let age = request.statement().age_ms;
        assert_eq!(again.statement().age_ms, age + 7_000);
        assert_eq!(build(0).statement().age_ms, 0, "never below 0");
        let signed = sign(&world, "dev-mac", &request);
        let sent = attached.send_command_run(&signed, now()).unwrap();
        let got = ask(&mut attached, &mut wire, sent, now());
        assert_eq!(got.len(), 2, "the event of another run came first: {got:?}");
        let event = CommandChanged::from_data(&got[0]).unwrap();
        assert_eq!((event.re, event.run.run_id.as_str()), (None, OTHER));
        let started = CommandChanged::from_data(&got[1]).unwrap().run;
        assert_eq!(
            (started.run_id, started.text.as_str(), started.state),
            (run_id.clone(), text, RunState::Running)
        );

        let sent = attached
            .send_command_read(SES_A, &run_id, 0, now())
            .unwrap();
        let got = ask(&mut attached, &mut wire, sent, now());
        assert_eq!(CommandText::from_data(&got[0]).unwrap().next, 3);
        let sent = attached.send_command_stop(SES_A, &run_id, now()).unwrap();
        let got = ask(&mut attached, &mut wire, sent, now());
        assert_eq!(
            CommandChanged::from_data(&got[0]).unwrap().run.state,
            RunState::Stopped
        );
        for session in [Some(SES_A), None] {
            let sent = attached.send_command_open(session, now()).unwrap();
            let got = ask(&mut attached, &mut wire, sent, now());
            let runs = CommandRuns::from_data(&got[0]).unwrap();
            assert_eq!(runs.session_id.as_deref(), session);
        }
        let sent = attached.send_commands_set(None, now()).unwrap();
        let got = ask(&mut attached, &mut wire, sent, now());
        assert!(!Commands::from_data(&got[0]).unwrap().on);
    }

    /// The errors in `events`, each its code and detail.
    fn errors(events: &[Event]) -> Vec<(String, Option<String>)> {
        let error = |e: &Event| match e {
            Event::Error(e) => Some((e.code.clone(), e.detail.clone())),
            _ => None,
        };
        events.iter().filter_map(error).collect()
    }

    /// A `!` command: the statement of the text without the blanks around it,
    /// signed and sent as the prompt it says, which the host's own checks take.
    /// Nothing of it can be told apart from what was signed, and `submit_prompt`
    /// sends none.
    #[test]
    fn a_device_signs_a_chat_command() {
        let world = World::new(&L);
        serve(&world, honest);
        let now = || world.mono();
        let log = world.log(&L);
        let phone = Device::native(&world, "dev-phone", log.clone());
        let mut wire = world.tcp();
        let mut attached = phone.connect(&mut wire).unwrap();
        assert_eq!(
            refusal(attached.chat_command_request(&log, SES_A, "!ls", now())),
            "unknown session"
        );
        list(&mut attached, &mut wire, now());

        let request = attached
            .chat_command_request(&log, SES_A, "\n !git status \n", now())
            .unwrap();
        let command = request.statement().clone();
        let CommandKind::Chat(asked) = command.kind.clone() else {
            panic!("a chat command");
        };
        assert_eq!(
            (&*asked.session_id, &*asked.process_gen, &*asked.text),
            (SES_A, "22222222-2222-4222-8222-222222222222", "!git status")
        );
        let signed = sign(&world, "dev-phone", &request);
        let (_, frame) = attached.submit_chat_command(&signed, now()).unwrap();
        // It asked for the lease with it, and its receipt is `run_id`'s.
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            has_receipt(e, ReceiptState::Completed)
        });
        assert!(events.iter().any(|e| matches!(e, Event::Session(m)
            if matches!(&m.op, Op::Receipt(r) if r.request_id == command.run_id
                && r.state == ReceiptState::Accepted && r.lease.is_some()))));
        assert!(attached.lease(SES_A).unwrap().controls(now()));
        // The next one goes under the lease it holds.
        let request = attached
            .chat_command_request(&log, SES_A, "!ls", now())
            .unwrap();
        let next = sign(&world, "dev-phone", &request);
        let (_, frame) = attached.submit_chat_command(&next, now()).unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            has_receipt(e, ReceiptState::Completed)
        });
        assert_eq!(errors(&events), []);

        // Refused before the person is asked.
        for (text, why) in [
            ("ls", "a ! command starts with the !"),
            ("\u{a0}!ls", "text has a space other than the ordinary one"),
            ("! ", "a ! command is empty"),
            ("!ls\npwd", "a command is one line"),
        ] {
            let built = attached.chat_command_request(&log, SES_A, text, now());
            assert_eq!(refusal(built), why, "{text:?}");
        }
        // The CMD tab's statement isn't sent as a prompt, nor this one there.
        let request = attached
            .command_run_request(&log, SES_A, "!ls", now())
            .unwrap();
        let run = sign(&world, "dev-phone", &request);
        assert_eq!(
            refusal(attached.submit_chat_command(&run, now())),
            "the statement's kind isn't chat"
        );
        assert_eq!(
            refusal(attached.send_command_run(&signed, now())),
            "the statement's kind isn't run"
        );
        for text in ["!ls", " !ls", "\u{feff}!"] {
            let sent = attached.submit_prompt(SES_A, OTHER, text, &[], None, now());
            assert_eq!(
                refusal(sent),
                "a ! command needs its confirmation",
                "{text:?}"
            );
        }

        // A signature of another connection fits nothing here: it isn't sent,
        // and the host refuses it too.
        let mut wire = world.tcp();
        let mut again = phone.connect(&mut wire).unwrap();
        list(&mut again, &mut wire, now());
        let sent = again.submit_chat_command(&signed, now());
        assert_eq!(refusal(sent), UNFIT);
        let old = prompt(&again, &command.run_id, carrying("!git status", &signed));
        let old = with(old, json!({"acquire": true}));
        let frame = again.seal_unchecked(&old, now()).unwrap();
        let events = exchange(&mut again, &mut wire, &frame, now(), |e| {
            !errors(e).is_empty()
        });
        assert_eq!(errors(&events), [("forbidden".into(), Some(UNFIT.into()))]);
    }

    /// The session's process changed after the person confirmed: the command was
    /// meant for the one before.
    #[test]
    fn a_chat_command_for_the_process_before_is_not_sent() {
        let world = World::new(&L);
        serve(&world, honest);
        let now = || world.mono();
        let log = world.log(&L);
        let phone = Device::native(&world, "dev-phone", log.clone());
        let mut wire = world.tcp();
        let mut attached = phone.connect(&mut wire).unwrap();
        list(&mut attached, &mut wire, now());
        let request = attached
            .chat_command_request(&log, SES_A, "!ls", now())
            .unwrap();
        let signed = sign(&world, "dev-phone", &request);
        {
            let mut core = world.core.lock().unwrap();
            let session = core.sessions.iter_mut().find(|s| s.session_id == SES_A);
            session.unwrap().process_gen = "22222222-2222-4222-8222-2222222222ff".into();
        }
        list(&mut attached, &mut wire, now());
        assert_eq!(
            refusal(attached.submit_chat_command(&signed, now())),
            "the session's process is another one"
        );
    }

    const UNFIT: &str = "the signature doesn't fit";
    const UNCONFIRMED: &str = "a ! command needs its confirmation";
    const NOT_ALL_FIVE: &str = "a ! command needs all five permissions";

    /// A prompt's submit for `SES_A` as an app builds it for `send`: under the
    /// lease where it holds one.
    fn prompt(attached: &Attached, request_id: &str, payload: Value) -> Value {
        let binding = attached.binding(SES_A, 0).unwrap();
        json!({"type": "session", "data": {"v": 1, "op": "submit",
            "id": atem_client::session::new_id(), "request_id": request_id,
            "kind": "prompt", "binding": binding, "payload": payload}})
    }

    /// `message` with the members `more` in its `data`.
    fn with(mut message: Value, more: Value) -> Value {
        let data = message["data"].as_object_mut().unwrap();
        data.extend(more.as_object().unwrap().clone());
        message
    }

    /// The payload of a `!` command: its text and its statement.
    fn carrying(text: &str, signed: &atem_client::account_key::SignedStatement) -> Value {
        use base64::Engine;
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        json!({"text": text, "command": {
            "statement": b64(&signed.statement), "signature": b64(&signed.signature)}})
    }

    /// chat-v1's submit of `text`, `more` beside it.
    fn chat_v1(attached: &Attached, text: &str, more: Value) -> Value {
        let binding = attached.binding(SES_A, 0).unwrap();
        let generation = binding.target.process_gen.clone();
        let message = json!({"type": "agentChat", "data": {"v": 1, "op": "submit",
            "conversationId": "c1", "agentId": SES_A, "generation": generation,
            "requestId": "r1", "text": text, "binding": binding}});
        with(message, more)
    }

    /// The host lists `host.commands` and `chat.queue`, and gives a device a
    /// scope with all five ops, which it has no use for: it stays a device.
    fn a_device_with_a_scope(world: &World) {
        serve(world, honest);
        world.core.lock().unwrap().welcome_override = Some(|w| {
            w.features.push(COMMANDS_FEATURE.into());
            if w.client_kind == ClientKind::Native {
                w.scope = Some(atem_client::principal::ScopeView {
                    ops: COMMAND_OPS.into_iter().chain([ScopeOp::View]).collect(),
                    hosts: None,
                    sessions: None,
                    groups: None,
                });
            }
        });
    }

    /// None of a device's `!` commands leaves without the statement that says
    /// it, by whatever call: `send`, `submit` or `submit_prompt`, in session-v1
    /// or chat-v1, whatever stands beside it.
    #[test]
    fn a_device_sends_no_unsigned_chat_command() {
        for serves in [|w: &World| serve(w, honest), a_device_with_a_scope] {
            let world = World::new(&L);
            serves(&world);
            let now = || world.mono();
            let log = world.log(&L);
            let phone = Device::native(&world, "dev-phone", log.clone());
            let mut wire = world.tcp();
            let mut attached = phone.connect(&mut wire).unwrap();
            list(&mut attached, &mut wire, now());

            let request = attached
                .chat_command_request(&log, SES_A, "!ls", now())
                .unwrap();
            let id = request.statement().run_id.clone();
            let signed = sign(&world, "dev-phone", &request);
            // The same statement with one thing of it changed. What its signature
            // is worth is the host's to say.
            let other = |edit: fn(&mut Command)| {
                let mut command = request.statement().clone();
                edit(&mut command);
                let request = atem_client::commands::command_request(&log, command).unwrap();
                let statement = request.bytes().to_vec();
                let signature = signed.signature.clone();
                carrying(
                    "!ls",
                    &atem_client::account_key::SignedStatement {
                        statement,
                        signature,
                    },
                )
            };
            fn chat(command: &mut Command) -> &mut atem_client::commands::CommandRun {
                match &mut command.kind {
                    CommandKind::Chat(run) => run,
                    other => panic!("{other:?}"),
                }
            }
            let own = carrying("!ls", &signed);
            let and = |mut payload: Value, field: &str, value: Value| {
                payload[field] = value;
                payload
            };
            let files = json!([RUN]);
            let mut cases = vec![
                (json!({"text": "!ls"}), UNCONFIRMED),
                (json!({"text": " !ls"}), UNCONFIRMED),
                (json!({"text": "\u{2800}!ls"}), UNCONFIRMED),
                (json!({"text": "!ls", "files": files}), UNCONFIRMED),
                (json!({"text": "!ls", "command": null}), "command"),
                (json!({"text": "!ls", "command": {}}), "command"),
                (
                    json!({"text": "!ls", "command": {"statement": "AAAA"}}),
                    "command",
                ),
                (
                    json!({"text": "!ls", "command": {"statement": "?", "signature": "AAAA"}}),
                    "statement",
                ),
                (
                    and(own.clone(), "text", json!(" !ls")),
                    "a ! command starts with the !",
                ),
                (
                    and(own.clone(), "text", json!("ls")),
                    "a ! command starts with the !",
                ),
                (and(own.clone(), "text", json!("!ls -a")), UNFIT),
                (
                    and(own.clone(), "files", files),
                    "a ! command takes no files",
                ),
                (other(|c| c.run_id = OTHER.into()), UNFIT),
                (other(|c| chat(c).session_id = SES_B.into()), UNFIT),
                (other(|c| chat(c).process_gen = OTHER.into()), UNFIT),
                (other(|c| chat(c).text = "!pwd".into()), UNFIT),
                (other(|c| c.channel_id = "0".repeat(32)), UNFIT),
                (other(|c| c.host_id = "host-b".into()), UNFIT),
                (other(|c| c.signer = "dev-mac".into()), UNFIT),
            ];
            cases.push((
                other(|c| c.kind = CommandKind::Run(chat(c).clone())),
                "the statement's kind isn't chat",
            ));
            for (payload, why) in &cases {
                let message = prompt(&attached, &id, payload.clone());
                for more in [
                    json!({}),
                    json!({"acquire": true}),
                    json!({"acquire": true, "takeover": true, "expected_controller": null}),
                ] {
                    let sent = attached.send(&with(message.clone(), more), now());
                    assert_eq!(refusal(sent), *why, "send {payload}");
                }
                let kind = ReceiptKind::Prompt;
                let sent = attached.submit(SES_A, kind, &id, payload.clone(), now());
                assert_eq!(refusal(sent), *why, "submit {payload}");
            }
            // Never one that waits.
            for (payload, why) in [
                (json!({"text": "!ls"}), UNCONFIRMED),
                (own.clone(), "a ! command never waits"),
            ] {
                let waits = json!({"deliver": "queue", "acquire": true});
                let message = with(prompt(&attached, &id, payload), waits);
                assert_eq!(refusal(attached.send(&message, now())), why);
            }
            for text in ["!ls", "\u{3164}!ls"] {
                for deliver in [None, Some(Deliver::Queue)] {
                    let sent = attached.submit_prompt(SES_A, &id, text, &[], deliver, now());
                    assert_eq!(refusal(sent), UNCONFIRMED, "{text:?}");
                }
                // chat-v1 has no place for the statement.
                for more in [json!({}), json!({"command": own["command"].clone()})] {
                    let message = chat_v1(&attached, text, more);
                    assert_eq!(refusal(attached.send(&message, now())), UNCONFIRMED);
                }
            }

            // Everything refused left nothing behind: ordinary messages go, and
            // what looks like a `!` command to no agent does too.
            for text in ["ls", "see !ls", "/config"] {
                let message = prompt(&attached, OTHER, json!({"text": text}));
                assert!(attached.send(&message, now()).is_ok(), "{text:?}");
                let message = chat_v1(&attached, text, json!({}));
                assert!(attached.send(&message, now()).is_ok(), "{text:?}");
            }
        }
    }

    /// An app that builds the submit of a `!` command itself, for a lease it
    /// takes over, sends it with its statement: with `acquire`, with `takeover`
    /// and under the lease, by `send` and by `submit`.
    #[test]
    fn a_device_sends_the_signed_submit_it_built() {
        for serves in [|w: &World| serve(w, honest), a_device_with_a_scope] {
            let world = World::new(&L);
            serves(&world);
            let now = || world.mono();
            let log = world.log(&L);
            let phone = Device::native(&world, "dev-phone", log.clone());
            let mut wire = world.tcp();
            let mut attached = phone.connect(&mut wire).unwrap();
            list(&mut attached, &mut wire, now());
            let controller = json!({"controller_session": OTHER, "lease_epoch": 1});
            let takeover = json!({"acquire": true, "takeover": true,
                "expected_controller": controller});
            for (how, more) in [
                ("acquire", json!({"acquire": true})),
                ("takeover", takeover),
                ("submit_chat_command", json!({})),
                ("lease_epoch", json!({})),
                ("submit", json!({})),
            ] {
                let request = attached
                    .chat_command_request(&log, SES_A, "!ls", now())
                    .unwrap();
                let id = request.statement().run_id.clone();
                let signed = sign(&world, "dev-phone", &request);
                let payload = carrying("!ls", &signed);
                let frame = match how {
                    "submit_chat_command" => {
                        attached.submit_chat_command(&signed, now()).unwrap().1
                    }
                    "submit" => {
                        let kind = ReceiptKind::Prompt;
                        attached.submit(SES_A, kind, &id, payload, now()).unwrap().1
                    }
                    _ => {
                        let message = with(prompt(&attached, &id, payload), more);
                        let held = message["data"]["binding"].get("lease_epoch").is_some();
                        assert_eq!(held, how == "lease_epoch");
                        attached.send(&message, now()).unwrap()
                    }
                };
                let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
                    has_receipt(e, ReceiptState::Completed) || !errors(e).is_empty()
                });
                assert_eq!(errors(&events), [], "{how}");
                assert!(events.iter().all(|e| !matches!(e, Event::Session(m)
                    if matches!(&m.op, Op::Receipt(r) if r.request_id != id))));
            }
        }
    }

    /// A service has nobody to ask: with all five ops its `!` command is a
    /// prompt as any other, without one of them it isn't sent.
    #[test]
    fn a_service_sends_a_chat_command_with_all_five_ops() {
        let world = World::new(&L);
        let now = || world.mono();
        let log = world.log(&L);
        let bot = Device::service(&world, "svc-discord", log.clone());
        let mut wire = world.tcp();
        let mut attached = bot.connect(&mut wire).unwrap();
        list(&mut attached, &mut wire, now());
        let sent = attached.submit_prompt(SES_A, RUN, " !ls", &[], None, now());
        assert_eq!(refusal(sent), "a ! command needs all five permissions");

        world.core.lock().unwrap().authority_override = Some(|authority| {
            if let Some(scope) = authority.scope.as_mut() {
                scope.ops.extend(COMMAND_OPS);
            }
        });
        let mut wire = world.tcp();
        let mut attached = bot.connect(&mut wire).unwrap();
        list(&mut attached, &mut wire, now());
        let (_, frame) = attached
            .submit_prompt(SES_A, RUN, "!ls", &[], None, now())
            .unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            has_receipt(e, ReceiptState::Completed)
        });
        assert_eq!(errors(&events), []);
        // The host's own rules for one that isn't one line.
        let (_, frame) = attached
            .submit_prompt(SES_A, OTHER, "!ls\npwd", &[], None, now())
            .unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            !errors(e).is_empty()
        });
        let one_line = (
            "invalid_request".into(),
            Some("a command is one line".into()),
        );
        assert_eq!(errors(&events), [one_line]);
    }

    /// A service and a browser grant, by whatever call: without all five ops no
    /// `!` command, with them as any prompt, and never with a statement, which
    /// only a device signs.
    #[test]
    fn a_service_and_a_browser_send_a_chat_command_only_with_all_five_ops() {
        let world = World::new(&L);
        let now = || world.mono();
        let log = world.log(&L);
        let bot = Device::service(&world, "svc-discord", log.clone());
        let browser = Device::browser(&world, grant_vector(), log.clone());
        for all_five in [false, true] {
            if all_five {
                world.core.lock().unwrap().authority_override = Some(|authority| {
                    if let Some(scope) = authority.scope.as_mut() {
                        scope.ops.extend(COMMAND_OPS);
                    }
                });
            }
            for device in [&bot, &browser] {
                let mut wire = world.tcp();
                let mut attached = device.connect(&mut wire).unwrap();
                list(&mut attached, &mut wire, now());
                let signed = atem_client::account_key::SignedStatement {
                    statement: vec![0],
                    signature: vec![0; 64],
                };
                let command = prompt(&attached, RUN, carrying("!ls", &signed));
                let message = prompt(&attached, RUN, json!({"text": "!ls"}));
                let message = with(message, json!({"acquire": true}));
                let v1 = chat_v1(&attached, " !ls", json!({}));
                let kind = ReceiptKind::Prompt;
                let text = json!({"text": "!ls"});
                if !all_five {
                    for message in [&message, &v1, &command] {
                        assert_eq!(refusal(attached.send(message, now())), NOT_ALL_FIVE);
                    }
                    let sent = attached.submit(SES_A, kind, RUN, text, now());
                    assert_eq!(refusal(sent), NOT_ALL_FIVE);
                    let sent = attached.submit_prompt(SES_A, RUN, "!ls", &[], None, now());
                    assert_eq!(refusal(sent), NOT_ALL_FIVE);
                    continue;
                }
                assert_eq!(refusal(attached.send(&command, now())), UNFIT);
                let payload = carrying("!ls", &signed);
                let sent = attached.submit(SES_A, kind, RUN, payload, now());
                assert_eq!(refusal(sent), UNFIT);
                attached.send(&v1, now()).unwrap();
                attached.submit(SES_A, kind, OTHER, text, now()).unwrap();
            }
        }
    }

    /// Refused before the person is asked: a text outside the rule, the
    /// switch without `manage`, and a principal that is none of the owner's
    /// devices.
    #[test]
    fn a_request_the_host_would_refuse_is_not_built() {
        // The phone holds `control` without `manage`.
        let entries = ["E1", "E2", "E3", "E4", "E5", "C6_mac"];
        let world = World::new(&entries);
        serve(&world, honest);
        let now = || world.mono();
        let log = world.log(&entries);
        let phone = Device::native(&world, "dev-phone", log.clone());
        let mut wire = world.tcp();
        let mut attached = phone.connect(&mut wire).unwrap();
        list(&mut attached, &mut wire, now());
        assert_eq!(
            refusal(attached.command_run_request(&log, SES_A, "ls \u{202E}", now())),
            "text has a hidden character"
        );
        assert_eq!(
            refusal(attached.commands_on_request(&log, now())),
            "needs manage"
        );
        assert!(
            attached
                .command_run_request(&log, SES_A, "ls", now())
                .is_ok()
        );

        let bot = Device::service(&world, "svc-discord", log.clone());
        let mut wire = world.tcp();
        let attached = bot.connect(&mut wire).unwrap();
        assert_eq!(
            refusal(attached.commands_on_request(&log, now())),
            "only the owner's devices"
        );
    }

    /// An answer that answers nothing asked closes the channel: another
    /// request's `re`, or another run than the one asked for.
    #[test]
    fn an_answer_that_answers_nothing_asked_is_refused() {
        let answers: [Answers; 2] = [
            |_, _, _| vec![Commands::new(Some(OTHER), true).to_json()],
            |data, _, _| {
                let run = run(OTHER, "ls", RunState::Stopped);
                let answer = CommandChanged::new(data["id"].as_str(), SES_A, run);
                vec![answer.unwrap().to_json()]
            },
        ];
        for answers in answers {
            let world = World::new(&L);
            serve(&world, answers);
            let mac = Device::native(&world, "dev-mac", world.log(&L));
            let mut wire = world.tcp();
            let mut attached = mac.connect(&mut wire).unwrap();
            let (_, frame) = attached
                .send_command_stop(SES_A, RUN, world.mono())
                .unwrap();
            wire.send(&frame);
            let reply = wire.recv().expect("the answer");
            assert_eq!(
                attached.on_frame(&reply, world.mono()).err(),
                Some(ConnectError::Malformed("unbound host.commands answer"))
            );
        }
    }

    /// The host's error ends the wait: the same id may go again.
    #[test]
    fn an_error_ends_the_wait() {
        let world = World::new(&L);
        serve(&world, |data, _, _| {
            let error = atem_client::session::r9::SessionError {
                re: data["id"].as_str().map(str::to_owned),
                detail: Some("commands are off on this host".into()),
                ..atem_client::session::r9::SessionError::new("forbidden")
            };
            vec![serde_json::from_slice(&error.to_bytes()).unwrap()]
        });
        let now = || world.mono();
        let mac = Device::native(&world, "dev-mac", world.log(&L));
        let mut wire = world.tcp();
        let mut attached = mac.connect(&mut wire).unwrap();
        let request = CommandsRequest::Open {
            id: RUN.into(),
            session_id: Some(SES_A.into()),
        }
        .to_json();
        let frame = attached.send(&request, now()).unwrap();
        assert_eq!(
            refusal(attached.send(&request, now())),
            "duplicate host.commands request id"
        );
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            error_code(e).is_some()
        });
        assert_eq!(error_code(&events).as_deref(), Some("forbidden"));
        attached.send(&request, now()).unwrap();
    }

    /// At most 64 requests wait at once, and none of them keeps a person from
    /// stopping a run or turning commands off.
    #[test]
    fn a_stop_never_waits_for_a_place() {
        let world = World::new(&L);
        serve(&world, honest);
        let now = || world.mono();
        let mac = Device::native(&world, "dev-mac", world.log(&L));
        let mut attached = mac.connect(&mut world.tcp()).unwrap();
        for _ in 0..70 {
            attached.send_command_stop(SES_A, RUN, now()).unwrap();
        }
        for _ in 0..64 {
            attached.send_command_read(SES_A, RUN, 0, now()).unwrap();
        }
        assert_eq!(
            refusal(attached.send_command_open(None, now())),
            "too many host.commands requests"
        );
        attached.send_command_stop(SES_A, RUN, now()).unwrap();
        attached.send_commands_set(None, now()).unwrap();
    }
}
