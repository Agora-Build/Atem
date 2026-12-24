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
use atem_client::session::wire::{Deliver, Op, ReceiptState};
use atem_client::{KeyId, SignedObject};
use serde_json::{Value, json};
use support::host::{HostConn, HostCore, HostSession};
use support::*;

const WALL: u64 = 1_793_264_001_000;
const ABAB: &str = "h1.b982533d.abababababababababababababababababababababababababababababababab";
const CDCD: &str = "h1.b982533d.cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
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
                project: ABAB.into(),
            },
            HostSession {
                session_id: SES_B.into(),
                process_gen: "33333333-3333-4333-8333-333333333333".into(),
                project: CDCD.into(),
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
    assert_eq!(
        list(&mut b, &mut bw, now()),
        vec![SES_A],
        "only its project"
    );
    let (_, frame) = b
        .submit_prompt(
            SES_A,
            "bbbbbbbb-0000-4000-8000-000000000003",
            "status?",
            None,
            now(),
        )
        .unwrap();
    let ev = exchange(&mut b, &mut bw, &frame, now(), |e| {
        has_receipt(e, ReceiptState::Completed)
    });
    assert!(has_receipt(&ev, ReceiptState::Accepted));
    // Outside its scope: no terminal op, no other project's session.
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

/// `chat.force_send` (session-v1 §6): a prompt marked `deliver:
/// "force_send"` goes only to a host listing the feature, and a hand-built
/// one too (`send`); the receipt a working agent gives it (`delivered
/// while busy`, no `result`) reads as any other.
#[test]
fn a_force_send_goes_only_to_a_host_listing_it() {
    let world = World::new(&L);
    let log = world.log(&L);
    let now = || world.mono();
    let phone = Device::native(&world, "dev-phone", log);
    let mut wire = world.tcp();
    let mut p = phone.connect(&mut wire).unwrap();
    assert!(p.welcome().features.iter().any(|f| f == "chat.force_send"));
    list(&mut p, &mut wire, now());
    let (_, frame) = p
        .submit_prompt(
            SES_A,
            "bbbbbbbb-0000-4000-8000-0000000000f1",
            "also run the linter",
            Some(Deliver::ForceSend),
            now(),
        )
        .unwrap();
    let ev = exchange(&mut p, &mut wire, &frame, now(), |e| {
        has_receipt(e, ReceiptState::Completed)
    });
    assert!(ev.iter().any(|e| matches!(e, Event::Session(m)
        if matches!(&m.op, Op::Receipt(r) if r.state == ReceiptState::Completed
            && r.detail.as_deref() == Some("delivered while busy") && r.result.is_none()))));
    // A hand-built one names a mode whose feature the welcome lists:
    // `queue` (reserved for `chat.queue`) isn't, so it is never sent.
    let binding = serde_json::to_value(p.binding(SES_A, now()).unwrap()).unwrap();
    let hand_built = |deliver: &str| {
        json!({"type": "session", "data": {"v": 1, "op": "submit",
            "id": "11111111-1111-4111-8111-0000000000f9", "binding": binding,
            "request_id": "bbbbbbbb-0000-4000-8000-0000000000f9", "kind": "prompt",
            "payload": {"text": "x"}, "deliver": deliver}})
    };
    assert_eq!(
        p.send(&hand_built("queue"), now()).err(),
        Some(ConnectError::Request("host feature not available"))
    );
    // A host without it is never sent the mark: refused before anything is
    // sealed, and the channel carries on.
    world.core.lock().unwrap().welcome_override =
        Some(|w| w.features.retain(|f| f != "chat.force_send"));
    let mut wire = world.tcp();
    let mut p = phone.connect(&mut wire).unwrap();
    list(&mut p, &mut wire, now());
    assert_eq!(
        p.submit_prompt(
            SES_A,
            "bbbbbbbb-0000-4000-8000-0000000000f2",
            "also run the linter",
            Some(Deliver::ForceSend),
            now(),
        )
        .err(),
        Some(ConnectError::Request("host feature not available"))
    );
    let binding = serde_json::to_value(p.binding(SES_A, now()).unwrap()).unwrap();
    let hand_built = json!({"type": "session", "data": {"v": 1, "op": "submit",
        "id": "11111111-1111-4111-8111-0000000000fa", "binding": binding,
        "request_id": "bbbbbbbb-0000-4000-8000-0000000000fa", "kind": "prompt",
        "payload": {"text": "x"}, "acquire": true, "deliver": "force_send"}});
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

// ------------------------------------------------------- control_records

/// `control_records` (delegated host-work design II.3.1) on the client: sent
/// only to a host that advertised `host.senders`, answered once per record.
mod control_records {
    use super::*;
    use atem_client::control::ControlRecord;
    use atem_client::encoding::b64u;
    use atem_client::session::host_work::SENDERS_FEATURE;
    use atem_client::session::r9::{ControlRecordsResult, MAX_CONTROL_RECORDS};

    /// A host principal's `interrupt_running`, number `n`: the right shape
    /// with a signature that is never verified here.
    fn record(n: u64) -> ControlRecord {
        let body = json!({
            "type": "atem-host-work-control", "v": 1,
            "account_id": "acct-test-1", "genesis_hash": "11".repeat(32),
            "principal": "host:host-a", "signer": "member:dev-mac",
            "action": "interrupt_running", "revoke_seq": 7,
            "record_id": format!("0b9a8c7d-6e5f-4a3b-9c2d-{n:012x}"),
            "issued_at": 1_793_620_800_000u64,
            "about": {"by": "owner"},
        });
        ControlRecord::parse(
            json!({"body": body, "sig": b64u(&[7u8; 64])})
                .to_string()
                .as_bytes(),
        )
        .unwrap()
    }

    /// A service's record: well formed, but it travels only in its
    /// Station's feed, never on a channel.
    fn service_record() -> ControlRecord {
        let body = json!({
            "type": "atem-host-work-control", "v": 1,
            "account_id": "acct-test-1", "genesis_hash": "11".repeat(32),
            "origin": "https://station-dev.agora.build",
            "feed_id": "6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b",
            "principal": "service:svc-discord", "principal_key": "22".repeat(32),
            "signer": "member:dev-mac",
            "action": "revoke", "interrupt_running": false,
            "record_id": "0b9a8c7d-6e5f-4a3b-9c2d-0000000000ff",
            "issued_at": 1_793_620_800_000u64,
            "about": {"integration_id": "i-01jc5zq9x8w7v6t5s4r3q2p1n0", "by": "owner"},
        });
        ControlRecord::parse(
            json!({"body": body, "sig": b64u(&[7u8; 64])})
                .to_string()
                .as_bytes(),
        )
        .unwrap()
    }

    fn advertise_senders(world: &World) {
        world.core.lock().unwrap().welcome_override =
            Some(|w| w.features.push(SENDERS_FEATURE.into()));
    }

    /// The `control_records_result` a family event carries, if it is one.
    fn result_of(events: &[Event]) -> Option<Value> {
        events.iter().find_map(|e| match e {
            Event::Family(f) => f
                .data
                .clone()
                .filter(|d| d["op"] == "control_records_result"),
            _ => None,
        })
    }

    /// A host that doesn't advertise `host.senders` is never sent the op: the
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
                .any(|f| f == SENDERS_FEATURE)
        );
        assert_eq!(
            attached.send_control_records(&[record(1)], now()).err(),
            Some(ConnectError::Request("host feature not available"))
        );
        assert_eq!(list(&mut attached, &mut wire, now()), vec![SES_A, SES_B]);
        // Refused for what the op is, too: none, or too many.
        advertise_senders(&world);
        let mut wire = world.tcp();
        let mut attached = phone.connect(&mut wire).unwrap();
        assert_eq!(
            attached.send_control_records(&[], now()).err(),
            Some(ConnectError::Request("no records"))
        );
        let many: Vec<_> = (1..=MAX_CONTROL_RECORDS as u64 + 1).map(record).collect();
        assert_eq!(
            attached.send_control_records(&many, now()).err(),
            Some(ConnectError::Request("too many records"))
        );
        // A service's record isn't carried on a channel, alone or mixed.
        for records in [vec![service_record()], vec![record(1), service_record()]] {
            assert_eq!(
                attached.send_control_records(&records, now()).err(),
                Some(ConnectError::Request("not a host principal's record"))
            );
        }
        assert_eq!(list(&mut attached, &mut wire, now()), vec![SES_A, SES_B]);
    }

    /// With the feature, the op is answered once per record, in order, and
    /// the result reaches the app as a session family message.
    #[test]
    fn control_records_are_answered_per_record() {
        let world = World::new(&L);
        let now = || world.mono();
        advertise_senders(&world);
        let phone = Device::native(&world, "dev-phone", world.log(&L));
        let mut wire = world.tcp();
        let mut attached = phone.connect(&mut wire).unwrap();
        assert!(
            attached
                .welcome()
                .features
                .iter()
                .any(|f| f == SENDERS_FEATURE)
        );
        let records = [record(1), record(2), record(3)];
        let (id, frame) = attached.send_control_records(&records, now()).unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            result_of(e).is_some()
        });
        let data = result_of(&events).unwrap();
        assert_eq!(data["re"], id);
        let results = data["results"].as_array().unwrap();
        assert_eq!(results.len(), 3);
        for (r, record) in results.iter().zip(&records) {
            assert_eq!(r["record_id"], record.record_id());
            assert_eq!(r["result"], "pending");
            assert_eq!(
                r["effects"],
                json!([{"effect": "interrupt", "result": "pending"}])
            );
        }
        // The same records again are a new request, answered again.
        let (id2, frame) = attached.send_control_records(&records, now()).unwrap();
        assert_ne!(id, id2);
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            result_of(e).is_some()
        });
        assert_eq!(result_of(&events).unwrap()["re"], id2);
    }

    /// A result that answers nothing the client asked is a malformed host
    /// message: another request, another record order, other records,
    /// fewer results.
    #[test]
    fn a_result_that_answers_nothing_asked_is_refused() {
        type Rewrite = fn(&mut ControlRecordsResult);
        let cases: [(Rewrite, &str); 4] = [
            (|r| r.results.reverse(), "reversed"),
            (
                |r| r.results[0].record_id = record(9).record_id().to_owned(),
                "another record",
            ),
            (|r| r.results.truncate(1), "fewer results"),
            (
                |r| r.re = "aaaaaaaa-0000-4000-8000-0000000000f1".into(),
                "another request",
            ),
        ];
        for (rewrite, why) in cases {
            let world = World::new(&L);
            let now = || world.mono();
            advertise_senders(&world);
            world.core.lock().unwrap().control_records_override = Some(rewrite);
            let phone = Device::native(&world, "dev-phone", world.log(&L));
            let mut wire = world.tcp();
            let mut attached = phone.connect(&mut wire).unwrap();
            let (_, frame) = attached
                .send_control_records(&[record(1), record(2)], now())
                .unwrap();
            wire.send(&frame);
            let reply = wire.recv().expect("a reply");
            assert_eq!(
                attached.on_frame(&reply, now()).err(),
                Some(ConnectError::Malformed("unbound control records result")),
                "{why}"
            );
        }
    }

    /// The generic `send` (what the bindings' `send_json` calls) holds a
    /// `control_records` message to the same rules as the method: the
    /// advertised feature, the host's own reading of the message, a fresh
    /// id, and its request tracked, so its result is taken.
    #[test]
    fn the_generic_send_is_checked_like_the_method() {
        use atem_client::session::r9::control_records_op;
        const MINE: &str = "aaaaaaaa-0000-4000-8000-0000000000f2";
        let world = World::new(&L);
        let now = || world.mono();
        let phone = Device::native(&world, "dev-phone", world.log(&L));
        // No feature: nothing is sealed.
        let mut wire = world.tcp();
        let mut attached = phone.connect(&mut wire).unwrap();
        let message = control_records_op(MINE, &[record(1)]).unwrap();
        assert_eq!(
            attached.send(&message, now()).err(),
            Some(ConnectError::Request("host feature not available"))
        );
        assert_eq!(list(&mut attached, &mut wire, now()), vec![SES_A, SES_B]);
        // With it: a hand-built message is read as the host reads it.
        advertise_senders(&world);
        let mut wire = world.tcp();
        let mut attached = phone.connect(&mut wire).unwrap();
        let mut bad = message.clone();
        bad["data"]["records"][0]["body"]["action"] = json!("pause");
        assert_eq!(
            attached.send(&bad, now()).err(),
            Some(ConnectError::Request("not a control record"))
        );
        let mut bad = message.clone();
        bad["data"]["id"] = json!("not-a-uuid");
        assert_eq!(
            attached.send(&bad, now()).err(),
            Some(ConnectError::Request("not a control_records message"))
        );
        // A good one goes, and its result is taken (it was tracked); the id
        // can't be used again while it waits.
        let frame = attached.send(&message, now()).unwrap();
        assert_eq!(
            attached.send(&message, now()).err(),
            Some(ConnectError::Request("duplicate control records id"))
        );
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            result_of(e).is_some()
        });
        assert_eq!(result_of(&events).unwrap()["re"], MINE);
        // Answered: the id is free again.
        let frame = attached.send(&message, now()).unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            result_of(e).is_some()
        });
        assert_eq!(result_of(&events).unwrap()["re"], MINE);
    }

    /// One `id` is one pending request, across the three request maps a
    /// channel keeps (host work, `control_records`, `host_enc_key_get`): an
    /// id waiting in one is refused in the others, so an `error{re}` can
    /// only ever name one request.
    #[test]
    fn an_id_pending_in_one_request_map_is_refused_in_the_others() {
        use atem_client::session::host_work::WORK_FEATURE;
        use atem_client::session::r9::{control_records_op, host_enc_key_get};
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
        // A host_enc_key_get holds the id: the other two families refuse it.
        attached.send(&host_enc_key_get(SHARED), now()).unwrap();
        assert_eq!(
            attached
                .send(&control_records_op(SHARED, &[record(1)]).unwrap(), now())
                .err(),
            Some(ConnectError::Request("duplicate control records id"))
        );
        assert_eq!(
            attached.send(&work_query, now()).err(),
            Some(ConnectError::Request("duplicate host work message id"))
        );
        // A control_records request holds another id: the other two refuse it.
        let other = "aaaaaaaa-0000-4000-8000-0000000000f6";
        attached
            .send(&control_records_op(other, &[record(2)]).unwrap(), now())
            .unwrap();
        assert_eq!(
            attached.send(&host_enc_key_get(other), now()).err(),
            Some(ConnectError::Request("duplicate host enc key id"))
        );
        let mut query = work_query.clone();
        query["data"]["id"] = json!(other);
        assert_eq!(
            attached.send(&query, now()).err(),
            Some(ConnectError::Request("duplicate host work message id"))
        );
        // A host-work request holds a third: the other two refuse it.
        let third = "aaaaaaaa-0000-4000-8000-0000000000f7";
        let mut query = work_query.clone();
        query["data"]["id"] = json!(third);
        attached.send(&query, now()).unwrap();
        assert_eq!(
            attached.send(&host_enc_key_get(third), now()).err(),
            Some(ConnectError::Request("duplicate host enc key id"))
        );
        assert_eq!(
            attached
                .send(&control_records_op(third, &[record(3)]).unwrap(), now())
                .err(),
            Some(ConnectError::Request("duplicate control records id"))
        );
    }

    /// At most 64 requests wait for their answers; an answer, or an error
    /// for the request, frees its place.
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
        // Answered.
        let phone = Device::native(&world, "dev-phone", log.clone());
        let mut wire = world.tcp();
        let mut attached = phone.connect(&mut wire).unwrap();
        for n in 1..=64 {
            let (_, frame) = attached.send_control_records(&[record(n)], now()).unwrap();
            wire.send(&frame);
        }
        assert_eq!(
            attached.send_control_records(&[record(65)], now()).err(),
            Some(ConnectError::Request("too many control records requests"))
        );
        drain(&mut attached, &mut wire, 64);
        let (_, frame) = attached.send_control_records(&[record(65)], now()).unwrap();
        wire.send(&frame);
        drain(&mut attached, &mut wire, 1);
        // Refused by the host (a service is no native): an error with `re`
        // frees the place too.
        let bot = Device::service(&world, "svc-discord", log);
        let mut wire = world.tcp();
        let mut attached = bot.connect(&mut wire).unwrap();
        for n in 1..=64 {
            let (_, frame) = attached.send_control_records(&[record(n)], now()).unwrap();
            wire.send(&frame);
        }
        drain(&mut attached, &mut wire, 64);
        let (_, frame) = attached.send_control_records(&[record(65)], now()).unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            error_code(e).is_some()
        });
        assert_eq!(error_code(&events).as_deref(), Some("forbidden"));
    }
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
    use support::host::StandInUnlock;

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
        b"an atem-unlock-request-v1 statement".to_vec()
    }

    /// The host lists `host.unlock` and asks about `UNLOCK`.
    fn serve_unlock(world: &World) {
        let mut core = world.core.lock().unwrap();
        core.welcome_override = Some(|w| w.features.push(UNLOCK_FEATURE.into()));
        core.unlock_listed = true;
        core.unlock_memo.asked(UNLOCK, EXPIRES);
        core.unlocks.insert(
            UNLOCK.into(),
            StandInUnlock {
                request: request(),
                signature: [9; 64],
                open: true,
            },
        );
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

/// `work_interrupt` and `work_resolve` (delegated host-work design I.4.5)
/// on the client: host-work requests of `host.delegated`, sent only to a
/// host that advertised it, read as the host reads them, and tracked until
/// the host answers.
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

mod delegated_work_ops {
    use super::*;
    use atem_client::session::host_work::DELEGATED_FEATURE;

    const MINE: &str = "aaaaaaaa-0000-4000-8000-0000000000e1";
    const TASK: &str = "aaaaaaaa-0000-4000-8000-0000000000e2";

    /// The message an app builds for `op`, for the host `attached` is on.
    fn message(attached: &Attached, id: &str, op: &str) -> Value {
        let w = attached.welcome();
        let mut data = json!({
            "v": 1, "id": id, "op": op, "task_id": TASK,
            "host": {
                "account_id": w.account_id,
                "atem_device_id": w.atem_device_id,
                "host_trust_gen": w.host_trust_gen,
            },
        });
        if op == "work_resolve" {
            data["resolution"] = json!({"kind": "failed", "detail": "agent exited"});
        }
        json!({"type": "session", "data": data})
    }

    fn advertise_delegated(world: &World) {
        world.core.lock().unwrap().welcome_override =
            Some(|w| w.features.push(DELEGATED_FEATURE.into()));
    }

    /// A host that doesn't advertise `host.delegated` is never sent either
    /// op: the request fails before anything is sealed, so the channel
    /// carries on (its next record is the next in sequence).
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
                .any(|f| f == DELEGATED_FEATURE)
        );
        for op in ["work_interrupt", "work_resolve"] {
            let sent = message(&attached, MINE, op);
            assert_eq!(
                attached.send(&sent, now()).err(),
                Some(ConnectError::Request("host feature not available")),
                "{op}"
            );
        }
        assert_eq!(list(&mut attached, &mut wire, now()), vec![SES_A, SES_B]);

        // With the feature the same messages go (the host's own reading of
        // them first), each once while it waits for its answer.
        advertise_delegated(&world);
        let mut wire = world.tcp();
        let mut attached = phone.connect(&mut wire).unwrap();
        assert!(
            attached
                .welcome()
                .features
                .iter()
                .any(|f| f == DELEGATED_FEATURE)
        );
        let interrupt = message(&attached, MINE, "work_interrupt");
        attached.send(&interrupt, now()).unwrap();
        assert_eq!(
            attached.send(&interrupt, now()).err(),
            Some(ConnectError::Request("duplicate host work message id"))
        );
        let resolve = message(
            &attached,
            "aaaaaaaa-0000-4000-8000-0000000000e3",
            "work_resolve",
        );
        attached.send(&resolve, now()).unwrap();
        // Refused for what they are: another host's, or not what the host
        // would read.
        let mut stale = message(
            &attached,
            "aaaaaaaa-0000-4000-8000-0000000000e4",
            "work_resolve",
        );
        stale["data"]["host"]["host_trust_gen"] = json!(99);
        assert_eq!(
            attached.send(&stale, now()).err(),
            Some(ConnectError::Request("stale host target"))
        );
        let mut bad = message(
            &attached,
            "aaaaaaaa-0000-4000-8000-0000000000e5",
            "work_resolve",
        );
        bad["data"]["resolution"] = json!({"kind": "done"});
        assert_eq!(
            attached.send(&bad, now()).err(),
            Some(ConnectError::Request("invalid_request"))
        );
        let mut extra = message(
            &attached,
            "aaaaaaaa-0000-4000-8000-0000000000e6",
            "work_interrupt",
        );
        extra["data"]["resolution"] = json!({"kind": "failed", "detail": "x"});
        assert_eq!(
            attached.send(&extra, now()).err(),
            Some(ConnectError::Request("invalid_request"))
        );
    }

    /// `work_interrupt` with `rollback` (`host.interrupt_rollback`; owner
    /// decision 2026-12-15, for Astation's agreement): sent only to a host
    /// whose welcome lists it beside `host.delegated`; refused before
    /// anything is sealed otherwise, while the same interrupt without
    /// `rollback` goes. A `rollback` naming the interrupted task itself is
    /// no request the host reads.
    #[test]
    fn a_rollback_goes_only_to_a_host_listing_it() {
        use atem_client::session::host_work::INTERRUPT_ROLLBACK_FEATURE;
        const ROLLBACK: &str = "aaaaaaaa-0000-4000-8000-0000000000f1";
        let world = World::new(&L);
        let log = world.log(&L);
        let now = || world.mono();
        let phone = Device::native(&world, "dev-phone", log);
        advertise_delegated(&world);
        let mut wire = world.tcp();
        let mut attached = phone.connect(&mut wire).unwrap();
        let with_rollback = |attached: &Attached, id: &str, rollback: &str| {
            let mut m = message(attached, id, "work_interrupt");
            m["data"]["rollback"] = json!({"task_id": rollback});
            m
        };
        let asked = with_rollback(&attached, MINE, ROLLBACK);
        assert_eq!(
            attached.send(&asked, now()).err(),
            Some(ConnectError::Request("host feature not available"))
        );
        attached
            .send(&message(&attached, MINE, "work_interrupt"), now())
            .unwrap();

        world.core.lock().unwrap().welcome_override = Some(|w| {
            w.features
                .extend([DELEGATED_FEATURE, INTERRUPT_ROLLBACK_FEATURE].map(String::from))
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

    /// Host-work-v1 §11.2 (Astation's asks, #120 comments 7028723996 and
    /// 7082465179): the owner's `work_query`, `reply_query`,
    /// `work_interrupt` and `work_resolve` go naming a host sender's
    /// selector task (its UUID v5, §11.5), and are tracked as any;
    /// `work_cancel` and `work_complete` naming one, or any op naming an id
    /// that is no lowercase UUID v4 or v5, are refused before anything is
    /// sealed. Whose task the id is, the host decides.
    #[test]
    fn the_owners_ops_go_naming_a_selector_task() {
        const SELECTOR: &str = "80160896-4fcd-5e6e-adac-98bac5497321";
        let world = World::new(&L);
        let log = world.log(&L);
        let now = || world.mono();
        // A host that serves host work, replies and `host.delegated`.
        world.core.lock().unwrap().welcome_override = Some(|w| {
            use atem_client::session::host_work::{REPLY_FEATURE, WORK_FEATURE};
            w.features
                .extend([DELEGATED_FEATURE, WORK_FEATURE, REPLY_FEATURE].map(String::from))
        });
        let mac = Device::native(&world, "dev-phone", log);
        let mut wire = world.tcp();
        let mut attached = mac.connect(&mut wire).unwrap();
        // Sealed only: what the host makes of each is the runtime's tests'.
        let named = |attached: &Attached, n: u8, op: &str, task: &str| {
            let mut m = message(
                attached,
                &format!("aaaaaaaa-0000-4000-8000-0000000001{n:02x}"),
                op,
            );
            m["data"]["task_id"] = json!(task);
            if op == "work_complete" {
                let text = "done";
                m["data"]["result"] = json!({"kind": "vault", "id": "v-done:1", "version": 1,
                    "text": text, "digest": atem_client::session::host_work::digest(text.as_bytes())});
            }
            m
        };
        for (n, op) in [
            (1, "work_query"),
            (2, "work_interrupt"),
            (3, "work_resolve"),
            (4, "reply_query"),
        ] {
            let sent = named(&attached, n, op, SELECTOR);
            attached
                .send(&sent, now())
                .unwrap_or_else(|e| panic!("{op}: {e:?}"));
            assert_eq!(
                attached.send(&sent, now()).err(),
                Some(ConnectError::Request("duplicate host work message id")),
                "{op}: tracked until answered"
            );
            let upper = named(&attached, n + 0x10, op, &SELECTOR.to_uppercase());
            assert_eq!(
                attached.send(&upper, now()).err(),
                Some(ConnectError::Request("invalid_request")),
                "{op}"
            );
        }
        for (n, op) in [(0x22, "work_cancel"), (0x23, "work_complete")] {
            assert_eq!(
                attached
                    .send(&named(&attached, n, op, SELECTOR), now())
                    .err(),
                Some(ConnectError::Request("invalid_request")),
                "{op}"
            );
            // The same request naming a UUID v4 goes: the id is what is
            // refused.
            attached
                .send(&named(&attached, n + 0x10, op, TASK), now())
                .unwrap_or_else(|e| panic!("{op} naming a UUID v4: {e:?}"));
        }
    }
}

/// `alert_list` (delegated host-work design I.4.6) on the client: a host-work
/// request of `host.alerts`, sent only to a host that advertised it, read as
/// the host reads it, and tracked until the host answers.
mod alert_list_op {
    use super::*;
    use atem_client::session::host_work::ALERTS_FEATURE;

    const MINE: &str = "aaaaaaaa-0000-4000-8000-0000000000f1";

    /// The message an app builds, for the host `attached` is on.
    fn message(attached: &Attached, id: &str, after: Option<&str>) -> Value {
        let w = attached.welcome();
        let mut data = json!({
            "v": 1, "id": id, "op": "alert_list",
            "host": {
                "account_id": w.account_id,
                "atem_device_id": w.atem_device_id,
                "host_trust_gen": w.host_trust_gen,
            },
        });
        if let Some(after) = after {
            data["after"] = json!(after);
        }
        json!({"type": "session", "data": data})
    }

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
                .any(|f| f == ALERTS_FEATURE)
        );
        let sent = message(&attached, MINE, None);
        assert_eq!(
            attached.send(&sent, now()).err(),
            Some(ConnectError::Request("host feature not available"))
        );
        // The channel carries on: nothing was sealed.
        assert_eq!(list(&mut attached, &mut wire, now()), vec![SES_A, SES_B]);

        // With the feature the same message goes, once while it waits.
        world.core.lock().unwrap().welcome_override =
            Some(|w| w.features.push(ALERTS_FEATURE.into()));
        let mut wire = world.tcp();
        let mut attached = phone.connect(&mut wire).unwrap();
        assert!(
            attached
                .welcome()
                .features
                .iter()
                .any(|f| f == ALERTS_FEATURE)
        );
        let sent = message(&attached, MINE, None);
        attached.send(&sent, now()).unwrap();
        assert_eq!(
            attached.send(&sent, now()).err(),
            Some(ConnectError::Request("duplicate host work message id"))
        );
        // A cursor is the id of an alert (a UUID v4); another host's target
        // or anything the host wouldn't read is refused before sealing.
        let after = message(
            &attached,
            "aaaaaaaa-0000-4000-8000-0000000000f2",
            Some("aaaaaaaa-0000-4000-8000-0000000000f3"),
        );
        attached.send(&after, now()).unwrap();
        let bad = message(
            &attached,
            "aaaaaaaa-0000-4000-8000-0000000000f4",
            Some("not-an-alert"),
        );
        assert_eq!(
            attached.send(&bad, now()).err(),
            Some(ConnectError::Request("invalid_request"))
        );
        let mut stale = message(&attached, "aaaaaaaa-0000-4000-8000-0000000000f5", None);
        stale["data"]["host"]["host_trust_gen"] = json!(99);
        assert_eq!(
            attached.send(&stale, now()).err(),
            Some(ConnectError::Request("stale host target"))
        );
        let mut extra = message(&attached, "aaaaaaaa-0000-4000-8000-0000000000f6", None);
        extra["data"]["limit"] = json!(10);
        assert_eq!(
            attached.send(&extra, now()).err(),
            Some(ConnectError::Request("invalid_request"))
        );
    }
}

/// `host_routes` (feature `host.routes`; agreed with Astation, #120 comment
/// 7370905131) on the client: a host-work request under the `notify` op,
/// sent only to a host that lists the feature, read as the host reads it (a
/// session named by both of its ids or by none), tracked until the host
/// answers, and its `routes` result taken only when it reads and answers:
/// asked for one session, every route lists that session at the process
/// generation asked. The host here is a stand-in (one route every session
/// matches); which routes and sessions a caller gets is the runtime's.
mod host_routes_op {
    use super::*;
    use atem_client::session::host_work::{ROUTES_FEATURE, RouteInfo};

    const MINE: &str = "aaaaaaaa-0000-4000-8000-0000000000d1";
    const GEN_A: &str = "22222222-2222-4222-8222-222222222222";
    const GEN_B: &str = "33333333-3333-4333-8333-333333333333";

    /// The message an app builds, for the host `attached` is on, naming
    /// `session` (its id and process generation) if any.
    fn message(attached: &Attached, id: &str, session: Option<(&str, &str)>) -> Value {
        let w = attached.welcome();
        let mut data = json!({
            "v": 1, "id": id, "op": "host_routes",
            "host": {
                "account_id": w.account_id,
                "atem_device_id": w.atem_device_id,
                "host_trust_gen": w.host_trust_gen,
            },
        });
        if let Some((session_id, process_gen)) = session {
            data["session_id"] = json!(session_id);
            data["process_gen"] = json!(process_gen);
        }
        json!({"type": "session", "data": data})
    }

    fn advertise_routes(world: &World) {
        world.core.lock().unwrap().welcome_override =
            Some(|w| w.features.push(ROUTES_FEATURE.into()));
    }

    /// The `routes` result a family event carries, if it is one.
    fn routes_of(events: &[Event]) -> Option<Vec<RouteInfo>> {
        events.iter().find_map(|e| match e {
            Event::Family(f) => f
                .data
                .as_ref()
                .filter(|d| d["op"] == "host_work_result" && d["result"]["kind"] == "routes")
                .map(|d| serde_json::from_value(d["result"]["routes"].clone()).unwrap()),
            _ => None,
        })
    }

    fn ids(route: &RouteInfo) -> Vec<(&str, &str)> {
        route
            .sessions
            .iter()
            .map(|s| (s.session_id.as_str(), s.process_gen.as_str()))
            .collect()
    }

    /// A host that doesn't list `host.routes` is never sent the request: it
    /// fails before anything is sealed, so the channel carries on.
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
                .any(|f| f == ROUTES_FEATURE)
        );
        assert_eq!(
            attached.send(&message(&attached, MINE, None), now()).err(),
            Some(ConnectError::Request("host feature not available"))
        );
        assert_eq!(list(&mut attached, &mut wire, now()), vec![SES_A, SES_B]);
    }

    /// A native member holding `control` reads its routes, then the routes
    /// of one session; each request goes once while it waits, and what the
    /// host wouldn't read is refused before sealing.
    #[test]
    fn a_native_with_control_reads_its_routes() {
        let world = World::new(&L);
        advertise_routes(&world);
        let log = world.log(&L);
        let now = || world.mono();
        let phone = Device::native(&world, "dev-phone", log);
        let mut wire = world.tcp();
        let mut attached = phone.connect(&mut wire).unwrap();
        let all = message(&attached, MINE, None);
        let frame = attached.send(&all, now()).unwrap();
        assert_eq!(
            attached.send(&all, now()).err(),
            Some(ConnectError::Request("duplicate host work message id"))
        );
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            routes_of(e).is_some()
        });
        let routes = routes_of(&events).unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!((routes[0].id.as_str(), routes[0].revision), ("backend", 1));
        assert_eq!(ids(&routes[0]), vec![(SES_A, GEN_A), (SES_B, GEN_B)]);
        // Answered: the id is free again.
        let frame = attached.send(&all, now()).unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            routes_of(e).is_some()
        });
        assert_eq!(routes_of(&events).unwrap(), routes);

        // One session, by both of its ids.
        let one = message(
            &attached,
            "aaaaaaaa-0000-4000-8000-0000000000d2",
            Some((SES_B, GEN_B)),
        );
        let frame = attached.send(&one, now()).unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            routes_of(e).is_some()
        });
        assert!(routes_of(&events).unwrap()[0].lists(SES_B, GEN_B));
        // Another process generation of it: the host's `forbidden`.
        let other = message(
            &attached,
            "aaaaaaaa-0000-4000-8000-0000000000d3",
            Some((SES_B, GEN_A)),
        );
        let frame = attached.send(&other, now()).unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            error_code(e).is_some()
        });
        assert_eq!(error_code(&events).as_deref(), Some("forbidden"));

        // Refused before sealing: one id without the other, a `null`, an
        // id out of its form, a field the request doesn't have, another
        // host's target.
        let refused = |edit: fn(&mut Value)| {
            let mut m = message(
                &attached,
                "aaaaaaaa-0000-4000-8000-0000000000d4",
                Some((SES_A, GEN_A)),
            );
            edit(&mut m["data"]);
            m
        };
        for (what, sent) in [
            (
                "a session without its process generation",
                refused(|d| {
                    d.as_object_mut().unwrap().remove("process_gen");
                }),
            ),
            (
                "a process generation without its session",
                refused(|d| {
                    d.as_object_mut().unwrap().remove("session_id");
                }),
            ),
            (
                "null",
                refused(|d| {
                    d["session_id"] = Value::Null;
                    d["process_gen"] = Value::Null;
                }),
            ),
            (
                "an uppercase session id",
                refused(|d| d["session_id"] = json!("ses-AAAAAAAAAAAA")),
            ),
            (
                "a process generation that is no UUID v4",
                refused(|d| d["process_gen"] = json!("80160896-4fcd-5e6e-adac-98bac5497321")),
            ),
            (
                "a route named",
                refused(|d| d["route_id"] = json!("backend")),
            ),
        ] {
            assert_eq!(
                attached.send(&sent, now()).err(),
                Some(ConnectError::Request("invalid_request")),
                "{what}"
            );
        }
        let mut stale = message(&attached, "aaaaaaaa-0000-4000-8000-0000000000d5", None);
        stale["data"]["host"]["host_trust_gen"] = json!(99);
        assert_eq!(
            attached.send(&stale, now()).err(),
            Some(ConnectError::Request("stale host target"))
        );
    }

    /// A service without `notify` in its ops gets `forbidden`, before
    /// anything is read (the one authority check, `notify`).
    #[test]
    fn a_service_without_notify_is_forbidden() {
        let world = World::new(&L);
        advertise_routes(&world);
        let log = world.log(&L);
        let now = || world.mono();
        let bot = Device::service(&world, "svc-discord", log);
        let mut wire = world.tcp();
        let mut attached = bot.connect(&mut wire).unwrap();
        let frame = attached
            .send(&message(&attached, MINE, None), now())
            .unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            error_code(e).is_some()
        });
        assert_eq!(error_code(&events).as_deref(), Some("forbidden"));
    }

    /// A scoped caller reads only the sessions its scope covers, and a
    /// session it names outside it is the host's `forbidden`: here
    /// `svc-discord` (a `projects` scope covering `SES_A`'s project only),
    /// granted `notify` as an entry would, through the stand-in's scope
    /// filter (`HostCore::in_scope`, the shared core's `session_in_scope`).
    #[test]
    fn a_scoped_service_reads_only_the_sessions_in_its_scope() {
        let world = World::new(&L);
        advertise_routes(&world);
        world.core.lock().unwrap().authority_override = Some(|a| {
            a.scope
                .as_mut()
                .expect("a service's scope")
                .ops
                .insert(atem_client::principal::Op::Notify);
        });
        let log = world.log(&L);
        let now = || world.mono();
        let bot = Device::service(&world, "svc-discord", log);
        let mut wire = world.tcp();
        let mut attached = bot.connect(&mut wire).unwrap();
        let frame = attached
            .send(&message(&attached, MINE, None), now())
            .unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            routes_of(e).is_some()
        });
        let routes = routes_of(&events).unwrap();
        assert_eq!(ids(&routes[0]), vec![(SES_A, GEN_A)]);
        let mine = message(
            &attached,
            "aaaaaaaa-0000-4000-8000-0000000000d6",
            Some((SES_A, GEN_A)),
        );
        let frame = attached.send(&mine, now()).unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            routes_of(e).is_some()
        });
        assert!(routes_of(&events).unwrap()[0].lists(SES_A, GEN_A));
        let other = message(
            &attached,
            "aaaaaaaa-0000-4000-8000-0000000000d7",
            Some((SES_B, GEN_B)),
        );
        let frame = attached.send(&other, now()).unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            error_code(e).is_some()
        });
        assert_eq!(error_code(&events).as_deref(), Some("forbidden"));
    }

    /// Asked for one session, a result with a route that doesn't list it (or
    /// lists it at another process generation) answers nothing: the
    /// connection refuses it as any unbound result. So does a result the
    /// reader refuses (routes out of order).
    #[test]
    fn a_result_that_answers_nothing_is_refused() {
        // Unbound: it reads, and answers nothing asked; out of order: it
        // doesn't read.
        let (unbound, invalid) = ("unbound host work result", "invalid host work result");
        for (what, rewrite, refused) in [
            (
                "the session left out",
                (|routes: &mut Vec<RouteInfo>| routes[0].sessions.clear())
                    as fn(&mut Vec<RouteInfo>),
                unbound,
            ),
            (
                "another process generation",
                |routes| {
                    for s in &mut routes[0].sessions {
                        s.process_gen = "44444444-4444-4444-8444-444444444444".into();
                    }
                },
                unbound,
            ),
            (
                "routes out of order",
                |routes| {
                    let mut first = routes[0].clone();
                    first.id = "zzz".into();
                    routes.insert(0, first);
                },
                invalid,
            ),
        ] {
            let world = World::new(&L);
            advertise_routes(&world);
            world.core.lock().unwrap().host_routes_override = Some(rewrite);
            let log = world.log(&L);
            let now = || world.mono();
            let phone = Device::native(&world, "dev-phone", log);
            let mut wire = world.tcp();
            let mut attached = phone.connect(&mut wire).unwrap();
            let frame = attached
                .send(&message(&attached, MINE, Some((SES_A, GEN_A))), now())
                .unwrap();
            wire.send(&frame);
            let reply = wire.recv().expect("a reply");
            assert_eq!(
                attached.on_frame(&reply, now()).err(),
                Some(ConnectError::Malformed(refused)),
                "{what}"
            );
        }
    }

    // The workspace form (Astation's choice, #120 comment 7476817767):
    // `include_workspace: true`, answered by `workspace_routes`, each session
    // with its `workspace_id`; asked only of a host listing `host.routes` and
    // `host.workspaces`.

    fn opted(attached: &Attached, id: &str, session: Option<(&str, &str)>) -> Value {
        let mut m = message(attached, id, session);
        m["data"]["include_workspace"] = json!(true);
        m
    }

    fn advertise_workspace_routes(world: &World) {
        world.core.lock().unwrap().welcome_override = Some(|w| {
            w.features.push(ROUTES_FEATURE.into());
            w.features
                .push(atem_client::session::workspace::WORKSPACES_FEATURE.into());
        });
    }

    /// The `workspace_routes` result a family event carries, if it is one.
    fn workspace_routes_of(
        events: &[Event],
    ) -> Option<Vec<atem_client::session::host_work::WorkspaceRouteInfo>> {
        events.iter().find_map(|e| match e {
            Event::Family(f) => f
                .data
                .as_ref()
                .filter(|d| {
                    d["op"] == "host_work_result" && d["result"]["kind"] == "workspace_routes"
                })
                .map(|d| serde_json::from_value(d["result"]["routes"].clone()).unwrap()),
            _ => None,
        })
    }

    /// A host that lists `host.routes` but not `host.workspaces` (a v0.12
    /// host), or the reverse, is never sent the workspace form: it fails
    /// before anything is sealed, the ordinary form still goes, and its
    /// reply is the ordinary one.
    #[test]
    fn the_workspace_form_is_never_sent_without_both_features() {
        use atem_client::session::host_work::workspace_routes_allowed;
        // `host.routes` alone.
        let world = World::new(&L);
        advertise_routes(&world);
        let log = world.log(&L);
        let now = || world.mono();
        let phone = Device::native(&world, "dev-phone", log);
        let mut wire = world.tcp();
        let mut attached = phone.connect(&mut wire).unwrap();
        assert!(!workspace_routes_allowed(&attached.welcome().features));
        for session in [None, Some((SES_A, GEN_A))] {
            assert_eq!(
                attached.send(&opted(&attached, MINE, session), now()).err(),
                Some(ConnectError::Request("host feature not available"))
            );
        }
        let frame = attached
            .send(&message(&attached, MINE, None), now())
            .unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            routes_of(e).is_some()
        });
        assert_eq!(
            ids(&routes_of(&events).unwrap()[0]),
            vec![(SES_A, GEN_A), (SES_B, GEN_B)]
        );
        assert!(workspace_routes_of(&events).is_none());

        // `host.workspaces` alone.
        let world = World::new(&L);
        world.core.lock().unwrap().welcome_override = Some(|w| {
            w.features
                .push(atem_client::session::workspace::WORKSPACES_FEATURE.into())
        });
        let phone = Device::native(&world, "dev-phone", world.log(&L));
        let mut wire = world.tcp();
        let mut attached = phone.connect(&mut wire).unwrap();
        assert!(!workspace_routes_allowed(&attached.welcome().features));
        assert_eq!(
            attached
                .send(&opted(&attached, MINE, None), world.mono())
                .err(),
            Some(ConnectError::Request("host feature not available"))
        );
    }

    /// Both features listed: the workspace form round-trips (each session
    /// with its workspace), one session's too, and is tracked as any
    /// request; `include_workspace: false` is refused before sealing; the
    /// ordinary form still gets the ordinary reply.
    #[test]
    fn the_workspace_form_round_trips_and_correlates() {
        use atem_client::session::host_work::workspace_routes_allowed;
        let world = World::new(&L);
        advertise_workspace_routes(&world);
        let log = world.log(&L);
        let now = || world.mono();
        let phone = Device::native(&world, "dev-phone", log);
        let mut wire = world.tcp();
        let mut attached = phone.connect(&mut wire).unwrap();
        assert!(workspace_routes_allowed(&attached.welcome().features));
        let all = opted(&attached, MINE, None);
        let frame = attached.send(&all, now()).unwrap();
        assert_eq!(
            attached.send(&all, now()).err(),
            Some(ConnectError::Request("duplicate host work message id"))
        );
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            workspace_routes_of(e).is_some()
        });
        let routes = workspace_routes_of(&events).unwrap();
        assert!(routes_of(&events).is_none());
        assert_eq!(routes.len(), 1);
        assert_eq!(
            routes[0]
                .sessions
                .iter()
                .map(|s| (
                    s.session_id.as_str(),
                    s.process_gen.as_str(),
                    s.workspace_id.as_str()
                ))
                .collect::<Vec<_>>(),
            vec![
                (SES_A, GEN_A, "ws-aaaaaaaaaaaa"),
                (SES_B, GEN_B, "ws-bbbbbbbbbbbb")
            ]
        );
        // One session, by both of its ids.
        let one = opted(
            &attached,
            "aaaaaaaa-0000-4000-8000-0000000000e1",
            Some((SES_B, GEN_B)),
        );
        let frame = attached.send(&one, now()).unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            workspace_routes_of(e).is_some()
        });
        assert!(workspace_routes_of(&events).unwrap()[0].lists(SES_B, GEN_B));
        // `false` is no form of the request.
        let mut off = opted(&attached, "aaaaaaaa-0000-4000-8000-0000000000e2", None);
        off["data"]["include_workspace"] = json!(false);
        assert_eq!(
            attached.send(&off, now()).err(),
            Some(ConnectError::Request("invalid_request"))
        );
        // The ordinary form on the same host: the ordinary reply.
        let plain = message(&attached, "aaaaaaaa-0000-4000-8000-0000000000e3", None);
        let frame = attached.send(&plain, now()).unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            routes_of(e).is_some()
        });
        assert_eq!(
            ids(&routes_of(&events).unwrap()[0]),
            vec![(SES_A, GEN_A), (SES_B, GEN_B)]
        );
        assert!(workspace_routes_of(&events).is_none());
    }

    /// Each form answers only its own request: the ordinary form to a
    /// request for the workspace form, or the workspace form to an ordinary
    /// request, answers nothing (refused as any unbound result); a
    /// workspace session without its `workspace_id` is no result.
    #[test]
    fn a_routes_form_answering_the_other_request_is_refused() {
        let (unbound, invalid) = ("unbound host work result", "invalid host work result");
        type Build = fn(&Attached) -> Value;
        let workspace_request: Build = |a| opted(a, MINE, None);
        let ordinary_request: Build = |a| message(a, MINE, None);
        for (what, build, rewrite, refused) in [
            (
                "the ordinary form to the workspace request",
                workspace_request,
                (|b: &mut Value| {
                    b["kind"] = json!("routes");
                    for r in b["routes"].as_array_mut().unwrap() {
                        for s in r["sessions"].as_array_mut().unwrap() {
                            s.as_object_mut().unwrap().remove("workspace_id");
                        }
                    }
                }) as fn(&mut Value),
                unbound,
            ),
            (
                "the workspace form to the ordinary request",
                ordinary_request,
                |b| {
                    b["kind"] = json!("workspace_routes");
                    for r in b["routes"].as_array_mut().unwrap() {
                        for s in r["sessions"].as_array_mut().unwrap() {
                            s["workspace_id"] = json!("ws-aaaaaaaaaaaa");
                        }
                    }
                },
                unbound,
            ),
            (
                "an empty ordinary form to the workspace request",
                workspace_request,
                |b| *b = json!({"kind": "routes", "routes": []}),
                unbound,
            ),
            (
                "an empty workspace form to the ordinary request",
                ordinary_request,
                |b| *b = json!({"kind": "workspace_routes", "routes": []}),
                unbound,
            ),
            (
                "a workspace session without its workspace",
                workspace_request,
                |b| {
                    b["routes"][0]["sessions"][0]
                        .as_object_mut()
                        .unwrap()
                        .remove("workspace_id");
                },
                invalid,
            ),
            (
                "a session id as the workspace",
                workspace_request,
                |b| b["routes"][0]["sessions"][0]["workspace_id"] = json!(SES_A),
                invalid,
            ),
        ] {
            let world = World::new(&L);
            advertise_workspace_routes(&world);
            world.core.lock().unwrap().host_routes_result_override = Some(rewrite);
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
/// methods, go only to a host that lists their feature, each tracked until
/// an answer bound to it comes; `activity_changed` is read once a list was
/// answered on the attachment. The host's side is a later step: the
/// stand-in's answers are the test's (`HostCore::items`).
mod item_ops {
    use super::*;
    use atem_client::session::host_work::{HostTarget, INTERRUPT_ROLLBACK_FEATURE, WORK_FEATURE};
    use atem_client::session::items::{
        ACTIVITY_FEATURE, Activity, ActivityChanged, Content, Entry, EntryFrom, EntryTo, Item,
        Kind, Reason, Request, Response, ResultBody, Status,
    };
    use atem_client::session::messages::FEATURE as MESSAGES_FEATURE;

    const MINE: &str = "aaaaaaaa-0000-4000-8000-0000000000a0";
    const TASK: &str = "aaaaaaaa-0000-4000-8000-0000000000a1";
    const OTHER: &str = "aaaaaaaa-0000-4000-8000-0000000000a2";
    const DECISION: &str = "aaaaaaaa-0000-4000-8000-0000000000a3";
    const ANSWER: &str = "aaaaaaaa-0000-4000-8000-0000000000a4";
    const PROJECT: &str = "aaaaaaaa-0000-4000-8000-0000000000a5";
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

    fn entry(seq: u64, project: Option<&str>) -> Entry {
        Entry::new(
            seq,
            TASK,
            Kind::Task,
            project,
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

    fn change(seq: u64, project: Option<&str>) -> Value {
        ActivityChanged {
            id: ANSWER.into(),
            entry: entry(seq, project),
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
            Some("message_query") => message_read(data["message_id"].as_str().unwrap()),
            _ => {
                let after = data["after"].as_u64().unwrap();
                let project = data["project_id"].as_str();
                let page = Activity::new(vec![entry(after + 1, project)], after + 1, false);
                return vec![
                    answer(
                        data,
                        attachment_gen,
                        channel_id,
                        ResultBody::Activity(page.unwrap()),
                    ),
                    change(after + 2, project),
                ];
            }
        };
        vec![answer(data, attachment_gen, channel_id, result)]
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
            Request::activity_list(MINE, &host, Some(PROJECT), 0),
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
        let (id, frame) = attached
            .send_activity_list(Some(PROJECT), 41, now())
            .unwrap();
        let events = exchange(&mut attached, &mut wire, &frame, now(), |e| {
            family(e, "activity_changed").is_some()
        });
        let response = Response::from_data(&family(&events, "host_work_result").unwrap()).unwrap();
        assert_eq!(response.re, id);
        let ResultBody::Activity(page) = &response.result else {
            panic!("a page");
        };
        assert_eq!((page.next(), page.more()), (42, false));
        assert_eq!(page.entries(), [entry(42, Some(PROJECT))]);
        let changed =
            ActivityChanged::from_data(&family(&events, "activity_changed").unwrap()).unwrap();
        assert_eq!(changed.entry, entry(43, Some(PROJECT)));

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
