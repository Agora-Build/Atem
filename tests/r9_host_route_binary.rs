//! The host route proof (atem-session-v1.md §R9.7b) in the real `atem
//! runtime` process, with no Astation anywhere: a temp profile paired with
//! an Astation that is offline (its local URL refuses connections), a
//! pinned device list, and a fake relay (`FakeAstation::start_relay`) that
//! sends `host_challenge` the moment the runtime's relay identity link
//! opens and answers the proof as each test plans. The relay's shared
//! verifier (`atem_client::host_route`) checks every proof for the room and
//! `atem_id` of the link's URL.
//!
//! - `host_route_ok` holds the link with no Astation, well past the old
//!   10 s authentication deadline, for r9 only: a phone is admitted over
//!   it, an r8 `hello` and an Astation operation are not served, and a
//!   later Astation `auth_required` makes it an authenticated link, its
//!   channels kept;
//! - an `ok` that isn't for this link's proof (before the challenge,
//!   another host, a head the host doesn't hold, a late one on a retried
//!   link) is ignored and never holds the link;
//! - `host_route_refused` closes it and the runtime retries (`unknown_host`
//!   in a row more slowly, and `atem status` says the Station doesn't hold
//!   the host);
//! - an HTTP 503 at the upgrade is tried again after 1–2 s once, then at
//!   the usual 30 s;
//! - a held host answers no challenge;
//! - with Astation in the room challenging first (`Reply::AstationFirst`),
//!   an `ok` that arrives during the authentication (before or after
//!   Astation's reply) routes the link: a denial leaves it routed, a grant
//!   makes it Astation's;
//! - carrier (A): an unpinned host and a held host answer no challenge,
//!   authenticate to the Mac in the room as before, and the held one is
//!   reconciled by the Mac's channel over that link;
//! - after a pin or that reconciliation, the relay link (no proof on it)
//!   reconnects once, after any running Astation operation, proves its
//!   route and stays routed with the Mac gone; a local link is dropped
//!   instead and the host reconnects through the relay (a paired host
//!   connects only through the relay: the owner's decision of 2026-12-20);
//! - a proof the relay never answers counts as unanswered after 35 s, and a
//!   fresh challenge on the same socket 65 s after it is answered, even
//!   with Astation authenticating the link meanwhile; its `ok` is taken,
//!   with no reconnect.
//! - a local Astation other than the paired one (its `loopback` challenge)
//!   gets no proof, and the same connect attempt goes to the relay; with a
//!   list pinned the host never tries the local Astation at all.
#![cfg(target_os = "linux")]

mod support;

use atem_client::connect::Identity;
use atem_client::host_route::verify_host_route_message;
use serde_json::{Value, json};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use support::astation::{
    ASTATION, AuthReply, Event, FakeAstation, RelayEvent, Reply, auth_required,
    write_verified_pairing,
};
use support::r9::{Router, write_pin};
use support::r9log::{MAC, TestLog, auth, secret};
use support::{Sandbox, within};

const ACCOUNT: &str = "acct-route";
const HOST: &str = "host-route";
/// The old deadline for Astation's `auth_required` on a new link.
const AUTH_DEADLINE: Duration = Duration::from_secs(10);
/// The runtime's retry after a failed connect.
const RETRY: Duration = Duration::from_secs(30);
/// What `atem status`'s Relay line adds while the relay refuses this host's
/// route `unknown_host`.
const SAYS: &str = "the Station says this host isn't on the device list, perhaps removed; re-pair: atem unpair, then atem pair";

struct Rig {
    sandbox: Sandbox,
    log: TestLog,
    relay: FakeAstation,
    seen: mpsc::Receiver<RelayEvent>,
    runtime: Child,
}

fn head_json(log: &TestLog) -> Value {
    let head = log.log.head();
    json!({"seq": head.seq, "hash": head.hash.to_hex()})
}

impl Rig {
    /// Paired with `ASTATION` (offline) and a pinned device list naming
    /// this host and a phone; `held`: a recorded device-list write fault.
    /// `plan(n, head)`: the relay's reply on its `n`th host connection.
    fn start(held: bool, plan: fn(u64, Value) -> Reply) -> Rig {
        Self::start_with(true, held, plan)
    }

    /// [`Rig::start`]; `verified: false`: paired, device not verified yet
    /// (`atem pair` then runs its verification as an Astation operation).
    fn start_with(verified: bool, held: bool, plan: fn(u64, Value) -> Reply) -> Rig {
        Self::start_full(verified, held, true, AuthReply::Authenticated, plan)
    }

    /// [`Rig::start_with`]; `pinned: false`: a host with no device list;
    /// `auth`: how Astation answers Atem's `auth` from the first link on.
    fn start_full(
        verified: bool,
        held: bool,
        pinned: bool,
        auth: AuthReply,
        plan: fn(u64, Value) -> Reply,
    ) -> Rig {
        let sandbox = Sandbox::new();
        if verified {
            write_verified_pairing(&sandbox.config(), ACCOUNT, HOST, 1);
        } else {
            support::profile::write_pairing(&sandbox.config(), ASTATION, 1);
        }
        let host_seed = secret("route host seed");
        let mut log = TestLog::genesis(ACCOUNT, &secret("route astation"));
        log.add_host(HOST, 1, &host_seed);
        log.add_native("dev-phone", &["control", "view"]);
        if pinned {
            write_pin(&sandbox.config(), &log, HOST, 1, &host_seed);
        }
        if held {
            std::fs::write(
                sandbox.config().join("pairing").join("membership.fault"),
                br#"{"v":1,"runtime_epoch":1,"file":"membership.json","at":1}"#,
            )
            .unwrap();
        }
        Self::run(sandbox, log, auth, plan)
    }

    /// No pairing at all (`atem pair` then runs over the relay), no list.
    fn start_unpaired(auth: AuthReply, plan: fn(u64, Value) -> Reply) -> Rig {
        let mut log = TestLog::genesis(ACCOUNT, &secret("route astation"));
        log.add_host(HOST, 1, &secret("route host seed"));
        log.add_native("dev-phone", &["control", "view"]);
        Self::run(Sandbox::new(), log, auth, plan)
    }

    fn run(sandbox: Sandbox, log: TestLog, auth: AuthReply, plan: fn(u64, Value) -> Reply) -> Rig {
        let head = head_json(&log);
        let (relay, seen) = FakeAstation::start_relay(move |n| plan(n, head.clone()));
        *relay.auth.lock().unwrap() = auth;
        let output = std::fs::File::create(sandbox.dir.path().join("runtime.log")).unwrap();
        let runtime = Command::new(env!("CARGO_BIN_EXE_atem"))
            .arg("runtime")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &sandbox.home)
            .env("ATEM_SERVICE", "off")
            .env("XDG_RUNTIME_DIR", &sandbox.run)
            // No Astation anywhere: the local link is refused.
            .env("ASTATION_WS", "ws://127.0.0.1:1/ws")
            .env("ASTATION_RELAY_URL", &relay.url)
            .stdin(Stdio::null())
            .stdout(output.try_clone().unwrap())
            .stderr(output)
            .spawn()
            .unwrap();
        let config = sandbox.config();
        within("the runtime to listen", || {
            config.join("runtime.socket").exists()
        });
        Rig {
            sandbox,
            log,
            relay,
            seen,
            runtime,
        }
    }

    fn runtime_log(&self) -> String {
        std::fs::read_to_string(self.sandbox.dir.path().join("runtime.log")).unwrap_or_default()
    }

    fn event(&self, wait: Duration) -> Option<RelayEvent> {
        self.seen.recv_timeout(wait).ok()
    }

    /// The proof on connection `n`, verified by the shared verifier: the
    /// link's `atem_id`.
    fn proof(&self, n: u64, wait: Duration) -> String {
        match self.event(wait) {
            Some(RelayEvent::Proof {
                link,
                query,
                nonce,
                room,
                message,
            }) => {
                assert_eq!(link, n);
                let param = |key: &str| {
                    query
                        .iter()
                        .find(|(k, _)| k == key)
                        .map(|(_, v)| v.clone())
                        .unwrap_or_else(|| panic!("no {key} in {query:?}"))
                };
                assert_eq!(param("role"), "atem");
                assert_eq!(param("code"), ASTATION);
                assert_eq!(room, ASTATION);
                let route = verify_host_route_message(
                    &self.log.log,
                    message.as_bytes(),
                    &nonce,
                    ASTATION,
                    &param("atem_id"),
                )
                .unwrap();
                assert_eq!(route.host_id, HOST);
                assert_eq!(route.head, self.log.log.head());
                param("atem_id")
            }
            other => panic!(
                "no proof on connection {n}: {other:?}\n{}",
                self.runtime_log()
            ),
        }
    }

    /// Connection `n` ends within `wait`.
    fn closed(&self, n: u64, wait: Duration) {
        match self.event(wait) {
            Some(RelayEvent::Closed(link)) => assert_eq!(link, n),
            other => panic!(
                "connection {n} wasn't closed: {other:?}\n{}",
                self.runtime_log()
            ),
        }
    }

    fn status(&self) -> String {
        let (out, err, _) = self.sandbox.atem(&["status"]);
        format!("{out}{err}")
    }

    /// Pins the test's device list while the runtime runs (as a pairing's
    /// verification does).
    fn pin(&self) {
        let seed = secret("route host seed");
        write_pin(&self.sandbox.config(), &self.log, HOST, 1, &seed);
    }

    /// §R9.7b after a pin or a reconciliation: connection 1 (no proof on
    /// it) closes, connection 2 proves its route and is routed with the Mac
    /// offline, held past the old deadline with a phone admitted, and
    /// nothing reconnects again.
    fn reconnected_to_prove(&self) {
        self.reconnected_to_prove_from(1);
    }

    /// [`Rig::reconnected_to_prove`] from connection `old` to `old + 1`
    /// (an earlier connection's close is ignored).
    fn reconnected_to_prove_from(&self, old: u64) {
        let new = old + 1;
        let mut closed = false;
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.event(left) {
                Some(RelayEvent::Closed(n)) if n == old => closed = true,
                Some(RelayEvent::Closed(n)) if n < old => {}
                Some(RelayEvent::Proof { link, .. }) if link == new => break,
                other => panic!("no reconnect to prove: {other:?}\n{}", self.runtime_log()),
            }
        }
        if !closed {
            self.closed(old, Duration::from_secs(5));
        }
        within("the route to be held", || {
            self.runtime_log()
                .contains("relay route held (no Astation)")
        });
        assert!(
            self.event(AUTH_DEADLINE + Duration::from_secs(2)).is_none(),
            "the routed link was dropped or retried\n{}",
            self.runtime_log()
        );
        let log = self.runtime_log();
        assert_eq!(
            log.matches("relay link reconnecting to prove its route")
                .count(),
            1,
            "{log}"
        );
        assert!(log.contains("host_route ok at head"), "{log}");
        assert!(self.status().contains("r9 routed (no Astation)"));
        let mut router = Router::on(&self.relay, new);
        let phone = Identity::native("dev-phone", auth("dev-phone"));
        router
            .connect("ph1", &self.log, HOST, &phone)
            .unwrap_or_else(|e| panic!("{e:?}\n{}", self.runtime_log()));
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = self.runtime.kill();
        let _ = self.runtime.wait();
    }
}

fn ok(_: u64, head: Value) -> Reply {
    Reply::Ok {
        host_id: HOST.into(),
        head,
    }
}

/// Astation (in the room) challenges first; the relay's `ok` comes while
/// Atem waits for Astation's reply, before it.
fn ok_after_auth_required(_: u64, head: Value) -> Reply {
    Reply::AstationFirst {
        ok: Some((HOST.into(), head)),
        reply_first: false,
    }
}

/// [`ok_after_auth_required`], the `ok` after Astation's reply.
fn ok_after_astation_reply(_: u64, head: Value) -> Reply {
    Reply::AstationFirst {
        ok: Some((HOST.into(), head)),
        reply_first: true,
    }
}

/// Carrier (A) with no verdict: Astation challenges and answers.
fn astation_only(_: u64, _: Value) -> Reply {
    Reply::AstationFirst {
        ok: None,
        reply_first: false,
    }
}

/// Carrier (A) on the first connection (the Mac in the room, Astation
/// authenticates the link); later connections find the Mac offline and
/// are routed on the proof alone.
fn astation_then_mac_offline(n: u64, head: Value) -> Reply {
    if n == 1 {
        astation_only(n, head)
    } else {
        ok(n, head)
    }
}

/// Ordering (a): Astation's `auth_required` first, then the relay's `ok`,
/// then Astation's denial (or, `reply_first`, the denial before the `ok`):
/// the link stays routed for r9 (a phone admitted over it), the advice is
/// logged, nothing reconnects, and a later challenge Astation accepts
/// makes it Astation's.
fn denied_after_auth_required_keeps_the_route(plan: fn(u64, Value) -> Reply) {
    let rig = Rig::start_full(
        true,
        false,
        true,
        AuthReply::Deny("session revoked".into()),
        plan,
    );
    rig.proof(1, Duration::from_secs(20));
    // The line's last words: the runtime writes it in pieces.
    within("the denial to be logged", || {
        rig.runtime_log().contains("the link stays routed for r9")
    });
    let log = rig.runtime_log();
    assert!(log.contains("host_route ok at head"), "{log}");
    assert!(log.contains("relay route held (no Astation)"), "{log}");
    assert!(log.contains("expired or was refused"), "{log}");
    // The runtime started a second ago and is still making its stores:
    // `atem status` gives it 500 ms to answer and says `unknown` otherwise,
    // so the status is read again for a while, and shown if it never says
    // the link is routed.
    let mut status = rig.status();
    for _ in 0..20 {
        if status.contains("r9 routed (no Astation)") {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
        status = rig.status();
    }
    assert!(
        status.contains("r9 routed (no Astation)"),
        "{status}\n{}",
        rig.runtime_log()
    );
    let mut router = Router::on(&rig.relay, 1);
    let phone = Identity::native("dev-phone", auth("dev-phone"));
    let mut attached = router
        .connect("ph1", &rig.log, HOST, &phone)
        .unwrap_or_else(|e| panic!("{e:?}\n{}", rig.runtime_log()));
    assert!(router.list("ph1", &mut attached).is_empty());
    // No drop, no reconnect loop: one connection, still open.
    assert!(
        rig.event(AUTH_DEADLINE + Duration::from_secs(2)).is_none(),
        "the link was dropped or a new connection opened\n{}",
        rig.runtime_log()
    );
    // Astation challenges again and accepts: the link becomes Astation's.
    *rig.relay.auth.lock().unwrap() = AuthReply::Authenticated;
    rig.relay.send(
        1,
        auth_required("relay")
            .to_string()
            .replace(&"b".repeat(64), &"c".repeat(64)),
    );
    within("the upgrade", || {
        rig.runtime_log()
            .contains("Astation authenticated the routed relay link")
    });
    assert!(rig.event(Duration::from_millis(500)).is_none(), "same link");
}

#[test]
fn an_ok_after_auth_required_survives_astations_denial() {
    denied_after_auth_required_keeps_the_route(ok_after_auth_required);
}

#[test]
fn an_ok_after_astations_denial_still_routes_the_link() {
    denied_after_auth_required_keeps_the_route(ok_after_astation_reply);
}

/// Ordering (b): `auth_required`, then the relay's `ok`, then Astation's
/// grant: the link ends authenticated, the granted session saved, on the
/// same connection.
#[test]
fn an_ok_after_auth_required_then_a_grant_authenticates_the_link() {
    let rig = Rig::start_full(
        true,
        false,
        true,
        AuthReply::Grant {
            session_id: "session-2".into(),
            token: "token-2".into(),
        },
        ok_after_auth_required,
    );
    rig.proof(1, Duration::from_secs(20));
    within("the granted session to be saved", || {
        support::profile::saved_session_id(&rig.sandbox.config()).as_deref() == Some("session-2")
    });
    within("the status to show Astation", || {
        let status = rig.status();
        !status.contains("r9 routed") && status.contains("connected via relay (")
    });
    let log = rig.runtime_log();
    assert!(log.contains("host_route ok at head"), "{log}");
    assert!(
        log.contains("Astation authenticated the routed relay link"),
        "{log}"
    );
    assert!(!log.contains("didn't authenticate"), "{log}");
    assert!(rig.event(Duration::from_secs(2)).is_none(), "same link");
}

/// Carrier (A), (c): a host with no device list (as at pairing and first
/// verification) answers no challenge, sends no proof
/// and authenticates to its Astation in the room as before (its saved
/// session; the pairing ceremony itself is `astation_op_binary`'s).
#[test]
fn an_unpinned_host_authenticates_over_carrier_a_without_a_proof() {
    let rig = Rig::start_full(true, false, false, AuthReply::Authenticated, astation_only);
    let _router = Router::new(&rig.relay);
    assert!(
        rig.event(Duration::from_secs(2)).is_none(),
        "a proof or a close"
    );
    within("the status to show Astation", || {
        let status = rig.status();
        !status.contains("routed") && status.contains("connected via relay (")
    });
    let log = rig.runtime_log();
    assert!(log.contains("host_challenge not answered"), "{log}");
    assert!(!log.contains("host_challenge answered"), "{log}");
    assert!(!log.contains("relay route held"), "{log}");
}

/// Carrier (A), (d): a held host answers no challenge but authenticates to
/// the Mac in the room as before, and a managing device's r9 channel over
/// that link reaches the held list: a phone is refused `busy` "device
/// list not reconciled", the Mac (a manager at the head) reconciles it
/// (the fault record goes, the list is pinned again).
#[test]
fn a_held_host_is_reconciled_over_carrier_a() {
    let rig = Rig::start_full(
        true,
        true,
        true,
        AuthReply::Authenticated,
        astation_then_mac_offline,
    );
    let mut router = Router::new(&rig.relay);
    assert!(
        rig.event(Duration::from_secs(1)).is_none(),
        "a proof or a close"
    );
    let log = rig.runtime_log();
    assert!(
        log.contains("host_challenge not answered: device list held"),
        "{log}"
    );
    within("the status to show Astation", || {
        rig.status().contains("connected via relay (")
    });
    let status = rig.status();
    assert!(status.contains("Device list:    held ("), "{status}");
    let phone = Identity::native("dev-phone", auth("dev-phone"));
    assert_eq!(
        router.connect("ph1", &rig.log, HOST, &phone).unwrap_err(),
        (
            "busy".to_string(),
            Some("device list not reconciled".to_string())
        )
    );
    // The host takes one channel init a second.
    std::thread::sleep(Duration::from_millis(1_100));
    router
        .connect("mac", &rig.log, HOST, &Identity::native(MAC, auth(MAC)))
        .unwrap_or_else(|e| panic!("the Mac reconciles: {e:?}\n{}", rig.runtime_log()));
    let fault = rig
        .sandbox
        .config()
        .join("pairing")
        .join("membership.fault");
    assert!(!fault.exists());
    let status = rig.status();
    assert!(status.contains("Device list:    pinned at seq"), "{status}");
    // Reconciled: the link, which answered no challenge, reconnects once
    // and proves its route (the Mac offline by then: routed, held).
    rig.reconnected_to_prove();
}

/// (a), (d): routed with no Astation, held three times past the old
/// deadline while a phone is admitted over it; r8 and an Astation
/// operation are not served; Astation's later `auth_required` upgrades it,
/// and the phone's channel stays (session-v1 R9.7a item 6 as amended:
/// Atem's amendment at Astation's request, #120 7669966860).
#[test]
fn a_routed_host_is_held_for_r9_only_until_astation_authenticates_it() {
    let rig = Rig::start(false, ok);
    rig.proof(1, Duration::from_secs(20));
    // Held well past the old deadline: no close, no retry.
    assert!(
        rig.event(AUTH_DEADLINE * 3).is_none(),
        "the routed link was dropped or retried\n{}",
        rig.runtime_log()
    );
    let log = rig.runtime_log();
    assert!(log.contains("host_route ok at head"), "{log}");
    assert!(log.contains("relay route held (no Astation)"), "{log}");
    let status = rig.status();
    assert!(status.contains("r9 routed (no Astation)"), "{status}");
    assert!(status.contains("routed via relay ("), "{status}");

    // A phone is admitted over it (its identity checked as always).
    let mut router = Router::on(&rig.relay, 1);
    let phone = Identity::native("dev-phone", auth("dev-phone"));
    let mut attached = router
        .connect("ph1", &rig.log, HOST, &phone)
        .unwrap_or_else(|e| panic!("{e:?}"));
    // An r8 hello is not served on it.
    router.send_raw(
        json!({"type": "session", "data": {"v": 1, "op": "hello", "id": "r8-hello",
                                          "revision": 8}})
        .to_string(),
    );
    let until = Instant::now() + Duration::from_millis(1_500);
    while let Some(v) = router.other_within(until.saturating_duration_since(Instant::now())) {
        assert_ne!(v["type"], "session", "an r8 reply on the routed link: {v}");
    }
    // Astation authenticates the same link later (granting a new session,
    // as on a connect): it becomes Astation's and the session is saved.
    // The host's identity is unchanged, so the channel opened while it was
    // routed stays and is served (no new channel generation).
    *rig.relay.auth.lock().unwrap() = AuthReply::Grant {
        session_id: "session-2".into(),
        token: "token-2".into(),
    };
    rig.relay.send(1, auth_required("relay").to_string());
    within("the granted session to be saved", || {
        support::profile::saved_session_id(&rig.sandbox.config()).as_deref() == Some("session-2")
    });
    within("the status to show Astation", || {
        let status = rig.status();
        !status.contains("r9 routed") && status.contains("connected via relay (")
    });
    assert!(
        rig.runtime_log()
            .contains("Astation authenticated the routed relay link")
    );
    assert!(router.list("ph1", &mut attached).is_empty());
    assert!(
        router.quiet("ph1", Duration::from_millis(500)),
        "ph1 closed"
    );
    assert!(!rig.runtime_log().contains("every channel ended"));
    assert!(rig.event(Duration::from_millis(500)).is_none(), "same link");
}

/// H1: Astation is online but denies the routed link's authentication:
/// the link stays routed for r9 (the phone stays admitted and served), the
/// session advice is logged and answers a waiting command at once, and
/// nothing reconnects until Astation challenges again.
#[test]
fn a_denied_astation_authentication_keeps_the_routed_link() {
    let rig = Rig::start_with(false, false, ok);
    rig.proof(1, Duration::from_secs(20));
    within("the route to be held", || {
        rig.runtime_log().contains("relay route held (no Astation)")
    });
    let mut router = Router::on(&rig.relay, 1);
    let phone = Identity::native("dev-phone", auth("dev-phone"));
    let mut attached = router
        .connect("ph1", &rig.log, HOST, &phone)
        .unwrap_or_else(|e| panic!("{e:?}"));
    *rig.relay.auth.lock().unwrap() = AuthReply::Deny("session revoked".into());
    rig.relay.send(1, auth_required("relay").to_string());
    // The line's last words: the runtime writes it in pieces.
    within("the denial to be logged", || {
        rig.runtime_log().contains("the link stays routed for r9")
    });
    let log = rig.runtime_log();
    assert!(log.contains("expired or was refused"), "{log}");
    // The phone is still admitted and served on the same channel.
    assert!(router.list("ph1", &mut attached).is_empty());
    // No reconnect: one connection at the relay, still open.
    assert!(
        rig.event(AUTH_DEADLINE + Duration::from_secs(2)).is_none(),
        "the link was dropped or a new connection opened\n{}",
        rig.runtime_log()
    );
    assert!(rig.status().contains("r9 routed (no Astation)"));
    // An Astation operation gets the advice at once (no 15 s wait).
    let started = Instant::now();
    let (out, err, ok) = rig.sandbox.atem(&["pair"]);
    let text = format!("{out}{err}");
    assert!(!ok, "{text}");
    assert!(text.contains("expired or was refused"), "{text}");
    assert!(started.elapsed() < Duration::from_secs(10), "{text}");
    // Astation challenges again and accepts: the link becomes Astation's.
    *rig.relay.auth.lock().unwrap() = AuthReply::Authenticated;
    rig.relay.send(
        1,
        auth_required("relay")
            .to_string()
            .replace(&"b".repeat(64), &"c".repeat(64)),
    );
    within("the upgrade", || {
        rig.runtime_log()
            .contains("Astation authenticated the routed relay link")
    });
    assert!(rig.event(Duration::from_millis(500)).is_none(), "same link");
}

/// The route's line for a proof whose verdict never came (`route.rs`).
const UNANSWERED: &str =
    "host_route proof unanswered for 35 s; a fresh challenge is answered from 30 s after that";

/// Session-v1 R9.7b, a fresh challenge on the same relay connection
/// (agreed with Astation, #120 7273981239; the Station's side, a fresh
/// nonce 65 s after the failed attempt, Astation PR #268), with no hook
/// (release builds run it too): the relay challenges, takes the proof and
/// sends no verdict (the Station's admission temporarily unavailable),
/// while Astation, in the room, authenticates the link; a phone's r9
/// channel is admitted over it. 35 s after the proof the host counts it
/// unanswered (one line, from the link's reader: nothing came on the link),
/// and a challenge within 30 s of that is ignored. 65 s after the proof the
/// relay challenges again on the same socket: the host answers with a relay
/// proof for that nonce, and the relay's `host_route_ok` for it is taken.
/// No reconnect (one connection in all), the phone's channel still open,
/// and a later challenge ignored (the link proved its route). On the real
/// clock (the route's times are the monotonic clock's): about 70 s.
#[test]
fn an_unanswered_proof_is_answered_again_on_a_fresh_challenge_65_s_later() {
    use atem_client::host_route::HostChallenge;
    let rig = Rig::start(false, astation_only);
    let atem_id = rig.proof(1, Duration::from_secs(20));
    let proved = Instant::now();
    let mut router = Router::new(&rig.relay);
    assert_eq!(router.link, 1);
    let phone = Identity::native("dev-phone", auth("dev-phone"));
    let mut attached = router
        .connect("ph1", &rig.log, HOST, &phone)
        .unwrap_or_else(|e| panic!("{e:?}\n{}", rig.runtime_log()));
    assert!(router.list("ph1", &mut attached).is_empty());
    within("the proof counted unanswered", || {
        rig.runtime_log().contains(UNANSWERED)
    });
    assert!(
        proved.elapsed() >= Duration::from_secs(30),
        "unanswered after {:?}",
        proved.elapsed()
    );
    // Within 30 s of that mark: ignored, never queued.
    rig.relay
        .send(1, HostChallenge::new(ASTATION).to_json().to_string());
    within("the early challenge ignored", || {
        rig.runtime_log().contains(
            "host_challenge ignored: within 30 s of this link's proof counting as unanswered",
        )
    });
    // 65 s after the proof: a fresh challenge on the same socket, answered
    // with a relay proof for its nonce.
    std::thread::sleep(
        (proved + Duration::from_millis(65_500)).saturating_duration_since(Instant::now()),
    );
    let fresh = HostChallenge::new(ASTATION);
    rig.relay.send(1, fresh.to_json().to_string());
    let answer = loop {
        let message = router
            .other_within(Duration::from_secs(10))
            .unwrap_or_else(|| panic!("no fresh proof\n{}", rig.runtime_log()));
        if message["type"] == "relay" && message["op"] == "host_route" {
            break message;
        }
    };
    let route = verify_host_route_message(
        &rig.log.log,
        answer.to_string().as_bytes(),
        &fresh.nonce,
        ASTATION,
        &atem_id,
    )
    .unwrap_or_else(|e| panic!("{e:?}\n{}", rig.runtime_log()));
    assert_eq!(
        (route.host_id.as_str(), route.head),
        (HOST, rig.log.log.head())
    );
    // The relay's `ok` for it: taken.
    let ok = json!({"type": "relay", "op": "host_route_ok", "v": 1, "host_id": HOST,
                    "head": head_json(&rig.log)});
    rig.relay.send(1, ok.to_string());
    let line = format!("host_route ok at head {}", rig.log.log.head().seq);
    within("the ok's line", || rig.runtime_log().contains(&line));
    // No reconnect: one connection in all, still open, and the phone's
    // channel on it still served.
    assert!(
        rig.event(Duration::from_secs(2)).is_none(),
        "the link was dropped or a new connection opened\n{}",
        rig.runtime_log()
    );
    assert!(router.list("ph1", &mut attached).is_empty());
    // The link proved its route: a later challenge is ignored.
    rig.relay
        .send(1, HostChallenge::new(ASTATION).to_json().to_string());
    within("the routed link's challenge ignored", || {
        rig.runtime_log()
            .contains("host_challenge ignored: the link is already routed or authenticated")
    });
    assert!(rig.status().contains("connected via relay ("));
    let log = rig.runtime_log();
    assert_eq!(log.matches(UNANSWERED).count(), 1, "{log}");
    // The fresh proof's answer line repeats the first's: not written again.
    assert_eq!(
        log.matches("host_challenge answered at head").count(),
        1,
        "{log}"
    );
}

/// M1: a later `host_challenge` on a routed link is ignored (a routed link
/// answers none).
#[test]
fn a_routed_link_answers_no_second_challenge() {
    let rig = Rig::start(false, ok);
    rig.proof(1, Duration::from_secs(20));
    within("the route to be held", || {
        rig.runtime_log().contains("relay route held (no Astation)")
    });
    let challenge = atem_client::host_route::HostChallenge::new(ASTATION);
    rig.relay.send(1, challenge.to_json().to_string());
    let deadline = Instant::now() + Duration::from_secs(2);
    while let Ok(event) = rig
        .relay
        .events
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
    {
        if let Event::Message(_, v) = event {
            assert_ne!(v["op"], "host_route", "a second proof: {v}");
        }
    }
    let log = rig.runtime_log();
    assert!(
        log.contains("host_challenge ignored: the link is already routed or authenticated"),
        "{log}"
    );
}

/// M2: a `host_route_refused` before this link's proof is not its verdict:
/// ignored, and the proof's `ok` then routes the link.
#[test]
fn a_refusal_before_the_proof_is_ignored() {
    let rig = Rig::start(false, |_, head| Reply::RefusedFirst {
        host_id: HOST.into(),
        head,
    });
    rig.proof(1, Duration::from_secs(20));
    within("the route to be held", || {
        rig.runtime_log().contains("relay route held (no Astation)")
    });
    let log = rig.runtime_log();
    assert!(
        log.contains("host_route refused ignored: no proof was sent on this link"),
        "{log}"
    );
    assert!(rig.event(Duration::from_secs(2)).is_none(), "held");
}

/// Route acknowledgement only carries r9: an Astation operation (`atem
/// pair` on a device not verified yet) never runs on a routed link;
/// it waits for an Astation link and fails, and the routed link stays.
#[test]
fn an_astation_operation_is_refused_on_a_routed_link() {
    let rig = Rig::start_with(false, false, ok);
    rig.proof(1, Duration::from_secs(20));
    within("the route to be held", || {
        rig.runtime_log().contains("relay route held (no Astation)")
    });
    let (out, err, ok) = rig.sandbox.atem(&["pair"]);
    let text = format!("{out}{err}");
    assert!(!ok, "{text}");
    assert!(text.contains("isn't connected to Astation"), "{text}");
    assert!(!rig.relay.events.try_iter().any(|e| matches!(
        e,
        Event::Message(_, v) if v["type"] == "verifyCommit"
    )));
    assert!(
        rig.event(Duration::from_millis(200)).is_none(),
        "the routed link stays"
    );
    assert!(rig.status().contains("r9 routed (no Astation)"));
}

/// (c): `host_route_refused` closes the link; the runtime retries.
#[test]
fn a_refused_route_is_closed_and_retried() {
    let rig = Rig::start(false, |n, head| {
        if n == 1 {
            Reply::Refused("unknown_host")
        } else {
            ok(n, head)
        }
    });
    rig.proof(1, Duration::from_secs(20));
    rig.closed(1, Duration::from_secs(5));
    // The retry: a new connection, a new proof, routed this time.
    rig.proof(2, RETRY + Duration::from_secs(15));
    assert!(rig.event(Duration::from_secs(12)).is_none(), "held");
    let log = rig.runtime_log();
    assert!(log.contains("host_route refused: unknown_host"), "{log}");
}

/// Astation's note (#120 7908054663 item 2): a relay that keeps refusing
/// this host's route `unknown_host` (the Station's list no longer holds
/// it; the host's own list hasn't caught up): `atem status` says so, and
/// the retries slow, 30 s, then 60 s.
#[test]
fn a_relay_that_doesnt_know_the_host_is_shown_and_retried_slower() {
    let rig = Rig::start(false, |_, _| Reply::Refused("unknown_host"));
    rig.proof(1, Duration::from_secs(20));
    rig.closed(1, Duration::from_secs(5));
    within("the status to say so", || rig.status().contains(SAYS));
    rig.proof(2, RETRY + Duration::from_secs(15));
    rig.closed(2, Duration::from_secs(5));
    let refused = Instant::now();
    assert!(
        rig.event(Duration::from_secs(50)).is_none(),
        "the second refusal's retry waits 60 s\n{}",
        rig.runtime_log()
    );
    rig.proof(3, Duration::from_secs(25));
    assert!(refused.elapsed() >= Duration::from_secs(58));
    let log = rig.runtime_log();
    assert!(
        log.contains(&format!("relay: {SAYS}; next try in 60 s")),
        "{log}"
    );
    assert!(rig.status().contains(SAYS));
}

/// A refusal read while Astation authenticates the link (its
/// `auth_required` first, Atem waiting for its reply, the relay closing
/// after the refusal): the connect fails with the relay's refusal, not as
/// a session problem, so `unknown_host` is shown and paces the retry;
/// another code is the usual 30 s and says nothing.
#[test]
fn a_refusal_while_astation_authenticates_is_the_relays() {
    let rig = Rig::start(false, |_, _| Reply::AstationFirstRefused("unknown_host"));
    rig.proof(1, Duration::from_secs(20));
    rig.closed(1, Duration::from_secs(5));
    within("the status to say so", || rig.status().contains(SAYS));
    let log = rig.runtime_log();
    assert!(
        log.contains(&format!("relay: {SAYS}; next try in 30 s")),
        "{log}"
    );
    let other = Rig::start(false, |_, _| Reply::AstationFirstRefused("bad_signature"));
    other.proof(1, Duration::from_secs(20));
    other.closed(1, Duration::from_secs(5));
    within("the connect to fail", || {
        other.status().contains("not connected (retrying)")
    });
    assert!(!other.status().contains(SAYS));
    assert!(
        !other.runtime_log().contains("next try in"),
        "{}",
        other.runtime_log()
    );
}

/// Astation's note (#120 7908054663 item 3): a connect the relay answers
/// HTTP 503 at the upgrade (a replica draining) is tried again after 1–2 s
/// once, then after the usual 30 s; the next one is routed.
#[test]
fn a_503_at_the_upgrade_is_retried_soon_once() {
    let rig = Rig::start(false, |n, head| {
        if n <= 2 {
            Reply::Unavailable
        } else {
            ok(n, head)
        }
    });
    rig.closed(1, Duration::from_secs(20));
    let first = Instant::now();
    rig.closed(2, Duration::from_secs(5));
    let soon = first.elapsed();
    assert!(
        soon >= Duration::from_millis(800) && soon < Duration::from_secs(4),
        "{soon:?}\n{}",
        rig.runtime_log()
    );
    let second = Instant::now();
    rig.proof(3, RETRY + Duration::from_secs(15));
    assert!(
        second.elapsed() >= RETRY - Duration::from_secs(2),
        "{:?}",
        second.elapsed()
    );
    within("the route to be held", || {
        rig.runtime_log().contains("relay route held (no Astation)")
    });
    let log = rig.runtime_log();
    let tries: Vec<u64> = log
        .lines()
        .filter_map(|line| {
            // A line starts with its UTC time.
            line.split_once(' ')?
                .1
                .strip_prefix(
                    "atem runtime: relay: HTTP 503 at the WebSocket upgrade; next try in ",
                )?
                .strip_suffix(" ms")?
                .parse()
                .ok()
        })
        .collect();
    assert!(
        matches!(tries[..], [soon, 30_000] if (1_000..=2_000).contains(&soon)),
        "{log}"
    );
}

/// (b): an `ok` before the challenge holds nothing: the link is dropped at
/// the old deadline.
#[test]
fn an_unsolicited_ok_never_holds_the_link() {
    let rig = Rig::start(false, |_, head| Reply::Unsolicited {
        host_id: HOST.into(),
        head,
    });
    rig.proof(1, Duration::from_secs(20));
    rig.closed(1, AUTH_DEADLINE + Duration::from_secs(5));
    let log = rig.runtime_log();
    assert!(log.contains("ok ignored: no proof was sent"), "{log}");
}

/// (b): an `ok` naming another host never holds the link.
#[test]
fn an_ok_for_another_host_never_holds_the_link() {
    let rig = Rig::start(false, |_, head| Reply::Ok {
        host_id: "host-other".into(),
        head,
    });
    rig.proof(1, Duration::from_secs(20));
    rig.closed(1, AUTH_DEADLINE + Duration::from_secs(5));
    let log = rig.runtime_log();
    assert!(log.contains("ok ignored: another host"), "{log}");
}

/// (b): an `ok` naming a head the host doesn't hold never holds the link.
#[test]
fn an_ok_for_an_unknown_head_never_holds_the_link() {
    let rig = Rig::start(false, |_, head| {
        let mut unknown = head;
        unknown["seq"] = json!(unknown["seq"].as_u64().unwrap() + 1);
        Reply::Ok {
            host_id: HOST.into(),
            head: unknown,
        }
    });
    rig.proof(1, Duration::from_secs(20));
    rig.closed(1, AUTH_DEADLINE + Duration::from_secs(5));
    let log = rig.runtime_log();
    assert!(
        log.contains("ok ignored: a head this host doesn't hold"),
        "{log}"
    );
}

/// (b): a late `ok` (sent after the link it was for dropped, arriving on
/// the retried link before its challenge) never holds the new link.
#[test]
fn a_late_ok_on_a_retried_link_never_holds_it() {
    let rig = Rig::start(false, |n, head| {
        if n == 1 {
            Reply::Nothing
        } else {
            Reply::Unsolicited {
                host_id: HOST.into(),
                head,
            }
        }
    });
    rig.proof(1, Duration::from_secs(20));
    rig.closed(1, AUTH_DEADLINE + Duration::from_secs(5));
    rig.proof(2, RETRY + Duration::from_secs(15));
    rig.closed(2, AUTH_DEADLINE + Duration::from_secs(5));
}

/// A held host answers no challenge (§R9.7b).
#[test]
fn a_held_host_answers_no_challenge() {
    let rig = Rig::start(true, ok);
    // No proof: the relay gives up on it.
    match rig.event(Duration::from_secs(20)) {
        Some(RelayEvent::Closed(1)) => {}
        other => panic!("{other:?}"),
    }
    let log = rig.runtime_log();
    assert!(
        log.contains("host_challenge not answered: device list held"),
        "{log}"
    );
}

/// N2: a relay that closes right after `host_route_ok` can't make a tight
/// connect/prove/close loop: a routed link that drops within 10 s retries
/// after the usual 30 s.
#[test]
fn a_routed_link_closed_at_once_retries_after_30_s() {
    let rig = Rig::start(false, |_, head| Reply::OkThenClose {
        host_id: HOST.into(),
        head,
    });
    rig.proof(1, Duration::from_secs(20));
    rig.closed(1, Duration::from_secs(5));
    let started = Instant::now();
    let mut proofs = 0;
    while started.elapsed() < Duration::from_secs(25) {
        let left = Duration::from_secs(25).saturating_sub(started.elapsed());
        if let Some(RelayEvent::Proof { .. }) = rig.event(left) {
            proofs += 1;
        }
    }
    assert_eq!(proofs, 0, "reconnected within 25 s\n{}", rig.runtime_log());
    // Then the usual retry.
    rig.proof(2, Duration::from_secs(15));
}

/// L3: `atem unpair` (its reload) drops a routed link at once.
#[test]
fn unpair_drops_a_routed_link_at_once() {
    let rig = Rig::start(false, ok);
    rig.proof(1, Duration::from_secs(20));
    within("the route to be held", || {
        rig.runtime_log().contains("relay route held (no Astation)")
    });
    let (out, err, ok) = rig.sandbox.atem(&["unpair", "--yes"]);
    assert!(ok, "{out}{err}");
    rig.closed(1, Duration::from_secs(3));
}

/// Task 12 (a): a host paired over carrier (A) (no device list at connect,
/// so no proof) reconnects once when its list is pinned, proves its route
/// on the new link, and stays routed with the Mac gone.
#[test]
fn a_host_pinned_over_carrier_a_reconnects_once_to_prove_its_route() {
    let rig = Rig::start_full(
        true,
        false,
        false,
        AuthReply::Authenticated,
        astation_then_mac_offline,
    );
    let _router = Router::new(&rig.relay);
    within("the status to show Astation", || {
        rig.status().contains("connected via relay (")
    });
    assert!(rig.event(Duration::from_millis(500)).is_none(), "no proof");
    rig.pin();
    rig.reconnected_to_prove();
}

/// Task 12 (b): a running Astation operation (`atem pair`'s verification waiting
/// for Astation's keys) delays the reconnect after a pin until it ends.
#[test]
fn a_running_astation_operation_delays_the_reconnect() {
    let rig = Rig::start_full(
        false,
        false,
        false,
        AuthReply::Authenticated,
        astation_then_mac_offline,
    );
    let _router = Router::new(&rig.relay);
    let mut verify = Command::new(env!("CARGO_BIN_EXE_atem"))
        .args(["pair"])
        .env_clear()
        .envs(rig.sandbox.env())
        .current_dir(&rig.sandbox.home)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match rig.relay.events.recv_timeout(left) {
            Ok(Event::Message(1, v)) if v["type"] == "verifyCommit" => break,
            Ok(_) => {}
            Err(_) => panic!("no verifyCommit\n{}", rig.runtime_log()),
        }
    }
    rig.pin();
    within("the list to be opened", || {
        rig.runtime_log().contains("device list: opened at seq")
    });
    assert!(
        rig.event(Duration::from_secs(3)).is_none(),
        "reconnected during the operation\n{}",
        rig.runtime_log()
    );
    assert!(!rig.runtime_log().contains("reconnecting to prove"));
    // The operation ends (its CLI goes away): then the reconnect.
    let _ = verify.kill();
    let _ = verify.wait();
    rig.reconnected_to_prove();
}

/// Task 12 (d), as the owner's decision of 2026-12-20 leaves it (a paired
/// host connects only through the relay; Astation dropped its local Station
/// proxy): a local (loopback) Astation link that connected before its host
/// pinned a list is dropped once the list is pinned, and the host
/// reconnects through the relay, once (no local reconnect for the route);
/// once more only when its first relay link came up before the list
/// opened and so proved no route.
#[test]
fn a_local_link_gives_way_to_the_relay_once_for_a_pin() {
    let sandbox = Sandbox::new();
    write_verified_pairing(&sandbox.config(), ACCOUNT, HOST, 1);
    let host_seed = secret("route host seed");
    let mut log = TestLog::genesis(ACCOUNT, &secret("route astation"));
    log.add_host(HOST, 1, &host_seed);
    log.add_native("dev-phone", &["control", "view"]);
    let astation = FakeAstation::start_with_relay();
    let output = std::fs::File::create(sandbox.dir.path().join("runtime.log")).unwrap();
    let mut runtime = Command::new(env!("CARGO_BIN_EXE_atem"))
        .arg("runtime")
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &sandbox.home)
        .env("ATEM_SERVICE", "off")
        .env("XDG_RUNTIME_DIR", &sandbox.run)
        .env("ASTATION_WS", &astation.url)
        .env("ASTATION_RELAY_URL", astation.relay_base())
        .stdin(Stdio::null())
        .stdout(output.try_clone().unwrap())
        .stderr(output)
        .spawn()
        .unwrap();
    let runtime_log =
        || std::fs::read_to_string(sandbox.dir.path().join("runtime.log")).unwrap_or_default();
    let router = Router::new(&astation);
    let local = router.link;
    // The pin comes while the runtime runs: only once its bridge has
    // opened with no list (it says so on a paired host), or a pin written
    // before that open is opened silently at the start and the reopen this
    // test waits for never comes.
    within("the bridge to open with no list", || {
        runtime_log().contains("no device list pinned")
    });
    write_pin(&sandbox.config(), &log, HOST, 1, &host_seed);
    within("the list to be opened", || {
        runtime_log().contains("device list: opened at seq")
    });
    let until = Instant::now() + Duration::from_secs(4);
    let mut reconnected = Vec::new();
    while let Ok(event) = astation
        .events
        .recv_timeout(until.saturating_duration_since(Instant::now()))
    {
        if let Event::Authenticated(n) = event {
            reconnected.push(n);
        }
    }
    within("the relay link", || {
        let (out, err, _) = sandbox.atem(&["status"]);
        format!("{out}{err}").contains("connected via relay (")
    });
    let text = runtime_log();
    let _ = runtime.kill();
    let _ = runtime.wait();
    // A pass that read the pin while `write_pin` was still writing it (its
    // key there, the list not yet) takes the host as paired with a list
    // that doesn't open: the local link gives way at once, and the relay
    // link that follows can't answer its challenge. Once the list opens,
    // the runtime reconnects that relay link, once, to prove its route.
    let unanswered = text.contains("r9: host_challenge not answered: device list failed");
    let links = if unanswered { 2 } else { 1 };
    assert_eq!(reconnected.len(), links, "once: {reconnected:?}\n{text}");
    assert_eq!(
        text.matches("r9: relay link reconnecting to prove its route")
            .count(),
        links - 1,
        "{text}"
    );
    assert!(astation.sender().ended(local), "the local link dropped");
}

/// A local Astation that challenges every connection over `loopback` as
/// `astation_id` (its bootstrap proof names no pairing), on its own thread;
/// each frame Atem sends it is reported.
fn loopback_astation(astation_id: &'static str) -> (String, mpsc::Receiver<Value>) {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;
    let (url_tx, url_rx) = mpsc::channel();
    let (seen_tx, seen_rx) = mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            url_tx
                .send(format!("ws://{}/ws", listener.local_addr().unwrap()))
                .unwrap();
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let seen = seen_tx.clone();
                tokio::spawn(async move {
                    let Ok(mut socket) = tokio_tungstenite::accept_async(stream).await else {
                        return;
                    };
                    let challenge = json!({"type": "statusUpdate", "data": {"status": "auth_required",
                        "data": {"astation_id": astation_id, "challenge": "c".repeat(64),
                                 "transport": "loopback", "protocol": "2"}}});
                    if socket.send(Message::Text(challenge.to_string())).await.is_err() {
                        return;
                    }
                    while let Some(Ok(frame)) = socket.next().await {
                        if let Message::Text(text) = frame
                            && let Ok(value) = serde_json::from_str::<Value>(&text)
                        {
                            let _ = seen.send(value);
                        }
                    }
                });
            }
        });
    });
    let url = url_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    (url, seen_rx)
}

/// A host paired with another Astation than the local one (a phone's
/// pairing, on a machine running the Mac app; found answering Astation,
/// #120 7808168234), no device list pinned yet (it still tries the local
/// link first): the local Astation's loopback challenge is refused before
/// any proof, with one runtime.log line, and the same connect attempt goes
/// on to the paired Astation's relay room, well before the 30 s retry; the
/// local Astation never gets an `auth`.
#[test]
fn a_local_astation_other_than_the_paired_one_is_refused_for_the_relay() {
    local_astation_other_than_the_paired_one(false);
}

/// [`a_local_astation_other_than_the_paired_one_is_refused_for_the_relay`]
/// with the device list pinned: a paired host connects only through the
/// relay (the owner's decision of 2026-12-20), so it never tries the local
/// Astation at all: no frame, no refusal, the relay in the first attempt.
#[test]
fn a_paired_host_never_tries_the_local_astation() {
    local_astation_other_than_the_paired_one(true);
}

fn local_astation_other_than_the_paired_one(pinned: bool) {
    let sandbox = Sandbox::new();
    write_verified_pairing(&sandbox.config(), ACCOUNT, HOST, 1);
    let host_seed = secret("route host seed");
    let mut log = TestLog::genesis(ACCOUNT, &secret("route astation"));
    log.add_host(HOST, 1, &host_seed);
    log.add_native("dev-phone", &["control", "view"]);
    if pinned {
        write_pin(&sandbox.config(), &log, HOST, 1, &host_seed);
    }
    let (local, local_seen) = loopback_astation("astation-mac");
    let head = head_json(&log);
    let (relay, _seen) = FakeAstation::start_relay(move |n| astation_only(n, head.clone()));
    let output = std::fs::File::create(sandbox.dir.path().join("runtime.log")).unwrap();
    let started = Instant::now();
    let mut runtime = Command::new(env!("CARGO_BIN_EXE_atem"))
        .arg("runtime")
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &sandbox.home)
        .env("ATEM_SERVICE", "off")
        .env("XDG_RUNTIME_DIR", &sandbox.run)
        .env("ASTATION_WS", &local)
        .env("ASTATION_RELAY_URL", &relay.url)
        .stdin(Stdio::null())
        .stdout(output.try_clone().unwrap())
        .stderr(output)
        .spawn()
        .unwrap();
    let runtime_log =
        || std::fs::read_to_string(sandbox.dir.path().join("runtime.log")).unwrap_or_default();
    let authenticated = loop {
        match relay.events.recv_timeout(Duration::from_secs(1)) {
            Ok(Event::Authenticated(n)) => break Some(n),
            Ok(_) => {}
            Err(_) if started.elapsed() > RETRY - Duration::from_secs(5) => break None,
            Err(_) => {}
        }
    };
    let line =
        format!("the local Astation is astation-mac, not the paired {ASTATION}: using the relay");
    if !pinned {
        within("the refusal's line", || runtime_log().contains(&line));
    }
    let status = || {
        let (out, err, _) = sandbox.atem(&["status"]);
        format!("{out}{err}")
    };
    within("the relay link", || {
        status().contains("connected via relay (")
    });
    let text = runtime_log();
    let _ = runtime.kill();
    let _ = runtime.wait();
    assert_eq!(
        authenticated,
        Some(1),
        "the relay in the same attempt: {text}"
    );
    let frames: Vec<Value> = local_seen.try_iter().collect();
    if pinned {
        assert_eq!(text.matches(&line).count(), 0, "{text}");
        assert!(frames.is_empty(), "never the local Astation: {frames:?}");
    } else {
        assert_eq!(text.matches(&line).count(), 1, "{text}");
        assert!(
            frames.iter().all(|f| f["data"]["status"] != "auth"),
            "no proof to the local Astation: {frames:?}"
        );
    }
}

/// Fix round 1 (H1): the first enrollment through the real `atem pair`
/// over the relay. Its pairing-code room (connection 1) answers the
/// pairing hello with an introduction (the token-free bootstrap); the
/// operation's own relay identity link (connection 2, Astation in the
/// room: carrier A, no proof) is installed as the
/// runtime's link and verification starts on it (`verifyCommit`). The pin
/// the ceremony would apply at `deviceVerified` is written here (the fake
/// can't sign Astation's ceremony), and the operation ends (its CLI goes
/// away): then that link reconnects once, connection 3 proves its route,
/// gets `host_route_ok` and stays routed with the Mac gone.
#[test]
fn the_link_atem_pair_installed_reconnects_once_after_the_pin() {
    let rig = Rig::start_unpaired(
        AuthReply::Grant {
            session_id: "session-1".into(),
            token: "token-1".into(),
        },
        |n, head| match n {
            1 => Reply::Serve,
            2 => astation_only(n, head),
            _ => ok(n, head),
        },
    );
    let cli_log = std::fs::File::create(rig.sandbox.dir.path().join("pair.log")).unwrap();
    let mut pair = Command::new(env!("CARGO_BIN_EXE_atem"))
        .args(["pair"])
        .env_clear()
        .envs(rig.sandbox.env())
        .env("ASTATION_RELAY_URL", &rig.relay.url)
        .current_dir(&rig.sandbox.home)
        .stdin(Stdio::null())
        .stdout(cli_log.try_clone().unwrap())
        .stderr(cli_log)
        .spawn()
        .unwrap();
    let pair_log =
        || std::fs::read_to_string(rig.sandbox.dir.path().join("pair.log")).unwrap_or_default();
    let mut verifying = false;
    let mut hello_id: Option<String> = None;
    let deadline = Instant::now() + Duration::from_secs(30);
    while !verifying {
        let left = deadline.saturating_duration_since(Instant::now());
        match rig.relay.events.recv_timeout(left) {
            Ok(Event::Message(1, v)) if v["type"] == "pairing" && v["data"]["op"] == "hello" => {
                hello_id = v["data"]["id"].as_str().map(str::to_owned);
                rig.relay.send(
                    1,
                    json!({"type": "pairing", "data": {"v": 1, "op": "introduction",
                        "id": v["data"]["id"], "astation_id": ASTATION}})
                    .to_string(),
                )
            }
            Ok(Event::Message(2, v)) if v["type"] == "verifyCommit" => verifying = true,
            Ok(_) => {}
            Err(_) => panic!(
                "atem pair never verified\n{}\n{}",
                pair_log(),
                rig.runtime_log()
            ),
        }
    }
    // The identity link continued the same attempt: the room's code and
    // the hello's id, never a second code.
    let attempt = support::astation::AUTHS
        .lock()
        .unwrap()
        .iter()
        .find(|a| a["pairing_attempt_id"].as_str() == hello_id.as_deref())
        .cloned()
        .expect("the identity link's auth carries the attempt id");
    assert_eq!(
        attempt["pairing_attempt_id"].as_str(),
        hello_id.as_deref(),
        "{attempt}"
    );
    let code = attempt["pairing_code"].as_str().unwrap();
    // The pairing room was joined under the same stable atem_id the identity
    // link authenticated with (Astation pins and matches the host).
    let room_atem_id = support::astation::QUERIES
        .lock()
        .unwrap()
        .iter()
        .find(|q| q.iter().any(|(k, v)| k == "code" && v == code))
        .and_then(|q| {
            q.iter()
                .find(|(k, _)| k == "atem_id")
                .map(|(_, v)| v.clone())
        });
    assert_eq!(
        room_atem_id.as_deref(),
        attempt["atem_id"].as_str(),
        "the pairing room's atem_id: {attempt}"
    );
    assert!(
        pair_log().contains(&format!("Pairing code: {code}")),
        "the room's code, not a new one: {attempt}\n{}",
        pair_log()
    );
    // The operation's link is a carrier (A) link: no proof on it.
    assert!(!rig.runtime_log().contains("host_challenge answered"));
    rig.pin();
    within("the list to be opened", || {
        rig.runtime_log().contains("device list: opened at seq")
    });
    let quiet_until = Instant::now() + Duration::from_secs(2);
    while let Some(event) = rig.event(quiet_until.saturating_duration_since(Instant::now())) {
        assert!(
            matches!(event, RelayEvent::Closed(1)),
            "during the operation: {event:?}\n{}",
            rig.runtime_log()
        );
    }
    assert!(!rig.runtime_log().contains("reconnecting to prove"));
    let _ = pair.kill();
    let _ = pair.wait();
    rig.reconnected_to_prove_from(2);
}
