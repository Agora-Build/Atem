//! Unlock custody's carrier on the host's r9 side (session-v1 R9.15, R9.9's
//! `unlock_requested` hints) in process: the rig's real device list and
//! session host, the relay played by the test, and custodians that are the
//! shared core (their hints opened with their own `enc_key`, their ops sent
//! by `connect::Attached`). The runtime's side (what answers the calls) is
//! played by the test here; `runtime/custody/unlock_pass.rs` is the real one.
use super::tests::{ACCOUNT, HOST, Rig, phone};
use super::*;
use crate::session_protocol::membership::r9log::{self, MAC, enc};
use atem_client::SignedObject;
use atem_client::connect::{Event as CEvent, Identity};
use atem_client::custody::unlock::{Ask, AskedBy, UnlockRequest};
use atem_client::encoding::Hash32;
use atem_client::push::{
    self as cpush, EpisodeKind, Identity as PushIdentity, UnlockHint, UnlockHintState, UnlockPlain,
    UnlockReason, Verifier,
};
use atem_client::session::unlock::{
    AnswerBody, Denied, DeniedCode, UNLOCK_FEATURE, UnlockOutcome, UnlockPending, UnlockResult,
};
use serde_json::json;

const U1: &str = "11111111-1111-4111-8111-111111111111";
const U2: &str = "22222222-2222-4222-8222-222222222222";
/// A second custodian (a P-256 manager besides the Mac).
const KEEPER: &str = "dev-keeper";

/// The request the rig's unlock asks for: the rig's own host's, as the client
/// core takes no other. Nothing here checks its signature.
fn statement() -> Vec<u8> {
    UnlockRequest {
        account: ACCOUNT.into(),
        device_id: HOST.into(),
        boot_id: String::new(),
        ticket: String::new(),
        e_pub: [7; 32],
        nonce: [8; 32],
        time: 1_796_000_000,
        storage_kid: "0a1b2c3d".into(),
    }
    .encode()
}

/// The rig with a second custodian, `host.unlock` served, the link up.
fn rig() -> Rig {
    let mut rig = Rig::with(|log| {
        log.add_native(KEEPER, &["control", "manage", "view"]);
    });
    rig.engine.set_unlock_feature(true);
    rig.link_up();
    rig
}

fn mac() -> Identity {
    Identity::native(MAC, r9log::auth(MAC))
}

fn keeper() -> Identity {
    Identity::native(KEEPER, r9log::auth(KEEPER))
}

fn plain() -> UnlockPlain {
    UnlockPlain {
        request_hash: Hash32::of(&statement()),
    }
}

/// The runtime asks about `unlock_id` now: its hints.
fn open(rig: &mut Rig, unlock_id: &str) -> Result<Vec<String>, String> {
    let created_at = rig.now.host.wall_ms;
    open_at(rig, unlock_id, created_at)
}

fn open_at(rig: &mut Rig, unlock_id: &str, created_at: u64) -> Result<Vec<String>, String> {
    let unlock_id = unlock_id.to_owned();
    rig.with_parts(|e, p| e.episode_opened(&unlock_id, created_at, plain(), &[], p))
}

fn close(rig: &mut Rig, unlock_ids: &[&str], reason: UnlockReason) {
    let ids: Vec<String> = unlock_ids.iter().map(|s| s.to_string()).collect();
    rig.with_parts(|e, p| e.episodes_closed::<UnlockPlain, _>(&ids, reason, p));
}

/// The unlock hints of a `push_hint`, verified as a custodian's app does.
fn hints(rig: &Rig, message: &Value) -> Vec<UnlockHint> {
    assert_eq!(message["op"], "push_hint", "{message}");
    message["hints"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| {
            let object = SignedObject::parse(h.to_string().as_bytes()).unwrap();
            UnlockHint::verify(
                &object,
                &rig.log.log,
                rig.now.host.wall_ms,
                Verifier::Client,
            )
            .unwrap()
        })
        .collect()
}

fn recipient(h: &UnlockHint) -> String {
    match h.state() {
        UnlockHintState::Open { device_id, .. } => device_id.clone(),
        UnlockHintState::Resolved { .. } => panic!("a resolved hint"),
    }
}

/// `handle`'s session events' `data` (its `unlock_pending`s and
/// `unlock_result`s) and errors, in order.
fn replies(rig: &mut Rig, handle: &str) -> Vec<Value> {
    rig.pump();
    rig.events(handle)
        .into_iter()
        .filter_map(|e| match e {
            CEvent::Family(f) if f.family == "session" => f.data,
            CEvent::Error(e) => Some(json!({"op": "error", "code": e.code, "detail": e.detail})),
            _ => None,
        })
        .collect()
}

/// `handle` sends `message` as it is (none of the client core's checks).
fn send_raw(rig: &mut Rig, handle: &str, message: &Value) {
    let mono = rig.now.host.mono_ms;
    let frame = rig.attached(handle).seal_unchecked(message, mono).unwrap();
    rig.send_frame(handle, &frame);
}

fn unlock_get(unlock_id: &str) -> Value {
    atem_client::session::unlock::unlock_get(&uuid::Uuid::new_v4().to_string(), unlock_id)
}

fn denial(code: DeniedCode) -> AnswerBody {
    AnswerBody::Denied(Denied::new(code, "the custodian's reason").unwrap())
}

/// The welcome lists `host.unlock` only while the runtime serves it (its
/// custody on a host with a pinned list), hosting on or off.
#[test]
fn the_welcome_lists_host_unlock_only_while_it_is_served() {
    let mut rig = Rig::new();
    rig.link_up();
    rig.connect("ch-off", mac());
    let off = rig.attached("ch-off").welcome().features.clone();
    assert!(!off.iter().any(|f| f == UNLOCK_FEATURE), "{off:?}");
    rig.engine.set_unlock_feature(true);
    rig.advance(1000);
    rig.connect("ch-on", mac());
    let on = rig.attached("ch-on").welcome().features.clone();
    assert!(on.iter().any(|f| f == UNLOCK_FEATURE), "{on:?}");
    // Nothing else changed.
    let rest: Vec<_> = on.iter().filter(|f| *f != UNLOCK_FEATURE).collect();
    assert_eq!(rest, off.iter().collect::<Vec<_>>());
}

/// The ops' order (session-v1 R9.15, R31): `forbidden` for a service before
/// anything is read (the channel's check); `unsupported_version` without
/// `host.unlock`, naming it; `invalid_request` with the reader's reason;
/// `forbidden` for a native that isn't a custodian at the committed head
/// (the phone: `control` without `manage`). Nothing reaches the runtime.
#[test]
fn the_ops_refuse_in_host_enc_key_gets_order() {
    let mut rig = rig();
    rig.connect("ch-mac", mac());
    rig.advance(1000);
    rig.connect("ch-phone", phone());
    rig.advance(1000);
    rig.connect("ch-bot", super::tests::bot());
    send_raw(&mut rig, "ch-bot", &unlock_get(U1));
    assert_eq!(replies(&mut rig, "ch-bot")[0]["code"], "forbidden");
    // Not a custodian: forbidden, whatever it asks.
    send_raw(&mut rig, "ch-phone", &unlock_get(U1));
    let reply = &replies(&mut rig, "ch-phone")[0];
    assert_eq!(reply["code"], "forbidden", "{reply}");
    assert_eq!(
        reply["detail"],
        "not an unlock custodian at the host's head"
    );
    // A malformed request: invalid_request before forbidden.
    let mut bad = unlock_get(U1);
    bad["data"]["unlock_id"] = json!("not-a-uuid");
    send_raw(&mut rig, "ch-phone", &bad);
    let reply = &replies(&mut rig, "ch-phone")[0];
    assert_eq!(reply["code"], "invalid_request", "{reply}");
    assert_eq!(reply["detail"], "not an unlock_get message");
    send_raw(
        &mut rig,
        "ch-mac",
        &json!({"type": "session", "data": {"v": 1,
        "op": "unlock_answer", "id": uuid::Uuid::new_v4().to_string(), "unlock_id": U1}}),
    );
    assert_eq!(replies(&mut rig, "ch-mac")[0]["code"], "invalid_request");
    // Without the feature: unsupported_version, before the reader.
    rig.engine.set_unlock_feature(false);
    send_raw(&mut rig, "ch-phone", &bad);
    let reply = &replies(&mut rig, "ch-phone")[0];
    assert_eq!(reply["code"], "unsupported_version", "{reply}");
    assert_eq!(reply["detail"], "host.unlock is not advertised");
    assert!(rig.engine.take_unlock_calls().is_empty());
}

/// A custodian's ops reach the runtime with its device id; the runtime's
/// answers reach it: its `unlock_pending` (which the client core checks
/// against the hint), a `stale_target`, an `unlock_result`.
#[test]
fn a_custodians_ops_reach_the_runtime_and_its_answers_reach_the_custodian() {
    let mut rig = rig();
    rig.connect("ch-keeper", keeper());
    let mono = rig.now.host.mono_ms;
    let (get_id, frame) = rig
        .attached("ch-keeper")
        .send_unlock_get(U1, &plain(), mono)
        .unwrap();
    rig.send_frame("ch-keeper", &frame);
    let calls = rig.engine.take_unlock_calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].custodian, KEEPER);
    let UnlockOp::Get(get) = &calls[0].op else {
        panic!("a get")
    };
    assert_eq!(
        (get.id.as_str(), get.unlock_id.as_str()),
        (get_id.as_str(), U1)
    );
    let ask = Ask {
        by: AskedBy::Person,
        why: None,
        machine: None,
    };
    let pending = UnlockPending::new(&get.id, U1, &statement(), &[9; 64], ask).unwrap();
    rig.engine.unlock_reply(
        &calls[0].attachment,
        pending.to_json().to_string().as_bytes(),
        mono,
    );
    let got = replies(&mut rig, "ch-keeper");
    let read = UnlockPending::from_data(&got[0]).unwrap();
    assert_eq!(read.request, statement());
    assert!(read.matches(&plain()));
    // An answer, judged by the runtime.
    let (answer_id, frame) = rig
        .attached("ch-keeper")
        .send_unlock_answer(U1, &denial(DeniedCode::NoCustody), mono)
        .unwrap();
    rig.send_frame("ch-keeper", &frame);
    let calls = rig.engine.take_unlock_calls();
    let UnlockOp::Answer(answer) = &calls[0].op else {
        panic!("an answer")
    };
    assert_eq!(answer.id, answer_id);
    let result = UnlockResult::new(&answer.id, U1, UnlockOutcome::Recorded).unwrap();
    rig.engine.unlock_reply(
        &calls[0].attachment,
        result.to_json().to_string().as_bytes(),
        mono,
    );
    let got = replies(&mut rig, "ch-keeper");
    assert_eq!(
        UnlockResult::from_data(&got[0]).unwrap().outcome,
        UnlockOutcome::Recorded
    );
    // A refusal the runtime gives (an unknown unlock).
    let (_, frame) = rig
        .attached("ch-keeper")
        .send_unlock_get(U2, &plain(), mono)
        .unwrap();
    rig.send_frame("ch-keeper", &frame);
    let calls = rig.engine.take_unlock_calls();
    let UnlockOp::Get(get) = &calls[0].op else {
        panic!("a get")
    };
    let error = atem_client::session::unlock::UnlockError::StaleTarget.to_error(Some(&get.id));
    rig.engine
        .unlock_reply(&calls[0].attachment, &error.to_bytes(), mono);
    let got = replies(&mut rig, "ch-keeper");
    assert_eq!(got[0]["code"], "stale_target");
    // Off, calls waiting for the runtime are dropped.
    let (_, frame) = rig
        .attached("ch-keeper")
        .send_unlock_get(U1, &plain(), mono)
        .unwrap();
    rig.send_frame("ch-keeper", &frame);
    rig.engine.set_unlock_feature(false);
    assert!(rig.engine.take_unlock_calls().is_empty());
}

/// An unlock's hints: one per custodian at the committed head (the Mac and
/// the keeper; never the phone, a member with `control` but no `manage`),
/// `created_at` the unlock's and `expires_at` 300 s later, each opening
/// only with its own custodian's `enc_key` to the request's hash; nothing
/// in clear. A second call signs nothing new.
#[test]
fn an_unlock_hints_each_custodian_once() {
    let mut rig = rig();
    let wall = rig.now.host.wall_ms;
    assert_eq!(open(&mut rig, U1).unwrap(), [KEEPER, MAC]);
    let out = rig.relay_out();
    assert_eq!(out.len(), 1, "{out:?}");
    let hs = hints(&rig, &out[0]);
    let devices: Vec<String> = hs.iter().map(recipient).collect();
    assert_eq!(devices, [KEEPER, MAC]);
    for h in &hs {
        assert_eq!(h.key().id, U1);
        assert_eq!(h.key().host_id, super::tests::HOST);
        assert_eq!(h.created_at(), wall);
        assert_eq!(h.expires_at(), wall + 300_000);
        h.check_sealed().unwrap();
    }
    let keys = &rig.log.keys;
    assert_eq!(hs[0].open(keys, &enc(KEEPER), KEEPER).unwrap(), plain());
    assert_eq!(hs[1].open(keys, &enc(MAC), MAC).unwrap(), plain());
    assert!(hs[0].open(keys, &enc(MAC), MAC).is_err());
    assert_eq!(open(&mut rig, U1).unwrap(), Vec::<String>::new());
    assert!(rig.relay_out().is_empty());
    // Resent every 10 s until acknowledged; an ack of one ends its resends
    // and counts as delivered.
    rig.advance(10_000);
    let again = rig.relay_out();
    assert_eq!(hints(&rig, &again[0]).len(), 2);
    let delivered = |rig: &mut Rig| rig.engine.episodes_delivered::<UnlockPlain>();
    assert_eq!(delivered(&mut rig), [(U1.to_string(), vec![])]);
    rig.relay_in(&cpush::push_ack(&[hs[0].identity()]));
    assert_eq!(
        delivered(&mut rig),
        [(U1.to_string(), vec![KEEPER.to_string()])]
    );
    rig.advance(10_000);
    let again = rig.relay_out();
    let left: Vec<String> = hints(&rig, &again[0]).iter().map(recipient).collect();
    assert_eq!(left, [MAC]);
}

/// The first hints go only within 120 s of the unlock's `created_at`
/// (the relay refuses them later, `skew`), and none while push is
/// suppressed (a frozen list here, which drops what was queued and makes
/// nobody a custodian): each says why.
#[test]
fn no_first_hint_late_or_while_suppressed() {
    let mut rig = rig();
    rig.connect("ch-mac", mac());
    let wall = rig.now.host.wall_ms;
    let late = open_at(&mut rig, U1, wall - 120_001).unwrap_err();
    assert!(late.contains("120 s"), "{late}");
    assert!(open_at(&mut rig, U2, wall - 120_000).is_ok());
    rig.relay_out();
    let conflict = rig.log.conflicting_add("dev-x");
    super::push_tests::carry(&mut rig, "ch-mac", &conflict);
    assert!(rig.m.as_ref().unwrap().is_frozen());
    let why = open(&mut rig, "33333333-3333-4333-8333-333333333333").unwrap_err();
    assert_eq!(why, "device list frozen");
    rig.advance(10_000);
    assert!(rig.relay_out().is_empty(), "U2's hints dropped too");
}

/// A custodian promoted while the unlock is open gets its own hint at the
/// next pass, signed then with the unlock's `expires_at`; a custodian
/// demoted meanwhile is never sent its hint again.
#[test]
fn a_custodian_promoted_mid_unlock_is_hinted_and_a_demoted_one_no_more() {
    let mut rig = rig();
    rig.connect("ch-mac", mac());
    let wall = rig.now.host.wall_ms;
    open(&mut rig, U1).unwrap();
    rig.relay_out();
    rig.advance(5_000);
    let promote = rig
        .log
        .set_native_roles("dev-phone", &["control", "manage", "view"]);
    super::push_tests::carry(&mut rig, "ch-mac", &promote);
    let demote = rig.log.set_native_roles(KEEPER, &["control", "view"]);
    super::push_tests::carry(&mut rig, "ch-mac", &demote);
    rig.advance(100);
    assert_eq!(
        rig.engine.take_unlock_hinted(),
        [(U1.to_string(), vec!["dev-phone".to_string()])]
    );
    let out = rig.relay_out();
    let hs = hints(&rig, &out[0]);
    assert_eq!(hs.len(), 1);
    assert_eq!(recipient(&hs[0]), "dev-phone");
    assert_eq!(hs[0].created_at(), wall + 5_100);
    assert_eq!(hs[0].expires_at(), wall + 300_000);
    assert_eq!(
        hs[0]
            .open(&rig.log.keys, &enc("dev-phone"), "dev-phone")
            .unwrap(),
        plain()
    );
    // At the next resend only the Mac's and the phone's go: the keeper,
    // demoted, is never sent its hint again.
    rig.advance(10_000);
    let again = rig.relay_out();
    let devices: Vec<String> = hints(&rig, &again[0]).iter().map(recipient).collect();
    assert_eq!(devices, [MAC, "dev-phone"]);
    assert!(rig.engine.take_unlock_hinted().is_empty(), "each once");
}

/// The end: both of a run's unlocks resolved at once (its
/// whole run ended), each resolved hint replacing its opens and resent until acknowledged;
/// an unlock that expired on its own is resolved once.
#[test]
fn an_unlocks_end_resolves_it_once() {
    let mut rig = rig();
    open(&mut rig, U1).unwrap();
    open(&mut rig, U2).unwrap();
    rig.relay_out();
    close(&mut rig, &[U1], UnlockReason::Expired);
    close(&mut rig, &[U1, U2], UnlockReason::Granted);
    let out = rig.relay_out();
    let resolved: Vec<(String, UnlockReason)> = out
        .iter()
        .flat_map(|m| hints(&rig, m))
        .map(|h| match h.state() {
            UnlockHintState::Resolved { reason, .. } => (h.key().id.clone(), *reason),
            UnlockHintState::Open { .. } => panic!("an open after the end"),
        })
        .collect();
    assert_eq!(
        resolved,
        [
            (U1.to_string(), UnlockReason::Expired),
            (U2.to_string(), UnlockReason::Granted)
        ]
    );
    // No open goes again; the resolved hints until acknowledged.
    rig.advance(10_000);
    let again = rig.relay_out();
    assert_eq!(hints(&rig, &again[0]).len(), 2);
    let key = hints(&rig, &again[0])[0].key().clone();
    rig.relay_in(&cpush::push_ack(&[PushIdentity::EpisodeResolved {
        kind: EpisodeKind::Unlock,
        key,
    }]));
    rig.advance(10_000);
    let again = rig.relay_out();
    assert_eq!(hints(&rig, &again[0]).len(), 1);
    // An unlock never hinted has nothing to resolve.
    close(
        &mut rig,
        &["33333333-3333-4333-8333-333333333333"],
        UnlockReason::Expired,
    );
    assert!(rig.relay_out().is_empty());
}

/// An unlock asked while the link is down: its hints wait and go at the
/// reconnect (the runtime hands one over only while the link is up; the
/// outbox keeps what it queued); resolved before the link came back, it
/// sends nothing at all.
#[test]
fn hints_queued_while_the_link_is_down() {
    let mut rig = rig();
    rig.link_down();
    open(&mut rig, U1).unwrap();
    open(&mut rig, U2).unwrap();
    close(&mut rig, &[U2], UnlockReason::Expired);
    assert!(rig.relay_out().is_empty());
    rig.link_up();
    let out = rig.relay_out();
    let opens: Vec<String> = hints(&rig, &out[0])
        .iter()
        .map(|h| h.key().id.clone())
        .collect();
    assert_eq!(opens, [U1, U1]);
}

/// R67: the ops need a custodian at the committed head whose channel was
/// admitted with that custodian's own `auth_key` (`unlock_custodian`,
/// `R9Host::unlock_op`'s check): the same device id with another key, and a
/// native member without `manage`, may not call them.
#[test]
fn only_a_custodian_admitted_with_its_own_key_may_call_the_ops() {
    use atem_client::KeyProvider;
    use atem_client::principal::{Authority, ClientKind, Permission};
    let rig = rig();
    let native = |device: &str, key_of: &str| Authority {
        principal: atem_client::channel::Principal::Native {
            device_id: device.into(),
        },
        client_kind: ClientKind::Native,
        key: rig.log.keys.public_key(&r9log::auth(key_of)).unwrap(),
        permissions: [Permission::View, Permission::Control].into(),
        scope: None,
        expires_at: None,
        issuer: None,
    };
    let list = &rig.log.log;
    assert_eq!(
        unlock_custodian(list, &native(KEEPER, KEEPER)).as_deref(),
        Some(KEEPER)
    );
    assert_eq!(
        unlock_custodian(list, &native(MAC, MAC)).as_deref(),
        Some(MAC)
    );
    assert_eq!(
        unlock_custodian(list, &native(KEEPER, MAC)),
        None,
        "another key than the custodian's"
    );
    assert_eq!(
        unlock_custodian(list, &native("dev-phone", "dev-phone")),
        None,
        "no manage"
    );
}

/// A custodian demoted mid-unlock (no `manage` any more): the demotion
/// fences its open channel, and on a channel it opens again (still a native
/// member with `control`) its ops get `forbidden`.
#[test]
fn a_custodian_demoted_mid_unlock_is_forbidden() {
    let mut rig = rig();
    rig.connect("ch-mac", mac());
    rig.advance(1000);
    rig.connect("ch-keeper", keeper());
    send_raw(&mut rig, "ch-keeper", &unlock_get(U1));
    assert_eq!(rig.engine.take_unlock_calls().len(), 1, "a custodian's");
    let demotion = rig.log.set_native_roles(KEEPER, &["control", "view"]);
    super::push_tests::carry(&mut rig, "ch-mac", &demotion);
    assert_eq!(
        rig.refused("ch-keeper").0,
        "closed",
        "fenced by the demotion"
    );
    rig.advance(1000);
    rig.connect("ch-keeper-again", keeper());
    send_raw(&mut rig, "ch-keeper-again", &unlock_get(U1));
    let reply = &replies(&mut rig, "ch-keeper-again")[0];
    assert_eq!(reply["code"], "forbidden", "{reply}");
    assert!(rig.engine.take_unlock_calls().is_empty());
}

/// More than 64 unlock ops waiting for the runtime: `busy`.
#[test]
fn unlock_ops_waiting_for_the_runtime_are_bounded() {
    let mut rig = rig();
    rig.connect("ch-keeper", keeper());
    for _ in 0..64 {
        send_raw(&mut rig, "ch-keeper", &unlock_get(U1));
    }
    assert!(replies(&mut rig, "ch-keeper").is_empty(), "all waiting");
    send_raw(&mut rig, "ch-keeper", &unlock_get(U1));
    let reply = &replies(&mut rig, "ch-keeper")[0];
    assert_eq!(reply["code"], "busy", "{reply}");
    assert_eq!(rig.engine.take_unlock_calls().len(), 64);
}
