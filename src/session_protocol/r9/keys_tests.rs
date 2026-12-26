//! K rotation v2's carrier on the host's r9 side (session-v1 R9.16,
//! R9.9's `key_needed` hints) in process: the rig's real device list and
//! session host, the relay played by the test, and custodians that are the
//! shared core (their hints opened with their own `enc_key`, their ops sent
//! by `connect::Attached`). The runtime's side (the cred agent's answers) is
//! played by the test here; `runtime/keys/pass.rs` is the real one.
use super::tests::{Rig, phone};
use super::*;
use crate::session_protocol::membership::r9log::{self, MAC, enc};
use atem_client::SignedObject;
use atem_client::account_key::KeyNeed;
use atem_client::connect::{Event as CEvent, Identity};
use atem_client::push::{
    self as cpush, EpisodeKind, Identity as PushIdentity, KeyHint, KeyHintState, KeyPlain,
    KeyReason, Verifier,
};
use atem_client::session::keys::{KEYS_FEATURE, KeyPutResult};
use serde_json::json;

const N1: &str = "11111111-1111-4111-8111-111111111111";
const N2: &str = "22222222-2222-4222-8222-222222222222";
/// A second custodian (a P-256 manager besides the Mac).
const KEEPER: &str = "dev-keeper";

/// The rig with a second custodian, `host.keys` served, the link up.
fn rig() -> Rig {
    let mut rig = Rig::with(|log| {
        log.add_native(KEEPER, &["control", "manage", "view"]);
    });
    rig.engine.set_keys_feature(true);
    rig.link_up();
    rig
}

fn mac() -> Identity {
    Identity::native(MAC, r9log::auth(MAC))
}

fn keeper() -> Identity {
    Identity::native(KEEPER, r9log::auth(KEEPER))
}

fn plain(need: KeyNeed) -> KeyPlain {
    KeyPlain {
        kid: "7a3c9e10".into(),
        need,
    }
}

/// The runtime opens the episode `need_id` now: its hints.
fn open(rig: &mut Rig, need_id: &str, need: KeyNeed) -> Result<Vec<String>, String> {
    let created_at = rig.now.host.wall_ms;
    let need_id = need_id.to_owned();
    rig.with_parts(|e, p| e.episode_opened(&need_id, created_at, plain(need), &[], p))
}

fn close(rig: &mut Rig, need_ids: &[&str], reason: KeyReason) {
    let ids: Vec<String> = need_ids.iter().map(|s| s.to_string()).collect();
    rig.with_parts(|e, p| e.episodes_closed::<KeyPlain, _>(&ids, reason, p));
}

/// The key hints of a `push_hint`, verified as a custodian's app does.
fn hints(rig: &Rig, message: &Value) -> Vec<KeyHint> {
    assert_eq!(message["op"], "push_hint", "{message}");
    message["hints"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| {
            let object = SignedObject::parse(h.to_string().as_bytes()).unwrap();
            KeyHint::verify(
                &object,
                &rig.log.log,
                rig.now.host.wall_ms,
                Verifier::Client,
            )
            .unwrap()
        })
        .collect()
}

fn recipient(h: &KeyHint) -> String {
    match h.state() {
        KeyHintState::Open { device_id, .. } => device_id.clone(),
        KeyHintState::Resolved { .. } => panic!("a resolved hint"),
    }
}

/// `handle`'s session events' `data` and errors, in order.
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

fn key_get() -> Value {
    atem_client::session::keys::key_get(&uuid::Uuid::new_v4().to_string())
}

/// The welcome lists `host.keys` only while the runtime serves it (a pinned
/// list), hosting on or off; nothing else changes.
#[test]
fn the_welcome_lists_host_keys_only_while_it_is_served() {
    let mut rig = Rig::new();
    rig.link_up();
    rig.connect("ch-off", mac());
    let off = rig.attached("ch-off").welcome().features.clone();
    assert!(!off.iter().any(|f| f == KEYS_FEATURE), "{off:?}");
    rig.engine.set_keys_feature(true);
    rig.advance(1000);
    rig.connect("ch-on", mac());
    let on = rig.attached("ch-on").welcome().features.clone();
    assert!(on.iter().any(|f| f == KEYS_FEATURE), "{on:?}");
    let rest: Vec<_> = on.iter().filter(|f| *f != KEYS_FEATURE).collect();
    assert_eq!(rest, off.iter().collect::<Vec<_>>());
}

/// The ops' order (session-v1 R9.16, as `host_enc_key_get`): `forbidden`
/// for a service before anything is read (the channel's check);
/// `unsupported_version` without `host.keys`, naming it; `invalid_request`
/// with the reader's reason; `forbidden` for a native that isn't a
/// custodian at the committed head (the phone: `control` without
/// `manage`). Nothing reaches the runtime.
#[test]
fn the_ops_refuse_in_host_enc_key_gets_order() {
    let mut rig = rig();
    rig.connect("ch-mac", mac());
    rig.advance(1000);
    rig.connect("ch-phone", phone());
    rig.advance(1000);
    rig.connect("ch-bot", super::tests::bot());
    send_raw(&mut rig, "ch-bot", &key_get());
    assert_eq!(replies(&mut rig, "ch-bot")[0]["code"], "forbidden");
    send_raw(&mut rig, "ch-phone", &key_get());
    let reply = &replies(&mut rig, "ch-phone")[0];
    assert_eq!(reply["code"], "forbidden", "{reply}");
    assert_eq!(reply["detail"], "not a key custodian at the host's head");
    let mut bad = key_get();
    bad["data"]["id"] = json!("not-a-uuid");
    send_raw(&mut rig, "ch-phone", &bad);
    let reply = &replies(&mut rig, "ch-phone")[0];
    assert_eq!(reply["code"], "invalid_request", "{reply}");
    assert_eq!(reply["detail"], "not a key_get message");
    // A key_put with no item: the reader's reason.
    send_raw(
        &mut rig,
        "ch-mac",
        &json!({"type": "session", "data": {"v": 1, "op": "key_put",
            "id": uuid::Uuid::new_v4().to_string(), "grants": []}}),
    );
    let reply = &replies(&mut rig, "ch-mac")[0];
    assert_eq!(reply["code"], "invalid_request", "{reply}");
    assert_eq!(reply["detail"], "no item");
    rig.engine.set_keys_feature(false);
    send_raw(&mut rig, "ch-phone", &bad);
    let reply = &replies(&mut rig, "ch-phone")[0];
    assert_eq!(reply["code"], "unsupported_version", "{reply}");
    assert_eq!(reply["detail"], "host.keys is not advertised");
    assert!(rig.engine.take_keys_calls().is_empty());
}

/// A custodian's ops reach the runtime with its device id; the runtime's
/// answers reach it (a `key_put_result` the client core reads).
#[test]
fn a_custodians_ops_reach_the_runtime_and_its_answers_reach_the_custodian() {
    use atem_client::session::keys::{ItemOutcome, ItemResult};
    let mut rig = rig();
    rig.connect("ch-keeper", keeper());
    let mono = rig.now.host.mono_ms;
    let (get_id, frame) = rig.attached("ch-keeper").send_key_get(mono).unwrap();
    rig.send_frame("ch-keeper", &frame);
    let calls = rig.engine.take_keys_calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].manager, KEEPER);
    let KeysOp::Get(get) = &calls[0].op else {
        panic!("a get")
    };
    assert_eq!(get.id, get_id);
    // A put: shapes read here, the items the agent's to judge.
    let state = atem_client::account_key::SignedStatement {
        statement: b"an atem-account-state-v2".to_vec(),
        signature: vec![7; 64],
    };
    let (put_id, frame) = rig
        .attached("ch-keeper")
        .send_key_put(Some(&state), &[], mono)
        .unwrap();
    rig.send_frame("ch-keeper", &frame);
    let calls = rig.engine.take_keys_calls();
    let KeysOp::Put(put) = &calls[0].op else {
        panic!("a put")
    };
    assert_eq!(put.id, put_id);
    assert_eq!(put.state.as_ref(), Some(&state));
    let result = KeyPutResult::new(
        &put.id,
        Some(ItemResult {
            outcome: ItemOutcome::Applied,
            code: None,
            detail: None,
        }),
        vec![],
    )
    .unwrap();
    rig.engine.keys_reply(
        &calls[0].attachment,
        result.to_json().to_string().as_bytes(),
        mono,
    );
    let got = replies(&mut rig, "ch-keeper");
    let read = KeyPutResult::from_data(&got[0]).unwrap();
    assert_eq!(read.re, put_id);
    assert_eq!(read.state.unwrap().outcome, ItemOutcome::Applied);
    // Off, calls waiting for the runtime are dropped.
    send_raw(&mut rig, "ch-keeper", &key_get());
    rig.engine.set_keys_feature(false);
    assert!(rig.engine.take_keys_calls().is_empty());
}

/// An episode's hints: one per custodian at the committed head (the Mac and
/// the keeper, never the phone), `created_at` the episode's and its window
/// 15 minutes, each opening only with its own custodian's `enc_key` to the
/// kid and the need. A second call signs nothing new; the relay's ack ends
/// a hint's resends.
#[test]
fn an_episode_hints_each_custodian_once() {
    let mut rig = rig();
    let wall = rig.now.host.wall_ms;
    assert_eq!(open(&mut rig, N1, KeyNeed::Grant).unwrap(), [KEEPER, MAC]);
    let out = rig.relay_out();
    let hs = hints(&rig, &out[0]);
    assert_eq!(hs.iter().map(recipient).collect::<Vec<_>>(), [KEEPER, MAC]);
    for h in &hs {
        assert_eq!(h.key().id, N1);
        assert_eq!(h.key().host_id, super::tests::HOST);
        assert_eq!(h.created_at(), wall);
        assert_eq!(h.expires_at(), wall + 15 * 60_000);
    }
    let keys = &rig.log.keys;
    assert_eq!(
        hs[0].open(keys, &enc(KEEPER), KEEPER).unwrap(),
        plain(KeyNeed::Grant)
    );
    assert!(hs[0].open(keys, &enc(MAC), MAC).is_err());
    assert_eq!(
        open(&mut rig, N1, KeyNeed::Grant).unwrap(),
        Vec::<String>::new()
    );
    assert!(rig.relay_out().is_empty());
    rig.advance(10_000);
    let out = rig.relay_out();
    assert_eq!(hints(&rig, &out[0]).len(), 2);
    rig.relay_in(&cpush::push_ack(&[hs[0].identity()]));
    rig.advance(10_000);
    let out = rig.relay_out();
    let left: Vec<String> = hints(&rig, &out[0]).iter().map(recipient).collect();
    assert_eq!(left, [MAC]);
}

/// A need that ends is resolved once: the resolved hint replaces the opens
/// still waiting and goes until acknowledged; an episode never hinted has
/// nothing to resolve. While push is suppressed (a frozen list) no episode
/// gets a hint, and it says why.
#[test]
fn a_needs_end_resolves_it_and_suppression_hints_nothing() {
    let mut rig = rig();
    rig.connect("ch-mac", mac());
    open(&mut rig, N1, KeyNeed::State).unwrap();
    rig.relay_out();
    close(&mut rig, &[N1], KeyReason::Applied);
    let out = rig.relay_out();
    let resolved: Vec<(String, KeyReason)> = out
        .iter()
        .flat_map(|m| hints(&rig, m))
        .map(|h| match h.state() {
            KeyHintState::Resolved { reason, .. } => (h.key().id.clone(), *reason),
            KeyHintState::Open { .. } => panic!("an open after the end"),
        })
        .collect();
    assert_eq!(resolved, [(N1.to_string(), KeyReason::Applied)]);
    rig.advance(10_000);
    let again = rig.relay_out();
    let key = hints(&rig, &again[0])[0].key().clone();
    rig.relay_in(&cpush::push_ack(&[PushIdentity::EpisodeResolved {
        kind: EpisodeKind::KeyNeed,
        key,
    }]));
    rig.advance(10_000);
    assert!(rig.relay_out().is_empty(), "acknowledged");
    close(&mut rig, &[N2], KeyReason::Ended);
    assert!(rig.relay_out().is_empty(), "never hinted");
    let conflict = rig.log.conflicting_add("dev-x");
    super::push_tests::carry(&mut rig, "ch-mac", &conflict);
    let why = open(&mut rig, N2, KeyNeed::Grant).unwrap_err();
    assert_eq!(why, "device list frozen");
}

/// A custodian promoted while an episode is open gets its own hint at the
/// next pass; a demoted one is never sent its hint again, and on a channel
/// it opens again its key ops get `forbidden`.
#[test]
fn a_promoted_custodian_is_hinted_and_a_demoted_one_refused() {
    let mut rig = rig();
    rig.connect("ch-mac", mac());
    open(&mut rig, N1, KeyNeed::Grant).unwrap();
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
        rig.engine.take_key_hinted(),
        [(N1.to_string(), vec!["dev-phone".to_string()])]
    );
    let out = rig.relay_out();
    let hs = hints(&rig, &out[0]);
    assert_eq!(hs.iter().map(recipient).collect::<Vec<_>>(), ["dev-phone"]);
    rig.advance(10_000);
    let out = rig.relay_out();
    let again: Vec<String> = hints(&rig, &out[0]).iter().map(recipient).collect();
    assert_eq!(again, [MAC, "dev-phone"]);
    rig.advance(1000);
    rig.connect("ch-keeper", keeper());
    send_raw(&mut rig, "ch-keeper", &key_get());
    let reply = &replies(&mut rig, "ch-keeper")[0];
    assert_eq!(reply["code"], "forbidden", "{reply}");
    assert!(rig.engine.take_keys_calls().is_empty());
}

/// More than 16 key ops waiting for the runtime: `busy`, `too many key
/// calls`.
#[test]
fn key_ops_waiting_for_the_runtime_are_bounded() {
    let mut rig = rig();
    rig.connect("ch-keeper", keeper());
    for _ in 0..16 {
        send_raw(&mut rig, "ch-keeper", &key_get());
    }
    assert!(replies(&mut rig, "ch-keeper").is_empty(), "all waiting");
    send_raw(&mut rig, "ch-keeper", &key_get());
    let reply = &replies(&mut rig, "ch-keeper")[0];
    assert_eq!(reply["code"], "busy", "{reply}");
    assert_eq!(reply["detail"], "too many key calls");
    assert_eq!(rig.engine.take_keys_calls().len(), 16);
}
