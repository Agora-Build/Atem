//! K delivery's carrier (e2e-encryption.md "K rotation v2 (#234)";
//! session-v1 R9.16 and R9.9): the `host.keys` ops (`key_get` → `key_info`,
//! `key_put` → `key_put_result`, their errors, who may call them), and the
//! `key_needed` push hint, open and resolved (its seal, its verifiers, its
//! identity and ack, the book, the outbox, the relay's ledger and the host's
//! record of one need), through the public API; and the push-hint vectors'
//! `key_*` entries.
mod support;

use std::collections::BTreeSet;

use atem_client::account_key::{
    KGrantWire, KeyBook, KeyCode, KeyMode, KeyNeed, KeyRefusal, KeyStatus, MigrationReport,
    Outcome, SignedStatement, migration_report, state_hash,
};
use atem_client::channel::Principal;
use atem_client::encoding::Hash32;
use atem_client::encoding::dec;
use atem_client::membership::{HostNow, Membership};
use atem_client::principal::{Authority, Need};
use atem_client::push::{
    self, Accepted, AlertHint, DeviceClass, Hint, HintBook, HostKeyNeed, Identity, KeyHint,
    KeyHintState, KeyNeedKey, KeyPlain, KeyReason, Outbox, RecipientInfo, Refusal as PushRefusal,
    RelayLedger, TaskHint, UnlockHint, Verdict, Verifier,
};
use atem_client::session::keys::{
    BUSY_AGENT, BUSY_CALLS, ItemOutcome, ItemResult, KEYS_FEATURE, KeyGet, KeyInfo, KeyPut,
    KeyPutResult, KeyStateInfo, KeysError, MAX_GRANTS, key_get, key_put, keys_allowed, may_keys,
};
use atem_client::session::r9::Incoming;
use atem_client::{KeyId, KeyProvider, SignedObject};
use serde_json::{Value, json};
use support::keys::*;
use support::*;

const ID: &str = "aaaaaaaa-0000-4000-8000-0000000000f1";
const RE: &str = "aaaaaaaa-0000-4000-8000-0000000000f2";
const V5: &str = "6ba7b810-9dad-51d1-80b4-00c04fd430c8";

fn bytes(message: &Value) -> Vec<u8> {
    message.to_string().into_bytes()
}

fn edited(message: &Value, f: &dyn Fn(&mut Value)) -> Value {
    let mut m = message.clone();
    f(&mut m);
    m
}

fn remove(m: &mut Value, key: &str) {
    m["data"].as_object_mut().unwrap().remove(key);
}

fn state_wire() -> SignedStatement {
    SignedStatement {
        statement: vec![1; 120],
        signature: vec![2; 64],
    }
}

fn grant_wire(n: u8) -> KGrantWire {
    KGrantWire {
        statement: vec![n; 200],
        signature: vec![2; 64],
        encapped_key: vec![3; 32],
        ciphertext: vec![4; 48],
    }
}

fn native(id: &str) -> Principal {
    Principal::Native {
        device_id: id.into(),
    }
}

fn held(kids: &[&str]) -> BTreeSet<String> {
    kids.iter().map(|k| (*k).to_owned()).collect()
}

// ------------------------------------------------------------ the feature

#[test]
fn the_feature() {
    assert_eq!(KEYS_FEATURE, "host.keys");
    assert!(keys_allowed(&["host.keys".to_owned()]));
    assert!(!keys_allowed(&["host.unlock".to_owned()]));
    assert!(!keys_allowed(&[]));
    assert_eq!(MAX_GRANTS, 8);
}

/// `key_get` and `key_put` need `Need::Keys`: a native member (the
/// channel's check), then a custodian at the host's committed head (the
/// host's: `may_keys`), nobody on a frozen list.
#[test]
fn only_a_custodian_may_call_them() {
    for op in ["key_get", "key_put"] {
        assert_eq!(
            Need::of_request("session", &json!({"op": op})),
            Ok(Need::Keys)
        );
    }
    for op in ["key_info", "key_put_result"] {
        assert!(Need::of_request("session", &json!({"op": op})).is_err());
    }
    let chain = KeysChain::build();
    let list = chain.at(11);
    let now = HostNow {
        wall_ms: JUDGE_NOW,
        mono_ms: 1_000,
        boot_id: "boot-1".into(),
    };
    let authority =
        |p: Principal| Authority::resolve(list, &p, None, "host-a", 1, &now, &|_| false).unwrap();
    assert!(authority(native("dev-mac")).allows(Need::Keys));
    let bot = Principal::Service {
        device_id: "svc-discord".into(),
    };
    assert!(!authority(bot.clone()).allows(Need::Keys));
    assert!(may_keys(list, &native("dev-mac")));
    assert!(may_keys(chain.at(8), &native("dev-phone")));
    assert!(!may_keys(list, &native("dev-phone")), "demoted");
    assert!(!may_keys(list, &native("dev-desk")), "an Ed25519 manager");
    assert!(may_keys(list, &native("dev-laptop")));
    assert!(!may_keys(chain.at(12), &native("dev-laptop")), "removed");
    assert!(!may_keys(chain.at(13), &native("dev-newmac")), "pending");
    assert!(!may_keys(list, &bot));
    assert!(
        !may_keys(&chain.frozen_at(11), &native("dev-mac")),
        "frozen"
    );
}

// ------------------------------------------------------------ key_get

#[test]
fn key_get_is_read_exactly() {
    let message = key_get(ID);
    assert_eq!(
        message,
        json!({"type": "session", "data": {"v": 1, "op": "key_get", "id": ID}})
    );
    assert_eq!(
        KeyGet::decode(&bytes(&message)),
        Ok(KeyGet { id: ID.into() })
    );
    assert_eq!(Incoming::parse(&bytes(&message)), Ok(Incoming::Other));
    for (what, m) in [
        (
            "an unknown field",
            edited(&message, &|m| m["data"]["x"] = json!(1)),
        ),
        ("no id", edited(&message, &|m| remove(m, "id"))),
        (
            "an id of v5",
            edited(&message, &|m| m["data"]["id"] = json!(V5)),
        ),
        (
            "an upper-case id",
            edited(&message, &|m| m["data"]["id"] = json!(ID.to_uppercase())),
        ),
        (
            "a null id",
            edited(&message, &|m| m["data"]["id"] = Value::Null),
        ),
        ("v 2", edited(&message, &|m| m["data"]["v"] = json!(2))),
        (
            "another op",
            edited(&message, &|m| m["data"]["op"] = json!("key_put")),
        ),
        (
            "another family",
            edited(&message, &|m| m["type"] = json!("terminal")),
        ),
        (
            "an extra top-level key",
            edited(&message, &|m| m["x"] = json!(1)),
        ),
    ] {
        assert!(KeyGet::decode(&bytes(&m)).is_err(), "{what}");
    }
    let duplicate =
        format!(r#"{{"type":"session","data":{{"v":1,"op":"key_get","id":"{ID}","id":"{RE}"}}}}"#);
    assert!(KeyGet::decode(duplicate.as_bytes()).is_err());
}

// ------------------------------------------------------------ key_info

/// A status from the book at the chain's head 11, with `held` and the
/// counting state as given.
fn status_at_11(chain: &KeysChain, kids: &[&str], counting: Option<KeyMode>) -> KeyStatus {
    let mut book = KeyBook::new(ACCOUNT);
    for mode in [KeyMode::Enabling, KeyMode::On] {
        if counting.is_some_and(|c| c >= mode) {
            let request =
                atem_client::account_key::key_state_request(chain.at(11), "dev-mac", mode, KID2)
                    .unwrap();
            let signed = atem_client::account_key::sign_key_statement(
                &chain.book.provider,
                &KeyId::new("dev-mac/auth"),
                &request,
            )
            .unwrap();
            let atem_client::account_key::KeySigned::State(s) = signed else {
                panic!()
            };
            assert_eq!(
                book.offer_state(chain.at(11), &s, JUDGE_NOW),
                Outcome::Applied
            );
        }
    }
    book.status(chain.at(11), &held(kids), false)
}

#[test]
fn key_info_is_read_exactly() {
    let chain = KeysChain::build();
    let status = status_at_11(&chain, &[KID1], None);
    let info = KeyInfo::of_status(RE, HOST, &host_device_pub(), &status, None).unwrap();
    assert_eq!(info.re, RE);
    assert_eq!(info.current_kid.as_deref(), Some(KID2));
    assert_eq!(info.lacking.as_deref(), Some(KID2));
    assert_eq!(info.held, [KID1]);
    assert_eq!(info.need, Some(KeyNeed::Grant));
    assert_eq!(info.state, None);
    let message = info.to_json();
    let data = &message["data"];
    assert_eq!(data["op"], "key_info");
    assert_eq!(data["device_id"], HOST);
    assert_eq!(data["head"], chain.at(11).head().to_json());
    assert_eq!(data["need"], "grant");
    assert_eq!(data["migration"], Value::Null);
    assert_eq!(KeyInfo::from_data(data), Ok(info.clone()));
    match Incoming::parse(&bytes(&message)).unwrap() {
        Incoming::KeyInfo(read) => assert_eq!(*read, info),
        other => panic!("{other:?}"),
    }
    assert!(info.answers(&KeyGet { id: RE.into() }));
    assert!(!info.answers(&KeyGet { id: ID.into() }));
    assert_eq!(info.host(ACCOUNT).device_pub, host_device_pub());
    // With the K, an enabling state and a migration report: `need: on`.
    let enabling = status_at_11(&chain, &[KID2, KID1], Some(KeyMode::Enabling));
    assert_eq!(enabling.need, None);
    let report = migration_report(&k_of(KID2), ACCOUNT, HOST, KID2, &Hash32([5; 32]));
    let with_on = KeyStatus {
        need: Some(KeyNeed::On),
        ..enabling.clone()
    };
    let info = KeyInfo::of_status(RE, HOST, &host_device_pub(), &with_on, Some(&report)).unwrap();
    assert_eq!(
        info.state,
        Some(KeyStateInfo {
            kid: KID2.into(),
            mode: KeyMode::Enabling
        })
    );
    let data = info.to_json()["data"].clone();
    assert_eq!(data["state"], json!({"kid": KID2, "mode": "enabling"}));
    assert_eq!(data["migration"], report.to_json());
    assert_eq!(KeyInfo::from_data(&data), Ok(info.clone()));
    // No key yet.
    let none = KeyBook::new(ACCOUNT).status(chain.at(7), &held(&[]), false);
    let info_none = KeyInfo::of_status(RE, HOST, &host_device_pub(), &none, None).unwrap();
    assert_eq!(
        KeyInfo::from_data(&info_none.to_json()["data"]),
        Ok(info_none)
    );
    // Locked.
    let locked = KeyBook::new(ACCOUNT).status(chain.at(11), &held(&[KID2]), true);
    let info_locked = KeyInfo::of_status(RE, HOST, &host_device_pub(), &locked, None).unwrap();
    assert!(info_locked.locked);
    assert_eq!(
        KeyInfo::from_data(&info_locked.to_json()["data"]),
        Ok(info_locked)
    );

    let good = info.to_json()["data"].clone();
    let refused = |what: &str, f: &dyn Fn(&mut Value)| {
        let mut d = good.clone();
        f(&mut d);
        assert!(KeyInfo::from_data(&d).is_err(), "{what}: {d}");
    };
    refused("an unknown field", &|d| d["x"] = json!(1));
    refused("no pending", &|d| {
        d.as_object_mut().unwrap().remove("pending");
    });
    refused("a v5 re", &|d| d["re"] = json!(V5));
    refused("a device_id outside the id rule", &|d| {
        d["device_id"] = json!("host a")
    });
    refused("a device_pub of 31 bytes", &|d| {
        d["device_pub"] = json!(base64_std(&[1; 31]))
    });
    refused("a device_pub in base64url", &|d| {
        d["device_pub"] = json!(base64_std(&[0xfb; 32]).replace('+', "-"))
    });
    refused("an upper-case kid", &|d| {
        d["current_kid"] = json!(KID2.to_uppercase())
    });
    refused("pending 9", &|d| d["pending"] = json!(9));
    refused("a held kid twice", &|d| d["held"] = json!([KID2, KID2]));
    refused("locked with keys held", &|d| d["locked"] = json!(true));
    refused("lacking a held kid", &|d| d["lacking"] = json!(KID2));
    refused("lacking another kid", &|d| {
        d["held"] = json!([KID2]);
        d["lacking"] = json!(KID1)
    });
    refused("a state of another kid", &|d| {
        d["state"] = json!({"kid": KID1, "mode": "enabling"})
    });
    refused("a state mode off", &|d| {
        d["state"] = json!({"kid": KID2, "mode": "off"})
    });
    refused("a migration with no enabling", &|d| {
        d["state"] = json!({"kid": KID2, "mode": "on"})
    });
    refused("need on without a migration", &|d| {
        d["migration"] = Value::Null
    });
    refused("need grant with the key held", &|d| {
        d["need"] = json!("grant")
    });
    refused("need state with a state", &|d| d["need"] = json!("state"));
    refused("an unknown need", &|d| d["need"] = json!("unlock"));
    refused("a head with seq 0", &|d| d["head"]["seq"] = json!(0));
    refused("no current kid but a held one", &|d| {
        d["current_kid"] = Value::Null
    });
    refused("v 2", &|d| d["v"] = json!(2));
}

fn base64_std(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

// ------------------------------------------------------------ key_put

#[test]
fn key_put_is_read_exactly() {
    let both = key_put(ID, Some(&state_wire()), &[grant_wire(1), grant_wire(7)]);
    assert_eq!(both["data"]["op"], "key_put");
    let put = KeyPut::decode(&bytes(&both)).unwrap();
    assert_eq!(put.id, ID);
    assert_eq!(put.state, Some(state_wire()));
    assert_eq!(put.grants, [grant_wire(1), grant_wire(7)]);
    assert_eq!(put.to_json(), both);
    let grants_only = key_put(ID, None, &[grant_wire(1)]);
    assert!(grants_only["data"].get("state").is_none());
    assert_eq!(KeyPut::decode(&bytes(&grants_only)).unwrap().state, None);
    let state_only = key_put(ID, Some(&state_wire()), &[]);
    assert_eq!(KeyPut::decode(&bytes(&state_only)).unwrap().grants, []);
    // Eight grants at most.
    let eight: Vec<_> = (0..8).map(grant_wire).collect();
    assert!(KeyPut::decode(&bytes(&key_put(ID, None, &eight))).is_ok());
    let nine: Vec<_> = (0..9).map(grant_wire).collect();
    assert!(KeyPut::decode(&bytes(&key_put(ID, None, &nine))).is_err());
    assert_eq!(Incoming::parse(&bytes(&both)), Ok(Incoming::Other));
    for (what, m) in [
        ("no item", key_put(ID, None, &[])),
        (
            "a null state",
            edited(&grants_only, &|m| m["data"]["state"] = Value::Null),
        ),
        ("no grants", edited(&both, &|m| remove(m, "grants"))),
        (
            "grants not an array",
            edited(&both, &|m| m["data"]["grants"] = json!({})),
        ),
        (
            "an unknown field",
            edited(&both, &|m| m["data"]["x"] = json!(1)),
        ),
        (
            "an id of v5",
            edited(&both, &|m| m["data"]["id"] = json!(V5)),
        ),
        (
            "a grant with an extra field",
            edited(&both, &|m| m["data"]["grants"][0]["x"] = json!(1)),
        ),
        (
            "a grant's ciphertext in base64url",
            edited(&both, &|m| {
                m["data"]["grants"][0]["ciphertext"] = json!("-_-_")
            }),
        ),
        (
            "a state's signature over 1 KiB",
            edited(&both, &|m| {
                m["data"]["state"]["signature"] = json!(base64_std(&[0; 1025]))
            }),
        ),
        (
            "a state with an extra field",
            edited(&both, &|m| m["data"]["state"]["x"] = json!(1)),
        ),
    ] {
        assert!(KeyPut::decode(&bytes(&m)).is_err(), "{what}");
    }
}

// ------------------------------------------------------- key_put_result

#[test]
fn item_results_follow_the_outcome() {
    let applied = ItemResult::of(&Outcome::Applied);
    assert_eq!(applied.to_json(), json!({"outcome": "applied"}));
    let duplicate = ItemResult::of(&Outcome::Duplicate);
    assert_eq!(duplicate.to_json(), json!({"outcome": "duplicate"}));
    let pending = ItemResult::of(&Outcome::Pending(KeyCode::KidNotListed));
    assert_eq!(
        pending.to_json(),
        json!({"outcome": "pending", "code": "kid_not_listed"})
    );
    let refused = ItemResult::of(&Outcome::Refused(KeyRefusal::new(
        KeyCode::BadSignature,
        "the signature doesn't verify",
    )));
    assert_eq!(
        refused.to_json(),
        json!({"outcome": "refused", "code": "bad_signature", "detail": "the signature doesn't verify"})
    );
    // A reason that isn't service text goes without a detail.
    let long = ItemResult::of(&Outcome::Refused(KeyRefusal::new(
        KeyCode::Mismatch,
        "x".repeat(257),
    )));
    assert_eq!(long.detail, None);
    assert_eq!(long.code, Some(KeyCode::Mismatch));
    for r in [&applied, &duplicate, &pending, &refused] {
        assert_eq!(ItemResult::from_json(&r.to_json()).as_ref(), Ok(r));
    }
    for (what, v) in [
        (
            "applied with a code",
            json!({"outcome": "applied", "code": "malformed"}),
        ),
        ("pending without a code", json!({"outcome": "pending"})),
        (
            "pending with a refusal's code",
            json!({"outcome": "pending", "code": "bad_signature"}),
        ),
        (
            "refused with a pending code",
            json!({"outcome": "refused", "code": "locked"}),
        ),
        (
            "refused with the builder's code",
            json!({"outcome": "refused", "code": "signing_failed"}),
        ),
        (
            "an unknown code",
            json!({"outcome": "refused", "code": "nope"}),
        ),
        ("an unknown outcome", json!({"outcome": "accepted"})),
        (
            "a detail with a control character",
            json!({"outcome": "refused", "code": "mismatch", "detail": "a\nb"}),
        ),
        (
            "an empty detail",
            json!({"outcome": "refused", "code": "mismatch", "detail": ""}),
        ),
        (
            "a detail of 257 bytes",
            json!({"outcome": "refused", "code": "mismatch", "detail": "x".repeat(257)}),
        ),
        ("an unknown field", json!({"outcome": "applied", "x": 1})),
        ("not an object", json!("applied")),
    ] {
        assert!(ItemResult::from_json(&v).is_err(), "{what}");
    }
    let all: Vec<_> = ItemOutcome::ALL.iter().map(|o| o.as_str()).collect();
    assert_eq!(all, ["applied", "duplicate", "pending", "refused"]);
}

#[test]
fn key_put_result_is_read_exactly() {
    let put = KeyPut::decode(&bytes(&key_put(
        ID,
        Some(&state_wire()),
        &[grant_wire(1), grant_wire(2)],
    )))
    .unwrap();
    let applied = ItemResult::of(&Outcome::Applied);
    let pending = ItemResult::of(&Outcome::Pending(KeyCode::Locked));
    let result = KeyPutResult::new(
        ID,
        Some(applied.clone()),
        vec![pending.clone(), applied.clone()],
    )
    .unwrap();
    assert!(result.answers(&put));
    let message = result.to_json();
    assert_eq!(message["data"]["op"], "key_put_result");
    assert_eq!(message["data"]["re"], ID);
    assert_eq!(
        KeyPutResult::from_data(&message["data"]),
        Ok(result.clone())
    );
    match Incoming::parse(&bytes(&message)).unwrap() {
        Incoming::KeyPutResult(read) => assert_eq!(read, result),
        other => panic!("{other:?}"),
    }
    // Not this put's answer: another id, a state result for none, a grant
    // missing.
    let other = KeyPutResult::new(
        RE,
        Some(applied.clone()),
        vec![pending.clone(), applied.clone()],
    )
    .unwrap();
    assert!(!other.answers(&put));
    let no_state = KeyPutResult::new(ID, None, vec![pending.clone(), applied.clone()]).unwrap();
    assert!(!no_state.answers(&put));
    let short = KeyPutResult::new(ID, Some(applied.clone()), vec![pending.clone()]).unwrap();
    assert!(!short.answers(&put));
    assert!(KeyPutResult::new(ID, None, vec![]).is_err());
    assert!(KeyPutResult::new(V5, Some(applied.clone()), vec![]).is_err());
    assert!(KeyPutResult::new(ID, None, vec![applied.clone(); 9]).is_err());
    let good = message["data"].clone();
    for (what, f) in [
        (
            "an unknown field",
            Box::new(|d: &mut Value| d["x"] = json!(1)) as Box<dyn Fn(&mut Value)>,
        ),
        (
            "no grants",
            Box::new(|d: &mut Value| {
                d.as_object_mut().unwrap().remove("grants");
            }),
        ),
        (
            "a null state",
            Box::new(|d: &mut Value| d["state"] = Value::Null),
        ),
        (
            "a bad item",
            Box::new(|d: &mut Value| d["grants"][0] = json!({"outcome": "pending"})),
        ),
        ("a v5 re", Box::new(|d: &mut Value| d["re"] = json!(V5))),
        (
            "nine grants",
            Box::new(|d: &mut Value| d["grants"] = json!(vec![json!({"outcome": "applied"}); 9])),
        ),
        (
            "no item",
            Box::new(|d: &mut Value| {
                d.as_object_mut().unwrap().remove("state");
                d["grants"] = json!([]);
            }),
        ),
    ] {
        let mut d = good.clone();
        f(&mut d);
        assert!(KeyPutResult::from_data(&d).is_err(), "{what}");
    }
}

// --------------------------------------------------------------- errors

#[test]
fn the_refusals() {
    let cases = [
        (
            KeysError::Forbidden,
            "forbidden",
            "not a key custodian at the host's head",
        ),
        (
            KeysError::InvalidRequest("grants"),
            "invalid_request",
            "grants",
        ),
        (
            KeysError::Unsupported,
            "unsupported_version",
            "host.keys is not advertised",
        ),
        (
            KeysError::Busy(BUSY_AGENT),
            "busy",
            "the cred agent is unavailable",
        ),
        (KeysError::Busy(BUSY_CALLS), "busy", "too many key calls"),
    ];
    for (error, code, detail) in cases {
        assert_eq!(error.code(), code);
        assert_eq!(error.detail(), detail);
        let e = error.to_error(Some(ID));
        assert_eq!(e.re.as_deref(), Some(ID));
        assert_eq!(e.code, code);
        assert_eq!(e.detail.as_deref(), Some(detail));
    }
}

/// The report a `key_info` carries is the book's, for the counting
/// `enabling` state.
#[test]
fn key_info_serves_the_books_migration_report() {
    let chain = KeysChain::build();
    let list = chain.at(11);
    let mut book = KeyBook::new(ACCOUNT);
    let request =
        atem_client::account_key::key_state_request(list, "dev-mac", KeyMode::Enabling, KID2)
            .unwrap();
    let atem_client::account_key::KeySigned::State(enabling) =
        atem_client::account_key::sign_key_statement(
            &chain.book.provider,
            &KeyId::new("dev-mac/auth"),
            &request,
        )
        .unwrap()
    else {
        panic!()
    };
    book.offer_state(list, &enabling, JUDGE_NOW);
    let report: MigrationReport = migration_report(
        &k_of(KID2),
        ACCOUNT,
        HOST,
        KID2,
        &state_hash(&enabling.statement),
    );
    book.keep_migration(list, report.clone()).unwrap();
    let status = book.status(list, &held(&[KID2]), false);
    assert_eq!(status.need, Some(KeyNeed::On));
    let info =
        KeyInfo::of_status(RE, HOST, &host_device_pub(), &status, book.migration(list)).unwrap();
    assert_eq!(info.migration, Some(report));
    assert_eq!(info.need, Some(KeyNeed::On));
    // Without its report, a status needing `on` makes no key_info.
    assert!(KeyInfo::of_status(RE, HOST, &host_device_pub(), &status, None).is_err());
}

// =================================================== the key_needed hint

const NEED_ID: &str = "4b1e2c3d-5a6f-4e7d-8c9b-0a1b2c3d4e5f";
const NEXT_ID: &str = "9c8b7a6f-5e4d-4c3b-a2a1-0f1e2d3c4b5a";
const HOST_KEY: &str = "host-a/host_key";
/// The episode's `created_at`, and the verifiers' clock.
const NOW: u64 = JUDGE_NOW;
const WINDOW: u64 = push::MAX_HINT_LIFETIME_MS;

fn host_key() -> KeyId {
    KeyId::new(HOST_KEY)
}

fn need_key(log: &Membership, need_id: &str) -> KeyNeedKey {
    KeyNeedKey::new(log, "host-a", 1, need_id)
}

fn key_plain() -> KeyPlain {
    KeyPlain {
        kid: KID2.into(),
        need: KeyNeed::Grant,
    }
}

fn key_hint_to(chain: &KeysChain, log: &Membership, device: &str) -> SignedObject {
    push::key_hint(
        &chain.book.provider,
        &host_key(),
        &need_key(log, NEED_ID),
        NOW,
        NOW + WINDOW,
        device,
        &chain.public(&format!("{device}/enc")),
        &key_plain(),
    )
    .unwrap()
}

fn key_resolved(chain: &KeysChain, log: &Membership, reason: KeyReason) -> SignedObject {
    push::key_resolved_hint(
        &chain.book.provider,
        &host_key(),
        &need_key(log, NEED_ID),
        NOW,
        NOW + WINDOW,
        reason,
        NOW + 20_000,
    )
    .unwrap()
}

fn resigned(
    chain: &KeysChain,
    object: &SignedObject,
    signer: &str,
    edit: &dyn Fn(&mut Value),
) -> SignedObject {
    let mut body = object.body().clone();
    edit(&mut body);
    let signed = SignedObject::sign(&chain.book.provider, &KeyId::new(signer), body).unwrap();
    match object.sealed() {
        Some(sealed) => signed.with_sealed(sealed.clone()),
        None => signed,
    }
}

fn verify_key(object: &SignedObject, log: &Membership, verifier: Verifier) -> KeyHint {
    KeyHint::verify(object, log, NOW, verifier)
        .unwrap_or_else(|r| panic!("{}: {r:?}", object.body()))
}

/// The body names the need and its custodian; the kid and the need are only
/// in the sealed part, which its custodian alone opens.
#[test]
fn a_key_hint_seals_the_kid_and_need_to_its_custodian() {
    let chain = KeysChain::build();
    let log = chain.at(11);
    let object = key_hint_to(&chain, log, "dev-mac");
    let body = object.body();
    assert_eq!(body["type"], "atem-push-hint");
    assert_eq!(body["kind"], "key_needed");
    assert_eq!(body["state"], "open");
    assert_eq!(body["need_id"], NEED_ID);
    assert_eq!(body["host_id"], "host-a");
    assert_eq!(body["created_at"], NOW);
    assert_eq!(body["expires_at"], NOW + WINDOW);
    assert_eq!(body["recipient"]["device_id"], "dev-mac");
    assert_eq!(body.as_object().unwrap().len(), 13);
    for absent in ["kid", "need", "unlock_id", "approval_id", "reason"] {
        assert!(body.get(absent).is_none(), "{absent}");
    }
    assert!(!object.jcs().contains(KID2));
    for verifier in [Verifier::Client, Verifier::Relay] {
        let hint = verify_key(&object, log, verifier);
        hint.check_sealed().unwrap();
        assert_eq!(hint.key(), &need_key(log, NEED_ID));
        assert_eq!(
            hint.open(&chain.book.provider, &KeyId::new("dev-mac/enc"), "dev-mac"),
            Ok(key_plain())
        );
        for (key_id, device) in [("dev-mac/enc", "dev-laptop"), ("dev-laptop/enc", "dev-mac")] {
            assert!(
                hint.open(&chain.book.provider, &KeyId::new(key_id), device)
                    .is_err(),
                "{key_id} as {device}"
            );
        }
    }
    // The plaintext is exactly `jcs({"kid", "need"})`; the info names the
    // kind and the need.
    let sealed = object.sealed().unwrap();
    let kid = atem_client::keys::enc_kid(&chain.public("dev-mac/enc")).unwrap();
    let info =
        push::key_seal_info(&need_key(log, NEED_ID), NOW, NOW + WINDOW, "dev-mac", &kid).unwrap();
    let opened = chain
        .book
        .provider
        .hpke_open(
            &KeyId::new("dev-mac/enc"),
            &sealed.enc,
            &sealed.ct,
            &info,
            b"",
        )
        .unwrap();
    assert_eq!(
        std::str::from_utf8(&opened).unwrap(),
        format!(r#"{{"kid":"{KID2}","need":"grant"}}"#)
    );
    let fields = dec(&info).unwrap();
    assert_eq!(fields.len(), 11);
    assert_eq!(fields[5], b"key_needed");
    assert_eq!(fields[6], NEED_ID.as_bytes());
    // Bound to the body: re-signed with another need, it doesn't open.
    let moved = resigned(&chain, &object, HOST_KEY, &|b| {
        b["need_id"] = json!(NEXT_ID)
    });
    let hint = verify_key(&moved, log, Verifier::Client);
    assert!(
        hint.open(&chain.book.provider, &KeyId::new("dev-mac/enc"), "dev-mac")
            .is_err()
    );
    // Each need reads back.
    for need in KeyNeed::ALL {
        let plain = KeyPlain {
            kid: KID1.into(),
            need,
        };
        let object = push::key_hint(
            &chain.book.provider,
            &host_key(),
            &need_key(log, NEED_ID),
            NOW,
            NOW + WINDOW,
            "dev-mac",
            &chain.public("dev-mac/enc"),
            &plain,
        )
        .unwrap();
        let hint = verify_key(&object, log, Verifier::Client);
        assert_eq!(
            hint.open(&chain.book.provider, &KeyId::new("dev-mac/enc"), "dev-mac"),
            Ok(plain)
        );
    }
    // The builder refuses a kid that isn't 8 lowercase hex.
    let bad = KeyPlain {
        kid: KID2.to_uppercase(),
        need: KeyNeed::Grant,
    };
    assert!(
        push::key_hint(
            &chain.book.provider,
            &host_key(),
            &need_key(log, NEED_ID),
            NOW,
            NOW + WINDOW,
            "dev-mac",
            &chain.public("dev-mac/enc"),
            &bad,
        )
        .is_err()
    );
}

/// A hint well signed and sealed around anything but the canonical
/// `{"kid", "need"}` is refused at open.
#[test]
fn the_sealed_plaintext_is_exactly_kid_and_need() {
    let chain = KeysChain::build();
    let log = chain.at(11);
    let object = key_hint_to(&chain, log, "dev-mac");
    let kid = atem_client::keys::enc_kid(&chain.public("dev-mac/enc")).unwrap();
    let info =
        push::key_seal_info(&need_key(log, NEED_ID), NOW, NOW + WINDOW, "dev-mac", &kid).unwrap();
    let sealed_around = |text: &str| {
        let sealed = atem_client::hpke::seal(
            chain.public("dev-mac/enc").as_32().unwrap(),
            &info,
            b"",
            text.as_bytes(),
        )
        .unwrap();
        let mut body = object.body().clone();
        body["sealed_hash"] = json!(sealed.hash().to_hex());
        SignedObject::sign(&chain.book.provider, &host_key(), body)
            .unwrap()
            .with_sealed(atem_client::signed::SealedPart {
                enc: sealed.enc.to_vec(),
                ct: sealed.ct,
            })
    };
    let good = sealed_around(&format!(r#"{{"kid":"{KID2}","need":"state"}}"#));
    assert!(
        verify_key(&good, log, Verifier::Client)
            .open(&chain.book.provider, &KeyId::new("dev-mac/enc"), "dev-mac")
            .is_ok()
    );
    for (what, text) in [
        (
            "white space",
            format!(r#"{{ "kid":"{KID2}","need":"state"}}"#),
        ),
        ("key order", format!(r#"{{"need":"state","kid":"{KID2}"}}"#)),
        (
            "an upper-case kid",
            format!(r#"{{"kid":"7A3C9E10","need":"state"}}"#),
        ),
        (
            "an unknown need",
            format!(r#"{{"kid":"{KID2}","need":"off"}}"#),
        ),
        (
            "another field",
            format!(r#"{{"kid":"{KID2}","mode":"on","need":"on"}}"#),
        ),
        ("no need", format!(r#"{{"kid":"{KID2}"}}"#)),
    ] {
        let hint = verify_key(&sealed_around(&text), log, Verifier::Client);
        hint.check_sealed().unwrap();
        assert!(
            hint.open(&chain.book.provider, &KeyId::new("dev-mac/enc"), "dev-mac")
                .is_err(),
            "{what}"
        );
    }
}

/// One open hint per custodian at the host's committed head, for 15
/// minutes; the builder refuses what a reader would.
#[test]
fn the_key_hints_go_to_the_custodians_only() {
    let chain = KeysChain::build();
    let log = chain.at(11);
    let hints = push::key_hints(
        &chain.book.provider,
        &host_key(),
        log,
        &need_key(log, NEED_ID),
        NOW,
        &key_plain(),
    )
    .unwrap();
    let devices: Vec<&str> = hints
        .iter()
        .map(|h| h.body()["recipient"]["device_id"].as_str().unwrap())
        .collect();
    assert_eq!(
        devices,
        ["dev-laptop", "dev-mac"],
        "dev-phone demoted, dev-desk Ed25519"
    );
    for h in &hints {
        let hint = verify_key(h, log, Verifier::Relay);
        assert_eq!(hint.expires_at() - hint.created_at(), WINDOW);
    }
    let at12 = chain.at(12);
    let hints = push::key_hints(
        &chain.book.provider,
        &host_key(),
        at12,
        &need_key(at12, NEED_ID),
        NOW,
        &key_plain(),
    )
    .unwrap();
    assert_eq!(hints.len(), 1, "dev-laptop removed");
    let build = |key: &KeyNeedKey, created_at: u64, expires_at: u64| {
        push::key_hint(
            &chain.book.provider,
            &host_key(),
            key,
            created_at,
            expires_at,
            "dev-mac",
            &chain.public("dev-mac/enc"),
            &key_plain(),
        )
    };
    let mut not_v4 = need_key(log, NEED_ID);
    not_v4.need_id = V5.into();
    assert!(build(&not_v4, NOW, NOW + WINDOW).is_err());
    assert!(
        build(&need_key(log, NEED_ID), NOW, NOW).is_err(),
        "an empty window"
    );
    assert!(
        build(&need_key(log, NEED_ID), NOW, NOW + WINDOW + 1).is_err(),
        "past 15 minutes"
    );
}

/// The resolved hint: `applied` or `ended`, `resolved_at`, no recipient or
/// seal.
#[test]
fn the_key_resolved_hint() {
    let chain = KeysChain::build();
    let log = chain.at(11);
    for reason in KeyReason::ALL {
        let object = key_resolved(&chain, log, reason);
        let body = object.body();
        assert_eq!(body["kind"], "key_needed");
        assert_eq!(body["state"], "resolved");
        assert_eq!(body["reason"], reason.as_str());
        assert!(body.get("recipient").is_none() && object.sealed().is_none());
        for verifier in [Verifier::Client, Verifier::Relay] {
            let hint = verify_key(&object, log, verifier);
            hint.check_sealed().unwrap();
            assert_eq!(
                hint.state(),
                &KeyHintState::Resolved {
                    reason,
                    resolved_at: NOW + 20_000
                }
            );
            assert_eq!(
                hint.identity(),
                Identity::KeyResolved {
                    key: need_key(log, NEED_ID)
                }
            );
        }
        assert_eq!(KeyReason::of_str(reason.as_str()), Some(reason));
    }
    assert_eq!(KeyReason::ALL.map(KeyReason::as_str), ["applied", "ended"]);
    assert_eq!(KeyReason::of_str("granted"), None);
}

/// Each refusal, the first rule that fails deciding.
#[test]
fn a_key_hint_is_refused_by_the_first_rule_it_breaks() {
    let chain = KeysChain::build();
    let log = chain.at(11);
    let open = key_hint_to(&chain, log, "dev-mac");
    let res = key_resolved(&chain, log, KeyReason::Applied);
    let code = |o: &SignedObject, verifier: Verifier| {
        KeyHint::verify(o, log, NOW, verifier)
            .err()
            .map(|r| r.code())
    };
    let both = |o: &SignedObject| (code(o, Verifier::Client), code(o, Verifier::Relay));
    let edit = |o: &SignedObject, f: &dyn Fn(&mut Value)| resigned(&chain, o, HOST_KEY, f);
    let malformed = (Some("malformed"), Some("malformed"));
    for (what, f) in [
        (
            "an unknown field",
            &(|b: &mut Value| b["extra"] = json!(1)) as &dyn Fn(&mut Value),
        ),
        ("the kid in the clear", &|b: &mut Value| {
            b["kid"] = json!(KID2)
        }),
        ("no kind", &|b: &mut Value| {
            b.as_object_mut().unwrap().remove("kind");
        }),
        ("another kind", &|b: &mut Value| {
            b["kind"] = json!("unlock_requested")
        }),
        ("another state", &|b: &mut Value| b["state"] = json!("seen")),
        ("an unlock's id in the need's place", &|b: &mut Value| {
            b.as_object_mut().unwrap().remove("need_id");
            b["unlock_id"] = json!(NEED_ID);
        }),
        ("a need_id not a UUID v4", &|b: &mut Value| {
            b["need_id"] = json!(V5)
        }),
        ("an upper-case need_id", &|b: &mut Value| {
            b["need_id"] = json!(NEED_ID.to_uppercase())
        }),
        ("a resolved's reason on an open", &|b: &mut Value| {
            b["reason"] = json!("applied")
        }),
        ("host_trust_gen 0", &|b: &mut Value| {
            b["host_trust_gen"] = json!(0)
        }),
    ] {
        assert_eq!(both(&edit(&open, f)), malformed, "{what}");
    }
    for (what, f) in [
        (
            "an unlock's reason",
            &(|b: &mut Value| b["reason"] = json!("granted")) as &dyn Fn(&mut Value),
        ),
        ("a recipient on a resolved", &|b: &mut Value| {
            b["recipient"] = json!({"device_id": "dev-mac", "enc_kid": "00".repeat(8)})
        }),
        ("no resolved_at", &|b: &mut Value| {
            b.as_object_mut().unwrap().remove("resolved_at");
        }),
    ] {
        assert_eq!(both(&edit(&res, f)), malformed, "{what}");
    }
    let by_another = resigned(&chain, &open, "host-b/host_key", &|_| {});
    assert_eq!(
        both(&by_another),
        (Some("bad_signature"), Some("bad_signature"))
    );
    for (what, f) in [
        (
            "another generation",
            &(|b: &mut Value| b["host_trust_gen"] = json!(2)) as &dyn Fn(&mut Value),
        ),
        ("another account", &|b: &mut Value| {
            b["account_id"] = json!("acct-test-2")
        }),
        ("an unknown host", &|b: &mut Value| {
            b["host_id"] = json!("host-z")
        }),
    ] {
        assert_eq!(
            both(&edit(&open, f)),
            (Some("binding"), Some("binding")),
            "{what}"
        );
    }
    // The window: after created_at, at most 15 minutes.
    let times = (Some("invalid_times"), Some("invalid_times"));
    assert_eq!(both(&edit(&open, &|b| b["expires_at"] = json!(NOW))), times);
    assert_eq!(
        both(&edit(&open, &|b| b["expires_at"] = json!(NOW + WINDOW + 1))),
        times
    );
    // Skew: the relay's 120 s for an open, a client's 300 s ahead.
    let ahead = |by: u64| {
        edit(&open, &|b| {
            b["created_at"] = json!(NOW + by);
            b["expires_at"] = json!(NOW + by + WINDOW);
        })
    };
    assert_eq!(both(&ahead(120_000)), (None, None));
    assert_eq!(both(&ahead(120_001)), (None, Some("skew")));
    assert_eq!(both(&ahead(300_001)), (Some("skew"), Some("skew")));
    assert!(KeyHint::verify(&res, log, NOW + 200_000, Verifier::Relay).is_ok());
    // Staleness at expires_at + 300 s.
    let stale_at = NOW + WINDOW + 300_000;
    assert_eq!(
        KeyHint::verify(&res, log, stale_at, Verifier::Client)
            .err()
            .map(|r| r.code()),
        Some("stale")
    );
    // The sealed part.
    let other = key_hint_to(&chain, log, "dev-laptop");
    let mut swapped = open.to_json();
    swapped["ct"] = other.to_json()["ct"].clone();
    let swapped = SignedObject::parse(swapped.to_string().as_bytes()).unwrap();
    let hint = verify_key(&swapped, log, Verifier::Relay);
    assert_eq!(hint.check_sealed(), Err(PushRefusal::BadSealed));
    assert_eq!(HintBook::new().offer_key(hint), Err(PushRefusal::BadSealed));
    // A refusal names the identity once the signature verified.
    let reported = KeyHint::verify_reporting(&ahead(300_001), log, NOW, Verifier::Client);
    assert_eq!(
        reported.err().map(|(r, id)| (r.code(), id.map(|i| *i))),
        Some((
            "skew",
            Some(Identity::KeyOpen {
                key: need_key(log, NEED_ID),
                device_id: "dev-mac".into()
            })
        ))
    );
}

/// Each kind has its own verifier: a key hint is no approval, alert,
/// unlock or task hint, and none of those is a key hint.
#[test]
fn each_kind_refuses_the_key_hint_and_back() {
    let chain = KeysChain::build();
    let log = chain.at(11);
    let open = key_hint_to(&chain, log, "dev-mac");
    let res = key_resolved(&chain, log, KeyReason::Ended);
    for object in [&open, &res] {
        for verifier in [Verifier::Client, Verifier::Relay] {
            assert!(matches!(
                Hint::verify(object, log, NOW, verifier),
                Err(PushRefusal::Malformed(_))
            ));
            assert!(matches!(
                AlertHint::verify(object, log, NOW, verifier),
                Err(PushRefusal::Malformed(_))
            ));
            assert!(matches!(
                UnlockHint::verify(object, log, NOW, verifier),
                Err(PushRefusal::Malformed(_))
            ));
            assert!(matches!(
                TaskHint::verify(object, log, NOW, verifier),
                Err(PushRefusal::Malformed(_))
            ));
        }
    }
    let file = load("r9-vectors-push-hint");
    let now = file["verifier_now"].as_u64().unwrap();
    let l = Membership::verify_chain(
        ACCOUNT,
        &genesis_hash(),
        &Vectors::load().entries(&["E1", "E2", "E3", "E4", "E5", "E6"]),
        &Clock::at(now).now,
    )
    .unwrap()
    .membership;
    for wire in [
        &file["open"][0],
        &file["resolved"],
        &file["outcome_unknown"][0],
        &file["unlock_requested"][0],
        &file["task_status"][0],
    ] {
        let object = SignedObject::parse(wire.to_string().as_bytes()).unwrap();
        assert!(matches!(
            KeyHint::verify(&object, &l, now, Verifier::Client),
            Err(PushRefusal::Malformed(_))
        ));
    }
}

/// The ack entries (as an unlock's; Atem's reading): `{"kind":
/// "key_needed", account_id, genesis_hash, host_id, host_trust_gen,
/// need_id, state, device_id?}`, `device_id` on opens only.
#[test]
fn the_key_ack_entries() {
    let chain = KeysChain::build();
    let log = chain.at(11);
    let open = verify_key(&key_hint_to(&chain, log, "dev-mac"), log, Verifier::Relay);
    let res = verify_key(
        &key_resolved(&chain, log, KeyReason::Applied),
        log,
        Verifier::Relay,
    );
    let genesis = genesis_hash().to_hex();
    let open_ack = json!({
        "kind": "key_needed", "account_id": ACCOUNT, "genesis_hash": genesis,
        "host_id": "host-a", "host_trust_gen": 1, "need_id": NEED_ID,
        "state": "open", "device_id": "dev-mac",
    });
    let resolved_ack = json!({
        "kind": "key_needed", "account_id": ACCOUNT, "genesis_hash": genesis,
        "host_id": "host-a", "host_trust_gen": 1, "need_id": NEED_ID,
        "state": "resolved",
    });
    assert_eq!(open.identity().to_ack(), open_ack);
    assert_eq!(res.identity().to_ack(), resolved_ack);
    for ack in [&open_ack, &resolved_ack] {
        let identity = Identity::from_ack(ack).unwrap();
        assert_eq!(&identity.to_ack(), ack);
        assert_eq!(identity.key(), None);
        assert_eq!(identity.unlock_key(), None);
        assert_eq!(identity.key_need(), Some(&need_key(log, NEED_ID)));
    }
    for (what, f) in [
        (
            "a device on a resolved",
            Box::new(|a: &mut Value| a["device_id"] = json!("dev-mac")) as Box<dyn Fn(&mut Value)>,
        ),
        (
            "an unknown field",
            Box::new(|a: &mut Value| a["extra"] = json!(1)),
        ),
        (
            "no state",
            Box::new(|a: &mut Value| {
                a.as_object_mut().unwrap().remove("state");
            }),
        ),
        (
            "a need_id of v5",
            Box::new(|a: &mut Value| a["need_id"] = json!(V5)),
        ),
        (
            "host_trust_gen 0",
            Box::new(|a: &mut Value| a["host_trust_gen"] = json!(0)),
        ),
    ] {
        let mut a = resolved_ack.clone();
        f(&mut a);
        assert!(Identity::from_ack(&a).is_err(), "{what}");
    }
    let mut a = open_ack.clone();
    a.as_object_mut().unwrap().remove("device_id");
    assert!(
        Identity::from_ack(&a).is_err(),
        "an open without its device"
    );
    let message = push::push_ack(&[open.identity(), res.identity()]);
    assert_eq!(
        push::parse_push_ack(&message),
        vec![open.identity(), res.identity()]
    );
}

/// The book: identical bytes idempotent, other bytes a duplicate, a resolved
/// dominating its opens in either order; pruned after `expires_at + 300 s`.
#[test]
fn the_key_book() {
    let chain = KeysChain::build();
    let log = chain.at(11);
    let open = verify_key(&key_hint_to(&chain, log, "dev-mac"), log, Verifier::Client);
    let again = verify_key(&key_hint_to(&chain, log, "dev-mac"), log, Verifier::Client);
    assert_ne!(open.object(), again.object());
    let res = verify_key(
        &key_resolved(&chain, log, KeyReason::Applied),
        log,
        Verifier::Client,
    );
    let key = need_key(log, NEED_ID);
    let mut b = HintBook::new();
    assert_eq!(b.offer_key(open.clone()), Ok(Accepted::Accepted));
    assert_eq!(b.offer_key(open.clone()), Ok(Accepted::Idempotent));
    assert_eq!(b.offer_key(again.clone()), Err(PushRefusal::Duplicate));
    assert_eq!(b.key_opens(&key), vec![&open]);
    assert_eq!(b.stored_key(open.object()), Some(&open));
    assert_eq!(b.offer_key(res.clone()), Ok(Accepted::Accepted));
    assert!(b.is_key_resolved(&key));
    assert_eq!(
        b.offer_key(open.clone()),
        Ok(Accepted::IgnoredAfterResolved)
    );
    let mut b = HintBook::new();
    assert_eq!(b.offer_key(res.clone()), Ok(Accepted::Accepted));
    assert_eq!(
        b.offer_key(open.clone()),
        Ok(Accepted::IgnoredAfterResolved)
    );
    b.prune(NOW + WINDOW + 300_000);
    assert!(!b.is_key_resolved(&key));
}

/// The relay's ledger: acknowledged by identity; scheduled from each hint's
/// signed `created_at`; the resolved hint replaces what went, collapsing on
/// the `need_id`.
#[test]
fn the_key_relay_ledger() {
    let chain = KeysChain::build();
    let log = chain.at(11);
    let hints = push::key_hints(
        &chain.book.provider,
        &host_key(),
        log,
        &need_key(log, NEED_ID),
        NOW,
        &key_plain(),
    )
    .unwrap();
    let device = |d: &str| RecipientInfo {
        class: if d == "dev-mac" {
            DeviceClass::Desktop
        } else {
            DeviceClass::Mobile
        },
        connected: false,
        immediate_mobile: false,
    };
    let mut ledger = RelayLedger::new();
    for h in &hints {
        let (verdict, identity) = ledger.receive_hint(h, log, NOW + 1_000);
        assert_eq!(verdict, Verdict::Accepted);
        assert_eq!(identity.unwrap().key_need(), Some(&need_key(log, NEED_ID)));
        assert_eq!(
            ledger.receive_hint(h, log, NOW + 600_000).0,
            Verdict::Idempotent
        );
    }
    let pushes = ledger.due(NOW + 1_000, &device);
    assert_eq!(
        pushes
            .iter()
            .map(|p| (p.device_id.as_str(), p.kind, p.collapse_id.as_str()))
            .collect::<Vec<_>>(),
        [("dev-mac", "desktop_os", NEED_ID)]
    );
    assert_eq!(ledger.next_wake(NOW + 1_000, &device), Some(NOW + 60_000));
    assert_eq!(
        ledger.due(NOW + 60_000, &device).len(),
        1,
        "dev-laptop, a phone"
    );
    let again = key_hint_to(&chain, log, "dev-mac");
    assert_eq!(
        ledger.receive_hint(&again, log, NOW + 2_000).0,
        Verdict::Refused(PushRefusal::Duplicate)
    );
    let res = key_resolved(&chain, log, KeyReason::Applied);
    let (verdict, identity) = ledger.receive_hint(&res, log, NOW + 70_000);
    assert_eq!(verdict, Verdict::Accepted);
    assert_eq!(
        identity,
        Some(Identity::KeyResolved {
            key: need_key(log, NEED_ID)
        })
    );
    let replaced: BTreeSet<(String, &str)> = ledger
        .due(NOW + 70_000, &device)
        .into_iter()
        .map(|p| (p.device_id, p.kind))
        .collect();
    assert_eq!(
        replaced,
        BTreeSet::from([
            ("dev-laptop".to_owned(), "replace"),
            ("dev-mac".to_owned(), "replace")
        ])
    );
    assert_eq!(ledger.next_wake(NOW + 80_000, &device), None);
    assert_eq!(
        ledger.receive_hint(&hints[0], log, NOW + 90_000).0,
        Verdict::IgnoredAfterResolved
    );
}

/// The outbox: resent every 10 s and at each reconnect until acknowledged;
/// an acknowledged resolved hint ends its need's opens.
#[test]
fn the_key_outbox() {
    let chain = KeysChain::build();
    let log = chain.at(11);
    let hints: Vec<KeyHint> = push::key_hints(
        &chain.book.provider,
        &host_key(),
        log,
        &need_key(log, NEED_ID),
        NOW,
        &key_plain(),
    )
    .unwrap()
    .iter()
    .map(|h| verify_key(h, log, Verifier::Client))
    .collect();
    let mut outbox = Outbox::new();
    let message = outbox.send_key_hints(&hints, NOW);
    assert_eq!(message["hints"].as_array().unwrap().len(), 2);
    assert!(outbox.tick(NOW + 9_999).is_empty());
    assert_eq!(outbox.tick(NOW + 10_000)[0]["hints"], message["hints"]);
    outbox.on_ack(&[hints[0].identity()]);
    assert_eq!(outbox.len(), 1);
    let res = verify_key(
        &key_resolved(&chain, log, KeyReason::Ended),
        log,
        Verifier::Client,
    );
    outbox.send_key_hints(std::slice::from_ref(&res), NOW + 20_000);
    assert_eq!(outbox.len(), 2);
    outbox.on_ack(&[res.identity()]);
    assert!(outbox.is_empty());
    outbox.send_key_hints(&hints, NOW);
    assert!(outbox.tick(NOW + WINDOW + 300_000).is_empty());
    assert!(outbox.is_empty());
}

/// The host's record of one episode: each custodian hinted once, one
/// promoted while it is open hinted later (its own `created_at`, the
/// episode's `expires_at`), nothing after it closed; the resolved hint
/// once.
#[test]
fn the_host_record_of_a_need() {
    let chain = KeysChain::build();
    let at9 = chain.at(9);
    let mut need = HostKeyNeed::new(need_key(at9, NEED_ID), NOW).unwrap();
    assert_eq!(need.expires_at, NOW + WINDOW);
    let first = need
        .open_hints(&chain.book.provider, &host_key(), at9, &key_plain(), NOW)
        .unwrap();
    assert_eq!(first.len(), 1, "dev-mac alone at 9");
    assert_eq!(first[0].body()["recipient"]["device_id"], "dev-mac");
    assert!(
        need.open_hints(
            &chain.book.provider,
            &host_key(),
            at9,
            &key_plain(),
            NOW + 5_000
        )
        .unwrap()
        .is_empty(),
        "never twice to one"
    );
    // dev-laptop added at 10: hinted on its own, signed now.
    let at10 = chain.at(10);
    let later = need
        .open_hints(
            &chain.book.provider,
            &host_key(),
            at10,
            &key_plain(),
            NOW + 60_000,
        )
        .unwrap();
    assert_eq!(later.len(), 1);
    assert_eq!(later[0].body()["recipient"]["device_id"], "dev-laptop");
    assert_eq!(later[0].body()["created_at"], NOW + 60_000);
    assert_eq!(later[0].body()["expires_at"], NOW + WINDOW);
    assert!(KeyHint::verify(&later[0], at10, NOW + 60_000, Verifier::Relay).is_ok());
    assert_eq!(
        need.hinted().cloned().collect::<Vec<_>>(),
        ["dev-laptop", "dev-mac"]
    );
    let resolved = need
        .close(
            &chain.book.provider,
            &host_key(),
            KeyReason::Applied,
            NOW + 90_000,
        )
        .unwrap()
        .unwrap();
    assert_eq!(resolved.body()["created_at"], NOW);
    assert!(need.is_closed());
    assert_eq!(
        need.close(
            &chain.book.provider,
            &host_key(),
            KeyReason::Ended,
            NOW + 91_000
        )
        .unwrap(),
        None
    );
    assert!(
        need.open_hints(
            &chain.book.provider,
            &host_key(),
            at10,
            &key_plain(),
            NOW + 92_000
        )
        .unwrap()
        .is_empty()
    );
    // A window that passed signs nothing more.
    let mut old = HostKeyNeed::new(need_key(at9, NEXT_ID), NOW).unwrap();
    old.open_hints(&chain.book.provider, &host_key(), at9, &key_plain(), NOW)
        .unwrap();
    assert!(
        old.open_hints(
            &chain.book.provider,
            &host_key(),
            at10,
            &key_plain(),
            NOW + WINDOW
        )
        .unwrap()
        .is_empty()
    );
    let mut bad = need_key(at9, NEED_ID);
    bad.need_id = V5.into();
    assert!(HostKeyNeed::new(bad, NOW).is_err());
}
