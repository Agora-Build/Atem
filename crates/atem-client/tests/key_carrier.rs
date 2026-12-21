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
    book.status(chain.at(11), &held(kids), false, JUDGE_NOW)
}

#[test]
fn key_info_is_read_exactly() {
    let chain = KeysChain::build();
    let status = status_at_11(&chain, &[KID1], None);
    let info = KeyInfo::of_status(RE, HOST, &host_device_pub(), &status, None, 0, 0).unwrap();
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
    let info =
        KeyInfo::of_status(RE, HOST, &host_device_pub(), &with_on, Some(&report), 0, 0).unwrap();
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
    let none = KeyBook::new(ACCOUNT).status(chain.at(7), &held(&[]), false, JUDGE_NOW);
    let info_none = KeyInfo::of_status(RE, HOST, &host_device_pub(), &none, None, 0, 0).unwrap();
    assert_eq!(
        KeyInfo::from_data(&info_none.to_json()["data"]),
        Ok(info_none)
    );
    // Locked.
    let locked = KeyBook::new(ACCOUNT).status(chain.at(11), &held(&[KID2]), true, JUDGE_NOW);
    let info_locked =
        KeyInfo::of_status(RE, HOST, &host_device_pub(), &locked, None, 0, 0).unwrap();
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
        json!({"outcome": "pending", "code": "kid_not_listed",
               "detail": "the kid isn't in the host's newest k_backup yet: kept, judged again as the list moves"})
    );
    // Each pending code says why it waits, in service text.
    for code in [
        KeyCode::SignerUnknown,
        KeyCode::KidNotListed,
        KeyCode::Locked,
    ] {
        let detail = ItemResult::of(&Outcome::Pending(code)).detail.unwrap();
        assert!(
            atem_client::host_route::service_text_ok(&detail),
            "{detail}"
        );
    }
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
    let status = book.status(list, &held(&[KID2]), false, JUDGE_NOW);
    assert_eq!(status.need, Some(KeyNeed::On));
    let info =
        KeyInfo::of_status(RE, HOST, &host_device_pub(), &status, book.migration(list), 0, 0).unwrap();
    assert_eq!(info.migration, Some(report));
    assert_eq!(info.need, Some(KeyNeed::On));
    // Without its report, a status needing `on` makes no key_info.
    assert!(KeyInfo::of_status(RE, HOST, &host_device_pub(), &status, None, 0, 0).is_err());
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
            r#"{"kid":"7A3C9E10","need":"state"}"#.to_owned(),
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
/// the host's collapse id (stable across its episodes, never the
/// `need_id`), and an episode is forgotten once its hints are stale.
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
        [(
            "dev-mac",
            "desktop_os",
            need_key(log, NEED_ID).collapse_id().as_str()
        )]
    );
    // Every episode of this host's need collapses on one id; another
    // host's doesn't.
    let collapse = need_key(log, NEED_ID).collapse_id();
    assert_eq!(need_key(log, NEXT_ID).collapse_id(), collapse);
    assert_ne!(
        KeyNeedKey::new(log, "host-b", 1, NEED_ID).collapse_id(),
        collapse
    );
    assert_ne!(
        KeyNeedKey::new(log, "host-a", 2, NEED_ID).collapse_id(),
        collapse
    );
    assert!(collapse.starts_with("key-") && collapse.len() == 36);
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
    // The next episode, unanswered: its stages push under the same id, and
    // it is forgotten once its hints are stale.
    let next_at = NOW + WINDOW;
    let next = push::key_hints(
        &chain.book.provider,
        &host_key(),
        log,
        &need_key(log, NEXT_ID),
        next_at,
        &key_plain(),
    )
    .unwrap();
    for h in &next {
        assert_eq!(
            ledger.receive_hint(h, log, next_at + 1_000).0,
            Verdict::Accepted
        );
    }
    let pushes = ledger.due(next_at + 1_000, &device);
    assert_eq!(pushes.len(), 1);
    assert_eq!(pushes[0].collapse_id, collapse);
    assert_eq!(
        ledger.next_wake(next_at + 1_000, &device),
        Some(next_at + 60_000)
    );
    assert!(ledger.due(next_at + WINDOW + 300_000, &device).is_empty());
    assert_eq!(ledger.next_wake(next_at + WINDOW + 300_000, &device), None);
}

/// Two episodes of one host under its one collapse id: the first one's
/// resolved hint and the next one's opens accepted before one `due()`, in
/// either order, never let the resolved episode's `replace` overwrite the
/// next episode's live notification; an older episode's open arriving
/// after a newer one pushes nothing.
#[test]
fn a_resolved_episode_never_replaces_the_next_one() {
    let chain = KeysChain::build();
    let log = chain.at(11);
    let device = |d: &str| RecipientInfo {
        class: if d == "dev-mac" {
            DeviceClass::Desktop
        } else {
            DeviceClass::Mobile
        },
        connected: false,
        immediate_mobile: false,
    };
    let first = push::key_hints(
        &chain.book.provider,
        &host_key(),
        log,
        &need_key(log, NEED_ID),
        NOW,
        &key_plain(),
    )
    .unwrap();
    let resolved = key_resolved(&chain, log, KeyReason::Applied);
    let next_at = NOW + 30_000;
    let next = push::key_hints(
        &chain.book.provider,
        &host_key(),
        log,
        &need_key(log, NEXT_ID),
        next_at,
        &KeyPlain {
            kid: KID2.into(),
            need: KeyNeed::State,
        },
    )
    .unwrap();
    let collapse = need_key(log, NEED_ID).collapse_id();
    for resolved_first in [true, false] {
        let mut ledger = RelayLedger::new();
        for h in &first {
            assert_eq!(
                ledger.receive_hint(h, log, NOW + 1_000).0,
                Verdict::Accepted
            );
        }
        assert_eq!(
            ledger.due(NOW + 1_000, &device).len(),
            1,
            "the first episode's desktop push"
        );
        let mut later: Vec<&SignedObject> = vec![&resolved];
        later.extend(next.iter());
        if !resolved_first {
            later.rotate_left(1);
        }
        for h in later {
            assert_eq!(
                ledger.receive_hint(h, log, next_at + 1_000).0,
                Verdict::Accepted
            );
        }
        let pushes = ledger.due(next_at + 1_000, &device);
        assert_eq!(
            pushes
                .iter()
                .map(|p| (p.device_id.as_str(), p.kind, p.collapse_id.as_str()))
                .collect::<Vec<_>>(),
            [("dev-mac", "desktop_os", collapse.as_str())],
            "the next episode's push only, no replace after it (resolved first: {resolved_first})"
        );
        // The first episode sends nothing more; the next one goes on.
        assert_eq!(
            ledger.next_wake(next_at + 1_000, &device),
            Some(next_at + 60_000)
        );
        let mobile = ledger.due(next_at + 60_000, &device);
        assert_eq!(mobile.len(), 1);
        assert_eq!(mobile[0].kind, "mobile");
        assert_eq!(mobile[0].due_at, next_at + 60_000);
    }
    // An older episode's opens arriving after the newer one's: nothing.
    let mut ledger = RelayLedger::new();
    for h in &next {
        ledger.receive_hint(h, log, next_at + 1_000);
    }
    assert_eq!(ledger.due(next_at + 1_000, &device).len(), 1);
    for h in &first {
        assert_eq!(
            ledger.receive_hint(h, log, next_at + 2_000).0,
            Verdict::Accepted
        );
    }
    assert!(ledger.due(next_at + 2_000, &device).is_empty());
    assert_eq!(
        ledger.next_wake(next_at + 2_000, &device),
        Some(next_at + 60_000)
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

// ======================================== keys/keys-v1.json's key_ops

/// Each op's messages as received: what the strict readers take and
/// refuse, a result's correlation with its put, and the host's errors.
#[test]
fn the_vector_key_ops() {
    let v = load("keys/keys-v1");
    let ops = &v["key_ops"];
    let cases = |name: &str| ops[name].as_array().unwrap().clone();
    let mut counted = 0;
    for case in cases("key_get") {
        let text = case["text"].as_str().unwrap();
        assert_eq!(
            KeyGet::decode(text.as_bytes()).is_ok(),
            case["valid"].as_bool().unwrap(),
            "key_get {}",
            case["name"]
        );
        counted += 1;
    }
    for case in cases("key_put") {
        let text = case["text"].as_str().unwrap();
        assert_eq!(
            KeyPut::decode(text.as_bytes()).is_ok(),
            case["valid"].as_bool().unwrap(),
            "key_put {}",
            case["name"]
        );
        counted += 1;
    }
    for case in cases("key_info") {
        let text = case["text"].as_str().unwrap();
        let read = matches!(Incoming::parse(text.as_bytes()), Ok(Incoming::KeyInfo(_)));
        assert_eq!(
            read,
            case["valid"].as_bool().unwrap(),
            "key_info {}",
            case["name"]
        );
        if let Ok(Incoming::KeyInfo(info)) = Incoming::parse(text.as_bytes()) {
            // What it says reads back exactly.
            let again = serde_json::from_str::<Value>(text).unwrap();
            assert_eq!(
                info.to_json()["data"]["device_pub"],
                again["data"]["device_pub"]
            );
            assert_eq!(
                KeyInfo::from_data(&info.to_json()["data"]),
                Ok(*info.clone())
            );
            // The values themselves (re-review 2 of PR B, M-4): a reader
            // that dropped them would pass the round trip above.
            let data = &again["data"];
            assert_eq!(info.held_plain, data["held_plain"].as_u64().unwrap());
            assert_eq!(info.held_vaults, data["held_vaults"].as_u64().unwrap());
            if case["name"] == "plain_rows_held" {
                assert_eq!((info.held_plain, info.held_vaults), (3, 1));
                assert_eq!(info.migration, None);
                assert_eq!(info.need, None);
            }
        }
        counted += 1;
    }
    for case in cases("key_put_result") {
        let text = case["text"].as_str().unwrap();
        let read = matches!(
            Incoming::parse(text.as_bytes()),
            Ok(Incoming::KeyPutResult(_))
        );
        assert_eq!(
            read,
            case["valid"].as_bool().unwrap(),
            "key_put_result {}",
            case["name"]
        );
        counted += 1;
    }
    assert!(counted > 60);
    let put_named = |name: &str| {
        let case = cases("key_put")
            .into_iter()
            .find(|c| c["name"] == name)
            .unwrap();
        KeyPut::decode(case["text"].as_str().unwrap().as_bytes()).unwrap()
    };
    for a in ops["answers"].as_array().unwrap() {
        let put = put_named(a["put"].as_str().unwrap());
        let Ok(Incoming::KeyPutResult(result)) =
            Incoming::parse(a["result"].as_str().unwrap().as_bytes())
        else {
            panic!("a result: {a}")
        };
        assert_eq!(result.answers(&put), a["answers"].as_bool().unwrap(), "{a}");
    }
    for e in ops["errors"].as_array().unwrap() {
        let error = match e["name"].as_str().unwrap() {
            "forbidden" => KeysError::Forbidden,
            "unsupported" => KeysError::Unsupported,
            "busy_agent" => KeysError::Busy(BUSY_AGENT),
            "busy_calls" => KeysError::Busy(BUSY_CALLS),
            other => panic!("{other}"),
        };
        assert_eq!(error.code(), e["code"].as_str().unwrap());
        assert_eq!(error.detail(), e["detail"].as_str().unwrap());
    }
}

// ============================== r9-vectors-push-hint's key_* entries

const N1: &str = "4b1e2c3d-5a6f-4e7d-8c9b-0a1b2c3d4e5f";
const N2: &str = "5c2f3d4e-6b7a-4f8e-9d0c-1b2c3d4e5f60";

fn log_l() -> Membership {
    Membership::verify_chain(
        ACCOUNT,
        &genesis_hash(),
        &Vectors::load().entries(&["E1", "E2", "E3", "E4", "E5", "E6"]),
        &Clock::at(push_now()).now,
    )
    .unwrap()
    .membership
}

fn push_now() -> u64 {
    load("r9-vectors-push-hint")["verifier_now"]
        .as_u64()
        .unwrap()
}

/// `ikmE = SHA-256(enc(["atem-r9-test-ikm", label]))`, as the file's other
/// hints derive theirs.
fn push_ikm(label: &str) -> [u8; 32] {
    Hash32::of_enc(&[b"atem-r9-test-ikm", label.as_bytes()]).0
}

/// An episode of the push vectors: its need id, its window, what it asks.
struct VecNeed {
    name: &'static str,
    need_id: &'static str,
    created_at: u64,
    plain: KeyPlain,
}

fn vec_needs(now: u64) -> [VecNeed; 2] {
    [
        VecNeed {
            name: "N1",
            need_id: N1,
            created_at: now + 2_000,
            plain: KeyPlain {
                kid: KID2.into(),
                need: KeyNeed::Grant,
            },
        },
        VecNeed {
            name: "N2",
            need_id: N2,
            created_at: now + 5_000,
            plain: KeyPlain {
                kid: KID2.into(),
                need: KeyNeed::On,
            },
        },
    ]
}

/// The `key_*` entries of `r9-vectors-push-hint` (beside the file's other
/// fields, whose bytes never move): every value from the crate's own
/// builders, ephemerals derived from labels, ids fixed.
fn key_push_vectors(book: &Book) -> std::collections::BTreeMap<&'static str, Value> {
    use atem_client::encoding::hex;
    let log = log_l();
    let now = push_now();
    let needs = vec_needs(now);
    let host = KeyId::new(HOST_KEY);
    let key_of = |n: &VecNeed| KeyNeedKey::new(&log, "host-a", 1, n.need_id);
    let mut hints = Vec::new();
    let mut details = Vec::new();
    let mut acks = Vec::new();
    let mut open = |n: &VecNeed, device: &str| {
        let label = format!("key-{}-{device}", n.name);
        let enc_key = book.public(&format!("{device}/enc"));
        let expires_at = n.created_at + WINDOW;
        let object = push::key_hint_with_ikm(
            &book.provider,
            &host,
            &key_of(n),
            n.created_at,
            expires_at,
            device,
            &enc_key,
            &n.plain,
            &push_ikm(&label),
        )
        .unwrap();
        let kid = atem_client::keys::enc_kid(&enc_key).unwrap();
        let sealed = object.sealed().unwrap();
        let info = push::key_seal_info(&key_of(n), n.created_at, expires_at, device, &kid).unwrap();
        details.push(json!({
            "need": n.name,
            "device_id": device,
            "enc_kid": kid,
            "ikm_label": label,
            "ikmE_hex": hex(&push_ikm(&label)),
            "info_hex": hex(&info),
            "plain_jcs": format!(r#"{{"kid":"{}","need":"{}"}}"#, n.plain.kid, n.plain.need.as_str()),
            "sealed_hash": Hash32::of_enc(&[&sealed.enc, &sealed.ct]).to_hex(),
            "enc_hex": hex(&sealed.enc),
            "ct_hex": hex(&sealed.ct),
            "signing_input_hex": hex(object.signing_input().as_bytes()),
        }));
        acks.push(
            Identity::KeyOpen {
                key: key_of(n),
                device_id: device.into(),
            }
            .to_ack(),
        );
        hints.push(object.to_json());
    };
    open(&needs[0], "dev-mac");
    open(&needs[0], "dev-phone");
    open(&needs[1], "dev-mac");
    for (n, reason) in [
        (&needs[0], KeyReason::Applied),
        (&needs[1], KeyReason::Ended),
    ] {
        let object = push::key_resolved_hint(
            &book.provider,
            &host,
            &key_of(n),
            n.created_at,
            n.created_at + WINDOW,
            reason,
            now + 22_000,
        )
        .unwrap();
        details.push(json!({
            "need": n.name,
            "signing_input_hex": hex(object.signing_input().as_bytes()),
        }));
        acks.push(Identity::KeyResolved { key: key_of(n) }.to_ack());
        hints.push(object.to_json());
    }
    let wire = |i: usize| SignedObject::from_strict(&strict(&hints[i])).unwrap();
    let (n1_phone, n1_resolved) = (wire(1), wire(3));
    let resign = |o: &SignedObject, signer: &str, f: &dyn Fn(&mut Value)| {
        let mut body = o.body().clone();
        f(&mut body);
        let signed = SignedObject::sign(&book.provider, &KeyId::new(signer), body).unwrap();
        match o.sealed() {
            Some(s) => signed.with_sealed(s.clone()),
            None => signed,
        }
    };
    let edit = |o: &SignedObject, f: &dyn Fn(&mut Value)| resign(o, HOST_KEY, f).to_json();

    // Refused hints: re-signed bodies of N1's hints (an open keeps its sealed
    // envelope), so only the stated rule refuses each; each with the codes
    // of both verifiers at its clock.
    let mut invalid = Vec::new();
    let mut case = |name: &str,
                    hint: Value,
                    at: u64,
                    client: &str,
                    relay: &str,
                    book_: &[usize],
                    reason: &str| {
        invalid.push(json!({
            "name": name, "hint": hint, "now": at, "client": client, "relay": relay,
            "book": book_, "reason": reason,
        }));
    };
    for (name, hint, reason) in [
        (
            "unknown_field",
            edit(&n1_phone, &|b| b["extra"] = json!(1)),
            "an unknown field",
        ),
        (
            "kid_in_the_clear",
            edit(&n1_phone, &|b| b["kid"] = json!(KID2)),
            "the kid beside the identity: only the sealed part names it",
        ),
        (
            "no_kind",
            edit(&n1_phone, &|b| {
                b.as_object_mut().unwrap().remove("kind");
            }),
            "no kind",
        ),
        (
            "another_kind",
            edit(&n1_phone, &|b| b["kind"] = json!("key_rotated")),
            "kind `key_rotated`: the kind is `key_needed`",
        ),
        (
            "unknown_state",
            edit(&n1_phone, &|b| b["state"] = json!("seen")),
            "state `seen`",
        ),
        (
            "unlock_id_instead",
            edit(&n1_phone, &|b| {
                b.as_object_mut().unwrap().remove("need_id");
                b["unlock_id"] = json!(N1);
            }),
            "an unlock's `unlock_id` where the `need_id` belongs",
        ),
        (
            "need_id_v5",
            edit(&n1_phone, &|b| b["need_id"] = json!(V5)),
            "a need_id that isn't a UUID v4",
        ),
        (
            "need_id_upper_case",
            edit(&n1_phone, &|b| b["need_id"] = json!(N1.to_uppercase())),
            "a need_id in upper case",
        ),
        (
            "host_trust_gen_zero",
            edit(&n1_phone, &|b| b["host_trust_gen"] = json!(0)),
            "host_trust_gen 0",
        ),
        (
            "reason_on_an_open",
            edit(&n1_phone, &|b| b["reason"] = json!("applied")),
            "a resolved hint's reason on an open one",
        ),
        (
            "recipient_on_a_resolved",
            edit(&n1_resolved, &|b| {
                b["recipient"] = json!({"device_id": "dev-mac", "enc_kid": "00".repeat(8)})
            }),
            "a recipient on a resolved hint",
        ),
        (
            "an_unlocks_reason",
            edit(&n1_resolved, &|b| b["reason"] = json!("granted")),
            "an unlock's reason: a need ends applied or ended",
        ),
        (
            "no_resolved_at",
            edit(&n1_resolved, &|b| {
                b.as_object_mut().unwrap().remove("resolved_at");
            }),
            "a resolved hint without resolved_at",
        ),
    ] {
        case(name, hint, now, "malformed", "malformed", &[], reason);
    }
    case(
        "signed_by_another_host",
        resign(&n1_phone, "host-b/host_key", &|_| {}).to_json(),
        now,
        "bad_signature",
        "bad_signature",
        &[],
        "signed by host-b's key, not host-a's newest",
    );
    case(
        "another_generation",
        edit(&n1_phone, &|b| b["host_trust_gen"] = json!(2)),
        now,
        "binding",
        "binding",
        &[],
        "host_trust_gen 2: not host-a's in log L",
    );
    case(
        "another_account",
        edit(&n1_phone, &|b| b["account_id"] = json!("acct-test-2")),
        now,
        "binding",
        "binding",
        &[],
        "another account",
    );
    case(
        "an_unknown_host",
        edit(&n1_phone, &|b| b["host_id"] = json!("host-z")),
        now,
        "binding",
        "binding",
        &[],
        "a host log L doesn't hold",
    );
    let c = needs[0].created_at;
    case(
        "an_empty_window",
        edit(&n1_phone, &|b| b["expires_at"] = json!(c)),
        now,
        "invalid_times",
        "invalid_times",
        &[],
        "expires_at = created_at",
    );
    case(
        "a_window_over_15_minutes",
        edit(&n1_phone, &|b| b["expires_at"] = json!(c + WINDOW + 1)),
        now,
        "invalid_times",
        "invalid_times",
        &[],
        "expires_at 15 minutes and 1 ms after created_at",
    );
    let at = |by: i64| {
        edit(&n1_phone, &|b| {
            let created = (now as i64 + by) as u64;
            b["created_at"] = json!(created);
            b["expires_at"] = json!(created + WINDOW);
        })
    };
    case(
        "created_at_the_relays_bound",
        at(120_000),
        now,
        "accepted",
        "accepted",
        &[],
        "created 120 s ahead of the clock: both take it",
    );
    case(
        "created_behind_the_relay",
        at(-120_001),
        now,
        "accepted",
        "skew",
        &[],
        "created 120 s and 1 ms behind: the relay's skew bound, not a client's",
    );
    case(
        "created_ahead_of_the_relay",
        at(120_001),
        now,
        "accepted",
        "skew",
        &[],
        "created 120 s and 1 ms ahead",
    );
    case(
        "created_at_the_clients_bound",
        at(300_000),
        now,
        "accepted",
        "skew",
        &[],
        "created 300 s ahead: a client takes it",
    );
    case(
        "created_far_ahead",
        at(300_001),
        now,
        "skew",
        "skew",
        &[],
        "created 300 s and 1 ms ahead",
    );
    let resolved_ahead = edit(&n1_resolved, &|b| {
        b["created_at"] = json!(now + 200_000);
        b["expires_at"] = json!(now + 200_000 + WINDOW);
    });
    case(
        "a_resolved_ahead_of_the_relay",
        resolved_ahead,
        now,
        "accepted",
        "accepted",
        &[],
        "a resolved hint created 200 s ahead: the relay's bound is an open's",
    );
    let expires = n1_resolved.body()["expires_at"].as_u64().unwrap();
    case(
        "stale",
        n1_resolved.to_json(),
        expires + 300_000,
        "stale",
        "stale",
        &[],
        "at expires_at + 300 s",
    );
    case(
        "stale_bound",
        n1_resolved.to_json(),
        expires + 299_999,
        "accepted",
        "accepted",
        &[],
        "1 ms before staleness",
    );
    let other = wire(0);
    let mut swapped = n1_phone.to_json();
    swapped["ct"] = other.to_json()["ct"].clone();
    case(
        "another_seal",
        swapped,
        now,
        "bad_sealed",
        "bad_sealed",
        &[],
        "dev-mac's ciphertext under dev-phone's sealed_hash",
    );
    let mut bare = n1_phone.to_json();
    bare.as_object_mut().unwrap().remove("enc");
    bare.as_object_mut().unwrap().remove("ct");
    case(
        "open_without_its_seal",
        bare,
        now,
        "bad_sealed",
        "bad_sealed",
        &[],
        "an open hint without its sealed part",
    );
    let mut carrying = n1_resolved.to_json();
    carrying["enc"] = n1_phone.to_json()["enc"].clone();
    carrying["ct"] = n1_phone.to_json()["ct"].clone();
    case(
        "resolved_with_a_seal",
        carrying,
        now,
        "bad_sealed",
        "bad_sealed",
        &[],
        "a resolved hint carrying a sealed part",
    );
    let again = push::key_hint_with_ikm(
        &book.provider,
        &host,
        &key_of(&needs[0]),
        needs[0].created_at,
        needs[0].created_at + WINDOW,
        "dev-phone",
        &book.public("dev-phone/enc"),
        &needs[0].plain,
        &push_ikm("key-N1-dev-phone-again"),
    )
    .unwrap();
    case(
        "duplicate",
        again.to_json(),
        now,
        "duplicate",
        "duplicate",
        &[1],
        "the identity of key_needed[1] with other bytes (another ephemeral), offered after it: the first stays",
    );

    let sequences = json!([
        {"name": "opens_then_resolved", "hints": [0, 1, 3, 0], "verdicts": ["accepted", "accepted", "accepted", "ignored_after_resolved"]},
        {"name": "resolved_first", "hints": [3, 1], "verdicts": ["accepted", "ignored_after_resolved"]},
        {"name": "the_same_bytes_again", "hints": [2, 2], "verdicts": ["accepted", "idempotent"]},
        {"name": "another_episode_is_its_own_need", "hints": [3, 2, 4, 2], "verdicts": ["accepted", "accepted", "accepted", "ignored_after_resolved"]},
    ]);
    let cross_kind = json!([
        {"name": "key_open_to_the_approval_verifier", "from": "key_needed", "index": 0, "verifier": "approval", "code": "malformed"},
        {"name": "key_open_to_the_alert_verifier", "from": "key_needed", "index": 0, "verifier": "alert", "code": "malformed"},
        {"name": "key_open_to_the_unlock_verifier", "from": "key_needed", "index": 0, "verifier": "unlock", "code": "malformed"},
        {"name": "key_open_to_the_task_verifier", "from": "key_needed", "index": 0, "verifier": "task", "code": "malformed"},
        {"name": "key_resolved_to_the_unlock_verifier", "from": "key_needed", "index": 3, "verifier": "unlock", "code": "malformed"},
        {"name": "approval_open_to_the_key_verifier", "from": "open", "index": 0, "verifier": "key", "code": "malformed"},
        {"name": "alert_to_the_key_verifier", "from": "outcome_unknown", "index": 0, "verifier": "key", "code": "malformed"},
        {"name": "unlock_open_to_the_key_verifier", "from": "unlock_requested", "index": 0, "verifier": "key", "code": "malformed"},
        {"name": "unlock_resolved_to_the_key_verifier", "from": "unlock_requested", "index": 5, "verifier": "key", "code": "malformed"},
        {"name": "task_to_the_key_verifier", "from": "task_status", "index": 0, "verifier": "key", "code": "malformed"},
    ]);
    let open_ack = acks[1].clone();
    let resolved_ack = acks[3].clone();
    let ack_edit = |a: &Value, f: &dyn Fn(&mut serde_json::Map<String, Value>)| {
        let mut a = a.clone();
        f(a.as_object_mut().unwrap());
        a
    };
    let invalid_acks = json!([
        {"name": "a_device_on_a_resolved", "ack": ack_edit(&resolved_ack, &|a| { a.insert("device_id".into(), json!("dev-phone")); })},
        {"name": "an_open_without_its_device", "ack": ack_edit(&open_ack, &|a| { a.remove("device_id"); })},
        {"name": "an_unknown_field", "ack": ack_edit(&open_ack, &|a| { a.insert("extra".into(), json!(1)); })},
        {"name": "no_state", "ack": ack_edit(&resolved_ack, &|a| { a.remove("state"); })},
        {"name": "a_seens_state", "ack": ack_edit(&open_ack, &|a| { a.insert("state".into(), json!("seen")); })},
        {"name": "a_need_id_v5", "ack": ack_edit(&open_ack, &|a| { a.insert("need_id".into(), json!(V5)); })},
        {"name": "a_need_id_upper_case", "ack": ack_edit(&open_ack, &|a| { a.insert("need_id".into(), json!(N1.to_uppercase())); })},
        {"name": "host_trust_gen_zero", "ack": ack_edit(&resolved_ack, &|a| { a.insert("host_trust_gen".into(), json!(0)); })},
        {"name": "genesis_upper_case", "ack": ack_edit(&resolved_ack, &|a| { let g = a["genesis_hash"].as_str().unwrap().to_uppercase(); a.insert("genesis_hash".into(), json!(g)); })},
        {"name": "an_empty_account", "ack": ack_edit(&open_ack, &|a| { a.insert("account_id".into(), json!("")); })},
        {"name": "an_unlock_id_instead", "ack": ack_edit(&open_ack, &|a| { a.remove("need_id"); a.insert("unlock_id".into(), json!(N1)); })},
    ]);
    std::collections::BTreeMap::from([
        ("key_cross_kind", cross_kind),
        ("key_needed", Value::Array(hints)),
        ("key_needed_acks", Value::Array(acks)),
        ("key_needed_details", Value::Array(details)),
        ("key_needed_invalid", Value::Array(invalid)),
        ("key_needed_invalid_acks", invalid_acks),
        ("key_needed_sequences", sequences),
        (
            "key_note",
            json!(
                "Hints of kind key_needed (e2e-encryption.md \"K rotation v2 (#234)\", \"The key_needed push hint\"; Atem's readings, for Astation's confirmation, #234): the body's type is atem-push-hint and its label atem-push-hint-v1, told apart by `kind` with a `state` (open: recipient and sealed_hash; resolved: reason applied or ended, and resolved_at, no recipient or seal). Its identity is a need's episode, need_id (a UUID v4 the host draws for each 15-minute episode). The sealed plaintext is jcs({\"kid\", \"need\"}), need grant, state or on. info = enc([\"atem-push-seal-v1\", account_id, genesis_hash, host_id, u64(host_trust_gen), \"key_needed\", need_id, u64(created_at), u64(expires_at), device_id, enc_kid]) (11 fields). ikmE_hex = SHA-256(enc([\"atem-r9-test-ikm\", ikm_label])). key_needed: N1's opens to dev-mac and dev-phone (need grant), N2's to dev-mac (need on), then N1's resolved hint (applied) and N2's (ended). The window is expires_at after created_at by at most 900000 ms (the host's episodes are exactly that). key_needed_acks are the push_ack entries, device_id on opens only (8 and 7 keys). Each key_needed_invalid is refused (or taken: `accepted`) by a client and by the relay at its `now`, after the hints its `book` lists were offered; an open keeps N1's dev-phone envelope unless the case is about the seal. key_needed_sequences: the relay's verdicts as the hints come. key_cross_kind: each kind's verifier refuses the other kinds' hints (malformed). key_needed_invalid_acks: ack entries of the kind that don't read."
            ),
        ),
    ])
}

/// Adds the `key_*` entries to `r9-vectors-push-hint`: text insertion
/// before `kind` (the fields are in byte order), so every other byte stays.
/// A file that already has them is rewritten from the old fields.
#[test]
#[ignore = "writes the key_needed push hint vectors"]
fn write_key_push_vectors() {
    let path = fixtures_dir().join("r9-vectors-push-hint.json");
    let mut text = std::fs::read_to_string(&path).unwrap();
    let anchor = "  \"kind\": ";
    if let Some(start) = text.find("\n  \"key_").map(|at| at + 1) {
        let end = text.find(anchor).unwrap();
        text.replace_range(start..end, "");
    }
    let fields = key_push_vectors(&Book::load());
    let pretty = serde_json::to_string_pretty(&serde_json::Map::from_iter(
        fields.iter().map(|(k, v)| ((*k).to_owned(), v.clone())),
    ))
    .unwrap();
    let lines: Vec<&str> = pretty.lines().collect();
    let mut block = lines[1..lines.len() - 1].join("\n");
    block.push_str(",\n");
    let at = text.find(anchor).unwrap();
    text.insert_str(at, &block);
    let parsed: Value = serde_json::from_str(&text).unwrap();
    for (key, value) in &fields {
        assert_eq!(parsed[key], *value, "{key}");
    }
    std::fs::write(path, text).unwrap();
}

/// What a verifier makes of a key hint at `now`, after the hints of `book`
/// were offered: its refusal's code, or `accepted`.
fn key_verdict(
    object: &SignedObject,
    log: &Membership,
    now: u64,
    verifier: Verifier,
    book: &[SignedObject],
) -> String {
    let mut b = HintBook::new();
    for o in book {
        b.offer_key(KeyHint::verify(o, log, now, verifier).unwrap())
            .unwrap();
    }
    match KeyHint::verify(object, log, now, verifier) {
        Err(r) => r.code().to_owned(),
        Ok(hint) => match b.offer_key(hint) {
            Err(r) => r.code().to_owned(),
            Ok(_) => "accepted".to_owned(),
        },
    }
}

/// `r9-vectors-push-hint`'s key entries: exactly what the core builds; every
/// hint verified by a client and by the relay, opened by its custodian only,
/// its ack entry; each refused case's codes from the core's verifier and
/// book; the relay ledger's verdicts over the sequences; each kind's
/// verifier refusing the others.
#[test]
fn the_push_hint_files_key_vectors() {
    let file = load("r9-vectors-push-hint");
    let book = Book::load();
    let log = log_l();
    let now = push_now();
    for (key, value) in key_push_vectors(&book) {
        assert_eq!(
            file[key], value,
            "{key}: the file holds what the core builds"
        );
    }
    let object = |w: &Value| SignedObject::from_strict(&strict(w)).unwrap();
    let hints: Vec<SignedObject> = file["key_needed"]
        .as_array()
        .unwrap()
        .iter()
        .map(object)
        .collect();
    let details = file["key_needed_details"].as_array().unwrap();
    let acks = file["key_needed_acks"].as_array().unwrap();
    assert_eq!((hints.len(), details.len(), acks.len()), (5, 5, 5));
    for ((o, d), ack) in hints.iter().zip(details).zip(acks) {
        for verifier in [Verifier::Client, Verifier::Relay] {
            let hint = KeyHint::verify(o, &log, now, verifier).unwrap();
            hint.check_sealed().unwrap();
            assert_eq!(&hint.identity().to_ack(), ack);
            if let KeyHintState::Open { device_id, .. } = hint.state() {
                let plain = hint
                    .open(
                        &book.provider,
                        &KeyId::new(format!("{device_id}/enc")),
                        device_id,
                    )
                    .unwrap();
                assert_eq!(
                    d["plain_jcs"].as_str().unwrap(),
                    format!(
                        r#"{{"kid":"{}","need":"{}"}}"#,
                        plain.kid,
                        plain.need.as_str()
                    )
                );
                let other = if device_id == "dev-mac" {
                    "dev-phone"
                } else {
                    "dev-mac"
                };
                assert!(
                    hint.open(&book.provider, &KeyId::new(format!("{other}/enc")), other)
                        .is_err()
                );
            }
        }
        assert_eq!(Identity::from_ack(ack).unwrap().to_ack(), *ack);
    }
    for c in file["key_needed_invalid"].as_array().unwrap() {
        let before: Vec<SignedObject> = c["book"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| hints[i.as_u64().unwrap() as usize].clone())
            .collect();
        let at = c["now"].as_u64().unwrap();
        let o = object(&c["hint"]);
        assert_eq!(
            key_verdict(&o, &log, at, Verifier::Client, &before),
            c["client"].as_str().unwrap(),
            "{}: client",
            c["name"]
        );
        assert_eq!(
            key_verdict(&o, &log, at, Verifier::Relay, &before),
            c["relay"].as_str().unwrap(),
            "{}: relay",
            c["name"]
        );
    }
    for s in file["key_needed_sequences"].as_array().unwrap() {
        let mut ledger = RelayLedger::new();
        let got: Vec<String> = s["hints"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| {
                ledger
                    .receive_hint(&hints[i.as_u64().unwrap() as usize], &log, now)
                    .0
                    .code()
                    .to_owned()
            })
            .collect();
        let want: Vec<&str> = s["verdicts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(got, want, "{}", s["name"]);
    }
    for c in file["key_cross_kind"].as_array().unwrap() {
        let source = &file[c["from"].as_str().unwrap()];
        let wire = match c.get("index") {
            Some(i) => &source[i.as_u64().unwrap() as usize],
            None => source,
        };
        let o = object(wire);
        for verifier in [Verifier::Client, Verifier::Relay] {
            let code = match c["verifier"].as_str().unwrap() {
                "approval" => Hint::verify(&o, &log, now, verifier)
                    .err()
                    .map(|r| r.code()),
                "alert" => AlertHint::verify(&o, &log, now, verifier)
                    .err()
                    .map(|r| r.code()),
                "unlock" => UnlockHint::verify(&o, &log, now, verifier)
                    .err()
                    .map(|r| r.code()),
                "task" => TaskHint::verify(&o, &log, now, verifier)
                    .err()
                    .map(|r| r.code()),
                "key" => KeyHint::verify(&o, &log, now, verifier)
                    .err()
                    .map(|r| r.code()),
                other => panic!("{other}"),
            };
            assert_eq!(code, c["code"].as_str(), "{}", c["name"]);
        }
    }
    for c in file["key_needed_invalid_acks"].as_array().unwrap() {
        assert!(Identity::from_ack(&c["ack"]).is_err(), "{}", c["name"]);
    }
}
