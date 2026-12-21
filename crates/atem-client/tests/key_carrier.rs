//! K delivery's carrier (e2e-encryption.md "K rotation v2 (#234)";
//! session-v1 R9.16 and R9.9): the `host.keys` ops (`key_get` → `key_info`,
//! `key_put` → `key_put_result`, their errors, who may call them), and the
//! `key_needed` push hint, open and resolved (its seal, its verifiers, its
//! identity and ack, the book, the outbox, the relay's ledger and the host's
//! record of one need), through the public API; and the push-hint vectors'
//! `key_*` entries.
mod support;

use std::collections::BTreeSet;

use atem_client::KeyId;
use atem_client::account_key::{
    KGrantWire, KeyBook, KeyCode, KeyMode, KeyNeed, KeyRefusal, KeyStatus, MigrationReport,
    Outcome, SignedStatement, migration_report, state_hash,
};
use atem_client::channel::Principal;
use atem_client::encoding::Hash32;
use atem_client::membership::HostNow;
use atem_client::principal::{Authority, Need};
use atem_client::session::keys::{
    BUSY_AGENT, BUSY_CALLS, ItemOutcome, ItemResult, KEYS_FEATURE, KeyGet, KeyInfo, KeyPut,
    KeyPutResult, KeyStateInfo, KeysError, MAX_GRANTS, key_get, key_put, keys_allowed, may_keys,
};
use atem_client::session::r9::Incoming;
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
