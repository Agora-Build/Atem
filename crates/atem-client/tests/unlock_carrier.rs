//! Unlock custody's carrier (row 4 of the custody build; e2e-encryption.md
//! "Unlock custody (#234)", "Unlock requests: the carrier"; session-v1 R9.9
//! and R9.8): the `unlock_requested` push hint, open and resolved (its seal,
//! its verifiers, its identity and ack, the book, the outbox, the relay's
//! ledger and the host's record of one unlock), through the public API, and
//! the custody vectors' `unlock_hints`, rebuilt byte for byte.
mod support;

use std::collections::{BTreeMap, BTreeSet};

use atem_client::custody::custodians;
use atem_client::custody::unlock::{Ended, UNLOCK_TTL_MS};
use atem_client::encoding::{Hash32, dec, hex};
use atem_client::membership::{Entry, HostNow, Membership};
use atem_client::push::{
    self, Accepted, AlertHint, DeviceClass, Hint, HintBook, HostUnlock, Identity, Outbox,
    RecipientInfo, Refusal as PushRefusal, RelayLedger, UnlockHint, UnlockHintState, UnlockKey,
    UnlockPlain, UnlockReason, Verdict, Verifier,
};
use atem_client::{KeyId, KeyProvider, SignedObject};
use serde_json::{Value, json};
use support::*;

const UNLOCK_ID: &str = "3f2a9c4e-8b1d-4e6f-9a7b-2c5d8e1f4a6b";
const RETRY_ID: &str = "7c1e5a2b-9d3f-4a8e-b6c4-1f2e3d4c5b6a";
/// The verifier's clock: the unlock's `created_at`.
const NOW: u64 = 1_793_264_150_000;
const HOST: &str = "host-a/host_key";

fn log_l(v: &Vectors) -> Membership {
    let clock = Clock::at(1_793_264_000_000);
    Membership::verify_chain(
        ACCOUNT,
        &genesis_hash(),
        &v.entries(&["E1", "E2", "E3", "E4", "E5", "E6"]),
        &clock.now,
    )
    .unwrap()
    .membership
}

fn host() -> KeyId {
    KeyId::new(HOST)
}

fn key(log: &Membership) -> UnlockKey {
    UnlockKey::new(log, "host-a", 1, UNLOCK_ID)
}

fn plain() -> UnlockPlain {
    UnlockPlain {
        request_hash: Hash32::of(b"an atem-unlock-request-v1"),
    }
}

/// One open hint to `device`, at the unlock's window.
fn hint_to(book: &Book, log: &Membership, device: &str) -> SignedObject {
    push::unlock_hint(
        &book.provider,
        &host(),
        &key(log),
        NOW,
        NOW + UNLOCK_TTL_MS,
        device,
        &book.public(&format!("{device}/enc")),
        &plain(),
    )
    .unwrap()
}

fn resolved(book: &Book, log: &Membership, reason: UnlockReason) -> SignedObject {
    push::unlock_resolved_hint(
        &book.provider,
        &host(),
        &key(log),
        NOW,
        NOW + UNLOCK_TTL_MS,
        reason,
        NOW + 20_000,
    )
    .unwrap()
}

/// `object`'s body edited and signed again by `signer` (the sealed part
/// kept), so only the edited rule can refuse it.
fn resigned(
    book: &Book,
    object: &SignedObject,
    signer: &str,
    edit: &dyn Fn(&mut Value),
) -> SignedObject {
    let mut body = object.body().clone();
    edit(&mut body);
    let signed = SignedObject::sign(&book.provider, &KeyId::new(signer), body).unwrap();
    match object.sealed() {
        Some(sealed) => signed.with_sealed(sealed.clone()),
        None => signed,
    }
}

fn verify(object: &SignedObject, log: &Membership, verifier: Verifier) -> UnlockHint {
    UnlockHint::verify(object, log, NOW, verifier)
        .unwrap_or_else(|r| panic!("{}: {r:?}", object.body()))
}

// ------------------------------------------------------------- the hint

/// The body names the unlock and its custodian; the request's hash is only
/// in the sealed part, which its custodian alone opens.
#[test]
fn an_unlock_hint_seals_the_request_hash_to_its_custodian() {
    let v = Vectors::load();
    let book = Book::load();
    let log = log_l(&v);
    let object = hint_to(&book, &log, "dev-phone");
    let body = object.body();
    assert_eq!(body["type"], "atem-push-hint");
    assert_eq!(body["v"], 1);
    assert_eq!(body["kind"], "unlock_requested");
    assert_eq!(body["state"], "open");
    assert_eq!(body["unlock_id"], UNLOCK_ID);
    assert_eq!(body["host_id"], "host-a");
    assert_eq!(body["host_trust_gen"], 1);
    assert_eq!(body["created_at"], NOW);
    assert_eq!(body["expires_at"], NOW + 300_000);
    assert_eq!(body["recipient"]["device_id"], "dev-phone");
    assert_eq!(body.as_object().unwrap().len(), 13);
    for absent in [
        "request_hash",
        "approval_id",
        "alert_id",
        "session_id",
        "reason",
    ] {
        assert!(body.get(absent).is_none(), "{absent} is not in the body");
    }
    assert!(!object.jcs().contains(&plain().request_hash.to_hex()));
    assert_eq!(object.label(), atem_client::domain::SignLabel::PushHint);

    for verifier in [Verifier::Client, Verifier::Relay] {
        let hint = verify(&object, &log, verifier);
        hint.check_sealed().unwrap();
        assert_eq!(hint.key(), &key(&log));
        assert_eq!(hint.created_at(), NOW);
        assert_eq!(hint.expires_at(), NOW + UNLOCK_TTL_MS);
        let UnlockHintState::Open {
            device_id, enc_kid, ..
        } = hint.state()
        else {
            panic!("open")
        };
        assert_eq!(device_id, "dev-phone");
        assert_eq!(
            enc_kid,
            &atem_client::keys::enc_kid(&book.public("dev-phone/enc")).unwrap()
        );
        let opened = hint
            .open(&book.provider, &KeyId::new("dev-phone/enc"), "dev-phone")
            .unwrap();
        assert_eq!(opened, plain());
        for (key_id, device) in [
            ("dev-phone/enc", "dev-mac"),
            ("dev-mac/enc", "dev-phone"),
            ("dev-mac/enc", "dev-mac"),
        ] {
            assert!(
                hint.open(&book.provider, &KeyId::new(key_id), device)
                    .is_err(),
                "{key_id} as {device}"
            );
        }
    }

    // The sealed plaintext is exactly `jcs({"request_hash"})`, and the seal's
    // `info` names the kind and the unlock in the place of an approval's ids.
    let sealed = object.sealed().unwrap();
    let kid = atem_client::keys::enc_kid(&book.public("dev-phone/enc")).unwrap();
    let info =
        push::unlock_seal_info(&key(&log), NOW, NOW + UNLOCK_TTL_MS, "dev-phone", &kid).unwrap();
    let opened = book
        .provider
        .hpke_open(
            &KeyId::new("dev-phone/enc"),
            &sealed.enc,
            &sealed.ct,
            &info,
            b"",
        )
        .unwrap();
    assert_eq!(
        std::str::from_utf8(&opened).unwrap(),
        format!(r#"{{"request_hash":"{}"}}"#, plain().request_hash.to_hex())
    );
    let fields = dec(&info).unwrap();
    assert_eq!(fields.len(), 11);
    assert_eq!(fields[0], atem_client::domain::PUSH_SEAL.as_bytes());
    assert_eq!(fields[5], b"unlock_requested");
    assert_eq!(fields[6], UNLOCK_ID.as_bytes());
    assert_eq!(fields[9], b"dev-phone");
    assert_eq!(fields[10], kid.as_bytes());

    // The seal is bound to the body's fields: re-signed with another time or
    // unlock, it verifies and refuses to open.
    for (field, value) in [
        ("created_at", json!(NOW + 1)),
        ("expires_at", json!(NOW + UNLOCK_TTL_MS - 1)),
        ("unlock_id", json!(RETRY_ID)),
    ] {
        let moved = resigned(&book, &object, HOST, &|b| b[field] = value.clone());
        let hint = verify(&moved, &log, Verifier::Client);
        assert!(
            hint.open(&book.provider, &KeyId::new("dev-phone/enc"), "dev-phone")
                .is_err(),
            "{field}"
        );
    }
}

/// The sealed plaintext is exactly the canonical `{"request_hash"}` with 64
/// lowercase hex: a hint well signed and well sealed around anything else
/// is refused at open.
#[test]
fn the_sealed_plaintext_is_exactly_the_request_hash() {
    let v = Vectors::load();
    let book = Book::load();
    let log = log_l(&v);
    let object = hint_to(&book, &log, "dev-phone");
    let hash = plain().request_hash.to_hex();
    let kid = atem_client::keys::enc_kid(&book.public("dev-phone/enc")).unwrap();
    let info =
        push::unlock_seal_info(&key(&log), NOW, NOW + UNLOCK_TTL_MS, "dev-phone", &kid).unwrap();
    let sealed_around = |text: &str| {
        let sealed = atem_client::hpke::seal(
            book.public("dev-phone/enc").as_32().unwrap(),
            &info,
            b"",
            text.as_bytes(),
        )
        .unwrap();
        let mut body = object.body().clone();
        body["sealed_hash"] = json!(sealed.hash().to_hex());
        SignedObject::sign(&book.provider, &host(), body)
            .unwrap()
            .with_sealed(atem_client::signed::SealedPart {
                enc: sealed.enc.to_vec(),
                ct: sealed.ct,
            })
    };
    let good = sealed_around(&format!(r#"{{"request_hash":"{hash}"}}"#));
    let hint = verify(&good, &log, Verifier::Client);
    assert_eq!(
        hint.open(&book.provider, &KeyId::new("dev-phone/enc"), "dev-phone"),
        Ok(plain())
    );
    for (what, text) in [
        ("white space", format!(r#"{{ "request_hash": "{hash}" }}"#)),
        (
            "upper-case hex",
            format!(r#"{{"request_hash":"{}"}}"#, hash.to_uppercase()),
        ),
        (
            "a short hash",
            format!(r#"{{"request_hash":"{}"}}"#, &hash[2..]),
        ),
        (
            "another field",
            format!(r#"{{"request_hash":"{hash}","tool":"x"}}"#),
        ),
        ("another name", format!(r#"{{"request":"{hash}"}}"#)),
        ("not an object", format!(r#"["{hash}"]"#)),
    ] {
        let hint = verify(&sealed_around(&text), &log, Verifier::Client);
        hint.check_sealed().unwrap();
        assert!(
            hint.open(&book.provider, &KeyId::new("dev-phone/enc"), "dev-phone")
                .is_err(),
            "{what}"
        );
    }
}

/// One open hint per custodian at the host's head, by device id: native
/// managers in effect with a P-256 `auth_key`, never a service or a removed
/// member.
#[test]
fn the_hints_go_to_the_custodians_only() {
    let v = Vectors::load();
    let book = Book::load();
    let log = log_l(&v);
    let hints =
        push::unlock_hints(&book.provider, &host(), &log, &key(&log), NOW, &plain()).unwrap();
    let devices: Vec<&str> = hints
        .iter()
        .map(|h| h.body()["recipient"]["device_id"].as_str().unwrap())
        .collect();
    assert_eq!(devices, ["dev-mac", "dev-phone"]);
    let custodians: Vec<String> = custodians(&log).into_iter().map(|c| c.device_id).collect();
    assert_eq!(devices, custodians);
    for h in &hints {
        let hint = verify(h, &log, Verifier::Relay);
        assert_eq!(hint.expires_at() - hint.created_at(), UNLOCK_TTL_MS);
    }

    // At the custody chain's head 8 dev-phone is demoted (and dev-desk, an
    // Ed25519 manager, never counts): dev-mac alone.
    let chain = custody_chain();
    let at8 = &chain[&8];
    let k8 = UnlockKey::new(at8, "host-a", 1, UNLOCK_ID);
    let hints = push::unlock_hints(&book.provider, &host(), at8, &k8, NOW, &plain()).unwrap();
    assert_eq!(hints.len(), 1);
    assert_eq!(hints[0].body()["recipient"]["device_id"], "dev-mac");

    // The builder refuses what a reader would.
    let build = |key: &UnlockKey, created_at: u64, expires_at: u64| {
        push::unlock_hint(
            &book.provider,
            &host(),
            key,
            created_at,
            expires_at,
            "dev-mac",
            &book.public("dev-mac/enc"),
            &plain(),
        )
    };
    let mut not_v4 = key(&log);
    not_v4.unlock_id = "6ba7b810-9dad-51d1-80b4-00c04fd430c8".into();
    assert!(build(&not_v4, NOW, NOW + UNLOCK_TTL_MS).is_err());
    assert!(build(&key(&log), NOW, NOW).is_err(), "an empty window");
    assert!(
        build(&key(&log), NOW, NOW + UNLOCK_TTL_MS + 1).is_err(),
        "past 300 s"
    );
    assert!(build(&key(&log), NOW + 1, NOW + UNLOCK_TTL_MS).is_ok());
}

/// The resolved hint: the unlock's identity and window, `reason` (`granted`,
/// `denied` or `expired`) and `resolved_at`, no recipient or seal.
#[test]
fn the_resolved_hint() {
    let v = Vectors::load();
    let book = Book::load();
    let log = log_l(&v);
    for reason in UnlockReason::ALL {
        let object = resolved(&book, &log, reason);
        let body = object.body();
        assert_eq!(body["kind"], "unlock_requested");
        assert_eq!(body["state"], "resolved");
        assert_eq!(body["reason"], reason.as_str());
        assert_eq!(body["resolved_at"], NOW + 20_000);
        assert!(body.get("recipient").is_none() && body.get("sealed_hash").is_none());
        assert!(object.sealed().is_none());
        for verifier in [Verifier::Client, Verifier::Relay] {
            let hint = verify(&object, &log, verifier);
            hint.check_sealed().unwrap();
            assert_eq!(
                hint.state(),
                &UnlockHintState::Resolved {
                    reason,
                    resolved_at: NOW + 20_000
                }
            );
            assert_eq!(hint.identity(), Identity::UnlockResolved { key: key(&log) });
            assert!(
                hint.open(&book.provider, &KeyId::new("dev-mac/enc"), "dev-mac")
                    .is_err()
            );
        }
        assert_eq!(UnlockReason::of_str(reason.as_str()), Some(reason));
    }
    assert_eq!(
        UnlockReason::ALL.map(UnlockReason::as_str),
        ["granted", "denied", "expired"]
    );
    assert_eq!(UnlockReason::of_str("owner_denied"), None);
    // What ended a run is the resolved hint's reason.
    let granted = Ended::Granted {
        unlock_id: UNLOCK_ID.into(),
        custodian: "dev-mac".into(),
    };
    let denied = Ended::OwnerDenied {
        unlock_id: UNLOCK_ID.into(),
        custodian: "dev-mac".into(),
        revoked: true,
    };
    assert_eq!(UnlockReason::of_end(&granted), UnlockReason::Granted);
    assert_eq!(UnlockReason::of_end(&denied), UnlockReason::Denied);
    assert_eq!(UnlockReason::of_end(&Ended::Expired), UnlockReason::Expired);
}

/// Each refusal, the first rule that fails deciding: the hint's exact
/// fields, the host's signature, the binding, the window, the verifier's
/// skew rule and staleness; the sealed part after the duplicate check.
#[test]
fn an_unlock_hint_is_refused_by_the_first_rule_it_breaks() {
    let v = Vectors::load();
    let book = Book::load();
    let log = log_l(&v);
    let open = hint_to(&book, &log, "dev-phone");
    let res = resolved(&book, &log, UnlockReason::Granted);
    let code = |o: &SignedObject, verifier: Verifier| {
        UnlockHint::verify(o, &log, NOW, verifier)
            .err()
            .map(|r| r.code())
    };
    let both = |o: &SignedObject| (code(o, Verifier::Client), code(o, Verifier::Relay));
    let edit = |o: &SignedObject, f: &dyn Fn(&mut Value)| resigned(&book, o, HOST, f);
    let malformed = (Some("malformed"), Some("malformed"));

    // Exact fields.
    for (what, f) in [
        (
            "an unknown field",
            &(|b: &mut Value| b["extra"] = json!(1)) as &dyn Fn(&mut Value),
        ),
        ("the request hash in the clear", &|b: &mut Value| {
            b["request_hash"] = json!("00".repeat(32))
        }),
        ("no kind", &|b: &mut Value| {
            b.as_object_mut().unwrap().remove("kind");
        }),
        ("another kind", &|b: &mut Value| {
            b["kind"] = json!("unlock_resolved")
        }),
        ("no state", &|b: &mut Value| {
            b.as_object_mut().unwrap().remove("state");
        }),
        ("another state", &|b: &mut Value| b["state"] = json!("seen")),
        ("an approval's id beside", &|b: &mut Value| {
            b["approval_id"] = json!(UNLOCK_ID)
        }),
        ("an alert's id in the unlock's place", &|b: &mut Value| {
            b.as_object_mut().unwrap().remove("unlock_id");
            b["alert_id"] = json!(UNLOCK_ID);
        }),
        ("an unlock_id not a UUID v4", &|b: &mut Value| {
            b["unlock_id"] = json!("6ba7b810-9dad-51d1-80b4-00c04fd430c8")
        }),
        ("an upper-case unlock_id", &|b: &mut Value| {
            b["unlock_id"] = json!(UNLOCK_ID.to_uppercase())
        }),
        ("an upper-case enc_kid", &|b: &mut Value| {
            b["recipient"]["enc_kid"] =
                json!(b["recipient"]["enc_kid"].as_str().unwrap().to_uppercase())
        }),
        ("a recipient with more", &|b: &mut Value| {
            b["recipient"]["seat"] = json!(1)
        }),
        ("a resolved's reason on an open", &|b: &mut Value| {
            b["reason"] = json!("granted")
        }),
        ("host_trust_gen 0", &|b: &mut Value| {
            b["host_trust_gen"] = json!(0)
        }),
    ] {
        assert_eq!(both(&edit(&open, f)), malformed, "{what}");
    }
    for (what, f) in [
        (
            "a reason no unlock ends with",
            &(|b: &mut Value| b["reason"] = json!("owner_denied")) as &dyn Fn(&mut Value),
        ),
        ("an approval's reason", &|b: &mut Value| {
            b["reason"] = json!("answered_remote")
        }),
        ("a recipient on a resolved", &|b: &mut Value| {
            b["recipient"] = json!({"device_id": "dev-mac", "enc_kid": "00".repeat(8)})
        }),
        ("no resolved_at", &|b: &mut Value| {
            b.as_object_mut().unwrap().remove("resolved_at");
        }),
    ] {
        assert_eq!(both(&edit(&res, f)), malformed, "{what}");
    }

    // The host's signature, then the binding.
    let by_another = resigned(&book, &open, "host-b/host_key", &|_| {});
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
        ("another genesis", &|b: &mut Value| {
            b["genesis_hash"] = json!("11".repeat(32))
        }),
    ] {
        assert_eq!(
            both(&edit(&open, f)),
            (Some("binding"), Some("binding")),
            "{what}"
        );
    }
    let unknown_host = edit(&open, &|b| b["host_id"] = json!("host-z"));
    assert_eq!(both(&unknown_host), (Some("binding"), Some("binding")));

    // The window: after created_at, at most 300 s.
    let times = (Some("invalid_times"), Some("invalid_times"));
    assert_eq!(both(&edit(&open, &|b| b["expires_at"] = json!(NOW))), times);
    assert_eq!(
        both(&edit(&open, &|b| b["expires_at"] = json!(NOW + 300_001))),
        times
    );
    assert_eq!(
        both(&edit(&res, &|b| b["expires_at"] = json!(NOW + 300_001))),
        times
    );
    // A later hint ending at the unlock's expiry (a custodian promoted since):
    // a shorter window is taken.
    let late = edit(&open, &|b| b["created_at"] = json!(NOW + 120_000));
    assert_eq!(
        UnlockHint::verify(&late, &log, NOW + 120_000, Verifier::Relay)
            .map(|h| h.expires_at() - h.created_at()),
        Ok(180_000)
    );

    // Skew: a client refuses a created_at over 300 s ahead; the relay an
    // open's over 120 s from its clock either way, never a resolved's.
    let ahead = |by: u64| {
        edit(&open, &|b| {
            b["created_at"] = json!(NOW + by);
            b["expires_at"] = json!(NOW + by + UNLOCK_TTL_MS);
        })
    };
    assert_eq!(both(&ahead(120_000)), (None, None));
    assert_eq!(both(&ahead(120_001)), (None, Some("skew")));
    assert_eq!(both(&ahead(300_000)), (None, Some("skew")));
    assert_eq!(both(&ahead(300_001)), (Some("skew"), Some("skew")));
    let behind = UnlockHint::verify(&open, &log, NOW + 120_001, Verifier::Relay);
    assert_eq!(behind.err().map(|r| r.code()), Some("skew"));
    assert!(UnlockHint::verify(&open, &log, NOW + 120_001, Verifier::Client).is_ok());
    assert!(UnlockHint::verify(&res, &log, NOW + 200_000, Verifier::Relay).is_ok());
    // Staleness: at expires_at + 300 s.
    let stale_at = NOW + UNLOCK_TTL_MS + 300_000;
    assert_eq!(
        UnlockHint::verify(&res, &log, stale_at, Verifier::Client)
            .err()
            .map(|r| r.code()),
        Some("stale")
    );
    assert!(UnlockHint::verify(&res, &log, stale_at - 1, Verifier::Client).is_ok());

    // The sealed part: one sealed_hash doesn't name, or none.
    let other = hint_to(&book, &log, "dev-mac");
    let mut swapped = open.to_json();
    swapped["ct"] = other.to_json()["ct"].clone();
    let swapped = SignedObject::parse(swapped.to_string().as_bytes()).unwrap();
    let hint = verify(&swapped, &log, Verifier::Relay);
    assert_eq!(hint.check_sealed(), Err(PushRefusal::BadSealed));
    assert_eq!(
        HintBook::new().offer_unlock(hint),
        Err(PushRefusal::BadSealed)
    );
    let mut bare = open.to_json();
    bare.as_object_mut().unwrap().remove("enc");
    bare.as_object_mut().unwrap().remove("ct");
    let bare = SignedObject::parse(bare.to_string().as_bytes()).unwrap();
    assert_eq!(
        verify(&bare, &log, Verifier::Client).check_sealed(),
        Err(PushRefusal::BadSealed)
    );
    // A resolved that carries one is refused too.
    let mut carrying = res.to_json();
    carrying["enc"] = open.to_json()["enc"].clone();
    carrying["ct"] = open.to_json()["ct"].clone();
    let carrying = SignedObject::parse(carrying.to_string().as_bytes()).unwrap();
    assert_eq!(
        verify(&carrying, &log, Verifier::Client).check_sealed(),
        Err(PushRefusal::BadSealed)
    );

    // A refusal names the hint's identity once its signature verified.
    let reported = UnlockHint::verify_reporting(&ahead(300_001), &log, NOW, Verifier::Client);
    assert_eq!(
        reported.err().map(|(r, id)| (r.code(), id.map(|i| *i))),
        Some((
            "skew",
            Some(Identity::UnlockOpen {
                key: key(&log),
                device_id: "dev-phone".into()
            })
        ))
    );
    let reported = UnlockHint::verify_reporting(&by_another, &log, NOW, Verifier::Client);
    assert_eq!(
        reported.err().map(|(r, id)| (r.code(), id.is_none())),
        Some(("bad_signature", true))
    );
}

/// Each kind has its own verifier: an unlock hint is no approval or alert
/// hint, and neither of those is an unlock hint, however each is signed.
#[test]
fn each_kind_refuses_the_others() {
    let v = Vectors::load();
    let book = Book::load();
    let log = log_l(&v);
    let unlock = hint_to(&book, &log, "dev-phone");
    let unlock_resolved = resolved(&book, &log, UnlockReason::Expired);
    for object in [&unlock, &unlock_resolved] {
        for verifier in [Verifier::Client, Verifier::Relay] {
            assert!(matches!(
                Hint::verify(object, &log, NOW, verifier),
                Err(PushRefusal::Malformed(_))
            ));
            assert!(matches!(
                AlertHint::verify(object, &log, NOW, verifier),
                Err(PushRefusal::Malformed(_))
            ));
        }
    }
    let file = load("r9-vectors-push-hint");
    let now = file["verifier_now"].as_u64().unwrap();
    for wire in [
        &file["open"][0],
        &file["resolved"],
        &file["outcome_unknown"][0],
    ] {
        let object = SignedObject::parse(wire.to_string().as_bytes()).unwrap();
        assert!(matches!(
            UnlockHint::verify(&object, &log, now, Verifier::Client),
            Err(PushRefusal::Malformed(_))
        ));
    }
}

/// The ack entries (agreed with Astation, #234 7777373284): `{"kind":
/// "unlock_requested", account_id, genesis_hash, host_id, host_trust_gen,
/// unlock_id, state, device_id?}`, `device_id` on opens only; read exactly.
#[test]
fn the_ack_entries() {
    let v = Vectors::load();
    let book = Book::load();
    let log = log_l(&v);
    let open = verify(&hint_to(&book, &log, "dev-phone"), &log, Verifier::Relay);
    let res = verify(
        &resolved(&book, &log, UnlockReason::Granted),
        &log,
        Verifier::Relay,
    );
    let genesis = genesis_hash().to_hex();
    let open_ack = json!({
        "kind": "unlock_requested", "account_id": ACCOUNT, "genesis_hash": genesis,
        "host_id": "host-a", "host_trust_gen": 1, "unlock_id": UNLOCK_ID,
        "state": "open", "device_id": "dev-phone",
    });
    let resolved_ack = json!({
        "kind": "unlock_requested", "account_id": ACCOUNT, "genesis_hash": genesis,
        "host_id": "host-a", "host_trust_gen": 1, "unlock_id": UNLOCK_ID,
        "state": "resolved",
    });
    assert_eq!(open.identity().to_ack(), open_ack);
    assert_eq!(res.identity().to_ack(), resolved_ack);
    for ack in [&open_ack, &resolved_ack] {
        let identity = Identity::from_ack(ack).unwrap();
        assert_eq!(&identity.to_ack(), ack);
        assert_eq!(identity.key(), None, "no approval's");
        assert_eq!(identity.unlock_key(), Some(&key(&log)));
    }
    for (what, ack) in [
        ("a device on a resolved", {
            let mut a = resolved_ack.clone();
            a["device_id"] = json!("dev-phone");
            a
        }),
        ("an open without its device", {
            let mut a = open_ack.clone();
            a.as_object_mut().unwrap().remove("device_id");
            a
        }),
        ("an unknown field", {
            let mut a = open_ack.clone();
            a["extra"] = json!(1);
            a
        }),
        ("no state", {
            let mut a = resolved_ack.clone();
            a.as_object_mut().unwrap().remove("state");
            a
        }),
        ("a seen's state", {
            let mut a = open_ack.clone();
            a["state"] = json!("seen");
            a
        }),
        ("an unlock_id not a UUID v4", {
            let mut a = open_ack.clone();
            a["unlock_id"] = json!("6ba7b810-9dad-51d1-80b4-00c04fd430c8");
            a
        }),
        ("an approval's ack kind", {
            let mut a = resolved_ack.clone();
            a["kind"] = json!("hint");
            a
        }),
    ] {
        assert!(Identity::from_ack(&ack).is_err(), "{what}");
    }
    // A push_ack carries them beside the other kinds.
    let message = push::push_ack(&[open.identity(), res.identity()]);
    assert_eq!(
        push::parse_push_ack(&message),
        vec![open.identity(), res.identity()]
    );
}

/// The book keeps accepted unlock hints by their full identity: identical
/// bytes are idempotent, other bytes a duplicate, and a resolved dominates
/// its opens in either order.
#[test]
fn the_book() {
    let v = Vectors::load();
    let book = Book::load();
    let log = log_l(&v);
    let open = verify(&hint_to(&book, &log, "dev-phone"), &log, Verifier::Client);
    let again = verify(&hint_to(&book, &log, "dev-phone"), &log, Verifier::Client);
    assert_ne!(open.object(), again.object(), "another ephemeral");
    let res = verify(
        &resolved(&book, &log, UnlockReason::Denied),
        &log,
        Verifier::Client,
    );

    let mut b = HintBook::new();
    assert_eq!(b.offer_unlock(open.clone()), Ok(Accepted::Accepted));
    assert_eq!(b.offer_unlock(open.clone()), Ok(Accepted::Idempotent));
    assert_eq!(b.offer_unlock(again.clone()), Err(PushRefusal::Duplicate));
    assert_eq!(b.unlock_opens(&key(&log)), vec![&open], "the first stays");
    assert_eq!(b.stored_unlock(open.object()), Some(&open));
    assert!(!b.is_unlock_resolved(&key(&log)));
    assert_eq!(b.offer_unlock(res.clone()), Ok(Accepted::Accepted));
    assert!(b.is_unlock_resolved(&key(&log)));
    assert_eq!(
        b.offer_unlock(open.clone()),
        Ok(Accepted::IgnoredAfterResolved)
    );
    let mut b = HintBook::new();
    assert_eq!(b.offer_unlock(res.clone()), Ok(Accepted::Accepted));
    assert_eq!(
        b.offer_unlock(open.clone()),
        Ok(Accepted::IgnoredAfterResolved)
    );
    // Another unlock (the retry) is its own.
    let mut retry_key = key(&log);
    retry_key.unlock_id = RETRY_ID.into();
    let retry = push::unlock_hint(
        &book.provider,
        &host(),
        &retry_key,
        NOW,
        NOW + UNLOCK_TTL_MS,
        "dev-phone",
        &book.public("dev-phone/enc"),
        &plain(),
    )
    .unwrap();
    let retry = verify(&retry, &log, Verifier::Client);
    assert_eq!(b.offer_unlock(retry), Ok(Accepted::Accepted));
    // Pruned once `expires_at + 300 s` passed.
    b.prune(NOW + UNLOCK_TTL_MS + 300_000);
    assert!(!b.is_unlock_resolved(&key(&log)));
    assert!(b.unlock_opens(&retry_key).is_empty());
}

fn desktop() -> RecipientInfo {
    RecipientInfo {
        class: DeviceClass::Desktop,
        connected: false,
        immediate_mobile: false,
    }
}

fn mobile() -> RecipientInfo {
    RecipientInfo {
        class: DeviceClass::Mobile,
        connected: false,
        immediate_mobile: false,
    }
}

/// The relay's reference ledger: every hint acknowledged by its identity;
/// the schedule from each hint's signed `created_at` (a phone's push 60 s
/// after it, the desktop's at once); the resolved hint cancels what is left
/// and replaces what went, collapsing on the `unlock_id`.
#[test]
fn the_relay_ledger() {
    let v = Vectors::load();
    let book = Book::load();
    let log = log_l(&v);
    let hints =
        push::unlock_hints(&book.provider, &host(), &log, &key(&log), NOW, &plain()).unwrap();
    let device = |d: &str| if d == "dev-mac" { desktop() } else { mobile() };
    let mut ledger = RelayLedger::new();
    for h in &hints {
        let (verdict, identity) = ledger.receive_hint(h, &log, NOW + 1_000);
        assert_eq!(verdict, Verdict::Accepted);
        assert_eq!(
            identity,
            Some(Identity::UnlockOpen {
                key: key(&log),
                device_id: h.body()["recipient"]["device_id"].as_str().unwrap().into()
            })
        );
        // A resend of the same bytes, whenever it comes.
        assert_eq!(
            ledger.receive_hint(h, &log, NOW + 200_000).0,
            Verdict::Idempotent
        );
    }
    let pushes = ledger.due(NOW + 1_000, &device);
    assert_eq!(pushes.len(), 1);
    assert_eq!(
        (
            pushes[0].device_id.as_str(),
            pushes[0].kind,
            pushes[0].collapse_id.as_str()
        ),
        ("dev-mac", "desktop_os", UNLOCK_ID)
    );
    assert_eq!(ledger.next_wake(NOW + 1_000, &device), Some(NOW + 60_000));
    let pushes = ledger.due(NOW + 60_000, &device);
    assert_eq!(
        pushes
            .iter()
            .map(|p| (p.device_id.as_str(), p.kind))
            .collect::<Vec<_>>(),
        [("dev-phone", "mobile")]
    );
    assert!(ledger.due(NOW + 61_000, &device).is_empty(), "each once");

    // Another hint under an identity already held: refused, acknowledged.
    let again = hint_to(&book, &log, "dev-phone");
    let (verdict, identity) = ledger.receive_hint(&again, &log, NOW + 2_000);
    assert_eq!(verdict, Verdict::Refused(PushRefusal::Duplicate));
    assert!(identity.is_some());

    // The resolved hint: every delivered notification replaced once, nothing
    // sent after.
    let res = resolved(&book, &log, UnlockReason::Granted);
    let (verdict, identity) = ledger.receive_hint(&res, &log, NOW + 70_000);
    assert_eq!(verdict, Verdict::Accepted);
    assert_eq!(identity, Some(Identity::UnlockResolved { key: key(&log) }));
    let pushes = ledger.due(NOW + 70_000, &device);
    let replaced: BTreeSet<(&str, &str, &str)> = pushes
        .iter()
        .map(|p| (p.device_id.as_str(), p.kind, p.collapse_id.as_str()))
        .collect();
    assert_eq!(
        replaced,
        BTreeSet::from([
            ("dev-mac", "replace", UNLOCK_ID),
            ("dev-phone", "replace", UNLOCK_ID)
        ])
    );
    assert!(ledger.due(NOW + 80_000, &device).is_empty());
    assert_eq!(ledger.next_wake(NOW + 80_000, &device), None);
    // An open after its resolved: ignored, acknowledged.
    assert_eq!(
        ledger.receive_hint(&hints[0], &log, NOW + 90_000).0,
        Verdict::IgnoredAfterResolved
    );

    // A resolved before any open cancels the opens that come after it.
    let mut ledger = RelayLedger::new();
    assert_eq!(
        ledger.receive_hint(&res, &log, NOW + 1_000).0,
        Verdict::Accepted
    );
    assert_eq!(
        ledger.receive_hint(&hints[0], &log, NOW + 1_000).0,
        Verdict::IgnoredAfterResolved
    );
    assert!(ledger.due(NOW + 100_000, &device).is_empty());

    // A refused open is acknowledged with its identity once signed: the
    // relay's skew bound at first receipt.
    let mut ledger = RelayLedger::new();
    let (verdict, identity) = ledger.receive_hint(&hints[1], &log, NOW + 120_001);
    assert_eq!(verdict, Verdict::Refused(PushRefusal::Skew));
    assert!(identity.is_some());

    // A custodian promoted while the unlock is open gets a hint of its own,
    // signed then, ending with the unlock: its schedule runs from its own
    // `created_at`, and the guard from the unlock's `expires_at`.
    let mut ledger = RelayLedger::new();
    let late = push::unlock_hint(
        &book.provider,
        &host(),
        &key(&log),
        NOW + 200_000,
        NOW + UNLOCK_TTL_MS,
        "dev-phone",
        &book.public("dev-phone/enc"),
        &plain(),
    )
    .unwrap();
    assert_eq!(
        ledger.receive_hint(&late, &log, NOW + 200_500).0,
        Verdict::Accepted
    );
    assert!(
        ledger.due(NOW + 200_500, &device).is_empty(),
        "a phone waits"
    );
    assert_eq!(
        ledger.next_wake(NOW + 200_500, &device),
        Some(NOW + 260_000)
    );
    assert_eq!(ledger.due(NOW + 260_000, &device).len(), 1);
    // A late hint whose mobile stage would land on the guard is never sent.
    let mut ledger = RelayLedger::new();
    let later = push::unlock_hint(
        &book.provider,
        &host(),
        &key(&log),
        NOW + 230_000,
        NOW + UNLOCK_TTL_MS,
        "dev-phone",
        &book.public("dev-phone/enc"),
        &plain(),
    )
    .unwrap();
    assert_eq!(
        ledger.receive_hint(&later, &log, NOW + 230_000).0,
        Verdict::Accepted
    );
    assert!(ledger.due(NOW + 290_000, &device).is_empty());
    assert_eq!(ledger.next_wake(NOW + 230_000, &device), None);
}

/// The host's outbox: each hint resent (the same bytes) every 10 s and at
/// each reconnect until acknowledged; the acknowledged resolved hint ends its
/// unlock's opens; nothing after `expires_at + 300 s`.
#[test]
fn the_outbox() {
    let v = Vectors::load();
    let book = Book::load();
    let log = log_l(&v);
    let hints: Vec<UnlockHint> =
        push::unlock_hints(&book.provider, &host(), &log, &key(&log), NOW, &plain())
            .unwrap()
            .iter()
            .map(|h| verify(h, &log, Verifier::Client))
            .collect();
    let mut outbox = Outbox::new();
    let message = outbox.send_unlock_hints(&hints, NOW);
    assert_eq!(message["op"], "push_hint");
    assert_eq!(message["hints"].as_array().unwrap().len(), 2);
    assert_eq!(outbox.len(), 2);
    assert!(outbox.tick(NOW + 9_999).is_empty());
    let resent = outbox.tick(NOW + 10_000);
    assert_eq!(resent.len(), 1);
    assert_eq!(
        resent[0]["hints"], message["hints"],
        "the same bytes, in order"
    );
    outbox.on_ack(&[hints[0].identity()]);
    assert_eq!(outbox.len(), 1);
    let res = verify(
        &resolved(&book, &log, UnlockReason::Granted),
        &log,
        Verifier::Client,
    );
    outbox.send_unlock_hints(std::slice::from_ref(&res), NOW + 20_000);
    assert_eq!(outbox.len(), 2);
    assert_eq!(outbox.reconnect(NOW + 21_000).len(), 1, "one push_hint");
    // The resolved hint's ack ends the unlock's opens too.
    outbox.on_ack(&[res.identity()]);
    assert!(outbox.is_empty());
    // An unacknowledged hint stops at expires_at + 300 s.
    outbox.send_unlock_hints(&hints, NOW);
    assert!(outbox.tick(NOW + UNLOCK_TTL_MS + 300_000).is_empty());
    assert!(outbox.is_empty());
}

// ------------------------------------------------- the host's record

/// The custody chain (custody/custody-v1.json) at every head.
fn custody_chain() -> BTreeMap<u64, Membership> {
    let bytes = std::fs::read(fixtures_dir().join("custody/custody-v1.json")).unwrap();
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    let entries: Vec<Entry> = v["chain"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| Entry::from_strict(&strict(&item["entry"])).unwrap())
        .collect();
    let now = HostNow {
        wall_ms: 1_793_264_500_000,
        mono_ms: 1_000,
        boot_id: "boot-1".into(),
    };
    (1..=entries.len())
        .map(|head| {
            let verified =
                Membership::verify_chain(ACCOUNT, &genesis_hash(), &entries[..head], &now).unwrap();
            (head as u64, verified.membership)
        })
        .collect()
}

fn devices_of(objects: &[SignedObject]) -> Vec<String> {
    objects
        .iter()
        .map(|o| {
            o.body()["recipient"]["device_id"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect()
}

/// One unlock on the host: the hints to every custodian at its head, then
/// to each custodian promoted while it is open (signed then, ending with the
/// unlock), never twice to one; the resolved hint once.
#[test]
fn the_host_signs_each_custodian_one_hint_and_one_resolved() {
    let book = Book::load();
    let chain = custody_chain();
    let (at12, at13) = (&chain[&12], &chain[&13]);
    let hb = KeyId::new("host-b/host_key");
    let key_b = UnlockKey::new(at12, "host-b", 1, UNLOCK_ID);
    let mut unlock = HostUnlock::new(key_b.clone(), NOW).unwrap();
    assert_eq!(unlock.expires_at, NOW + UNLOCK_TTL_MS);
    let first = unlock
        .open_hints(&book.provider, &hb, at12, &plain(), NOW)
        .unwrap();
    assert_eq!(devices_of(&first), ["dev-mac", "dev-phone"]);
    for h in &first {
        let hint = UnlockHint::verify(h, at12, NOW, Verifier::Relay).unwrap();
        assert_eq!(
            (hint.created_at(), hint.expires_at()),
            (NOW, NOW + UNLOCK_TTL_MS)
        );
    }
    assert!(
        unlock
            .open_hints(&book.provider, &hb, at12, &plain(), NOW + 1_000)
            .unwrap()
            .is_empty(),
        "nobody new"
    );
    // dev-newmac becomes a custodian at head 13, 150 s in.
    let later = unlock
        .open_hints(&book.provider, &hb, at13, &plain(), NOW + 150_000)
        .unwrap();
    assert_eq!(devices_of(&later), ["dev-newmac"]);
    let hint = UnlockHint::verify(&later[0], at13, NOW + 150_000, Verifier::Relay).unwrap();
    assert_eq!(
        (hint.created_at(), hint.expires_at()),
        (NOW + 150_000, NOW + UNLOCK_TTL_MS)
    );
    assert_eq!(
        hint.open(&book.provider, &KeyId::new("dev-newmac/enc"), "dev-newmac"),
        Ok(plain())
    );
    assert_eq!(
        unlock.hinted().cloned().collect::<Vec<_>>(),
        ["dev-mac", "dev-newmac", "dev-phone"]
    );

    // The resolved hint, once.
    let closed = unlock
        .close(&book.provider, &hb, UnlockReason::Granted, NOW + 160_000)
        .unwrap()
        .unwrap();
    let hint = UnlockHint::verify(&closed, at13, NOW + 160_000, Verifier::Relay).unwrap();
    assert_eq!(hint.key(), &key_b);
    assert_eq!(
        (hint.created_at(), hint.expires_at()),
        (NOW, NOW + UNLOCK_TTL_MS)
    );
    assert!(unlock.is_closed());
    assert_eq!(
        unlock
            .close(&book.provider, &hb, UnlockReason::Granted, NOW + 161_000)
            .unwrap(),
        None
    );
    assert!(
        unlock
            .open_hints(&book.provider, &hb, at13, &plain(), NOW + 170_000)
            .unwrap()
            .is_empty(),
        "nothing after it closed"
    );

    // An unlock whose window passed signs no hint for a new custodian.
    let mut unlock = HostUnlock::new(key_b.clone(), NOW).unwrap();
    unlock
        .open_hints(&book.provider, &hb, at12, &plain(), NOW)
        .unwrap();
    assert!(
        unlock
            .open_hints(&book.provider, &hb, at13, &plain(), NOW + UNLOCK_TTL_MS)
            .unwrap()
            .is_empty()
    );
    // An unlock_id that isn't a UUID v4 is no unlock.
    let mut bad = key_b.clone();
    bad.unlock_id = "unlock-1".into();
    assert!(HostUnlock::new(bad, NOW).is_err());
}

/// A retry is a new unlock (agreed with Astation, #234 7777373284 item 3):
/// when either ends, the host signs a resolved hint for both, so every
/// prompt closes; one that ended on its own (its expiry) isn't signed again.
#[test]
fn the_end_of_a_run_resolves_every_unlock_of_it() {
    let v = Vectors::load();
    let book = Book::load();
    let log = log_l(&v);
    let mut retry_key = key(&log);
    retry_key.unlock_id = RETRY_ID.into();
    let mut unlocks = [
        HostUnlock::new(key(&log), NOW).unwrap(),
        HostUnlock::new(retry_key.clone(), NOW + 5_000).unwrap(),
    ];
    for u in &mut unlocks {
        let at = u.created_at;
        assert_eq!(
            u.open_hints(&book.provider, &host(), &log, &plain(), at)
                .unwrap()
                .len(),
            2
        );
    }
    let resolved = push::close_unlocks(
        &mut unlocks,
        &book.provider,
        &host(),
        UnlockReason::Denied,
        NOW + 30_000,
    )
    .unwrap();
    let ids: Vec<(String, String, u64)> = resolved
        .iter()
        .map(|o| {
            let h = UnlockHint::verify(o, &log, NOW + 30_000, Verifier::Relay).unwrap();
            let UnlockHintState::Resolved { reason, .. } = h.state() else {
                panic!("resolved")
            };
            (
                h.key().unlock_id.clone(),
                reason.as_str().to_owned(),
                h.created_at(),
            )
        })
        .collect();
    assert_eq!(
        ids,
        [
            (UNLOCK_ID.to_owned(), "denied".to_owned(), NOW),
            (RETRY_ID.to_owned(), "denied".to_owned(), NOW + 5_000)
        ]
    );
    assert!(unlocks.iter().all(HostUnlock::is_closed));

    // The first expired on its own (resolved then); the run's end resolves
    // the retry alone.
    let mut unlocks = [
        HostUnlock::new(key(&log), NOW).unwrap(),
        HostUnlock::new(retry_key, NOW + 5_000).unwrap(),
    ];
    unlocks[0]
        .close(
            &book.provider,
            &host(),
            UnlockReason::Expired,
            NOW + UNLOCK_TTL_MS,
        )
        .unwrap()
        .unwrap();
    let resolved = push::close_unlocks(
        &mut unlocks,
        &book.provider,
        &host(),
        UnlockReason::Granted,
        NOW + 301_000,
    )
    .unwrap();
    assert_eq!(resolved.len(), 1);
    assert_eq!(resolved[0].body()["unlock_id"], RETRY_ID);
    assert_eq!(resolved[0].body()["reason"], "granted");
}

// ---------------------------------------- the custody vectors' hints

/// custody/custody-v1.json's `unlock_hints`: one open hint per custodian at
/// head 7 and the resolved hint, each rebuilt byte for byte by the core
/// (the seal from its `ikm_e`), its `info`, signing input and plaintext;
/// verified by both verifiers and opened by its custodian.
#[test]
fn the_custody_vectors_hints_are_the_cores() {
    let bytes = std::fs::read(fixtures_dir().join("custody/custody-v1.json")).unwrap();
    let file: Value = serde_json::from_slice(&bytes).unwrap();
    let book = Book::load();
    let chain = custody_chain();
    let at7 = &chain[&7];
    let cases = file["unlock_hints"].as_array().unwrap();
    assert_eq!(cases.len(), 3);
    let mut opens = Vec::new();
    for case in cases {
        let object = SignedObject::from_strict(&strict(&case["object"])).unwrap();
        let details = &case["details"];
        assert_eq!(
            hex(object.signing_input().as_bytes()),
            details["signing_input"].as_str().unwrap()
        );
        object.verify(&book.public(HOST)).unwrap();
        let created_at = object.body()["created_at"].as_u64().unwrap();
        for verifier in [Verifier::Client, Verifier::Relay] {
            UnlockHint::verify(&object, at7, created_at, verifier).unwrap();
        }
        let hint = UnlockHint::verify(&object, at7, created_at, Verifier::Client).unwrap();
        hint.check_sealed().unwrap();
        match hint.state().clone() {
            UnlockHintState::Open {
                device_id, enc_kid, ..
            } => {
                let plain_jcs = details["plain_jcs"].as_str().unwrap();
                let info = push::unlock_seal_info(
                    hint.key(),
                    hint.created_at(),
                    hint.expires_at(),
                    &device_id,
                    &enc_kid,
                )
                .unwrap();
                assert_eq!(hex(&info), details["info"].as_str().unwrap());
                let opened = hint
                    .open(
                        &book.provider,
                        &KeyId::new(format!("{device_id}/enc")),
                        &device_id,
                    )
                    .unwrap();
                assert_eq!(
                    format!(r#"{{"request_hash":"{}"}}"#, opened.request_hash.to_hex()),
                    plain_jcs
                );
                let rebuilt = push::unlock_hint_with_ikm(
                    &book.provider,
                    &host(),
                    hint.key(),
                    hint.created_at(),
                    hint.expires_at(),
                    &device_id,
                    &book.public(&format!("{device_id}/enc")),
                    &opened,
                    &unhex32(details["ikm_e"].as_str().unwrap()),
                )
                .unwrap();
                assert_eq!(rebuilt, object, "{device_id}'s hint, byte for byte");
                opens.push(device_id);
            }
            UnlockHintState::Resolved {
                reason,
                resolved_at,
            } => {
                let rebuilt = push::unlock_resolved_hint(
                    &book.provider,
                    &host(),
                    hint.key(),
                    hint.created_at(),
                    hint.expires_at(),
                    reason,
                    resolved_at,
                )
                .unwrap();
                assert_eq!(rebuilt, object, "the resolved hint, byte for byte");
            }
        }
    }
    // The opens are the core's hints to the custodians at head 7.
    let custodians: Vec<String> = custodians(at7).into_iter().map(|c| c.device_id).collect();
    assert_eq!(opens, custodians);
}
