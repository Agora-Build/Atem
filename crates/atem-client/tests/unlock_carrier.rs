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
    self, Accepted, AlertHint, DeviceClass, EndReason, EpisodeKey, EpisodeKind, Hint, HintBook,
    HostUnlock, Identity, Outbox, RecipientInfo, Refusal as PushRefusal, RelayLedger, UnlockHint,
    UnlockHintState, UnlockPlain, UnlockReason, Verdict, Verifier,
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

fn key(log: &Membership) -> EpisodeKey {
    EpisodeKey::new(log, "host-a", 1, UNLOCK_ID)
}

fn plain() -> UnlockPlain {
    UnlockPlain {
        request_hash: Hash32::of(b"an atem-unlock-request-v1"),
    }
}

/// One open hint to `device`, at the unlock's window.
fn hint_to(book: &Book, log: &Membership, device: &str) -> SignedObject {
    UnlockHint::sign_open(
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
    UnlockHint::sign_resolved(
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

/// The open hints of one unlock asked at `NOW`: one per custodian at `log`'s
/// head.
fn first_hints(book: &Book, log: &Membership) -> Vec<SignedObject> {
    HostUnlock::new(key(log), plain(), NOW)
        .unwrap()
        .open_hints(&book.provider, &host(), log, NOW)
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
        UnlockHint::seal_info(&key(&log), NOW, NOW + UNLOCK_TTL_MS, "dev-phone", &kid).unwrap();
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
        UnlockHint::seal_info(&key(&log), NOW, NOW + UNLOCK_TTL_MS, "dev-phone", &kid).unwrap();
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
    let hints = first_hints(&book, &log);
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
    let hints = first_hints(&book, at8);
    assert_eq!(hints.len(), 1);
    assert_eq!(hints[0].body()["recipient"]["device_id"], "dev-mac");

    // The builder refuses what a reader would.
    let build = |key: &EpisodeKey, created_at: u64, expires_at: u64| {
        UnlockHint::sign_open(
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
    not_v4.id = "6ba7b810-9dad-51d1-80b4-00c04fd430c8".into();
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
    for reason in UnlockReason::ALL.iter().copied() {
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
            assert_eq!(
                hint.identity(),
                Identity::EpisodeResolved {
                    kind: EpisodeKind::Unlock,
                    key: key(&log)
                }
            );
            assert!(
                hint.open(&book.provider, &KeyId::new("dev-mac/enc"), "dev-mac")
                    .is_err()
            );
        }
        assert_eq!(UnlockReason::of_str(reason.as_str()), Some(reason));
    }
    let names: Vec<&str> = UnlockReason::ALL.iter().map(|r| r.as_str()).collect();
    assert_eq!(names, ["granted", "denied", "expired"]);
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
        HintBook::new().unlocks.offer(hint),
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
            Some(Identity::EpisodeOpen {
                kind: EpisodeKind::Unlock,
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
        assert_eq!(identity.episode(), Some((EpisodeKind::Unlock, &key(&log))));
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
    assert_eq!(b.unlocks.offer(open.clone()), Ok(Accepted::Accepted));
    assert_eq!(b.unlocks.offer(open.clone()), Ok(Accepted::Idempotent));
    assert_eq!(b.unlocks.offer(again.clone()), Err(PushRefusal::Duplicate));
    assert_eq!(
        b.unlocks.stored(open.object()),
        Some(&open),
        "the first stays"
    );
    assert_eq!(b.unlocks.stored(again.object()), None);
    assert!(!b.unlocks.is_resolved(&key(&log)));
    assert_eq!(b.unlocks.offer(res.clone()), Ok(Accepted::Accepted));
    assert!(b.unlocks.is_resolved(&key(&log)));
    assert_eq!(
        b.unlocks.offer(open.clone()),
        Ok(Accepted::IgnoredAfterResolved)
    );
    let mut b = HintBook::new();
    assert_eq!(b.unlocks.offer(res.clone()), Ok(Accepted::Accepted));
    assert_eq!(
        b.unlocks.offer(open.clone()),
        Ok(Accepted::IgnoredAfterResolved)
    );
    // Another unlock (the retry) is its own.
    let mut retry_key = key(&log);
    retry_key.id = RETRY_ID.into();
    let retry = UnlockHint::sign_open(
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
    assert_eq!(b.unlocks.offer(retry.clone()), Ok(Accepted::Accepted));
    // Pruned once `expires_at + 300 s` passed.
    b.prune(NOW + UNLOCK_TTL_MS + 300_000);
    assert!(!b.unlocks.is_resolved(&key(&log)));
    assert_eq!(b.unlocks.stored(retry.object()), None);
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
    let hints = first_hints(&book, &log);
    let device = |d: &str| if d == "dev-mac" { desktop() } else { mobile() };
    let mut ledger = RelayLedger::new();
    for h in &hints {
        let (verdict, identity) = ledger.receive_hint(h, &log, NOW + 1_000);
        assert_eq!(verdict, Verdict::Accepted);
        assert_eq!(
            identity,
            Some(Identity::EpisodeOpen {
                kind: EpisodeKind::Unlock,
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
    assert_eq!(
        identity,
        Some(Identity::EpisodeResolved {
            kind: EpisodeKind::Unlock,
            key: key(&log)
        })
    );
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
    let late = UnlockHint::sign_open(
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
    let later = UnlockHint::sign_open(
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
    let hints: Vec<UnlockHint> = first_hints(&book, &log)
        .iter()
        .map(|h| verify(h, &log, Verifier::Client))
        .collect();
    let mut outbox = Outbox::new();
    let message = outbox.send_episode_hints(&hints, NOW);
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
    outbox.send_episode_hints(std::slice::from_ref(&res), NOW + 20_000);
    assert_eq!(outbox.len(), 2);
    assert_eq!(outbox.reconnect(NOW + 21_000).len(), 1, "one push_hint");
    // The resolved hint's ack ends the unlock's opens too.
    outbox.on_ack(&[res.identity()]);
    assert!(outbox.is_empty());
    // An unacknowledged hint stops at expires_at + 300 s.
    outbox.send_episode_hints(&hints, NOW);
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
    let key_b = EpisodeKey::new(at12, "host-b", 1, UNLOCK_ID);
    let mut unlock = HostUnlock::new(key_b.clone(), plain(), NOW).unwrap();
    assert_eq!(unlock.expires_at, NOW + UNLOCK_TTL_MS);
    let first = unlock.open_hints(&book.provider, &hb, at12, NOW).unwrap();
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
            .open_hints(&book.provider, &hb, at12, NOW + 1_000)
            .unwrap()
            .is_empty(),
        "nobody new"
    );
    // dev-newmac becomes a custodian at head 13, 150 s in.
    let later = unlock
        .open_hints(&book.provider, &hb, at13, NOW + 150_000)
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
            .open_hints(&book.provider, &hb, at13, NOW + 170_000)
            .unwrap()
            .is_empty(),
        "nothing after it closed"
    );

    // An unlock whose window passed signs no hint for a new custodian.
    let mut unlock = HostUnlock::new(key_b.clone(), plain(), NOW).unwrap();
    unlock.open_hints(&book.provider, &hb, at12, NOW).unwrap();
    assert!(
        unlock
            .open_hints(&book.provider, &hb, at13, NOW + UNLOCK_TTL_MS)
            .unwrap()
            .is_empty()
    );
    // An unlock_id that isn't a UUID v4 is no unlock.
    let mut bad = key_b.clone();
    bad.id = "unlock-1".into();
    assert!(HostUnlock::new(bad, plain(), NOW).is_err());
}

/// The resolved hint of each unlock not resolved yet.
fn close_all(
    unlocks: &mut [HostUnlock],
    book: &Book,
    reason: UnlockReason,
    at: u64,
) -> Vec<SignedObject> {
    unlocks
        .iter_mut()
        .filter_map(|u| u.close(&book.provider, &host(), reason, at).unwrap())
        .collect()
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
    retry_key.id = RETRY_ID.into();
    let mut unlocks = [
        HostUnlock::new(key(&log), plain(), NOW).unwrap(),
        HostUnlock::new(retry_key.clone(), plain(), NOW + 5_000).unwrap(),
    ];
    for u in &mut unlocks {
        let at = u.created_at;
        assert_eq!(
            u.open_hints(&book.provider, &host(), &log, at)
                .unwrap()
                .len(),
            2
        );
    }
    let resolved = close_all(&mut unlocks, &book, UnlockReason::Denied, NOW + 30_000);
    let ids: Vec<(String, String, u64)> = resolved
        .iter()
        .map(|o| {
            let h = UnlockHint::verify(o, &log, NOW + 30_000, Verifier::Relay).unwrap();
            let UnlockHintState::Resolved { reason, .. } = h.state() else {
                panic!("resolved")
            };
            (
                h.key().id.clone(),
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
        HostUnlock::new(key(&log), plain(), NOW).unwrap(),
        HostUnlock::new(retry_key, plain(), NOW + 5_000).unwrap(),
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
    let resolved = close_all(&mut unlocks, &book, UnlockReason::Granted, NOW + 301_000);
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
                let info = UnlockHint::seal_info(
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
                let rebuilt = UnlockHint::sign_open_with_ikm(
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
                let rebuilt = UnlockHint::sign_resolved(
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

// ------------------------------------- r9-vectors-push-hint's unlock part

/// The verifier's clock of `r9-vectors-push-hint`.
fn push_now() -> u64 {
    load("r9-vectors-push-hint")["verifier_now"]
        .as_u64()
        .unwrap()
}

/// `ikmE = SHA-256(enc(["atem-r9-test-ikm", label]))`, as the file's other
/// hints derive theirs.
fn ikm(label: &str) -> [u8; 32] {
    Hash32::of_enc(&[b"atem-r9-test-ikm", label.as_bytes()]).0
}

/// A request of custody/custody-v1.json (`statement`, `signature`).
fn custody_request(name: &str) -> (Vec<u8>, [u8; 64]) {
    let bytes = std::fs::read(fixtures_dir().join("custody/custody-v1.json")).unwrap();
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    let r = v["requests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == name)
        .unwrap();
    let hex_bytes = |t: &str| -> Vec<u8> {
        (0..t.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&t[i..i + 2], 16).unwrap())
            .collect()
    };
    (
        hex_bytes(r["statement"].as_str().unwrap()),
        hex_bytes(r["signature"].as_str().unwrap())
            .try_into()
            .unwrap(),
    )
}

/// custody/custody-v1.json's grant `name`, as on the wire.
fn custody_grant(name: &str) -> Value {
    let bytes = std::fs::read(fixtures_dir().join("custody/custody-v1.json")).unwrap();
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    v["grants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["name"] == name)
        .unwrap()["wire"]
        .clone()
}

/// One unlock of the vectors: its id, its window, its request.
struct VecUnlock {
    name: &'static str,
    unlock_id: &'static str,
    created_at: u64,
    expires_at: u64,
    request: &'static str,
}

fn vec_unlocks(now: u64) -> [VecUnlock; 3] {
    [
        VecUnlock {
            name: "U",
            unlock_id: UNLOCK_ID,
            created_at: now + 2_000,
            expires_at: now + 2_000 + UNLOCK_TTL_MS,
            request: "for-epoch-2",
        },
        VecUnlock {
            name: "R",
            unlock_id: RETRY_ID,
            created_at: now + 7_000,
            expires_at: now + 7_000 + UNLOCK_TTL_MS,
            request: "for-epoch-1",
        },
        VecUnlock {
            name: "L",
            unlock_id: "9b8a7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d",
            created_at: now + 3_000,
            expires_at: now + 3_000 + 150_000,
            request: "for-epoch-2",
        },
    ]
}

/// The `unlock_requested` entries of `r9-vectors-push-hint` (kept apart
/// from the file's other fields, whose bytes never move): every value from
/// the crate's own builders, ephemerals derived from labels, ids fixed.
fn unlock_vectors(book: &Book) -> BTreeMap<&'static str, Value> {
    use atem_client::custody::unlock::{
        Ask, AskedBy, DeniedCode, GrantWire, HeldKid, MachineProof,
    };
    use atem_client::session::unlock::{
        AnswerBody, Denied, UnlockError, UnlockOutcome, UnlockPending, UnlockResult, unlock_answer,
        unlock_get,
    };
    let v = Vectors::load();
    let log = log_l(&v);
    let now = push_now();
    let unlocks = vec_unlocks(now);
    let key_of = |u: &VecUnlock| EpisodeKey::new(&log, "host-a", 1, u.unlock_id);
    let plain_of = |u: &VecUnlock| UnlockPlain {
        request_hash: Hash32::of(&custody_request(u.request).0),
    };

    // The hints: U and its retry R to both custodians, then their resolved
    // hints (the run ended by a grant: one for each); L, a hint signed later
    // for a custodian promoted while its unlock was open.
    let mut hints = Vec::new();
    let mut details = Vec::new();
    let mut acks = Vec::new();
    let mut open = |u: &VecUnlock, device: &str| {
        let label = format!("unlock-{}-{device}", u.name);
        let enc_key = book.public(&format!("{device}/enc"));
        let object = UnlockHint::sign_open_with_ikm(
            &book.provider,
            &host(),
            &key_of(u),
            u.created_at,
            u.expires_at,
            device,
            &enc_key,
            &plain_of(u),
            &ikm(&label),
        )
        .unwrap();
        let kid = atem_client::keys::enc_kid(&enc_key).unwrap();
        let sealed = object.sealed().unwrap();
        let info =
            UnlockHint::seal_info(&key_of(u), u.created_at, u.expires_at, device, &kid).unwrap();
        details.push(json!({
            "unlock": u.name,
            "device_id": device,
            "enc_kid": kid,
            "ikm_label": label,
            "ikmE_hex": hex(&ikm(&label)),
            "info_hex": hex(&info),
            "plain_jcs": format!(r#"{{"request_hash":"{}"}}"#, plain_of(u).request_hash.to_hex()),
            "sealed_hash": Hash32::of_enc(&[&sealed.enc, &sealed.ct]).to_hex(),
            "enc_hex": hex(&sealed.enc),
            "ct_hex": hex(&sealed.ct),
            "signing_input_hex": hex(object.signing_input().as_bytes()),
        }));
        acks.push(
            Identity::EpisodeOpen {
                kind: EpisodeKind::Unlock,
                key: key_of(u),
                device_id: device.into(),
            }
            .to_ack(),
        );
        hints.push(object.to_json());
    };
    for u in &unlocks[..2] {
        for device in ["dev-mac", "dev-phone"] {
            open(u, device);
        }
    }
    open(&unlocks[2], "dev-phone");
    for u in &unlocks[..2] {
        let object = UnlockHint::sign_resolved(
            &book.provider,
            &host(),
            &key_of(u),
            u.created_at,
            u.expires_at,
            UnlockReason::Granted,
            now + 22_000,
        )
        .unwrap();
        details.push(json!({
            "unlock": u.name,
            "signing_input_hex": hex(object.signing_input().as_bytes()),
        }));
        acks.push(
            Identity::EpisodeResolved {
                kind: EpisodeKind::Unlock,
                key: key_of(u),
            }
            .to_ack(),
        );
        hints.push(object.to_json());
    }
    let wire = |i: usize| SignedObject::from_strict(&strict(&hints[i])).unwrap();
    let (u_mac, u_phone, u_resolved) = (wire(0), wire(1), wire(5));

    // Refused hints: re-signed bodies of U's hints (an open keeps its sealed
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
    let edit = |o: &SignedObject, f: &dyn Fn(&mut Value)| resigned(book, o, HOST, f).to_json();
    let malformed = [
        (
            "unknown_field",
            edit(&u_phone, &|b| b["extra"] = json!(1)),
            "an unknown field",
        ),
        (
            "request_hash_in_the_clear",
            edit(&u_phone, &|b| b["request_hash"] = json!("00".repeat(32))),
            "the request's hash beside the identity: only the sealed part names it",
        ),
        (
            "no_kind",
            edit(&u_phone, &|b| {
                b.as_object_mut().unwrap().remove("kind");
            }),
            "no kind (an approval hint's shape with an unlock's fields)",
        ),
        (
            "unknown_kind",
            edit(&u_phone, &|b| b["kind"] = json!("unlock_resolved")),
            "kind `unlock_resolved`: the kind is `unlock_requested`, open or resolved",
        ),
        (
            "unknown_state",
            edit(&u_phone, &|b| b["state"] = json!("seen")),
            "state `seen`",
        ),
        (
            "approval_id_beside",
            edit(&u_phone, &|b| b["approval_id"] = json!(UNLOCK_ID)),
            "an approval's id beside the unlock's",
        ),
        (
            "alert_id_instead",
            edit(&u_phone, &|b| {
                b.as_object_mut().unwrap().remove("unlock_id");
                b["alert_id"] = json!(UNLOCK_ID);
            }),
            "an alert's `alert_id` where the `unlock_id` belongs",
        ),
        (
            "unlock_id_v5",
            edit(&u_phone, &|b| {
                b["unlock_id"] = json!("6ba7b810-9dad-51d1-80b4-00c04fd430c8")
            }),
            "an unlock_id that isn't a UUID v4",
        ),
        (
            "unlock_id_upper_case",
            edit(&u_phone, &|b| {
                b["unlock_id"] = json!(UNLOCK_ID.to_uppercase())
            }),
            "an unlock_id in upper case",
        ),
        (
            "enc_kid_upper_case",
            edit(&u_phone, &|b| {
                b["recipient"]["enc_kid"] =
                    json!(b["recipient"]["enc_kid"].as_str().unwrap().to_uppercase())
            }),
            "recipient.enc_kid in upper case",
        ),
        (
            "host_trust_gen_zero",
            edit(&u_phone, &|b| b["host_trust_gen"] = json!(0)),
            "host_trust_gen 0",
        ),
        (
            "reason_on_an_open",
            edit(&u_phone, &|b| b["reason"] = json!("granted")),
            "a resolved hint's reason on an open one",
        ),
        (
            "recipient_on_a_resolved",
            edit(&u_resolved, &|b| {
                b["recipient"] = json!({"device_id": "dev-mac", "enc_kid": "00".repeat(8)})
            }),
            "a recipient on a resolved hint",
        ),
        (
            "owner_denied_reason",
            edit(&u_resolved, &|b| b["reason"] = json!("owner_denied")),
            "reason `owner_denied`: a resolved hint's reason is granted, denied or expired",
        ),
        (
            "approval_reason",
            edit(&u_resolved, &|b| b["reason"] = json!("answered_remote")),
            "an approval's close reason",
        ),
    ];
    for (name, hint, reason) in malformed {
        case(name, hint, now, "malformed", "malformed", &[], reason);
    }
    case(
        "another_generation",
        edit(&u_phone, &|b| b["host_trust_gen"] = json!(2)),
        now,
        "binding",
        "binding",
        &[],
        "host_trust_gen 2: not the host's newest add_host generation",
    );
    case(
        "another_account",
        edit(&u_phone, &|b| b["account_id"] = json!("acct-test-2")),
        now,
        "binding",
        "binding",
        &[],
        "another account than the verifier's log",
    );
    case(
        "unknown_host",
        edit(&u_phone, &|b| b["host_id"] = json!("host-z")),
        now,
        "binding",
        "binding",
        &[],
        "a host the verifier's log doesn't hold",
    );
    case(
        "another_hosts_signature",
        resigned(book, &u_phone, "host-b/host_key", &|_| {}).to_json(),
        now,
        "bad_signature",
        "bad_signature",
        &[],
        "signed by host-b's host_key, naming host-a",
    );
    let created = unlocks[0].created_at;
    case(
        "empty_window",
        edit(&u_phone, &|b| b["expires_at"] = json!(created)),
        now,
        "invalid_times",
        "invalid_times",
        &[],
        "expires_at = created_at",
    );
    case(
        "window_over_300_s",
        edit(&u_phone, &|b| b["expires_at"] = json!(created + 300_001)),
        now,
        "invalid_times",
        "invalid_times",
        &[],
        "a window of 300001 ms: an unlock lasts 300 s",
    );
    case(
        "resolved_window_over_300_s",
        edit(&u_resolved, &|b| b["expires_at"] = json!(created + 300_001)),
        now,
        "invalid_times",
        "invalid_times",
        &[],
        "a resolved hint's window of 300001 ms",
    );
    case(
        "created_far_ahead",
        edit(&u_phone, &|b| {
            b["created_at"] = json!(now + 300_001);
            b["expires_at"] = json!(now + 300_001 + UNLOCK_TTL_MS);
        }),
        now,
        "skew",
        "skew",
        &[],
        "created_at 300001 ms after the verifier's clock: refused by a client (over 300 s) and by the relay (over 120 s)",
    );
    case(
        "created_ahead_of_the_relay",
        edit(&u_phone, &|b| {
            b["created_at"] = json!(now + 120_001);
            b["expires_at"] = json!(now + 120_001 + UNLOCK_TTL_MS);
        }),
        now,
        "accepted",
        "skew",
        &[],
        "created_at 120001 ms after the clock: within a client's 300 s, beyond the relay's 120 s at first receipt",
    );
    case(
        "resolved_ahead_of_the_relay",
        u_resolved.to_json(),
        created - 200_000,
        "accepted",
        "accepted",
        &[],
        "a resolved hint 200 s ahead of the relay's clock: the relay's skew bound is an open's only",
    );
    case(
        "stale",
        u_resolved.to_json(),
        unlocks[0].expires_at + 300_000,
        "stale",
        "stale",
        &[],
        "at expires_at + 300 s",
    );
    case(
        "stale_bound",
        u_resolved.to_json(),
        unlocks[0].expires_at + 299_999,
        "accepted",
        "accepted",
        &[],
        "at expires_at + 299999 ms: not stale yet",
    );
    case(
        "created_at_the_relays_bound",
        edit(&u_phone, &|b| {
            b["created_at"] = json!(now + 120_000);
            b["expires_at"] = json!(now + 120_000 + UNLOCK_TTL_MS);
        }),
        now,
        "accepted",
        "accepted",
        &[],
        "created_at exactly 120000 ms after the clock: within the relay's bound",
    );
    case(
        "created_behind_the_relay",
        u_phone.to_json(),
        created + 120_001,
        "accepted",
        "skew",
        &[],
        "created_at 120001 ms before the relay's clock: its bound runs both ways; a client takes it",
    );
    case(
        "created_at_the_clients_bound",
        edit(&u_phone, &|b| {
            b["created_at"] = json!(now + 300_000);
            b["expires_at"] = json!(now + 300_000 + UNLOCK_TTL_MS);
        }),
        now,
        "accepted",
        "skew",
        &[],
        "created_at exactly 300000 ms after the clock: within a client's bound, beyond the relay's",
    );
    let mut swapped = u_phone.to_json();
    swapped["ct"] = u_mac.to_json()["ct"].clone();
    case(
        "swapped_ct",
        swapped,
        now,
        "bad_sealed",
        "bad_sealed",
        &[],
        "U's dev-phone hint with dev-mac's ct: not the sealed part sealed_hash names",
    );
    let mut bare = u_phone.to_json();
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
    let mut carrying = u_resolved.to_json();
    carrying["enc"] = u_phone.to_json()["enc"].clone();
    carrying["ct"] = u_phone.to_json()["ct"].clone();
    case(
        "resolved_with_a_seal",
        carrying,
        now,
        "bad_sealed",
        "bad_sealed",
        &[],
        "a resolved hint carrying a sealed part",
    );
    let again = UnlockHint::sign_open_with_ikm(
        &book.provider,
        &host(),
        &key_of(&unlocks[0]),
        unlocks[0].created_at,
        unlocks[0].expires_at,
        "dev-phone",
        &book.public("dev-phone/enc"),
        &plain_of(&unlocks[0]),
        &ikm("unlock-U-dev-phone-again"),
    )
    .unwrap();
    case(
        "duplicate",
        again.to_json(),
        now,
        "duplicate",
        "duplicate",
        &[1],
        "the identity of unlock_requested[1] with other bytes (another ephemeral), offered after it: the first stays",
    );

    // The book's verdicts over sequences of the hints above (a resolved
    // dominates its opens in either order).
    let sequences = json!([
        {"name": "opens_then_resolved", "hints": [0, 1, 5, 0], "verdicts": ["accepted", "accepted", "accepted", "ignored_after_resolved"]},
        {"name": "resolved_first", "hints": [5, 1], "verdicts": ["accepted", "ignored_after_resolved"]},
        {"name": "the_same_bytes_again", "hints": [2, 2], "verdicts": ["accepted", "idempotent"]},
        {"name": "the_retry_is_its_own_unlock", "hints": [5, 2, 6, 3], "verdicts": ["accepted", "accepted", "accepted", "ignored_after_resolved"]},
    ]);

    // The ops' wire.
    const GET_ID: &str = "aaaaaaaa-0000-4000-8000-0000000000d1";
    const PENDING_ID: &str = "aaaaaaaa-0000-4000-8000-0000000000d2";
    const ANSWER_ID: &str = "aaaaaaaa-0000-4000-8000-0000000000d3";
    const RESULT_ID: &str = "aaaaaaaa-0000-4000-8000-0000000000d4";
    const RESEND_ID: &str = "aaaaaaaa-0000-4000-8000-0000000000d5";
    const ERROR_ID: &str = "aaaaaaaa-0000-4000-8000-0000000000d6";
    const V5: &str = "6ba7b810-9dad-51d1-80b4-00c04fd430c8";
    let mut ops = Vec::new();
    let mut op_case = |name: &str, op: &str, valid: bool, message: Value| {
        ops.push(json!({"name": name, "op": op, "valid": valid, "message": message}));
    };
    let edited = |m: &Value, f: &dyn Fn(&mut Value)| {
        let mut m = m.clone();
        f(&mut m);
        m
    };
    let drop_key = |m: &mut Value, k: &str| {
        m["data"].as_object_mut().unwrap().remove(k);
    };

    let get = unlock_get(GET_ID, UNLOCK_ID);
    op_case("unlock_get", "unlock_get", true, get.clone());
    for (name, m) in [
        (
            "unlock_get_unknown_field",
            edited(&get, &|m| m["data"]["extra"] = json!(1)),
        ),
        (
            "unlock_get_request_id",
            edited(&get, &|m| m["data"]["request_id"] = json!(ANSWER_ID)),
        ),
        (
            "unlock_get_needs_an_unlock_id",
            edited(&get, &|m| drop_key(m, "unlock_id")),
        ),
        (
            "unlock_get_needs_an_id",
            edited(&get, &|m| drop_key(m, "id")),
        ),
        (
            "unlock_get_unlock_id_v5",
            edited(&get, &|m| m["data"]["unlock_id"] = json!(V5)),
        ),
        (
            "unlock_get_unlock_id_upper_case",
            edited(&get, &|m| {
                m["data"]["unlock_id"] = json!(UNLOCK_ID.to_uppercase())
            }),
        ),
        (
            "unlock_get_id_v5",
            edited(&get, &|m| m["data"]["id"] = json!(V5)),
        ),
        (
            "unlock_get_version",
            edited(&get, &|m| m["data"]["v"] = json!(2)),
        ),
        (
            "unlock_get_is_a_session_message",
            edited(&get, &|m| m["type"] = json!("terminal")),
        ),
        (
            "unlock_get_unlock_id_not_null",
            edited(&get, &|m| m["data"]["unlock_id"] = Value::Null),
        ),
    ] {
        op_case(name, "unlock_get", false, m);
    }

    let (statement, signature) = custody_request("for-epoch-2");
    let pending = UnlockPending {
        id: PENDING_ID.into(),
        re: GET_ID.into(),
        unlock_id: UNLOCK_ID.into(),
        request: statement.clone(),
        signature,
        ask: Ask {
            by: AskedBy::Person,
            why: None,
            machine: None,
        },
    }
    .to_json();
    op_case("unlock_pending", "unlock_pending", true, pending.clone());
    let at_bound = UnlockPending {
        id: PENDING_ID.into(),
        re: GET_ID.into(),
        unlock_id: UNLOCK_ID.into(),
        request: vec![0x61; 1024],
        signature,
        ask: Ask {
            by: AskedBy::Session {
                session_id: "ses-abcdefgh2345".into(),
            },
            why: Some("A session needs FISH_AUDIO_DEMO_KEY".into()),
            machine: Some(MachineProof::Tpm2 { sig: [0x5a; 64] }),
        },
    }
    .to_json();
    op_case(
        "unlock_pending_request_of_1024_bytes",
        "unlock_pending",
        true,
        at_bound.clone(),
    );
    let non_canonical = {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let text = pending["data"]["signature"].as_str().unwrap().to_owned();
        let mut chars = text.into_bytes();
        let at = chars.len() - 3;
        let index = ALPHABET.iter().position(|c| *c == chars[at]).unwrap();
        chars[at] = ALPHABET[index ^ 1];
        String::from_utf8(chars).unwrap()
    };
    let std_b64 = |bytes: &[u8]| {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(bytes)
    };
    let url_b64 = |bytes: &[u8]| {
        use base64::Engine;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    };
    for (name, m) in [
        (
            "unlock_pending_unknown_field",
            edited(&pending, &|m| m["data"]["extra"] = json!(1)),
        ),
        (
            "unlock_pending_needs_re",
            edited(&pending, &|m| drop_key(m, "re")),
        ),
        (
            "unlock_pending_needs_a_signature",
            edited(&pending, &|m| drop_key(m, "signature")),
        ),
        (
            "unlock_pending_needs_an_ask",
            edited(&pending, &|m| drop_key(m, "ask")),
        ),
        (
            "unlock_pending_ask_of_a_session_needs_its_id",
            edited(&pending, &|m| m["data"]["ask"] = json!({"by": "session"})),
        ),
        (
            "unlock_pending_request_id",
            edited(&pending, &|m| m["data"]["request_id"] = json!(GET_ID)),
        ),
        (
            "unlock_pending_empty_request",
            edited(&pending, &|m| m["data"]["request"] = json!("")),
        ),
        (
            "unlock_pending_request_of_1025_bytes",
            edited(&at_bound, &|m| {
                m["data"]["request"] = json!(std_b64(&[0x61; 1025]))
            }),
        ),
        (
            "unlock_pending_signature_of_63_bytes",
            edited(&pending, &|m| {
                m["data"]["signature"] = json!(std_b64(&signature[..63]))
            }),
        ),
        (
            "unlock_pending_signature_of_65_bytes",
            edited(&pending, &|m| {
                m["data"]["signature"] = json!(std_b64(&[signature.as_slice(), &[0]].concat()))
            }),
        ),
        (
            "unlock_pending_base64url",
            edited(&pending, &|m| {
                m["data"]["request"] = json!(url_b64(&statement))
            }),
        ),
        (
            "unlock_pending_unpadded",
            edited(&pending, &|m| {
                m["data"]["signature"] = json!(std_b64(&signature).trim_end_matches('='))
            }),
        ),
        (
            "unlock_pending_non_canonical_padding_bits",
            edited(&pending, &|m| m["data"]["signature"] = json!(non_canonical)),
        ),
        (
            "unlock_pending_unlock_id_v5",
            edited(&pending, &|m| m["data"]["unlock_id"] = json!(V5)),
        ),
        (
            "unlock_pending_re_v5",
            edited(&pending, &|m| m["data"]["re"] = json!(V5)),
        ),
    ] {
        op_case(name, "unlock_pending", false, m);
    }

    let grant = GrantWire::from_json(&custody_grant("by-dev-mac")).unwrap();
    let granted = unlock_answer(ANSWER_ID, UNLOCK_ID, &AnswerBody::Grant(grant.clone()));
    op_case(
        "unlock_answer_grant",
        "unlock_answer",
        true,
        granted.clone(),
    );
    let held = Denied::new(
        DeniedCode::StorageKidNotCurrent,
        "the copy dev-mac holds is of another kid",
    )
    .unwrap()
    .with_held(HeldKid {
        storage_kid: "4e5f6a7b".into(),
        epoch: 1,
    });
    let denied_held = unlock_answer(ANSWER_ID, UNLOCK_ID, &AnswerBody::Denied(held));
    op_case(
        "unlock_answer_storage_kid_not_current",
        "unlock_answer",
        true,
        denied_held.clone(),
    );
    let owner = Denied::new(DeniedCode::OwnerDenied, "Denied on dev-mac")
        .unwrap()
        .with_revoked(true);
    op_case(
        "unlock_answer_owner_denied_and_revoked",
        "unlock_answer",
        true,
        unlock_answer(ANSWER_ID, UNLOCK_ID, &AnswerBody::Denied(owner)),
    );
    for code in DeniedCode::ALL {
        let d = Denied::new(code, "refused").unwrap();
        op_case(
            &format!("unlock_answer_code_{}", code.as_str()),
            "unlock_answer",
            true,
            unlock_answer(ANSWER_ID, UNLOCK_ID, &AnswerBody::Denied(d)),
        );
    }
    op_case(
        "unlock_answer_revoked_false",
        "unlock_answer",
        true,
        edited(&denied_held, &|m| {
            m["data"]["denied"]["revoked"] = json!(false)
        }),
    );
    let reason_256 = format!("{}{}", "é".repeat(127), "ab");
    assert_eq!(reason_256.len(), 256);
    op_case(
        "unlock_answer_reason_of_256_bytes",
        "unlock_answer",
        true,
        edited(&denied_held, &|m| {
            m["data"]["denied"]["reason"] = json!(reason_256)
        }),
    );
    for (name, m) in [
        (
            "unlock_answer_both",
            edited(&granted, &|m| {
                m["data"]["denied"] = denied_held["data"]["denied"].clone()
            }),
        ),
        (
            "unlock_answer_neither",
            edited(&granted, &|m| drop_key(m, "grant")),
        ),
        (
            "unlock_answer_unknown_field",
            edited(&granted, &|m| m["data"]["extra"] = json!(1)),
        ),
        (
            "unlock_answer_request_id",
            edited(&granted, &|m| m["data"]["request_id"] = json!(GET_ID)),
        ),
        (
            "unlock_answer_needs_an_unlock_id",
            edited(&granted, &|m| drop_key(m, "unlock_id")),
        ),
        (
            "unlock_answer_unlock_id_v5",
            edited(&granted, &|m| m["data"]["unlock_id"] = json!(V5)),
        ),
        (
            "unlock_answer_id_v5",
            edited(&granted, &|m| m["data"]["id"] = json!(V5)),
        ),
        (
            "unlock_answer_grant_unknown_field",
            edited(&granted, &|m| m["data"]["grant"]["extra"] = json!(1)),
        ),
        (
            "unlock_answer_grant_without_statement",
            edited(&granted, &|m| {
                m["data"]["grant"]["grant"]
                    .as_object_mut()
                    .unwrap()
                    .remove("statement");
            }),
        ),
        (
            "unlock_answer_grant_base64url",
            edited(&granted, &|m| {
                m["data"]["grant"]["encapped_key"] = json!(url_b64(&grant.encapped_key))
            }),
        ),
        (
            "unlock_answer_grant_null",
            edited(&granted, &|m| m["data"]["grant"] = Value::Null),
        ),
        (
            "unlock_answer_unknown_code",
            edited(&denied_held, &|m| {
                m["data"]["denied"]["code"] = json!("busy")
            }),
        ),
        (
            "unlock_answer_a_hosts_grant_code",
            edited(&denied_held, &|m| {
                m["data"]["denied"]["code"] = json!("signer_unknown")
            }),
        ),
        (
            "unlock_answer_needs_a_code",
            edited(&denied_held, &|m| {
                m["data"]["denied"].as_object_mut().unwrap().remove("code");
            }),
        ),
        (
            "unlock_answer_needs_a_reason",
            edited(&denied_held, &|m| {
                m["data"]["denied"]
                    .as_object_mut()
                    .unwrap()
                    .remove("reason");
            }),
        ),
        (
            "unlock_answer_empty_reason",
            edited(&denied_held, &|m| m["data"]["denied"]["reason"] = json!("")),
        ),
        (
            "unlock_answer_reason_of_257_bytes",
            edited(&denied_held, &|m| {
                m["data"]["denied"]["reason"] = json!(format!("{}{}", "é".repeat(127), "abc"))
            }),
        ),
        (
            "unlock_answer_blank_reason",
            edited(&denied_held, &|m| {
                m["data"]["denied"]["reason"] = json!(" \u{a0}\u{3000}")
            }),
        ),
        (
            "unlock_answer_reason_with_a_line_feed",
            edited(&denied_held, &|m| {
                m["data"]["denied"]["reason"] = json!("no\ncopy")
            }),
        ),
        (
            "unlock_answer_reason_with_a_format_character",
            edited(&denied_held, &|m| {
                m["data"]["denied"]["reason"] = json!("no\u{200b}copy")
            }),
        ),
        (
            "unlock_answer_reason_with_a_line_separator",
            edited(&denied_held, &|m| {
                m["data"]["denied"]["reason"] = json!("no\u{2028}copy")
            }),
        ),
        (
            "unlock_answer_reason_with_a_paragraph_separator",
            edited(&denied_held, &|m| {
                m["data"]["denied"]["reason"] = json!("no\u{2029}copy")
            }),
        ),
        (
            "unlock_answer_revoked_a_string",
            edited(&denied_held, &|m| {
                m["data"]["denied"]["revoked"] = json!("true")
            }),
        ),
        (
            "unlock_answer_denied_unknown_field",
            edited(&denied_held, &|m| m["data"]["denied"]["text"] = json!("x")),
        ),
        (
            "unlock_answer_held_unknown_field",
            edited(&denied_held, &|m| {
                m["data"]["denied"]["held"]["at"] = json!(1)
            }),
        ),
        (
            "unlock_answer_held_kid_upper_case",
            edited(&denied_held, &|m| {
                m["data"]["denied"]["held"]["storage_kid"] = json!("4E5F6A7B")
            }),
        ),
        (
            "unlock_answer_held_epoch_zero",
            edited(&denied_held, &|m| {
                m["data"]["denied"]["held"]["epoch"] = json!(0)
            }),
        ),
        (
            "unlock_answer_held_null",
            edited(&denied_held, &|m| m["data"]["denied"]["held"] = Value::Null),
        ),
    ] {
        op_case(name, "unlock_answer", false, m);
    }

    let result = |outcome: UnlockOutcome| {
        UnlockResult {
            id: RESULT_ID.into(),
            re: ANSWER_ID.into(),
            unlock_id: UNLOCK_ID.into(),
            outcome,
        }
        .to_json()
    };
    for outcome in UnlockOutcome::ALL {
        op_case(
            &format!("unlock_result_{}", outcome.as_str()),
            "unlock_result",
            true,
            result(outcome),
        );
    }
    let recorded = result(UnlockOutcome::Recorded);
    for (name, m) in [
        (
            "unlock_result_unknown_outcome",
            edited(&recorded, &|m| m["data"]["outcome"] = json!("granted")),
        ),
        (
            "unlock_result_outcome_upper_case",
            edited(&recorded, &|m| m["data"]["outcome"] = json!("RECORDED")),
        ),
        (
            "unlock_result_needs_an_outcome",
            edited(&recorded, &|m| drop_key(m, "outcome")),
        ),
        (
            "unlock_result_needs_re",
            edited(&recorded, &|m| drop_key(m, "re")),
        ),
        (
            "unlock_result_unknown_field",
            edited(&recorded, &|m| m["data"]["reason"] = json!("x")),
        ),
        (
            "unlock_result_request_id",
            edited(&recorded, &|m| m["data"]["request_id"] = json!(ANSWER_ID)),
        ),
        (
            "unlock_result_unlock_id_v5",
            edited(&recorded, &|m| m["data"]["unlock_id"] = json!(V5)),
        ),
    ] {
        op_case(name, "unlock_result", false, m);
    }

    // The refusals, as the host sends them.
    let errors: Vec<Value> = [
        UnlockError::Forbidden,
        UnlockError::StaleTarget,
        UnlockError::InvalidRequest("not an unlock_answer message"),
        UnlockError::UnsupportedVersion,
    ]
    .into_iter()
    .map(|e| {
        let mut error = e.to_error(Some(ANSWER_ID));
        error.id = Some(ERROR_ID.into());
        error.to_json()
    })
    .collect();

    // Answers a resend repeats, and answers that differ.
    let resend = format!(
        r#"{{"data":{{"denied":{{"held":{{"epoch":1,"storage_kid":"4e5f6a7b"}},"reason":"the copy dev-mac holds is of another kid","code":"storage_kid_not_current"}},"unlock_id":"{UNLOCK_ID}","op":"unlock_answer","id":"{RESEND_ID}","v":1}},"type":"session"}}"#
    );
    let digest = |m: &Value| {
        atem_client::session::unlock::UnlockAnswer::decode(m.to_string().as_bytes())
            .unwrap()
            .digest()
            .to_hex()
    };
    let mut same = Vec::new();
    let mut pair = |name: &str, a: &Value, b: Value, raw_b: Option<&str>, equal: bool| {
        let mut c = json!({"name": name, "a": a, "a_digest_hex": digest(a), "same": equal});
        match raw_b {
            Some(raw) => c["b_raw"] = json!(raw),
            None => c["b"] = b,
        }
        same.push(c);
    };
    pair(
        "a_resend_with_a_fresh_id_in_another_order",
        &denied_held,
        Value::Null,
        Some(&resend),
        true,
    );
    let respaced = format!(
        "{{ \"type\" : \"session\",\n  \"data\" : {{ \"v\" : 1, \"op\" : \"unlock_answer\", \"id\" : \"{RESEND_ID}\", \"unlock_id\" : \"{UNLOCK_ID}\",\n    \"denied\" : {{ \"code\" : \"storage_kid_not_current\", \"reason\" : \"the \\u0063opy dev-mac holds is of another kid\", \"held\" : {{ \"storage_kid\" : \"4e5f6a7b\", \"epoch\" : 1 }} }} }} }}"
    );
    pair(
        "the_same_content_with_other_spacing_and_escapes",
        &denied_held,
        Value::Null,
        Some(&respaced),
        true,
    );
    pair(
        "a_grant_resent",
        &granted,
        edited(&granted, &|m| m["data"]["id"] = json!(RESEND_ID)),
        None,
        true,
    );
    pair(
        "revoked_false_spelled_out",
        &denied_held,
        edited(&denied_held, &|m| {
            m["data"]["denied"]["revoked"] = json!(false)
        }),
        None,
        false,
    );
    pair(
        "another_reason",
        &denied_held,
        edited(&denied_held, &|m| {
            m["data"]["denied"]["reason"] = json!("another kid")
        }),
        None,
        false,
    );
    pair(
        "another_unlock",
        &denied_held,
        edited(&denied_held, &|m| m["data"]["unlock_id"] = json!(RETRY_ID)),
        None,
        false,
    );

    // Each kind's verifier refuses the others (`malformed`), at
    // `verifier_now`: an unlock hint to the approval and alert verifiers,
    // and theirs to the unlock verifier.
    let cross_kind = json!([
        {"name": "unlock_open_to_the_approval_verifier", "from": "unlock_requested", "index": 0, "verifier": "approval", "code": "malformed"},
        {"name": "unlock_open_to_the_alert_verifier", "from": "unlock_requested", "index": 0, "verifier": "alert", "code": "malformed"},
        {"name": "unlock_resolved_to_the_approval_verifier", "from": "unlock_requested", "index": 5, "verifier": "approval", "code": "malformed"},
        {"name": "unlock_resolved_to_the_alert_verifier", "from": "unlock_requested", "index": 5, "verifier": "alert", "code": "malformed"},
        {"name": "approval_open_to_the_unlock_verifier", "from": "open", "index": 0, "verifier": "unlock", "code": "malformed"},
        {"name": "approval_resolved_to_the_unlock_verifier", "from": "resolved", "verifier": "unlock", "code": "malformed"},
        {"name": "alert_to_the_unlock_verifier", "from": "outcome_unknown", "index": 0, "verifier": "unlock", "code": "malformed"},
    ]);

    // Ack entries of the kind that don't read (R38: exactly 8 fields for an
    // open, 7 for a resolved hint).
    let open_ack = acks[1].clone();
    let resolved_ack = acks[5].clone();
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
        {"name": "an_unlock_id_v5", "ack": ack_edit(&open_ack, &|a| { a.insert("unlock_id".into(), json!(V5)); })},
        {"name": "an_unlock_id_upper_case", "ack": ack_edit(&open_ack, &|a| { a.insert("unlock_id".into(), json!(UNLOCK_ID.to_uppercase())); })},
        {"name": "host_trust_gen_zero", "ack": ack_edit(&resolved_ack, &|a| { a.insert("host_trust_gen".into(), json!(0)); })},
        {"name": "genesis_upper_case", "ack": ack_edit(&resolved_ack, &|a| { let g = a["genesis_hash"].as_str().unwrap().to_uppercase(); a.insert("genesis_hash".into(), json!(g)); })},
        {"name": "an_empty_account", "ack": ack_edit(&open_ack, &|a| { a.insert("account_id".into(), json!("")); })},
        {"name": "a_device_not_a_string", "ack": ack_edit(&open_ack, &|a| { a.insert("device_id".into(), json!(1)); })},
    ]);

    BTreeMap::from([
        ("unlock_cross_kind", cross_kind),
        ("unlock_requested_invalid_acks", invalid_acks),
        ("unlock_errors", Value::Array(errors)),
        ("unlock_ops", Value::Array(ops)),
        ("unlock_requested", Value::Array(hints)),
        ("unlock_requested_acks", Value::Array(acks)),
        ("unlock_requested_details", Value::Array(details)),
        ("unlock_requested_invalid", Value::Array(invalid)),
        ("unlock_requested_sequences", sequences),
        ("unlock_same_answers", Value::Array(same)),
        (
            "unlock_note",
            json!(
                "Hints of kind unlock_requested (e2e-encryption.md \"Unlock custody (#234)\", agreed with Astation, #120 7727695614; the ack, the ops' wire and the resolutions of a retry agreed with Astation, #234 7777373284): the body's type is atem-push-hint and its label atem-push-hint-v1, told apart by `kind` with a `state` (open: recipient and sealed_hash; resolved: reason granted, denied or expired, and resolved_at, no recipient or seal). The sealed plaintext is jcs({\"request_hash\"}), SHA-256 of the atem-unlock-request-v1 statement (custody/custody-v1.json's requests for-epoch-2 for U and L, for-epoch-1 for R). info = enc([\"atem-push-seal-v1\", account_id, genesis_hash, host_id, u64(host_trust_gen), \"unlock_requested\", unlock_id, u64(created_at), u64(expires_at), device_id, enc_kid]) (11 fields). ikmE_hex = SHA-256(enc([\"atem-r9-test-ikm\", ikm_label])). unlock_requested: U's opens to dev-mac and dev-phone, its retry R's (a new unlock), L's open to dev-phone signed later for a custodian promoted while L was open (its own created_at, the unlock's expires_at: a window of 150 s; Atem's reading, for Astation's agreement), then U's and R's resolved hints (the run ended by a grant: both resolved). The window is expires_at after created_at by at most 300000 ms. unlock_requested_acks are the push_ack entries, device_id on opens only. Each unlock_requested_invalid is refused (or taken: `accepted`) by a client and by the relay at its `now`, after the hints its `book` lists were offered; an open keeps U's dev-phone envelope unless the case is about the seal. unlock_requested_sequences: the book's verdicts as the hints come. unlock_ops: each op's messages, valid or refused by its reader (unlock_pending's request is for-epoch-2's statement with its unlock-auth signature; unlock_answer's grant is custody-v1.json's by-dev-mac). unlock_errors: the host's refusals, session-v1 §7's error{re, code, detail}. unlock_same_answers: an answer's digest is SHA-256 of jcs({unlock_id, grant | denied}) (everything but the message id); a byte-identical resend gets its first copy's outcome (agreed), byte-identical meaning the same JSON content whatever the key order, white space or string escapes (R39, Atem's reading, for Astation's agreement). unlock_cross_kind: each kind's verifier refuses the other kinds' hints (malformed). unlock_requested_invalid_acks: ack entries of the kind that don't read (exactly 8 fields for an open, 7 for a resolved hint)."
            ),
        ),
    ])
}

/// Adds the unlock entries to `r9-vectors-push-hint`: text insertion before
/// `verifier_now` (the file's last field), so every other byte stays. A file
/// that already has them is rewritten from the old fields.
#[test]
#[ignore = "writes the unlock_requested push hint vectors"]
fn write_unlock_vectors() {
    let path = fixtures_dir().join("r9-vectors-push-hint.json");
    let mut text = std::fs::read_to_string(&path).unwrap();
    let anchor = "  \"verifier_now\": ";
    // The unlock entries sort together, just before `verifier_now`.
    if let Some(start) = text.find("\n  \"unlock_").map(|at| at + 1) {
        let end = text.find(anchor).unwrap();
        text.replace_range(start..end, "");
    }
    let fields = unlock_vectors(&Book::load());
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

/// What a verifier makes of a hint at `now`, after the hints of `book` were
/// offered: its refusal's code, or `accepted` (a duplicate and the sealed
/// part are the book's).
fn unlock_verdict(
    object: &SignedObject,
    log: &Membership,
    now: u64,
    verifier: Verifier,
    book: &[SignedObject],
) -> String {
    let mut b = HintBook::new();
    for o in book {
        b.unlocks
            .offer(UnlockHint::verify(o, log, now, verifier).unwrap())
            .unwrap();
    }
    match UnlockHint::verify(object, log, now, verifier) {
        Err(r) => r.code().to_owned(),
        Ok(hint) => match b.unlocks.offer(hint) {
            Err(r) => r.code().to_owned(),
            Ok(_) => "accepted".to_owned(),
        },
    }
}

/// `r9-vectors-push-hint`'s unlock entries: exactly what the core builds;
/// every hint verified by a client and by the relay, opened by its
/// custodian only, its ack entry; each refused case's codes from the core's
/// verifiers and book; the relay ledger's verdicts over the sequences; each
/// op's message read (or refused) by its reader; the refusals read as
/// session errors; the answers a resend repeats.
#[test]
fn the_push_hint_files_unlock_vectors() {
    use atem_client::session::r9::SessionError;
    use atem_client::session::unlock::{UnlockAnswer, UnlockGet, UnlockPending, UnlockResult};
    let file = load("r9-vectors-push-hint");
    let book = Book::load();
    let v = Vectors::load();
    let log = log_l(&v);
    let now = push_now();
    for (key, value) in unlock_vectors(&book) {
        assert_eq!(
            file[key], value,
            "{key}: the file holds what the core builds"
        );
    }
    let object = |w: &Value| SignedObject::from_strict(&strict(w)).unwrap();

    let hints: Vec<SignedObject> = file["unlock_requested"]
        .as_array()
        .unwrap()
        .iter()
        .map(object)
        .collect();
    let details = file["unlock_requested_details"].as_array().unwrap();
    let acks = file["unlock_requested_acks"].as_array().unwrap();
    assert_eq!((hints.len(), details.len(), acks.len()), (7, 7, 7));
    for ((o, d), ack) in hints.iter().zip(details).zip(acks) {
        assert_eq!(
            hex(o.signing_input().as_bytes()),
            d["signing_input_hex"].as_str().unwrap()
        );
        o.verify(&book.public(HOST)).unwrap();
        let hint = verify(o, &log, Verifier::Client);
        assert_eq!(
            UnlockHint::verify(o, &log, now, Verifier::Relay),
            Ok(hint.clone())
        );
        hint.check_sealed().unwrap();
        assert_eq!(&hint.identity().to_ack(), ack);
        assert_eq!(Identity::from_ack(ack), Ok(hint.identity()));
        if let UnlockHintState::Open { device_id, .. } = hint.state() {
            assert_eq!(device_id, d["device_id"].as_str().unwrap());
            let opened = hint
                .open(
                    &book.provider,
                    &KeyId::new(format!("{device_id}/enc")),
                    device_id,
                )
                .unwrap();
            assert_eq!(
                format!(r#"{{"request_hash":"{}"}}"#, opened.request_hash.to_hex()),
                d["plain_jcs"].as_str().unwrap()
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

    let mut cases = 0;
    for c in file["unlock_requested_invalid"].as_array().unwrap() {
        let o = object(&c["hint"]);
        let at = c["now"].as_u64().unwrap();
        let first: Vec<SignedObject> = c["book"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| hints[i.as_u64().unwrap() as usize].clone())
            .collect();
        for (verifier, field) in [(Verifier::Client, "client"), (Verifier::Relay, "relay")] {
            assert_eq!(
                unlock_verdict(&o, &log, at, verifier, &first),
                c[field].as_str().unwrap(),
                "{} ({field})",
                c["name"]
            );
        }
        cases += 1;
    }
    assert!(cases >= 34);

    for s in file["unlock_requested_sequences"].as_array().unwrap() {
        let mut ledger = RelayLedger::new();
        let verdicts: Vec<String> = s["hints"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| {
                let (verdict, identity) =
                    ledger.receive_hint(&hints[i.as_u64().unwrap() as usize], &log, now);
                assert!(identity.is_some(), "acknowledged by its identity");
                verdict.code().to_owned()
            })
            .collect();
        assert_eq!(json!(verdicts), s["verdicts"], "{}", s["name"]);
    }

    let mut seen = BTreeSet::new();
    for c in file["unlock_ops"].as_array().unwrap() {
        let message = &c["message"];
        let plain = message.to_string().into_bytes();
        let op = c["op"].as_str().unwrap();
        let read = match op {
            "unlock_get" => UnlockGet::decode(&plain).map(|_| ()),
            "unlock_answer" => UnlockAnswer::decode(&plain).map(|a| {
                assert_eq!(&a.to_json(), message, "read back exactly");
            }),
            "unlock_pending" => {
                if message["type"] != "session" {
                    Err("type")
                } else {
                    UnlockPending::from_data(&message["data"]).map(|p| {
                        assert_eq!(&p.to_json(), message, "read back exactly");
                    })
                }
            }
            "unlock_result" => UnlockResult::from_data(&message["data"]).map(|r| {
                assert_eq!(&r.to_json(), message, "read back exactly");
            }),
            other => panic!("{other}"),
        };
        assert_eq!(read.is_ok(), c["valid"].as_bool().unwrap(), "{}", c["name"]);
        seen.insert((op.to_owned(), c["valid"].as_bool().unwrap()));
    }
    assert_eq!(seen.len(), 8, "every op valid and refused");
    // The pending request is the one U's hints seal, signed by host-a's
    // unlock-auth key (custody/custody-v1.json's inputs).
    let pending = file["unlock_ops"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "unlock_pending")
        .unwrap();
    let pending = UnlockPending::from_data(&pending["message"]["data"]).unwrap();
    let u_hint = verify(&hints[0], &log, Verifier::Client);
    assert!(
        pending.matches(
            &u_hint
                .open(&book.provider, &KeyId::new("dev-mac/enc"), "dev-mac")
                .unwrap()
        )
    );

    let codes: BTreeSet<String> = file["unlock_errors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            let error = SessionError::from_data(&e["data"]).unwrap();
            assert!(error.re.is_some() && error.detail.is_some());
            error.code
        })
        .collect();
    assert_eq!(
        codes,
        BTreeSet::from(
            [
                "forbidden",
                "invalid_request",
                "stale_target",
                "unsupported_version"
            ]
            .map(String::from)
        )
    );

    for c in file["unlock_cross_kind"].as_array().unwrap() {
        let source = &file[c["from"].as_str().unwrap()];
        let wire = match c.get("index") {
            Some(i) => &source[i.as_u64().unwrap() as usize],
            None => source,
        };
        let o = object(wire);
        let push_now = file["verifier_now"].as_u64().unwrap();
        for verifier in [Verifier::Client, Verifier::Relay] {
            let code = match c["verifier"].as_str().unwrap() {
                "approval" => Hint::verify(&o, &log, push_now, verifier)
                    .err()
                    .map(|r| r.code()),
                "alert" => AlertHint::verify(&o, &log, push_now, verifier)
                    .err()
                    .map(|r| r.code()),
                "unlock" => UnlockHint::verify(&o, &log, push_now, verifier)
                    .err()
                    .map(|r| r.code()),
                other => panic!("{other}"),
            };
            assert_eq!(code, c["code"].as_str(), "{}", c["name"]);
        }
    }
    for c in file["unlock_requested_invalid_acks"].as_array().unwrap() {
        assert!(Identity::from_ack(&c["ack"]).is_err(), "{}", c["name"]);
    }

    for c in file["unlock_same_answers"].as_array().unwrap() {
        let a = UnlockAnswer::decode(c["a"].to_string().as_bytes()).unwrap();
        let b = match c.get("b_raw") {
            Some(raw) => UnlockAnswer::decode(raw.as_str().unwrap().as_bytes()).unwrap(),
            None => UnlockAnswer::decode(c["b"].to_string().as_bytes()).unwrap(),
        };
        assert_eq!(a.digest().to_hex(), c["a_digest_hex"].as_str().unwrap());
        assert_eq!(
            a.digest() == b.digest(),
            c["same"].as_bool().unwrap(),
            "{}",
            c["name"]
        );
    }
}
