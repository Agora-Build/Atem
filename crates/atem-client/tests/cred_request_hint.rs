//! The `cred_requested` push hint (designs/credentials.md "Requests"),
//! open and resolved: its seal around the request itself, its verifier, its
//! identity and ack, the book, the relay's ledger, the outbox and the
//! host's record of one request, through the public API; and the push-hint
//! vectors' `cred_*`, rebuilt byte for byte.
mod support;

use std::collections::BTreeSet;

use atem_client::credentials::CredRequest;
use atem_client::encoding::dec;
use atem_client::membership::{Entry, HostNow, Membership};
use atem_client::push::{
    self, Accepted, CredRequestHint, CredRequestHintState, CredRequestKey, CredRequestReason,
    DeviceClass, HintBook, HostCredRequest, Identity, KeyHint, Outbox, RecipientInfo,
    Refusal as PushRefusal, RelayLedger, UnlockHint, Verdict, Verifier,
};
use atem_client::signed::SealedPart;
use atem_client::{KeyId, KeyProvider, SignedObject};
use serde_json::{Value, json};
use support::*;

const REQUEST_ID: &str = "3f2a9c4e-8b1d-4e6f-9a7b-2c5d8e1f4a6b";
const OTHER_ID: &str = "7c1e5a2b-9d3f-4a8e-b6c4-1f2e3d4c5b6a";
const V5: &str = "6ba7b810-9dad-51d1-80b4-00c04fd430c8";
/// The request's `created_at`, and the verifiers' clock.
const NOW: u64 = 1_793_264_150_000;
const WINDOW: u64 = push::MAX_HINT_LIFETIME_MS;
const DAY: u64 = 86_400_000;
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

/// The custody chain (custody/custody-v1.json) at `head`.
fn custody_chain_at(head: usize) -> Membership {
    let bytes = std::fs::read(fixtures_dir().join("custody/custody-v1.json")).unwrap();
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    let entries: Vec<Entry> = v["chain"].as_array().unwrap()[..head]
        .iter()
        .map(|item| Entry::from_strict(&strict(&item["entry"])).unwrap())
        .collect();
    let now = HostNow {
        wall_ms: 1_793_264_500_000,
        mono_ms: 1_000,
        boot_id: "boot-1".into(),
    };
    Membership::verify_chain(ACCOUNT, &genesis_hash(), &entries, &now)
        .unwrap()
        .membership
}

fn host() -> KeyId {
    KeyId::new(HOST)
}

fn key(log: &Membership) -> CredRequestKey {
    CredRequestKey::new(log, "host-a", 1, REQUEST_ID)
}

fn request() -> CredRequest {
    CredRequest::new(CredRequest {
        request_id: REQUEST_ID.into(),
        reference: "FISH_AUDIO_DEMO_KEY".into(),
        why: "Run the audio test".into(),
        session_id: Some("ses-abcdefgh2345".into()),
        project_id: None,
        repo: Some("github.com/agora-build/atem".into()),
        created_at: NOW,
        expires_at: NOW + DAY,
    })
    .unwrap()
}

fn hint_to(book: &Book, log: &Membership, device: &str) -> SignedObject {
    push::cred_request_hint(
        &book.provider,
        &host(),
        &key(log),
        NOW,
        device,
        &book.public(&format!("{device}/enc")),
        &request(),
    )
    .unwrap()
}

fn resolved(book: &Book, log: &Membership, reason: CredRequestReason, at: u64) -> SignedObject {
    push::cred_request_resolved_hint(&book.provider, &host(), &key(log), reason, at).unwrap()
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

fn verify(object: &SignedObject, log: &Membership, now: u64, v: Verifier) -> CredRequestHint {
    CredRequestHint::verify(object, log, now, v)
        .unwrap_or_else(|r| panic!("{}: {r:?}", object.body()))
}

// ------------------------------------------------------------- the hint

/// The body names the request and its custodian; the name and the reason
/// are only in the sealed part, which its custodian alone opens.
#[test]
fn a_hint_seals_the_request_to_its_custodian() {
    let (v, book) = (Vectors::load(), Book::load());
    let log = log_l(&v);
    let object = hint_to(&book, &log, "dev-phone");
    let body = object.body();
    assert_eq!(body["type"], "atem-push-hint");
    assert_eq!(body["kind"], "cred_requested");
    assert_eq!(body["state"], "open");
    assert_eq!(body["request_id"], REQUEST_ID);
    assert_eq!(body["created_at"], NOW);
    assert_eq!(body["expires_at"], NOW + 900_000);
    assert_eq!(body["recipient"]["device_id"], "dev-phone");
    assert_eq!(body.as_object().unwrap().len(), 13);
    for hidden in ["FISH_AUDIO_DEMO_KEY", "Run the audio test", "ses-"] {
        assert!(!object.jcs().contains(hidden), "{hidden}");
    }
    let phone = KeyId::new("dev-phone/enc");
    for verifier in [Verifier::Client, Verifier::Relay] {
        let hint = verify(&object, &log, NOW, verifier);
        hint.check_sealed().unwrap();
        assert_eq!(hint.key(), &key(&log));
        assert_eq!(
            hint.open(&book.provider, &phone, "dev-phone"),
            Ok(request())
        );
        for (key_id, device) in [("dev-phone/enc", "dev-mac"), ("dev-mac/enc", "dev-phone")] {
            assert!(
                hint.open(&book.provider, &KeyId::new(key_id), device)
                    .is_err(),
                "{key_id} as {device}"
            );
        }
    }

    // The plaintext is the request's jcs; the info names the kind and the
    // request in the place of an approval's ids.
    let sealed = object.sealed().unwrap();
    let kid = atem_client::keys::enc_kid(&book.public("dev-phone/enc")).unwrap();
    let info =
        push::cred_request_seal_info(&key(&log), NOW, NOW + WINDOW, "dev-phone", &kid).unwrap();
    let opened = book
        .provider
        .hpke_open(&phone, &sealed.enc, &sealed.ct, &info, b"")
        .unwrap();
    assert_eq!(
        std::str::from_utf8(&opened).unwrap(),
        atem_client::canonical::jcs(&request().to_json()).unwrap()
    );
    let fields = dec(&info).unwrap();
    assert_eq!(fields.len(), 11);
    assert_eq!(fields[5], b"cred_requested");
    assert_eq!(fields[6], REQUEST_ID.as_bytes());

    // The seal is bound to the body: re-signed with another time or
    // request, it verifies and refuses to open.
    for (field, value) in [
        ("created_at", json!(NOW + 1)),
        ("expires_at", json!(NOW + WINDOW - 1)),
        ("request_id", json!(OTHER_ID)),
    ] {
        let moved = resigned(&book, &object, HOST, &|b| b[field] = value.clone());
        assert!(
            verify(&moved, &log, NOW, Verifier::Client)
                .open(&book.provider, &phone, "dev-phone")
                .is_err(),
            "{field}"
        );
    }
}

/// A hint well signed and sealed around anything but the canonical request
/// its body names is refused at open; the builder makes none.
#[test]
fn the_sealed_plaintext_is_exactly_the_request() {
    let (v, book) = (Vectors::load(), Book::load());
    let log = log_l(&v);
    let object = hint_to(&book, &log, "dev-phone");
    let kid = atem_client::keys::enc_kid(&book.public("dev-phone/enc")).unwrap();
    let info =
        push::cred_request_seal_info(&key(&log), NOW, NOW + WINDOW, "dev-phone", &kid).unwrap();
    let open = |text: &str| {
        let sealed = atem_client::hpke::seal(
            book.public("dev-phone/enc").as_32().unwrap(),
            &info,
            b"",
            text.as_bytes(),
        )
        .unwrap();
        let mut body = object.body().clone();
        body["sealed_hash"] = json!(sealed.hash().to_hex());
        let object = SignedObject::sign(&book.provider, &host(), body)
            .unwrap()
            .with_sealed(SealedPart {
                enc: sealed.enc.to_vec(),
                ct: sealed.ct,
            });
        let hint = verify(&object, &log, NOW, Verifier::Client);
        hint.check_sealed().unwrap();
        hint.open(&book.provider, &KeyId::new("dev-phone/enc"), "dev-phone")
    };
    let edited = |f: &dyn Fn(&mut Value)| {
        let mut json = request().to_json();
        f(&mut json);
        atem_client::canonical::jcs(&json).unwrap()
    };
    assert_eq!(open(&edited(&|_| {})), Ok(request()));
    for (what, text) in [
        ("white space", edited(&|_| {}).replacen("{\"", "{ \"", 1)),
        (
            "another request",
            edited(&|r| r["request_id"] = json!(OTHER_ID)),
        ),
        (
            "another member",
            edited(&|r| r["host_id"] = json!("host-a")),
        ),
        (
            "25 hours",
            edited(&|r| r["expires_at"] = json!(NOW + DAY + 1)),
        ),
    ] {
        assert!(open(&text).is_err(), "{what}");
    }

    let build = |key: &CredRequestKey, request: &CredRequest, at: u64| {
        push::cred_request_hint(
            &book.provider,
            &host(),
            key,
            at,
            "dev-phone",
            &book.public("dev-phone/enc"),
            request,
        )
    };
    let blank = CredRequest {
        why: " ".into(),
        ..request()
    };
    assert!(build(&key(&log), &blank, NOW).is_err());
    let another = CredRequestKey::new(&log, "host-a", 1, OTHER_ID);
    assert!(build(&another, &request(), NOW).is_err());
    let v5 = CredRequestKey::new(&log, "host-a", 1, V5);
    assert!(
        push::cred_request_resolved_hint(
            &book.provider,
            &host(),
            &v5,
            CredRequestReason::Ended,
            NOW
        )
        .is_err()
    );
    // Its window starts when it is signed, hours into the request too.
    let late = build(&key(&log), &request(), NOW + 5 * 3_600_000).unwrap();
    assert_eq!(late.body()["expires_at"], NOW + 5 * 3_600_000 + WINDOW);
}

/// The resolved hint: `approved`, `denied` or `ended`, no recipient and no
/// seal, its window from when the request ended.
#[test]
fn the_resolved_hint() {
    let (v, book) = (Vectors::load(), Book::load());
    let log = log_l(&v);
    let at = NOW + 7 * 3_600_000;
    assert_eq!(
        CredRequestReason::ALL.map(CredRequestReason::as_str),
        ["approved", "denied", "ended"]
    );
    for reason in CredRequestReason::ALL {
        let object = resolved(&book, &log, reason, at);
        let body = object.body();
        assert_eq!(body["state"], "resolved");
        assert_eq!(body["reason"], reason.as_str());
        assert_eq!(body["resolved_at"], at);
        assert_eq!(body["created_at"], at);
        assert_eq!(body["expires_at"], at + WINDOW);
        assert!(body.get("recipient").is_none() && object.sealed().is_none());
        for verifier in [Verifier::Client, Verifier::Relay] {
            let hint = verify(&object, &log, at, verifier);
            hint.check_sealed().unwrap();
            assert_eq!(
                hint.state(),
                &CredRequestHintState::Resolved {
                    reason,
                    resolved_at: at
                }
            );
            assert!(
                hint.open(&book.provider, &KeyId::new("dev-mac/enc"), "dev-mac")
                    .is_err()
            );
        }
    }
}

/// Each refusal, the first rule that fails deciding: the hint's exact
/// fields, the host's signature, the binding, the window, the verifier's
/// skew rule and staleness; the sealed part after the duplicate check.
#[test]
fn a_hint_is_refused_by_the_first_rule_it_breaks() {
    let (v, book) = (Vectors::load(), Book::load());
    let log = log_l(&v);
    let open = hint_to(&book, &log, "dev-phone");
    let res = resolved(&book, &log, CredRequestReason::Approved, NOW);
    let both = |o: &SignedObject| {
        [Verifier::Client, Verifier::Relay].map(|verifier| {
            CredRequestHint::verify(o, &log, NOW, verifier)
                .err()
                .map(|r| r.code())
        })
    };
    let edit = |o: &SignedObject, f: &dyn Fn(&mut Value)| both(&resigned(&book, o, HOST, f));
    let malformed = [Some("malformed"); 2];

    type Edit<'a> = &'a dyn Fn(&mut Value);
    let opens: [(&str, Edit); 9] = [
        ("an unknown field", &|b| b["extra"] = json!(1)),
        ("the name in the clear", &|b| b["ref"] = json!("NAME")),
        ("no kind", &|b| {
            b.as_object_mut().unwrap().remove("kind");
        }),
        ("an unlock's kind", &|b| {
            b["kind"] = json!("unlock_requested")
        }),
        ("another state", &|b| b["state"] = json!("seen")),
        ("an unlock's id in its place", &|b| {
            b.as_object_mut().unwrap().remove("request_id");
            b["unlock_id"] = json!(REQUEST_ID);
        }),
        ("a request_id not a UUID v4", &|b| {
            b["request_id"] = json!(V5)
        }),
        ("a recipient with more", &|b| {
            b["recipient"]["seat"] = json!(1)
        }),
        ("a resolved's reason on an open", &|b| {
            b["reason"] = json!("approved")
        }),
    ];
    for (what, f) in opens {
        assert_eq!(edit(&open, f), malformed, "{what}");
    }
    let resolveds: [(&str, Edit); 3] = [
        ("an unlock's reason", &|b| b["reason"] = json!("granted")),
        (
            "a recipient on a resolved",
            &|b| b["recipient"] = json!({"device_id": "dev-mac", "enc_kid": "00".repeat(8)}),
        ),
        ("no resolved_at", &|b| {
            b.as_object_mut().unwrap().remove("resolved_at");
        }),
    ];
    for (what, f) in resolveds {
        assert_eq!(edit(&res, f), malformed, "{what}");
    }

    let by_another = resigned(&book, &open, "host-b/host_key", &|_| {});
    assert_eq!(both(&by_another), [Some("bad_signature"); 2]);
    let another_generation: Edit = &|b| b["host_trust_gen"] = json!(2);
    assert_eq!(edit(&open, another_generation), [Some("binding"); 2]);
    let unknown_host: Edit = &|b| b["host_id"] = json!("host-z");
    assert_eq!(edit(&open, unknown_host), [Some("binding"); 2]);

    let times = [Some("invalid_times"); 2];
    assert_eq!(edit(&open, &|b| b["expires_at"] = json!(NOW)), times);
    let long: Edit = &|b| b["expires_at"] = json!(NOW + WINDOW + 1);
    assert_eq!(edit(&open, long), times);
    assert_eq!(edit(&res, long), times);
    let ahead = |by: u64| {
        edit(&open, &|b| {
            b["created_at"] = json!(NOW + by);
            b["expires_at"] = json!(NOW + by + WINDOW);
        })
    };
    assert_eq!(ahead(120_000), [None, None]);
    assert_eq!(ahead(120_001), [None, Some("skew")]);
    assert_eq!(ahead(300_001), [Some("skew"), Some("skew")]);
    let stale_at = NOW + WINDOW + 300_000;
    let stale = CredRequestHint::verify(&res, &log, stale_at, Verifier::Relay);
    assert_eq!(stale.err().map(|r| r.code()), Some("stale"));

    // Two rules broken: the signature before the binding, the binding
    // before the times.
    let two = resigned(&book, &open, "host-b/host_key", another_generation);
    assert_eq!(both(&two), [Some("bad_signature"); 2]);
    let two: Edit = &|b| {
        b["host_trust_gen"] = json!(2);
        b["expires_at"] = json!(NOW);
    };
    assert_eq!(edit(&open, two), [Some("binding"); 2]);

    // The sealed part: another's, or none; a resolved that carries one.
    let part = |to: &SignedObject, from: Option<&SignedObject>| {
        let mut wire = to.to_json();
        let o = wire.as_object_mut().unwrap();
        o.remove("enc");
        o.remove("ct");
        if let Some(from) = from {
            let from = from.to_json();
            o.insert("enc".into(), from["enc"].clone());
            o.insert("ct".into(), from["ct"].clone());
        }
        let object = SignedObject::parse(wire.to_string().as_bytes()).unwrap();
        HintBook::new().offer_cred_request(verify(&object, &log, NOW, Verifier::Client))
    };
    let mac = hint_to(&book, &log, "dev-mac");
    for refused in [
        part(&open, Some(&mac)),
        part(&open, None),
        part(&res, Some(&open)),
    ] {
        assert_eq!(refused, Err(PushRefusal::BadSealed));
    }

    // A refusal names the hint's identity once its signature verified.
    let reported = CredRequestHint::verify_reporting(&res, &log, stale_at, Verifier::Client);
    assert_eq!(
        reported.err().map(|(_, id)| id.map(|i| *i)),
        Some(Some(Identity::CredRequestResolved { key: key(&log) }))
    );
    let reported = CredRequestHint::verify_reporting(&by_another, &log, NOW, Verifier::Client);
    assert!(reported.err().unwrap().1.is_none());
}

/// Each kind has its own verifier.
#[test]
fn each_kind_refuses_the_others() {
    let (v, book) = (Vectors::load(), Book::load());
    let log = log_l(&v);
    let is_malformed = |r: Option<PushRefusal>| matches!(r, Some(PushRefusal::Malformed(_)));
    for object in [
        hint_to(&book, &log, "dev-phone"),
        resolved(&book, &log, CredRequestReason::Ended, NOW),
    ] {
        let c = Verifier::Client;
        assert!(is_malformed(
            push::Hint::verify(&object, &log, NOW, c).err()
        ));
        assert!(is_malformed(
            push::AlertHint::verify(&object, &log, NOW, c).err()
        ));
        assert!(is_malformed(
            push::TaskHint::verify(&object, &log, NOW, c).err()
        ));
        assert!(is_malformed(
            UnlockHint::verify(&object, &log, NOW, c).err()
        ));
        assert!(is_malformed(KeyHint::verify(&object, &log, NOW, c).err()));
    }
    let file = load("r9-vectors-push-hint");
    let now = file["verifier_now"].as_u64().unwrap();
    for wire in [
        &file["open"][0],
        &file["resolved"],
        &file["outcome_unknown"][0],
        &file["unlock_requested"][0],
        &file["key_needed"][0],
    ] {
        let object = SignedObject::parse(wire.to_string().as_bytes()).unwrap();
        assert!(is_malformed(
            CredRequestHint::verify(&object, &log, now, Verifier::Client).err()
        ));
    }
}

/// The ack entries: an unlock's, with `request_id`.
#[test]
fn the_ack_entries() {
    let (v, book) = (Vectors::load(), Book::load());
    let log = log_l(&v);
    let open = verify(
        &hint_to(&book, &log, "dev-phone"),
        &log,
        NOW,
        Verifier::Relay,
    );
    let res = resolved(&book, &log, CredRequestReason::Denied, NOW);
    let res = verify(&res, &log, NOW, Verifier::Relay);
    let resolved_ack = json!({
        "kind": "cred_requested", "account_id": ACCOUNT,
        "genesis_hash": genesis_hash().to_hex(), "host_id": "host-a",
        "host_trust_gen": 1, "request_id": REQUEST_ID, "state": "resolved",
    });
    let mut open_ack = resolved_ack.clone();
    open_ack["state"] = json!("open");
    open_ack["device_id"] = json!("dev-phone");
    assert_eq!(open.identity().to_ack(), open_ack);
    assert_eq!(res.identity().to_ack(), resolved_ack);
    for ack in [&open_ack, &resolved_ack] {
        let identity = Identity::from_ack(ack).unwrap();
        assert_eq!(&identity.to_ack(), ack);
        assert_eq!(identity.key(), None);
        assert_eq!(identity.unlock_key(), None);
        assert_eq!(identity.cred_request_key(), Some(&key(&log)));
    }
    let edits: [(&str, &Value, &dyn Fn(&mut Value)); 5] = [
        ("a device on a resolved", &resolved_ack, &|a| {
            a["device_id"] = json!("dev-phone")
        }),
        ("an open without its device", &open_ack, &|a| {
            a.as_object_mut().unwrap().remove("device_id");
        }),
        ("an unknown field", &open_ack, &|a| a["extra"] = json!(1)),
        ("another state", &open_ack, &|a| a["state"] = json!("seen")),
        ("a UUID v5", &open_ack, &|a| a["request_id"] = json!(V5)),
    ];
    for (what, ack, edit) in edits {
        let mut ack = ack.clone();
        edit(&mut ack);
        assert!(Identity::from_ack(&ack).is_err(), "{what}");
    }
}

/// The book: identical bytes are idempotent, other bytes a duplicate, a
/// resolved dominates its opens in either order; pruned with the last hint.
#[test]
fn the_book() {
    let (v, book) = (Vectors::load(), Book::load());
    let log = log_l(&v);
    let client = |o: &SignedObject, now| verify(o, &log, now, Verifier::Client);
    let open = client(&hint_to(&book, &log, "dev-phone"), NOW);
    let again = client(&hint_to(&book, &log, "dev-phone"), NOW);
    let ended = NOW + 4 * 3_600_000;
    let res = resolved(&book, &log, CredRequestReason::Approved, ended);
    let res = client(&res, ended);

    let mut b = HintBook::new();
    assert_eq!(b.offer_cred_request(open.clone()), Ok(Accepted::Accepted));
    assert_eq!(b.offer_cred_request(open.clone()), Ok(Accepted::Idempotent));
    assert_eq!(b.offer_cred_request(again), Err(PushRefusal::Duplicate));
    assert_eq!(b.stored_cred_request(open.object()), Some(&open));
    assert!(!b.is_cred_request_resolved(&key(&log)));
    // The open hint's window ends; the request's resolved hint, hours
    // later, still reads and resolves it.
    b.prune(NOW + WINDOW + 300_000);
    assert_eq!(b.stored_cred_request(open.object()), None);
    assert_eq!(b.offer_cred_request(res.clone()), Ok(Accepted::Accepted));
    assert!(b.is_cred_request_resolved(&key(&log)));
    assert_eq!(
        b.offer_cred_request(open),
        Ok(Accepted::IgnoredAfterResolved)
    );
    assert!(!b.is_cred_request_resolved(&CredRequestKey::new(&log, "host-a", 1, OTHER_ID)));
    b.prune(ended + WINDOW + 300_000);
    assert!(!b.is_cred_request_resolved(&key(&log)));
}

/// The relay pushes it as it does an unlock's: the desktop at once, a phone
/// 60 s after the hint's `created_at`, collapsing on the `request_id`; the
/// resolved hint, hours later too, replaces what went and stops the rest.
#[test]
fn the_relay_ledger() {
    let (v, book) = (Vectors::load(), Book::load());
    let log = log_l(&v);
    let device = |d: &str| RecipientInfo {
        class: if d == "dev-mac" {
            DeviceClass::Desktop
        } else {
            DeviceClass::Mobile
        },
        connected: false,
        immediate_mobile: false,
    };
    let sent = |ledger: &mut RelayLedger, now: u64| -> BTreeSet<(String, &'static str, String)> {
        ledger
            .due(now, &device)
            .into_iter()
            .map(|p| (p.device_id, p.kind, p.collapse_id))
            .collect()
    };
    let one = |d: &str, kind| BTreeSet::from([(d.to_owned(), kind, REQUEST_ID.to_owned())]);
    let hints = ["dev-mac", "dev-phone"].map(|d| hint_to(&book, &log, d));
    let mut ledger = RelayLedger::new();
    for h in &hints {
        assert_eq!(ledger.receive_hint(h, &log, NOW).0, Verdict::Accepted);
        let resend = ledger.receive_hint(h, &log, NOW + 200_000);
        assert_eq!(resend.0, Verdict::Idempotent);
    }
    assert_eq!(sent(&mut ledger, NOW), one("dev-mac", "desktop_os"));
    assert_eq!(ledger.next_wake(NOW, &device), Some(NOW + 60_000));
    assert_eq!(sent(&mut ledger, NOW + 60_000), one("dev-phone", "mobile"));
    assert_eq!(ledger.next_wake(NOW + 60_000, &device), None);
    let again = hint_to(&book, &log, "dev-phone");
    let (verdict, identity) = ledger.receive_hint(&again, &log, NOW);
    assert_eq!(verdict, Verdict::Refused(PushRefusal::Duplicate));
    assert!(identity.is_some(), "acknowledged");

    let ended = NOW + 7 * 3_600_000;
    let res = resolved(&book, &log, CredRequestReason::Denied, ended);
    let (verdict, identity) = ledger.receive_hint(&res, &log, ended);
    assert_eq!(verdict, Verdict::Accepted);
    assert_eq!(
        identity,
        Some(Identity::CredRequestResolved { key: key(&log) })
    );
    let mut both = one("dev-mac", "replace");
    both.extend(one("dev-phone", "replace"));
    assert_eq!(sent(&mut ledger, ended), both);
    assert!(sent(&mut ledger, ended + 1_000).is_empty());
    assert_eq!(
        ledger.receive_hint(&hints[0], &log, ended).0,
        Verdict::IgnoredAfterResolved
    );
    // Resolved within the minute: the phone's push never goes.
    let mut ledger = RelayLedger::new();
    let soon = resolved(&book, &log, CredRequestReason::Approved, NOW + 30_000);
    for h in [&hints[1], &soon] {
        ledger.receive_hint(h, &log, NOW + 30_000);
    }
    assert_eq!(sent(&mut ledger, NOW + 60_000), one("dev-phone", "replace"));
}

/// The host's outbox: resent until acknowledged; the resolved hint's ack
/// ends its request's opens; nothing after `expires_at + 300 s`.
#[test]
fn the_outbox() {
    let (v, book) = (Vectors::load(), Book::load());
    let log = log_l(&v);
    let hints = ["dev-mac", "dev-phone"]
        .map(|d| verify(&hint_to(&book, &log, d), &log, NOW, Verifier::Client));
    let mut outbox = Outbox::new();
    let message = outbox.send_cred_request_hints(&hints, NOW);
    assert_eq!(message["op"], "push_hint");
    assert_eq!(message["hints"].as_array().unwrap().len(), 2);
    let resent = outbox.tick(NOW + push::RESEND_MS);
    assert_eq!(resent[0]["hints"], message["hints"], "the same bytes");
    outbox.on_ack(&[hints[0].identity()]);
    assert_eq!(outbox.len(), 1);
    let res = resolved(&book, &log, CredRequestReason::Ended, NOW);
    let res = verify(&res, &log, NOW, Verifier::Client);
    outbox.send_cred_request_hints(std::slice::from_ref(&res), NOW);
    outbox.on_ack(&[res.identity()]);
    assert!(outbox.is_empty());
    outbox.send_cred_request_hints(&hints, NOW);
    assert!(outbox.tick(NOW + WINDOW + 300_000).is_empty());
    assert!(outbox.is_empty());
}

/// One request on the host: a hint to each custodian at its head, then one
/// to each custodian promoted while it is open, hours later too, never two
/// to one; the resolved hint once; nothing past its 24 hours.
#[test]
fn the_host_signs_each_custodian_one_hint_and_one_resolved() {
    let book = Book::load();
    // dev-newmac becomes a custodian at head 13.
    let (at12, at13) = (custody_chain_at(12), custody_chain_at(13));
    let hb = KeyId::new("host-b/host_key");
    let key_b = CredRequestKey::new(&at12, "host-b", 1, REQUEST_ID);
    let mut host = HostCredRequest::new(key_b.clone(), request()).unwrap();
    let devices = |host: &mut HostCredRequest, log: &Membership, now: u64| -> Vec<String> {
        host.open_hints(&book.provider, &hb, log, now)
            .unwrap()
            .iter()
            .map(|h| {
                let hint = CredRequestHint::verify(h, log, now, Verifier::Relay).unwrap();
                assert_eq!((hint.created_at(), hint.expires_at()), (now, now + WINDOW));
                let CredRequestHintState::Open { device_id, .. } = hint.state().clone() else {
                    panic!("open")
                };
                let enc = KeyId::new(format!("{device_id}/enc"));
                assert_eq!(hint.open(&book.provider, &enc, &device_id), Ok(request()));
                device_id
            })
            .collect()
    };
    assert_eq!(devices(&mut host, &at12, NOW), ["dev-mac", "dev-phone"]);
    assert!(devices(&mut host, &at12, NOW + 1_000).is_empty());
    let later = NOW + 6 * 3_600_000;
    assert_eq!(devices(&mut host, &at13, later), ["dev-newmac"]);
    assert!(
        devices(&mut host, &at13, later + WINDOW).is_empty(),
        "no second hint once the first one's window ended"
    );
    assert_eq!(host.hinted().count(), 3);

    let close = |host: &mut HostCredRequest, at: u64| {
        host.close(&book.provider, &hb, CredRequestReason::Approved, at)
            .unwrap()
    };
    let closed = close(&mut host, later + 1).unwrap();
    let hint = CredRequestHint::verify(&closed, &at13, later + 1, Verifier::Relay).unwrap();
    assert_eq!(hint.key(), &key_b);
    assert!(host.is_closed());
    assert_eq!(close(&mut host, later + 2), None, "once");

    let mut host = HostCredRequest::new(key_b.clone(), request()).unwrap();
    close(&mut host, NOW);
    assert!(devices(&mut host, &at12, NOW).is_empty(), "closed");
    let mut host = HostCredRequest::new(key_b, request()).unwrap();
    assert!(devices(&mut host, &at12, NOW + DAY).is_empty(), "24 hours");

    let another = CredRequestKey::new(&at12, "host-b", 1, OTHER_ID);
    assert!(HostCredRequest::new(another, request()).is_err());
}
