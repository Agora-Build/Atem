//! The `cred_requested` push hint (designs/credentials.md "Requests"),
//! open and resolved: its seal around the request itself, its verifier, its
//! identity and ack, the book, the relay's ledger, the outbox and the
//! host's record of one request, through the public API; and the push-hint
//! vectors' `cred_*`, rebuilt byte for byte.
mod support;

use std::collections::BTreeSet;

use atem_client::account_key::KeyNeed;
use atem_client::credentials::CredRequest;
use atem_client::encoding::{Hash32, dec, hex};
use atem_client::membership::{Entry, HostNow, Membership};
use atem_client::push::{
    self, Accepted, CredRequestHint, CredRequestHintState, CredRequestReason, DeviceClass,
    EndReason, Episode, EpisodeHint, EpisodeKey, EpisodeKind, HintBook, HostCredRequest, Identity,
    KeyHint, KeyPlain, KeyReason, Outbox, RecipientInfo, Refusal as PushRefusal, RelayLedger,
    UnlockHint, UnlockPlain, UnlockReason, Verdict, Verifier,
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

fn key(log: &Membership) -> EpisodeKey {
    EpisodeKey::new(log, "host-a", 1, REQUEST_ID)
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
    CredRequestHint::sign_open(
        &book.provider,
        &host(),
        &key(log),
        NOW,
        NOW + WINDOW,
        device,
        &book.public(&format!("{device}/enc")),
        &request(),
    )
    .unwrap()
}

fn resolved(book: &Book, log: &Membership, reason: CredRequestReason, at: u64) -> SignedObject {
    CredRequestHint::sign_resolved(
        &book.provider,
        &host(),
        &key(log),
        at,
        at + WINDOW,
        reason,
        at,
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
        CredRequestHint::seal_info(&key(&log), NOW, NOW + WINDOW, "dev-phone", &kid).unwrap();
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
        CredRequestHint::seal_info(&key(&log), NOW, NOW + WINDOW, "dev-phone", &kid).unwrap();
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

    let build = |key: &EpisodeKey, request: &CredRequest, at: u64| {
        CredRequestHint::sign_open(
            &book.provider,
            &host(),
            key,
            at,
            at.saturating_add(WINDOW),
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
    let another = EpisodeKey::new(&log, "host-a", 1, OTHER_ID);
    assert!(build(&another, &request(), NOW).is_err());
    let v5 = EpisodeKey::new(&log, "host-a", 1, V5);
    assert!(
        CredRequestHint::sign_resolved(
            &book.provider,
            &host(),
            &v5,
            NOW,
            NOW + WINDOW,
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
        CredRequestReason::ALL
            .iter()
            .map(|r| r.as_str())
            .collect::<Vec<_>>(),
        ["approved", "denied", "ended"]
    );
    for reason in CredRequestReason::ALL.iter().copied() {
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
        HintBook::new()
            .cred_requests
            .offer(verify(&object, &log, NOW, Verifier::Client))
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
        Some(Some(Identity::EpisodeResolved {
            kind: EpisodeKind::CredRequest,
            key: key(&log)
        }))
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
        assert_eq!(
            identity.episode(),
            Some((EpisodeKind::CredRequest, &key(&log)))
        );
    }
    type Edit<'a> = &'a dyn Fn(&mut Value);
    let edits: [(&str, &Value, Edit); 5] = [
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
    assert_eq!(b.cred_requests.offer(open.clone()), Ok(Accepted::Accepted));
    assert_eq!(
        b.cred_requests.offer(open.clone()),
        Ok(Accepted::Idempotent)
    );
    assert_eq!(b.cred_requests.offer(again), Err(PushRefusal::Duplicate));
    assert_eq!(b.cred_requests.stored(open.object()), Some(&open));
    assert!(!b.cred_requests.is_resolved(&key(&log)));
    // The open hint's window ends; the request's resolved hint, hours
    // later, still reads and resolves it.
    b.prune(NOW + WINDOW + 300_000);
    assert_eq!(b.cred_requests.stored(open.object()), None);
    assert_eq!(b.cred_requests.offer(res.clone()), Ok(Accepted::Accepted));
    assert!(b.cred_requests.is_resolved(&key(&log)));
    assert_eq!(
        b.cred_requests.offer(open),
        Ok(Accepted::IgnoredAfterResolved)
    );
    assert!(
        !b.cred_requests
            .is_resolved(&EpisodeKey::new(&log, "host-a", 1, OTHER_ID))
    );
    b.prune(ended + WINDOW + 300_000);
    assert!(!b.cred_requests.is_resolved(&key(&log)));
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
        Some(Identity::EpisodeResolved {
            kind: EpisodeKind::CredRequest,
            key: key(&log)
        })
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
    let message = outbox.send_episode_hints(&hints, NOW);
    assert_eq!(message["op"], "push_hint");
    assert_eq!(message["hints"].as_array().unwrap().len(), 2);
    let resent = outbox.tick(NOW + push::RESEND_MS);
    assert_eq!(resent[0]["hints"], message["hints"], "the same bytes");
    outbox.on_ack(&[hints[0].identity()]);
    assert_eq!(outbox.len(), 1);
    let res = resolved(&book, &log, CredRequestReason::Ended, NOW);
    let res = verify(&res, &log, NOW, Verifier::Client);
    outbox.send_episode_hints(std::slice::from_ref(&res), NOW);
    outbox.on_ack(&[res.identity()]);
    assert!(outbox.is_empty());
    outbox.send_episode_hints(&hints, NOW);
    assert!(outbox.tick(NOW + WINDOW + 300_000).is_empty());
    assert!(outbox.is_empty());
}

/// The open hint to dev-phone and the resolved hint of the episode
/// [`REQUEST_ID`] of `plain`'s kind.
fn open_and_resolved<P: Episode>(
    book: &Book,
    log: &Membership,
    plain: &P,
    reason: P::Reason,
) -> [SignedObject; 2] {
    let (host, key) = (host(), key(log));
    let until = NOW + P::OPEN_MS.min(WINDOW);
    let enc = book.public("dev-phone/enc");
    [
        EpisodeHint::sign_open(
            &book.provider,
            &host,
            &key,
            NOW,
            until,
            "dev-phone",
            &enc,
            plain,
        ),
        EpisodeHint::<P>::sign_resolved(&book.provider, &host, &key, NOW, until, reason, NOW),
    ]
    .map(Result::unwrap)
}

/// One id as an unlock, a need and a request is three episodes: only the
/// `kind` tells them apart. One of them acknowledged or resolved leaves the
/// other two waiting in the outbox, and open and pushed at the relay (a need
/// is never pushed).
#[test]
fn one_id_in_three_kinds_is_three_episodes() {
    fn send<P: Episode>(outbox: &mut Outbox, open: &SignedObject, log: &Membership) {
        let hint = EpisodeHint::<P>::verify(open, log, NOW, Verifier::Client).unwrap();
        outbox.send_episode_hints(&[hint], NOW);
    }
    let (v, book) = (Vectors::load(), Book::load());
    let log = log_l(&v);
    let unlock = UnlockPlain {
        request_hash: Hash32::of(b"a request"),
    };
    let need = KeyPlain {
        kid: "7a3c9e10".into(),
        need: KeyNeed::Grant,
    };
    let kinds = [
        EpisodeKind::Unlock,
        EpisodeKind::KeyNeed,
        EpisodeKind::CredRequest,
    ];
    let hints = [
        open_and_resolved(&book, &log, &unlock, UnlockReason::Granted),
        open_and_resolved(&book, &log, &need, KeyReason::Applied),
        open_and_resolved(&book, &log, &request(), CredRequestReason::Approved),
    ];
    let phone = |_: &str| RecipientInfo {
        class: DeviceClass::Mobile,
        connected: false,
        immediate_mobile: false,
    };
    for (one, kind) in kinds.into_iter().enumerate() {
        let others: Vec<SignedObject> = (0..3)
            .filter(|i| *i != one)
            .map(|i| hints[i][0].clone())
            .collect();
        let open = Identity::EpisodeOpen {
            kind,
            key: key(&log),
            device_id: "dev-phone".into(),
        };
        let resolved = Identity::EpisodeResolved {
            kind,
            key: key(&log),
        };
        for ack in [open, resolved] {
            let mut outbox = Outbox::new();
            send::<UnlockPlain>(&mut outbox, &hints[0][0], &log);
            send::<KeyPlain>(&mut outbox, &hints[1][0], &log);
            send::<CredRequest>(&mut outbox, &hints[2][0], &log);
            outbox.on_ack(std::slice::from_ref(&ack));
            let left = outbox.reconnect(NOW);
            assert_eq!(left, [push::push_hint_message(&others)], "{ack:?}");
        }

        let mut ledger = RelayLedger::new();
        for [open, _] in &hints {
            assert_eq!(ledger.receive_hint(open, &log, NOW).0, Verdict::Accepted);
        }
        let resolved = &hints[one][1];
        assert_eq!(
            ledger.receive_hint(resolved, &log, NOW).0,
            Verdict::Accepted
        );
        for (i, [open, _]) in hints.iter().enumerate() {
            let verdict = if i == one {
                Verdict::IgnoredAfterResolved
            } else {
                Verdict::Idempotent
            };
            assert_eq!(ledger.receive_hint(open, &log, NOW).0, verdict, "{kind:?}");
        }
        let pushes: Vec<&str> = ledger
            .due(NOW + 60_000, &phone)
            .iter()
            .map(|p| p.kind)
            .collect();
        let want = match kind {
            EpisodeKind::Unlock => ["replace", "mobile"],
            EpisodeKind::KeyNeed => ["mobile", "mobile"],
            EpisodeKind::CredRequest => ["mobile", "replace"],
        };
        assert_eq!(pushes, want, "{kind:?}");
    }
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
    let key_b = EpisodeKey::new(&at12, "host-b", 1, REQUEST_ID);
    let mut host = HostCredRequest::new(key_b.clone(), request(), NOW).unwrap();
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

    let mut host = HostCredRequest::new(key_b.clone(), request(), NOW).unwrap();
    close(&mut host, NOW);
    assert!(devices(&mut host, &at12, NOW).is_empty(), "closed");
    let mut host = HostCredRequest::new(key_b, request(), NOW).unwrap();
    assert!(devices(&mut host, &at12, NOW + DAY).is_empty(), "24 hours");

    let another = EpisodeKey::new(&at12, "host-b", 1, OTHER_ID);
    assert!(HostCredRequest::new(another, request(), NOW).is_err());
}

// ============================== r9-vectors-push-hint's cred_* entries

const SECOND_ID: &str = "2d4e6f80-1a2b-4c3d-9e5f-60718293a4b5";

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

/// The push vectors' two requests: R1 as an agent's session asks, hinted at
/// once; R2 from a terminal in no project, hinted six hours into its day to
/// a custodian promoted since.
fn vec_requests(now: u64) -> [CredRequest; 2] {
    let asked = now + 5_000 - 6 * 3_600_000;
    [
        CredRequest {
            created_at: now + 2_000,
            expires_at: now + 2_000 + DAY,
            ..request()
        },
        CredRequest {
            request_id: SECOND_ID.into(),
            reference: "fish.audio".into(),
            why: "Den Audiotest ausführen".into(),
            session_id: None,
            project_id: None,
            repo: None,
            created_at: asked,
            expires_at: asked + DAY,
        },
    ]
    .map(|r| CredRequest::new(r).unwrap())
}

/// The `cred_*` entries of `r9-vectors-push-hint` (beside the file's other
/// fields, whose bytes never move): every value from the crate's own
/// builders, ephemerals derived from labels, ids fixed.
fn cred_push_vectors(book: &Book) -> std::collections::BTreeMap<&'static str, Value> {
    let log = log_l(&Vectors::load());
    let now = push_now();
    let [r1, r2] = vec_requests(now);
    let key_of = |r: &CredRequest| EpisodeKey::new(&log, "host-a", 1, &r.request_id);
    let mut hints = Vec::new();
    let mut details = Vec::new();
    let mut acks = Vec::new();
    let mut open = |name: &str, r: &CredRequest, created_at: u64, device: &str| {
        let label = format!("cred-{name}-{device}");
        let enc_key = book.public(&format!("{device}/enc"));
        let object = CredRequestHint::sign_open_with_ikm(
            &book.provider,
            &host(),
            &key_of(r),
            created_at,
            created_at + WINDOW,
            device,
            &enc_key,
            r,
            &push_ikm(&label),
        )
        .unwrap();
        let kid = atem_client::keys::enc_kid(&enc_key).unwrap();
        let sealed = object.sealed().unwrap();
        let info =
            CredRequestHint::seal_info(&key_of(r), created_at, created_at + WINDOW, device, &kid)
                .unwrap();
        details.push(json!({
            "request": name,
            "device_id": device,
            "enc_kid": kid,
            "ikm_label": label,
            "ikmE_hex": hex(&push_ikm(&label)),
            "info_hex": hex(&info),
            "plain_jcs": atem_client::canonical::jcs(&r.to_json()).unwrap(),
            "sealed_hash": Hash32::of_enc(&[&sealed.enc, &sealed.ct]).to_hex(),
            "enc_hex": hex(&sealed.enc),
            "ct_hex": hex(&sealed.ct),
            "signing_input_hex": hex(object.signing_input().as_bytes()),
        }));
        acks.push(
            Identity::EpisodeOpen {
                kind: EpisodeKind::CredRequest,
                key: key_of(r),
                device_id: device.into(),
            }
            .to_ack(),
        );
        hints.push(object.to_json());
    };
    open("R1", &r1, r1.created_at, "dev-mac");
    open("R1", &r1, r1.created_at, "dev-phone");
    open("R2", &r2, now + 5_000, "dev-mac");
    for (name, r, reason) in [
        ("R1", &r1, CredRequestReason::Approved),
        ("R2", &r2, CredRequestReason::Ended),
    ] {
        let object = CredRequestHint::sign_resolved(
            &book.provider,
            &host(),
            &key_of(r),
            now + 22_000,
            now + 22_000 + WINDOW,
            reason,
            now + 22_000,
        )
        .unwrap();
        details.push(json!({
            "request": name,
            "signing_input_hex": hex(object.signing_input().as_bytes()),
        }));
        acks.push(
            Identity::EpisodeResolved {
                kind: EpisodeKind::CredRequest,
                key: key_of(r),
            }
            .to_ack(),
        );
        hints.push(object.to_json());
    }
    let wire = |i: usize| SignedObject::from_strict(&strict(&hints[i])).unwrap();
    let (r1_phone, r1_resolved) = (wire(1), wire(3));
    let edit = |o: &SignedObject, f: &dyn Fn(&mut Value)| resigned(book, o, HOST, f).to_json();

    // Refused hints: re-signed bodies of R1's hints (an open keeps its sealed
    // envelope), so only the stated rule refuses each; each with the codes
    // of both verifiers at its clock.
    let mut invalid = Vec::new();
    let mut case = |name: &str,
                    hint: Value,
                    at: u64,
                    [client, relay]: [&str; 2],
                    before: &[usize],
                    reason: &str| {
        invalid.push(json!({
            "name": name, "hint": hint, "now": at, "client": client, "relay": relay,
            "book": before, "reason": reason,
        }));
    };
    for (name, hint, reason) in [
        (
            "unknown_field",
            edit(&r1_phone, &|b| b["extra"] = json!(1)),
            "an unknown field",
        ),
        (
            "ref_in_the_clear",
            edit(&r1_phone, &|b| b["ref"] = json!("FISH_AUDIO_DEMO_KEY")),
            "the name beside the identity: only the sealed part holds it",
        ),
        (
            "no_kind",
            edit(&r1_phone, &|b| {
                b.as_object_mut().unwrap().remove("kind");
            }),
            "no kind",
        ),
        (
            "another_kind",
            edit(&r1_phone, &|b| b["kind"] = json!("cred_request")),
            "kind `cred_request`: the kind is `cred_requested`",
        ),
        (
            "unknown_state",
            edit(&r1_phone, &|b| b["state"] = json!("seen")),
            "state `seen`",
        ),
        (
            "unlock_id_instead",
            edit(&r1_phone, &|b| {
                b.as_object_mut().unwrap().remove("request_id");
                b["unlock_id"] = json!(REQUEST_ID);
            }),
            "an unlock's `unlock_id` where the `request_id` belongs",
        ),
        (
            "request_id_v5",
            edit(&r1_phone, &|b| b["request_id"] = json!(V5)),
            "a request_id that isn't a UUID v4",
        ),
        (
            "request_id_upper_case",
            edit(&r1_phone, &|b| {
                b["request_id"] = json!(REQUEST_ID.to_uppercase())
            }),
            "a request_id in upper case",
        ),
        (
            "host_trust_gen_zero",
            edit(&r1_phone, &|b| b["host_trust_gen"] = json!(0)),
            "host_trust_gen 0",
        ),
        (
            "reason_on_an_open",
            edit(&r1_phone, &|b| b["reason"] = json!("approved")),
            "a resolved hint's reason on an open one",
        ),
        (
            "recipient_on_a_resolved",
            edit(&r1_resolved, &|b| {
                b["recipient"] = json!({"device_id": "dev-mac", "enc_kid": "00".repeat(8)})
            }),
            "a recipient on a resolved hint",
        ),
        (
            "an_unlocks_reason",
            edit(&r1_resolved, &|b| b["reason"] = json!("granted")),
            "an unlock's reason: a request ends approved, denied or ended",
        ),
        (
            "no_resolved_at",
            edit(&r1_resolved, &|b| {
                b.as_object_mut().unwrap().remove("resolved_at");
            }),
            "a resolved hint without resolved_at",
        ),
    ] {
        case(name, hint, now, ["malformed"; 2], &[], reason);
    }
    case(
        "signed_by_another_host",
        resigned(book, &r1_phone, "host-b/host_key", &|_| {}).to_json(),
        now,
        ["bad_signature"; 2],
        &[],
        "signed by host-b's key, not host-a's newest",
    );
    for (name, field, value, reason) in [
        (
            "another_generation",
            "host_trust_gen",
            json!(2),
            "host_trust_gen 2: not host-a's in log L",
        ),
        (
            "another_account",
            "account_id",
            json!("acct-test-2"),
            "another account",
        ),
        (
            "an_unknown_host",
            "host_id",
            json!("host-z"),
            "a host log L doesn't hold",
        ),
    ] {
        let hint = edit(&r1_phone, &|b| b[field] = value.clone());
        case(name, hint, now, ["binding"; 2], &[], reason);
    }
    let c = r1.created_at;
    for (name, expires_at, reason) in [
        ("an_empty_window", c, "expires_at = created_at"),
        (
            "a_window_over_15_minutes",
            c + WINDOW + 1,
            "expires_at 15 minutes and 1 ms after created_at",
        ),
    ] {
        let hint = edit(&r1_phone, &|b| b["expires_at"] = json!(expires_at));
        case(name, hint, now, ["invalid_times"; 2], &[], reason);
    }
    for (name, by, verdicts, reason) in [
        (
            "created_at_the_relays_bound",
            120_000,
            ["accepted", "accepted"],
            "created 120 s ahead of the clock: both take it",
        ),
        (
            "created_behind_the_relay",
            -120_001,
            ["accepted", "skew"],
            "created 120 s and 1 ms behind: the relay's skew bound, not a client's",
        ),
        (
            "created_ahead_of_the_relay",
            120_001,
            ["accepted", "skew"],
            "created 120 s and 1 ms ahead",
        ),
        (
            "created_at_the_clients_bound",
            300_000,
            ["accepted", "skew"],
            "created 300 s ahead: a client takes it",
        ),
        (
            "created_far_ahead",
            300_001,
            ["skew", "skew"],
            "created 300 s and 1 ms ahead",
        ),
    ] {
        let created = now.checked_add_signed(by).unwrap();
        let hint = edit(&r1_phone, &|b| {
            b["created_at"] = json!(created);
            b["expires_at"] = json!(created + WINDOW);
        });
        case(name, hint, now, verdicts, &[], reason);
    }
    let resolved_ahead = edit(&r1_resolved, &|b| {
        b["created_at"] = json!(now + 200_000);
        b["expires_at"] = json!(now + 200_000 + WINDOW);
    });
    case(
        "a_resolved_ahead_of_the_relay",
        resolved_ahead,
        now,
        ["accepted"; 2],
        &[],
        "a resolved hint created 200 s ahead: the relay's bound is an open's",
    );
    let expires = r1_resolved.body()["expires_at"].as_u64().unwrap();
    for (name, at, verdict, reason) in [
        ("stale", expires + 300_000, "stale", "at expires_at + 300 s"),
        (
            "stale_bound",
            expires + 299_999,
            "accepted",
            "1 ms before staleness",
        ),
    ] {
        case(name, r1_resolved.to_json(), at, [verdict; 2], &[], reason);
    }
    let with_part = |to: &SignedObject, from: Option<&SignedObject>| {
        let mut hint = to.to_json();
        for part in ["enc", "ct"] {
            match from {
                Some(from) => hint[part] = from.to_json()[part].clone(),
                None => drop(hint.as_object_mut().unwrap().remove(part)),
            }
        }
        hint
    };
    for (name, hint, reason) in [
        (
            "another_seal",
            with_part(&r1_phone, Some(&wire(0))),
            "dev-mac's sealed part under dev-phone's sealed_hash",
        ),
        (
            "open_without_its_seal",
            with_part(&r1_phone, None),
            "an open hint without its sealed part",
        ),
        (
            "resolved_with_a_seal",
            with_part(&r1_resolved, Some(&r1_phone)),
            "a resolved hint carrying a sealed part",
        ),
    ] {
        case(name, hint, now, ["bad_sealed"; 2], &[], reason);
    }
    let again = CredRequestHint::sign_open_with_ikm(
        &book.provider,
        &host(),
        &key_of(&r1),
        r1.created_at,
        r1.created_at + WINDOW,
        "dev-phone",
        &book.public("dev-phone/enc"),
        &r1,
        &push_ikm("cred-R1-dev-phone-again"),
    )
    .unwrap();
    case(
        "duplicate",
        again.to_json(),
        now,
        ["duplicate"; 2],
        &[1],
        "the identity of cred_requested[1] with other bytes (another ephemeral), offered after it: the first stays",
    );

    let sequences = json!([
        {"name": "opens_then_resolved", "hints": [0, 1, 3, 0], "verdicts": ["accepted", "accepted", "accepted", "ignored_after_resolved"]},
        {"name": "resolved_first", "hints": [3, 1], "verdicts": ["accepted", "ignored_after_resolved"]},
        {"name": "the_same_bytes_again", "hints": [2, 2], "verdicts": ["accepted", "idempotent"]},
        {"name": "another_request_is_its_own", "hints": [3, 2, 4, 2], "verdicts": ["accepted", "accepted", "accepted", "ignored_after_resolved"]},
    ]);
    let mut cross_kind = Vec::new();
    let mut cross = |name: String, from: &str, index: usize, verifier: &str| {
        cross_kind.push(json!({"name": name, "from": from, "index": index, "verifier": verifier, "code": "malformed"}));
    };
    for other in [
        "approval",
        "alert",
        "unlock",
        "task",
        "key",
        "astation_message",
    ] {
        for (state, index) in [("open", 0), ("resolved", 3)] {
            let name = format!("cred_{state}_to_the_{other}_verifier");
            cross(name, "cred_requested", index, other);
        }
    }
    for (from, index, what) in [
        ("open", 0, "approval_open"),
        ("outcome_unknown", 0, "alert"),
        ("unlock_requested", 0, "unlock_open"),
        ("unlock_requested", 5, "unlock_resolved"),
        ("task_status", 0, "task"),
        ("key_needed", 0, "key_open"),
        ("key_needed", 3, "key_resolved"),
        ("astation_message", 0, "astation_message"),
    ] {
        cross(format!("{what}_to_the_cred_verifier"), from, index, "cred");
    }
    let (open_ack, resolved_ack) = (acks[1].clone(), acks[3].clone());
    let ack_case = |name: &str, ack: &Value, f: &dyn Fn(&mut Value)| {
        let mut ack = ack.clone();
        f(&mut ack);
        json!({"name": name, "ack": ack})
    };
    let remove = |a: &mut Value, key: &str| drop(a.as_object_mut().unwrap().remove(key));
    let genesis = genesis_hash().to_hex().to_uppercase();
    let invalid_acks = json!([
        ack_case(
            "a_device_on_a_resolved",
            &resolved_ack,
            &|a| a["device_id"] = json!("dev-phone")
        ),
        ack_case("an_open_without_its_device", &open_ack, &|a| remove(
            a,
            "device_id"
        )),
        ack_case("an_unknown_field", &open_ack, &|a| a["extra"] = json!(1)),
        ack_case("no_state", &resolved_ack, &|a| remove(a, "state")),
        ack_case("a_seens_state", &open_ack, &|a| a["state"] = json!("seen")),
        ack_case("a_request_id_v5", &open_ack, &|a| a["request_id"] =
            json!(V5)),
        ack_case("a_request_id_upper_case", &open_ack, &|a| a["request_id"] =
            json!(REQUEST_ID.to_uppercase())),
        ack_case(
            "host_trust_gen_zero",
            &resolved_ack,
            &|a| a["host_trust_gen"] = json!(0)
        ),
        ack_case(
            "genesis_upper_case",
            &resolved_ack,
            &|a| a["genesis_hash"] = json!(genesis)
        ),
        ack_case("an_empty_account", &open_ack, &|a| a["account_id"] =
            json!("")),
        ack_case("an_unlock_id_instead", &open_ack, &|a| {
            remove(a, "request_id");
            a["unlock_id"] = json!(REQUEST_ID);
        }),
    ]);
    std::collections::BTreeMap::from([
        ("cred_cross_kind", Value::Array(cross_kind)),
        (
            "cred_note",
            json!(
                "Hints of kind cred_requested (designs/credentials.md \"Requests\"): built and handled as unlock_requested is, with five differences: the id is request_id, the access request's own (a UUID v4), in the body, the seal's info and the push_ack entry; the sealed plaintext is the whole request, its jcs (the reference and the reason are only there); an open hint's window is 900000 ms; a resolved hint's reason is approved, denied or ended; one goes to each custodian at the host's committed head. info = enc([\"atem-push-seal-v1\", account_id, genesis_hash, host_id, u64(host_trust_gen), \"cred_requested\", request_id, u64(created_at), u64(expires_at), device_id, enc_kid]) (11 fields). ikmE_hex = SHA-256(enc([\"atem-r9-test-ikm\", ikm_label])). cred_requested: R1's opens to dev-mac and dev-phone, R2's to dev-mac, signed six hours into the request's day, then R1's resolved hint (approved) and R2's (ended). A hint's window starts when it is signed, an open's and a resolved's (created_at = resolved_at): a request lasts 24 hours, a hint 15 minutes. cred_requested_acks are the push_ack entries, device_id on opens only (8 and 7 keys). Each cred_requested_invalid is refused (or taken: `accepted`) by a client and by the relay at its `now`, after the hints its `book` lists were offered; an open keeps R1's dev-phone envelope unless the case is about the seal. cred_requested_sequences: the relay's verdicts as the hints come. cred_cross_kind: each kind's verifier refuses the other kinds' hints (malformed). cred_requested_invalid_acks: ack entries of the kind that don't read."
            ),
        ),
        ("cred_requested", Value::Array(hints)),
        ("cred_requested_acks", Value::Array(acks)),
        ("cred_requested_details", Value::Array(details)),
        ("cred_requested_invalid", Value::Array(invalid)),
        ("cred_requested_invalid_acks", invalid_acks),
        ("cred_requested_sequences", sequences),
    ])
}

/// Adds the `cred_*` entries to `r9-vectors-push-hint`: text insertion
/// before `invalid` (the fields are in byte order), so every other byte
/// stays. A file that already has them is rewritten from the old fields.
#[test]
#[ignore = "writes the cred_requested push hint vectors"]
fn write_cred_push_vectors() {
    let path = fixtures_dir().join("r9-vectors-push-hint.json");
    let mut text = std::fs::read_to_string(&path).unwrap();
    let anchor = "\n  \"invalid\": ";
    if let Some(start) = text.find("\n  \"cred_") {
        let end = text.find(anchor).unwrap();
        text.replace_range(start..end, "");
    }
    let fields = cred_push_vectors(&Book::load());
    let pretty = serde_json::to_string_pretty(&serde_json::Map::from_iter(
        fields.iter().map(|(k, v)| ((*k).to_owned(), v.clone())),
    ))
    .unwrap();
    let lines: Vec<&str> = pretty.lines().collect();
    let mut block = lines[1..lines.len() - 1].join("\n");
    block.push_str(",\n");
    let at = text.find(anchor).unwrap() + 1;
    text.insert_str(at, &block);
    let parsed: Value = serde_json::from_str(&text).unwrap();
    for (key, value) in &fields {
        assert_eq!(parsed[key], *value, "{key}");
    }
    std::fs::write(path, text).unwrap();
}

/// `r9-vectors-push-hint`'s cred entries: exactly what the core builds;
/// every hint verified by a client and by the relay, opened by its
/// custodian only, its ack entry; each refused case's codes from the core's
/// verifier and book; the relay ledger's verdicts over the sequences; each
/// kind's verifier refusing the others.
#[test]
fn the_push_hint_files_cred_vectors() {
    let file = load("r9-vectors-push-hint");
    let book = Book::load();
    let log = log_l(&Vectors::load());
    let now = push_now();
    for (key, value) in cred_push_vectors(&book) {
        assert_eq!(
            file[key], value,
            "{key}: the file holds what the core builds"
        );
    }
    let list = |key: &str| file[key].as_array().unwrap();
    let object = |w: &Value| SignedObject::from_strict(&strict(w)).unwrap();
    let hints: Vec<SignedObject> = list("cred_requested").iter().map(object).collect();
    let (details, acks) = (list("cred_requested_details"), list("cred_requested_acks"));
    assert_eq!((hints.len(), details.len(), acks.len()), (5, 5, 5));
    let both = [Verifier::Client, Verifier::Relay];
    for ((o, d), ack) in hints.iter().zip(details).zip(acks) {
        for verifier in both {
            let hint = verify(o, &log, now, verifier);
            hint.check_sealed().unwrap();
            assert_eq!(&hint.identity().to_ack(), ack);
            let CredRequestHintState::Open { device_id, .. } = hint.state() else {
                continue;
            };
            let open = |device: &str| {
                let enc = KeyId::new(format!("{device}/enc"));
                hint.open(&book.provider, &enc, device)
            };
            let request = open(device_id).unwrap();
            assert_eq!(
                d["plain_jcs"].as_str().unwrap(),
                atem_client::canonical::jcs(&request.to_json()).unwrap()
            );
            assert!(open(["dev-mac", "dev-phone"][usize::from(device_id == "dev-mac")]).is_err());
        }
        assert_eq!(Identity::from_ack(ack).unwrap().to_ack(), *ack);
    }
    let verdict = |o: &SignedObject, now: u64, verifier: Verifier, before: &Value| {
        let mut b = HintBook::new();
        for i in before.as_array().unwrap() {
            let o = &hints[i.as_u64().unwrap() as usize];
            b.cred_requests
                .offer(verify(o, &log, now, verifier))
                .unwrap();
        }
        CredRequestHint::verify(o, &log, now, verifier)
            .and_then(|hint| b.cred_requests.offer(hint))
            .map_or_else(|r| r.code().to_owned(), |_| "accepted".to_owned())
    };
    for c in list("cred_requested_invalid") {
        let (o, at) = (object(&c["hint"]), c["now"].as_u64().unwrap());
        let got = both.map(|verifier| verdict(&o, at, verifier, &c["book"]));
        assert_eq!(
            json!(got),
            json!([c["client"], c["relay"]]),
            "{}",
            c["name"]
        );
    }
    for s in list("cred_requested_sequences") {
        let mut ledger = RelayLedger::new();
        let took = s["hints"].as_array().unwrap().iter().map(|i| {
            let o = &hints[i.as_u64().unwrap() as usize];
            json!(ledger.receive_hint(o, &log, now).0.code())
        });
        assert_eq!(Value::Array(took.collect()), s["verdicts"], "{}", s["name"]);
    }
    for c in list("cred_cross_kind") {
        let source = &file[c["from"].as_str().unwrap()];
        let o = object(&source[c["index"].as_u64().unwrap() as usize]);
        for v in both {
            let refused = match c["verifier"].as_str().unwrap() {
                "approval" => push::Hint::verify(&o, &log, now, v).err(),
                "alert" => push::AlertHint::verify(&o, &log, now, v).err(),
                "unlock" => UnlockHint::verify(&o, &log, now, v).err(),
                "task" => push::TaskHint::verify(&o, &log, now, v).err(),
                "key" => KeyHint::verify(&o, &log, now, v).err(),
                "astation_message" => push::AstationMessageHint::verify(&o, &log, now, v).err(),
                "cred" => CredRequestHint::verify(&o, &log, now, v).err(),
                other => panic!("{other}"),
            };
            let code = refused.map(|r| r.code());
            assert_eq!(code, c["code"].as_str(), "{}", c["name"]);
        }
    }
    for c in list("cred_requested_invalid_acks") {
        assert!(Identity::from_ack(&c["ack"]).is_err(), "{}", c["name"]);
    }
}
