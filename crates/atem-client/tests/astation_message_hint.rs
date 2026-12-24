//! The `astation_message` push hint (designs/messages-and-tasks.md §4.3;
//! session-v1 R9.9): built and carried as a `task_status` hint is, with its
//! own kind in the body, the seal's `info` and the ack; its recipients (the
//! native members holding `manage`), its verifier, the book, the outbox and
//! the relay's ledger, through the public API; and `r9-vectors-push-hint`'s
//! `astation_message` entries, rebuilt byte for byte and judged by the
//! core's verifiers.
mod support;

use std::collections::BTreeMap;

use atem_client::canonical::jcs;
use atem_client::encoding::{Hash32, hex};
use atem_client::hpke;
use atem_client::keys::enc_kid;
use atem_client::membership::Membership;
use atem_client::push::{
    self, ASTATION_MESSAGE_KIND, Accepted, AlertHint, AstationMessageHint, AstationMessagePlain,
    DeviceClass, Hint, HintBook, Identity, KeyHint, MAX_ASTATION_TEXT_BYTES, Outbox, RecipientInfo,
    Refusal as PushRefusal, RelayLedger, TaskHint, TaskHintKey, TaskPlain, UnlockHint, Verdict,
    Verifier,
};
use atem_client::session::host_work::WorkState;
use atem_client::{KeyId, SignedObject};
use serde_json::{Value, json};
use support::*;

/// The message of hints 0 and 1 (one to each manager), from a session.
const HINT_ID: &str = "3b9c1d2e-5f60-4a7b-8c9d-0e1f2a3b4c5d";
const MESSAGE_ID: &str = "c4d5e6f7-a8b9-4c0d-9e1f-2a3b4c5d6e7f";
const SESSION: &str = "ses-aaaaaaaaaaaa";
/// Another message (hint 2: from the owner's terminal, its text at the
/// bound).
const OTHER_HINT: &str = "6e7f8a9b-0c1d-4e2f-a3b4-c5d6e7f8a9b0";
const OTHER_MESSAGE: &str = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d";
const HOST: &str = "host-a/host_key";
const WINDOW: u64 = 900_000;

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

/// The verifier's clock of `r9-vectors-push-hint`.
fn now() -> u64 {
    load("r9-vectors-push-hint")["verifier_now"]
        .as_u64()
        .unwrap()
}

/// `ikmE = SHA-256(enc(["atem-r9-test-ikm", label]))`, as the file's other
/// hints derive theirs.
fn ikm(label: &str) -> [u8; 32] {
    Hash32::of_enc(&[b"atem-r9-test-ikm", label.as_bytes()]).0
}

fn key(log: &Membership, hint_id: &str) -> TaskHintKey {
    TaskHintKey::new(log, "host-a", 1, hint_id)
}

fn plain(message_id: &str, from_session: Option<&str>, text: &str) -> AstationMessagePlain {
    AstationMessagePlain {
        message_id: message_id.into(),
        from_session: from_session.map(str::to_owned),
        text: text.into(),
    }
}

fn facts(p: &AstationMessagePlain) -> Value {
    let mut facts = json!({"message_id": p.message_id, "text": p.text});
    if let Some(session) = &p.from_session {
        facts["from_session"] = json!(session);
    }
    facts
}

/// A text at the bound: 256 bytes, a two-byte character up to it.
fn text_at_the_bound() -> String {
    let mut t = String::from("The migration is ready to run; ");
    while t.len() + 'é'.len_utf8() <= MAX_ASTATION_TEXT_BYTES {
        t.push('é');
    }
    while t.len() < MAX_ASTATION_TEXT_BYTES {
        t.push('.');
    }
    t
}

/// One hint of the vectors: its message, its device, its time and its
/// facts.
struct VecHint {
    hint_id: &'static str,
    device: &'static str,
    created_at: u64,
    plain: AstationMessagePlain,
    label: &'static str,
}

fn vec_hints(now: u64) -> [VecHint; 4] {
    let asked = plain(
        MESSAGE_ID,
        Some(SESSION),
        "Three tests fail in crates/atem-client; shall I fix them before the release?",
    );
    [
        VecHint {
            hint_id: HINT_ID,
            device: "dev-mac",
            created_at: now - 1_000,
            plain: asked.clone(),
            label: "astation-M-mac",
        },
        VecHint {
            hint_id: HINT_ID,
            device: "dev-phone",
            created_at: now - 1_000,
            plain: asked.clone(),
            label: "astation-M-phone",
        },
        VecHint {
            hint_id: OTHER_HINT,
            device: "dev-phone",
            created_at: now,
            plain: plain(OTHER_MESSAGE, None, &text_at_the_bound()),
            label: "astation-O-phone",
        },
        // The first hint's `hint_id` and device with another `created_at`:
        // well formed alone, a duplicate where the first is held.
        VecHint {
            hint_id: HINT_ID,
            device: "dev-mac",
            created_at: now - 500,
            plain: asked,
            label: "astation-M-mac-later",
        },
    ]
}

fn build(book: &Book, log: &Membership, h: &VecHint) -> SignedObject {
    push::astation_message_hint_with_ikm(
        &book.provider,
        &host(),
        &key(log, h.hint_id),
        h.created_at,
        h.created_at + WINDOW,
        h.device,
        &book.public(&format!("{}/enc", h.device)),
        &h.plain,
        &ikm(h.label),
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

fn verify(
    object: &SignedObject,
    log: &Membership,
    at: u64,
    verifier: Verifier,
) -> AstationMessageHint {
    AstationMessageHint::verify(object, log, at, verifier)
        .unwrap_or_else(|r| panic!("{}: {r:?}", object.body()))
}

fn wire(value: &Value) -> SignedObject {
    SignedObject::from_strict(&strict(value)).unwrap()
}

/// A task hint under the same `hint_id`, time and device.
fn task_twin(book: &Book, log: &Membership, h: &VecHint) -> SignedObject {
    push::task_hint_with_ikm(
        &book.provider,
        &host(),
        &key(log, h.hint_id),
        h.created_at,
        h.created_at + WINDOW,
        h.device,
        &book.public(&format!("{}/enc", h.device)),
        &TaskPlain {
            task_id: h.plain.message_id.clone(),
            state: WorkState::Queued,
            detail: String::new(),
        },
        &ikm(h.label),
    )
    .unwrap()
}

// ------------------------------------------------------------- the hint

/// The body is a task hint's with this kind: it names the message's
/// `hint_id`, never the message, whose id, sender and text are only in the
/// sealed part, which its recipient alone opens.
#[test]
fn an_astation_message_hint_seals_the_message_to_a_manager() {
    let v = Vectors::load();
    let book = Book::load();
    let log = log_l(&v);
    let now = now();
    let hints = vec_hints(now);
    let object = build(&book, &log, &hints[0]);
    let body = object.body();
    assert_eq!(ASTATION_MESSAGE_KIND, "astation_message");
    assert_eq!(body["kind"], ASTATION_MESSAGE_KIND);
    assert_eq!(body["hint_id"], HINT_ID);
    for clear in ["message_id", "from_session", "text", "task_id", "state"] {
        assert!(body.get(clear).is_none(), "{clear} in the clear");
    }
    // The same body as a task hint's but for the kind and the seal.
    let twin = task_twin(&book, &log, &hints[0]);
    let mut as_task = body.clone();
    as_task["kind"] = twin.body()["kind"].clone();
    as_task["sealed_hash"] = twin.body()["sealed_hash"].clone();
    assert_eq!(&as_task, twin.body());
    assert_eq!(
        body["expires_at"].as_u64().unwrap() - hints[0].created_at,
        WINDOW
    );
    for verifier in [Verifier::Client, Verifier::Relay] {
        let hint = verify(&object, &log, now, verifier);
        assert_eq!(hint.device_id(), "dev-mac");
        assert_eq!(hint.key(), &key(&log, HINT_ID));
        assert_eq!(hint.created_at(), hints[0].created_at);
        assert_eq!(hint.expires_at(), hints[0].created_at + WINDOW);
        assert_eq!(hint.check_sealed(), Ok(()));
    }
    let hint = verify(&object, &log, now, Verifier::Client);
    let opened = hint
        .open(&book.provider, &KeyId::new("dev-mac/enc"), "dev-mac")
        .unwrap();
    assert_eq!(opened, hints[0].plain);
    // Another device, or another key claiming the device: refused before
    // anything is opened.
    assert!(
        hint.open(&book.provider, &KeyId::new("dev-phone/enc"), "dev-phone")
            .is_err()
    );
    assert!(
        hint.open(&book.provider, &KeyId::new("dev-phone/enc"), "dev-mac")
            .is_err()
    );
    // The kind is in the seal's `info`: a task hint's info opens nothing of
    // it, and its own info nothing of a task hint.
    let kid = enc_kid(&book.public("dev-mac/enc")).unwrap();
    let k = key(&log, HINT_ID);
    let (created, expires) = (hints[0].created_at, hints[0].created_at + WINDOW);
    let ours = push::astation_message_seal_info(&k, created, expires, "dev-mac", &kid).unwrap();
    let tasks = push::task_seal_info(&k, created, expires, "dev-mac", &kid).unwrap();
    assert_ne!(ours, tasks);
    let sealed = object.sealed().unwrap();
    let open_with = |info: &[u8]| {
        let secret = unhex32(book.keys["dev-mac"]["enc"]["secret_hex"].as_str().unwrap());
        hpke::open_with_secret(&secret, &sealed.enc, &sealed.ct, info, b"")
    };
    assert!(open_with(&ours).is_ok());
    assert!(open_with(&tasks).is_err());
}

/// The recipients: every native member in effect holding `manage` at the
/// head, whatever its `auth_key`; never one holding only `control`, a
/// removed one or a service.
#[test]
fn the_recipients_hold_manage() {
    let v = Vectors::load();
    let book = Book::load();
    let ids = |log: &Membership| -> Vec<String> {
        push::astation_message_recipients(log)
            .into_iter()
            .map(|(id, _)| id)
            .collect()
    };
    // Log L: dev-mac and dev-phone manage; dev-ipad was removed; svc-discord
    // is a service.
    let log = log_l(&v);
    assert_eq!(ids(&log), ["dev-mac", "dev-phone"]);
    for (device, enc_key) in push::astation_message_recipients(&log) {
        assert_eq!(enc_key, book.public(&format!("{device}/enc")));
    }
    // The keys chain: dev-desk, an Ed25519 manager, joins at 7; dev-phone
    // keeps `control` and loses `manage` at 9.
    let chain = support::keys::KeysChain::build();
    assert_eq!(ids(chain.at(8)), ["dev-desk", "dev-mac", "dev-phone"]);
    assert_eq!(ids(chain.at(9)), ["dev-desk", "dev-mac"]);
    assert!(
        push::recipients(chain.at(9))
            .iter()
            .any(|(id, _)| id == "dev-phone"),
        "still a recipient of what `control` reads"
    );
}

/// The sealed plaintext: a UUID v4 message, the sending session's id when a
/// session sent it, and a text under the hint detail's rules (at most 256
/// bytes, no control or format character, empty allowed), which the host
/// cuts the message's text to.
#[test]
fn the_sealed_plaintext() {
    let v = Vectors::load();
    let book = Book::load();
    let log = log_l(&v);
    let now = now();
    let sign_at = |hint_id: &str, created_at: u64, expires_at: u64, p: &AstationMessagePlain| {
        push::astation_message_hint(
            &book.provider,
            &host(),
            &key(&log, hint_id),
            created_at,
            expires_at,
            "dev-phone",
            &book.public("dev-phone/enc"),
            p,
        )
    };
    let sign = |p: &AstationMessagePlain| sign_at(HINT_ID, now, now + WINDOW, p);
    assert_eq!(MAX_ASTATION_TEXT_BYTES, 256);
    for p in [
        plain(MESSAGE_ID, Some(SESSION), "Done."),
        plain(MESSAGE_ID, None, "Done."),
        plain(MESSAGE_ID, Some(SESSION), ""),
        plain(MESSAGE_ID, None, &text_at_the_bound()),
    ] {
        let object = sign(&p).unwrap_or_else(|e| panic!("{p:?}: {e:?}"));
        let opened = verify(&object, &log, now, Verifier::Client)
            .open(&book.provider, &KeyId::new("dev-phone/enc"), "dev-phone")
            .unwrap();
        assert_eq!(opened, p);
    }
    let refused = [
        plain(&MESSAGE_ID.to_uppercase(), None, ""),
        plain("6ba7b810-9dad-51d1-80b4-00c04fd430c8", None, ""),
        plain(MESSAGE_ID, Some("claude"), ""),
        plain(MESSAGE_ID, Some(""), ""),
        plain(MESSAGE_ID, None, &"x".repeat(257)),
        plain(MESSAGE_ID, None, "a\u{7}bell"),
        plain(MESSAGE_ID, None, "zero\u{200b}width"),
        plain(MESSAGE_ID, None, "two\nlines"),
    ];
    for p in &refused {
        assert!(sign(p).is_err(), "{p:?}");
    }
    // The host's cut of a message's text is the hint detail's.
    let long = format!("Line one\nline two\t{}", "é".repeat(200));
    let cut = push::task_hint_detail(&long);
    assert!(cut.len() <= MAX_ASTATION_TEXT_BYTES && cut.starts_with("Line one line two é"));
    assert!(sign(&plain(MESSAGE_ID, None, &cut)).is_ok());
    // A window the verifiers would refuse is never signed; nor a hint_id
    // that isn't a UUID v4.
    let p = plain(MESSAGE_ID, None, "Done.");
    assert!(sign_at(HINT_ID, now, now, &p).is_err());
    assert!(sign_at(HINT_ID, now, now + WINDOW + 1, &p).is_err());
    assert!(sign_at(HINT_ID, now, now + WINDOW, &p).is_ok());
    assert!(sign_at(HINT_ID.trim_end_matches('d'), now, now + WINDOW, &p).is_err());
}

/// The identity: the message's `hint_id`, the hint's `created_at` and its
/// device; the ack entry names exactly those with `kind`, as a task hint's
/// does, and the kind keeps the two apart.
#[test]
fn the_ack_entries() {
    let v = Vectors::load();
    let book = Book::load();
    let log = log_l(&v);
    let now = now();
    let hints = vec_hints(now);
    let mac = verify(&build(&book, &log, &hints[0]), &log, now, Verifier::Client);
    let phone = verify(&build(&book, &log, &hints[1]), &log, now, Verifier::Client);
    assert_ne!(mac.identity(), phone.identity(), "one per recipient");
    let ack = mac.identity().to_ack();
    let o = ack.as_object().unwrap();
    assert_eq!(
        o.keys().map(String::as_str).collect::<Vec<_>>(),
        [
            "account_id",
            "created_at",
            "device_id",
            "genesis_hash",
            "hint_id",
            "host_id",
            "host_trust_gen",
            "kind"
        ]
    );
    assert_eq!(ack["kind"], ASTATION_MESSAGE_KIND);
    assert_eq!(ack["created_at"], hints[0].created_at);
    assert_eq!(Identity::from_ack(&ack).unwrap(), mac.identity());
    let message = push::push_ack(&[mac.identity(), phone.identity()]);
    assert_eq!(
        push::parse_push_ack(&message),
        [mac.identity(), phone.identity()]
    );
    // A task hint's ack with the same fields names another identity.
    let twin = TaskHint::verify(
        &task_twin(&book, &log, &hints[0]),
        &log,
        now,
        Verifier::Client,
    )
    .unwrap();
    assert_ne!(twin.identity(), mac.identity());
    let mut as_task = ack.clone();
    as_task["kind"] = json!("task_status");
    assert_eq!(Identity::from_ack(&as_task).unwrap(), twin.identity());
    for (name, edit) in invalid_acks(&ack) {
        assert!(Identity::from_ack(&edit).is_err(), "{name}: {edit}");
    }
}

fn invalid_acks(ack: &Value) -> Vec<(&'static str, Value)> {
    let with = |f: &dyn Fn(&mut serde_json::Map<String, Value>)| {
        let mut a = ack.as_object().unwrap().clone();
        f(&mut a);
        Value::Object(a)
    };
    vec![
        (
            "unknown_field",
            with(&|a| {
                a.insert("extra".into(), json!(1));
            }),
        ),
        (
            "no_created_at",
            with(&|a| {
                a.remove("created_at");
            }),
        ),
        (
            "no_device_id",
            with(&|a| {
                a.remove("device_id");
            }),
        ),
        (
            "a_state",
            with(&|a| {
                a.remove("device_id");
                a.insert("state".into(), json!("open"));
            }),
        ),
        (
            "created_at_a_string",
            with(&|a| {
                let t = a["created_at"].to_string();
                a.insert("created_at".into(), json!(t));
            }),
        ),
        (
            "hint_id_v5",
            with(&|a| {
                a.insert(
                    "hint_id".into(),
                    json!("6ba7b810-9dad-51d1-80b4-00c04fd430c8"),
                );
            }),
        ),
        (
            "message_id_instead",
            with(&|a| {
                a.remove("hint_id");
                a.insert("message_id".into(), json!(HINT_ID));
            }),
        ),
        (
            "host_trust_gen_zero",
            with(&|a| {
                a.insert("host_trust_gen".into(), json!(0));
            }),
        ),
        (
            "empty_account",
            with(&|a| {
                a.insert("account_id".into(), json!(""));
            }),
        ),
    ]
}

// ------------------------------------------------------------- the book

/// The book: identical bytes idempotent, any other hint for a `hint_id` and
/// device a duplicate, one with another `created_at` included (the first
/// stays), a missing or swapped sealed part refused; each recipient's hint
/// and each message apart, and apart from a task hint under the same
/// `hint_id`.
#[test]
fn the_book() {
    let v = Vectors::load();
    let book = Book::load();
    let log = log_l(&v);
    let now = now();
    let hints = vec_hints(now);
    let h = |i: usize| verify(&build(&book, &log, &hints[i]), &log, now, Verifier::Client);
    let mut b = HintBook::new();
    assert_eq!(b.offer_astation_message(h(0)), Ok(Accepted::Accepted));
    assert_eq!(b.offer_astation_message(h(0)), Ok(Accepted::Idempotent));
    assert_eq!(b.offer_astation_message(h(1)), Ok(Accepted::Accepted));
    assert_eq!(b.offer_astation_message(h(2)), Ok(Accepted::Accepted));
    assert_eq!(
        b.stored_astation_message(h(1).object()),
        Some(&h(1)),
        "kept by its bytes"
    );
    let twin = task_twin(&book, &log, &hints[0]);
    assert_eq!(b.stored_astation_message(&twin), None);
    assert_eq!(
        b.offer_task(TaskHint::verify(&twin, &log, now, Verifier::Client).unwrap()),
        Ok(Accepted::Accepted),
        "a task hint is another kind's"
    );
    // The same identity with other bytes (another ephemeral).
    let again = push::astation_message_hint_with_ikm(
        &book.provider,
        &host(),
        &key(&log, HINT_ID),
        hints[0].created_at,
        hints[0].created_at + WINDOW,
        "dev-mac",
        &book.public("dev-mac/enc"),
        &hints[0].plain,
        &ikm("astation-M-mac-again"),
    )
    .unwrap();
    assert_eq!(
        b.offer_astation_message(verify(&again, &log, now, Verifier::Client)),
        Err(PushRefusal::Duplicate)
    );
    assert_eq!(b.stored_astation_message(&again), None, "the first stays");
    // The same `hint_id` and device with another `created_at`: a duplicate,
    // not a new hint, whichever of the two came first.
    assert_ne!(h(3).identity(), h(0).identity());
    assert_eq!(b.offer_astation_message(h(3)), Err(PushRefusal::Duplicate));
    assert_eq!(b.stored_astation_message(h(3).object()), None);
    let mut later_first = HintBook::new();
    assert_eq!(
        later_first.offer_astation_message(h(3)),
        Ok(Accepted::Accepted)
    );
    assert_eq!(
        later_first.offer_astation_message(h(0)),
        Err(PushRefusal::Duplicate)
    );
    assert_eq!(
        later_first.offer_astation_message(h(1)),
        Ok(Accepted::Accepted),
        "the other recipient's is its own"
    );
    // A sealed part that isn't the one sealed_hash names.
    let mut swapped = build(&book, &log, &hints[0]).to_json();
    swapped["ct"] = build(&book, &log, &hints[1]).to_json()["ct"].clone();
    let swapped = verify(&wire(&swapped), &log, now, Verifier::Client);
    assert_eq!(
        HintBook::new().offer_astation_message(swapped),
        Err(PushRefusal::BadSealed)
    );
    // Pruned once `expires_at + 300 s` passed.
    b.prune(hints[0].created_at + WINDOW + 299_999);
    assert!(b.stored_astation_message(h(0).object()).is_some());
    b.prune(hints[0].created_at + WINDOW + 300_000);
    assert!(b.stored_astation_message(h(0).object()).is_none());
    assert!(b.stored_astation_message(h(2).object()).is_some());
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

/// The relay's reference ledger: each hint acknowledged by its identity and
/// scheduled from its signed `created_at` as a task hint is, collapsing on
/// the `hint_id`; nothing replaces a hint; a task hint under the same
/// `hint_id` keeps its own schedule.
#[test]
fn the_relay_ledger() {
    let v = Vectors::load();
    let book = Book::load();
    let log = log_l(&v);
    let now = now();
    let hints = vec_hints(now);
    let device = |d: &str| if d == "dev-mac" { desktop() } else { mobile() };
    let t0 = hints[0].created_at;
    let (mac, phone) = (build(&book, &log, &hints[0]), build(&book, &log, &hints[1]));
    let mut ledger = RelayLedger::new();
    let (verdict, identity) = ledger.receive_hint(&mac, &log, t0);
    assert_eq!(verdict, Verdict::Accepted);
    assert_eq!(
        identity,
        Some(Identity::AstationMessage {
            key: key(&log, HINT_ID),
            created_at: t0,
            device_id: "dev-mac".into()
        })
    );
    assert_eq!(ledger.receive_hint(&phone, &log, t0).0, Verdict::Accepted);
    assert_eq!(
        ledger.receive_hint(&mac, &log, t0 + 500_000).0,
        Verdict::Idempotent,
        "a resend of the same bytes, whenever it comes"
    );
    // A desktop at once, a phone after 60 s, each once, under the hint_id.
    let sent = |pushes: Vec<push::Push>| -> Vec<(String, &'static str, String)> {
        pushes
            .into_iter()
            .map(|p| (p.device_id, p.kind, p.collapse_id))
            .collect()
    };
    assert_eq!(
        sent(ledger.due(t0, &device)),
        [("dev-mac".to_owned(), "desktop_os", HINT_ID.to_owned())]
    );
    assert_eq!(ledger.next_wake(t0, &device), Some(t0 + 60_000));
    assert!(ledger.due(t0 + 59_999, &device).is_empty());
    assert_eq!(
        sent(ledger.due(t0 + 60_000, &device)),
        [("dev-phone".to_owned(), "mobile", HINT_ID.to_owned())]
    );
    assert!(ledger.due(t0 + 61_000, &device).is_empty(), "each once");
    assert_eq!(ledger.next_wake(t0 + 61_000, &device), None);
    // A task hint under the same hint_id and device: its own schedule.
    let twin = task_twin(&book, &log, &hints[1]);
    assert_eq!(
        ledger.receive_hint(&twin, &log, t0 + 61_000).0,
        Verdict::Accepted
    );
    assert_eq!(
        sent(ledger.due(t0 + 61_000, &device)),
        [("dev-phone".to_owned(), "mobile", HINT_ID.to_owned())]
    );
    // Another hint under an identity already held: refused, acknowledged.
    let again = push::astation_message_hint_with_ikm(
        &book.provider,
        &host(),
        &key(&log, HINT_ID),
        t0,
        t0 + WINDOW,
        "dev-mac",
        &book.public("dev-mac/enc"),
        &hints[0].plain,
        &ikm("astation-M-mac-again"),
    )
    .unwrap();
    let (verdict, identity) = ledger.receive_hint(&again, &log, t0 + 1_000);
    assert_eq!(verdict, Verdict::Refused(PushRefusal::Duplicate));
    assert!(identity.is_some());
    // And one for the same `hint_id` and device with another `created_at`:
    // refused, acknowledged by its own identity.
    let later = build(&book, &log, &hints[3]);
    let (verdict, identity) = ledger.receive_hint(&later, &log, t0 + 1_000);
    assert_eq!(verdict, Verdict::Refused(PushRefusal::Duplicate));
    assert_eq!(
        identity,
        Some(Identity::AstationMessage {
            key: key(&log, HINT_ID),
            created_at: hints[3].created_at,
            device_id: "dev-mac".into()
        })
    );
    // The relay's skew bound at first receipt, its identity acknowledged.
    let (verdict, identity) = RelayLedger::new().receive_hint(&mac, &log, t0 + 120_001);
    assert_eq!(verdict, Verdict::Refused(PushRefusal::Skew));
    assert!(identity.is_some());
    // Nothing is due past the guard (`expires_at − 15 s`).
    let mut ledger = RelayLedger::new();
    assert_eq!(ledger.receive_hint(&mac, &log, t0).0, Verdict::Accepted);
    assert!(ledger.due(t0 + WINDOW - 15_000, &device).is_empty());
}

/// The host's outbox: each hint resent (the same bytes) every 10 s and at
/// each reconnect until acknowledged, nothing after `expires_at + 300 s`.
#[test]
fn the_outbox() {
    let v = Vectors::load();
    let book = Book::load();
    let log = log_l(&v);
    let now = now();
    let hints = vec_hints(now);
    let t0 = hints[0].created_at;
    let mac = verify(&build(&book, &log, &hints[0]), &log, t0, Verifier::Client);
    let phone = verify(&build(&book, &log, &hints[1]), &log, t0, Verifier::Client);
    let mut outbox = Outbox::new();
    let message = outbox.send_astation_message_hints(&[mac.clone(), phone.clone()], t0);
    assert_eq!(message["op"], "push_hint");
    assert_eq!(
        message["hints"],
        json!([mac.object().to_json(), phone.object().to_json()]),
        "one message for the message's recipients"
    );
    assert!(outbox.tick(t0 + 9_999).is_empty());
    assert_eq!(outbox.tick(t0 + 10_000)[0]["hints"], message["hints"]);
    outbox.on_ack(&[mac.identity()]);
    assert_eq!(outbox.len(), 1);
    assert_eq!(
        outbox.reconnect(t0 + 15_000)[0]["hints"],
        json!([phone.object().to_json()])
    );
    outbox.on_ack(&[phone.identity()]);
    assert!(outbox.is_empty());
    outbox.send_astation_message_hints(std::slice::from_ref(&mac), t0);
    assert!(outbox.tick(mac.expires_at() + 300_000).is_empty());
    assert!(outbox.is_empty());
}

/// The code of `object` at the verifier named `verifier`.
fn code_at(
    verifier: &str,
    object: &SignedObject,
    log: &Membership,
    now: u64,
) -> Option<&'static str> {
    let client = Verifier::Client;
    match verifier {
        "approval" => Hint::verify(object, log, now, client).err(),
        "alert" => AlertHint::verify(object, log, now, client).err(),
        "unlock" => UnlockHint::verify(object, log, now, client).err(),
        "task" => TaskHint::verify(object, log, now, client).err(),
        "key" => KeyHint::verify(object, log, now, client).err(),
        "astation_message" => AstationMessageHint::verify(object, log, now, client).err(),
        other => panic!("{other}"),
    }
    .map(|r| r.code())
}

/// Each kind's verifier refuses the others' hints (`malformed`).
#[test]
fn each_kind_refuses_the_others() {
    let file = load("r9-vectors-push-hint");
    let v = Vectors::load();
    let book = Book::load();
    let log = log_l(&v);
    let now = now();
    let ours = build(&book, &log, &vec_hints(now)[0]);
    for verifier in ["approval", "alert", "unlock", "task", "key"] {
        assert_eq!(
            code_at(verifier, &ours, &log, now),
            Some("malformed"),
            "{verifier}"
        );
    }
    for other in [
        &file["open"][0],
        &file["resolved"],
        &file["outcome_unknown"][0],
        &file["unlock_requested"][0],
        &file["task_status"][0],
        &file["key_needed"][0],
    ] {
        assert_eq!(
            code_at("astation_message", &wire(other), &log, now),
            Some("malformed"),
            "{other}"
        );
    }
}

// ------------------- r9-vectors-push-hint's astation_message part

/// One `astation_message_invalid` case's verdict at `now` with `verifier`,
/// after the hints `book` names were offered: a refusal's code, or what the
/// book does with it.
fn verdict_of(
    object: &SignedObject,
    log: &Membership,
    now: u64,
    verifier: Verifier,
    book: &[SignedObject],
) -> String {
    let mut b = HintBook::new();
    for o in book {
        b.offer_astation_message(AstationMessageHint::verify(o, log, now, verifier).unwrap())
            .unwrap();
    }
    match AstationMessageHint::verify(object, log, now, verifier) {
        Err(r) => r.code().to_owned(),
        Ok(hint) => match b.offer_astation_message(hint) {
            Err(r) => r.code().to_owned(),
            Ok(Accepted::Accepted) => "accepted".to_owned(),
            Ok(Accepted::Idempotent) => "idempotent".to_owned(),
            Ok(Accepted::IgnoredAfterResolved) => "ignored_after_resolved".to_owned(),
        },
    }
}

const NOTE: &str = "Hints of kind astation_message (designs/messages-and-tasks.md §4.3): an agent's message to the people in Astation, one hint to each native member holding `manage` at the host's committed head. Built and carried as a task_status hint is: the body's type is atem-push-hint and its label atem-push-hint-v1, the same twelve fields with kind astation_message and one fresh `hint_id` for the message, the same in every recipient's hint (a UUID v4 the host draws, never the message's id). The message's id, the sending session's id (absent when no session sent it) and the start of its text (at most 256 bytes under the task hint detail's rules: no control or format character, empty allowed) are only in the sealed part, jcs of {from_session?, message_id, text}. info = enc([\"atem-push-seal-v1\", account_id, genesis_hash, host_id, u64(host_trust_gen), \"astation_message\", hint_id, u64(created_at), u64(expires_at), device_id, enc_kid]) (11 fields: a task hint's with this kind). ikmE_hex = SHA-256(enc([\"atem-r9-test-ikm\", ikm_label])). Entries 0 and 1 are one message's hints to the managers dev-mac and dev-phone, under the message's one hint_id; entry 2 is another message's, sent from the owner's terminal (no from_session), its text at the bound; entry 3 is entry 0's hint_id and device with another created_at, well formed alone. The window is exactly 900000 ms. The identity is (account_id, genesis_hash, host_id, host_trust_gen, hint_id, created_at, device_id): astation_message_acks are the push_ack entries, exactly those with kind (8 fields, as a task hint's). No hint follows a message's first, so nothing dominates one, and a book holds one hint per (hint_id, device_id): the same bytes again are idempotent, any other hint for that pair a duplicate, one with another created_at included (the first stays). Notifications collapse on the hint_id. Each astation_message_invalid is refused (or taken: accepted) by a client and by the relay at its `now`, after the hints its `book` lists were offered; each carries astation_message[0]'s sealed envelope unless the case is about the seal. Each astation_message_invalid_facts is well signed and well sealed (both verifiers take it) but its sealed facts are refused at open (malformed). astation_message_sequences: the relay's verdicts as the hints come (a refusal by its code). astation_message_cross_kind: each kind's verifier refuses the other kinds' hints (malformed). astation_message_invalid_acks: ack entries of the kind that don't read.";

/// The `astation_message` entries of `r9-vectors-push-hint` (kept apart
/// from the file's other fields, whose bytes never move): every value from
/// the crate's own builders, ephemerals derived from labels, ids fixed.
fn vectors(book: &Book) -> BTreeMap<&'static str, Value> {
    let v = Vectors::load();
    let log = log_l(&v);
    let now = now();
    let vec = vec_hints(now);

    let mut hints = Vec::new();
    let mut details = Vec::new();
    let mut acks = Vec::new();
    for h in &vec {
        let object = build(book, &log, h);
        let enc_key = book.public(&format!("{}/enc", h.device));
        let kid = enc_kid(&enc_key).unwrap();
        let sealed = object.sealed().unwrap();
        let info = push::astation_message_seal_info(
            &key(&log, h.hint_id),
            h.created_at,
            h.created_at + WINDOW,
            h.device,
            &kid,
        )
        .unwrap();
        let facts = facts(&h.plain);
        details.push(json!({
            "device_id": h.device,
            "enc_kid": kid,
            "facts": facts,
            "ikm_label": h.label,
            "ikmE_hex": hex(&ikm(h.label)),
            "info_hex": hex(&info),
            "plain_jcs": jcs(&facts).unwrap(),
            "sealed_hash": Hash32::of_enc(&[&sealed.enc, &sealed.ct]).to_hex(),
            "enc_hex": hex(&sealed.enc),
            "ct_hex": hex(&sealed.ct),
            "signing_input_hex": hex(object.signing_input().as_bytes()),
        }));
        acks.push(
            Identity::AstationMessage {
                key: key(&log, h.hint_id),
                created_at: h.created_at,
                device_id: h.device.into(),
            }
            .to_ack(),
        );
        hints.push(object.to_json());
    }
    let w = |i: usize| wire(&hints[i]);
    let (mac, phone, other) = (w(0), w(1), w(2));

    // Refused (or taken) hints: re-signed bodies of the first hint (its
    // sealed envelope kept), so only the stated rule refuses each; each with
    // the codes of both verifiers at its clock, after the hints `book` names.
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
            edit(&mac, &|b| b["extra"] = json!(1)),
            "an unknown field",
        ),
        (
            "message_id_in_the_clear",
            edit(&mac, &|b| b["message_id"] = json!(MESSAGE_ID)),
            "the message's id beside the hint_id: only the sealed part names it",
        ),
        (
            "from_session_in_the_clear",
            edit(&mac, &|b| b["from_session"] = json!(SESSION)),
            "the sending session beside the hint_id: only the sealed part names it",
        ),
        (
            "a_state",
            edit(&mac, &|b| b["state"] = json!("open")),
            "a `state` beside the kind (an approval's or an unlock's field)",
        ),
        (
            "no_kind",
            edit(&mac, &|b| {
                b.as_object_mut().unwrap().remove("kind");
            }),
            "no kind",
        ),
        (
            "a_task_hints_kind",
            edit(&mac, &|b| b["kind"] = json!("task_status")),
            "kind `task_status` to this verifier: the kind is `astation_message`",
        ),
        (
            "message_id_instead",
            edit(&mac, &|b| {
                b.as_object_mut().unwrap().remove("hint_id");
                b["message_id"] = json!(MESSAGE_ID);
            }),
            "a `message_id` where the `hint_id` belongs",
        ),
        (
            "hint_id_v5",
            edit(&mac, &|b| {
                b["hint_id"] = json!("6ba7b810-9dad-51d1-80b4-00c04fd430c8")
            }),
            "a hint_id that isn't a UUID v4",
        ),
        (
            "hint_id_upper_case",
            edit(&mac, &|b| b["hint_id"] = json!(HINT_ID.to_uppercase())),
            "a hint_id in upper case",
        ),
        (
            "enc_kid_upper_case",
            edit(&mac, &|b| {
                b["recipient"]["enc_kid"] =
                    json!(b["recipient"]["enc_kid"].as_str().unwrap().to_uppercase())
            }),
            "recipient.enc_kid in upper case",
        ),
        (
            "no_recipient",
            edit(&mac, &|b| {
                b.as_object_mut().unwrap().remove("recipient");
            }),
            "no recipient: each hint goes to one manager",
        ),
        (
            "host_trust_gen_zero",
            edit(&mac, &|b| b["host_trust_gen"] = json!(0)),
            "host_trust_gen 0",
        ),
    ];
    for (name, hint, reason) in malformed {
        case(name, hint, now, "malformed", "malformed", &[], reason);
    }
    case(
        "another_generation",
        edit(&mac, &|b| b["host_trust_gen"] = json!(2)),
        now,
        "binding",
        "binding",
        &[],
        "host_trust_gen 2: not the host's newest add_host generation",
    );
    case(
        "another_account",
        edit(&mac, &|b| b["account_id"] = json!("acct-test-2")),
        now,
        "binding",
        "binding",
        &[],
        "another account than the verifier's log",
    );
    case(
        "unknown_host",
        edit(&mac, &|b| b["host_id"] = json!("host-z")),
        now,
        "binding",
        "binding",
        &[],
        "a host the verifier's log doesn't hold",
    );
    case(
        "another_hosts_signature",
        resigned(book, &mac, "host-b/host_key", &|_| {}).to_json(),
        now,
        "bad_signature",
        "bad_signature",
        &[],
        "signed by host-b's host_key, naming host-a",
    );
    let created = vec[0].created_at;
    case(
        "empty_window",
        edit(&mac, &|b| b["expires_at"] = json!(created)),
        now,
        "invalid_times",
        "invalid_times",
        &[],
        "expires_at = created_at",
    );
    case(
        "window_over_900_s",
        edit(&mac, &|b| b["expires_at"] = json!(created + WINDOW + 1)),
        now,
        "invalid_times",
        "invalid_times",
        &[],
        "a window of 900001 ms: a hint lives at most 15 minutes",
    );
    let ahead = |by: u64| {
        edit(&mac, &|b| {
            b["created_at"] = json!(now + by);
            b["expires_at"] = json!(now + by + WINDOW);
        })
    };
    case(
        "created_far_ahead",
        ahead(300_001),
        now,
        "skew",
        "skew",
        &[],
        "created_at 300001 ms after the clock: refused by a client (over 300 s) and by the relay (over 120 s)",
    );
    case(
        "created_ahead_of_the_relay",
        ahead(120_001),
        now,
        "accepted",
        "skew",
        &[],
        "created_at 120001 ms after the clock: within a client's 300 s, beyond the relay's 120 s at first receipt",
    );
    case(
        "created_at_the_relays_bound",
        ahead(120_000),
        now,
        "accepted",
        "accepted",
        &[],
        "created_at exactly 120000 ms after the clock: within the relay's bound",
    );
    case(
        "stale",
        mac.to_json(),
        created + WINDOW + 300_000,
        "stale",
        "skew",
        &[],
        "at expires_at + 300 s: stale for a client; the relay's skew bound refuses it first",
    );
    case(
        "stale_bound",
        mac.to_json(),
        created + WINDOW + 299_999,
        "accepted",
        "skew",
        &[],
        "at expires_at + 299999 ms: not stale yet for a client",
    );
    let mut swapped = mac.to_json();
    swapped["ct"] = phone.to_json()["ct"].clone();
    case(
        "swapped_ct",
        swapped,
        now,
        "bad_sealed",
        "bad_sealed",
        &[],
        "the first hint with the second's ct: not the sealed part sealed_hash names",
    );
    let mut bare = mac.to_json();
    bare.as_object_mut().unwrap().remove("enc");
    bare.as_object_mut().unwrap().remove("ct");
    case(
        "without_its_seal",
        bare,
        now,
        "bad_sealed",
        "bad_sealed",
        &[],
        "a hint without its sealed part",
    );
    let again = push::astation_message_hint_with_ikm(
        &book.provider,
        &host(),
        &key(&log, HINT_ID),
        vec[0].created_at,
        vec[0].created_at + WINDOW,
        "dev-mac",
        &book.public("dev-mac/enc"),
        &vec[0].plain,
        &ikm("astation-M-mac-again"),
    )
    .unwrap();
    case(
        "duplicate",
        again.to_json(),
        now,
        "duplicate",
        "duplicate",
        &[0],
        "the identity of astation_message[0] with other bytes (another ephemeral), offered after it: the first stays",
    );
    case(
        "the_same_bytes_again",
        mac.to_json(),
        now,
        "idempotent",
        "idempotent",
        &[0],
        "astation_message[0] offered after itself",
    );
    case(
        "another_recipient_apart",
        phone.to_json(),
        now,
        "accepted",
        "accepted",
        &[0],
        "the same message's hint to the other manager: its own identity",
    );
    case(
        "another_message_apart",
        other.to_json(),
        now,
        "accepted",
        "accepted",
        &[0, 1],
        "another message's hint: apart from the first message's",
    );

    // Well signed and well sealed, but sealed facts a recipient refuses at
    // open.
    let mut invalid_facts = Vec::new();
    for (name, facts, why) in [
        (
            "text_over_256_bytes",
            json!({"message_id": MESSAGE_ID, "text": format!("{}.", text_at_the_bound())}),
            "a text of 257 bytes: at most 256",
        ),
        (
            "text_with_a_control_character",
            json!({"message_id": MESSAGE_ID, "text": "two\nlines"}),
            "a text with a line feed (a control character)",
        ),
        (
            "text_with_a_format_character",
            json!({"message_id": MESSAGE_ID, "text": "zero\u{200b}width"}),
            "a text with U+200B (a format character)",
        ),
        (
            "message_id_v5",
            json!({"message_id": "6ba7b810-9dad-51d1-80b4-00c04fd430c8", "text": ""}),
            "a UUID v5 message: an item's id is a UUID v4",
        ),
        (
            "message_id_upper_case",
            json!({"message_id": MESSAGE_ID.to_uppercase(), "text": ""}),
            "a message_id in upper case",
        ),
        (
            "from_session_not_a_session_id",
            json!({"from_session": "claude", "message_id": MESSAGE_ID, "text": ""}),
            "a from_session that is no session id",
        ),
        (
            "from_session_null",
            json!({"from_session": null, "message_id": MESSAGE_ID, "text": ""}),
            "a null from_session: absent when no session sent it",
        ),
        (
            "a_fourth_fact",
            json!({"from_session": SESSION, "message_id": MESSAGE_ID, "state": "sent", "text": ""}),
            "a fourth fact: exactly message_id, text and an optional from_session",
        ),
        (
            "context_beside_the_text",
            json!({"context": [], "message_id": MESSAGE_ID, "text": ""}),
            "a context: the hint carries none (message_query reads it)",
        ),
        (
            "no_text",
            json!({"message_id": MESSAGE_ID}),
            "no text (an empty one is written)",
        ),
        (
            "a_task_hints_facts",
            json!({"detail": "", "state": "queued", "task_id": MESSAGE_ID}),
            "a task hint's facts under this kind",
        ),
    ] {
        let device = "dev-mac";
        let recipient = book.public(&format!("{device}/enc"));
        let kid = enc_kid(&recipient).unwrap();
        let info = push::astation_message_seal_info(
            &key(&log, HINT_ID),
            created,
            created + WINDOW,
            device,
            &kid,
        )
        .unwrap();
        let label = format!("astation-facts-{name}");
        let sealed = hpke::seal_with_ikm(
            recipient.as_32().unwrap(),
            &info,
            b"",
            jcs(&facts).unwrap().as_bytes(),
            &ikm(&label),
        )
        .unwrap();
        let mut body = mac.body().clone();
        body["sealed_hash"] = json!(sealed.hash().to_hex());
        let hint = SignedObject::sign(&book.provider, &host(), body)
            .unwrap()
            .with_sealed(atem_client::signed::SealedPart {
                enc: sealed.enc.to_vec(),
                ct: sealed.ct.clone(),
            });
        invalid_facts.push(json!({
            "code": "malformed",
            "device_id": device,
            "facts": facts,
            "hint": hint.to_json(),
            "ikm_label": label,
            "info_hex": hex(&info),
            "name": name,
            "reason": why,
        }));
    }

    // The relay's verdicts as the hints come: nothing dominates, and a
    // `hint_id` and device have one hint.
    let sequences = json!([
        {"name": "both_recipients", "hints": [0, 1], "verdicts": ["accepted", "accepted"]},
        {"name": "either_order", "hints": [1, 0], "verdicts": ["accepted", "accepted"]},
        {"name": "the_same_bytes_again", "hints": [0, 0, 1, 1], "verdicts": ["accepted", "idempotent", "accepted", "idempotent"]},
        {"name": "another_message_apart", "hints": [2, 1, 0, 2], "verdicts": ["accepted", "accepted", "accepted", "idempotent"]},
        {"name": "another_created_at_for_the_pair", "hints": [0, 3, 1, 0], "verdicts": ["accepted", "duplicate", "accepted", "idempotent"]},
        {"name": "the_later_one_first", "hints": [3, 0, 3], "verdicts": ["accepted", "duplicate", "idempotent"]},
    ]);

    // Each kind's verifier refuses the others' hints.
    let cross = json!([
        {"name": "astation_message_to_the_approval_verifier", "from": "astation_message", "index": 0, "verifier": "approval", "code": "malformed"},
        {"name": "astation_message_to_the_alert_verifier", "from": "astation_message", "index": 0, "verifier": "alert", "code": "malformed"},
        {"name": "astation_message_to_the_unlock_verifier", "from": "astation_message", "index": 0, "verifier": "unlock", "code": "malformed"},
        {"name": "astation_message_to_the_task_verifier", "from": "astation_message", "index": 0, "verifier": "task", "code": "malformed"},
        {"name": "astation_message_to_the_key_verifier", "from": "astation_message", "index": 0, "verifier": "key", "code": "malformed"},
        {"name": "open_to_the_astation_message_verifier", "from": "open", "index": 0, "verifier": "astation_message", "code": "malformed"},
        {"name": "resolved_to_the_astation_message_verifier", "from": "resolved", "verifier": "astation_message", "code": "malformed"},
        {"name": "outcome_unknown_to_the_astation_message_verifier", "from": "outcome_unknown", "index": 0, "verifier": "astation_message", "code": "malformed"},
        {"name": "unlock_to_the_astation_message_verifier", "from": "unlock_requested", "index": 0, "verifier": "astation_message", "code": "malformed"},
        {"name": "task_to_the_astation_message_verifier", "from": "task_status", "index": 0, "verifier": "astation_message", "code": "malformed"},
        {"name": "key_to_the_astation_message_verifier", "from": "key_needed", "index": 0, "verifier": "astation_message", "code": "malformed"},
    ]);

    let invalid_acks: Vec<Value> = invalid_acks(&acks[0])
        .into_iter()
        .map(|(name, ack)| json!({"name": name, "ack": ack}))
        .collect();

    BTreeMap::from([
        ("astation_message", Value::Array(hints)),
        ("astation_message_acks", Value::Array(acks)),
        ("astation_message_cross_kind", cross),
        ("astation_message_details", Value::Array(details)),
        ("astation_message_invalid", Value::Array(invalid)),
        ("astation_message_invalid_acks", Value::Array(invalid_acks)),
        (
            "astation_message_invalid_facts",
            Value::Array(invalid_facts),
        ),
        ("astation_message_note", json!(NOTE)),
        ("astation_message_sequences", sequences),
    ])
}

/// Adds the `astation_message` entries to `r9-vectors-push-hint`: text
/// insertion before the file's first field (they sort before it), so every
/// other byte stays. A file that already has them is rewritten from the
/// old fields.
#[test]
#[ignore = "writes the astation_message push hint vectors"]
fn write_astation_message_vectors() {
    let path = fixtures_dir().join("r9-vectors-push-hint.json");
    let mut text = std::fs::read_to_string(&path).unwrap();
    let anchor = "  \"invalid\": ";
    assert!(text.starts_with("{\n"));
    let end = text.find(anchor).unwrap();
    text.replace_range(2..end, "");
    let fields = vectors(&Book::load());
    let pretty = serde_json::to_string_pretty(&serde_json::Map::from_iter(
        fields.iter().map(|(k, v)| ((*k).to_owned(), v.clone())),
    ))
    .unwrap();
    let lines: Vec<&str> = pretty.lines().collect();
    let mut block = lines[1..lines.len() - 1].join("\n");
    block.push_str(",\n");
    text.insert_str(2, &block);
    let parsed: Value = serde_json::from_str(&text).unwrap();
    for (key, value) in &fields {
        assert_eq!(parsed[key], *value, "{key}");
    }
    std::fs::write(path, text).unwrap();
}

/// `r9-vectors-push-hint`'s `astation_message` entries: exactly what the
/// core builds; every hint verified by a client and by the relay, opened by
/// its recipient only, its ack entry; each refused case's codes from the
/// core's verifiers and book; the relay ledger's verdicts over the
/// sequences; each kind's verifier refusing the others; the ack entries
/// that don't read.
#[test]
fn the_push_hint_files_astation_message_vectors() {
    let file = load("r9-vectors-push-hint");
    let book = Book::load();
    let v = Vectors::load();
    let log = log_l(&v);
    let now = now();
    for (key, value) in vectors(&book) {
        assert_eq!(
            file[key], value,
            "{key}: the file holds what the core builds"
        );
    }
    let hints: Vec<SignedObject> = file["astation_message"]
        .as_array()
        .unwrap()
        .iter()
        .map(wire)
        .collect();
    let details = file["astation_message_details"].as_array().unwrap();
    let acks = file["astation_message_acks"].as_array().unwrap();
    let managers: Vec<String> = push::astation_message_recipients(&log)
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    for (i, h) in hints.iter().enumerate() {
        let d = &details[i];
        for verifier in [Verifier::Client, Verifier::Relay] {
            let hint = verify(h, &log, now, verifier);
            assert_eq!(hint.identity().to_ack(), acks[i], "astation_message[{i}]");
            assert_eq!(hint.check_sealed(), Ok(()));
        }
        let hint = verify(h, &log, now, Verifier::Client);
        let device = d["device_id"].as_str().unwrap();
        assert!(managers.iter().any(|m| m == device), "{device} manages");
        let opened = hint
            .open(&book.provider, &KeyId::new(format!("{device}/enc")), device)
            .unwrap();
        assert_eq!(facts(&opened), d["facts"]);
        let other = if device == "dev-mac" {
            "dev-phone"
        } else {
            "dev-mac"
        };
        assert!(
            hint.open(&book.provider, &KeyId::new(format!("{other}/enc")), other)
                .is_err()
        );
    }
    for c in file["astation_message_invalid"].as_array().unwrap() {
        let book_: Vec<SignedObject> = c["book"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| hints[i.as_u64().unwrap() as usize].clone())
            .collect();
        let at = c["now"].as_u64().unwrap();
        for (verifier, name) in [(Verifier::Client, "client"), (Verifier::Relay, "relay")] {
            assert_eq!(
                verdict_of(&wire(&c["hint"]), &log, at, verifier, &book_),
                c[name].as_str().unwrap(),
                "{} ({name})",
                c["name"]
            );
        }
    }
    for c in file["astation_message_invalid_facts"].as_array().unwrap() {
        let device = c["device_id"].as_str().unwrap();
        let hint = verify(&wire(&c["hint"]), &log, now, Verifier::Client);
        assert_eq!(hint.check_sealed(), Ok(()));
        verify(&wire(&c["hint"]), &log, now, Verifier::Relay);
        assert!(
            matches!(
                hint.open(&book.provider, &KeyId::new(format!("{device}/enc")), device),
                Err(atem_client::Error::Malformed(_))
            ),
            "{}",
            c["name"]
        );
    }
    for s in file["astation_message_sequences"].as_array().unwrap() {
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
        assert_eq!(json!(got), s["verdicts"], "{}", s["name"]);
    }
    for c in file["astation_message_cross_kind"].as_array().unwrap() {
        let source = &file[c["from"].as_str().unwrap()];
        let object = wire(match c.get("index") {
            Some(i) => &source[i.as_u64().unwrap() as usize],
            None => source,
        });
        assert_eq!(
            code_at(c["verifier"].as_str().unwrap(), &object, &log, now),
            c["code"].as_str(),
            "{}",
            c["name"]
        );
    }
    for c in file["astation_message_invalid_acks"].as_array().unwrap() {
        assert!(Identity::from_ack(&c["ack"]).is_err(), "{}", c["name"]);
    }
}
