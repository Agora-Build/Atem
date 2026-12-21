//! The `task_status` push hint (designs/offline-tasks.md §4.4, feature
//! `host.task_hints`; session-v1 R9.9): its seal, its verifiers, its identity
//! and ack, the book (a later hint of a task dominates an earlier one), the
//! outbox and the relay's ledger, through the public API; and
//! `r9-vectors-push-hint`'s task entries, rebuilt byte for byte and judged
//! by the core's verifiers.
mod support;

use std::collections::BTreeMap;

use atem_client::canonical::jcs;
use atem_client::encoding::{Hash32, hex};
use atem_client::hpke;
use atem_client::keys::enc_kid;
use atem_client::membership::Membership;
use atem_client::push::{
    self, Accepted, AlertHint, DeviceClass, Hint, HintBook, Identity, MAX_TASK_DETAIL_BYTES,
    Outbox, RecipientInfo, Refusal as PushRefusal, RelayLedger, TASK_KIND, TaskHint, TaskHintKey,
    TaskPlain, UnlockHint, Verdict, Verifier,
};
use atem_client::session::host_work::WorkState;
use atem_client::{KeyId, SignedObject};
use serde_json::{Value, json};
use support::*;

/// The task of hints 0 and 1 (its admission, then its settling).
const HINT_ID: &str = "0f1e2d3c-4b5a-4968-8778-a6b5c4d3e2f1";
const TASK_ID: &str = "7d1c2b3a-4f5e-4d6c-8b7a-9f8e7d6c5b4a";
/// Another task (hint 2: a closed record at the detail's bound).
const OTHER_HINT: &str = "5a6b7c8d-9e0f-4a1b-9c2d-3e4f5a6b7c8d";
const OTHER_TASK: &str = "2c3d4e5f-6a7b-4c8d-a9e0-f1a2b3c4d5e6";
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

fn plain(task_id: &str, state: WorkState, detail: &str) -> TaskPlain {
    TaskPlain {
        task_id: task_id.into(),
        state,
        detail: detail.into(),
    }
}

/// The detail at the bound: 256 bytes, a two-byte character up to it.
fn detail_at_the_bound() -> String {
    let mut d = String::from("not admitted: the host is at capacity; ");
    while d.len() + 'é'.len_utf8() <= MAX_TASK_DETAIL_BYTES {
        d.push('é');
    }
    while d.len() < MAX_TASK_DETAIL_BYTES {
        d.push('.');
    }
    d
}

/// One hint of the vectors: its task, its device, its time and its facts.
struct VecHint {
    hint_id: &'static str,
    device: &'static str,
    created_at: u64,
    plain: TaskPlain,
    label: &'static str,
}

fn vec_hints(now: u64) -> [VecHint; 3] {
    [
        VecHint {
            hint_id: HINT_ID,
            device: "dev-phone",
            created_at: now - 15_000,
            plain: plain(TASK_ID, WorkState::Queued, ""),
            label: "task-T-admitted",
        },
        VecHint {
            hint_id: HINT_ID,
            device: "dev-phone",
            created_at: now - 1_000,
            plain: plain(
                TASK_ID,
                WorkState::Completed,
                "turn done; its final answer is the reply",
            ),
            label: "task-T-settled",
        },
        VecHint {
            hint_id: OTHER_HINT,
            device: "dev-mac",
            created_at: now,
            plain: plain(OTHER_TASK, WorkState::Failed, &detail_at_the_bound()),
            label: "task-O-closed",
        },
    ]
}

fn build(book: &Book, log: &Membership, h: &VecHint) -> SignedObject {
    push::task_hint_with_ikm(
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

fn verify(object: &SignedObject, log: &Membership, at: u64, verifier: Verifier) -> TaskHint {
    TaskHint::verify(object, log, at, verifier)
        .unwrap_or_else(|r| panic!("{}: {r:?}", object.body()))
}

fn wire(value: &Value) -> SignedObject {
    SignedObject::from_strict(&strict(value)).unwrap()
}

// ------------------------------------------------------------- the hint

/// The body names the task's `hint_id`, never the task: its id, state and
/// detail are only in the sealed part, which its sender alone opens.
#[test]
fn a_task_hint_seals_the_task_to_its_sender() {
    let v = Vectors::load();
    let book = Book::load();
    let log = log_l(&v);
    let now = now();
    let hints = vec_hints(now);
    let object = build(&book, &log, &hints[1]);
    let body = object.body();
    assert_eq!(body["kind"], TASK_KIND);
    assert_eq!(body["hint_id"], HINT_ID);
    for clear in ["task_id", "state", "detail", "approval_id", "alert_id"] {
        assert!(body.get(clear).is_none(), "{clear} in the clear");
    }
    assert_eq!(
        body["expires_at"].as_u64().unwrap() - hints[1].created_at,
        WINDOW
    );
    for verifier in [Verifier::Client, Verifier::Relay] {
        let hint = verify(&object, &log, now, verifier);
        assert_eq!(hint.device_id(), "dev-phone");
        assert_eq!(hint.key(), &key(&log, HINT_ID));
        assert_eq!(hint.check_sealed(), Ok(()));
    }
    let hint = verify(&object, &log, now, Verifier::Client);
    let opened = hint
        .open(&book.provider, &KeyId::new("dev-phone/enc"), "dev-phone")
        .unwrap();
    assert_eq!(opened, hints[1].plain);
    // Another device, or another key claiming the device: refused before
    // anything is opened.
    assert!(
        hint.open(&book.provider, &KeyId::new("dev-mac/enc"), "dev-mac")
            .is_err()
    );
    assert!(
        hint.open(&book.provider, &KeyId::new("dev-mac/enc"), "dev-phone")
            .is_err()
    );
    // The recipient is the sender alone: a native member holding `control`.
    for device in ["dev-mac", "dev-phone"] {
        assert_eq!(
            push::task_hint_recipient(&log, device),
            Some(book.public(&format!("{device}/enc"))),
            "{device}"
        );
    }
    assert_eq!(push::task_hint_recipient(&log, "dev-nobody"), None);
}

/// The sealed plaintext: a UUID v4 task, any state but `outcome_unknown`,
/// a detail of at most 256 bytes with no control or format character (empty
/// allowed); the host's cut of a longer detail.
#[test]
fn the_sealed_plaintext() {
    let v = Vectors::load();
    let book = Book::load();
    let log = log_l(&v);
    let now = now();
    let sign = |p: &TaskPlain| {
        push::task_hint(
            &book.provider,
            &host(),
            &key(&log, HINT_ID),
            now,
            now + WINDOW,
            "dev-phone",
            &book.public("dev-phone/enc"),
            p,
        )
    };
    for state in [
        WorkState::Queued,
        WorkState::Blocked,
        WorkState::Submitting,
        WorkState::Submitted,
        WorkState::AwaitingResult,
        WorkState::Completed,
        WorkState::Failed,
        WorkState::Cancelled,
        WorkState::Expired,
    ] {
        assert!(sign(&plain(TASK_ID, state, "")).is_ok(), "{state:?}");
    }
    let refused = [
        plain(TASK_ID, WorkState::OutcomeUnknown, "agent exited"),
        plain(TASK_ID, WorkState::Failed, &"x".repeat(257)),
        plain(TASK_ID, WorkState::Failed, "a\u{7}bell"),
        plain(TASK_ID, WorkState::Failed, "zero\u{200b}width"),
        plain(TASK_ID, WorkState::Failed, "two\nlines"),
        plain(&TASK_ID.to_uppercase(), WorkState::Failed, ""),
        plain(
            "6ba7b810-9dad-51d1-80b4-00c04fd430c8",
            WorkState::Failed,
            "",
        ),
    ];
    for p in &refused {
        assert!(sign(p).is_err(), "{p:?}");
    }
    assert!(sign(&plain(TASK_ID, WorkState::Failed, &detail_at_the_bound())).is_ok());
    // The host's cut: control and format characters left out, then back to
    // a whole character within 256 bytes.
    assert_eq!(push::task_hint_detail("a\u{7}b\u{200b}c\nd"), "abc d");
    assert_eq!(
        push::task_hint_detail("two\r\n\tlines, \nthen\tone"),
        "two lines, then one"
    );
    let long = "é".repeat(200);
    let cut = push::task_hint_detail(&long);
    assert_eq!(cut.len(), 256);
    assert_eq!(cut, "é".repeat(128));
    let odd = format!("x{}", "é".repeat(200));
    let cut = push::task_hint_detail(&odd);
    assert_eq!(cut.len(), 255, "a whole character within the bound");
    assert_eq!(push::task_hint_detail(""), "");
    // Every line break a space, VT, FF and NEL too (the review's N4), a run
    // of them one; white space at either end left out, at the end after the
    // cut too.
    assert_eq!(push::task_hint_detail("a\u{b}b\u{c}c\u{85}d"), "a b c d");
    assert_eq!(push::task_hint_detail("a\u{85}\u{b}\r\nb"), "a b");
    // U+2028 and U+2029 too: neither Cc nor Cf, yet line breaks where
    // Astation renders the detail (#120 7919839636).
    assert_eq!(push::task_hint_detail("a\u{2028}b\u{2029}c"), "a b c");
    assert_eq!(push::task_hint_detail("a\u{2029}\u{2028}\nb"), "a b");
    assert_eq!(push::task_hint_detail("\u{2028}x\u{2029}"), "x");
    assert_eq!(
        push::task_hint_detail("\nfailed: no key\n"),
        "failed: no key"
    );
    assert_eq!(
        push::task_hint_detail("  \u{a0}\tspaced  \u{3000}"),
        "spaced"
    );
    assert_eq!(push::task_hint_detail(" \n\u{b}\t\u{85} "), "");
    assert_eq!(push::task_hint_detail("\u{200b}\u{7} x"), "x");
    let at_a_space = format!("{} y", "x".repeat(255));
    assert_eq!(push::task_hint_detail(&at_a_space), "x".repeat(255));
    let at_a_break = format!("\n{}\nzz", "x".repeat(255));
    assert_eq!(push::task_hint_detail(&at_a_break), "x".repeat(255));
    for detail in [
        "\n\nx\n",
        "a\u{85}",
        "\u{c}b",
        "x  ",
        "\u{a0}",
        "a\u{2028}",
        "\u{2029}b",
    ] {
        let cut = push::task_hint_detail(detail);
        assert_eq!(cut.trim(), cut, "{detail:?}");
        assert!(!cut.chars().any(char::is_control), "{detail:?}");
        assert!(!cut.contains(['\u{2028}', '\u{2029}']), "{detail:?}");
    }
    // A window the verifiers would refuse is never signed.
    let window = |created_at: u64, expires_at: u64| {
        push::task_hint(
            &book.provider,
            &host(),
            &key(&log, HINT_ID),
            created_at,
            expires_at,
            "dev-phone",
            &book.public("dev-phone/enc"),
            &plain(TASK_ID, WorkState::Queued, ""),
        )
    };
    assert!(window(now, now).is_err());
    assert!(window(now, now + WINDOW + 1).is_err());
    assert!(window(now, now + WINDOW).is_ok());
    // A hint_id that isn't a UUID v4.
    assert!(
        push::task_hint(
            &book.provider,
            &host(),
            &key(&log, TASK_ID.trim_end_matches('a')),
            now,
            now + WINDOW,
            "dev-phone",
            &book.public("dev-phone/enc"),
            &plain(TASK_ID, WorkState::Queued, ""),
        )
        .is_err()
    );
}

/// The identity: the task's `hint_id`, the hint's `created_at` and its
/// device; the ack entry names exactly those with `kind`.
#[test]
fn the_ack_entries() {
    let v = Vectors::load();
    let book = Book::load();
    let log = log_l(&v);
    let now = now();
    let hints = vec_hints(now);
    let first = verify(&build(&book, &log, &hints[0]), &log, now, Verifier::Client);
    let second = verify(&build(&book, &log, &hints[1]), &log, now, Verifier::Client);
    assert_ne!(first.identity(), second.identity(), "one per hint");
    let ack = first.identity().to_ack();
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
    assert_eq!(ack["created_at"], hints[0].created_at);
    assert_eq!(Identity::from_ack(&ack).unwrap(), first.identity());
    let message = push::push_ack(&[first.identity(), second.identity()]);
    assert_eq!(
        push::parse_push_ack(&message),
        [first.identity(), second.identity()]
    );
    for edit in invalid_acks(&ack) {
        assert!(
            Identity::from_ack(&edit.1).is_err(),
            "{}: {}",
            edit.0,
            edit.1
        );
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
            "created_at_negative",
            with(&|a| {
                a.insert("created_at".into(), json!(-1));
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
            "hint_id_upper_case",
            with(&|a| {
                a.insert("hint_id".into(), json!(HINT_ID.to_uppercase()));
            }),
        ),
        (
            "alert_id_instead",
            with(&|a| {
                a.remove("hint_id");
                a.insert("alert_id".into(), json!(HINT_ID));
            }),
        ),
        (
            "host_trust_gen_zero",
            with(&|a| {
                a.insert("host_trust_gen".into(), json!(0));
            }),
        ),
        (
            "genesis_upper_case",
            with(&|a| {
                let g = a["genesis_hash"].as_str().unwrap().to_uppercase();
                a.insert("genesis_hash".into(), json!(g));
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

/// The book: identical bytes idempotent, other bytes under an identity a
/// duplicate (the first stays), a missing or swapped sealed part refused,
/// and a later hint of a task and device dominating an earlier one in
/// either order; another task, or another device, apart.
#[test]
fn the_book() {
    let v = Vectors::load();
    let book = Book::load();
    let log = log_l(&v);
    let now = now();
    let hints = vec_hints(now);
    let h = |i: usize| verify(&build(&book, &log, &hints[i]), &log, now, Verifier::Client);
    let mut b = HintBook::new();
    assert_eq!(b.offer_task(h(0)), Ok(Accepted::Accepted));
    assert_eq!(b.offer_task(h(0)), Ok(Accepted::Idempotent));
    assert_eq!(b.latest_task(&key(&log, HINT_ID), "dev-phone"), Some(&h(0)));
    assert_eq!(b.offer_task(h(1)), Ok(Accepted::Accepted));
    assert_eq!(b.latest_task(&key(&log, HINT_ID), "dev-phone"), Some(&h(1)));
    assert!(b.is_task_superseded(&h(0)));
    // The earlier one again: dominated.
    assert_eq!(b.offer_task(h(0)), Ok(Accepted::IgnoredAfterResolved));
    // Another task apart.
    assert_eq!(b.offer_task(h(2)), Ok(Accepted::Accepted));
    // The later one first, then the earlier one: dominated.
    let mut b = HintBook::new();
    assert_eq!(b.offer_task(h(1)), Ok(Accepted::Accepted));
    assert_eq!(b.offer_task(h(0)), Ok(Accepted::IgnoredAfterResolved));
    // The same identity with other bytes (another ephemeral).
    let again = push::task_hint_with_ikm(
        &book.provider,
        &host(),
        &key(&log, HINT_ID),
        hints[1].created_at,
        hints[1].created_at + WINDOW,
        "dev-phone",
        &book.public("dev-phone/enc"),
        &hints[1].plain,
        &ikm("task-T-settled-again"),
    )
    .unwrap();
    assert_eq!(
        b.offer_task(verify(&again, &log, now, Verifier::Client)),
        Err(PushRefusal::Duplicate)
    );
    assert_eq!(b.latest_task(&key(&log, HINT_ID), "dev-phone"), Some(&h(1)));
    // A sealed part that isn't the one sealed_hash names.
    let mut swapped = build(&book, &log, &hints[0]).to_json();
    swapped["ct"] = build(&book, &log, &hints[1]).to_json()["ct"].clone();
    let swapped = verify(&wire(&swapped), &log, now, Verifier::Client);
    assert_eq!(
        HintBook::new().offer_task(swapped),
        Err(PushRefusal::BadSealed)
    );
    // Pruned once `expires_at + 300 s` passed.
    let mut b = HintBook::new();
    b.offer_task(h(1)).unwrap();
    b.prune(hints[1].created_at + WINDOW + 300_000);
    assert_eq!(b.latest_task(&key(&log, HINT_ID), "dev-phone"), None);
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

/// The relay's reference ledger: each hint acknowledged by its identity,
/// scheduled from its own signed `created_at`; a task's later hint takes the
/// place of its earlier one (what is left of the earlier one's stages is
/// never sent), collapsing on the `hint_id`; an earlier one arriving after
/// is ignored, and acknowledged.
#[test]
fn the_relay_ledger() {
    let v = Vectors::load();
    let book = Book::load();
    let log = log_l(&v);
    let now = now();
    let hints = vec_hints(now);
    let device = |d: &str| if d == "dev-mac" { desktop() } else { mobile() };
    let t0 = hints[0].created_at;
    let (admitted, settled) = (build(&book, &log, &hints[0]), build(&book, &log, &hints[1]));
    let mut ledger = RelayLedger::new();
    let (verdict, identity) = ledger.receive_hint(&admitted, &log, t0);
    assert_eq!(verdict, Verdict::Accepted);
    assert_eq!(
        identity,
        Some(Identity::Task {
            key: key(&log, HINT_ID),
            created_at: t0,
            device_id: "dev-phone".into()
        })
    );
    assert_eq!(
        ledger.receive_hint(&admitted, &log, t0 + 500_000).0,
        Verdict::Idempotent,
        "a resend of the same bytes, whenever it comes"
    );
    assert!(ledger.due(t0, &device).is_empty(), "a phone waits 60 s");
    assert_eq!(ledger.next_wake(t0, &device), Some(t0 + 60_000));
    // The settling 14 s later: the admission's mobile stage never goes.
    let t1 = hints[1].created_at;
    assert_eq!(ledger.receive_hint(&settled, &log, t1).0, Verdict::Accepted);
    assert_eq!(ledger.next_wake(t1, &device), Some(t1 + 60_000));
    assert!(ledger.due(t0 + 60_000, &device).is_empty());
    let pushes = ledger.due(t1 + 60_000, &device);
    assert_eq!(
        pushes
            .iter()
            .map(|p| (p.device_id.as_str(), p.kind, p.collapse_id.as_str()))
            .collect::<Vec<_>>(),
        [("dev-phone", "mobile", HINT_ID)]
    );
    assert!(ledger.due(t1 + 61_000, &device).is_empty(), "each once");
    // The admission again, after its settling: ignored (and acknowledged).
    let (verdict, identity) = ledger.receive_hint(&admitted, &log, t1 + 70_000);
    assert_eq!(verdict, Verdict::IgnoredAfterResolved);
    assert!(identity.is_some());
    // The settling first: the admission after it is ignored, and only the
    // settling is scheduled.
    let mut ledger = RelayLedger::new();
    assert_eq!(ledger.receive_hint(&settled, &log, t1).0, Verdict::Accepted);
    assert_eq!(
        ledger.receive_hint(&admitted, &log, t1).0,
        Verdict::IgnoredAfterResolved
    );
    assert_eq!(ledger.due(t1 + 60_000, &device).len(), 1);
    // A desktop at once; another task's hints apart.
    let other = build(&book, &log, &hints[2]);
    assert_eq!(
        ledger.receive_hint(&other, &log, hints[2].created_at).0,
        Verdict::Accepted
    );
    let pushes = ledger.due(hints[2].created_at, &device);
    assert_eq!(
        pushes
            .iter()
            .map(|p| (p.device_id.as_str(), p.kind, p.collapse_id.as_str()))
            .collect::<Vec<_>>(),
        [("dev-mac", "desktop_os", OTHER_HINT)]
    );
    // Another hint under an identity already held: refused, acknowledged.
    let again = push::task_hint_with_ikm(
        &book.provider,
        &host(),
        &key(&log, HINT_ID),
        t1,
        t1 + WINDOW,
        "dev-phone",
        &book.public("dev-phone/enc"),
        &hints[1].plain,
        &ikm("task-T-settled-again"),
    )
    .unwrap();
    let (verdict, identity) = ledger.receive_hint(&again, &log, t1 + 1_000);
    assert_eq!(verdict, Verdict::Refused(PushRefusal::Duplicate));
    assert!(identity.is_some());
    // The relay's skew bound at first receipt, its identity acknowledged.
    let (verdict, identity) = RelayLedger::new().receive_hint(&admitted, &log, t0 + 120_001);
    assert_eq!(verdict, Verdict::Refused(PushRefusal::Skew));
    assert!(identity.is_some());
    // Nothing is due past the guard (`expires_at − 15 s`).
    let mut ledger = RelayLedger::new();
    assert_eq!(ledger.receive_hint(&settled, &log, t1).0, Verdict::Accepted);
    assert!(ledger.due(t1 + WINDOW - 15_000, &device).is_empty());
}

/// The host's outbox: each hint resent (the same bytes) every 10 s and at
/// each reconnect until acknowledged, nothing after `expires_at + 300 s`; a
/// task's earlier hint is ended by its caller acknowledging it.
#[test]
fn the_outbox() {
    let v = Vectors::load();
    let book = Book::load();
    let log = log_l(&v);
    let now = now();
    let hints = vec_hints(now);
    let t0 = hints[0].created_at;
    let admitted = verify(&build(&book, &log, &hints[0]), &log, t0, Verifier::Client);
    let settled = verify(&build(&book, &log, &hints[1]), &log, t0, Verifier::Client);
    let mut outbox = Outbox::new();
    let message = outbox.send_task_hints(std::slice::from_ref(&admitted), t0);
    assert_eq!(message["op"], "push_hint");
    assert_eq!(message["hints"][0], admitted.object().to_json());
    assert!(outbox.tick(t0 + 9_999).is_empty());
    assert_eq!(outbox.tick(t0 + 10_000)[0]["hints"], message["hints"]);
    // The settling replaces it: the caller acknowledges the admission.
    outbox.on_ack(&[admitted.identity()]);
    outbox.send_task_hints(std::slice::from_ref(&settled), t0 + 14_000);
    assert_eq!(outbox.len(), 1);
    assert_eq!(
        outbox.reconnect(t0 + 15_000)[0]["hints"][0],
        settled.object().to_json()
    );
    outbox.on_ack(&[settled.identity()]);
    assert!(outbox.is_empty());
    outbox.send_task_hints(std::slice::from_ref(&settled), t0 + 14_000);
    assert!(outbox.tick(settled.expires_at() + 300_000).is_empty());
    assert!(outbox.is_empty());
}

/// Each kind's verifier refuses the others' hints (`malformed`).
#[test]
fn each_kind_refuses_the_others() {
    let file = load("r9-vectors-push-hint");
    let v = Vectors::load();
    let log = log_l(&v);
    let now = now();
    let task = wire(&file["task_status"][0]);
    assert!(matches!(
        Hint::verify(&task, &log, now, Verifier::Client),
        Err(PushRefusal::Malformed(_))
    ));
    assert!(matches!(
        AlertHint::verify(&task, &log, now, Verifier::Client),
        Err(PushRefusal::Malformed(_))
    ));
    assert!(matches!(
        UnlockHint::verify(&task, &log, now, Verifier::Client),
        Err(PushRefusal::Malformed(_))
    ));
    for other in [
        &file["open"][0],
        &file["resolved"],
        &file["outcome_unknown"][0],
        &file["unlock_requested"][0],
    ] {
        assert!(
            matches!(
                TaskHint::verify(&wire(other), &log, now, Verifier::Client),
                Err(PushRefusal::Malformed(_))
            ),
            "{other}"
        );
    }
}

// ------------------------------------- r9-vectors-push-hint's task part

/// One `task_status_invalid` case's verdict at `now` with `verifier`, after
/// the hints `book` names were offered: a refusal's code, or what the book
/// does with it.
fn task_verdict(
    object: &SignedObject,
    log: &Membership,
    now: u64,
    verifier: Verifier,
    book: &[SignedObject],
) -> String {
    let mut b = HintBook::new();
    for o in book {
        b.offer_task(TaskHint::verify(o, log, now, verifier).unwrap())
            .unwrap();
    }
    match TaskHint::verify(object, log, now, verifier) {
        Err(r) => r.code().to_owned(),
        Ok(hint) => match b.offer_task(hint) {
            Err(r) => r.code().to_owned(),
            Ok(Accepted::Accepted) => "accepted".to_owned(),
            Ok(Accepted::Idempotent) => "idempotent".to_owned(),
            Ok(Accepted::IgnoredAfterResolved) => "ignored_after_resolved".to_owned(),
        },
    }
}

/// The `task_status` entries of `r9-vectors-push-hint` (kept apart from the
/// file's other fields, whose bytes never move): every value from the
/// crate's own builders, ephemerals derived from labels, ids fixed.
fn task_vectors(book: &Book) -> BTreeMap<&'static str, Value> {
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
        let info = push::task_seal_info(
            &key(&log, h.hint_id),
            h.created_at,
            h.created_at + WINDOW,
            h.device,
            &kid,
        )
        .unwrap();
        let facts = json!({
            "detail": h.plain.detail, "state": h.plain.state, "task_id": h.plain.task_id,
        });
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
            Identity::Task {
                key: key(&log, h.hint_id),
                created_at: h.created_at,
                device_id: h.device.into(),
            }
            .to_ack(),
        );
        hints.push(object.to_json());
    }
    let w = |i: usize| wire(&hints[i]);
    let (admitted, settled, other) = (w(0), w(1), w(2));

    // Refused (or taken) hints: re-signed bodies of the admission hint (its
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
            edit(&admitted, &|b| b["extra"] = json!(1)),
            "an unknown field",
        ),
        (
            "task_id_in_the_clear",
            edit(&admitted, &|b| b["task_id"] = json!(TASK_ID)),
            "the task's id beside the hint_id: only the sealed part names it",
        ),
        (
            "state_in_the_clear",
            edit(&admitted, &|b| b["state"] = json!("queued")),
            "a `state` beside the kind (an approval's or an unlock's field)",
        ),
        (
            "no_kind",
            edit(&admitted, &|b| {
                b.as_object_mut().unwrap().remove("kind");
            }),
            "no kind",
        ),
        (
            "unknown_kind",
            edit(&admitted, &|b| b["kind"] = json!("task_settled")),
            "kind `task_settled`: the kind is `task_status`",
        ),
        (
            "approval_id_beside",
            edit(&admitted, &|b| b["approval_id"] = json!(HINT_ID)),
            "an approval's id beside the hint_id",
        ),
        (
            "alert_id_instead",
            edit(&admitted, &|b| {
                b.as_object_mut().unwrap().remove("hint_id");
                b["alert_id"] = json!(HINT_ID);
            }),
            "an alert's `alert_id` where the `hint_id` belongs",
        ),
        (
            "hint_id_v5",
            edit(&admitted, &|b| {
                b["hint_id"] = json!("6ba7b810-9dad-51d1-80b4-00c04fd430c8")
            }),
            "a hint_id that isn't a UUID v4",
        ),
        (
            "hint_id_upper_case",
            edit(&admitted, &|b| b["hint_id"] = json!(HINT_ID.to_uppercase())),
            "a hint_id in upper case",
        ),
        (
            "enc_kid_upper_case",
            edit(&admitted, &|b| {
                b["recipient"]["enc_kid"] =
                    json!(b["recipient"]["enc_kid"].as_str().unwrap().to_uppercase())
            }),
            "recipient.enc_kid in upper case",
        ),
        (
            "no_recipient",
            edit(&admitted, &|b| {
                b.as_object_mut().unwrap().remove("recipient");
            }),
            "no recipient: a task hint goes to its sender",
        ),
        (
            "host_trust_gen_zero",
            edit(&admitted, &|b| b["host_trust_gen"] = json!(0)),
            "host_trust_gen 0",
        ),
    ];
    for (name, hint, reason) in malformed {
        case(name, hint, now, "malformed", "malformed", &[], reason);
    }
    case(
        "another_generation",
        edit(&admitted, &|b| b["host_trust_gen"] = json!(2)),
        now,
        "binding",
        "binding",
        &[],
        "host_trust_gen 2: not the host's newest add_host generation",
    );
    case(
        "another_account",
        edit(&admitted, &|b| b["account_id"] = json!("acct-test-2")),
        now,
        "binding",
        "binding",
        &[],
        "another account than the verifier's log",
    );
    case(
        "unknown_host",
        edit(&admitted, &|b| b["host_id"] = json!("host-z")),
        now,
        "binding",
        "binding",
        &[],
        "a host the verifier's log doesn't hold",
    );
    case(
        "another_hosts_signature",
        resigned(book, &admitted, "host-b/host_key", &|_| {}).to_json(),
        now,
        "bad_signature",
        "bad_signature",
        &[],
        "signed by host-b's host_key, naming host-a",
    );
    let created = vec[0].created_at;
    case(
        "empty_window",
        edit(&admitted, &|b| b["expires_at"] = json!(created)),
        now,
        "invalid_times",
        "invalid_times",
        &[],
        "expires_at = created_at",
    );
    case(
        "window_over_900_s",
        edit(&admitted, &|b| {
            b["expires_at"] = json!(created + WINDOW + 1)
        }),
        now,
        "invalid_times",
        "invalid_times",
        &[],
        "a window of 900001 ms: a hint lives at most 15 minutes",
    );
    let ahead = |by: u64| {
        edit(&admitted, &|b| {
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
        "created_at_the_clients_bound",
        ahead(300_000),
        now,
        "accepted",
        "skew",
        &[],
        "created_at exactly 300000 ms after the clock: within a client's bound, beyond the relay's",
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
        "created_behind_the_relay",
        admitted.to_json(),
        created + 120_001,
        "accepted",
        "skew",
        &[],
        "created_at 120001 ms before the relay's clock: its bound runs both ways; a client takes it",
    );
    case(
        "stale",
        admitted.to_json(),
        created + WINDOW + 300_000,
        "stale",
        "skew",
        &[],
        "at expires_at + 300 s: stale for a client; the relay's skew bound refuses it first",
    );
    case(
        "stale_bound",
        admitted.to_json(),
        created + WINDOW + 299_999,
        "accepted",
        "skew",
        &[],
        "at expires_at + 299999 ms: not stale yet for a client",
    );
    let mut swapped = admitted.to_json();
    swapped["ct"] = settled.to_json()["ct"].clone();
    case(
        "swapped_ct",
        swapped,
        now,
        "bad_sealed",
        "bad_sealed",
        &[],
        "the admission hint with the settling's ct: not the sealed part sealed_hash names",
    );
    let mut bare = admitted.to_json();
    bare.as_object_mut().unwrap().remove("enc");
    bare.as_object_mut().unwrap().remove("ct");
    case(
        "without_its_seal",
        bare,
        now,
        "bad_sealed",
        "bad_sealed",
        &[],
        "a task hint without its sealed part",
    );
    let again = push::task_hint_with_ikm(
        &book.provider,
        &host(),
        &key(&log, HINT_ID),
        vec[1].created_at,
        vec[1].created_at + WINDOW,
        "dev-phone",
        &book.public("dev-phone/enc"),
        &vec[1].plain,
        &ikm("task-T-settled-again"),
    )
    .unwrap();
    case(
        "duplicate",
        again.to_json(),
        now,
        "duplicate",
        "duplicate",
        &[1],
        "the identity of task_status[1] with other bytes (another ephemeral), offered after it: the first stays",
    );
    case(
        "earlier_after_later",
        admitted.to_json(),
        now,
        "ignored_after_resolved",
        "ignored_after_resolved",
        &[1],
        "task_status[0], the task's admission, offered after task_status[1], its settling (a later created_at): the later one dominates (Atem's reading, for Astation's agreement)",
    );
    case(
        "another_device_apart",
        other.to_json(),
        now,
        "accepted",
        "accepted",
        &[0, 1],
        "another task's hint to another device: apart from the first task's",
    );

    // Well signed and well sealed, but sealed facts a sender refuses at open.
    let mut invalid_facts = Vec::new();
    for (name, facts, why) in [
        (
            "outcome_unknown",
            json!({"detail": "agent exited", "state": "outcome_unknown", "task_id": TASK_ID}),
            "state outcome_unknown: an unknown outcome keeps its own alert hint",
        ),
        (
            "unknown_state",
            json!({"detail": "", "state": "running", "task_id": TASK_ID}),
            "state `running`: not a task state",
        ),
        (
            "detail_over_256_bytes",
            json!({"detail": format!("{}.", detail_at_the_bound()), "state": "failed", "task_id": TASK_ID}),
            "a detail of 257 bytes: at most 256",
        ),
        (
            "detail_with_a_control_character",
            json!({"detail": "two\nlines", "state": "failed", "task_id": TASK_ID}),
            "a detail with a line feed (a control character)",
        ),
        (
            "detail_with_a_format_character",
            json!({"detail": "zero\u{200b}width", "state": "failed", "task_id": TASK_ID}),
            "a detail with U+200B (a format character)",
        ),
        (
            "task_id_v5",
            json!({"detail": "", "state": "queued", "task_id": "6ba7b810-9dad-51d1-80b4-00c04fd430c8"}),
            "a UUID v5 task: a native's task is a UUID v4",
        ),
        (
            "task_id_upper_case",
            json!({"detail": "", "state": "queued", "task_id": TASK_ID.to_uppercase()}),
            "a task_id in upper case",
        ),
        (
            "a_fourth_fact",
            json!({"detail": "", "session_id": "ses-aaaaaaaaaaaa", "state": "queued", "task_id": TASK_ID}),
            "a fourth fact: exactly detail, state and task_id",
        ),
        (
            "no_detail",
            json!({"state": "queued", "task_id": TASK_ID}),
            "no detail (an empty one is written)",
        ),
    ] {
        let device = "dev-phone";
        let recipient = book.public(&format!("{device}/enc"));
        let kid = enc_kid(&recipient).unwrap();
        let info =
            push::task_seal_info(&key(&log, HINT_ID), created, created + WINDOW, device, &kid)
                .unwrap();
        let label = format!("task-facts-{name}");
        let sealed = hpke::seal_with_ikm(
            recipient.as_32().unwrap(),
            &info,
            b"",
            jcs(&facts).unwrap().as_bytes(),
            &ikm(&label),
        )
        .unwrap();
        let mut body = admitted.body().clone();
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

    // The relay's verdicts as the hints come (a task's later hint dominates
    // its earlier one in either order).
    let sequences = json!([
        {"name": "admitted_then_settled", "hints": [0, 1], "verdicts": ["accepted", "accepted"]},
        {"name": "settled_first", "hints": [1, 0], "verdicts": ["accepted", "ignored_after_resolved"]},
        {"name": "the_same_bytes_again", "hints": [0, 0, 1, 1], "verdicts": ["accepted", "idempotent", "accepted", "idempotent"]},
        {"name": "the_admission_resent_after_its_settling", "hints": [0, 1, 0], "verdicts": ["accepted", "accepted", "ignored_after_resolved"]},
        {"name": "another_task_apart", "hints": [2, 1, 0], "verdicts": ["accepted", "accepted", "ignored_after_resolved"]},
    ]);

    // Each kind's verifier refuses the others' hints.
    let cross = json!([
        {"name": "task_to_the_approval_verifier", "from": "task_status", "index": 0, "verifier": "approval", "code": "malformed"},
        {"name": "task_to_the_alert_verifier", "from": "task_status", "index": 0, "verifier": "alert", "code": "malformed"},
        {"name": "task_to_the_unlock_verifier", "from": "task_status", "index": 0, "verifier": "unlock", "code": "malformed"},
        {"name": "open_to_the_task_verifier", "from": "open", "index": 0, "verifier": "task", "code": "malformed"},
        {"name": "resolved_to_the_task_verifier", "from": "resolved", "verifier": "task", "code": "malformed"},
        {"name": "outcome_unknown_to_the_task_verifier", "from": "outcome_unknown", "index": 0, "verifier": "task", "code": "malformed"},
        {"name": "unlock_to_the_task_verifier", "from": "unlock_requested", "index": 0, "verifier": "task", "code": "malformed"},
    ]);

    let invalid_acks: Vec<Value> = invalid_acks(&acks[0])
        .into_iter()
        .map(|(name, ack)| json!({"name": name, "ack": ack}))
        .collect();

    BTreeMap::from([
        ("task_status", Value::Array(hints)),
        ("task_status_acks", Value::Array(acks)),
        ("task_status_cross_kind", cross),
        ("task_status_details", Value::Array(details)),
        ("task_status_invalid", Value::Array(invalid)),
        ("task_status_invalid_acks", Value::Array(invalid_acks)),
        ("task_status_invalid_facts", Value::Array(invalid_facts)),
        (
            "task_status_note",
            json!(
                "Hints of kind task_status (designs/offline-tasks.md §4.4, feature host.task_hints; agreed in principle with Astation, #120 7689760742 item 11): the body's type is atem-push-hint and its label atem-push-hint-v1, told apart by `kind` (no `state`, no approval, alert or unlock ids): `hint_id` (the task's own UUID v4, drawn at its admission, never the task id), the host and the recipient (the task's sender device). The task, its state (any but outcome_unknown) and its detail (at most 256 bytes, no control or format character, empty allowed) are only in the sealed part, jcs of {detail, state, task_id}. info = enc([\"atem-push-seal-v1\", account_id, genesis_hash, host_id, u64(host_trust_gen), \"task_status\", hint_id, u64(created_at), u64(expires_at), device_id, enc_kid]) (11 fields). ikmE_hex = SHA-256(enc([\"atem-r9-test-ikm\", ikm_label])). Entries 0 and 1 are one task's hints to its sender dev-phone, at its admission and at its settling (a later created_at); entry 2 is another task's, a closed record to dev-mac, its detail at the bound. The window is exactly 900000 ms. The identity is (account_id, genesis_hash, host_id, host_trust_gen, hint_id, created_at, device_id): task_status_acks are the push_ack entries, exactly those with kind (8 fields; Atem's reading, for Astation's agreement). A task's later hint dominates its earlier one at a client and at the relay, whatever order they arrive in (ignored_after_resolved; Atem's reading, for Astation's agreement); notifications collapse on the hint_id. Each task_status_invalid is refused (or taken: accepted) by a client and by the relay at its `now`, after the hints its `book` lists were offered; each carries task_status[0]'s sealed envelope unless the case is about the seal. Each task_status_invalid_facts is well signed and well sealed (both verifiers take it) but its sealed facts are refused at open (malformed). task_status_sequences: the relay's verdicts as the hints come. task_status_cross_kind: each kind's verifier refuses the other kinds' hints (malformed). task_status_invalid_acks: ack entries of the kind that don't read."
            ),
        ),
        ("task_status_sequences", sequences),
    ])
}

/// Adds the task entries to `r9-vectors-push-hint`: text insertion before
/// the unlock entries (they sort after them), so every other byte stays. A
/// file that already has them is rewritten from the old fields.
#[test]
#[ignore = "writes the task_status push hint vectors"]
fn write_task_vectors() {
    let path = fixtures_dir().join("r9-vectors-push-hint.json");
    let mut text = std::fs::read_to_string(&path).unwrap();
    let anchor = "  \"unlock_cross_kind\": ";
    if let Some(start) = text.find("\n  \"task_status").map(|at| at + 1) {
        let end = text.find(anchor).unwrap();
        text.replace_range(start..end, "");
    }
    let fields = task_vectors(&Book::load());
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

/// `r9-vectors-push-hint`'s task entries: exactly what the core builds;
/// every hint verified by a client and by the relay, opened by its sender
/// only, its ack entry; each refused case's codes from the core's verifiers
/// and book; the relay ledger's verdicts over the sequences; each kind's
/// verifier refusing the others; the ack entries that don't read.
#[test]
fn the_push_hint_files_task_vectors() {
    let file = load("r9-vectors-push-hint");
    let book = Book::load();
    let v = Vectors::load();
    let log = log_l(&v);
    let now = now();
    for (key, value) in task_vectors(&book) {
        assert_eq!(
            file[key], value,
            "{key}: the file holds what the core builds"
        );
    }
    let hints: Vec<SignedObject> = file["task_status"]
        .as_array()
        .unwrap()
        .iter()
        .map(wire)
        .collect();
    let details = file["task_status_details"].as_array().unwrap();
    let acks = file["task_status_acks"].as_array().unwrap();
    for (i, h) in hints.iter().enumerate() {
        let d = &details[i];
        for verifier in [Verifier::Client, Verifier::Relay] {
            let hint = verify(h, &log, now, verifier);
            assert_eq!(hint.identity().to_ack(), acks[i], "task_status[{i}]");
            assert_eq!(hint.check_sealed(), Ok(()));
        }
        let hint = verify(h, &log, now, Verifier::Client);
        let device = d["device_id"].as_str().unwrap();
        let opened = hint
            .open(&book.provider, &KeyId::new(format!("{device}/enc")), device)
            .unwrap();
        assert_eq!(
            json!({"detail": opened.detail, "state": opened.state, "task_id": opened.task_id}),
            d["facts"]
        );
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
    for c in file["task_status_invalid"].as_array().unwrap() {
        let book_: Vec<SignedObject> = c["book"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| hints[i.as_u64().unwrap() as usize].clone())
            .collect();
        let at = c["now"].as_u64().unwrap();
        for (verifier, name) in [(Verifier::Client, "client"), (Verifier::Relay, "relay")] {
            assert_eq!(
                task_verdict(&wire(&c["hint"]), &log, at, verifier, &book_),
                c[name].as_str().unwrap(),
                "{} ({name})",
                c["name"]
            );
        }
    }
    for c in file["task_status_invalid_facts"].as_array().unwrap() {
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
    for s in file["task_status_sequences"].as_array().unwrap() {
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
    for c in file["task_status_cross_kind"].as_array().unwrap() {
        let source = &file[c["from"].as_str().unwrap()];
        let object = wire(match c.get("index") {
            Some(i) => &source[i.as_u64().unwrap() as usize],
            None => source,
        });
        let code = match c["verifier"].as_str().unwrap() {
            "approval" => Hint::verify(&object, &log, now, Verifier::Client).err(),
            "alert" => AlertHint::verify(&object, &log, now, Verifier::Client).err(),
            "unlock" => UnlockHint::verify(&object, &log, now, Verifier::Client).err(),
            "task" => TaskHint::verify(&object, &log, now, Verifier::Client).err(),
            other => panic!("{other}"),
        };
        assert_eq!(code.map(|r| r.code()), c["code"].as_str(), "{}", c["name"]);
    }
    for c in file["task_status_invalid_acks"].as_array().unwrap() {
        assert!(Identity::from_ack(&c["ack"]).is_err(), "{}", c["name"]);
    }
}
