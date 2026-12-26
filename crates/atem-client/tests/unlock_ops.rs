//! Unlock custody's ops on an r9 channel (row 4 of the custody build;
//! e2e-encryption.md "Unlock custody (#234)", "Unlock requests: the
//! carrier"; session-v1 R9.8; the wire agreed with Astation, #234
//! 7777373284 item 1): `unlock_get` → `unlock_pending`, `unlock_answer` →
//! `unlock_result`, their errors, the answer a resend repeats, who may call
//! them (`Need::Unlock`, a custodian at the host's committed head), through
//! the public API.
mod support;

use atem_client::channel::Principal;
use atem_client::custody::unlock::{
    Answer, Ask, AskedBy, DeniedCode, GrantCode, GrantRefusal, GrantWire, HeldKid, RequestRefusal,
    Step, UNLOCK_TTL_MS,
};
use atem_client::encoding::Hash32;
use atem_client::membership::{Action, Entry, HostNow, Membership, Role, RolesChange};
use atem_client::principal::{Authority, Need};
use atem_client::push::UnlockPlain;
use atem_client::session::r9::Incoming;
use atem_client::session::unlock::{
    AnswerBody, AnswerMemo, Denied, Final, KEEP_AFTER_EXPIRY_MS, MAX_REASON_BYTES, UNLOCK_FEATURE,
    UnlockAnswer, UnlockError, UnlockGet, UnlockOutcome, UnlockPending, UnlockResult, may_unlock,
    unlock_allowed, unlock_answer, unlock_get,
};
use atem_client::{KeyId, SignedObject};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use support::*;

const ID: &str = "aaaaaaaa-0000-4000-8000-0000000000e1";
const RE: &str = "aaaaaaaa-0000-4000-8000-0000000000e2";
const UNLOCK_ID: &str = "3f2a9c4e-8b1d-4e6f-9a7b-2c5d8e1f4a6b";
const OTHER_UNLOCK: &str = "7c1e5a2b-9d3f-4a8e-b6c4-1f2e3d4c5b6a";
const V5: &str = "6ba7b810-9dad-51d1-80b4-00c04fd430c8";

fn bytes(message: &Value) -> Vec<u8> {
    message.to_string().into_bytes()
}

/// `message` with `f` applied.
fn edited(message: &Value, f: &dyn Fn(&mut Value)) -> Value {
    let mut m = message.clone();
    f(&mut m);
    m
}

fn remove(m: &mut Value, key: &str) {
    m["data"].as_object_mut().unwrap().remove(key);
}

fn grant() -> GrantWire {
    GrantWire {
        statement: vec![1; 200],
        signature: vec![2; 64],
        encapped_key: vec![3; 32],
        ciphertext: vec![4; 48],
    }
}

fn request() -> Vec<u8> {
    b"an atem-unlock-request-v1 statement".to_vec()
}

fn person() -> Ask {
    Ask {
        by: AskedBy::Person,
        why: None,
        machine: None,
    }
}

/// The feature and who may send its ops.
#[test]
fn the_feature() {
    assert_eq!(UNLOCK_FEATURE, "host.unlock");
    assert!(unlock_allowed(&["host.unlock".to_owned()]));
    assert!(!unlock_allowed(&[
        "host.senders".to_owned(),
        "host.native_mail".to_owned()
    ]));
    assert!(!unlock_allowed(&[]));
}

/// `unlock_get{id, unlock_id}`: exactly those, each a lowercase UUID v4.
#[test]
fn unlock_get_is_read_exactly() {
    let message = unlock_get(ID, UNLOCK_ID);
    assert_eq!(
        message,
        json!({"type": "session", "data": {"v": 1, "op": "unlock_get", "id": ID, "unlock_id": UNLOCK_ID}})
    );
    assert_eq!(
        UnlockGet::decode(&bytes(&message)),
        Ok(UnlockGet {
            id: ID.into(),
            unlock_id: UNLOCK_ID.into()
        })
    );
    // The client classifies its own op as nothing it reads.
    assert_eq!(Incoming::parse(&bytes(&message)), Ok(Incoming::Other));
    for (what, m) in [
        (
            "an unknown field",
            edited(&message, &|m| m["data"]["extra"] = json!(1)),
        ),
        (
            "a request_id",
            edited(&message, &|m| m["data"]["request_id"] = json!(RE)),
        ),
        (
            "no unlock_id",
            edited(&message, &|m| remove(m, "unlock_id")),
        ),
        ("no id", edited(&message, &|m| remove(m, "id"))),
        (
            "an unlock_id of v5",
            edited(&message, &|m| m["data"]["unlock_id"] = json!(V5)),
        ),
        (
            "an upper-case unlock_id",
            edited(&message, &|m| {
                m["data"]["unlock_id"] = json!(UNLOCK_ID.to_uppercase())
            }),
        ),
        (
            "an id of v5",
            edited(&message, &|m| m["data"]["id"] = json!(V5)),
        ),
        ("v 2", edited(&message, &|m| m["data"]["v"] = json!(2))),
        (
            "another op",
            edited(&message, &|m| m["data"]["op"] = json!("unlock_answer")),
        ),
        (
            "another family",
            edited(&message, &|m| m["type"] = json!("terminal")),
        ),
        (
            "a null unlock_id",
            edited(&message, &|m| m["data"]["unlock_id"] = Value::Null),
        ),
    ] {
        assert!(UnlockGet::decode(&bytes(&m)).is_err(), "{what}");
    }
    let duplicate = format!(
        r#"{{"type":"session","data":{{"v":1,"op":"unlock_get","id":"{ID}","unlock_id":"{UNLOCK_ID}","unlock_id":"{OTHER_UNLOCK}"}}}}"#
    );
    assert!(UnlockGet::decode(duplicate.as_bytes()).is_err());
    assert!(UnlockGet::decode(b"not json").is_err());
}

/// `unlock_pending{re, unlock_id, request, signature, ask}`: the request's
/// exact bytes (1 byte to 1 KiB) and its 64-byte signature, standard base64,
/// and the unlock's `ask` (its forms: `tests/cred_requests.rs`).
#[test]
fn unlock_pending_is_read_exactly() {
    let pending = UnlockPending::new(RE, UNLOCK_ID, &request(), &[9; 64], person()).unwrap();
    let message = pending.to_json();
    let data = &message["data"];
    assert_eq!(message["type"], "session");
    assert_eq!(data["v"], 1);
    assert_eq!(data["op"], "unlock_pending");
    assert_eq!(data["re"], RE);
    assert_eq!(data["unlock_id"], UNLOCK_ID);
    assert_eq!(data["request"], STANDARD.encode(request()));
    assert_eq!(data["signature"], STANDARD.encode([9u8; 64]));
    assert_eq!(data["ask"], json!({"by": "person"}));
    assert_eq!(data.as_object().unwrap().len(), 8);
    assert_ne!(pending.id, RE, "an answer's own fresh id");
    let read = UnlockPending::from_data(data).unwrap();
    assert_eq!(read, pending);
    assert_eq!(read.request_hash(), Hash32::of(&request()));
    assert!(read.matches(&UnlockPlain {
        request_hash: Hash32::of(&request())
    }));
    assert!(!read.matches(&UnlockPlain {
        request_hash: Hash32::of(b"another")
    }));
    // It answers its own get, nothing else.
    let get = UnlockGet {
        id: RE.into(),
        unlock_id: UNLOCK_ID.into(),
    };
    assert!(read.answers(&get));
    for other in [
        UnlockGet {
            id: ID.into(),
            unlock_id: UNLOCK_ID.into(),
        },
        UnlockGet {
            id: RE.into(),
            unlock_id: OTHER_UNLOCK.into(),
        },
    ] {
        assert!(!read.answers(&other));
    }
    assert!(matches!(
        Incoming::parse(&bytes(&message)),
        Ok(Incoming::UnlockPending(p)) if *p == pending
    ));
    // At the bounds.
    assert!(UnlockPending::new(RE, UNLOCK_ID, &[7; 1024], &[9; 64], person()).is_ok());
    assert!(UnlockPending::new(RE, UNLOCK_ID, &[7; 1025], &[9; 64], person()).is_err());
    assert!(UnlockPending::new(RE, UNLOCK_ID, &[], &[9; 64], person()).is_err());
    assert!(UnlockPending::new(RE, V5, &request(), &[9; 64], person()).is_err());
    assert!(UnlockPending::new("re", UNLOCK_ID, &request(), &[9; 64], person()).is_err());
    // An `ask` its reader would refuse isn't written.
    for (ask, field) in [
        (
            Ask {
                by: AskedBy::Session {
                    session_id: "ses-1".into(),
                },
                ..person()
            },
            "session_id",
        ),
        (
            Ask {
                why: Some(" ".into()),
                ..person()
            },
            "why",
        ),
    ] {
        assert_eq!(
            UnlockPending::new(RE, UNLOCK_ID, &request(), &[9; 64], ask),
            Err(field)
        );
    }
    let at_bound = UnlockPending::new(RE, UNLOCK_ID, &[7; 1024], &[9; 64], person()).unwrap();
    assert!(UnlockPending::from_data(&at_bound.to_json()["data"]).is_ok());
    for (what, m) in [
        (
            "an unknown field",
            edited(&message, &|m| m["data"]["extra"] = json!(1)),
        ),
        ("no re", edited(&message, &|m| remove(m, "re"))),
        (
            "no signature",
            edited(&message, &|m| remove(m, "signature")),
        ),
        ("no ask", edited(&message, &|m| remove(m, "ask"))),
        (
            "an ask of nobody",
            edited(&message, &|m| m["data"]["ask"] = json!({})),
        ),
        (
            "a request_id",
            edited(&message, &|m| m["data"]["request_id"] = json!(RE)),
        ),
        (
            "an empty request",
            edited(&message, &|m| m["data"]["request"] = json!("")),
        ),
        (
            "a request over 1 KiB",
            edited(&message, &|m| {
                m["data"]["request"] = json!(STANDARD.encode([7u8; 1025]))
            }),
        ),
        (
            "a 63-byte signature",
            edited(&message, &|m| {
                m["data"]["signature"] = json!(STANDARD.encode([9u8; 63]))
            }),
        ),
        (
            "a 65-byte signature",
            edited(&message, &|m| {
                m["data"]["signature"] = json!(STANDARD.encode([9u8; 65]))
            }),
        ),
        (
            "base64url",
            edited(&message, &|m| {
                m["data"]["signature"] = json!(URL_SAFE_NO_PAD.encode([0xfbu8; 64]))
            }),
        ),
        (
            "no padding",
            edited(&message, &|m| {
                let t = STANDARD.encode([9u8; 64]);
                m["data"]["signature"] = json!(t.trim_end_matches('='));
            }),
        ),
        (
            "non-canonical padding bits",
            edited(&message, &|m| {
                // 64 bytes end in one byte and "==": the character before them
                // carries 2 bits of it and 4 that must be zero; set one.
                const ALPHABET: &[u8] =
                    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
                let mut chars: Vec<u8> = STANDARD.encode([9u8; 64]).into_bytes();
                let at = chars.len() - 3;
                let index = ALPHABET.iter().position(|c| *c == chars[at]).unwrap();
                chars[at] = ALPHABET[index | 1];
                let changed = String::from_utf8(chars).unwrap();
                assert!(STANDARD.decode(&changed).is_err());
                m["data"]["signature"] = json!(changed);
            }),
        ),
        (
            "an unlock_id of v5",
            edited(&message, &|m| m["data"]["unlock_id"] = json!(V5)),
        ),
        (
            "another op",
            edited(&message, &|m| m["data"]["op"] = json!("unlock_result")),
        ),
    ] {
        assert!(UnlockPending::from_data(&m["data"]).is_err(), "{what}");
    }
}

/// `unlock_answer{id, unlock_id, grant | denied}`, exactly one of the two:
/// `grant` today's `unlockGrant` shape, `denied{code, reason, revoked?,
/// held?}`.
#[test]
fn unlock_answer_is_read_exactly() {
    let granted = unlock_answer(ID, UNLOCK_ID, &AnswerBody::Grant(grant()));
    assert_eq!(
        granted,
        json!({"type": "session", "data": {"v": 1, "op": "unlock_answer", "id": ID, "unlock_id": UNLOCK_ID, "grant": grant().to_json()}})
    );
    let read = UnlockAnswer::decode(&bytes(&granted)).unwrap();
    assert_eq!(
        read,
        UnlockAnswer {
            id: ID.into(),
            unlock_id: UNLOCK_ID.into(),
            body: AnswerBody::Grant(grant()),
        }
    );
    assert_eq!(read.to_json(), granted);

    let held = HeldKid {
        storage_kid: "4e5f6a7b".into(),
        epoch: 1,
    };
    let denial = Denied::new(
        DeniedCode::StorageKidNotCurrent,
        "the copy is of another kid",
    )
    .unwrap()
    .with_held(held.clone());
    let denied = unlock_answer(ID, UNLOCK_ID, &AnswerBody::Denied(denial.clone()));
    assert_eq!(
        denied["data"]["denied"],
        json!({"code": "storage_kid_not_current", "reason": "the copy is of another kid", "held": {"storage_kid": "4e5f6a7b", "epoch": 1}})
    );
    let read = UnlockAnswer::decode(&bytes(&denied)).unwrap();
    assert_eq!(read.body, AnswerBody::Denied(denial.clone()));
    assert_eq!(
        denial.answer(),
        Answer::Denied {
            code: DeniedCode::StorageKidNotCurrent,
            revoked: false,
            held: Some(held)
        }
    );
    let owner = Denied::new(DeniedCode::OwnerDenied, "Denied on dev-mac")
        .unwrap()
        .with_revoked(true);
    let read = UnlockAnswer::decode(&bytes(&unlock_answer(
        ID,
        UNLOCK_ID,
        &AnswerBody::Denied(owner.clone()),
    )))
    .unwrap();
    assert_eq!(read.body, AnswerBody::Denied(owner.clone()));
    assert!(owner.revoked());
    assert_eq!(
        owner.answer(),
        Answer::Denied {
            code: DeniedCode::OwnerDenied,
            revoked: true,
            held: None
        }
    );
    // `revoked: false` is kept as sent (a resend repeats its bytes).
    let explicit = edited(&denied, &|m| m["data"]["denied"]["revoked"] = json!(false));
    let read = UnlockAnswer::decode(&bytes(&explicit)).unwrap();
    assert_eq!(read.to_json(), explicit);

    // A custodian's own refusal, as its checks give it.
    let refusal = RequestRefusal::new(DeniedCode::NoCustody, "no copy for host-a");
    assert_eq!(
        Denied::of(&refusal),
        Denied::new(DeniedCode::NoCustody, "no copy for host-a").unwrap()
    );

    for (what, m) in [
        (
            "both",
            edited(&granted, &|m| {
                m["data"]["denied"] = denied["data"]["denied"].clone()
            }),
        ),
        ("neither", edited(&granted, &|m| remove(m, "grant"))),
        (
            "an unknown field",
            edited(&granted, &|m| m["data"]["extra"] = json!(1)),
        ),
        (
            "a request_id",
            edited(&granted, &|m| m["data"]["request_id"] = json!(RE)),
        ),
        (
            "no unlock_id",
            edited(&granted, &|m| remove(m, "unlock_id")),
        ),
        (
            "an unlock_id of v5",
            edited(&granted, &|m| m["data"]["unlock_id"] = json!(V5)),
        ),
        (
            "an id of v5",
            edited(&granted, &|m| m["data"]["id"] = json!(V5)),
        ),
        (
            "a grant with more",
            edited(&granted, &|m| m["data"]["grant"]["extra"] = json!(1)),
        ),
        (
            "a grant without its statement",
            edited(&granted, &|m| {
                m["data"]["grant"]["grant"]
                    .as_object_mut()
                    .unwrap()
                    .remove("statement");
            }),
        ),
        (
            "a grant in base64url",
            edited(&granted, &|m| {
                m["data"]["grant"]["encapped_key"] = json!(URL_SAFE_NO_PAD.encode([0xfbu8; 32]))
            }),
        ),
        (
            "a null grant",
            edited(&granted, &|m| m["data"]["grant"] = Value::Null),
        ),
        (
            "an unknown code",
            edited(&denied, &|m| m["data"]["denied"]["code"] = json!("busy")),
        ),
        (
            "a host's grant code",
            edited(&denied, &|m| {
                m["data"]["denied"]["code"] = json!("signer_unknown")
            }),
        ),
        (
            "no code",
            edited(&denied, &|m| {
                m["data"]["denied"].as_object_mut().unwrap().remove("code");
            }),
        ),
        (
            "no reason",
            edited(&denied, &|m| {
                m["data"]["denied"]
                    .as_object_mut()
                    .unwrap()
                    .remove("reason");
            }),
        ),
        (
            "a denied with more",
            edited(&denied, &|m| m["data"]["denied"]["text"] = json!("x")),
        ),
        (
            "revoked not a boolean",
            edited(&denied, &|m| m["data"]["denied"]["revoked"] = json!("true")),
        ),
        (
            "held with more",
            edited(&denied, &|m| m["data"]["denied"]["held"]["at"] = json!(1)),
        ),
        (
            "held's kid in upper case",
            edited(&denied, &|m| {
                m["data"]["denied"]["held"]["storage_kid"] = json!("4E5F6A7B")
            }),
        ),
        (
            "held at epoch 0",
            edited(&denied, &|m| {
                m["data"]["denied"]["held"]["epoch"] = json!(0)
            }),
        ),
        (
            "a null held",
            edited(&denied, &|m| m["data"]["denied"]["held"] = Value::Null),
        ),
    ] {
        assert!(UnlockAnswer::decode(&bytes(&m)).is_err(), "{what}");
    }
}

/// `reason`: 1 to 256 bytes of UTF-8, not blank, no control, format, line or
/// paragraph separator character (the service-text rule, `service_text_ok`;
/// agreed with Astation, #234 7777373284).
#[test]
fn a_denials_reason_is_service_text() {
    assert_eq!(MAX_REASON_BYTES, 256);
    let ok = ["x", "Denied on dev-mac", "拒否されました", &"é".repeat(128)];
    for reason in ok {
        assert!(
            Denied::new(DeniedCode::OwnerDenied, reason).is_ok(),
            "{reason}"
        );
    }
    assert_eq!("é".repeat(128).len(), 256);
    let refused = [
        String::new(),
        "x".repeat(257),
        format!("{}x", "é".repeat(128)),
        "   ".into(),
        "\u{a0}\u{3000}".into(),
        "line\nbreak".into(),
        "tab\there".into(),
        "nul\0".into(),
        "bell\u{7}".into(),
        "c1\u{85}".into(),
        "bidi\u{202e}".into(),
        "zero\u{200b}width".into(),
        "bom\u{feff}".into(),
        "line\u{2028}sep".into(),
        "para\u{2029}sep".into(),
    ];
    for reason in &refused {
        assert!(
            Denied::new(DeniedCode::OwnerDenied, reason).is_err(),
            "{reason:?}"
        );
        let wire = json!({"type": "session", "data": {
            "v": 1, "op": "unlock_answer", "id": ID, "unlock_id": UNLOCK_ID,
            "denied": {"code": "owner_denied", "reason": reason},
        }});
        assert!(UnlockAnswer::decode(&bytes(&wire)).is_err(), "{reason:?}");
    }
    // A refusal whose reason isn't service text is sent with its code as
    // the reason.
    let refusal = RequestRefusal::new(DeniedCode::Time, "a\nb");
    assert_eq!(Denied::of(&refusal).reason, "time");
}

/// A resend of an answer (a fresh `id`, its fields in any order) is the same
/// answer; any other byte makes another. Agreed with Astation, #234
/// 7777373284: a byte-identical resend gets the outcome its first copy got.
#[test]
fn a_resend_is_the_same_answer() {
    let denial = Denied::new(DeniedCode::NoCustody, "no copy").unwrap();
    let first = unlock_answer(ID, UNLOCK_ID, &AnswerBody::Denied(denial.clone()));
    let first = UnlockAnswer::decode(&bytes(&first)).unwrap();
    let resend = format!(
        r#"{{"data":{{"denied":{{"reason":"no copy","code":"no_custody"}},"unlock_id":"{UNLOCK_ID}","op":"unlock_answer","id":"{RE}","v":1}},"type":"session"}}"#
    );
    let resend = UnlockAnswer::decode(resend.as_bytes()).unwrap();
    assert_ne!(first.id, resend.id);
    assert_eq!(first.digest(), resend.digest());
    for (what, other) in [
        (
            "another reason",
            unlock_answer(
                ID,
                UNLOCK_ID,
                &AnswerBody::Denied(Denied::new(DeniedCode::NoCustody, "no copy.").unwrap()),
            ),
        ),
        (
            "another unlock",
            unlock_answer(ID, OTHER_UNLOCK, &AnswerBody::Denied(denial.clone())),
        ),
        (
            "revoked: false spelled out",
            edited(
                &unlock_answer(ID, UNLOCK_ID, &AnswerBody::Denied(denial.clone())),
                &|m| m["data"]["denied"]["revoked"] = json!(false),
            ),
        ),
        (
            "a grant",
            unlock_answer(ID, UNLOCK_ID, &AnswerBody::Grant(grant())),
        ),
    ] {
        let other = UnlockAnswer::decode(&bytes(&other)).unwrap();
        assert_ne!(first.digest(), other.digest(), "{what}");
    }
}

/// `unlock_result{re, unlock_id, outcome}`: `accepted`, `recorded`,
/// `refused` or `ended`.
#[test]
fn unlock_result_is_read_exactly() {
    assert_eq!(
        UnlockOutcome::ALL.map(UnlockOutcome::as_str),
        ["accepted", "recorded", "refused", "ended"]
    );
    for outcome in UnlockOutcome::ALL {
        let result = UnlockResult::new(RE, UNLOCK_ID, outcome).unwrap();
        let message = result.to_json();
        let data = &message["data"];
        assert_eq!(data["op"], "unlock_result");
        assert_eq!(data["re"], RE);
        assert_eq!(data["unlock_id"], UNLOCK_ID);
        assert_eq!(data["outcome"], outcome.as_str());
        assert_eq!(data.as_object().unwrap().len(), 6);
        assert_eq!(UnlockResult::from_data(data), Ok(result.clone()));
        assert!(matches!(
            Incoming::parse(&bytes(&message)),
            Ok(Incoming::UnlockResult(r)) if r == result
        ));
        assert_eq!(UnlockOutcome::of_str(outcome.as_str()), Some(outcome));
    }
    let result = UnlockResult::new(RE, UNLOCK_ID, UnlockOutcome::Recorded).unwrap();
    let answer = UnlockAnswer {
        id: RE.into(),
        unlock_id: UNLOCK_ID.into(),
        body: AnswerBody::Grant(grant()),
    };
    assert!(result.answers(&answer));
    assert!(!result.answers(&UnlockAnswer {
        id: ID.into(),
        ..answer.clone()
    }));
    assert!(!result.answers(&UnlockAnswer {
        unlock_id: OTHER_UNLOCK.into(),
        ..answer
    }));
    let message = result.to_json();
    for (what, m) in [
        (
            "an unknown outcome",
            edited(&message, &|m| m["data"]["outcome"] = json!("granted")),
        ),
        (
            "an outcome in capitals",
            edited(&message, &|m| m["data"]["outcome"] = json!("RECORDED")),
        ),
        ("no outcome", edited(&message, &|m| remove(m, "outcome"))),
        ("no re", edited(&message, &|m| remove(m, "re"))),
        (
            "an unknown field",
            edited(&message, &|m| m["data"]["reason"] = json!("x")),
        ),
        (
            "a request_id",
            edited(&message, &|m| m["data"]["request_id"] = json!(RE)),
        ),
        (
            "an unlock_id of v5",
            edited(&message, &|m| m["data"]["unlock_id"] = json!(V5)),
        ),
    ] {
        assert!(UnlockResult::from_data(&m["data"]).is_err(), "{what}");
        assert!(Incoming::parse(&bytes(&m)).is_err(), "{what}");
    }
    // What the run did with an answer is its outcome: an end the answer's
    // own (a grant, or the owner's denial), a refusal recorded, or an
    // unlock that had ended.
    assert_eq!(UnlockOutcome::of_step(Step::Ended), UnlockOutcome::Accepted);
    assert_eq!(
        UnlockOutcome::of_step(Step::Recorded),
        UnlockOutcome::Recorded
    );
    assert_eq!(UnlockOutcome::of_step(Step::Closed), UnlockOutcome::Ended);
}

/// The refusals: session-v1 §7's `error{re, code, detail?}`.
#[test]
fn the_refusals() {
    for (error, code) in [
        (UnlockError::Forbidden, "forbidden"),
        (UnlockError::StaleTarget, "stale_target"),
        (
            UnlockError::InvalidRequest("not an unlock_get message"),
            "invalid_request",
        ),
        (UnlockError::UnsupportedVersion, "unsupported_version"),
    ] {
        let e = error.to_error(Some(ID));
        assert_eq!(e.code, code);
        assert_eq!(e.re.as_deref(), Some(ID));
        assert!(e.id.is_some(), "every session message has an id");
        let detail = e.detail.clone().unwrap();
        assert!(!detail.is_empty());
        let read = atem_client::session::r9::SessionError::from_data(&e.to_json()["data"]).unwrap();
        assert_eq!(read, e);
    }
    assert_eq!(
        UnlockError::UnsupportedVersion
            .to_error(None)
            .detail
            .as_deref(),
        Some("host.unlock is not advertised")
    );
    assert_eq!(
        UnlockError::InvalidRequest("not an unlock_get message")
            .to_error(None)
            .detail
            .as_deref(),
        Some("not an unlock_get message")
    );
}

/// The host keeps each custodian's distinct answers to an unlock with their
/// first outcomes: a resend gets it again (so a lost `unlock_result` doesn't
/// read as `ended`); another custodian's identical answer is its own; the
/// first outcome stays however often the answer comes again.
#[test]
fn the_memo_of_first_outcomes() {
    let mut memo = AnswerMemo::new();
    memo.asked(UNLOCK_ID, EXPIRES);
    memo.asked(OTHER_UNLOCK, EXPIRES);
    let a = denial(UNLOCK_ID, "no copy");
    assert_eq!(memo.first("dev-mac", &a), None);
    assert!(memo.record("dev-mac", &a, Final::of_step(Step::Recorded)));
    assert_eq!(
        memo.first("dev-mac", &denial(UNLOCK_ID, "no copy")),
        Some(UnlockOutcome::Recorded)
    );
    for _ in 0..10 {
        assert!(!memo.record("dev-mac", &a, Final::of_step(Step::Closed)));
    }
    assert_eq!(memo.first("dev-mac", &a), Some(UnlockOutcome::Recorded));
    assert_eq!(memo.first("dev-phone", &a), None, "another custodian");
    assert_eq!(memo.first("dev-mac", &denial(UNLOCK_ID, "none")), None);
    assert_eq!(
        memo.first("dev-mac", &denial(OTHER_UNLOCK, "no copy")),
        None
    );
    // At most 8 kept per custodian and unlock, the oldest dropped first.
    for n in 0..8 {
        memo.record(
            "dev-mac",
            &denial(UNLOCK_ID, &format!("reason {n}")),
            Final::of_step(Step::Recorded),
        );
    }
    assert_eq!(memo.first("dev-mac", &a), None, "the oldest went");
    assert_eq!(
        memo.first("dev-mac", &denial(UNLOCK_ID, "reason 0")),
        Some(UnlockOutcome::Recorded)
    );
    // Nothing is recorded for an unlock the host never asked about.
    let stray = denial("0b1c2d3e-4f50-4a61-8b72-c3d4e5f60718", "no copy");
    assert!(!memo.record("dev-mac", &stray, Final::of_step(Step::Recorded)));
    assert_eq!(memo.first("dev-mac", &stray), None);
}

const EXPIRES: u64 = 1_793_264_450_000;

fn denial(unlock_id: &str, reason: &str) -> UnlockAnswer {
    let message = unlock_answer(
        &atem_client::session::new_id(),
        unlock_id,
        &AnswerBody::Denied(Denied::new(DeniedCode::NoCustody, reason).unwrap()),
    );
    UnlockAnswer::decode(&bytes(&message)).unwrap()
}

fn grant_answer(unlock_id: &str) -> UnlockAnswer {
    let message = unlock_answer(
        &atem_client::session::new_id(),
        unlock_id,
        &AnswerBody::Grant(grant()),
    );
    UnlockAnswer::decode(&bytes(&message)).unwrap()
}

/// I1 (row 4's review): an unlock the host asked about stays known, with its
/// memo, until its `expires_at` + 300 s, whatever ended it: a resend of the
/// grant that ended it gets `accepted`, another custodian's late answer is
/// judged `ended`, never `stale_target`; only then does the memo let it go.
#[test]
fn an_unlock_and_its_memo_outlive_the_run_until_expiry_plus_300_s() {
    let mut memo = AnswerMemo::new();
    assert!(!memo.knows(UNLOCK_ID, 0), "never asked: stale_target");
    memo.asked(UNLOCK_ID, EXPIRES);
    let granted = grant_answer(UNLOCK_ID);
    // The grant ended the run at once; its result was lost.
    let ended_at = EXPIRES - 290_000;
    assert!(memo.record("dev-mac", &granted, Final::of_step(Step::Ended)));
    memo.prune(ended_at);
    for now in [ended_at, EXPIRES, EXPIRES + KEEP_AFTER_EXPIRY_MS - 1] {
        memo.prune(now);
        assert!(memo.knows(UNLOCK_ID, now), "at {now}");
        // The resend, a fresh id: the first copy's outcome.
        let resend = UnlockAnswer {
            id: atem_client::session::new_id(),
            ..granted.clone()
        };
        assert_eq!(
            memo.first("dev-mac", &resend),
            Some(UnlockOutcome::Accepted)
        );
        // Another custodian's late answer: known, so judged (`ended`).
        assert_eq!(memo.first("dev-phone", &denial(UNLOCK_ID, "late")), None);
    }
    assert!(memo.record(
        "dev-phone",
        &denial(UNLOCK_ID, "late"),
        Final::of_step(Step::Closed)
    ));
    assert_eq!(
        memo.first("dev-phone", &denial(UNLOCK_ID, "late")),
        Some(UnlockOutcome::Ended)
    );
    // From expires_at + 300 s: unknown, and pruned with its answers.
    let gone = EXPIRES + KEEP_AFTER_EXPIRY_MS;
    assert_eq!(KEEP_AFTER_EXPIRY_MS, 300_000);
    assert!(!memo.knows(UNLOCK_ID, gone));
    memo.prune(gone);
    assert_eq!(memo.first("dev-mac", &granted), None);
    assert!(memo.is_empty());
    // A later `asked` for one unlock keeps the later time.
    memo.asked(UNLOCK_ID, EXPIRES);
    memo.asked(UNLOCK_ID, EXPIRES - 100_000);
    assert!(memo.knows(UNLOCK_ID, EXPIRES + KEEP_AFTER_EXPIRY_MS - 1));
}

/// Only a final judgement goes into the memo: a grant refused by its own
/// bytes (a `GrantRefusal` is the witness) is `refused` again on its
/// resend; a host failure, having no judgement, records nothing, so the
/// resend is judged afresh.
#[test]
fn the_memo_keeps_final_judgements_only() {
    let mut memo = AnswerMemo::new();
    memo.asked(UNLOCK_ID, EXPIRES);
    let bad = grant_answer(UNLOCK_ID);
    // The cred agent was unavailable: nothing recorded, nothing kept.
    assert_eq!(memo.first("dev-mac", &bad), None);
    // Judged: step 1 refused it.
    let refusal = GrantRefusal::new(GrantCode::Malformed, "not a v2 grant");
    assert_eq!(Final::refused(&refusal).outcome(), UnlockOutcome::Refused);
    assert!(memo.record("dev-mac", &bad, Final::refused(&refusal)));
    assert_eq!(memo.first("dev-mac", &bad), Some(UnlockOutcome::Refused));
    for (step, outcome) in [
        (Step::Ended, UnlockOutcome::Accepted),
        (Step::Recorded, UnlockOutcome::Recorded),
        (Step::Closed, UnlockOutcome::Ended),
    ] {
        assert_eq!(Final::of_step(step).outcome(), outcome);
    }
}

/// R37 as reviewed (M6): the answer that ended the unlock is never evicted,
/// however many other answers its custodian sends after it.
#[test]
fn the_answer_that_ended_the_unlock_stays() {
    let mut memo = AnswerMemo::new();
    memo.asked(UNLOCK_ID, EXPIRES);
    memo.record(
        "dev-mac",
        &denial(UNLOCK_ID, "first"),
        Final::of_step(Step::Recorded),
    );
    let granted = grant_answer(UNLOCK_ID);
    memo.record("dev-mac", &granted, Final::of_step(Step::Ended));
    for n in 0..20 {
        memo.record(
            "dev-mac",
            &denial(UNLOCK_ID, &format!("after {n}")),
            Final::of_step(Step::Closed),
        );
    }
    assert_eq!(
        memo.first("dev-mac", &granted),
        Some(UnlockOutcome::Accepted)
    );
    assert_eq!(memo.first("dev-mac", &denial(UNLOCK_ID, "first")), None);
    assert_eq!(
        memo.first("dev-mac", &denial(UNLOCK_ID, "after 19")),
        Some(UnlockOutcome::Ended)
    );
    assert_eq!(memo.first("dev-mac", &denial(UNLOCK_ID, "after 12")), None);
    assert_eq!(
        memo.first("dev-mac", &denial(UNLOCK_ID, "after 13")),
        Some(UnlockOutcome::Ended)
    );
}

/// R39 (Atem's reading, for Astation's agreement): the same JSON content is
/// the same answer, whatever its key order, white space or string escapes,
/// and two answers have the same digest exactly when the host reads the
/// same fields from them: nothing different can parse equal.
#[test]
fn the_same_content_is_the_same_answer_and_nothing_else_is() {
    let g = grant().to_json();
    let statement = g["grant"]["statement"].as_str().unwrap();
    let escaped = statement.replace('/', "\\/").replace('A', "\\u0041");
    let base = format!(
        r#"{{"type":"session","data":{{"v":1,"op":"unlock_answer","id":"{ID}","unlock_id":"{UNLOCK_ID}","denied":{{"code":"no_custody","reason":"no copy/here","held":{{"storage_kid":"4e5f6a7b","epoch":1}}}}}}}}"#
    );
    let same = [
        format!(
            "{{ \"data\" : {{ \"denied\" : {{ \"held\":{{\"epoch\":1,\"storage_kid\":\"4e5f6a7b\"}}, \"reason\":\"no copy\\/here\", \"code\":\"no_custody\" }},\n \"unlock_id\":\"{UNLOCK_ID}\", \"op\":\"unlock_answer\", \"id\":\"{RE}\", \"v\":1 }}, \"type\":\"session\" }}"
        ),
        base.replace("no copy/here", "no \\u0063opy/here"),
    ];
    let differ = [
        base.replace("no copy/here", "no copy/here."),
        base.replace("\"epoch\":1", "\"epoch\":2"),
        base.replace("no_custody", "time"),
        base.replace(UNLOCK_ID, OTHER_UNLOCK),
        base.replace("\"epoch\":1}}}}", "\"epoch\":1},\"revoked\":false}}}"),
        base.replace("no copy/here", "no copy/here\u{e9}"),
        base.replace("no copy/here", "no copy/here\u{65}\u{301}"),
    ];
    let read = |text: &str| UnlockAnswer::decode(text.as_bytes()).unwrap();
    let first = read(&base);
    for text in &same {
        let other = read(text);
        assert_eq!(other.digest(), first.digest(), "{text}");
        assert_eq!(
            (&other.unlock_id, &other.body),
            (&first.unlock_id, &first.body),
            "the host reads the same fields: {text}"
        );
    }
    for text in &differ {
        let other = read(text);
        assert_ne!(other.digest(), first.digest(), "{text}");
        assert_ne!(
            (&other.unlock_id, &other.body),
            (&first.unlock_id, &first.body)
        );
    }
    // A grant with escapes in its base64 is the same grant.
    let granted = format!(
        r#"{{"type":"session","data":{{"v":1,"op":"unlock_answer","id":"{ID}","unlock_id":"{UNLOCK_ID}","grant":{}}}}}"#,
        g
    );
    let escaped_grant = granted.replace(statement, &escaped);
    assert_ne!(escaped_grant, granted);
    assert_eq!(read(&escaped_grant).digest(), read(&granted).digest());
    assert_eq!(read(&escaped_grant).body, read(&granted).body);
    // What doesn't parse can't be the same: floats, duplicate keys, other
    // base64 of the same bytes.
    for text in [
        base.replace("\"epoch\":1", "\"epoch\":1.0"),
        base.replace("\"epoch\":1", "\"epoch\":1e0"),
        base.replace(
            "\"code\":\"no_custody\"",
            "\"code\":\"no_custody\",\"code\":\"time\"",
        ),
    ] {
        assert!(UnlockAnswer::decode(text.as_bytes()).is_err(), "{text}");
    }
}

// --------------------------------------------- who may call them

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
fn custody_list(head: usize) -> Membership {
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
    Membership::verify_chain(ACCOUNT, &genesis_hash(), &entries[..head], &now)
        .unwrap()
        .membership
}

fn native(id: &str) -> Principal {
    Principal::Native {
        device_id: id.into(),
    }
}

/// `unlock_get` and `unlock_answer` need `Need::Unlock`: a native member
/// (the channel's check), then a custodian at the host's committed head (the
/// host's, when it handles the request: `may_unlock`).
#[test]
fn only_a_custodian_may_call_them() {
    for op in ["unlock_get", "unlock_answer"] {
        assert_eq!(
            Need::of_request("session", &json!({"op": op})),
            Ok(Need::Unlock)
        );
    }
    for op in ["unlock_pending", "unlock_result"] {
        assert!(Need::of_request("session", &json!({"op": op})).is_err());
    }
    let v = Vectors::load();
    let log = log_l(&v);
    let now = HostNow {
        wall_ms: 1_793_264_001_000,
        mono_ms: 1_000,
        boot_id: "boot-1".into(),
    };
    let authority =
        |p: Principal| Authority::resolve(&log, &p, None, "host-a", 1, &now, &|_| false).unwrap();
    assert!(authority(native("dev-phone")).allows(Need::Unlock));
    let bot = Principal::Service {
        device_id: "svc-discord".into(),
    };
    assert!(!authority(bot.clone()).allows(Need::Unlock));

    // At the custody chain's heads: dev-phone is a custodian at 7, demoted
    // at 8, again at 11; dev-desk (an Ed25519 manager) never; dev-newmac
    // from 13; dev-ipad removed; a service never.
    let at = |head| custody_list(head);
    assert!(may_unlock(&at(7), &native("dev-mac")));
    assert!(may_unlock(&at(7), &native("dev-phone")));
    assert!(!may_unlock(&at(8), &native("dev-phone")));
    assert!(may_unlock(&at(11), &native("dev-phone")));
    assert!(!may_unlock(&at(7), &native("dev-desk")));
    assert!(!may_unlock(&at(12), &native("dev-newmac")));
    assert!(may_unlock(&at(13), &native("dev-newmac")));
    assert!(!may_unlock(&at(7), &native("dev-ipad")));
    assert!(!may_unlock(&at(7), &native("dev-nobody")));
    assert!(!may_unlock(&at(7), &bot));
    // A frozen list (a fork): nobody, fail closed.
    let book = Book::load();
    let body = at(6).draft(
        "dev-mac",
        1_793_264_500_000,
        &Action::SetRoles {
            device_id: "dev-phone".into(),
            change: RolesChange::Native([Role::Control, Role::View].into_iter().collect()),
        },
    );
    let sibling = SignedObject::sign(&book.provider, &KeyId::new("dev-mac/auth"), body).unwrap();
    let now = HostNow {
        wall_ms: 1_793_264_500_000,
        mono_ms: 1_000,
        boot_id: "boot-1".into(),
    };
    let frozen = at(7).evaluate_objects(&[sibling], &now).next;
    assert!(frozen.frozen().is_some());
    assert!(!may_unlock(&frozen, &native("dev-mac")));
    let _ = UNLOCK_TTL_MS;
}
