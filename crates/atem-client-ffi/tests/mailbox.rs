//! Host senders' mailbox calls through the bindings (host-work-v1 §11.5;
//! `r9-vectors-mailbox-calls`), as Astation's `:8080` proxy and a Station
//! builder use them: every golden read back to its fields by its
//! direction's reader (a put's body field by field, each object as its
//! exact text as received) and refused by the other's, every invalid text
//! and bound with its code, `heads` with and without the host's mailbox
//! and its native mailbox, the known `object_hash` answers (natives'
//! objects too), every native's put of the scenarios read as one, and
//! correlation: each answer of the scenarios against the call it answers,
//! and the first field that differs. The vectors' `put_checks` are the
//! Station's `native_put_check`, in the `atem-client` crate it links, not
//! the bindings: its runner is the crate's (`tests/mailbox_calls.rs`).
#![cfg(feature = "uniffi")]

#[path = "../../atem-client/tests/support/mod.rs"]
#[allow(unused_imports)]
mod support;

use std::collections::BTreeSet;

use atem_client_ffi::AtemError;
use atem_client_ffi::items::ItemKind;
use atem_client_ffi::mailbox::{
    MailBodyData, MailObjectType, NativeBodyData, RelayMailboxToHost, RelayMailboxToStation,
    RelayMailboxVerdict, RelayPutRefusal, mailbox_object_hash, relay_mailbox_answers,
    relay_mailbox_decode_to_host, relay_mailbox_decode_to_station,
};
use atem_client_ffi::station::{
    relay_control_sync_refused, relay_decode_to_host, relay_decode_to_host_with,
    relay_decode_to_station,
};
use atem_client_ffi::types::{RelayAccept, RelayMailboxHead, RelayRefusalCode, RelayToHost};
use serde_json::{Value, json};
use support::*;

const FILE: &str = "r9-vectors-mailbox-calls";

/// Lowercase UUID v4s no vector uses.
const OTHER: &str = "b06daa5d-9f48-4512-8a98-c6d98b159d8e";
const OTHER_2: &str = "3e9fd05f-183e-4b70-be0e-3ffa66120f48";

fn code(e: AtemError) -> String {
    e.code()
}

fn s(v: &Value) -> String {
    v.as_str().unwrap().to_owned()
}

fn parsed(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

/// A case's text: `wire`, or its `wire_fill` recipe (`prefix`, `count`
/// times `fill`, `suffix`).
fn wire_of(case: &Value) -> String {
    match case.get("wire_fill") {
        Some(fill) => {
            let text = format!(
                "{}{}{}",
                s(&fill["prefix"]),
                s(&fill["fill"]).repeat(fill["count"].as_u64().unwrap() as usize),
                s(&fill["suffix"])
            );
            assert_eq!(text.len() as u64, fill["bytes"].as_u64().unwrap());
            text
        }
        None => s(&case["wire"]),
    }
}

/// The body as the wire writes it, from the record: every field of the
/// record compared with the object's own.
fn body_json(b: &MailBodyData) -> Value {
    let mut body = json!({
        "type": match b.kind {
            MailObjectType::AtemEnvelope => "atem-envelope",
            MailObjectType::AtemResult => "atem-result",
        },
        "v": 1,
        "account_id": b.account_id,
        "genesis_hash": b.genesis_hash,
        "sender": {"host_id": b.sender.host_id, "host_trust_gen": b.sender.host_trust_gen},
        "recipient": {
            "host_id": b.recipient.host_id,
            "host_trust_gen": b.recipient.host_trust_gen,
            "enc_kid": b.enc_kid,
        },
        "id": b.id,
        "created_at": b.created_at,
        "expires_at": b.expires_at,
        "signed_at_head": {"seq": b.signed_at_head.seq, "hash": b.signed_at_head.hash},
        "sealed_hash": b.sealed_hash,
    });
    if let Some(item) = &b.item {
        body["kind"] = match item.kind {
            ItemKind::Message => json!("message"),
            ItemKind::Task => json!("task"),
        };
        body["project_id"] = json!(item.project_id);
    }
    body
}

/// A native's body as the wire writes it, from the record.
fn native_body_json(b: &NativeBodyData) -> Value {
    json!({
        "type": "atem-native-envelope",
        "v": 1,
        "account_id": b.account_id,
        "genesis_hash": b.genesis_hash,
        "sender": {"device_id": b.device_id},
        "recipient": {
            "host_id": b.recipient.host_id,
            "host_trust_gen": b.recipient.host_trust_gen,
            "enc_kid": b.enc_kid,
        },
        "id": b.id,
        "created_at": b.created_at,
        "expires_at": b.expires_at,
        "signed_at_head": {"seq": b.signed_at_head.seq, "hash": b.signed_at_head.hash},
        "sealed_hash": b.sealed_hash,
    })
}

/// What a host's call reads as, in the file's `fields` form. A put's object
/// is its exact text in `wire`, its hash `mailbox_object_hash`'s and its
/// body the object's.
fn to_station(wire: &str) -> Result<Value, AtemError> {
    Ok(match relay_mailbox_decode_to_station(wire.to_owned())? {
        RelayMailboxToStation::MailboxPut {
            request_id,
            object_json,
            object_hash,
            body,
        } => {
            assert!(wire.contains(&object_json), "the object's exact text");
            assert_eq!(
                mailbox_object_hash(object_json.clone()).unwrap(),
                object_hash
            );
            let object = parsed(&object_json);
            assert_eq!(body_json(&body), object["body"]);
            json!({"request_id": request_id, "object": object})
        }
        RelayMailboxToStation::NativeMailboxPut {
            request_id,
            object_json,
            object_hash,
            body,
        } => {
            assert!(wire.contains(&object_json), "the object's exact text");
            assert_eq!(
                mailbox_object_hash(object_json.clone()).unwrap(),
                object_hash
            );
            let object = parsed(&object_json);
            assert_eq!(native_body_json(&body), object["body"]);
            json!({"request_id": request_id, "object": object})
        }
        RelayMailboxToStation::MailboxSync {
            request_id,
            mailbox_id,
            after,
        } => json!({"request_id": request_id, "mailbox_id": mailbox_id, "after": after}),
        RelayMailboxToStation::MailboxDone {
            request_id,
            mailbox_id,
            position,
        } => json!({"request_id": request_id, "mailbox_id": mailbox_id, "position": position}),
    })
}

fn put_refusal(code: RelayPutRefusal) -> &'static str {
    match code {
        RelayPutRefusal::Quota => "quota",
        RelayPutRefusal::IdReused => "id_reused",
        RelayPutRefusal::Expired => "expired",
        RelayPutRefusal::Forbidden => "forbidden",
    }
}

/// What a Station's message reads as, in the file's `fields` form; each page
/// object is its exact text in `wire`.
fn to_host(wire: &str) -> Result<Value, AtemError> {
    Ok(match relay_mailbox_decode_to_host(wire.to_owned())? {
        RelayMailboxToHost::MailboxStored {
            request_id,
            id,
            online,
        } => json!({"request_id": request_id, "id": id, "online": online}),
        RelayMailboxToHost::MailboxPutRefused {
            request_id,
            id,
            code,
        } => json!({"request_id": request_id, "id": id, "code": put_refusal(code)}),
        RelayMailboxToHost::MailboxSyncResult {
            request_id,
            mailbox_id,
            after,
            head,
            through,
            objects,
        } => json!({
            "request_id": request_id, "mailbox_id": mailbox_id, "after": after,
            "head": head, "through": through,
            "objects": objects.iter().map(|e| {
                assert!(wire.contains(&e.object_json), "the object's exact text");
                json!({"position": e.position, "object": parsed(&e.object_json)})
            }).collect::<Vec<_>>(),
        }),
        RelayMailboxToHost::MailboxDoneResult {
            request_id,
            mailbox_id,
            position,
        } => json!({"request_id": request_id, "mailbox_id": mailbox_id, "position": position}),
        RelayMailboxToHost::MailboxSyncRefused { code, mailbox_id }
        | RelayMailboxToHost::MailboxDoneRefused { code, mailbox_id } => {
            let code = match code {
                RelayRefusalCode::Forbidden => "forbidden",
            };
            match mailbox_id {
                Some(id) => json!({"code": code, "mailbox_id": id}),
                None => json!({"code": code}),
            }
        }
    })
}

fn read(direction: &str, wire: &str) -> Result<Value, AtemError> {
    match direction {
        "to_station" => to_station(wire),
        "to_host" => to_host(wire),
        other => panic!("no reader {other}"),
    }
}

/// Every golden read back to its fields; the other direction's reader, and
/// Part I's readers, refuse it as another message.
#[test]
fn goldens_read_through_the_bindings() {
    let file = load(FILE);
    assert_eq!(s(&file["name"]), FILE);
    let mut ops = BTreeSet::new();
    for case in file["calls"].as_array().unwrap() {
        let name = s(&case["name"]);
        let (direction, wire) = (s(&case["direction"]), s(&case["wire"]));
        assert_eq!(read(&direction, &wire).unwrap(), case["fields"], "{name}");
        let other = if direction == "to_station" {
            "to_host"
        } else {
            "to_station"
        };
        assert_eq!(
            code(read(other, &wire).unwrap_err()),
            "wrong_message",
            "{name}"
        );
        for part_one in [
            relay_decode_to_station(wire.clone()).map(drop),
            relay_decode_to_host(wire.clone()).map(drop),
        ] {
            assert_eq!(code(part_one.unwrap_err()), "wrong_message", "{name}");
        }
        ops.insert(s(&case["op"]));
    }
    assert_eq!(ops.len(), 9, "every mailbox op: {ops:?}");
}

/// An object is given as its exact text as received, never serialized
/// again: a copy with its keys in another order and spaces is the same
/// object (`object_hash`), and its text is what came.
#[test]
fn objects_keep_their_exact_text() {
    let file = load(FILE);
    let case = file["object_hash"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "o1_serialized_again")
        .unwrap();
    let (respaced, hash) = (s(&case["object_text"]), s(&case["object_hash"]));
    let request = "55aa5bab-e253-4b6c-a83f-c86e6b028aa1";
    let put = format!(
        r#"{{"type":"relay","op":"mailbox_put","request_id":"{request}","object":{respaced}}}"#
    );
    let RelayMailboxToStation::MailboxPut {
        object_json,
        object_hash,
        ..
    } = relay_mailbox_decode_to_station(put).unwrap()
    else {
        panic!("a put")
    };
    assert_eq!((object_json, object_hash), (respaced.clone(), hash));
    let page = format!(
        r#"{{"type":"relay","op":"mailbox_sync_result","request_id":"{request}","mailbox_id":"{OTHER}","after":0,"head":1,"through":1,"objects":[{{"position":1,"object":{respaced}}}]}}"#
    );
    let RelayMailboxToHost::MailboxSyncResult { objects, .. } =
        relay_mailbox_decode_to_host(page).unwrap()
    else {
        panic!("a page")
    };
    assert_eq!(objects[0].object_json, respaced);
    // An object of any JSON type, as it came: the host judges it alone.
    let page = format!(
        r#"{{"type":"relay","op":"mailbox_sync_result","request_id":"{request}","mailbox_id":"{OTHER}","after":0,"head":1,"through":1,"objects":[{{"position":1,"object": "not an object" }}]}}"#
    );
    let RelayMailboxToHost::MailboxSyncResult { objects, .. } =
        relay_mailbox_decode_to_host(page).unwrap()
    else {
        panic!("a page")
    };
    assert_eq!(objects[0].object_json, r#""not an object""#);
}

/// Every invalid text and every bound, with the file's code.
#[test]
fn invalid_texts_and_bounds_refused_with_their_codes() {
    let file = load(FILE);
    let invalid = file["invalid"].as_array().unwrap();
    assert!(invalid.len() >= 50, "{} invalid texts", invalid.len());
    for case in invalid {
        let got = read(&s(&case["reader"]), &wire_of(case));
        assert_eq!(code(got.unwrap_err()), s(&case["code"]), "{}", case["name"]);
    }
    for case in file["bounds"].as_array().unwrap() {
        let name = s(&case["name"]);
        let got = read(&s(&case["reader"]), &wire_of(case));
        match case.get("code") {
            Some(want) => assert_eq!(code(got.unwrap_err()), s(want), "{name}"),
            None => assert!(got.is_ok(), "{name}: {got:?}"),
        }
    }
}

/// `heads` with the host's mailbox and its native mailbox
/// (`relay_decode_to_host_with`): read with `mailbox`, `native_mailbox` or
/// both, each mailbox or none; read strictly, as `relay_decode_to_host`
/// reads it.
#[test]
fn heads_with_the_mailbox_through_the_bindings() {
    let file = load(FILE);
    let (mut announced, mut native_announced) = (0, 0);
    for case in file["heads"].as_array().unwrap() {
        let name = s(&case["name"]);
        let wire = wire_of(case);
        let (mailbox, native_mailbox) = match s(&case["reader"]).as_str() {
            "mailbox" => (true, false),
            "strict" => (false, false),
            "native_mail" => (false, true),
            "both" => (true, true),
            other => panic!("no reader {other}"),
        };
        let got = relay_decode_to_host_with(
            wire.clone(),
            RelayAccept {
                mailbox,
                native_mailbox,
            },
        );
        if !mailbox && !native_mailbox {
            // Strictly, exactly Part I's reader.
            match (&got, relay_decode_to_host(wire.clone())) {
                (Ok(read), Ok(message)) => {
                    assert_eq!(
                        (&read.message, &read.mailbox, &read.native_mailbox),
                        (&message, &None, &None),
                        "{name}"
                    )
                }
                (Err(a), Err(b)) => assert_eq!(a.code(), b.code(), "{name}"),
                (a, b) => panic!("{name}: {a:?} {b:?}"),
            }
        }
        match case.get("code") {
            Some(want) => assert_eq!(code(got.unwrap_err()), s(want), "{name}"),
            None => {
                let read = got.unwrap();
                assert!(matches!(read.message, RelayToHost::Heads { .. }), "{name}");
                let head = |key: &str| {
                    case["accepts"].get(key).map(|m| RelayMailboxHead {
                        mailbox_id: s(&m["mailbox_id"]),
                        head: m["head"].as_u64().unwrap(),
                    })
                };
                announced += usize::from(head("mailbox").is_some());
                native_announced += usize::from(head("native_mailbox").is_some());
                assert_eq!(read.mailbox, head("mailbox"), "{name}");
                assert_eq!(read.native_mailbox, head("native_mailbox"), "{name}");
            }
        }
    }
    assert!(announced >= 2, "{announced} heads with a mailbox");
    assert!(
        native_announced >= 2,
        "{native_announced} heads with a native mailbox"
    );
    // A Station's other messages read as Part I's reader reads them, with
    // no mailbox.
    let refused = relay_control_sync_refused(RelayRefusalCode::Forbidden).unwrap();
    let both = RelayAccept {
        mailbox: true,
        native_mailbox: true,
    };
    let read = relay_decode_to_host_with(refused.clone(), both.clone()).unwrap();
    assert_eq!(read.message, relay_decode_to_host(refused).unwrap());
    assert_eq!((read.mailbox, read.native_mailbox), (None, None));
    // The mailbox calls are the mailbox readers'.
    let stored = s(&file["calls"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["op"] == "mailbox_stored")
        .unwrap()["wire"]);
    let err = relay_decode_to_host_with(stored, both).unwrap_err();
    assert_eq!(code(err), "wrong_message");
}

/// The scenarios' `heads`: a host with `host.senders` reads its mailbox,
/// one with `host.native_mail` its native mailbox, one without reads none.
#[test]
fn scenario_heads_through_the_bindings() {
    let file = load(FILE);
    let (mut seen, mut natives) = (0, 0);
    for sc in file["scenarios"].as_array().unwrap() {
        for event in sc["events"].as_array().unwrap() {
            if event["event"] != "heads" {
                continue;
            }
            let accept = RelayAccept {
                mailbox: event["host_senders"] == true,
                native_mailbox: event["native_mail"] == true,
            };
            let read = relay_decode_to_host_with(s(&event["answer"]), accept)
                .unwrap_or_else(|e| panic!("{}: {e}", sc["name"]));
            let head = |key: &str| {
                event["expect"].get(key).map(|m| RelayMailboxHead {
                    mailbox_id: s(&m["mailbox_id"]),
                    head: m["head"].as_u64().unwrap(),
                })
            };
            assert_eq!(read.mailbox, head("mailbox"), "{}", sc["name"]);
            assert_eq!(
                read.native_mailbox,
                head("native_mailbox"),
                "{}",
                sc["name"]
            );
            natives += usize::from(read.native_mailbox.is_some());
            seen += 1;
        }
    }
    assert!(seen >= 10, "{seen} heads");
    assert!(natives >= 2, "{natives} heads with a native mailbox");
}

/// `object_hash`'s known answers through `mailbox_object_hash`, and the
/// texts it refuses.
#[test]
fn object_hash_known_answers_through_the_bindings() {
    let file = load(FILE);
    for case in file["object_hash"].as_array().unwrap() {
        assert_eq!(
            mailbox_object_hash(s(&case["object_text"])).unwrap(),
            s(&case["object_hash"]),
            "{}",
            case["name"]
        );
    }
    for v in file["objects"]
        .as_array()
        .unwrap()
        .iter()
        .chain(file["native_objects"].as_array().unwrap())
    {
        assert_eq!(
            mailbox_object_hash(v["object"].to_string()).unwrap(),
            s(&v["object_hash"]),
            "{}",
            v["label"]
        );
    }
    assert_eq!(
        code(mailbox_object_hash("{".into()).unwrap_err()),
        "not_strict_json"
    );
    assert_eq!(
        code(mailbox_object_hash("[]".into()).unwrap_err()),
        "malformed"
    );
}

/// Every native's put of the scenarios (a phone's HTTPS put, offline-tasks
/// §2.2) reads as one through the bindings: its body field by field, its
/// object as its exact text, its `object_hash` the object's; the answers
/// the scenarios give it answer it.
#[test]
fn natives_puts_through_the_bindings() {
    let file = load(FILE);
    let mut seen = 0;
    for sc in file["scenarios"].as_array().unwrap() {
        for event in sc["events"].as_array().unwrap() {
            if event["event"] != "native_put" {
                continue;
            }
            let Some(call) = event["call"].as_str() else {
                continue;
            };
            let Ok(read) = relay_mailbox_decode_to_station(call.into()) else {
                // A put the reader refuses: dropped, no frame.
                assert_eq!(event["expect"]["outcome"], "dropped", "{}", sc["name"]);
                continue;
            };
            let host_object = matches!(read, RelayMailboxToStation::MailboxPut { .. });
            if host_object {
                // A host's object on the phone's carrier: forbidden.
                assert_eq!(event["expect"]["code"], "forbidden", "{}", sc["name"]);
            } else {
                let fields = to_station(call).unwrap();
                assert_eq!(
                    fields,
                    json!({"request_id": parsed(call)["request_id"],
                                          "object": parsed(call)["object"]})
                );
                seen += 1;
            }
            if let Some(answer) = event["answer"].as_str() {
                assert_eq!(
                    relay_mailbox_answers(call.into(), answer.into()).unwrap(),
                    RelayMailboxVerdict::Answers,
                    "{}",
                    sc["name"]
                );
            }
        }
    }
    assert!(seen >= 30, "{seen} natives' puts");
}

/// A JSON text with `field` set to `value`.
fn with(text: &str, field: &str, value: Value) -> String {
    let mut v = parsed(text);
    v[field] = value;
    v.to_string()
}

fn op(text: &str) -> String {
    serde_json::from_str::<Value>(text)
        .ok()
        .and_then(|v| v["op"].as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// Correlation (rule 8) through `relay_mailbox_answers`: every answer the
/// scenarios give answers the call it was given for; each echoed field
/// changed is that field's verdict, the request id first; an answer of
/// another kind, a refusal and a text of the wrong direction answer no call.
#[test]
fn correlation_through_the_bindings() {
    let file = load(FILE);
    let answer_ops = [
        "mailbox_stored",
        "mailbox_put_refused",
        "mailbox_sync_result",
        "mailbox_done_result",
    ];
    // (call, answer) by the answer's op; the refusals with their calls.
    let mut pairs: Vec<(String, String, String)> = Vec::new();
    let mut refusals: Vec<(String, String)> = Vec::new();
    for sc in file["scenarios"].as_array().unwrap() {
        for event in sc["events"].as_array().unwrap() {
            let (Some(call), Some(answer)) = (event["call"].as_str(), event["answer"].as_str())
            else {
                continue;
            };
            let answer_op = op(answer);
            if answer_ops.contains(&answer_op.as_str()) {
                assert_eq!(
                    relay_mailbox_answers(call.into(), answer.into()).unwrap(),
                    RelayMailboxVerdict::Answers,
                    "{}: {answer_op}",
                    sc["name"]
                );
                pairs.push((answer_op, call.into(), answer.into()));
            } else if answer_op.ends_with("_refused") && answer_op != "mailbox_put_refused" {
                refusals.push((call.into(), answer.into()));
            }
        }
    }
    let first = |answer_op: &str| {
        pairs
            .iter()
            .find(|(o, ..)| o == answer_op)
            .map(|(_, c, a)| (c.clone(), a.clone()))
            .unwrap_or_else(|| panic!("a scenario answers with {answer_op}"))
    };
    assert!(pairs.len() >= 50, "{} answered calls", pairs.len());
    assert!(!refusals.is_empty());
    let mut seen = BTreeSet::new();
    let mut verdict = |call: String, answer: String, want: RelayMailboxVerdict| {
        assert_eq!(relay_mailbox_answers(call, answer).unwrap(), want);
        seen.insert(format!("{want:?}"));
    };
    let (put, stored) = first("mailbox_stored");
    let (refused_put, put_refused) = first("mailbox_put_refused");
    let (sync, page) = first("mailbox_sync_result");
    let (done, done_result) = first("mailbox_done_result");
    verdict(put.clone(), stored.clone(), RelayMailboxVerdict::Answers);
    // A put: the request id, then the object's id.
    verdict(
        with(&put, "request_id", json!(OTHER)),
        stored.clone(),
        RelayMailboxVerdict::RequestId,
    );
    verdict(
        put.clone(),
        with(&stored, "id", json!(OTHER)),
        RelayMailboxVerdict::Id,
    );
    verdict(
        refused_put.clone(),
        with(&put_refused, "id", json!(OTHER)),
        RelayMailboxVerdict::Id,
    );
    verdict(
        with(&put, "request_id", json!(OTHER)),
        with(&stored, "id", json!(OTHER_2)),
        RelayMailboxVerdict::RequestId,
    );
    // A sync: the request id, the mailbox, then its after.
    verdict(
        with(&sync, "request_id", json!(OTHER)),
        page.clone(),
        RelayMailboxVerdict::RequestId,
    );
    verdict(
        with(&sync, "mailbox_id", json!(OTHER)),
        page.clone(),
        RelayMailboxVerdict::MailboxId,
    );
    let after = parsed(&sync)["after"].as_u64().unwrap();
    verdict(
        with(&sync, "after", json!(after + 1)),
        page.clone(),
        RelayMailboxVerdict::After,
    );
    verdict(
        with(
            &with(&sync, "mailbox_id", json!(OTHER)),
            "after",
            json!(after + 1),
        ),
        page.clone(),
        RelayMailboxVerdict::MailboxId,
    );
    // A done: the request id, the mailbox, then its position.
    let position = parsed(&done)["position"].as_u64().unwrap();
    verdict(
        with(&done, "request_id", json!(OTHER)),
        done_result.clone(),
        RelayMailboxVerdict::RequestId,
    );
    verdict(
        with(&done, "mailbox_id", json!(OTHER)),
        done_result.clone(),
        RelayMailboxVerdict::MailboxId,
    );
    verdict(
        with(&done, "position", json!(position + 1)),
        done_result.clone(),
        RelayMailboxVerdict::Position,
    );
    assert_eq!(seen.len(), 6, "every verdict: {seen:?}");
    // An answer of another call's kind, a refusal, a text of the wrong
    // direction or not JSON answers no call.
    let (refused_call, refusal) = refusals[0].clone();
    for (call, answer, want) in [
        (put.clone(), page.clone(), "wrong_message"),
        (sync.clone(), stored.clone(), "wrong_message"),
        (done.clone(), page.clone(), "wrong_message"),
        (sync.clone(), done_result.clone(), "wrong_message"),
        (refused_call, refusal, "wrong_message"),
        (stored.clone(), stored.clone(), "wrong_message"),
        (put.clone(), put.clone(), "wrong_message"),
        ("{".into(), stored.clone(), "not_strict"),
        (put.clone(), "{".into(), "not_strict"),
    ] {
        assert_eq!(code(relay_mailbox_answers(call, answer).unwrap_err()), want);
    }
}
