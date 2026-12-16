//! The custody frames (`custody_put`, `custody_put_result`): strict readers
//! of both directions, builders that write what the readers read, the
//! object kept as its exact text, `stored` absent and never `null` (ruling
//! O21), and correlation by `request_id`.
use super::*;
use crate::custody::station::tests::copy;
use crate::custody::{Code, Outcome, put_check};

const REQUEST: &str = "5d6c7b8a-9e0f-4a1b-8c2d-3e4f5a6b7c8d";
const OTHER_REQUEST: &str = "6e7d8c9b-0a1f-4b2c-9d3e-4f5a6b7c8d9e";

fn put() -> CustodyPut {
    CustodyPut::new(REQUEST, &copy())
}

/// `fields` around the object or stored text `inner`, in key order.
fn frame(op: &str, fields: &[(&str, &str)]) -> String {
    let mut fields: Vec<(&str, &str)> = fields.to_vec();
    fields.push(("op", op));
    fields.push(("type", "relay"));
    fields.sort();
    let body: Vec<String> = fields
        .iter()
        .map(|(k, v)| {
            let value = if matches!(*k, "object" | "stored") {
                v.to_string()
            } else {
                format!("\"{v}\"")
            };
            format!("\"{k}\":{value}")
        })
        .collect();
    format!("{{{}}}", body.join(","))
}

#[test]
fn a_put_is_its_object_and_its_request() {
    let object = copy();
    let put = put();
    assert_eq!(put.object_bytes(), object.to_bytes().as_slice());
    assert_eq!(put.object().unwrap(), object);
    let text = put.to_text().unwrap();
    assert_eq!(
        text,
        frame(
            "custody_put",
            &[
                ("object", std::str::from_utf8(&object.to_bytes()).unwrap()),
                ("request_id", REQUEST)
            ]
        )
    );
    assert_eq!(CustodyPut::decode(text.as_bytes()).unwrap(), put);
    assert_eq!(
        ToStation::decode(text.as_bytes()).unwrap(),
        ToStation::CustodyPut(put.clone())
    );
    assert_eq!(
        ToHost::decode(text.as_bytes()).unwrap_err(),
        RelayError::WrongMessage
    );
}

/// The object as it came: its exact text in the frame, white space and key
/// order included (what the Station stores and answers verbatim).
#[test]
fn a_put_keeps_its_objects_exact_text() {
    let pretty = serde_json::to_string_pretty(&copy().to_json()).unwrap();
    let text = frame(
        "custody_put",
        &[("object", &pretty), ("request_id", REQUEST)],
    );
    let read = CustodyPut::decode(text.as_bytes()).unwrap();
    assert_eq!(read.object_bytes(), pretty.as_bytes());
    assert_eq!(read.object().unwrap(), copy());
    // Written again: the same text.
    assert_eq!(read.to_text().unwrap(), text);
    // Built from that text: the same put.
    assert_eq!(CustodyPut::with_object_text(REQUEST, pretty), read);
}

/// The frame is read strictly; the object only as a JSON object, its own
/// checks the put's (`malformed` is an outcome the Station answers).
#[test]
fn a_put_is_read_strictly() {
    let object = String::from_utf8(copy().to_bytes()).unwrap();
    let ok = |fields: &[(&str, &str)]| frame("custody_put", fields);
    let refused = |text: &str| CustodyPut::decode(text.as_bytes()).unwrap_err();
    // An object that isn't a custody copy is still a put: the Station
    // answers it `malformed`.
    let read =
        CustodyPut::decode(ok(&[("object", "{}"), ("request_id", REQUEST)]).as_bytes()).unwrap();
    assert_eq!(read.object().unwrap_err().code, Code::Malformed);
    for (what, text, code) in [
        (
            "an unknown field",
            ok(&[("object", &object), ("request_id", REQUEST), ("x", "1")]),
            "unknown_field",
        ),
        ("no object", ok(&[("request_id", REQUEST)]), "malformed"),
        ("no request_id", ok(&[("object", &object)]), "malformed"),
        (
            "a request_id in upper case",
            ok(&[("object", &object), ("request_id", &REQUEST.to_uppercase())]),
            "malformed",
        ),
        (
            "a request_id that isn't a v4",
            ok(&[
                ("object", &object),
                ("request_id", "5d6c7b8a-9e0f-1a1b-8c2d-3e4f5a6b7c8d"),
            ]),
            "malformed",
        ),
        (
            "an object that is a text",
            ok(&[("object", "\"{}\""), ("request_id", REQUEST)]),
            "malformed",
        ),
        (
            "an object that is null",
            ok(&[("object", "null"), ("request_id", REQUEST)]),
            "malformed",
        ),
        (
            "an object that is an array",
            ok(&[("object", "[]"), ("request_id", REQUEST)]),
            "malformed",
        ),
        (
            "a duplicate key in the object",
            ok(&[("object", "{\"a\":1,\"a\":2}"), ("request_id", REQUEST)]),
            "not_strict",
        ),
        (
            "a fraction in the object",
            ok(&[("object", "{\"a\":1.5}"), ("request_id", REQUEST)]),
            "not_strict",
        ),
        (
            "another op",
            frame(
                "custody_puts",
                &[("object", &object), ("request_id", REQUEST)],
            ),
            "wrong_message",
        ),
    ] {
        assert_eq!(refused(&text).code(), code, "{what}");
    }
}

/// 262,144 bytes as sent is read, one more is `too_large`, before any parse.
#[test]
fn a_put_and_a_result_keep_the_relay_bound() {
    let sized = |op: &str, field: &str, extra: &[(&str, &str)], size: usize| {
        let empty = frame(op, &[&[(field, "{\"x\":\"\"}")], extra].concat());
        let fill = "x".repeat(size - empty.len());
        frame(
            op,
            &[&[(field, format!("{{\"x\":\"{fill}\"}}").as_str())], extra].concat(),
        )
    };
    let bound = MAX_RELAY_MESSAGE_BYTES;
    let at = sized("custody_put", "object", &[("request_id", REQUEST)], bound);
    assert_eq!(at.len(), bound);
    let read = CustodyPut::decode(at.as_bytes()).unwrap();
    assert_eq!(read.to_text().unwrap(), at, "built back to the bound");
    let over = sized(
        "custody_put",
        "object",
        &[("request_id", REQUEST)],
        bound + 1,
    );
    assert_eq!(
        CustodyPut::decode(over.as_bytes()).unwrap_err(),
        RelayError::TooLarge
    );
    assert_eq!(
        ToStation::decode(over.as_bytes()).unwrap_err(),
        RelayError::TooLarge
    );
    let object = &over[over.find("{\"x\"").unwrap()..over.find("},").unwrap() + 1];
    assert_eq!(
        CustodyPut::with_object_text(REQUEST, object)
            .to_text()
            .unwrap_err(),
        RelayError::TooLarge
    );

    let fields = [("outcome", "head_unknown"), ("request_id", REQUEST)];
    let at = sized("custody_put_result", "stored", &fields, bound);
    assert_eq!(at.len(), bound);
    let read = CustodyPutResult::decode(at.as_bytes()).unwrap();
    assert_eq!(read.to_text().unwrap(), at);
    let over = sized("custody_put_result", "stored", &fields, bound + 1);
    assert_eq!(
        ToHost::decode(over.as_bytes()).unwrap_err(),
        RelayError::TooLarge
    );
}

/// Every outcome, with `stored` where the slot holds a copy: present for
/// the order's four, absent for `malformed` and `not_this_host`, either for
/// the other refusals; never `null`.
#[test]
fn a_result_carries_stored_by_its_outcome() {
    let stored = String::from_utf8(copy().to_bytes()).unwrap();
    for outcome in Outcome::ALL {
        let with = CustodyPutResult::new(REQUEST, outcome, Some(stored.clone()));
        let without = CustodyPutResult::new(REQUEST, outcome, None);
        let (ok, refused) = if outcome.carries_stored() {
            (vec![with], vec![without])
        } else if outcome.names_no_slot() {
            (vec![without], vec![with])
        } else {
            (vec![with, without], vec![])
        };
        for result in ok {
            let text = result.to_text().unwrap();
            let read = CustodyPutResult::decode(text.as_bytes()).unwrap();
            assert_eq!(read, result, "{outcome}");
            assert_eq!(read.stored(), result.stored());
            assert_eq!(
                ToHost::decode(text.as_bytes()).unwrap(),
                ToHost::CustodyPutResult(result.clone())
            );
            assert_eq!(
                ToStation::decode(text.as_bytes()).unwrap_err(),
                RelayError::WrongMessage
            );
        }
        for result in refused {
            assert_eq!(
                result.to_text().unwrap_err(),
                RelayError::Malformed("stored"),
                "{outcome}: the builder"
            );
            // Hand-written, the reader refuses it too.
            let mut fields = vec![("outcome", outcome.as_str()), ("request_id", REQUEST)];
            if let Some(stored) = result.stored() {
                fields.push(("stored", std::str::from_utf8(stored).unwrap()));
            }
            let text = frame("custody_put_result", &fields);
            assert_eq!(
                CustodyPutResult::decode(text.as_bytes()).unwrap_err(),
                RelayError::Malformed("stored"),
                "{outcome}: the reader"
            );
        }
    }
}

#[test]
fn a_result_is_read_strictly() {
    let stored = String::from_utf8(copy().to_bytes()).unwrap();
    let refused = |fields: &[(&str, &str)]| {
        CustodyPutResult::decode(frame("custody_put_result", fields).as_bytes())
            .unwrap_err()
            .code()
    };
    // `stored: null` is test notation only (ruling O21): on the wire it is
    // absent.
    assert_eq!(
        refused(&[
            ("outcome", "head_unknown"),
            ("request_id", REQUEST),
            ("stored", "null")
        ]),
        "malformed"
    );
    for (what, fields, code) in [
        (
            "an outcome that isn't a put's",
            vec![("outcome", "stale"), ("request_id", REQUEST)],
            "malformed",
        ),
        (
            "a read's list_behind (the put's is head_unknown)",
            vec![("outcome", "list_behind"), ("request_id", REQUEST)],
            "malformed",
        ),
        (
            "an outcome in upper case",
            vec![
                ("outcome", "STORED"),
                ("request_id", REQUEST),
                ("stored", &stored),
            ],
            "malformed",
        ),
        (
            "no outcome",
            vec![("request_id", REQUEST), ("stored", &stored)],
            "malformed",
        ),
        (
            "no request_id",
            vec![("outcome", "stored"), ("stored", &stored)],
            "malformed",
        ),
        (
            "stored a text",
            vec![
                ("outcome", "stored"),
                ("request_id", REQUEST),
                ("stored", "\"x\""),
            ],
            "malformed",
        ),
        (
            "stored an array",
            vec![
                ("outcome", "stored"),
                ("request_id", REQUEST),
                ("stored", "[]"),
            ],
            "malformed",
        ),
        (
            "an unknown field",
            vec![
                ("outcome", "head_unknown"),
                ("request_id", REQUEST),
                ("why", "x"),
            ],
            "unknown_field",
        ),
    ] {
        assert_eq!(refused(&fields), code, "{what}");
    }
    // The builder refuses what the reader refuses.
    assert_eq!(
        CustodyPutResult::new("not-a-uuid", Outcome::Stored, Some(stored.clone()))
            .to_text()
            .unwrap_err(),
        RelayError::Malformed("request_id")
    );
    assert_eq!(
        CustodyPutResult::new(REQUEST, Outcome::Refused(Code::Stale), None)
            .to_text()
            .unwrap_err(),
        RelayError::Malformed("outcome")
    );
    for text in ["\"x\"", "[]", "null", "{\"a\":1,\"a\":2}", "{"] {
        let built = CustodyPutResult::new(REQUEST, Outcome::Stored, Some(text.into()));
        assert!(built.to_text().is_err(), "{text}");
    }
}

/// A result answers the put with its `request_id`, and nothing else.
#[test]
fn a_result_answers_its_put_by_request_id() {
    let put = put();
    let stored = String::from_utf8(copy().to_bytes()).unwrap();
    let answer = CustodyPutResult::new(REQUEST, Outcome::Unchanged, Some(stored.clone()));
    assert!(answer.answers(&put));
    let late = CustodyPutResult::new(OTHER_REQUEST, Outcome::Unchanged, Some(stored));
    assert!(!late.answers(&put));
}

/// The Station's answer, as `put_check` gives it, in a frame: its outcome
/// and `stored` read back.
#[test]
fn the_stations_answer_is_its_result() {
    let membership = crate::custody::station::tests::list();
    let object = copy().to_bytes();
    let answer = put_check(&object, "host-b", &membership, Some(&object));
    let result = CustodyPutResult::of_answer(REQUEST, &answer).unwrap();
    assert_eq!(result.outcome, Outcome::Refused(Code::NotThisHost));
    assert_eq!(result.stored(), None);
    let read = CustodyPutResult::decode(result.to_text().unwrap().as_bytes()).unwrap();
    assert_eq!(read, result);
    // `stored` verbatim or not at all: bytes that aren't UTF-8 are refused,
    // never changed.
    let mut stored = answer.clone();
    stored.outcome = Outcome::Unchanged;
    stored.stored = Some(b"{\"a\":\"\xff\"}".to_vec());
    assert_eq!(
        CustodyPutResult::of_answer(REQUEST, &stored).unwrap_err(),
        RelayError::Malformed("stored")
    );
    stored.stored = Some(object.clone());
    let result = CustodyPutResult::of_answer(REQUEST, &stored).unwrap();
    assert_eq!(result.stored(), Some(object.as_slice()));
}

/// A builder writes only what its reader gives back exactly: an object or
/// stored text with white space around it (which the frame's reader would
/// read without) is refused, white space inside kept.
#[test]
fn a_builder_writes_what_reads_back_exactly() {
    for text in [" {}", "{} ", "\n{\"a\":1}\n"] {
        assert_eq!(
            CustodyPut::with_object_text(REQUEST, text)
                .to_text()
                .unwrap_err(),
            RelayError::Malformed("object"),
            "{text:?}"
        );
        assert_eq!(
            CustodyPutResult::new(REQUEST, Outcome::Stored, Some(text.into()))
                .to_text()
                .unwrap_err(),
            RelayError::Malformed("stored"),
            "{text:?}"
        );
    }
    let inner = "{ \"a\" : 1 }";
    let put = CustodyPut::with_object_text(REQUEST, inner);
    let read = CustodyPut::decode(put.to_text().unwrap().as_bytes()).unwrap();
    assert_eq!(read, put);
    let result = CustodyPutResult::new(REQUEST, Outcome::Stored, Some(inner.into()));
    let read = CustodyPutResult::decode(result.to_text().unwrap().as_bytes()).unwrap();
    assert_eq!(read, result);
}
