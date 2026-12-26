//! `designs/protocol/fixtures/session/descriptors-v1.json`: session
//! descriptors (session-v1 §4) and what the shared core reads from each:
//! refused as a whole for a broken v1 field, else its optional fields as
//! read (`model`, `models`, `sign_in`, designs/agent-auth.md §4, §5; and
//! `last_message`, feature `session.last_message`), a value the core
//! doesn't know read as absent; and `project_id` (designs/projects.md §4),
//! refused in any form but its own.
//!
//! `write_descriptor_vectors` (ignored) writes the file from
//! `descriptor_vectors`, whose expected readings are written here by hand.
//! The other tests read the file: that it is what the generator makes now,
//! and that `Descriptor::read` reads every case as it says. The Swift,
//! Kotlin and WASM suites and the FFI's own test run the same file through
//! `session_descriptor_read`; `scripts/check-r9-vectors.py` checks it with
//! readers of its own.
mod support;

use atem_client::session::wire::{Descriptor, MAX_PREVIEW_CHARS};
use serde_json::{Map, Value, json};
use support::{fixtures_dir, load};

const FILE: &str = "session/descriptors-v1";

const NOTE: &str = "Session descriptors as a sessions or session_changed message carries them (session-v1 §4), and what a client core reads from each: valid false when the text isn't strict JSON (a duplicate key, a lone surrogate or an integer literal past 2^53-1, anywhere, last_message included: checked first, as for any session message) or a v1 field or project_id is broken (the descriptor is refused as a whole), else read: its optional fields as read. A reader takes any value of model, models, sign_in or last_message it doesn't know as absent (read null, models []) and never refuses the descriptor for it; a last_message reads only as a host may write it (its unknown fields left out): message_id an opaque id (1-128 bytes of [A-Za-z0-9._:-]), role user or assistant, at an integer 0 to 2^53-1, preview 1-160 Unicode scalar values on one line (words one space apart, no other white space, none at either end, no control character). project_id (projects.md §4), the project the session belongs to, is refused as a v1 field is when it is there and no lowercase UUID v4 (null included); absent when there is none. A case's descriptor is the base with the fields in set set and those in unset removed; raw, when present, is the exact text instead (a fraction, a duplicate key, a lone surrogate, an unsafe integer).";

/// A project's id.
const PROJECT: &str = "3f0c9a52-7d1e-4b8a-9c46-2e5d8f71a0b3";

/// The base descriptor: every v1 field, no optional one.
fn base() -> Value {
    json!({
        "session_id": "ses-abcdefgh2345",
        "process_gen": "11111111-1111-4111-8111-111111111111",
        "provider": "claude",
        "cwd_label": "work",
        "state": "running",
        "activity": "ready",
        "activity_since": 1_765_583_000_000u64,
        "controller": null,
        "capabilities": ["terminal-v1", "chat-v1"],
        "created_at": 1_765_582_000_000u64
    })
}

/// A last message a host writes.
fn last() -> Value {
    json!({"message_id": "a1b2c3d4-0000-4000-8000-000000000001", "role": "user",
           "at": 1_765_584_000_000u64, "preview": "Run the relay tests again"})
}

/// `last()` with `field` set to `value`.
fn last_with(field: &str, value: Value) -> Value {
    let mut v = last();
    v[field] = value;
    v
}

/// `last()` without `field`.
fn last_without(field: &str) -> Value {
    let mut v = last();
    v.as_object_mut().unwrap().remove(field);
    v
}

/// What a valid descriptor's optional fields read as.
fn read(model: Value, models: Value, sign_in: Value, last_message: Value) -> Value {
    json!({"model": model, "models": models, "sign_in": sign_in, "last_message": last_message, "project_id": null})
}

fn absent() -> Value {
    read(Value::Null, json!([]), Value::Null, Value::Null)
}

/// Only `last_message` read.
fn reads_last(last_message: Value) -> Value {
    read(Value::Null, json!([]), Value::Null, last_message)
}

/// Only `project_id` read.
fn reads_project(project_id: &str) -> Value {
    let mut v = absent();
    v["project_id"] = json!(project_id);
    v
}

/// A case: the base with `set`, read as `read` (`None`: refused).
fn case(name: &str, set: Value, read: Option<Value>) -> Value {
    let mut c = Map::new();
    c.insert("name".into(), json!(name));
    c.insert("set".into(), set);
    c.insert("valid".into(), json!(read.is_some()));
    if let Some(read) = read {
        c.insert("read".into(), read);
    }
    Value::Object(c)
}

/// A case given as exact text (a fraction, a duplicate key).
fn raw(name: &str, text: String, read: Option<Value>) -> Value {
    let mut c = case(name, json!({}), read);
    let c_map = c.as_object_mut().unwrap();
    c_map.remove("set");
    c_map.insert("raw".into(), json!(text));
    c
}

/// The base descriptor as compact text with `extra` before its closing
/// brace.
fn base_text_with(extra: &str) -> String {
    let text = serde_json::to_string(&base()).unwrap();
    format!("{},{extra}}}", &text[..text.len() - 1])
}

fn descriptor_vectors() -> Value {
    let mut cases = vec![
        case("plain", json!({}), Some(absent())),
        case(
            "model_models_sign_in",
            json!({"model": "opus[1m]", "models": ["sonnet", "opus[1m]"], "sign_in": "needed"}),
            Some(read(
                json!("opus[1m]"),
                json!(["sonnet", "opus[1m]"]),
                json!("needed"),
                Value::Null,
            )),
        ),
        case("model_null", json!({"model": null}), Some(absent())),
        case("model_not_a_name", json!({"model": "a b"}), Some(absent())),
        case(
            "models_repeated",
            json!({"models": ["a", "a"]}),
            Some(absent()),
        ),
        case(
            "models_not_a_list",
            json!({"models": "opus"}),
            Some(absent()),
        ),
        case(
            "sign_in_unknown",
            json!({"sign_in": "maybe"}),
            Some(absent()),
        ),
        case(
            "last_message_user",
            json!({"last_message": last()}),
            Some(reads_last(last())),
        ),
        case(
            "last_message_assistant",
            json!({"last_message": last_with("role", json!("assistant"))}),
            Some(reads_last(last_with("role", json!("assistant")))),
        ),
        // No host writes a tool's `<title>: <summary>` preview now: since
        // #120 7689564172 a message of tool use only never gives
        // `last_message` (session-v1 §4). The case stays as a reader case
        // (such a preview is valid text) and keeps the shipped vectors as
        // they are.
        case(
            "last_message_tool",
            json!({"last_message": {"message_id": "msg_01ABC", "role": "assistant", "at": 1_765_584_100_000u64, "preview": "Bash: cargo test --release"}}),
            Some(reads_last(
                json!({"message_id": "msg_01ABC", "role": "assistant", "at": 1_765_584_100_000u64, "preview": "Bash: cargo test --release"}),
            )),
        ),
        case(
            "last_message_unknown_field_left_out",
            json!({"last_message": last_with("turn_id", json!("turn-1"))}),
            Some(reads_last(last())),
        ),
        case(
            "last_message_at_zero",
            json!({"last_message": last_with("at", json!(0))}),
            Some(reads_last(last_with("at", json!(0)))),
        ),
        case(
            "last_message_at_max_safe",
            json!({"last_message": last_with("at", json!(9_007_199_254_740_991u64))}),
            Some(reads_last(last_with("at", json!(9_007_199_254_740_991u64)))),
        ),
        case(
            "last_message_preview_160_scalars",
            json!({"last_message": last_with("preview", json!("é".repeat(MAX_PREVIEW_CHARS)))}),
            Some(reads_last(last_with(
                "preview",
                json!("é".repeat(MAX_PREVIEW_CHARS)),
            ))),
        ),
        case(
            "last_message_preview_emoji_sequences",
            json!({"last_message": last_with("preview", json!("👨‍👩‍👧".repeat(32)))}),
            Some(reads_last(last_with("preview", json!("👨‍👩‍👧".repeat(32))))),
        ),
        case(
            "last_message_preview_masked_tag",
            json!({"last_message": last_with("preview", json!("[atem ****-****-****] Atem task 3f2a from service:svc-work"))}),
            Some(reads_last(last_with(
                "preview",
                json!("[atem ****-****-****] Atem task 3f2a from service:svc-work"),
            ))),
        ),
    ];
    for (name, value) in [
        ("null", Value::Null),
        ("a_string", json!("Run the relay tests again")),
        ("an_array", json!([last()])),
        ("no_message_id", last_without("message_id")),
        ("no_role", last_without("role")),
        ("no_at", last_without("at")),
        ("no_preview", last_without("preview")),
        ("message_id_empty", last_with("message_id", json!(""))),
        (
            "message_id_with_a_space",
            last_with("message_id", json!("u 1")),
        ),
        (
            "message_id_with_a_slash",
            last_with("message_id", json!("u/1")),
        ),
        (
            "message_id_of_129_bytes",
            last_with("message_id", json!("a".repeat(129))),
        ),
        ("role_system", last_with("role", json!("system"))),
        ("role_capitalized", last_with("role", json!("User"))),
        ("at_negative", last_with("at", json!(-1))),
        ("at_a_string", last_with("at", json!("1765584000000"))),
        ("preview_empty", last_with("preview", json!(""))),
        (
            "preview_161_scalars",
            last_with("preview", json!("a".repeat(161))),
        ),
        (
            "preview_newline",
            last_with("preview", json!("Run\nthe relay tests")),
        ),
        (
            "preview_tab",
            last_with("preview", json!("Run\tthe relay tests")),
        ),
        (
            "preview_line_separator",
            last_with("preview", json!("Run\u{2028}the relay tests")),
        ),
        (
            "preview_no_break_space",
            last_with("preview", json!("Run\u{a0}the relay tests")),
        ),
        (
            "preview_control_character",
            last_with("preview", json!("Run\u{1b}[0m the relay tests")),
        ),
        ("preview_leading_space", last_with("preview", json!(" Run"))),
        (
            "preview_trailing_space",
            last_with("preview", json!("Run ")),
        ),
        (
            "preview_two_spaces",
            last_with("preview", json!("Run  the relay tests")),
        ),
        ("preview_a_number", last_with("preview", json!(4))),
    ] {
        cases.push(case(
            &format!("last_message_{name}_reads_as_absent"),
            json!({ "last_message": value }),
            Some(absent()),
        ));
    }
    cases.push(raw(
        "last_message_at_a_fraction_reads_as_absent",
        base_text_with(
            r#""last_message":{"message_id":"u-1","role":"user","at":1.5,"preview":"Run"}"#,
        ),
        Some(absent()),
    ));
    cases.push(case(
        "a_broken_v1_field_refuses_the_descriptor",
        json!({"process_gen": "not-a-uuid", "last_message": last()}),
        None,
    ));
    cases.push(case(
        "project_id",
        json!({ "project_id": PROJECT }),
        Some(reads_project(PROJECT)),
    ));
    for (name, value) in [
        ("null", Value::Null),
        ("empty", json!("")),
        ("upper_case", json!(PROJECT.to_uppercase())),
        (
            "a_version_5_uuid",
            json!("005c9723-949b-57f6-bfb1-db9b896dcfed"),
        ),
        ("an_address", json!("truck-genie")),
        ("a_number", json!(1)),
    ] {
        cases.push(case(
            &format!("project_id_{name}_refuses_the_descriptor"),
            json!({ "project_id": value }),
            None,
        ));
    }
    let mut missing = case(
        "a_missing_v1_field_refuses_the_descriptor",
        json!({"last_message": last()}),
        None,
    );
    missing["unset"] = json!(["created_at"]);
    cases.push(missing);
    cases.push(raw(
        "a_duplicate_key_refuses_the_descriptor",
        base_text_with(r#""created_at":2"#),
        None,
    ));
    // Strict JSON comes first, as for any session message: inside a
    // `last_message` too, it refuses the whole descriptor.
    cases.push(raw(
        "a_lone_surrogate_in_last_message_refuses_the_descriptor",
        base_text_with(
            r#""last_message":{"message_id":"u-1","role":"user","at":1,"preview":"Run \ud800 now"}"#,
        ),
        None,
    ));
    cases.push(raw(
        "a_duplicate_key_in_last_message_refuses_the_descriptor",
        base_text_with(
            r#""last_message":{"message_id":"u-1","role":"user","at":1,"preview":"Run","preview":"Walk"}"#,
        ),
        None,
    ));
    cases.push(raw(
        "an_at_of_2_pow_53_refuses_the_descriptor",
        base_text_with(
            r#""last_message":{"message_id":"u-1","role":"user","at":9007199254740992,"preview":"Run"}"#,
        ),
        None,
    ));
    json!({
        "name": FILE,
        "kind": "vectors",
        "requires": "session.last_message",
        "note": NOTE,
        "base": base(),
        "cases": cases,
    })
}

/// A case's descriptor as exact text: its `raw`, else the base with its
/// `set` fields set and its `unset` ones removed.
fn text_of(case: &Value) -> String {
    if let Some(raw) = case["raw"].as_str() {
        return raw.to_owned();
    }
    let mut d = base();
    for (k, v) in case["set"].as_object().unwrap() {
        d[k] = v.clone();
    }
    for k in case["unset"].as_array().into_iter().flatten() {
        d.as_object_mut().unwrap().remove(k.as_str().unwrap());
    }
    serde_json::to_string(&d).unwrap()
}

#[test]
#[ignore = "writes the session descriptor vectors"]
fn write_descriptor_vectors() {
    let mut text = serde_json::to_string_pretty(&descriptor_vectors()).unwrap();
    text.push('\n');
    let path = fixtures_dir().join(format!("{FILE}.json"));
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

#[test]
fn descriptor_file_is_what_the_generator_makes() {
    let file = load(FILE);
    assert_eq!(
        file.as_object().unwrap().keys().collect::<Vec<_>>(),
        ["base", "cases", "kind", "name", "note", "requires"]
    );
    assert_eq!(
        file,
        descriptor_vectors(),
        "regenerate with write_descriptor_vectors"
    );
}

/// Every case read as the file says: refused, or its optional fields as
/// read; a `last_message` the core keeps is written back as it reads.
#[test]
fn descriptors_read_as_the_vectors_say() {
    let file = load(FILE);
    let cases = file["cases"].as_array().unwrap();
    assert!(cases.len() >= 40);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let text = text_of(case);
        let result = Descriptor::read(text.as_bytes());
        if case["valid"] == false {
            assert!(result.is_err(), "{name}: read");
            continue;
        }
        let d = result.unwrap_or_else(|e| panic!("{name}: {e}"));
        let got = json!({
            "model": d.model,
            "models": d.models,
            "sign_in": d.sign_in,
            "last_message": d.last_message,
            "project_id": d.project_id,
        });
        assert_eq!(got, case["read"], "{name}");
        // Written back, a kept `project_id` or `last_message` is the one read.
        let written = serde_json::to_value(&d).unwrap();
        assert_eq!(
            written.get("project_id").cloned().unwrap_or(Value::Null),
            case["read"]["project_id"],
            "{name}"
        );
        assert_eq!(
            written.get("last_message").cloned().unwrap_or(Value::Null),
            case["read"]["last_message"],
            "{name}"
        );
    }
}
