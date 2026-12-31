//! `designs/protocol/fixtures/session/submit-v1.json`: session-v1 `submit`s
//! with and without `deliver` (session-v1 §6; `queue`, feature `chat.queue`)
//! and `files` (§6 "Files"), and what the shared core's strict decoder and a
//! host make of each: `deliver` decodes only as a JSON string; a host takes
//! only `queue`, and only beside a `prompt` (any other value or another kind:
//! `invalid_request`); it is never part of the payload digest. A prompt's
//! `files` decode only as a list of strings, in its payload and so in its
//! digest; a host takes 1 to 10 different UUID v4s (else `invalid_request`),
//! each a file it has (else `files_not_ready`).
//!
//! `write_submit_vectors` (ignored) writes the file from `submit_vectors`,
//! whose expected verdicts are written here by hand. The other tests read
//! the file: that it is what the generator makes now, and that
//! `wire::decode` decodes every case as it says. The runtime's session host
//! runs the same file (`src/session_protocol/host_tests.rs`), and
//! `scripts/check-r9-vectors.py` checks it with rules of its own.
mod support;

use atem_client::canonical;
use atem_client::session::files::check_file_ids;
use atem_client::session::wire::{self, Deliver, Envelope, Op};
use serde_json::{Map, Value, json};
use support::{fixtures_dir, load};

const FILE: &str = "session/submit-v1";

const NOTE: &str = "session-v1 submits (§6) with and without deliver (queue: feature chat.queue) and files (the ids of uploaded files, in a prompt's payload): a case's message is {type: session, data}, data the base with the fields in set set and those in unset removed. decodes false: the strict decoder refuses it (unsupported_version): deliver decodes only as a JSON string, files only as a list of strings. decodes true: it decodes, deliver as read (null when absent), payload_digest the payload's (sha256 of its JCS form, files included; deliver is an admission parameter, never in it), and host the verdict of a host listing chat.queue on a running session with chat whose lease nobody holds and which has no files, for an attachment with control: accepted; invalid_request (a deliver value other than queue, deliver beside a kind other than prompt, or files that aren't 1 to 10 different lowercase UUID v4s: field rules like acquire's, checked before any lease or session state); files_not_ready (files that keep their rules and aren't there: nothing is accepted); or stale_lease (a lease epoch nobody holds: deliver passed its rules, the lease check refused the submit). A client sends deliver: X only when the welcome lists chat.X.";

/// The base: an acquiring Send marked `deliver: "queue"`.
fn base() -> Value {
    json!({
        "v": 1,
        "op": "submit",
        "id": "11111111-1111-4111-8111-000000000001",
        "binding": {
            "target": {
                "account_id": "acct-1",
                "atem_device_id": "host-a",
                "host_trust_gen": 1,
                "session_id": "ses-abcdefgh2345",
                "process_gen": "22222222-2222-4222-8222-222222222222"
            },
            "attachment_gen": "33333333-3333-4333-8333-333333333333"
        },
        "request_id": "44444444-4444-4444-8444-000000000001",
        "kind": "prompt",
        "payload": {"text": "also run the linter"},
        "acquire": true,
        "deliver": "queue"
    })
}

/// The base binding with a lease epoch (a submit under a held lease).
fn leased() -> Value {
    let mut b = base()["binding"].clone();
    b["lease_epoch"] = json!(1);
    b
}

/// A case that decodes: `deliver` as read and the host's verdict.
fn ok(name: &str, set: Value, unset: &[&str], deliver: Option<&str>, host: &str) -> Value {
    let mut data = base();
    for (k, v) in set.as_object().unwrap() {
        data[k] = v.clone();
    }
    let digest = canonical::payload_digest(&data["payload"]).unwrap();
    json!({"name": name, "set": set, "unset": unset, "decodes": true,
           "deliver": deliver, "payload_digest": digest, "host": host})
}

/// A case the decoder refuses.
fn refused(name: &str, set: Value) -> Value {
    json!({"name": name, "set": set, "unset": [], "decodes": false})
}

/// The `n`th file's id.
fn file_id(n: usize) -> String {
    format!("66666666-6666-4666-8666-{n:012}")
}

/// `set` of a prompt whose payload has `files`.
fn files(text: &str, files: Value) -> Value {
    json!({"payload": {"text": text, "files": files}})
}

/// A plain prompt whose `files` decode, and the host's verdict.
fn with_files(name: &str, ids: Vec<String>, host: &str) -> Value {
    let set = files("read this", json!(ids));
    ok(name, set, &["deliver"], None, host)
}

/// A kind other than `prompt` under a held lease, with `deliver`.
fn other_kind(name: &str, kind: &str, payload: Value) -> Value {
    ok(
        name,
        json!({"kind": kind, "payload": payload, "binding": leased()}),
        &["acquire"],
        Some("queue"),
        "invalid_request",
    )
}

fn submit_vectors() -> Value {
    let cases = vec![
        ok("prompt", json!({}), &["deliver"], None, "accepted"),
        ok("prompt_queue", json!({}), &[], Some("queue"), "accepted"),
        ok(
            "prompt_queue_under_the_lease",
            json!({"binding": leased()}),
            &["acquire"],
            Some("queue"),
            // Nobody holds the lease, so its epoch is stale; deliver passes
            // its rules and the lease check refuses it.
            "stale_lease",
        ),
        ok(
            "deliver_unknown",
            json!({"deliver": "later"}),
            &[],
            Some("later"),
            "invalid_request",
        ),
        ok(
            "deliver_force_send",
            json!({"deliver": "force_send"}),
            &[],
            Some("force_send"),
            "invalid_request",
        ),
        ok(
            "deliver_upper_case",
            json!({"deliver": "QUEUE"}),
            &[],
            Some("QUEUE"),
            "invalid_request",
        ),
        ok(
            "deliver_empty",
            json!({"deliver": ""}),
            &[],
            Some(""),
            "invalid_request",
        ),
        refused("deliver_null", json!({"deliver": null})),
        refused("deliver_true", json!({"deliver": true})),
        refused("deliver_number", json!({"deliver": 1})),
        refused("deliver_array", json!({"deliver": ["queue"]})),
        refused("deliver_object", json!({"deliver": {"queue": true}})),
        other_kind("interrupt_queue", "interrupt", json!({})),
        other_kind("stop_queue", "stop", json!({})),
        other_kind("model_queue", "model", json!({"model": "sonnet"})),
        other_kind(
            "approval_queue",
            "approval",
            json!({"approval_id": "55555555-5555-4555-8555-555555555555",
                   "decision": "allow_once"}),
        ),
        other_kind(
            "rule_revoke_queue",
            "approval_rule_revoke",
            json!({"rule_id": "s-0123456789abcdef"}),
        ),
        with_files("files_one", vec![file_id(1)], "files_not_ready"),
        ok(
            "files_one_without_text",
            files("", json!([file_id(1)])),
            &["deliver"],
            None,
            "files_not_ready",
        ),
        ok(
            "files_one_queue",
            files("read this", json!([file_id(1)])),
            &[],
            Some("queue"),
            "files_not_ready",
        ),
        with_files(
            "files_ten",
            (1..=10).map(file_id).collect(),
            "files_not_ready",
        ),
        with_files("files_none", vec![], "invalid_request"),
        with_files(
            "files_eleven",
            (1..=11).map(file_id).collect(),
            "invalid_request",
        ),
        with_files(
            "files_one_twice",
            vec![file_id(1), file_id(1)],
            "invalid_request",
        ),
        with_files(
            "files_an_id_that_is_no_uuid_v4",
            vec!["66666666-6666-1666-8666-000000000001".into()],
            "invalid_request",
        ),
        refused("files_a_number", files("read this", json!([file_id(1), 2]))),
        refused(
            "files_object",
            files("read this", json!({"file_id": file_id(1)})),
        ),
        refused("files_null", files("read this", Value::Null)),
    ];
    json!({
        "name": FILE,
        "kind": "vectors",
        "requires": "chat.queue",
        "note": NOTE,
        "base": base(),
        "cases": cases,
    })
}

/// `command`, a `!` command's signed statement, decodes as exactly two strings
/// beside a prompt; what they hold, and that nothing stands beside it, are the
/// host's rules. The payload's digest covers it.
#[test]
fn a_prompts_command_is_two_strings() {
    let decodes = |set: Value| {
        let case = json!({"set": set, "unset": []});
        let message = message_of(&case, &base()).to_string();
        wire::decode(message.as_bytes()).is_ok()
    };
    let with = |command: Value| json!({"payload": {"text": "!ls", "command": command}});
    let signed = json!({"statement": "", "signature": "no base64"});
    assert!(decodes(with(signed.clone())));
    let mut beside_files = with(signed.clone());
    beside_files["payload"]["files"] = json!([file_id(1)]);
    assert!(decodes(beside_files));
    for command in [
        Value::Null,
        json!("x"),
        json!([]),
        json!({}),
        json!({"statement": ""}),
        json!({"statement": "", "signature": 1}),
        json!({"statement": "", "signature": "", "more": ""}),
    ] {
        assert!(!decodes(with(command.clone())), "{command}");
    }
    let alone = json!({"payload": {"command": signed}});
    assert!(!decodes(alone), "a prompt has its text");
    let interrupt = json!({"kind": "interrupt", "payload": {"command": signed}});
    assert!(!decodes(interrupt));
    let digest = |payload: &Value| canonical::payload_digest(payload).unwrap();
    let payload = &with(signed)["payload"];
    assert_ne!(digest(payload), digest(&json!({"text": "!ls"})));
}

/// A case's session message.
fn message_of(case: &Value, base: &Value) -> Value {
    let mut data: Map<String, Value> = base.as_object().unwrap().clone();
    for (k, v) in case["set"].as_object().unwrap() {
        data.insert(k.clone(), v.clone());
    }
    for k in case["unset"].as_array().unwrap() {
        data.remove(k.as_str().unwrap());
    }
    json!({"type": "session", "data": data})
}

#[test]
#[ignore = "writes the session submit vectors"]
fn write_submit_vectors() {
    let mut text = serde_json::to_string_pretty(&submit_vectors()).unwrap();
    text.push('\n');
    let path = fixtures_dir().join(format!("{FILE}.json"));
    std::fs::write(path, text).unwrap();
}

#[test]
fn submit_file_is_what_the_generator_makes() {
    let file = load(FILE);
    assert_eq!(
        file.as_object().unwrap().keys().collect::<Vec<_>>(),
        ["base", "cases", "kind", "name", "note", "requires"]
    );
    assert_eq!(
        file,
        submit_vectors(),
        "regenerate with write_submit_vectors"
    );
}

#[test]
fn submits_decode_as_the_vectors_say() {
    let file = load(FILE);
    let cases = file["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 28);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let bytes = serde_json::to_vec(&message_of(case, &file["base"])).unwrap();
        let decoded = wire::decode(&bytes);
        if case["decodes"] == false {
            let e = decoded.expect_err(name);
            assert_eq!(
                e.id.as_deref(),
                Some("11111111-1111-4111-8111-000000000001"),
                "{name}"
            );
            continue;
        }
        let Ok(Envelope::Session(m)) = decoded else {
            panic!("{name}: {decoded:?}")
        };
        let Op::Submit {
            payload, deliver, ..
        } = &m.op
        else {
            panic!("{name}: {:?}", m.op)
        };
        assert_eq!(
            deliver.as_deref(),
            case["deliver"].as_str(),
            "{name}: deliver as read"
        );
        // Only `queue` names a mode; a host refuses any other.
        let mode = deliver.as_deref().map(Deliver::parse);
        if mode == Some(None) {
            assert_eq!(case["host"], "invalid_request", "{name}");
        } else if let Some(files) = payload.get(wire::FILES_FIELD) {
            let good = check_file_ids(&wire::file_ids(files).unwrap());
            let verdict = if good {
                "files_not_ready"
            } else {
                "invalid_request"
            };
            assert_eq!(case["host"], verdict, "{name}");
        }
        assert_eq!(
            canonical::payload_digest(payload).unwrap(),
            case["payload_digest"].as_str().unwrap(),
            "{name}: deliver is never in the digest"
        );
        // What the writer makes of it again: the same message.
        let again = wire::to_value(&Envelope::Session(m.clone()));
        assert_eq!(again, message_of(case, &file["base"]), "{name}: round trip");
    }
    // Each verdict of a host, and refusals of every other value's shape.
    let hosts: Vec<&str> = cases.iter().filter_map(|c| c["host"].as_str()).collect();
    for verdict in [
        "accepted",
        "invalid_request",
        "files_not_ready",
        "stale_lease",
    ] {
        assert!(hosts.contains(&verdict), "{verdict}");
    }
    assert_eq!(cases.iter().filter(|c| c["decodes"] == false).count(), 8);
}
