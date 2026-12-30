//! `designs/protocol/fixtures/session/load-v1.json`: what is used of a host's
//! machine (session-v1 R9.18, `load`): messages that read, and messages the
//! strict reader refuses, each with the field it names.
//!
//! `write_load_vectors` (ignored) writes the file from `load_vectors`, whose
//! expected results are written here by hand. The other tests read the file.
//! The Swift, Kotlin and WASM suites and the FFI's own test read every case
//! through `load_read`; `scripts/check-r9-vectors.py` checks it with a reader
//! of its own.
mod support;

use atem_client::session::load::Load;
use atem_client::session::r9::Incoming;
use serde_json::{Value, json};
use support::{fixtures_dir, load};

const FILE: &str = "session/load-v1";

const NOTE: &str = "What is used of a host's machine (session-v1 R9.18), an event a host sends each attached native member that may view. read: messages that read; what they say is what a reader returns. refused: messages no reader takes, each with why, the field that breaks its rule, or fields for a missing or an unknown one. cpu and memory: a whole number from 0 to 100, or null when it isn't known. cpu_long: true or false, never true while cpu is null. disks: by session id (ses- and 12 of a-z and 2-7), a whole number from 0 to 100; a session whose disk isn't known is left out, never null. id: a lowercase UUID v4.";

const SES_A: &str = "ses-aaaaaaaaaaaa";
const SES_B: &str = "ses-bbbbbbbb2347";

/// The example of session-v1.
fn example() -> Value {
    json!({"type": "session", "data": {
        "v": 1, "op": "load", "id": "77777777-7777-4777-8777-000000000001",
        "cpu": 12, "cpu_long": false, "memory": 43, "disks": {SES_A: 84},
    }})
}

/// The example with the members of `set` in its `data`.
fn with(set: Value) -> Value {
    let mut message = example();
    for (k, v) in set.as_object().unwrap() {
        message["data"][k] = v.clone();
    }
    message
}

/// The example without its member `field`.
fn without(field: &str) -> Value {
    let mut message = example();
    let data = message["data"].as_object_mut().unwrap();
    data.remove(field).unwrap();
    message
}

fn load_vectors() -> Value {
    let read = |name: &str, set: Value| json!({"name": name, "message": with(set)});
    let refused = |name: &str, message: Value, why: &str| json!({"name": name, "message": message, "why": why});
    let bad =
        |name: &str, field: &str, value: Value| refused(name, with(json!({field: value})), field);
    json!({
        "name": FILE,
        "kind": "vectors",
        "requires": "load",
        "note": NOTE,
        "read": [
            read("example", json!({})),
            read("nothing_known", json!({"cpu": null, "memory": null, "disks": {}})),
            read("nothing_used", json!({"cpu": 0, "memory": 0, "disks": {SES_A: 0}})),
            read(
                "all_used_for_long",
                json!({"cpu": 100, "cpu_long": true, "memory": 100, "disks": {SES_A: 100}}),
            ),
            read("two_disks", json!({"disks": {SES_A: 84, SES_B: 7}})),
        ],
        "refused": [
            refused("without_id", without("id"), "fields"),
            refused("without_cpu", without("cpu"), "fields"),
            refused("without_cpu_long", without("cpu_long"), "fields"),
            refused("without_memory", without("memory"), "fields"),
            refused("without_disks", without("disks"), "fields"),
            refused("unknown_field", with(json!({"swap": 3})), "fields"),
            refused("another_version", with(json!({"v": 2})), "fields"),
            bad("id_no_uuid_v4", "id", json!("load-1")),
            bad("cpu_over_100", "cpu", json!(101)),
            bad("cpu_negative", "cpu", json!(-1)),
            bad("cpu_a_string", "cpu", json!("12")),
            bad("cpu_a_boolean", "cpu", json!(true)),
            bad("cpu_long_null", "cpu_long", json!(null)),
            bad("cpu_long_a_number", "cpu_long", json!(1)),
            refused(
                "cpu_long_of_an_unknown_cpu",
                with(json!({"cpu": null, "cpu_long": true})),
                "cpu_long",
            ),
            bad("memory_over_100", "memory", json!(256)),
            bad("memory_negative", "memory", json!(-1)),
            bad("memory_a_string", "memory", json!("43")),
            bad("disks_null", "disks", json!(null)),
            bad("disks_a_list", "disks", json!([84])),
            bad("disk_null", "disks", json!({SES_A: null})),
            bad("disk_over_100", "disks", json!({SES_A: 101})),
            bad("disk_negative", "disks", json!({SES_A: -1})),
            bad("disk_a_string", "disks", json!({SES_A: "84"})),
            bad("disk_of_no_session", "disks", json!({SES_A: 84, "/home": 84})),
        ],
    })
}

fn cases(section: &str, count: usize) -> Vec<Value> {
    let file = load(FILE);
    let cases = file[section].as_array().unwrap().clone();
    assert_eq!(cases.len(), count, "{section}");
    cases
}

#[test]
#[ignore = "writes the load vectors"]
fn write_load_vectors() {
    let mut text = serde_json::to_string_pretty(&load_vectors()).unwrap();
    text.push('\n');
    let path = fixtures_dir().join(format!("{FILE}.json"));
    std::fs::write(path, text).unwrap();
}

#[test]
fn load_file_is_what_the_generator_makes() {
    assert_eq!(
        load(FILE),
        load_vectors(),
        "regenerate with write_load_vectors"
    );
}

/// Each message as a client's channel reads it, and its reader alone.
#[test]
fn loads_read_as_the_vectors_say() {
    for case in cases("read", 5) {
        let message = &case["message"];
        let read = Load::from_data(&message["data"]).unwrap_or_else(|e| panic!("{case}: {e}"));
        assert_eq!(read.to_json(), *message, "{case}: round trip");
        assert_eq!(
            Incoming::parse(message.to_string().as_bytes()),
            Ok(Incoming::Load(Box::new(read))),
            "{case}"
        );
    }
    for case in cases("refused", 25) {
        let message = &case["message"];
        let why = case["why"].as_str().unwrap();
        assert_eq!(Load::from_data(&message["data"]), Err(why), "{case}");
        assert_eq!(
            Incoming::parse(message.to_string().as_bytes()),
            Err(why),
            "{case}"
        );
    }
}

/// A channel's record may hold a fraction, which is no percentage here, but
/// no key twice.
#[test]
fn a_fraction_and_a_key_twice_are_refused() {
    let written = |cpu: &str| {
        let text = example()
            .to_string()
            .replace(r#""cpu":12"#, &format!(r#""cpu":{cpu}"#));
        Incoming::parse(text.as_bytes())
    };
    assert!(written("12").is_ok());
    assert_eq!(written("12.5"), Err("cpu"));
    assert_eq!(written("12.0"), Err("cpu"));
    assert_eq!(written(r#"12,"cpu":13"#), Err("not strict JSON"));
}

/// What a host makes reads, under an `id` of its own each time.
#[test]
fn a_hosts_load_reads() {
    let disks = [(SES_A.to_owned(), 84)].into();
    let made = Load::new(Some(12), false, Some(43), disks).unwrap();
    assert_eq!(Load::from_data(&made.to_json()["data"]), Ok(made.clone()));
    let again = Load::new(made.cpu, made.cpu_long, made.memory, made.disks.clone()).unwrap();
    assert_ne!(made.id, again.id);
    // What no reader takes isn't made: it would close the app's channel.
    let made = |cpu, long, sid: &str| {
        let disks = [(sid.to_owned(), 84)].into();
        Load::new(cpu, long, Some(43), disks).map(|_| ())
    };
    assert_eq!(made(Some(101), false, SES_A), Err("cpu"));
    assert_eq!(made(None, true, SES_A), Err("cpu_long"));
    assert_eq!(made(None, false, "ses-1"), Err("disks"));
}
