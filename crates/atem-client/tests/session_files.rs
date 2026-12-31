//! `designs/protocol/fixtures/session/files-v1.json`: files in chat
//! (session-v1 §6 "Files"): the limits; files as their sender describes
//! them, each with the field that breaks its rule; names on a disk and the
//! names they are sent under; and the messages (`file_open`, `file_put`,
//! `file_drop`, their answer `file_state`, `file_get`, its answer
//! `file_data`, and the errors) with what the strict decoder makes of each. A prompt's `files` are in
//! `session/submit-v1.json`.
//!
//! `write_files_vectors` (ignored) writes the file from `files_vectors`,
//! whose expected results are written here by hand. The other tests read the
//! file: that it is what the generator makes now, and that the core reads
//! every case as it says. The Swift, Kotlin and WASM suites and the FFI's
//! own test run the limits, the files and the names through their exports;
//! `scripts/check-r9-vectors.py` checks it with rules of its own.
mod support;

use atem_client::canonical::sha256_hex;
use atem_client::session::files::{
    ChatFile, FileState, MAX_FILE_BYTES, MAX_FILES, PIECE_BYTES, file_name, is_file_name,
};
use atem_client::session::r9::Incoming;
use atem_client::session::wire::{self, Envelope, Op};
use serde_json::{Value, json};
use support::{fixtures_dir, load};

const FILE: &str = "session/files-v1";

const NOTE: &str = "Files in chat (session-v1 §6 Files). limits: file_bytes the bytes of one file, files the files of one prompt, piece_bytes the bytes of one file_put or file_data before base64. files: a file as its sender describes it; breaks is the first field, in the order file_id, name, size, digest, media_type, that breaks its rule (a host refuses the file invalid_request, an app doesn't send it), null when none does. file_id: a lowercase UUID v4. name: 1 to 255 bytes of UTF-8 in NFC, not . or .., without / and without a character of General Category Cc, Cf, Zl or Zp. size: 0 to file_bytes. digest: 64 lowercase hex, the SHA-256 of the whole file. media_type: 1 to 127 bytes of U+0020 to U+007E. names: disk, a file's name on the sender's disk, and sent, the name it is sent under: the characters of Cc, Cf, Zl and Zp left out, each / as _, the rest in NFC, White_Space trimmed at both ends, file when that leaves nothing, . or .., and at most 255 bytes: a longer one is cut at a character, its extension (from the last ., unless that is the first character or it is over 32 bytes long with its dot) kept. Every character in these vectors is assigned in Unicode 15.0. messages: data is the data of a {type: session} message, decodes whether the strict decoder takes it. What a message needs to decode is its shape: binding without lease_epoch, a file with its five fields (others are ignored), strings and integers from 0 to 2^53-1 where they belong; a file_state's and a file_data's file_id is a UUID v4, an error's file_ids a list of strings. The other rules are the host's: a file that breaks one, a piece that isn't base64 of 1 to piece_bytes bytes, or an offset other than what the host has (at or after the file's end for a file_get) decodes and is refused invalid_request.";

const ID: &str = "66666666-6666-4666-8666-000000000001";

/// `report.pdf`, 123,456 bytes.
fn report() -> Value {
    json!({
        "file_id": ID,
        "name": "report.pdf",
        "size": 123_456,
        "digest": sha256_hex(b"report.pdf"),
        "media_type": "application/pdf"
    })
}

/// `object` with the members of `set`.
fn with(object: Value, set: Value) -> Value {
    let mut object = object;
    for (k, v) in set.as_object().unwrap() {
        object[k] = v.clone();
    }
    object
}

/// `object` without its member `field`.
fn without(object: Value, field: &str) -> Value {
    let mut object = object;
    object.as_object_mut().unwrap().remove(field).unwrap();
    object
}

fn described_files() -> Vec<Value> {
    let case = |name: &str, set: Value, breaks: Option<&str>| json!({"name": name, "file": with(report(), set), "breaks": breaks});
    let good = |name: &str, set: Value| case(name, set, None);
    let id = |name: &str, id: &str| case(name, json!({"file_id": id}), Some("file_id"));
    let name = |name: &str, bad: &str| case(name, json!({"name": bad}), Some("name"));
    let size = |name: &str, bad: u64| case(name, json!({"size": bad}), Some("size"));
    let digest = |name: &str, bad: &str| case(name, json!({"digest": bad}), Some("digest"));
    let media = |name: &str, bad: &str| case(name, json!({"media_type": bad}), Some("media_type"));
    let sha = sha256_hex(b"report.pdf");
    vec![
        good("plain", json!({})),
        good("empty_file", json!({"size": 0, "digest": sha256_hex(b"")})),
        good("largest_size", json!({"size": 52_428_800})),
        good("name_in_another_script", json!({"name": "週報 (1).pdf"})),
        good("name_starting_with_a_dot", json!({"name": ".env"})),
        good("name_of_three_dots", json!({"name": "..."})),
        good("name_with_a_backslash", json!({"name": "a\\b.txt"})),
        good("name_of_255_bytes", json!({"name": "é".repeat(127) + "x"})),
        good(
            "media_type_with_a_parameter",
            json!({"media_type": "text/plain; charset=utf-8"}),
        ),
        good(
            "media_type_of_127_bytes",
            json!({"media_type": "x".repeat(127)}),
        ),
        id("file_id_empty", ""),
        id("file_id_upper_case", "ABCDEFAB-6666-4666-8666-000000000001"),
        id(
            "file_id_of_version_1",
            "66666666-6666-1666-8666-000000000001",
        ),
        id("file_id_a_path", "../../../../../../../../etc/passwd/x"),
        name("name_empty", ""),
        name("name_a_dot", "."),
        name("name_two_dots", ".."),
        name("name_with_a_slash", "../report.pdf"),
        name("name_with_a_newline", "report\n.pdf"),
        name("name_with_a_nul", "report\0.pdf"),
        name("name_with_a_bidi_override", "exe\u{202e}fdp.sh"),
        name("name_with_a_zero_width_joiner", "👨\u{200d}💻.png"),
        name("name_with_a_line_separator", "report\u{2028}.pdf"),
        name("name_with_a_paragraph_separator", "report\u{2029}.pdf"),
        name("name_decomposed", "e\u{301}cole.txt"),
        name("name_of_256_bytes", &"é".repeat(128)),
        size("size_one_byte_more", 52_428_801),
        size("size_the_largest_integer", 9_007_199_254_740_991),
        digest("digest_empty", ""),
        digest("digest_upper_case", &sha.to_uppercase()),
        digest("digest_of_63_digits", &sha[1..]),
        digest("digest_with_its_algorithm", &format!("sha256:{sha}")),
        media("media_type_empty", ""),
        media("media_type_of_128_bytes", &"x".repeat(128)),
        media("media_type_with_a_newline", "text/plain\n"),
        media("media_type_not_ascii", "text/plaïn"),
        case(
            "the_first_field_is_named",
            json!({"name": "", "size": 52_428_801, "digest": "", "media_type": ""}),
            Some("name"),
        ),
    ]
}

fn disk_names() -> Vec<Value> {
    let case =
        |name: &str, disk: &str, sent: &str| json!({"name": name, "disk": disk, "sent": sent});
    let same = |name: &str, disk: &str| case(name, disk, disk);
    let long = "n".repeat(300);
    vec![
        same("plain", "report.pdf"),
        same("another_script", "週報 (1).pdf"),
        // A macOS screenshot: U+202F before PM.
        same(
            "narrow_no_break_space",
            "Screenshot 2026-12-29 at 3.04.05\u{202f}PM.png",
        ),
        case("decomposed", "e\u{301}cole.txt", "\u{e9}cole.txt"),
        same("starts_with_a_dot", ".env"),
        same("three_dots", "..."),
        same("a_backslash", "a\\b.txt"),
        same("255_bytes", &"n".repeat(255)),
        case("empty", "", "file"),
        case("spaces", " \u{3000} ", "file"),
        case("only_hidden_characters", "\u{200b}\n", "file"),
        case("a_dot", ".", "file"),
        case("two_dots", "..", "file"),
        case("two_dots_once_cleaned", ".\u{200b}. ", "file"),
        case("a_slash", "/", "_"),
        case("a_path", "../../etc/passwd", ".._.._etc_passwd"),
        case("spaces_at_the_ends", "  my report.pdf ", "my report.pdf"),
        case("a_newline", "report\n.pdf", "report.pdf"),
        case("a_nul", "report\0.pdf", "report.pdf"),
        case("a_bidi_override", "exe\u{202e}fdp.sh", "exefdp.sh"),
        case("a_byte_order_mark", "\u{feff}notes.txt", "notes.txt"),
        case("an_emoji_joined", "👨\u{200d}💻.png", "👨💻.png"),
        case("a_line_separator", "a\u{2028}b\u{2029}c.txt", "abc.txt"),
        case(
            "long_with_an_extension",
            &format!("{long}.pdf"),
            &format!("{}.pdf", &long[..251]),
        ),
        // 125 é are 250 bytes, one more would be 252 of the 251 left.
        case(
            "long_cut_at_a_character",
            &format!("{}.pdf", "é".repeat(200)),
            &format!("{}.pdf", "é".repeat(125)),
        ),
        case("long_without_an_extension", &long, &long[..255]),
        case(
            "long_with_an_extension_of_32_bytes",
            &format!("{long}.{}", "x".repeat(31)),
            &format!("{}.{}", &long[..223], "x".repeat(31)),
        ),
        case(
            "long_with_an_extension_of_33_bytes",
            &format!("{long}.{}", "x".repeat(32)),
            &long[..255],
        ),
        case(
            "long_starting_with_its_only_dot",
            &format!(".{long}"),
            &format!(".{}", &long[..254]),
        ),
    ]
}

fn binding() -> Value {
    json!({
        "target": {
            "account_id": "acct-1",
            "atem_device_id": "host-a",
            "host_trust_gen": 1,
            "session_id": "ses-abcdefgh2345",
            "process_gen": "22222222-2222-4222-8222-222222222222"
        },
        "attachment_gen": "33333333-3333-4333-8333-333333333333"
    })
}

fn messages() -> Vec<Value> {
    const RE: &str = "11111111-1111-4111-8111-000000000001";
    let request = |op: &str, set: Value| {
        let head = json!({"v": 1, "op": op, "id": RE, "binding": binding()});
        with(head, set)
    };
    let answer = |op: &str, set: Value| {
        let head =
            json!({"v": 1, "op": op, "id": "11111111-1111-4111-8111-000000000002", "re": RE});
        with(head, set)
    };
    let open = |file: Value| request("file_open", json!({"file": file}));
    let put = || {
        let piece = json!({"file_id": ID, "offset": 0, "data": "aGVsbG8="});
        request("file_put", piece)
    };
    let drop = || request("file_drop", json!({"file_id": ID}));
    let state = || {
        answer(
            "file_state",
            json!({"file_id": ID, "received": 98_304, "ready": false}),
        )
    };
    let get = || request("file_get", json!({"file_id": ID, "offset": 98_304}));
    let data = || {
        let piece = json!({"file_id": ID, "offset": 98_304, "data": "aGVsbG8="});
        answer("file_data", piece)
    };
    let error = |set: Value| answer("error", set);
    let other = "66666666-6666-4666-8666-000000000002";
    let not_ready = |ids: Value| error(json!({"code": "files_not_ready", "file_ids": ids}));
    let leased = with(binding(), json!({"lease_epoch": 1}));

    let ok = |name: &str, data: Value| json!({"name": name, "data": data, "decodes": true});
    let no = |name: &str, data: Value| json!({"name": name, "data": data, "decodes": false});
    vec![
        ok("file_open", open(report())),
        ok(
            "file_open_of_a_file_a_host_refuses",
            open(with(report(), json!({"name": "../report.pdf"}))),
        ),
        ok("file_put", put()),
        ok(
            "file_put_further_on",
            with(put(), json!({"offset": 98_304})),
        ),
        ok(
            "file_put_a_host_refuses",
            with(put(), json!({"data": "not base64"})),
        ),
        ok("file_drop", drop()),
        ok("file_state", state()),
        ok(
            "file_state_ready",
            with(state(), json!({"received": 123_456, "ready": true})),
        ),
        ok("error_no_space", error(json!({"code": "no_space"}))),
        ok(
            "error_digest_mismatch",
            error(json!({"code": "digest_mismatch"})),
        ),
        ok("error_files_not_ready", not_ready(json!([ID, other]))),
        ok("file_get", get()),
        ok("file_data", data()),
        ok("error_file_gone", error(json!({"code": "file_gone"}))),
        ok("error_file_changed", error(json!({"code": "file_changed"}))),
        no(
            "file_open_without_binding",
            without(open(report()), "binding"),
        ),
        no("file_put_without_binding", without(put(), "binding")),
        no("file_drop_without_binding", without(drop(), "binding")),
        no(
            "file_open_with_a_lease_epoch",
            with(open(report()), json!({"binding": leased})),
        ),
        no(
            "file_put_with_a_lease_epoch",
            with(put(), json!({"binding": leased})),
        ),
        no(
            "file_drop_with_a_lease_epoch",
            with(drop(), json!({"binding": leased})),
        ),
        no(
            "file_open_without_a_digest",
            open(without(report(), "digest")),
        ),
        ok(
            "file_open_with_an_unknown_field",
            open(with(report(), json!({"path": "/tmp/report.pdf"}))),
        ),
        no(
            "file_open_size_a_string",
            open(with(report(), json!({"size": "123456"}))),
        ),
        no(
            "file_open_size_negative",
            open(with(report(), json!({"size": -1}))),
        ),
        no("file_put_without_an_offset", without(put(), "offset")),
        no(
            "file_put_offset_negative",
            with(put(), json!({"offset": -1})),
        ),
        no(
            "file_put_data_a_list",
            with(put(), json!({"data": [104, 101]})),
        ),
        no(
            "file_drop_file_id_a_number",
            with(drop(), json!({"file_id": 1})),
        ),
        no("file_state_without_ready", without(state(), "ready")),
        no(
            "file_state_ready_a_string",
            with(state(), json!({"ready": "true"})),
        ),
        no(
            "file_state_file_id_no_uuid_v4",
            with(state(), json!({"file_id": "report.pdf"})),
        ),
        no("file_get_without_binding", without(get(), "binding")),
        no(
            "file_get_with_a_lease_epoch",
            with(get(), json!({"binding": leased})),
        ),
        no("file_get_without_an_offset", without(get(), "offset")),
        no(
            "file_get_offset_negative",
            with(get(), json!({"offset": -1})),
        ),
        no("file_data_without_data", without(data(), "data")),
        no(
            "file_data_data_a_list",
            with(data(), json!({"data": [104, 101]})),
        ),
        no(
            "file_data_file_id_no_uuid_v4",
            with(data(), json!({"file_id": "report.pdf"})),
        ),
        no("error_file_ids_a_string", not_ready(json!(ID))),
        no("error_file_ids_a_number", not_ready(json!([1]))),
    ]
}

fn files_vectors() -> Value {
    json!({
        "name": FILE,
        "kind": "vectors",
        "requires": "files",
        "note": NOTE,
        "limits": {"file_bytes": 52_428_800, "files": 10, "piece_bytes": 98_304},
        "files": described_files(),
        "names": disk_names(),
        "messages": messages(),
    })
}

fn cases<'a>(file: &'a Value, section: &str, count: usize) -> Vec<(&'a str, &'a Value)> {
    let cases = file[section].as_array().unwrap();
    assert_eq!(cases.len(), count, "{section}");
    cases
        .iter()
        .map(|c| (c["name"].as_str().unwrap(), c))
        .collect()
}

#[test]
#[ignore = "writes the files vectors"]
fn write_files_vectors() {
    let mut text = serde_json::to_string_pretty(&files_vectors()).unwrap();
    text.push('\n');
    let path = fixtures_dir().join(format!("{FILE}.json"));
    std::fs::write(path, text).unwrap();
}

#[test]
fn files_file_is_what_the_generator_makes() {
    assert_eq!(
        load(FILE),
        files_vectors(),
        "regenerate with write_files_vectors"
    );
}

#[test]
fn limits_and_described_files_are_judged_as_the_vectors_say() {
    let file = load(FILE);
    let limits =
        json!({"file_bytes": MAX_FILE_BYTES, "files": MAX_FILES, "piece_bytes": PIECE_BYTES});
    assert_eq!(file["limits"], limits);
    for (name, case) in cases(&file, "files", 37) {
        let read: ChatFile = serde_json::from_value(case["file"].clone()).unwrap();
        assert_eq!(read.check().err(), case["breaks"].as_str(), "{name}");
        assert_eq!(serde_json::to_value(&read).unwrap(), case["file"], "{name}");
    }
}

#[test]
fn disk_names_are_sent_as_the_vectors_say() {
    for (name, case) in cases(&load(FILE), "names", 29) {
        let disk = case["disk"].as_str().unwrap();
        let sent = file_name(disk);
        assert_eq!(sent, case["sent"].as_str().unwrap(), "{name}");
        assert!(is_file_name(&sent), "{name}");
        assert_eq!(file_name(&sent), sent, "{name}: sent as it is");
    }
}

/// Each message through the strict decoder, and what a client makes of an
/// answer: a `file_state` is a session message, an error is one with the
/// files it names.
#[test]
fn messages_decode_as_the_vectors_say() {
    for (name, case) in cases(&load(FILE), "messages", 41) {
        let message = json!({"type": "session", "data": case["data"]});
        let bytes = serde_json::to_vec(&message).unwrap();
        let decoded = wire::decode(&bytes);
        let is_error = case["data"]["op"] == "error";
        if case["decodes"] == false {
            assert!(decoded.is_err(), "{name}");
            assert_eq!(Incoming::parse(&bytes).is_err(), is_error, "{name}");
            continue;
        }
        let envelope = decoded.unwrap_or_else(|e| panic!("{name}: {e:?}"));
        let mut known = message.clone();
        if name == "file_open_with_an_unknown_field" {
            known["data"]["file"]
                .as_object_mut()
                .unwrap()
                .remove("path");
        }
        assert_eq!(wire::to_value(&envelope), known, "{name}: round trip");
        let Envelope::Session(m) = envelope else {
            panic!("{name}")
        };
        match (Incoming::parse(&bytes).unwrap(), m.op) {
            (Incoming::Error(e), Op::Error { file_ids, .. }) => {
                assert_eq!(e.file_ids, file_ids, "{name}");
                assert_eq!(e.code == "files_not_ready", !file_ids.is_empty(), "{name}");
                assert_eq!(e.to_json(), message, "{name}: round trip");
            }
            (Incoming::Other, Op::FileState(FileState { ready, .. })) => {
                assert_eq!(ready, name == "file_state_ready");
            }
            (Incoming::Other, Op::FileOpen { file, .. }) => {
                assert_eq!(
                    file.check().is_err(),
                    name == "file_open_of_a_file_a_host_refuses"
                );
            }
            (
                Incoming::Other,
                Op::FilePut { .. } | Op::FileDrop { .. } | Op::FileGet { .. } | Op::FileData { .. },
            ) => {}
            other => panic!("{name}: {other:?}"),
        }
    }
}
