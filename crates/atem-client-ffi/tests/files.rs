//! `session/files-v1` through the production exports: the limits of files in
//! chat, each described file's check and each disk name's sent name (the
//! core's runner is `crates/atem-client/tests/session_files.rs`).
use atem_client_ffi::files::{
    ChatFile, ChatFileLimits, chat_file_check, chat_file_limits, chat_file_name,
};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!(
        "../../../designs/protocol/fixtures/session/files-v1.json"
    ))
    .unwrap()
}

fn text(v: &Value) -> String {
    v.as_str().unwrap().to_owned()
}

#[test]
fn shared_limits_and_files_through_the_production_binding() {
    let vectors = vectors();
    let limits = &vectors["limits"];
    assert_eq!(
        chat_file_limits(),
        ChatFileLimits {
            file_bytes: limits["file_bytes"].as_u64().unwrap(),
            files: limits["files"].as_u64().unwrap() as u32,
            piece_bytes: limits["piece_bytes"].as_u64().unwrap() as u32,
        }
    );
    for case in vectors["files"].as_array().unwrap() {
        let file = &case["file"];
        let file = ChatFile {
            file_id: text(&file["file_id"]),
            name: text(&file["name"]),
            size: file["size"].as_u64().unwrap(),
            digest: text(&file["digest"]),
            media_type: text(&file["media_type"]),
        };
        let breaks = chat_file_check(file);
        assert_eq!(breaks.as_deref(), case["breaks"].as_str(), "{case}");
    }
}

#[test]
fn shared_disk_names_through_the_production_binding() {
    for case in vectors()["names"].as_array().unwrap() {
        assert_eq!(
            chat_file_name(text(&case["disk"])),
            text(&case["sent"]),
            "{}",
            case["name"]
        );
    }
}
