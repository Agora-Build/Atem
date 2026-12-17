//! `session/identity-v1` through the production exports: each `atem_id`'s
//! verdict and each display name's check (the core's runner is
//! `crates/atem-client/tests/identity.rs`).
use atem_client_ffi::identity::{atem_id_ok, display_name_check};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!(
        "../../../designs/protocol/fixtures/session/identity-v1.json"
    ))
    .unwrap()
}

#[test]
fn shared_atem_ids_through_the_production_binding() {
    let vectors = vectors();
    let cases = vectors["atem_id"].as_array().unwrap();
    assert!(cases.len() >= 15);
    for case in cases {
        let id = case["id"].as_str().unwrap().to_owned();
        assert_eq!(atem_id_ok(id), case["valid"] == true, "{}", case["name"]);
    }
}

#[test]
fn shared_display_names_through_the_production_binding() {
    let vectors = vectors();
    let cases = vectors["display_name"].as_array().unwrap();
    assert!(cases.len() >= 40);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let input = case["input"].as_str().unwrap();
        let check = display_name_check(input.to_owned());
        assert_eq!(
            check.display_name.as_deref(),
            case.get("display_name").and_then(Value::as_str),
            "{name}"
        );
        assert_eq!(
            check.refused.as_deref(),
            case.get("refused").and_then(Value::as_str),
            "{name}"
        );
        assert_eq!(
            check.at.as_deref(),
            case.get("at").and_then(Value::as_str),
            "{name}"
        );
        assert_eq!(check.reason.is_some(), check.refused.is_some(), "{name}");
        assert_eq!(
            check.display_name.as_deref() == Some(input),
            case["wire"] == true,
            "{name}: as it travels"
        );
    }
}
