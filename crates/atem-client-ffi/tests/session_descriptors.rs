//! `session/descriptors-v1` through the production export: each case
//! refused (`None`), or its `SessionInfo` with the optional fields as the
//! file reads them (the core's runner is
//! `crates/atem-client/tests/session_descriptors.rs`).
use atem_client_ffi::connection::session_descriptor_read;
use serde_json::{Value, json};

/// A case's descriptor as exact text: its `raw`, else the base with its
/// `set` fields set and its `unset` ones removed.
fn text_of(base: &Value, case: &Value) -> String {
    if let Some(raw) = case["raw"].as_str() {
        return raw.to_owned();
    }
    let mut d = base.clone();
    for (k, v) in case["set"].as_object().unwrap() {
        d[k] = v.clone();
    }
    for k in case["unset"].as_array().into_iter().flatten() {
        d.as_object_mut().unwrap().remove(k.as_str().unwrap());
    }
    serde_json::to_string(&d).unwrap()
}

#[test]
fn shared_descriptors_through_the_production_binding() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../designs/protocol/fixtures/session/descriptors-v1.json"
    ))
    .unwrap();
    let cases = vectors["cases"].as_array().unwrap();
    assert!(cases.len() >= 40);
    let mut kept = 0;
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let info = session_descriptor_read(text_of(&vectors["base"], case));
        if case["valid"] == false {
            assert!(info.is_none(), "{name}");
            continue;
        }
        let info = info.unwrap_or_else(|| panic!("{name}: refused"));
        let last = info.last_message.as_ref().map(|m| {
            json!({"message_id": m.message_id, "role": m.role, "at": m.at, "preview": m.preview})
        });
        kept += usize::from(last.is_some());
        let got = json!({
            "model": info.model,
            "models": info.models,
            "sign_in": info.sign_in,
            "last_message": last,
            "project_id": info.project_id,
        });
        assert_eq!(got, case["read"], "{name}");
        // The row's own JSON carries exactly what was read.
        let row: Value = serde_json::from_str(&info.json).unwrap();
        assert_eq!(
            row.get("last_message").cloned().unwrap_or(Value::Null),
            case["read"]["last_message"],
            "{name}"
        );
    }
    assert!(kept >= 5);
}
