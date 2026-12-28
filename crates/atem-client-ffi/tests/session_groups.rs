//! `session_groups` of `host-work/requests-v1` through the production
//! exports: which groups match a session, and which one it belongs to
//! (the core's runner is `crates/atem-client/tests/session_groups.rs`).
use atem_client_ffi::error::AtemError;
use atem_client_ffi::session_group::{matching_groups, session_group};
use atem_client_ffi::types::GroupInfo;
use serde_json::{Value, json};

#[test]
fn shared_session_groups_through_the_production_binding() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../designs/protocol/fixtures/host-work/requests-v1.json"
    ))
    .unwrap();
    let section = &vectors["session_groups"];
    let groups: Vec<GroupInfo> = section["groups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| GroupInfo {
            id: p["id"].as_str().unwrap().into(),
            name: p["name"].as_str().unwrap().into(),
            address: p["address"].as_str().unwrap().into(),
            hosts: serde_json::from_value(p["hosts"].clone()).unwrap(),
            messaging: p["messaging"].as_bool().unwrap(),
            repos_hash: p["repos_hash"].as_str().map(str::to_owned),
        })
        .collect();
    let documents: Vec<Vec<u8>> = section["documents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d.as_str().unwrap().as_bytes().to_vec())
        .collect();
    for case in section["cases"].as_array().unwrap() {
        let name = &case["name"];
        let matches = matching_groups(
            groups.clone(),
            documents.clone(),
            case["host_id"].as_str().unwrap().into(),
            case["repo_key"].as_str().map(str::to_owned),
        )
        .unwrap();
        let ids: Vec<&str> = matches.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(json!(ids), case["matches"], "{name}");
        let named = case["named"].as_str().map(str::to_owned);
        let group = session_group(matches, named).unwrap();
        assert_eq!(json!(group.map(|p| p.id)), case["group_id"], "{name}");
    }
    assert!(matches!(
        matching_groups(groups, vec![b"{}".to_vec()], "h".into(), None),
        Err(AtemError::Repos { code, .. }) if code == "malformed"
    ));
}
