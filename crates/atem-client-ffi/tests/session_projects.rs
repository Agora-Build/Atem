//! `session_projects` of `host-work/requests-v1` through the production
//! exports: which projects match a session, and which one it belongs to
//! (the core's runner is `crates/atem-client/tests/session_projects.rs`).
use atem_client_ffi::error::AtemError;
use atem_client_ffi::session_project::{matching_projects, session_project};
use atem_client_ffi::types::ProjectInfo;
use serde_json::{Value, json};

#[test]
fn shared_session_projects_through_the_production_binding() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../designs/protocol/fixtures/host-work/requests-v1.json"
    ))
    .unwrap();
    let group = &vectors["session_projects"];
    let projects: Vec<ProjectInfo> = group["projects"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| ProjectInfo {
            id: p["id"].as_str().unwrap().into(),
            name: p["name"].as_str().unwrap().into(),
            address: p["address"].as_str().unwrap().into(),
            hosts: serde_json::from_value(p["hosts"].clone()).unwrap(),
            messaging: p["messaging"].as_bool().unwrap(),
            repos_hash: p["repos_hash"].as_str().map(str::to_owned),
        })
        .collect();
    let documents: Vec<Vec<u8>> = group["documents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d.as_str().unwrap().as_bytes().to_vec())
        .collect();
    for case in group["cases"].as_array().unwrap() {
        let name = &case["name"];
        let matches = matching_projects(
            projects.clone(),
            documents.clone(),
            case["host_id"].as_str().unwrap().into(),
            case["repo_key"].as_str().map(str::to_owned),
        )
        .unwrap();
        let ids: Vec<&str> = matches.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(json!(ids), case["matches"], "{name}");
        let named = case["named"].as_str().map(str::to_owned);
        let project = session_project(matches, named).unwrap();
        assert_eq!(json!(project.map(|p| p.id)), case["project_id"], "{name}");
    }
    assert!(matches!(
        matching_projects(projects, vec![b"{}".to_vec()], "h".into(), None),
        Err(AtemError::Repos { code, .. }) if code == "malformed"
    ));
}
