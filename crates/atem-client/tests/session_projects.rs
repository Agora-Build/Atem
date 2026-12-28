//! `session_projects` of `designs/protocol/fixtures/host-work/requests-v1.json`:
//! which project a session belongs to and what a launch there gets
//! (designs/projects.md §4), through the shared core's matching functions.
//! The Swift, Kotlin and WASM suites run the same group, and
//! `scripts/check-r9-vectors.py` derives each verdict itself.

use atem_client::encoding::Hash32;
use atem_client::membership::projects::Project;
use atem_client::project_repos::ReposDocument;
use atem_client::session_project::{
    ProjectRepos, launch_project, matching_projects, session_project,
};
use serde_json::{Value, json};

/// The group, read with plain serde_json: the file holds cases a strict
/// reader refuses.
fn group() -> Value {
    let file: Value = serde_json::from_str(include_str!(
        "../../../designs/protocol/fixtures/host-work/requests-v1.json"
    ))
    .unwrap();
    file["session_projects"].clone()
}

fn project(v: &Value) -> Project {
    Project {
        id: v["id"].as_str().unwrap().into(),
        name: v["name"].as_str().unwrap().into(),
        address: v["address"].as_str().unwrap().into(),
        hosts: serde_json::from_value(v["hosts"].clone()).unwrap(),
        messaging: v["messaging"].as_bool().unwrap(),
        repos_hash: v["repos_hash"]
            .as_str()
            .map(|h| Hash32::from_hex(h).unwrap()),
    }
}

#[test]
fn a_session_belongs_to_the_project_the_vectors_say() {
    let group = group();
    let projects: Vec<Project> = group["projects"]
        .as_array()
        .unwrap()
        .iter()
        .map(project)
        .collect();
    let repos: ProjectRepos = group["documents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| ReposDocument::read(d.as_str().unwrap().as_bytes()).unwrap())
        .collect();
    let cases = group["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 17);
    for case in cases {
        let name = &case["name"];
        let named = case["named"].as_str();
        let matches = matching_projects(
            &projects,
            &repos,
            case["host_id"].as_str().unwrap(),
            case["repo_key"].as_str(),
        );
        let ids: Vec<&str> = matches.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(json!(ids), case["matches"], "{name}");
        let id = |p: Option<&Project>| p.map(|p| p.id.clone());
        assert_eq!(
            json!(id(session_project(&matches, named))),
            case["project_id"],
            "{name}"
        );
        let launch = match launch_project(&matches, named) {
            Ok(project) => json!({"project_id": id(project)}),
            Err(detail) => json!({"code": "forbidden", "detail": detail}),
        };
        assert_eq!(launch, case["launch"], "{name}");
    }
}

/// A document holds the repos as Git spells them; a session is matched by its
/// repo key, whatever order the spelling sorts them in.
#[test]
fn a_repo_spelled_with_capitals_matches_its_key() {
    let mut project = project(&group()["projects"][0]);
    let labels = [
        "github.com/Zed/Editor",
        "github.com/agora-build/atem",
        "github.com/Acme/Web",
    ];
    let document = ReposDocument::build(&project.id, &labels).unwrap();
    project.repos_hash = Some(document.repos_hash());
    let (projects, host) = ([project], group()["projects"][0]["hosts"][0].clone());
    let repos: ProjectRepos = [document].into_iter().collect();
    let matches =
        |key: &str| matching_projects(&projects, &repos, host.as_str().unwrap(), Some(key)).len();
    for label in labels {
        assert_eq!(matches(&label.to_ascii_lowercase()), 1, "{label}");
    }
    assert_eq!(matches("github.com/acme/other"), 0);
}
