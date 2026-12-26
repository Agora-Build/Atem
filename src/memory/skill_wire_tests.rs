//! A skill row as the client reads and sends it, over Atem's synthetic rows
//! (`designs/protocol/fixtures/skills-wire/`, see its README), beside the
//! fake Station's own check of the same rows. The sealed files themselves
//! are the shared core's (`crates/atem-client/tests/rows.rs`).
use super::*;
use crate::memory::fake_station_skills::batch;
use crate::memory::model::Scope;
use crate::memory::test_rows::{open_skill, seal_skill};
use serde_json::{Value, json};

fn fixture(name: &str) -> Value {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("designs/protocol/fixtures/skills-wire")
        .join(name);
    serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap()
}

/// The fake Station's answer to a push of `row`.
fn push(row: &Value) -> (u16, Value) {
    let op = json!({"op": "push", "skill": row, "base_version": 0});
    batch(&json!({"ops": [op]}), |_| json!({"ok": true}))
}

#[test]
fn atems_row_vectors_are_read_and_stored_alike() {
    let cases = fixture("atem-rows.json");
    for case in cases["cases"].as_array().unwrap() {
        let (name, row) = (&case["name"], &case["row"]);
        let read = serde_json::from_value::<WireSkill>(row.clone());
        if case["expect"] == "accept" {
            let read = read.unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(serde_json::to_value(read).unwrap(), *row, "{name}");
            assert_eq!(push(row).0, 200, "{name}");
        } else {
            assert!(read.is_err(), "{name}");
            assert_eq!(push(row), (400, json!({"error": case["error"]})), "{name}");
        }
    }
}

fn skill(scope: Scope, files: &[(&str, &[u8])]) -> Skill {
    let files = files.iter().map(|(p, b)| (p.to_string(), b.to_vec()));
    let files: BTreeMap<String, Vec<u8>> = files.collect();
    Skill {
        scope,
        name: "demo".into(),
        version: 1,
        content_hash: crate::memory::model::skill_hash(&files),
        files,
        source_agent: "test".into(),
        source_machine: "synthetic".into(),
        created_at: 1,
        deleted: false,
        seq: 1,
    }
}

/// The four scope fields travel beside the files; a row whose fields don't
/// fit its scope is never read.
#[test]
fn a_row_carries_the_scope_fields_that_fit_and_no_other() {
    let project = "3f2b1c9e-8a4d-4f6b-9c1e-2d3a4b5c6d7e";
    for (scope, field) in [
        (Scope::Global, ""),
        (Scope::Host("build-box".into()), "host"),
        (Scope::Project(project.into()), "project"),
        (Scope::Repo("github.com/agora/atem".into()), "repo"),
    ] {
        let row = serde_json::to_value(seal_skill(skill(scope.clone(), &[]))).unwrap();
        assert_eq!(row["scope"], scope.name());
        for id in ["host", "project", "repo"] {
            assert_eq!(row[id] != "", id == field, "{row}");
        }
        assert_eq!(push(&row).1["results"][0], json!({"ok": true}));
        let read: WireSkill = serde_json::from_value(row.clone()).unwrap();
        assert_eq!(serde_json::to_value(&read).unwrap(), row);
        for bad in [("host", json!("x")), ("scope", json!("machine"))] {
            let mut row = row.clone();
            if scope.name() == "host" && bad.0 == "host" {
                row["repo"] = json!("x");
            }
            row[bad.0] = bad.1;
            assert!(serde_json::from_value::<WireSkill>(row).is_err());
        }
        let mut row = row;
        row.as_object_mut().unwrap().remove("host");
        assert!(serde_json::from_value::<WireSkill>(row).is_err());
    }
}

/// A sealed file is encoded once: about 1.33 times its size on the wire
/// (the budget is 1.4, designs/e2e-encryption.md "Performance").
#[test]
fn a_large_file_stays_within_the_wire_budget() {
    let vector = fixture("atem-large-file.json");
    let size = vector["file_bytes"].as_u64().unwrap() as usize;
    let line = vector["line"].as_str().unwrap().as_bytes();
    let file: Vec<u8> = line.iter().copied().cycle().take(size).collect();
    let large = skill(Scope::Global, &[(vector["path"].as_str().unwrap(), &file)]);
    let row = seal_skill(large.clone());
    let (_, sealed) = row.files.iter().next().unwrap();
    assert_eq!(sealed.len() as u64, vector["expect"]["e1_text_value_bytes"]);
    let body = json!({"ops": [{"op": "push", "skill": row, "base_version": 0}]});
    let ratio = body.to_string().len() as f64 / size as f64;
    assert!(ratio < 1.4, "{ratio}");
    assert_eq!(open_skill(row), large);
}
