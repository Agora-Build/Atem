//! The account-key field seal and a project's repos document through the
//! bindings (`atem_client_ffi::field_seal`, `atem_client_ffi::project_repos`),
//! over `projects/project-repos-v1.json`: every refusal
//! `AtemError::Field{code, detail}` or `AtemError::Repos{code, detail}`.
#![cfg(feature = "uniffi")]

use atem_client_ffi::AtemError;
use atem_client_ffi::field_seal::*;
use atem_client_ffi::project_repos::*;
use atem_client_ffi::service::repo_key_of_remote;
use serde_json::Value;

fn file() -> Value {
    serde_json::from_str(include_str!(
        "../../../designs/protocol/fixtures/projects/project-repos-v1.json"
    ))
    .unwrap()
}

fn s(v: &Value) -> String {
    v.as_str()
        .unwrap_or_else(|| panic!("not a string: {v}"))
        .to_owned()
}

fn list(v: &Value) -> &Vec<Value> {
    v.as_array().filter(|l| !l.is_empty()).expect("cases")
}

#[cfg(feature = "test-vectors")]
fn strings(v: &Value) -> Vec<String> {
    v.as_array().unwrap().iter().map(s).collect()
}

fn unhex(v: &Value) -> Vec<u8> {
    let text = s(v);
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn k(file: &Value, kid: &str) -> Vec<u8> {
    unhex(&file["inputs"]["k"][kid]["secret"])
}

fn field_code(e: AtemError) -> String {
    match e {
        AtemError::Field { code, .. } => code,
        other => panic!("not a Field refusal: {other:?}"),
    }
}

fn assert_repos(e: AtemError, case: &Value) {
    match e {
        AtemError::Repos { code, detail } => {
            assert_eq!(code, s(&case["code"]), "{}", case["name"]);
            assert_eq!(detail, s(&case["reason"]), "{}", case["name"]);
        }
        other => panic!("{}: not a Repos refusal: {other:?}", case["name"]),
    }
}

#[test]
fn fields_seal_open_and_refuse() {
    let file = file();
    for c in list(&file["field_seals"]) {
        let (kid, key, record, field) = (
            s(&c["kid"]),
            unhex(&c["key"]),
            s(&c["record"]),
            s(&c["field"]),
        );
        let plain = unhex(&c["plain"]);
        let fresh = field_seal(
            kid.clone(),
            key.clone(),
            record.clone(),
            field.clone(),
            plain.clone(),
        )
        .unwrap();
        for text in [s(&c["text"]), fresh] {
            if !text.is_empty() {
                assert_eq!(field_kid(text.clone()).unwrap(), kid);
            }
            let got = field_open(
                kid.clone(),
                key.clone(),
                record.clone(),
                field.clone(),
                text,
            );
            assert_eq!(got.unwrap(), plain, "{}", c["name"]);
        }
        #[cfg(feature = "test-vectors")]
        assert_eq!(
            field_seal_with_nonce(kid, key, record, field, plain, unhex(&c["nonce"])).unwrap(),
            s(&c["text"]),
            "{}",
            c["name"]
        );
    }
    for c in list(&file["field_open_refused"]) {
        let kid = s(&c["kid"]);
        let key = k(&file, &kid);
        let got = field_open(kid, key, s(&c["record"]), s(&c["field"]), s(&c["text"]));
        assert_eq!(field_code(got.unwrap_err()), s(&c["code"]), "{}", c["name"]);
    }
    let seal = |kid: &str, key: Vec<u8>| {
        field_code(field_seal(kid.into(), key, "r".into(), "f".into(), b"x".to_vec()).unwrap_err())
    };
    assert_eq!(seal("0123abcd", vec![7; 31]), "bad_key");
    assert_eq!(seal("0123ABCD", vec![7; 32]), "bad_kid");
    assert_eq!(
        field_code(field_kid(String::new()).unwrap_err()),
        "malformed"
    );
}

#[test]
fn documents_are_built_read_sealed_and_opened() {
    let file = file();
    for c in list(&file["documents"]) {
        let (id, document) = (s(&c["project_id"]), s(&c["document"]).into_bytes());
        let read = project_repos_read(document.clone()).unwrap();
        assert_eq!(read.document, document);
        assert_eq!(read.project_id, id);
        assert_eq!(read.repos_hash, s(&c["repos_hash"]));
        assert_eq!(project_repos_hash(document.clone()), read.repos_hash);
        // Every build draws its own salt.
        let built = project_repos_build(id.clone(), read.labels.iter().rev().cloned().collect());
        let built = built.unwrap();
        assert_eq!(built.labels, strings(&c["labels"]));
        assert_eq!(built.labels, read.labels);
        assert_eq!(built.repos, strings(&c["keys"]));
        assert_eq!(built.repos, read.repos);
        assert_ne!(built.repos_hash, read.repos_hash);
        #[cfg(feature = "test-vectors")]
        assert_eq!(
            project_repos_build_with_salt(id.clone(), unhex(&c["salt"]), strings(&c["repos"]))
                .unwrap(),
            read
        );
        for (kid, sealed) in c["sealed"].as_object().unwrap() {
            let key = k(&file, kid);
            let fresh = project_repos_seal(kid.clone(), key.clone(), document.clone()).unwrap();
            for text in [s(&sealed["text"]), fresh] {
                let opened =
                    project_repos_open(kid.clone(), key.clone(), id.clone(), text).unwrap();
                let taken = project_repos_accept(opened, read.repos_hash.clone(), id.clone());
                assert_eq!(taken.unwrap(), read);
            }
            #[cfg(feature = "test-vectors")]
            assert_eq!(
                project_repos_seal_with_nonce(
                    kid.clone(),
                    key.clone(),
                    document.clone(),
                    unhex(&sealed["nonce"])
                )
                .unwrap(),
                s(&sealed["text"])
            );
            // Bound to its project.
            let other = "00000000-0000-4000-8000-000000000000".to_owned();
            let got = project_repos_open(kid.clone(), key, other, s(&sealed["text"]));
            assert_eq!(field_code(got.unwrap_err()), "auth_failed");
            let long = "x".repeat(131_073);
            let got = project_repos_open(kid.clone(), k(&file, kid), id.clone(), long);
            assert_eq!(field_code(got.unwrap_err()), "too_long");
        }
    }
}

#[test]
fn documents_are_refused_and_accepted_as_the_vectors_say() {
    let file = file();
    #[cfg(feature = "test-vectors")]
    for c in list(&file["build_refused"]) {
        let got = project_repos_build_with_salt(
            s(&c["project_id"]),
            unhex(&c["salt"]),
            strings(&c["repos"]),
        );
        assert_repos(got.unwrap_err(), c);
    }
    for c in list(&file["read_refused"]) {
        let document = s(&c["document"]).into_bytes();
        assert_repos(project_repos_read(document.clone()).unwrap_err(), c);
        // Nothing else is sealed.
        let kid = "b982533d";
        let got = project_repos_seal(kid.into(), k(&file, kid), document);
        assert_repos(got.unwrap_err(), c);
    }
    for c in list(&file["read_refused_bytes"]) {
        assert_repos(
            project_repos_read(unhex(&c["document_hex"])).unwrap_err(),
            c,
        );
    }
    let padded = &file["padded"];
    for c in list(&padded["cases"]) {
        let mut bytes = s(&padded["document"]).into_bytes();
        bytes.resize(c["bytes"].as_u64().unwrap() as usize, b' ');
        assert_eq!(project_repos_hash(bytes.clone()), s(&c["repos_hash"]));
        match project_repos_read(bytes.clone()) {
            Ok(got) => {
                assert!(c["code"].is_null(), "{} bytes: read", c["bytes"]);
                assert_eq!(got.document, bytes);
            }
            Err(e) => assert_repos(e, c),
        }
    }
    for c in list(&file["remotes"]) {
        let key = repo_key_of_remote(s(&c["remote"]));
        assert_eq!(key.as_deref(), c["key"].as_str(), "{}", c["remote"]);
        if let Some(key) = key {
            let id = s(&file["documents"][0]["project_id"]);
            assert_eq!(
                project_repos_build(id, vec![key.clone()]).unwrap().repos,
                [key]
            );
        }
    }
    for c in list(&file["reads"]) {
        let document = s(&c["document"]).into_bytes();
        let got = project_repos_read(document.clone()).unwrap();
        assert_eq!(got.document, document, "{}", c["name"]);
        assert_eq!(got.repos_hash, s(&c["repos_hash"]));
    }
    for c in list(&file["acceptance"]) {
        let document = s(&c["document"]).into_bytes();
        let entry = &c["entry"];
        let got = project_repos_accept(document.clone(), s(&entry["repos_hash"]), s(&entry["id"]));
        match got {
            Ok(taken) => {
                assert!(c["code"].is_null(), "{}: accepted", c["name"]);
                assert_eq!(taken.document, document);
            }
            Err(e) => assert_repos(e, c),
        }
    }
    let got = project_repos_accept(b"{}".to_vec(), "AB".into(), String::new());
    assert!(matches!(got, Err(AtemError::Invalid { .. })), "{got:?}");
}
