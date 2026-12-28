//! The account-key field seal (`atem_client::field_seal`) and a project's
//! repos document (`atem_client::project_repos`; designs/projects.md §3)
//! over `projects/project-repos-v1.json`, which `scripts/gen-repos-vectors.py`
//! computes a second time.
#![cfg(feature = "test-vectors")]

use atem_client::encoding::{Hash32, hex};
use atem_client::field_seal::{field_kid, open_field, seal_field, seal_field_with_nonce};
use atem_client::project_repos::{
    MAX_DOCUMENT_BYTES, REPOS_FIELD, ReposDocument, ReposRefusal, accept, open, repos_hash,
};
use atem_client::repo::{is_repo_key, repo_key_of_remote};
use serde_json::Value;

fn file() -> Value {
    serde_json::from_str(include_str!(
        "../../../designs/protocol/fixtures/projects/project-repos-v1.json"
    ))
    .unwrap()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

fn list(v: &Value) -> &Vec<Value> {
    v.as_array().filter(|l| !l.is_empty()).expect("cases")
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array().unwrap().iter().map(|x| s(x).into()).collect()
}

fn unhex(v: &Value) -> Vec<u8> {
    let text = s(v);
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn key(v: &Value) -> [u8; 32] {
    unhex(v).try_into().unwrap()
}

fn k(file: &Value, kid: &str) -> [u8; 32] {
    key(&file["inputs"]["k"][kid]["secret"])
}

fn assert_refused(got: ReposRefusal, case: &Value) {
    assert_eq!(got.code(), s(&case["code"]), "{}", case["name"]);
    assert_eq!(got.reason, s(&case["reason"]), "{}", case["name"]);
}

#[test]
fn the_field_seals_are_the_vectors_texts() {
    for c in list(&file()["field_seals"]) {
        let (kid, key) = (s(&c["kid"]), key(&c["key"]));
        let (record, field, plain) = (s(&c["record"]), s(&c["field"]), unhex(&c["plain"]));
        let nonce = unhex(&c["nonce"]).try_into().unwrap();
        let text = seal_field_with_nonce(kid, &key, record, field, &plain, &nonce).unwrap();
        assert_eq!(text, s(&c["text"]), "{}", c["name"]);
        let fresh = seal_field(kid, &key, record, field, &plain).unwrap();
        for text in [&text, &fresh] {
            let opened = open_field(|k| (k == kid).then_some(&key), record, field, text).unwrap();
            assert_eq!(*opened, plain, "{}", c["name"]);
        }
    }
}

#[test]
fn a_field_that_does_not_open_says_why() {
    let file = file();
    for c in list(&file["field_open_refused"]) {
        let (kid, text) = (s(&c["kid"]), s(&c["text"]));
        let key = k(&file, kid);
        let refused = open_field(
            |k| (k == kid).then_some(&key),
            s(&c["record"]),
            s(&c["field"]),
            text,
        )
        .unwrap_err();
        assert_eq!(refused.code(), s(&c["code"]), "{}", c["name"]);
        assert_eq!(
            field_kid(text).is_err(),
            refused.code() == "malformed",
            "{}",
            c["name"]
        );
    }
}

#[test]
fn a_document_is_built_read_hashed_sealed_and_opened() {
    let file = file();
    assert_eq!(s(&file["inputs"]["field"]), REPOS_FIELD);
    for c in list(&file["documents"]) {
        let (id, text) = (s(&c["project_id"]), s(&c["document"]));
        let document =
            ReposDocument::build_with_salt(id, &unhex(&c["salt"]), &strings(&c["repos"])).unwrap();
        assert_eq!(document.bytes(), text.as_bytes(), "{}", c["name"]);
        assert_eq!(document.repos(), strings(&c["keys"]));
        assert_eq!(document.labels(), strings(&c["labels"]));
        assert_eq!(document.repos_hash().to_hex(), s(&c["repos_hash"]));
        assert_eq!(ReposDocument::read(text.as_bytes()), Ok(document.clone()));
        for (kid, sealed) in c["sealed"].as_object().unwrap() {
            let key = k(&file, kid);
            let nonce = unhex(&sealed["nonce"]).try_into().unwrap();
            let made = seal_field_with_nonce(kid, &key, id, REPOS_FIELD, document.bytes(), &nonce)
                .unwrap();
            assert_eq!(made, s(&sealed["text"]), "{} {kid}", c["name"]);
            for text in [made, document.seal(kid, &key).unwrap()] {
                let opened = open(|k| (k == kid).then_some(&key), id, &text).unwrap();
                assert_eq!(
                    accept(&opened, &document.repos_hash(), id).unwrap(),
                    document
                );
            }
        }
    }
}

#[test]
fn the_builder_and_the_reader_refuse_what_the_vectors_refuse() {
    let file = file();
    for c in list(&file["build_refused"]) {
        let got = ReposDocument::build_with_salt(
            s(&c["project_id"]),
            &unhex(&c["salt"]),
            &strings(&c["repos"]),
        );
        assert_refused(got.unwrap_err(), c);
    }
    for c in list(&file["read_refused"]) {
        assert_refused(
            ReposDocument::read(s(&c["document"]).as_bytes()).unwrap_err(),
            c,
        );
    }
    for c in list(&file["read_refused_bytes"]) {
        assert_refused(
            ReposDocument::read(&unhex(&c["document_hex"])).unwrap_err(),
            c,
        );
    }
}

#[test]
fn a_remotes_key_is_one_a_document_takes() {
    for c in list(&file()["remotes"]) {
        let key = repo_key_of_remote(s(&c["remote"]));
        assert_eq!(key.as_deref(), c["key"].as_str(), "{}", c["remote"]);
        assert!(key.is_none_or(|key| is_repo_key(&key)), "{}", c["remote"]);
    }
}

#[test]
fn a_read_document_keeps_its_writers_bytes() {
    let file = file();
    for c in list(&file["reads"]) {
        let bytes = s(&c["document"]).as_bytes();
        let got = ReposDocument::read(bytes).unwrap();
        assert_eq!(got.bytes(), bytes, "{}", c["name"]);
        assert_eq!(got.project_id(), s(&c["project_id"]));
        assert_eq!(hex(got.salt()), s(&c["salt"]));
        assert_eq!(got.repos(), strings(&c["keys"]));
        assert_eq!(got.labels(), strings(&c["labels"]));
        assert_eq!(got.repos_hash().to_hex(), s(&c["repos_hash"]));
    }
    for c in list(&file["padded"]["cases"]) {
        let mut bytes = s(&file["padded"]["document"]).as_bytes().to_vec();
        bytes.resize(c["bytes"].as_u64().unwrap() as usize, b' ');
        assert_eq!(repos_hash(&bytes).to_hex(), s(&c["repos_hash"]));
        let got = ReposDocument::read(&bytes);
        assert_eq!(got.is_ok(), bytes.len() <= MAX_DOCUMENT_BYTES);
        assert_eq!(
            got.err().map(|e| (e.code(), e.reason)),
            c["code"].as_str().map(|code| (code, s(&c["reason"])))
        );
    }
}

#[test]
fn a_host_accepts_a_document_in_the_contracts_order() {
    for c in list(&file()["acceptance"]) {
        let entry_hash = Hash32::from_hex(s(&c["entry"]["repos_hash"])).unwrap();
        let bytes = s(&c["document"]).as_bytes();
        match accept(bytes, &entry_hash, s(&c["entry"]["id"])) {
            Ok(document) => {
                assert!(c["code"].is_null(), "{}: accepted", c["name"]);
                assert_eq!(document.bytes(), bytes);
            }
            Err(refused) => assert_refused(refused, c),
        }
    }
}
