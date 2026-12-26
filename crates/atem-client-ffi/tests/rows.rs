//! Memory, skill and vault rows through the bindings
//! (`atem_client_ffi::rows`), over `rows/rows-v1.json`: every refusal
//! `AtemError::Field{code, detail}`.
#![cfg(feature = "uniffi")]

use std::collections::HashMap;

use atem_client_ffi::AtemError;
use atem_client_ffi::field_seal::field_open;
use atem_client_ffi::rows::*;
use atem_client_ffi::types::AccountKey;
use serde_json::{Value, json};

fn file() -> Value {
    serde_json::from_str(include_str!(
        "../../../designs/protocol/fixtures/rows/rows-v1.json"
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

fn scope(v: &Value) -> RowScopeData {
    RowScopeData {
        scope: s(&v["scope"]),
        host: s(&v["host"]),
        project: s(&v["project"]),
        repo: s(&v["repo"]),
    }
}

fn assert_refused<T>(got: Result<T, AtemError>, code: &str, name: &Value) {
    match got.map(drop) {
        Err(AtemError::Field { code: got, .. }) => assert_eq!(got, code, "{name}"),
        other => panic!("{name}: not a Field refusal: {other:?}"),
    }
}

/// The current kid and key, and the opening of a freshly sealed text as the
/// record and field of a listed one.
struct Key {
    kid: String,
    key: Vec<u8>,
}

impl Key {
    fn of(file: &Value) -> Self {
        let kid = s(&file["inputs"]["kid"]);
        let key = k(file, &kid);
        Key { kid, key }
    }

    fn get(&self) -> (String, Vec<u8>) {
        (self.kid.clone(), self.key.clone())
    }

    fn assert_bound(&self, text: String, listed: &Value) {
        let (kid, key) = self.get();
        let got = field_open(kid, key, s(&listed["record"]), s(&listed["field"]), text);
        assert_eq!(got.unwrap(), unhex(&listed["plain_hex"]));
    }
}

#[test]
fn scopes_are_built_and_read() {
    let file = file();
    let (kid, key) = Key::of(&file).get();
    for c in list(&file["scopes"]) {
        let want = scope(&c["scope"]);
        let built = match &*want.scope {
            "global" => row_scope_global(),
            "host" => row_scope_host(want.host.clone()).unwrap(),
            "project" => row_scope_project(want.project.clone()).unwrap(),
            _ => row_scope_repo(kid.clone(), key.clone(), s(&c["repo_key"])).unwrap(),
        };
        assert_eq!(built, want, "{}", c["name"]);
        row_scope_check(want).unwrap();
    }
    for c in list(&file["scopes_refused"]) {
        assert_refused(row_scope_check(scope(&c["scope"])), "bad_row", &c["name"]);
        // Every call that takes a scope reads it.
        let (kid, key, scope) = (kid.clone(), key.clone(), scope(&c["scope"]));
        let sealed = fact_seal(kid, key, "mem-1".into(), scope, "text".into());
        assert_refused(sealed, "bad_row", &c["name"]);
    }
    for repo_key in list(&file["repo_keys_refused"]) {
        let got = row_scope_repo(kid.clone(), key.clone(), s(repo_key));
        assert_refused(got, "bad_row", repo_key);
    }
    let short = row_scope_repo(kid, vec![7; 31], "github.com/a/b".into());
    assert_refused(short, "bad_key", &"bad_key".into());
}

#[test]
fn facts_are_sealed_hashed_and_opened() {
    let file = file();
    let current = Key::of(&file);
    let (kid, key) = current.get();
    let c = &file["fact"];
    let (id, content) = (s(&c["id"]), s(&c["content"]));
    let text = s(&c["sealed"]["text"]);
    let opened = fact_open(kid.clone(), key.clone(), id.clone(), text);
    assert_eq!(opened.unwrap(), content);
    let sealed = fact_seal(
        kid.clone(),
        key.clone(),
        id.clone(),
        scope(&c["scope"]),
        content,
    )
    .unwrap();
    assert_eq!(sealed.content_hash, s(&c["content_hash"]));
    assert_eq!(sealed.scope, scope(&c["scope"]));
    current.assert_bound(sealed.content, &c["sealed"]);
    let empty = fact_seal(kid, key, id, scope(&c["scope"]), String::new());
    assert_refused(empty, "bad_row", &"empty".into());
}

fn sealed_files(v: &Value) -> HashMap<String, String> {
    serde_json::from_value(v.clone()).unwrap()
}

#[test]
fn skill_versions_are_sealed_hashed_and_opened() {
    let file = file();
    let (kid, key) = Key::of(&file).get();
    let c = &file["skill"];
    let (name, version) = (s(&c["skill"]), c["version"].as_u64().unwrap());
    let cases = list(&c["files"]);
    let plain: Vec<SkillFileData> = cases
        .iter()
        .map(|f| SkillFileData {
            path: s(&f["path"]),
            bytes: unhex(&f["bytes_hex"]),
        })
        .collect();
    let seal = |files: Vec<SkillFileData>| {
        let (kid, key) = (kid.clone(), key.clone());
        skill_seal(kid, key, scope(&c["scope"]), name.clone(), version, files)
    };
    let sealed = seal(plain.clone()).unwrap();
    assert_eq!(sealed.content_hash, s(&c["content_hash"]));
    let text = |f: &Value, name: &str| s(&f[name]["text"]);
    let listed = cases
        .iter()
        .map(|f| (text(f, "sealed_path"), text(f, "sealed_file")))
        .collect();
    for files in [listed, sealed.files] {
        assert_eq!(files.values().filter(|text| text.is_empty()).count(), 1);
        let (kid, key) = (kid.clone(), key.clone());
        let opened = skill_open(kid, key, scope(&c["scope"]), name.clone(), version, files);
        assert_eq!(opened.unwrap(), plain);
    }
    for c in list(&file["skills_refused"]) {
        let kid = s(&c["kid"]);
        let got = skill_open(
            kid.clone(),
            k(&file, &kid),
            scope(&c["scope"]),
            s(&c["skill"]),
            c["version"].as_u64().unwrap(),
            sealed_files(&c["files"]),
        );
        assert_refused(got, &s(&c["code"]), &c["name"]);
    }
    for c in list(&file["skill_seals_refused"]) {
        let files = list(&c["paths"]).iter().map(|path| SkillFileData {
            path: s(path),
            bytes: b"text".to_vec(),
        });
        assert_refused(seal(files.collect()), "bad_row", &c["name"]);
    }
}

#[test]
fn vaults_and_the_directory_are_sealed_and_opened() {
    let file = file();
    let current = Key::of(&file);
    let (kid, key) = current.get();
    for (name, directory) in [("vault", false), ("directory", true)] {
        let c = &file[name];
        let (id, summary) = (s(&c["id"]), &c["summary"]);
        let plain = s(&summary["plain"]);
        assert_eq!(plain == repo_directory_summary(), directory);
        let text = s(&summary["sealed"]["text"]);
        let opened = vault_summary_open(kid.clone(), key.clone(), id.clone(), text);
        assert_eq!(opened.unwrap(), plain);
        let fresh = vault_summary_seal(kid.clone(), key.clone(), id.clone(), plain);
        current.assert_bound(fresh.unwrap(), &summary["sealed"]);
        for entry in list(&c["entries"]) {
            let (plain, text) = (s(&entry["plain"]), s(&entry["sealed"]["text"]));
            let opened = vault_entry_open(kid.clone(), key.clone(), id.clone(), text);
            assert_eq!(opened.unwrap(), plain);
            let seal = if directory {
                repo_directory_entry_seal
            } else {
                vault_entry_seal
            };
            let fresh = seal(kid.clone(), key.clone(), id.clone(), plain).unwrap();
            current.assert_bound(fresh, &entry["sealed"]);
        }
    }
    let c = &file["directory"];
    let id = s(&c["id"]);
    let entries = list(&c["read"]["entries"]).iter().map(s).collect();
    let read = repo_directory_read(kid.clone(), key.clone(), id.clone(), entries).unwrap();
    assert_eq!(Some(u64::from(read.skipped)), c["read"]["skipped"].as_u64());
    let names = list(&c["read"]["names"]).iter();
    let names: HashMap<_, _> = names.map(|n| (s(&n["repo"]), s(&n["name"]))).collect();
    assert_eq!(read.names, names);
    for text in list(&file["repo_keys_refused"]) {
        let got = repo_directory_entry_seal(kid.clone(), key.clone(), id.clone(), s(text));
        assert_refused(got, "bad_row", text);
    }
    for c in list(&file["texts_refused"]) {
        let open = match &*s(&c["row"]) {
            "fact" => fact_open,
            "summary" => vault_summary_open,
            _ => vault_entry_open,
        };
        let kid = s(&c["kid"]);
        let key = k(&file, &kid);
        let got = open(kid, key, s(&c["id"]), s(&c["text"]));
        assert_refused(got, &s(&c["code"]), &c["name"]);
    }
}

/// `body`'s sealed texts, opened under the current key, in place of them.
fn opened(current: &Key, kind: &str, row: &Value, body: &Value) -> Value {
    let ((kid, key), mut plain) = (current.get(), body.clone());
    match kind {
        "facts" => {
            let text = fact_open(kid, key, s(&row["id"]), s(&body["content"]));
            plain["content"] = text.unwrap().into();
        }
        "skills" => {
            let (name, version) = (s(&body["name"]), body["version"].as_u64().unwrap());
            let files = sealed_files(&body["files"]);
            let files = skill_open(kid, key, scope(body), name, version, files).unwrap();
            plain["files"] = files.iter().map(|f| json!([f.path, f.bytes])).collect();
        }
        _ => {
            let id = s(&row["id"]);
            let text = vault_summary_open(kid, key, id.clone(), s(&body["summary"]));
            plain["summary"] = text.unwrap().into();
            for entry in plain["entries"].as_array_mut().unwrap() {
                let (kid, key) = current.get();
                let text = vault_entry_open(kid, key, id.clone(), s(&entry["content"]));
                entry["content"] = text.unwrap().into();
            }
        }
    }
    plain
}

#[test]
fn stored_rows_are_sealed_again_under_a_new_key() {
    let file = file();
    let current = Key::of(&file);
    let cases = &file["reseal"];
    let account_key = |kid: &str, k: Vec<u8>| AccountKey { kid: kid.into(), k };
    let kids = list(&cases["kids"]).iter().map(s);
    let held: Vec<AccountKey> = kids.map(|kid| account_key(&kid, k(&file, &kid))).collect();
    let repo_keys: Vec<String> = list(&cases["repo_keys"]).iter().map(s).collect();
    let reseal = |kind: &str, row: &Value, keys: Vec<AccountKey>| {
        let (kid, repo_keys) = (current.kid.clone(), repo_keys.clone());
        let scope = scope(&row["scope"]);
        match kind {
            "facts" => {
                let row = StoredFactData {
                    id: s(&row["id"]),
                    scope,
                    content: s(&row["content"]),
                    content_hash: s(&row["content_hash"]),
                };
                fact_reseal(keys, kid, repo_keys, row)
            }
            "skills" => {
                let row = StoredSkillData {
                    scope,
                    name: s(&row["skill"]),
                    version: row["version"].as_u64().unwrap(),
                    files: sealed_files(&row["files"]),
                    content_hash: s(&row["content_hash"]),
                };
                skill_reseal(keys, kid, repo_keys, row)
            }
            _ => {
                let number = |v: &Value| v.as_u64().unwrap() as u32;
                let entries = list(&row["entries"]).iter();
                let row = StoredVaultData {
                    id: s(&row["id"]),
                    scope,
                    summary: s(&row["summary"]),
                    entries: entries
                        .map(|entry| StoredVaultEntryData {
                            entry_no: number(&entry["entry_no"]),
                            version: number(&entry["version"]),
                            content: s(&entry["content"]),
                        })
                        .collect(),
                };
                vault_reseal(keys, kid, repo_keys, row)
            }
        }
    };
    for kind in ["facts", "skills", "vaults"] {
        for c in list(&cases[kind]) {
            let (row, name) = (&c["row"], &c["name"]);
            let got = reseal(kind, row, held.clone());
            match &*s(&c["gives"]) {
                "refused" => assert_refused(got, &s(&c["code"]), name),
                "unchanged" => assert_eq!(got.unwrap(), ResealedRowData::Unchanged, "{name}"),
                "unnamed_repo" => assert_eq!(got.unwrap(), ResealedRowData::UnnamedRepo, "{name}"),
                _ => {
                    let Ok(ResealedRowData::Rewrite { body }) = got else {
                        panic!("{name}: {got:?}")
                    };
                    let body = serde_json::from_str(&body).unwrap();
                    let (got, want) = (
                        opened(&current, kind, row, &body),
                        opened(&current, kind, row, &c["body"]),
                    );
                    assert_eq!(got, want, "{name}");
                }
            }
        }
        let row = &list(&cases[kind])[0]["row"];
        let and = |key: AccountKey| [held.clone(), vec![key]].concat();
        let (older, new) = (&held[0], &held[2]);
        assert!(reseal(kind, row, and(older.clone())).is_ok(), "{kind}");
        for (keys, code) in [
            (and(account_key("0123abcd", vec![7; 31])), "bad_key"),
            (and(account_key("0123abcd", vec![7; 33])), "bad_key"),
            (and(account_key(&older.kid, vec![7; 32])), "key_conflict"),
            (and(account_key(&new.kid, vec![7; 32])), "key_conflict"),
            (held[..2].to_vec(), "unavailable_kid"),
            (vec![], "unavailable_kid"),
        ] {
            assert_refused(reseal(kind, row, keys), code, &kind.into());
        }
    }
}
