//! Memory, skill and vault rows (`atem_client::rows`;
//! designs/memory-and-vault-scopes.md) over `rows/rows-v1.json`, which
//! `scripts/gen-row-vectors.py` computes a second time, and the skill files
//! of `skills-wire/` through the same reader and writer.
#![cfg(feature = "test-vectors")]

use atem_client::canonical::sha256_hex;
use atem_client::field_seal::{open_field, seal_field_with_nonce};
use atem_client::rows::scope::RowScope;
use atem_client::rows::skill::{FILES_ENCODING, SealedFiles, SkillFile};
use atem_client::rows::{RowRefusal, directory, fact, skill, vault};
use serde_json::Value;

const BAD_ROW: &str = "bad_row";

fn file() -> Value {
    serde_json::from_str(include_str!(
        "../../../designs/protocol/fixtures/rows/rows-v1.json"
    ))
    .unwrap()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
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

/// The vectors' account key `kid`.
fn k(file: &Value, kid: &str) -> [u8; 32] {
    unhex(&file["inputs"]["k"][kid]["secret"])
        .try_into()
        .unwrap()
}

/// The kid and key a case that names none uses.
fn current(file: &Value) -> (String, [u8; 32]) {
    let kid = s(&file["inputs"]["kid"]);
    (kid.into(), k(file, kid))
}

fn scope(v: &Value) -> RowScope {
    serde_json::from_value(v.clone()).unwrap()
}

/// A listed sealed text: made again from its record, field and nonce, and
/// opened. Gives the text.
fn listed<'a>(kid: &str, key: &[u8; 32], sealed: &'a Value) -> &'a str {
    let (record, field) = (s(&sealed["record"]), s(&sealed["field"]));
    let nonce = unhex(&sealed["nonce"]).try_into().unwrap();
    let plain = unhex(&sealed["plain_hex"]);
    let made = seal_field_with_nonce(kid, key, record, field, &plain, &nonce).unwrap();
    assert_eq!(made, s(&sealed["text"]));
    s(&sealed["text"])
}

/// That `text`, freshly sealed by a helper, is bound to the listed record
/// and field and holds the listed bytes.
fn assert_bound(kid: &str, key: &[u8; 32], text: &str, sealed: &Value) {
    let (record, field) = (s(&sealed["record"]), s(&sealed["field"]));
    let opened = open_field(|k| (k == kid).then_some(key), record, field, text).unwrap();
    assert_eq!(*opened, unhex(&sealed["plain_hex"]));
}

fn assert_refused<T>(got: Result<T, RowRefusal>, code: &str, name: &Value) {
    assert_eq!(got.map(drop).unwrap_err().code(), code, "{name}");
}

#[test]
fn a_scope_is_built_and_read_as_its_four_members() {
    let file = file();
    let (kid, key) = current(&file);
    let cases = list(&file["scopes"]);
    assert_eq!(cases.len(), 4);
    for c in cases {
        let members = &c["scope"];
        let field = |name: &str| s(&members[name]);
        let built = match field("scope") {
            "global" => RowScope::global(),
            "host" => RowScope::for_host(field("host")).unwrap(),
            "project" => RowScope::for_project(field("project")).unwrap(),
            _ => {
                let by_key = RowScope::for_repo(&kid, &key, s(&c["repo_key"])).unwrap();
                assert_eq!(RowScope::for_repo_hash(field("repo")), Ok(by_key.clone()));
                by_key
            }
        };
        assert_eq!(serde_json::to_value(&built).unwrap(), *members);
        assert_eq!(scope(members), built, "{}", c["name"]);
        let read = (built.scope(), built.host(), built.project(), built.repo());
        assert_eq!(
            RowScope::read(read.0, read.1, read.2, read.3),
            Ok(built.clone())
        );
        for name in ["scope", "host", "project", "repo"] {
            let mut short = members.clone();
            short.as_object_mut().unwrap().remove(name);
            assert!(serde_json::from_value::<RowScope>(short).is_err(), "{name}");
        }
    }
    for c in list(&file["scopes_refused"]) {
        let field = |name: &str| s(&c["scope"][name]);
        let read = RowScope::read(
            field("scope"),
            field("host"),
            field("project"),
            field("repo"),
        );
        assert_refused(read, BAD_ROW, &c["name"]);
        assert!(serde_json::from_value::<RowScope>(c["scope"].clone()).is_err());
    }
    for repo_key in list(&file["repo_scopes_refused"]) {
        assert_refused(
            RowScope::for_repo(&kid, &key, s(repo_key)),
            BAD_ROW,
            repo_key,
        );
    }
}

#[test]
fn a_fact_is_sealed_hashed_and_opened() {
    let file = file();
    let (kid, key) = current(&file);
    let key_of = |k: &str| (k == kid).then_some(&key);
    let c = &file["fact"];
    let (id, content, row_scope) = (s(&c["id"]), s(&c["content"]), scope(&c["scope"]));
    let text = listed(&kid, &key, &c["sealed"]);
    assert_eq!(*fact::open(key_of, id, text).unwrap(), content);

    let sealed = fact::seal(&kid, &key, id, &row_scope, content).unwrap();
    assert_bound(&kid, &key, &sealed.content, &c["sealed"]);
    assert_eq!(sealed.content_hash, s(&c["content_hash"]));
    assert_eq!(sealed.scope, row_scope);

    let hash = s(&c["content_hash"]);
    assert_eq!(fact::hash_matches(&kid, &key, content, hash), Ok(true));
    assert_eq!(fact::hash_matches(&kid, &key, "another", hash), Ok(false));
    for other in list(&file["same_fact"]) {
        let (other_scope, other_hash) = (scope(&other["scope"]), s(&other["content_hash"]));
        assert_eq!(
            fact::same((&row_scope, hash), (&other_scope, other_hash)),
            other["same"].as_bool().unwrap(),
            "{}",
            other["name"]
        );
    }

    let empty = fact::seal(&kid, &key, id, &row_scope, "");
    assert_refused(empty, BAD_ROW, &"empty".into());
    let bad_kid = fact::seal("K1", &key, id, &row_scope, content);
    assert_refused(bad_kid, "bad_kid", &"bad_kid".into());
    let bad_kid = fact::hash_matches("K1", &key, content, hash);
    assert_refused(bad_kid, "bad_kid", &"bad_kid".into());
    // A deleted fact's row is blank.
    assert_eq!(*fact::open(key_of, id, "").unwrap(), "");
}

/// An `e1-text` row's `files`.
fn read_files(files: &Value) -> Result<SealedFiles, RowRefusal> {
    SealedFiles::read(serde_json::from_value(files.clone()).unwrap())
}

#[test]
fn a_skill_version_is_sealed_hashed_and_opened() {
    let file = file();
    let (kid, key) = current(&file);
    let key_of = |k: &str| (k == kid).then_some(&key);
    let c = &file["skill"];
    let (row_scope, name) = (scope(&c["scope"]), s(&c["skill"]));
    let version = c["version"].as_u64().unwrap();
    let cases = list(&c["files"]);
    let plain: Vec<SkillFile> = cases
        .iter()
        .map(|f| SkillFile {
            path: s(&f["path"]).to_owned().into(),
            bytes: unhex(&f["bytes_hex"]).into(),
        })
        .collect();
    assert!(plain.iter().any(|f| f.bytes.is_empty()));

    let row = cases.iter().map(|f| {
        let text = |name: &str| listed(&kid, &key, &f[name]).to_owned();
        (text("sealed_path"), text("sealed_file"))
    });
    let row = SealedFiles::read(row.collect()).unwrap();
    let opened = skill::open(key_of, &row_scope, name, version, &row).unwrap();
    assert_eq!(opened, plain);

    // The order a caller gives the files in is of no account.
    let turned: Vec<SkillFile> = plain.iter().rev().cloned().collect();
    let sealed = skill::seal(&kid, &key, &row_scope, name, version, &turned).unwrap();
    assert_eq!(sealed.content_hash, s(&c["content_hash"]));
    assert_eq!(sealed.files.iter().count(), plain.len());
    for (path, text) in sealed.files.iter() {
        let record = s(&c["record"]);
        let opened = open_field(key_of, record, "path", path).unwrap();
        let listed = plain.iter().find(|f| f.path.as_bytes() == *opened).unwrap();
        let bytes = open_field(key_of, record, &format!("file:{path}"), text).unwrap();
        assert_eq!(
            (*bytes == *listed.bytes, text.is_empty()),
            (true, bytes.is_empty())
        );
    }
    let opened = skill::open(key_of, &row_scope, name, version, &sealed.files).unwrap();
    assert_eq!(opened, plain);

    for c in list(&file["skills_refused"]) {
        let (kid, version) = (s(&c["kid"]), c["version"].as_u64().unwrap());
        let key = k(&file, kid);
        let key_of = |k: &str| (k == kid).then_some(&key);
        let got = read_files(&c["files"]).and_then(|files| {
            skill::open(key_of, &scope(&c["scope"]), s(&c["skill"]), version, &files)
        });
        assert_refused(got, s(&c["code"]), &c["name"]);
    }
    for c in list(&file["skill_seals_refused"]) {
        let files: Vec<SkillFile> = list(&c["paths"])
            .iter()
            .map(|path| SkillFile {
                path: s(path).to_owned().into(),
                bytes: b"text".to_vec().into(),
            })
            .collect();
        let got = skill::seal(&kid, &key, &row_scope, name, version, &files);
        assert_refused(got, BAD_ROW, &c["name"]);
    }
}

#[test]
fn a_vault_and_the_directory_are_sealed_and_opened() {
    let file = file();
    let (kid, key) = current(&file);
    let key_of = |k: &str| (k == kid).then_some(&key);
    for (name, is_directory) in [("vault", false), ("directory", true)] {
        let c = &file[name];
        let (id, summary) = (s(&c["id"]), &c["summary"]);
        let plain = s(&summary["plain"]);
        assert_eq!(directory::is_directory(plain), is_directory);
        let text = listed(&kid, &key, &summary["sealed"]);
        assert_eq!(*vault::open_summary(key_of, id, text).unwrap(), plain);
        let fresh = vault::seal_summary(&kid, &key, id, plain).unwrap();
        assert_bound(&kid, &key, &fresh, &summary["sealed"]);
        assert_eq!(list(&c["entries"]).len(), 2);
        for entry in list(&c["entries"]) {
            let plain = s(&entry["plain"]);
            let text = listed(&kid, &key, &entry["sealed"]);
            assert_eq!(*vault::open_entry(key_of, id, text).unwrap(), plain);
            let fresh = if is_directory {
                directory::seal_name(&kid, &key, id, plain)
            } else {
                vault::seal_entry(&kid, &key, id, plain)
            };
            assert_bound(&kid, &key, &fresh.unwrap(), &entry["sealed"]);
        }
    }

    let c = &file["directory"];
    let id = s(&c["id"]);
    let entries: Vec<&str> = list(&c["read"]["entries"]).iter().map(s).collect();
    let read = directory::read(key_of, &kid, &key, id, &entries).unwrap();
    assert_eq!(read.skipped as u64, c["read"]["skipped"].as_u64().unwrap());
    let names: Vec<(&str, &str)> = read.names.iter().map(|(h, n)| (&**h, &***n)).collect();
    let listed: Vec<(&str, &str)> = list(&c["read"]["names"])
        .iter()
        .map(|n| (s(&n["repo"]), s(&n["name"])))
        .collect();
    assert_eq!(names, listed);
    for name in list(&file["directory_names_refused"]) {
        assert_refused(directory::seal_name(&kid, &key, id, s(name)), BAD_ROW, name);
    }
}

#[test]
fn a_text_that_does_not_open_says_why() {
    let file = file();
    for c in list(&file["texts_refused"]) {
        let (kid, id, text) = (s(&c["kid"]), s(&c["id"]), s(&c["text"]));
        let key = k(&file, kid);
        let key_of = |k: &str| (k == kid).then_some(&key);
        let got = match s(&c["row"]) {
            "fact" => fact::open(key_of, id, text),
            "summary" => vault::open_summary(key_of, id, text),
            "entry" => vault::open_entry(key_of, id, text),
            row => panic!("{row}"),
        };
        assert_refused(got, s(&c["code"]), &c["name"]);
    }
}

fn skills_wire(name: &str) -> Value {
    let path = format!("../../designs/protocol/fixtures/skills-wire/{name}");
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn assert_unchanged(row: &Value) -> SealedFiles {
    assert_eq!(row["files_encoding"], FILES_ENCODING);
    let files = read_files(&row["files"]).unwrap();
    assert_eq!(serde_json::to_value(&files).unwrap(), row["files"]);
    files
}

#[test]
fn the_skill_file_transport_vectors_pass_unchanged() {
    // Astation's: structure only.
    let astations = skills_wire("skill-file-wire.json");
    for c in list(&astations["cases"]) {
        assert_unchanged(&c["wire_skill"]);
    }

    // Atem's rows; the Station's `base64` form isn't this reader's.
    let rows = skills_wire("atem-rows.json");
    let (mut accepted, mut refused) = (0, 0);
    for c in list(&rows["cases"]) {
        if c["row"]["files_encoding"] != FILES_ENCODING {
            continue;
        }
        if c["expect"] == "accept" {
            assert_unchanged(&c["row"]);
            accepted += 1;
        } else {
            assert_refused(read_files(&c["row"]["files"]), BAD_ROW, &c["name"]);
            refused += 1;
        }
    }
    assert_eq!((accepted, refused), (3, 7));

    // A real envelope, opened, and sealed again to the same texts.
    let c = skills_wire("atem-envelope.json");
    let kid = s(&c["kid"]);
    let key: [u8; 32] = unhex(&c["key_hex"]).try_into().unwrap();
    let key_of = |k: &str| (k == kid).then_some(&key);
    let global = RowScope::global();
    for (row, files) in [("wire_skill", 1), ("empty_file_wire_skill", 2)] {
        let sealed = assert_unchanged(&c[row]);
        let opened = skill::open(key_of, &global, "demo", 1, &sealed).unwrap();
        assert_eq!(opened.len(), files);
        let main = opened
            .iter()
            .find(|f| *f.path == s(&c["path"]["plain"]))
            .unwrap();
        assert_eq!(*main.bytes, s(&c["file"]["plain"]).as_bytes());
        assert_eq!(
            opened.iter().filter(|f| f.bytes.is_empty()).count(),
            files - 1
        );
    }
    for part in ["path", "file"] {
        let (field, plain) = (s(&c[part]["field"]), s(&c[part]["plain"]).as_bytes());
        let nonce = unhex(&c[part]["nonce_hex"]).try_into().unwrap();
        let made = seal_field_with_nonce(kid, &key, s(&c["record"]), field, plain, &nonce);
        assert_eq!(made.unwrap(), s(&c[part]["envelope"]));
    }

    // The large file: its texts, and the helper's opening of them.
    let c = skills_wire("atem-large-file.json");
    let (record, line) = (s(&c["record"]), s(&c["line"]));
    let size = c["file_bytes"].as_u64().unwrap() as usize;
    let plain: Vec<u8> = line.bytes().cycle().take(size).collect();
    let nonce = |name: &str| unhex(&c[name]).try_into().unwrap();
    let path = s(&c["path"]);
    let seal = |field: &str, plain: &[u8], nonce| {
        seal_field_with_nonce(kid, &key, record, field, plain, &nonce).unwrap()
    };
    let path_text = seal("path", path.as_bytes(), nonce("path_nonce_hex"));
    let file_text = seal(
        &format!("file:{path_text}"),
        &plain,
        nonce("file_nonce_hex"),
    );
    assert_eq!(
        sha256_hex(file_text.as_bytes()),
        s(&c["expect"]["file_envelope_sha256"])
    );
    let sealed = SealedFiles::read([(path_text, file_text)].into()).unwrap();
    let opened = skill::open(key_of, &global, "large", 1, &sealed).unwrap();
    assert_eq!((opened.len(), &*opened[0].path), (1, &path.to_owned()));
    assert!(*opened[0].bytes == plain);
}
