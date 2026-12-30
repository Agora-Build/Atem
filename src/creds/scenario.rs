//! Test-only: the Station's answers for the vectors' read cases
//! (`designs/protocol/fixtures/credentials/credentials-v1.json`: `reads`,
//! `cred_get`, `resolve_anthropic`, `resolve_openai`), as
//! `station::FileStation` reads them, made with the shared core's builders
//! and signer (nothing here encodes a statement or a seal itself). Signed
//! by the vectors' `mgr-1` (the P-256 manager of
//! `credentials/device-list-v1.json`), sealed to the vectors' device
//! `dev-1`.
//!
//! Depends only on `atem_client`, `serde_json` and `base64`, so the binary
//! tests include it as it is (`#[path]`, tests/support/cred_station.rs),
//! as they include `paths.rs`: one builder for the unit and binary runs.
#![allow(dead_code)]

use atem_client::credentials::grant::{GrantFor, seal_grant};
use atem_client::credentials::list::{self, DefaultFor, NamesList};
use atem_client::credentials::names::{NAMES_LIST, Reference, TOOLS_LIST};
use atem_client::credentials::read::{ManifestPin, Signed, VerifiedDirectory};
use atem_client::credentials::sealed::{Content, Secret, seal_value};
use atem_client::credentials::statements::{
    Directory, DirectoryPin, Grant, GrantType, Manifest, ManifestEntry, Row, StatementKind,
};
use atem_client::credentials::value::{TextBinding, ct_hash, seal_name};
use atem_client::credentials::verify::Device;
use atem_client::credentials::{
    Change, CommitInput, CredKey, CredStatementRequest, Floor, IndexKeys, KeyToGrant, ScopeState,
    StoredRow, build_commit, cred_statement_request, grant_request, sign_cred_statement,
};
use atem_client::credentials::{Scope, read};
use atem_client::encoding::Hash32;
use atem_client::membership::{Entry, HostNow, Membership};
use atem_client::{KeyId, SoftwareKeys};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// `designs/protocol/fixtures/credentials/<name>.json`.
pub fn fixture(name: &str) -> Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("designs/protocol/fixtures/credentials")
        .join(format!("{name}.json"));
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

/// The vectors.
pub fn vectors() -> Value {
    fixture("credentials-v1")
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

pub fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

pub fn unhex32(text: &str) -> [u8; 32] {
    unhex(text).try_into().unwrap()
}

/// The committed device list the vectors' signer classes are judged
/// against, verified from its fixture as a host verifies it.
pub fn device_list() -> Membership {
    let f = fixture("device-list-v1");
    let entries: Vec<Entry> = f["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| Entry::parse_bytes(e.to_string().as_bytes()).unwrap())
        .collect();
    let now = HostNow {
        wall_ms: f["now"]["wall_ms"].as_u64().unwrap(),
        mono_ms: f["now"]["mono_ms"].as_u64().unwrap(),
        boot_id: s(&f["now"]["boot_id"]).into(),
    };
    let genesis = Hash32::from_hex(s(&f["genesis_hash"])).unwrap();
    Membership::verify_chain(s(&f["account_id"]), &genesis, &entries, &now)
        .unwrap()
        .membership
}

/// `pairing/membership.json` holding `list`, pinned for the host `dev-1`
/// (trust generation 1), as the pin writes it.
pub fn membership_json(list: &Membership) -> Value {
    let mut state = list.to_stored();
    state["v"] = json!(1);
    state["host"] = json!({"host_id": "dev-1", "host_trust_gen": 1});
    state
}

/// The vectors' reading host: `dev-1`, the X25519 key of 32 × 11.
pub fn device() -> Device {
    let v = vectors();
    Device {
        device_id: s(&v["inputs"]["device_id"]).into(),
        device_pub: unhex32(s(&v["derived"]["device_pub"])),
    }
}

/// The device key's secret (32 × 11).
pub fn device_secret() -> [u8; 32] {
    unhex32(s(&vectors()["inputs"]["device_x25519_secret"]))
}

fn b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

/// A statement as the wire carries it (`SignedWire`).
fn signed(statement: &[u8], signature: &[u8]) -> Value {
    json!({"statement": b64(statement), "signature": b64(signature)})
}

/// A vector statement (hex) as the wire carries it.
fn signed_hex(v: &Value) -> Value {
    signed(&unhex(s(&v["statement"])), &unhex(s(&v["signature"])))
}

/// A vector grant as the wire carries it (`GrantWire`).
fn grant_hex(g: &Value) -> Value {
    json!({
        "signed": signed_hex(g),
        "encapped_key": b64(&unhex(s(&g["encapped_key"]))),
        "ciphertext": b64(&unhex(s(&g["ciphertext"]))),
    })
}

/// The Station's answers for one of the vectors' whole reads (`reads`):
/// its grants, its directory (and the one fetched again), its manifest
/// served for the scope it reads (and the vectors' global manifest), its
/// row of the name it reads.
pub fn read_case_doc(v: &Value, case: &Value) -> Value {
    let grants: Vec<Value> = case["grant_refs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| grant_hex(&v["grants"][i.as_u64().unwrap() as usize]))
        .collect();
    let mut device =
        vec![json!({"v": 1, "directory": signed_hex(&case["directory"]), "grants": grants})];
    if let Some(again) = case.get("refetch") {
        device.push(json!({"v": 1, "directory": signed_hex(again), "grants": grants}));
    }
    let scope = s(&case["scope_hmac"]);
    let global = &v["manifests"][0];
    assert_eq!(s(&global["scope"]), "global");
    json!({
        "device": device,
        "manifests": {
            scope: signed_hex(&case["manifest"]),
            s(&v["derived"]["scope_hmac_global"]): signed_hex(global),
        },
        "rows": {scope: {s(&case["name_hmac"]): {
            "row": signed_hex(&case["row"]),
            "value": case["value_c1"],
            "name": case["name_c1"],
        }}},
    })
}

/// A named value's row texts under `binding`: its sealed JSON (`kind:
/// value`) and its display name, each a `c1.` text. Under a list's own name
/// it is what no list is: the value of `X`.
fn seal_row(
    key: &[u8; 32],
    binding: &TextBinding,
    scope: &Scope,
    name: &str,
    value: &str,
) -> (String, String) {
    let list = [NAMES_LIST, TOOLS_LIST].contains(&name);
    let name = if list { "X" } else { name };
    let reference = Reference::parse(name).unwrap();
    let content = Content::value(Secret::copy_of(value)).unwrap();
    (
        seal_value(key, binding, &reference, scope, &content).unwrap(),
        seal_name(key, binding, &reference).unwrap(),
    )
}

/// The vectors' signer and keys.
pub struct Account {
    pub list: Membership,
    pub account: String,
    pub signer: String,
    keys: SoftwareKeys,
    pub device: Device,
    pub index: IndexKeys,
    pub index_key: [u8; 32],
    pub index_kid: String,
    pub repo_key: String,
}

impl Account {
    pub fn new() -> Self {
        let v = vectors();
        let i = &v["inputs"];
        let mut keys = SoftwareKeys::new();
        keys.insert_p256(
            KeyId::new(s(&i["signer"])),
            &unhex32(s(&i["signer_p256_secret"])),
        )
        .unwrap();
        let index_key = unhex32(s(&i["index_key"]));
        Self {
            list: device_list(),
            account: s(&i["account"]).into(),
            signer: s(&i["signer"]).into(),
            keys,
            device: device(),
            index: IndexKeys::derive(&index_key),
            index_key,
            index_kid: s(&i["index_kid"]).into(),
            repo_key: s(&i["repo_key"]).into(),
        }
    }

    /// `statement` of `kind` signed by `mgr-1` through the shared core.
    pub fn sign(&self, kind: StatementKind, statement: &[u8]) -> Value {
        let request = cred_statement_request(&self.list, kind, statement, &self.signer).unwrap();
        let signature =
            sign_cred_statement(&self.keys, &KeyId::new(self.signer.clone()), &request).unwrap();
        signed(statement, &signature)
    }

    /// A grant of `key` (its `kid`, and its scope for a scope grant) to the
    /// vectors' device, at `dir_counter`.
    pub fn grant(
        &self,
        scope: Option<Hash32>,
        kid: &str,
        key: &[u8; 32],
        dir_counter: u64,
    ) -> Value {
        let grant_type = if scope.is_some() {
            GrantType::Scope
        } else {
            GrantType::Index
        };
        let sealed = seal_grant(
            &GrantFor {
                account: self.account.clone(),
                grant_type,
                device: self.device.clone(),
                kid: kid.into(),
                scope_hmac: scope,
            },
            key,
        )
        .unwrap();
        let statement = Grant::new(Grant {
            account: self.account.clone(),
            signer: self.signer.clone(),
            grant_type,
            device_id: self.device.device_id.clone(),
            device_pub: self.device.device_pub,
            kid: kid.into(),
            scope_hmac: scope,
            dir_counter,
            sealed_hash: sealed.sealed_hash(),
        })
        .unwrap()
        .encode();
        json!({
            "signed": self.sign(StatementKind::Grant, &statement),
            "encapped_key": b64(&sealed.encapped_key),
            "ciphertext": b64(&sealed.ciphertext),
        })
    }
}

impl Account {
    /// The vectors' index and scope keys in another account: statements
    /// signed by `signer` (a P-256 manager of `list` holding `secret`),
    /// grants sealed to `device` (the binary tests' hosts, whose device
    /// list isn't the vectors').
    pub fn for_list(
        list: Membership,
        account: &str,
        signer: &str,
        secret: &[u8; 32],
        device: Device,
    ) -> Self {
        let mut keys = SoftwareKeys::new();
        keys.insert_p256(KeyId::new(signer), secret).unwrap();
        Self {
            list,
            account: account.into(),
            signer: signer.into(),
            keys,
            device,
            ..Self::new()
        }
    }
}

/// The Station's answers for a global scope holding `entries` (name,
/// value) at the vectors' global scope key, granted to the account's
/// device, with the index grant, and no repo scope.
pub fn global_doc(account: &Account, entries: &[(&str, &str)]) -> Value {
    let v = vectors();
    let global = &v["inputs"]["scope_keys"]["global"];
    let (kid, key) = (s(&global["kid"]).to_string(), unhex32(s(&global["key"])));
    scenario_doc(
        account,
        &[ScenarioScope {
            scope: Scope::Global,
            scope_hmac: account.index.scope_hmac(&Scope::Global),
            in_directory: true,
            kid: kid.clone(),
            key,
            granted: Some((kid, key)),
            manifest_counter: 3,
            entries: entries
                .iter()
                .map(|(n, v)| (n.to_string(), v.to_string()))
                .collect(),
            manifest_served: true,
            rows_served: true,
        }],
        true,
    )
}

impl Default for Account {
    fn default() -> Self {
        Self::new()
    }
}

/// One scope of a scenario: the scope and its hmac, the kid and key the
/// directory pins, the kid and key this device holds a grant for (`None`:
/// no grant), and its credentials (named values).
pub struct ScenarioScope {
    pub scope: Scope,
    pub scope_hmac: Hash32,
    pub in_directory: bool,
    pub kid: String,
    pub key: [u8; 32],
    pub granted: Option<(String, [u8; 32])>,
    pub manifest_counter: u64,
    pub entries: Vec<(String, String)>,
    pub manifest_served: bool,
    pub rows_served: bool,
}

/// The vectors' scenario scope `name` (`repo` or `global`) of `case`
/// (`in_directory`, `grant`: `current`, `old` or `none`, `entries`,
/// `manifest_served`, `rows_served`). A scope `old` pins its next kid (the
/// repo's `4d5e6f70`, a global next kid `5e6f7081`) while this device's
/// grant is at the current one.
pub fn scenario_scope(account: &Account, v: &Value, case: &Value, name: &str) -> ScenarioScope {
    let c = &case["scopes"][name];
    let scope = match name {
        "repo" => Scope::repo(&account.repo_key).unwrap(),
        _ => Scope::Global,
    };
    let current = &v["inputs"]["scope_keys"][name];
    let (current_kid, current_key) = (s(&current["kid"]).to_string(), unhex32(s(&current["key"])));
    let (next_kid, next_key) = match name {
        "repo" => {
            let n = &v["inputs"]["next_repo_scope_key"];
            (s(&n["kid"]).to_string(), unhex32(s(&n["key"])))
        }
        _ => ("5e6f7081".to_string(), [0x16; 32]),
    };
    let grant = c["grant"].as_str().unwrap_or("current");
    let (kid, key, granted) = match grant {
        "old" => (next_kid, next_key, Some((current_kid, current_key))),
        "none" => (current_kid, current_key, None),
        _ => (
            current_kid.clone(),
            current_key,
            Some((current_kid, current_key)),
        ),
    };
    ScenarioScope {
        scope_hmac: account.index.scope_hmac(&scope),
        scope,
        in_directory: c["in_directory"].as_bool().unwrap_or(true),
        kid,
        key,
        granted,
        manifest_counter: if name == "repo" { 5 } else { 3 },
        entries: c["entries"]
            .as_object()
            .map(|e| {
                e.iter()
                    .map(|(k, x)| (k.clone(), s(x).to_string()))
                    .collect()
            })
            .unwrap_or_default(),
        manifest_served: c["manifest_served"].as_bool().unwrap_or(true),
        rows_served: c["rows_served"].as_bool().unwrap_or(true),
    }
}

/// The directory's counter in every scenario, and every grant's
/// `dir_counter`.
pub const SCENARIO_COUNTER: u64 = 7;

/// The Station's answers for `scopes` (signed rows, manifests, the
/// directory at [`SCENARIO_COUNTER`] and this device's grants; the index
/// grant unless `index_grant` is false).
pub fn scenario_doc(account: &Account, scopes: &[ScenarioScope], index_grant: bool) -> Value {
    let mut grants = Vec::new();
    if index_grant {
        grants.push(account.grant(
            None,
            &account.index_kid,
            &account.index_key,
            SCENARIO_COUNTER,
        ));
    }
    let mut pins = Vec::new();
    let mut manifests = serde_json::Map::new();
    let mut rows = serde_json::Map::new();
    for scope in scopes {
        if let Some((kid, key)) = &scope.granted {
            grants.push(account.grant(Some(scope.scope_hmac), kid, key, SCENARIO_COUNTER));
        }
        if !scope.in_directory {
            continue;
        }
        let mut entries = Vec::new();
        let mut served = serde_json::Map::new();
        for (name, value) in &scope.entries {
            let name_hmac = account.index.name_hmac(&scope.scope_hmac, name).unwrap();
            let binding = TextBinding {
                account: account.account.clone(),
                scope_hmac: scope.scope_hmac,
                kid: scope.kid.clone(),
                name_hmac,
                version: 1,
            };
            let (value_c1, name_c1) = seal_row(&scope.key, &binding, &scope.scope, name, value);
            let row = Row::new(Row {
                account: account.account.clone(),
                signer: account.signer.clone(),
                scope_hmac: scope.scope_hmac,
                kid: scope.kid.clone(),
                name_hmac,
                version: 1,
                ct_hash: ct_hash(&value_c1),
                name_ct_hash: ct_hash(&name_c1),
            })
            .unwrap()
            .encode();
            entries.push(ManifestEntry {
                name_hmac,
                version: 1,
                ct_hash: ct_hash(&value_c1),
            });
            served.insert(
                name_hmac.to_hex(),
                json!({"row": account.sign(StatementKind::Row, &row), "value": value_c1, "name": name_c1}),
            );
        }
        entries.sort_by(|a, b| a.name_hmac.0.cmp(&b.name_hmac.0));
        let manifest = Manifest::new(Manifest {
            account: account.account.clone(),
            signer: account.signer.clone(),
            scope_hmac: scope.scope_hmac,
            kid: scope.kid.clone(),
            counter: scope.manifest_counter,
            entries,
        })
        .unwrap()
        .encode();
        pins.push(DirectoryPin {
            scope_hmac: scope.scope_hmac,
            manifest_counter: scope.manifest_counter,
            manifest_hash: Hash32::of(&manifest),
            kid: scope.kid.clone(),
        });
        if scope.manifest_served {
            manifests.insert(
                scope.scope_hmac.to_hex(),
                account.sign(StatementKind::Manifest, &manifest),
            );
        }
        if scope.rows_served {
            rows.insert(scope.scope_hmac.to_hex(), Value::Object(served));
        }
    }
    pins.sort_by(|a, b| a.scope_hmac.0.cmp(&b.scope_hmac.0));
    let directory = Directory::new(Directory {
        account: account.account.clone(),
        signer: account.signer.clone(),
        counter: SCENARIO_COUNTER,
        index_kid: account.index_kid.clone(),
        entries: pins,
    })
    .unwrap()
    .encode();
    json!({
        "device": [{"v": 1, "directory": account.sign(StatementKind::Directory, &directory), "grants": grants}],
        "manifests": manifests,
        "rows": rows,
    })
}

impl Account {
    /// A manifest of `entries` (name, value) at `counter` in `scope` under
    /// `index` (the scope's and its names' hmacs), sealed with `key`
    /// (`kid`), version 1 each: its statement and its rows as the Station
    /// serves them (signed), keyed by `name_hmac`.
    pub fn manifest_of(
        &self,
        index: &IndexKeys,
        scope: &Scope,
        (kid, key): (&str, &[u8; 32]),
        counter: u64,
        entries: &[(&str, &str)],
    ) -> (Vec<u8>, serde_json::Map<String, Value>) {
        let versioned: Vec<(&str, &str, u64)> = entries.iter().map(|(n, v)| (*n, *v, 1)).collect();
        self.manifest_at(index, scope, (kid, key), counter, &versioned)
    }

    /// [`Account::manifest_of`] with each entry's version.
    pub fn manifest_at(
        &self,
        index: &IndexKeys,
        scope: &Scope,
        (kid, key): (&str, &[u8; 32]),
        counter: u64,
        entries: &[(&str, &str, u64)],
    ) -> (Vec<u8>, serde_json::Map<String, Value>) {
        let scope_hmac = index.scope_hmac(scope);
        let mut listed = Vec::new();
        let mut rows = serde_json::Map::new();
        for &(name, value, version) in entries {
            let name_hmac = index.name_hmac(&scope_hmac, name).unwrap();
            let binding = TextBinding {
                account: self.account.clone(),
                scope_hmac,
                kid: kid.into(),
                name_hmac,
                version,
            };
            let (value_c1, name_c1) = seal_row(key, &binding, scope, name, value);
            let row = Row::new(Row {
                account: self.account.clone(),
                signer: self.signer.clone(),
                scope_hmac,
                kid: kid.into(),
                name_hmac,
                version,
                ct_hash: ct_hash(&value_c1),
                name_ct_hash: ct_hash(&name_c1),
            })
            .unwrap()
            .encode();
            listed.push(ManifestEntry {
                name_hmac,
                version,
                ct_hash: ct_hash(&value_c1),
            });
            rows.insert(
                name_hmac.to_hex(),
                json!({"row": self.sign(StatementKind::Row, &row), "value": value_c1, "name": name_c1}),
            );
        }
        listed.sort_by(|a, b| a.name_hmac.0.cmp(&b.name_hmac.0));
        let manifest = Manifest::new(Manifest {
            account: self.account.clone(),
            signer: self.signer.clone(),
            scope_hmac,
            kid: kid.into(),
            counter,
            entries: listed,
        })
        .unwrap()
        .encode();
        (manifest, rows)
    }

    /// A directory at `counter` naming `index_kid`, pinning each of `pins`
    /// (scope, its manifest's statement, the scope's kid).
    pub fn directory_of(
        &self,
        counter: u64,
        index_kid: &str,
        pins: &[(Hash32, &[u8], &str)],
    ) -> Vec<u8> {
        let mut entries: Vec<DirectoryPin> = pins
            .iter()
            .map(|(scope_hmac, manifest, kid)| DirectoryPin {
                scope_hmac: *scope_hmac,
                manifest_counter: Manifest::parse(manifest).unwrap().counter,
                manifest_hash: Hash32::of(manifest),
                kid: (*kid).into(),
            })
            .collect();
        entries.sort_by(|a, b| a.scope_hmac.0.cmp(&b.scope_hmac.0));
        Directory::new(Directory {
            account: self.account.clone(),
            signer: self.signer.clone(),
            counter,
            index_kid: index_kid.into(),
            entries,
        })
        .unwrap()
        .encode()
    }
}

/// The index key a rotation moves to, and its kid.
pub const ROTATED_INDEX_KEY: [u8; 32] = [0x17; 32];
pub const ROTATED_INDEX_KID: &str = "5f6e7d8c";

/// An index-key rotation landing between a read's two `GET device`s: the
/// first directory (counter 7, the vectors' index key) pins the repo's
/// manifest at 5 while the Station serves it at 6 (above the pin), so the
/// read fetches the directory again: counter 8, the rotated index key, the
/// repo's scope renamed (its first manifest at 8) and holding
/// `OPENAI_API_KEY` = `sk-rotated`; global in neither. This read's grants:
/// the old index and scope grants and, with `granted`, the new index and
/// scope grants (signed at 7, before the new directory was committed).
pub fn rotation_doc(account: &Account, granted: bool) -> Value {
    let repo = Scope::repo(&account.repo_key).unwrap();
    let scope_key = ("3c4d5e6f", &[0x14u8; 32]);
    let entries = [("OPENAI_API_KEY", "sk-rotated")];
    let old_scope = account.index.scope_hmac(&repo);
    let (m5, _) = account.manifest_of(&account.index, &repo, scope_key, 5, &entries);
    let (m6, _) = account.manifest_of(&account.index, &repo, scope_key, 6, &entries);
    let d7 = account.directory_of(7, &account.index_kid, &[(old_scope, &m5, scope_key.0)]);
    let rotated = IndexKeys::derive(&ROTATED_INDEX_KEY);
    let new_scope = rotated.scope_hmac(&repo);
    let (m8, rows8) = account.manifest_of(&rotated, &repo, scope_key, 8, &entries);
    let d8 = account.directory_of(8, ROTATED_INDEX_KID, &[(new_scope, &m8, scope_key.0)]);
    let mut grants = vec![
        account.grant(None, &account.index_kid, &account.index_key, 7),
        account.grant(Some(old_scope), scope_key.0, scope_key.1, 7),
    ];
    if granted {
        grants.push(account.grant(None, ROTATED_INDEX_KID, &ROTATED_INDEX_KEY, 7));
        grants.push(account.grant(Some(new_scope), scope_key.0, scope_key.1, 7));
    }
    json!({
        "device": [
            {"v": 1, "directory": account.sign(StatementKind::Directory, &d7), "grants": grants},
            {"v": 1, "directory": account.sign(StatementKind::Directory, &d8), "grants": grants},
        ],
        "manifests": {
            old_scope.to_hex(): account.sign(StatementKind::Manifest, &m6),
            new_scope.to_hex(): account.sign(StatementKind::Manifest, &m8),
        },
        "rows": {new_scope.to_hex(): rows8},
    })
}

/// The Station's answers for one of the vectors' `cred_get`,
/// `resolve_anthropic` or `resolve_openai` cases.
pub fn case_doc(account: &Account, v: &Value, case: &Value) -> Value {
    let scopes = [
        scenario_scope(account, v, case, "repo"),
        scenario_scope(account, v, case, "global"),
    ];
    scenario_doc(
        account,
        &scopes,
        case.get("index_grant")
            .and_then(Value::as_bool)
            .unwrap_or(true),
    )
}

/// A Station whose state moves while a read runs (`race_doc`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Race {
    /// A manager writes `OPENAI_API_KEY` again (`sk-old` v1 to `sk-new` v2)
    /// between the manifests request and the value request.
    Write,
    /// The repo's `OPENAI_API_KEY` is deleted between them (the global
    /// one, `sk-global`, stays).
    Delete,
    /// The repo's scope key rotates between them (kid `3c4d5e6f` to
    /// `4d5e6f70`): the row re-encrypted at its version, the grant reissued
    /// at the new kid and served alone (current kids only).
    KidRotation,
    /// No move: the Station serves the newer row (`sk-new` v2) against the
    /// older manifest every time, so the GET device again changes nothing.
    StaleRow,
}

/// The Station of a race (`Race`): the repo's `name` (`sk-old`,
/// version 1) and the global one (`sk-global`), the directory at
/// 7; the state moving to the race's second (the directory at 8) just
/// before the read's third request (`moves: [3]`: a `get` asks `GET
/// device`, then the manifests, then the row; a `list` asks the repo's
/// display names third).
pub fn race_doc(account: &Account, race: Race, name: &str) -> Value {
    let repo = Scope::repo(&account.repo_key).unwrap();
    let p = account.index.scope_hmac(&repo);
    let g = account.index.scope_hmac(&Scope::Global);
    let (kid_a, key_a) = ("3c4d5e6f", [0x14u8; 32]);
    let (kid_b, key_b) = ("4d5e6f70", [0x15u8; 32]);
    let (kid_g, key_g) = ("2a3b4c5d", [0x13u8; 32]);
    let index = &account.index;
    let global = Scope::Global;
    let (m3, rows_g) =
        account.manifest_of(index, &global, (kid_g, &key_g), 3, &[(name, "sk-global")]);
    let (m5, rows_p5) =
        account.manifest_at(index, &repo, (kid_a, &key_a), 5, &[(name, "sk-old", 1)]);
    let index_grant = |dir| account.grant(None, &account.index_kid, &account.index_key, dir);
    let grant_g = account.grant(Some(g), kid_g, &key_g, 7);
    let state = |d: &[u8], grants: Vec<Value>, manifests: Value, rows: Value| {
        json!({
            "device": {"v": 1, "directory": account.sign(StatementKind::Directory, d), "grants": grants},
            "manifests": manifests,
            "rows": rows,
        })
    };
    let d7 = account.directory_of(7, &account.index_kid, &[(p, &m5, kid_a), (g, &m3, kid_g)]);
    let grants7 = vec![
        index_grant(7),
        account.grant(Some(p), kid_a, &key_a, 7),
        grant_g.clone(),
    ];
    let sign = |m: &[u8]| account.sign(StatementKind::Manifest, m);
    let s0 = |rows_p: serde_json::Map<String, Value>| {
        state(
            &d7,
            grants7.clone(),
            json!({p.to_hex(): sign(&m5), g.to_hex(): sign(&m3)}),
            json!({p.to_hex(): rows_p, g.to_hex(): rows_g.clone()}),
        )
    };
    let (m6, rows_p6) = match race {
        Race::Write | Race::StaleRow => {
            account.manifest_at(index, &repo, (kid_a, &key_a), 6, &[(name, "sk-new", 2)])
        }
        Race::Delete => account.manifest_at(index, &repo, (kid_a, &key_a), 6, &[]),
        Race::KidRotation => {
            account.manifest_at(index, &repo, (kid_b, &key_b), 6, &[(name, "sk-old", 1)])
        }
    };
    if race == Race::StaleRow {
        return json!({"states": [s0(rows_p6)], "moves": []});
    }
    let kid_p = if race == Race::KidRotation {
        kid_b
    } else {
        kid_a
    };
    let key_p = if race == Race::KidRotation {
        key_b
    } else {
        key_a
    };
    let d8 = account.directory_of(8, &account.index_kid, &[(p, &m6, kid_p), (g, &m3, kid_g)]);
    let grants8 = vec![
        index_grant(8),
        account.grant(Some(p), kid_p, &key_p, 8),
        grant_g,
    ];
    let s1 = state(
        &d8,
        grants8,
        json!({p.to_hex(): sign(&m6), g.to_hex(): sign(&m3)}),
        json!({p.to_hex(): rows_p6, g.to_hex(): rows_g.clone()}),
    );
    json!({"states": [s0(rows_p5), s1], "moves": [3]})
}

/// An index-key rotation committed with its grants (Astation's question
/// 2, #236 7727695169): the directory at 8 pins the repo under the
/// rotated index key, and the new grants ride in the same commit with
/// `dir_counter` 8, that directory's own counter. The host read the
/// directory at 7 before: its hash, the floor the host keeps, comes back
/// with the document.
pub fn rotation_commit_doc(account: &Account) -> (Value, Hash32) {
    let repo = Scope::repo(&account.repo_key).unwrap();
    let scope_key = ("3c4d5e6f", &[0x14u8; 32]);
    let entries = [("OPENAI_API_KEY", "sk-rotated")];
    let old_scope = account.index.scope_hmac(&repo);
    let (m5, _) = account.manifest_of(&account.index, &repo, scope_key, 5, &entries);
    let d7 = account.directory_of(7, &account.index_kid, &[(old_scope, &m5, scope_key.0)]);
    let rotated = IndexKeys::derive(&ROTATED_INDEX_KEY);
    let new_scope = rotated.scope_hmac(&repo);
    let (m8, rows8) = account.manifest_of(&rotated, &repo, scope_key, 8, &entries);
    let d8 = account.directory_of(8, ROTATED_INDEX_KID, &[(new_scope, &m8, scope_key.0)]);
    let grants = vec![
        account.grant(None, ROTATED_INDEX_KID, &ROTATED_INDEX_KEY, 8),
        account.grant(Some(new_scope), scope_key.0, scope_key.1, 8),
    ];
    let doc = json!({
        "device": [{"v": 1, "directory": account.sign(StatementKind::Directory, &d8), "grants": grants}],
        "manifests": {new_scope.to_hex(): account.sign(StatementKind::Manifest, &m8)},
        "rows": {new_scope.to_hex(): rows8},
    });
    (doc, Hash32::of(&d7))
}

/// A manager's app writing credentials with the shared core's own writer,
/// and what the Station then holds for the account's device: every commit
/// through `build_commit`, every grant through `grant_request`.
pub struct Books {
    pub account: Account,
    index: CredKey,
    directory: Option<(Value, VerifiedDirectory)>,
    scopes: Vec<ScopeState>,
    /// Each scope's manifest as served, by its `scope_hmac`.
    manifests: BTreeMap<String, Value>,
    /// The scopes whose key this device isn't given.
    withheld: Vec<Scope>,
    /// The list of names as committed.
    list: NamesList,
}

impl Books {
    pub fn new(account: Account) -> Self {
        Self {
            index: CredKey::new(&account.index_kid, &account.index_key).unwrap(),
            account,
            directory: None,
            scopes: Vec::new(),
            manifests: BTreeMap::new(),
            withheld: Vec::new(),
            list: NamesList::empty(),
        }
    }

    /// `scope`'s key is never granted to this device.
    pub fn withhold(&mut self, scope: Scope) {
        self.withheld.push(scope);
    }

    /// The Station no longer serves the row of `name` in `scope`.
    pub fn lose(&mut self, scope: &Scope, name: &str) {
        let index = &self.account.index;
        let name_of = index.name_hmac(&index.scope_hmac(scope), name).unwrap();
        for state in self.scopes.iter_mut().filter(|s| s.scope == *scope) {
            state.rows.retain(|row| name_hmac(row) != name_of);
        }
    }

    /// The directory's counter now.
    pub fn counter(&self) -> u64 {
        self.directory.as_ref().map_or(0, |(_, d)| d.counter)
    }

    /// One commit of `changes`, each scope they write first added with a
    /// key of its own when the directory doesn't hold it, and the list of
    /// names following the rows when they don't put it themselves.
    pub fn commit(&mut self, mut changes: Vec<Change>) {
        let put = changes.iter().find_map(|change| match change {
            Change::Names(list) => Some(list.clone()),
            _ => None,
        });
        let list = put.unwrap_or_else(|| {
            let list = self.list_after(&changes);
            if list != self.list {
                changes.push(Change::Names(list.clone()));
            }
            list
        });
        self.list = list;
        let mut touched = vec![Scope::Global];
        let mut added: Vec<(Scope, CredKey)> = Vec::new();
        for change in &changes {
            let scope = match change {
                Change::Put { scope, .. } | Change::Delete { scope, .. } => scope,
                _ => &Scope::Global,
            };
            if !touched.contains(scope) {
                touched.push(scope.clone());
            }
            let held = self.scopes.iter().any(|s| s.scope == *scope);
            if !held && !added.iter().any(|(s, _)| s == scope) {
                let n = (self.scopes.len() + added.len() + 1) as u8;
                let key = CredKey::new(&format!("0a0b0c{n:02x}"), &[0x30 + n; 32]).unwrap();
                added.push((scope.clone(), key));
            }
        }
        let add = added.iter().map(|(scope, key)| Change::AddScope {
            scope: scope.clone(),
            key: key.clone(),
        });
        let changes: Vec<Change> = add.chain(changes).collect();
        let states: Vec<ScopeState> = self
            .scopes
            .iter()
            .filter(|s| touched.contains(&s.scope))
            .cloned()
            .collect();
        let input = CommitInput {
            list: &self.account.list,
            signer: &self.account.signer,
            index: &self.index,
            directory: self.directory.as_ref().map(|(_, d)| d),
            scopes: &states,
        };
        let commit = build_commit(&input, &changes).unwrap();
        let (served, statement) = self.signed(&commit.directory);
        let (_, checked) = read::check_directory(&self.account.list, Floor::START, &statement);
        let directory = checked.unwrap();
        for request in &commit.manifests {
            let (served, manifest) = self.signed(request);
            let hmac = Manifest::parse(&manifest.statement).unwrap().scope_hmac;
            let pinned = read::check_manifest(&self.account.list, &directory, &hmac, &manifest);
            let ManifestPin::Pinned(pinned) = pinned.unwrap() else {
                panic!("the commit's manifest is its pin")
            };
            self.manifests.insert(hmac.to_hex(), served);
            let at = |s: &ScopeState| self.account.index.scope_hmac(&s.scope) == hmac;
            match self.scopes.iter().position(at) {
                Some(i) => self.scopes[i].manifest = pinned,
                None => {
                    let (scope, key) = added
                        .iter()
                        .find(|(scope, _)| self.account.index.scope_hmac(scope) == hmac)
                        .cloned()
                        .unwrap();
                    self.scopes.push(ScopeState {
                        scope,
                        key,
                        manifest: pinned,
                        rows: Vec::new(),
                    });
                }
            }
        }
        for row in &commit.rows {
            let (_, signed) = self.signed(&row.request);
            let state = self.scopes.iter_mut().find(|s| s.scope == row.scope);
            let rows = &mut state.unwrap().rows;
            rows.retain(|r| name_hmac(r) != row.name_hmac);
            rows.push(StoredRow {
                row: signed,
                value_c1: row.value_c1.clone(),
                name_c1: row.name_c1.clone(),
            });
        }
        for gone in &commit.deleted_rows {
            for state in &mut self.scopes {
                if self.account.index.scope_hmac(&state.scope) == gone.scope_hmac {
                    state.rows.retain(|r| name_hmac(r) != gone.name_hmac);
                }
            }
        }
        self.directory = Some((served, directory));
    }

    /// The committed list with the rows `changes` put and delete: an entry
    /// for each named value, one for a connection.
    fn list_after(&self, changes: &[Change]) -> NamesList {
        let mut entries = self.list.entries().to_vec();
        for change in changes {
            let (scope, reference, put) = match change {
                Change::Put {
                    scope,
                    reference,
                    content,
                } if content.sessions().is_empty() => (scope, reference, true),
                Change::Delete { scope, reference } => (scope, reference, false),
                _ => continue,
            };
            let value = reference.service().is_none();
            let is_it = |e: &list::Entry| {
                e.reference().same(reference) && (!value || e.scopes().contains(scope))
            };
            let held = entries.iter().position(is_it);
            let old = held.map(|i| entries.remove(i));
            let mut scopes = old.as_ref().map_or(Vec::new(), |e| e.scopes().to_vec());
            scopes.retain(|s| s != scope);
            if put {
                scopes.push(scope.clone());
            }
            if !scopes.is_empty() {
                let service = old.as_ref().and_then(|e| e.service_member());
                let about = old.as_ref().map_or("", |e| e.description());
                let entry = list::Entry::new(reference.clone(), service, about, scopes).unwrap();
                entries.insert(held.unwrap_or(entries.len()), entry);
            }
        }
        NamesList::new(entries, self.list.defaults().to_vec()).unwrap()
    }

    fn signed(&self, request: &CredStatementRequest) -> (Value, Signed) {
        let key = KeyId::new(self.account.signer.clone());
        let signature = sign_cred_statement(&self.account.keys, &key, request).unwrap();
        let statement = request.bytes().to_vec();
        (
            signed(&statement, &signature),
            Signed {
                statement,
                signature,
            },
        )
    }

    /// The Station's answers to the account's device: every manifest and
    /// row, and the grants of the index key and of each scope's but another
    /// host's and the withheld ones.
    pub fn doc(&self) -> Value {
        let account = &self.account;
        let Some((directory, verified)) = &self.directory else {
            return json!({"device": [{"v": 1, "directory": null, "grants": []}]});
        };
        let grant = |key_to: KeyToGrant, key: &CredKey| {
            let (sealed, request) = grant_request(
                &account.list,
                &account.signer,
                &key_to,
                key,
                &account.device,
            )
            .unwrap();
            json!({
                "signed": self.signed(&request).0,
                "encapped_key": b64(&sealed.encapped_key),
                "ciphertext": b64(&sealed.ciphertext),
            })
        };
        let mut grants = vec![grant(KeyToGrant::index(verified), &self.index)];
        let mut rows = serde_json::Map::new();
        for state in &self.scopes {
            let others = matches!(&state.scope, Scope::Host(id) if *id != account.device.device_id);
            if !others && !self.withheld.contains(&state.scope) {
                let key_to = KeyToGrant::scope(verified, &self.index, &state.scope).unwrap();
                grants.push(grant(key_to, &state.key));
            }
            let served: serde_json::Map<String, Value> = state
                .rows
                .iter()
                .map(|r| {
                    let row = signed(&r.row.statement, &r.row.signature);
                    let row = json!({"row": row, "value": r.value_c1, "name": r.name_c1});
                    (name_hmac(r).to_hex(), row)
                })
                .collect();
            let hmac = account.index.scope_hmac(&state.scope).to_hex();
            rows.insert(hmac, Value::Object(served));
        }
        json!({
            "device": [{"v": 1, "directory": directory, "grants": grants}],
            "manifests": self.manifests,
            "rows": rows,
        })
    }
}

fn name_hmac(row: &StoredRow) -> Hash32 {
    Row::parse(&row.row.statement).unwrap().name_hmac
}

pub fn reference(text: &str) -> Reference {
    Reference::parse(text).unwrap()
}

/// The row of the named value `name` in `scope`.
pub fn put_value(scope: &Scope, name: &str, value: &str) -> Change {
    Change::Put {
        scope: scope.clone(),
        reference: reference(name),
        content: Content::value(Secret::copy_of(value)).unwrap(),
    }
}

/// The row of the connection `name` in `scope`.
pub fn put_connection(
    scope: &Scope,
    name: &str,
    public: &[(&str, &str)],
    secret: &[(&str, &str)],
) -> Change {
    let public = public.iter().map(|(n, v)| (n.to_string(), v.to_string()));
    let secret = secret
        .iter()
        .map(|(n, v)| (n.to_string(), Secret::copy_of(v)));
    Change::Put {
        scope: scope.clone(),
        reference: reference(name),
        content: Content::connection(public.collect(), secret.collect()).unwrap(),
    }
}

/// `put`, its row kept to `sessions`.
pub fn for_sessions(put: Change, sessions: &[&str]) -> Change {
    let Change::Put {
        scope,
        reference,
        content,
    } = put
    else {
        panic!("not a row")
    };
    let sessions = sessions.iter().map(|s| s.to_string()).collect();
    Change::Put {
        scope,
        reference,
        content: content.with_sessions(sessions).unwrap(),
    }
}

/// One entry of the list of names.
pub fn entry(name: &str, service: Option<&str>, about: &str, scopes: &[&Scope]) -> list::Entry {
    let scopes = scopes.iter().map(|s| (*s).clone()).collect();
    list::Entry::new(reference(name), service, about, scopes).unwrap()
}

/// The list of names: its entries, and its defaults (a service, the
/// reference, the group).
pub fn put_names(entries: Vec<list::Entry>, defaults: &[(&str, &str, Option<&str>)]) -> Change {
    let defaults = defaults
        .iter()
        .map(|(service, name, group)| DefaultFor::new(service, reference(name), *group).unwrap())
        .collect();
    Change::Names(NamesList::new(entries, defaults).unwrap())
}
