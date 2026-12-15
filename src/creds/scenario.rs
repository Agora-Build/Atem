//! Test-only: the Station's answers for the vectors' read cases
//! (`designs/protocol/fixtures/credentials/credentials-v1.json`: `reads`,
//! `cred_get`, `resolve_anthropic`), as `station::FileStation` reads them,
//! made with the shared core's builders and signer (nothing here encodes a
//! statement or a seal itself). Signed by the vectors' `mgr-1` (the P-256
//! manager of `credentials/device-list-v1.json`), sealed to the vectors'
//! device `dev-1`.
//!
//! Depends only on `atem_client`, `serde_json` and `base64`, so the binary
//! tests include it as it is (`#[path]`, tests/support/cred_station.rs),
//! as they include `paths.rs`: one builder for the unit and binary runs.
#![allow(dead_code)]

use atem_client::credentials::grant::{GrantFor, seal_grant};
use atem_client::credentials::statements::{
    Directory, DirectoryPin, Grant, GrantType, Manifest, ManifestEntry, Row, StatementKind,
};
use atem_client::credentials::value::{CredText, TextBinding, ct_hash, seal};
use atem_client::credentials::verify::Device;
use atem_client::credentials::{IndexKeys, Scope, cred_statement_request, sign_cred_statement};
use atem_client::encoding::Hash32;
use atem_client::membership::{Entry, HostNow, Membership};
use atem_client::{KeyId, SoftwareKeys};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};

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

/// The Station's answers for one of the vectors' 13 whole reads (`reads`):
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
    pub project_key: String,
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
            project_key: s(&i["project_key"]).into(),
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

impl Default for Account {
    fn default() -> Self {
        Self::new()
    }
}

/// One scope of a scenario: its hmac, the kid and key the directory pins,
/// the kid and key this device holds a grant for (`None`: no grant), and
/// its credentials.
pub struct ScenarioScope {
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

/// The vectors' scenario scope `name` (`project` or `global`) of `case`
/// (`in_directory`, `grant`: `current`, `old` or `none`, `entries`,
/// `manifest_served`, `rows_served`). A scope `old` pins its next kid (the
/// project's `4d5e6f70`, a global next kid `5e6f7081`) while this device's
/// grant is at the current one.
pub fn scenario_scope(account: &Account, v: &Value, case: &Value, name: &str) -> ScenarioScope {
    let c = &case["scopes"][name];
    let scope = match name {
        "project" => Scope::project(&account.project_key).unwrap(),
        _ => Scope::Global,
    };
    let current = &v["inputs"]["scope_keys"][name];
    let (current_kid, current_key) = (s(&current["kid"]).to_string(), unhex32(s(&current["key"])));
    let (next_kid, next_key) = match name {
        "project" => {
            let n = &v["inputs"]["next_project_scope_key"];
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
        in_directory: c["in_directory"].as_bool().unwrap_or(true),
        kid,
        key,
        granted,
        manifest_counter: if name == "project" { 5 } else { 3 },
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
            let value_c1 = seal(CredText::Value, &scope.key, &binding, value).unwrap();
            let name_c1 = seal(CredText::DisplayName, &scope.key, &binding, name).unwrap();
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
    /// A manifest of `entries` (name, value) at `counter` in `scope_hmac`
    /// under `index` (its names' hmacs), sealed with `key` (`kid`), version
    /// 1 each: its statement and its rows as the Station serves them
    /// (signed), keyed by `name_hmac`.
    pub fn manifest_of(
        &self,
        index: &IndexKeys,
        scope_hmac: Hash32,
        (kid, key): (&str, &[u8; 32]),
        counter: u64,
        entries: &[(&str, &str)],
    ) -> (Vec<u8>, serde_json::Map<String, Value>) {
        let mut listed = Vec::new();
        let mut rows = serde_json::Map::new();
        for (name, value) in entries {
            let name_hmac = index.name_hmac(&scope_hmac, name).unwrap();
            let binding = TextBinding {
                account: self.account.clone(),
                scope_hmac,
                kid: kid.into(),
                name_hmac,
                version: 1,
            };
            let value_c1 = seal(CredText::Value, key, &binding, value).unwrap();
            let name_c1 = seal(CredText::DisplayName, key, &binding, name).unwrap();
            let row = Row::new(Row {
                account: self.account.clone(),
                signer: self.signer.clone(),
                scope_hmac,
                kid: kid.into(),
                name_hmac,
                version: 1,
                ct_hash: ct_hash(&value_c1),
                name_ct_hash: ct_hash(&name_c1),
            })
            .unwrap()
            .encode();
            listed.push(ManifestEntry {
                name_hmac,
                version: 1,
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
/// first directory (counter 7, the vectors' index key) pins the project's
/// manifest at 5 while the Station serves it at 6 (above the pin), so the
/// read fetches the directory again: counter 8, the rotated index key, the
/// project's scope renamed (its first manifest at 8) and holding
/// `OPENAI_API_KEY` = `sk-rotated`; global in neither. This read's grants:
/// the old index and scope grants and, with `granted`, the new index and
/// scope grants (signed at 7, before the new directory was committed).
pub fn rotation_doc(account: &Account, granted: bool) -> Value {
    let project = Scope::project(&account.project_key).unwrap();
    let scope_key = ("3c4d5e6f", &[0x14u8; 32]);
    let entries = [("OPENAI_API_KEY", "sk-rotated")];
    let old_scope = account.index.scope_hmac(&project);
    let (m5, _) = account.manifest_of(&account.index, old_scope, scope_key, 5, &entries);
    let (m6, _) = account.manifest_of(&account.index, old_scope, scope_key, 6, &entries);
    let d7 = account.directory_of(7, &account.index_kid, &[(old_scope, &m5, scope_key.0)]);
    let rotated = IndexKeys::derive(&ROTATED_INDEX_KEY);
    let new_scope = rotated.scope_hmac(&project);
    let (m8, rows8) = account.manifest_of(&rotated, new_scope, scope_key, 8, &entries);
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

/// The Station's answers for one of the vectors' `cred_get` or
/// `resolve_anthropic` cases.
pub fn case_doc(account: &Account, v: &Value, case: &Value) -> Value {
    let scopes = [
        scenario_scope(account, v, case, "project"),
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
