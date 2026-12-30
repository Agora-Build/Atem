//! `designs/protocol/fixtures/credentials/credentials-v1.json` (account
//! Credentials, e2e-encryption.md "Test vectors (build step 5)", written
//! and checked by `scripts/gen-cred-vectors.py`, which reproduces the Rust
//! code's own known answers first): every value, statement and signature
//! reproduced by `atem_client::credentials`, byte for byte, and every
//! expectation (refusal classes and reasons, reads, the floor, the
//! base-URL and key rules) the shared core's own.
//!
//! The vectors' signer classes are judged against `inputs.device_list`, a
//! committed device list the generator models. The shared core judges a
//! real one: `credentials/device-list-v1.json` is that list, signed (its
//! genesis by `mgr-1`, then `mgr-ed`, `viewer-1`, `mgr-old` and the service
//! `svc-1` added, then `mgr-old` removed), written by
//! `write_credentials_device_list` (ignored) from `device_list_fixture`;
//! `the_device_list_fixture_is_what_the_generator_makes` keeps them equal.
//! The FFI's `tests/credentials.rs` and the Swift, Kotlin and WASM suites
//! read it through `MembershipLog`.
mod support;

use std::collections::BTreeSet;

use atem_client::credentials::commit::{
    Change, Commit, CommitInput, Confirmation, CredKey, DeletedRow, KeyToGrant, MAX_COMMIT_SIZE,
    ScopeState, StoredRow, build_commit, build_commit_with_nonces, grant_request,
    grant_request_with_ikm,
};
use atem_client::credentials::floor::Floor;
use atem_client::credentials::grant::{
    GrantFor, SealedGrant, open_grant_with_secret, seal_grant_with_ikm,
};
use atem_client::credentials::holders::{
    HostKeys, KeyChanges, ListView, LiveGroup, change_calls_for, keys_called_for,
};
use atem_client::credentials::list::{DefaultFor, Entry as ListEntry, NamesList};
use atem_client::credentials::mcp::{self, McpCode};
use atem_client::credentials::names::Reference;
use atem_client::credentials::read::{
    ManifestPin, ReadInput, Signed, VerifiedDirectory, check_directory, check_manifest, check_read,
    check_row,
};
use atem_client::credentials::sealed::{Content, Secret, open_value, seal_value_with_nonce};
use atem_client::credentials::sign::CredStatementRequest;
use atem_client::credentials::statements::{
    Directory, DirectoryPin, Grant, GrantType, Manifest, ManifestEntry, Row, Statement,
    StatementKind,
};
use atem_client::credentials::tools::{
    AgentTools, BUILT_IN, EntryKind, MAX_TEXTS_BYTES, MEMORY_BYTES, ToolsEntry, ToolsRefusal,
};
use atem_client::credentials::value::{
    CredText, TextBinding, open_name, seal_name, seal_name_with_nonce,
};
use atem_client::credentials::verify::{
    Context, Device, verify_grant, verify_grant_any_device, verify_statement,
};
use atem_client::credentials::{
    COUNTER_MAX, CredResult, IndexKeys, RefusalClass, Scope, base_url, cred_statement_request,
    ct_hash, grant_info, names, sign_cred_statement,
};
use atem_client::encoding::{Hash32, hex};
use atem_client::hpke;
use atem_client::membership::{
    Action, Entry, Group, HostNow, HostRecord, Member, MemberKind, Membership, Role, ServiceScope,
    draft_on, group_set, service_add, sign_entry,
};
use atem_client::repo::{remote_label, repo_key_of_remote};
use atem_client::{KeyId, KeyProvider, SoftwareKeys};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::Sha256;
use support::{fixtures_dir, load, unhex32};

const FILE: &str = "credentials/credentials-v1";
const DEVICE_LIST: &str = "credentials/device-list-v1";

fn vectors() -> Value {
    load(FILE)
}

fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "{text}");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

fn u(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a u64: {v}"))
}

fn h(v: &Value) -> Hash32 {
    Hash32::from_hex(s(v)).unwrap()
}

fn signed(v: &Value) -> Signed {
    Signed {
        statement: unhex(s(&v["statement"])),
        signature: unhex(s(&v["signature"])),
    }
}

// ------------------------------------------------------ the device list

/// When the device list's entries are signed (ms): one apart from here.
const T0: u64 = 1_800_000_000_000;

/// The verifier's clock for the device list.
fn list_now() -> HostNow {
    HostNow {
        wall_ms: T0 + 60_000,
        mono_ms: 1_000,
        boot_id: "boot-1".into(),
    }
}

/// The keys `inputs.device_list` names, the natives' `enc` keys (32 × 61
/// to 64, X25519) and the recovery key (32 × 5b, Ed25519).
fn list_keys(v: &Value) -> SoftwareKeys {
    let mut keys = SoftwareKeys::new();
    for m in v["inputs"]["device_list"].as_array().unwrap() {
        let id = KeyId::new(s(&m["device_id"]));
        let secret = unhex32(s(&m["secret"]));
        match s(&m["alg"]) {
            "p256" => keys.insert_p256(id, &secret).unwrap(),
            _ => keys.insert_ed25519(id, &secret),
        }
    }
    for (i, id) in ["mgr-1", "mgr-ed", "viewer-1", "mgr-old"]
        .iter()
        .enumerate()
    {
        keys.insert_x25519(KeyId::new(format!("{id}/enc")), &[0x61 + i as u8; 32]);
    }
    keys.insert_ed25519(KeyId::new("recovery"), &[0x5b; 32]);
    keys.insert_ed25519(KeyId::new("dev-1/host"), &[0x5c; 32]);
    keys.insert_ed25519(KeyId::new("host-old/host"), &[0x5d; 32]);
    keys.insert_p256(KeyId::new("mgr-fork"), &[0x5e; 32])
        .unwrap();
    keys.insert_x25519(KeyId::new("mgr-fork/enc"), &[0x65; 32]);
    keys.insert_p256(
        KeyId::new(s(&v["inputs"]["absent_signer"]["device_id"])),
        &unhex32(s(&v["inputs"]["absent_signer"]["p256_secret"])),
    )
    .unwrap();
    keys
}

fn native(keys: &SoftwareKeys, id: &str, roles: &[&str]) -> Member {
    Member {
        device_id: id.into(),
        auth_key: keys.public_key(&KeyId::new(id)).unwrap(),
        kind: MemberKind::Native {
            enc_key: keys.public_key(&KeyId::new(format!("{id}/enc"))).unwrap(),
            roles: roles.iter().map(|r| Role::parse(r).unwrap()).collect(),
        },
    }
}

/// `inputs.device_list` as a signed log, with the reading host `dev-1` and
/// a removed host `host-old`: `(genesis_hash, entries as JSON, a fork)`.
fn device_list_entries(v: &Value) -> (Hash32, Vec<Value>, Value) {
    let keys = list_keys(v);
    let account = s(&v["inputs"]["account"]);
    let roles = |id: &str| -> Vec<&str> {
        let m = v["inputs"]["device_list"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["device_id"] == id)
            .unwrap();
        m["roles"].as_array().unwrap().iter().map(s).collect()
    };
    let genesis = sign_entry(
        &keys,
        &KeyId::new("mgr-1"),
        draft_on(
            account,
            &Hash32([0; 32]),
            1,
            &Hash32([0; 32]),
            "mgr-1",
            T0 + 1,
            &Action::Genesis {
                member: native(&keys, "mgr-1", &roles("mgr-1")),
                recovery_key: keys.public_key(&KeyId::new("recovery")).unwrap(),
            },
        ),
    )
    .unwrap();
    let mut list = Membership::from_genesis(account, &genesis.hash(), genesis.clone()).unwrap();
    let mut entries = vec![genesis.object().to_json()];
    let mut append = |list: &mut Membership, action: Action| {
        let at = T0 + list.head().seq + 1;
        let entry = sign_entry(
            &keys,
            &KeyId::new("mgr-1"),
            list.draft("mgr-1", at, &action),
        )
        .unwrap();
        let eval = list.evaluate_objects(&[entry.object().clone()], &list_now());
        assert_eq!(eval.stop, None, "{action:?}");
        *list = eval.next;
        entries.push(entry.object().to_json());
    };
    for id in ["mgr-ed", "viewer-1", "mgr-old"] {
        let member = native(&keys, id, &roles(id));
        append(&mut list, Action::Add { member });
    }
    let at = T0 + list.head().seq + 1;
    let service = service_add(
        "svc-1",
        keys.public_key(&KeyId::new("svc-1")).unwrap(),
        &ServiceScope::new(["dev-1"]),
        at + 3_600_000,
        at,
    )
    .unwrap();
    append(&mut list, service);
    append(
        &mut list,
        Action::Remove {
            device_id: "mgr-old".into(),
        },
    );
    // The reading host itself, and a host added then removed: neither ever
    // signs a credential statement.
    for (id, key) in [("dev-1", "dev-1/host"), ("host-old", "host-old/host")] {
        let host = HostRecord {
            host_id: id.into(),
            host_trust_gen: 1,
            host_key: keys.public_key(&KeyId::new(key)).unwrap(),
            machine: None,
        };
        append(&mut list, Action::AddHost { host });
    }
    append(
        &mut list,
        Action::RemoveHost {
            host_id: "host-old".into(),
        },
    );
    // A fork: another entry at the head's seq, signed by mgr-1 on the same
    // parent. Not one of `entries`: carried to the list, it freezes it.
    let parent = list.entry(list.head().seq - 1).unwrap();
    let fork_body = draft_on(
        account,
        &list.genesis_hash(),
        parent.seq + 1,
        &parent.hash(),
        "mgr-1",
        T0 + 100,
        &Action::Add {
            member: native(&keys, "mgr-fork", &["control", "view"]),
        },
    );
    let fork = sign_entry(&keys, &KeyId::new("mgr-1"), fork_body).unwrap();
    (list.genesis_hash(), entries, fork.object().to_json())
}

const LIST_ABOUT: &str = "The committed device list of credentials-v1.json's inputs.device_list, signed, for the bindings' MembershipLog.verify(account_id, genesis_hash, entries, now): account acct-1; seq 1 genesis by mgr-1 (P-256, control/manage/view; recovery key Ed25519 of 32 x 5b), then signed by mgr-1: 2 add mgr-ed (an Ed25519 manager), 3 add viewer-1 (control/view), 4 add mgr-old (a P-256 manager), 5 add svc-1 (a P-256 service, hosts [dev-1], view, expiring an hour after it), 6 remove mgr-old, 7 add_host dev-1 (the reading host, host_key Ed25519 of 32 x 5c), 8 add_host host-old (32 x 5d), 9 remove_host host-old. The natives' enc keys are X25519 of 32 x 61, 62, 63, 64 (mgr-1, mgr-ed, viewer-1, mgr-old). mgr-new is absent. Entry i is signed at 1800000000000 + i ms; verify at `now`. `fork` is not one of the entries: another seq 9 (an add of mgr-fork) signed by mgr-1 on seq 8 (mgr-fork: P-256 of 32 x 5e, enc X25519 of 32 x 65), which, carried to the list (MembershipLog.extend), freezes it: a frozen list verifies and signs no credential statement (list_frozen, exit 5). Written by atem-client's tests/credentials.rs (write_credentials_device_list, ignored), which checks this file is what it makes; the signer classes it gives are those of credentials-v1.json.";

fn device_list_fixture(v: &Value) -> Value {
    let (genesis_hash, entries, fork) = device_list_entries(v);
    let now = list_now();
    json!({
        "schema": "atem-cred-device-list-v1",
        "about": LIST_ABOUT,
        "account_id": v["inputs"]["account"],
        "genesis_hash": genesis_hash.to_hex(),
        "now": {"wall_ms": now.wall_ms, "mono_ms": now.mono_ms, "boot_id": now.boot_id},
        "entries": entries,
        "fork": fork,
    })
}

/// The committed list, verified from the fixture as a host would.
fn device_list() -> Membership {
    let f = load(DEVICE_LIST);
    let entries: Vec<_> = f["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| Entry::parse_bytes(e.to_string().as_bytes()).unwrap())
        .collect();
    let now = HostNow {
        wall_ms: u(&f["now"]["wall_ms"]),
        mono_ms: u(&f["now"]["mono_ms"]),
        boot_id: s(&f["now"]["boot_id"]).into(),
    };
    let verified =
        Membership::verify_chain(s(&f["account_id"]), &h(&f["genesis_hash"]), &entries, &now)
            .unwrap();
    assert_eq!(verified.deferred, None);
    verified.membership
}

fn device(v: &Value) -> Device {
    Device {
        device_id: s(&v["inputs"]["device_id"]).into(),
        device_pub: unhex32(s(&v["derived"]["device_pub"])),
    }
}

#[test]
#[ignore = "writes credentials/device-list-v1.json"]
fn write_credentials_device_list() {
    let text = serde_json::to_string_pretty(&device_list_fixture(&vectors())).unwrap() + "\n";
    std::fs::write(fixtures_dir().join(format!("{DEVICE_LIST}.json")), text).unwrap();
}

#[test]
fn the_device_list_fixture_is_what_the_generator_makes() {
    let v = vectors();
    assert_eq!(load(DEVICE_LIST), device_list_fixture(&v));
    // Its members are the vectors' device list, key for key and class for
    // class.
    let list = device_list();
    assert_eq!(list.account_id(), s(&v["inputs"]["account"]));
    for m in v["inputs"]["device_list"].as_array().unwrap() {
        let state = list.member(s(&m["device_id"])).unwrap();
        assert_eq!(hex(state.member.auth_key.as_bytes()), s(&m["pub"]));
        assert_eq!(state.member.auth_key.alg().as_str(), s(&m["alg"]));
        let removed = state.status == atem_client::membership::MemberStatus::Removed;
        assert_eq!(removed, s(&m["state"]) == "removed", "{m}");
        assert_eq!(state.member.is_native(), s(&m["kind"]) == "native");
        let roles: BTreeSet<&str> = m["roles"].as_array().unwrap().iter().map(s).collect();
        assert_eq!(state.member.is_manager(), roles.contains("manage"), "{m}");
    }
    assert!(
        list.member(s(&v["inputs"]["absent_signer"]["device_id"]))
            .is_none()
    );
}

// ------------------------------------------------------ derived values

fn index_keys(v: &Value) -> IndexKeys {
    IndexKeys::derive(&unhex32(s(&v["inputs"]["index_key"])))
}

/// The scope a vector names by its kind: the inputs' id for it.
fn scope_of(v: &Value, kind: &str) -> Scope {
    let id = match kind {
        "global" => None,
        "host" => Some(s(&v["inputs"]["host_id"])),
        "group" => Some(s(&v["inputs"]["group_id"])),
        "repo" => Some(s(&v["inputs"]["repo_key"])),
        other => panic!("no such scope: {other}"),
    };
    Scope::of(kind, id).unwrap()
}

/// `(global, repo)`: the two scopes the vectors' rows are in.
fn scope_hmacs(v: &Value) -> (Hash32, Hash32) {
    (
        h(&v["derived"]["scope_hmac_global"]),
        h(&v["derived"]["scope_hmac_repo"]),
    )
}

#[test]
fn derived_values() {
    let v = vectors();
    let d = &v["derived"];
    let keys = list_keys(&v);
    assert_eq!(
        hex(keys.public_key(&KeyId::new("mgr-1")).unwrap().as_bytes()),
        s(&d["signer_pub"])
    );
    assert_eq!(
        hex(&hpke::public_of(&unhex32(s(&v["inputs"]["device_x25519_secret"]))).unwrap()),
        s(&d["device_pub"])
    );
    let idx = index_keys(&v);
    assert_eq!(hex(idx.i_name()), s(&d["i_name"]));
    assert_eq!(hex(idx.i_scope()), s(&d["i_scope"]));
    for kind in ["global", "host", "group", "repo"] {
        let scope = scope_of(&v, kind);
        assert_eq!(scope.kind(), kind);
        assert_eq!(
            hex(&scope.input()),
            s(&d[format!("scope_input_{kind}")]),
            "{kind}"
        );
        assert_eq!(
            idx.scope_hmac(&scope).to_hex(),
            s(&d[format!("scope_hmac_{kind}")]),
            "{kind}"
        );
    }
    assert_eq!(
        u(&json!(
            s(&v["inputs"]["counter_max"]).parse::<u64>().unwrap()
        )),
        atem_client::credentials::COUNTER_MAX
    );
}

#[test]
fn remotes_normalize_to_one_scope_and_a_label_is_never_the_key() {
    let v = vectors();
    let idx = index_keys(&v);
    let r = &v["remotes"];
    for c in r["same_scope"].as_array().unwrap() {
        let remote = s(&c["remote"]);
        assert_eq!(
            remote_label(remote).as_deref(),
            Some(s(&c["label"])),
            "{remote}"
        );
        let key = repo_key_of_remote(remote).unwrap();
        assert_eq!(key, s(&c["repo_key"]));
        assert_eq!(
            idx.scope_hmac(&Scope::repo(&key).unwrap()).to_hex(),
            s(&c["scope_hmac"])
        );
    }
    // The label isn't a repo key: no scope is made over it, and its hmac
    // (computed here by hand) is another one.
    let label = s(&r["label_is_never_hashed"]["label"]);
    assert_eq!(Scope::repo(label).unwrap_err().code(), "malformed");
    let mut mac = Hmac::<Sha256>::new_from_slice(idx.i_scope()).unwrap();
    mac.update(&atem_client::encoding::enc(&[b"repo", label.as_bytes()]));
    let by_hand = hex(&mac.finalize().into_bytes());
    assert_eq!(
        by_hand,
        s(&r["label_is_never_hashed"]["scope_hmac_if_hashed"])
    );
    assert_ne!(by_hand, s(&v["derived"]["scope_hmac_repo"]));
    for key in r["no_scope"].as_array().unwrap() {
        assert_eq!(Scope::repo(s(key)).unwrap_err().code(), "malformed");
        assert_eq!(
            Scope::read_order(Some(s(key)), None, None).unwrap(),
            [Scope::Global]
        );
    }
}

fn scope_json(scope: &Scope) -> Value {
    match scope.id() {
        None => json!({"scope": scope.kind()}),
        Some(id) => json!({"scope": scope.kind(), "id": id}),
    }
}

#[test]
fn scopes_take_their_own_ids_and_a_lookup_its_order() {
    let v = vectors();
    let invalid = v["scopes"]["invalid"].as_array().unwrap();
    assert_eq!(invalid.len(), 21);
    for c in invalid {
        let r = Scope::of(s(&c["scope"]), c["id"].as_str()).unwrap_err();
        assert_eq!(r.code(), "malformed", "{c}");
    }
    let orders = v["scopes"]["order"].as_array().unwrap();
    assert_eq!(orders.len(), 6);
    for c in orders {
        let order =
            Scope::read_order(c["repo"].as_str(), c["group"].as_str(), c["host"].as_str()).unwrap();
        let got: Vec<Value> = order.iter().map(scope_json).collect();
        assert_eq!(Value::Array(got), c["order"], "{c}");
    }
}

#[test]
fn references() {
    let v = vectors();
    let idx = index_keys(&v);
    let (_, repo) = scope_hmacs(&v);
    let r = &v["references"];
    let valid = r["valid"].as_array().unwrap();
    assert_eq!(valid.len(), 18);
    for c in valid {
        let reference = Reference::parse(s(&c["ref"])).unwrap();
        assert_eq!(reference.kind().as_str(), s(&c["kind"]), "{c}");
        assert_eq!(reference.as_str(), s(&c["ref"]));
        assert_eq!(reference.key(), s(&c["lower"]), "{c}");
        assert_eq!(reference.service(), c["service"].as_str(), "{c}");
        assert_eq!(
            idx.name_hmac(&repo, s(&c["ref"])).unwrap().to_hex(),
            s(&c["name_hmac"]),
            "{c}"
        );
    }
    let invalid = r["invalid"].as_array().unwrap();
    assert_eq!(invalid.len(), 21);
    for c in invalid {
        let refused = Reference::parse(s(&c["ref"])).unwrap_err();
        assert_eq!(refused.code(), "malformed", "{c}");
        assert_eq!(refused.reason, s(&c["reason"]), "{c}");
        assert_eq!(
            idx.name_hmac(&repo, s(&c["ref"])).unwrap_err().reason,
            s(&c["reason"])
        );
    }
    assert_eq!(s(&r["same_hmac"]["scope"]), "repo");
    for spelling in r["same_hmac"]["spellings"].as_array().unwrap() {
        assert_eq!(
            idx.name_hmac(&repo, s(spelling)).unwrap().to_hex(),
            s(&r["same_hmac"]["name_hmac"])
        );
    }
    let other = &r["not_the_same"];
    for (reference, hmac) in other["refs"]
        .as_array()
        .unwrap()
        .iter()
        .zip(other["name_hmacs"].as_array().unwrap())
    {
        assert_eq!(
            idx.name_hmac(&repo, s(reference)).unwrap().to_hex(),
            s(hmac)
        );
    }
    assert_ne!(other["name_hmacs"][0], other["name_hmacs"][1]);
}

#[test]
fn names() {
    let v = vectors();
    let n = &v["names"];
    for name in n["valid"].as_array().unwrap() {
        assert!(names::name_ok(s(name)), "{name}");
    }
    for name in n["invalid"].as_array().unwrap() {
        assert!(!names::name_ok(s(name)), "{name}");
    }
    let idx = index_keys(&v);
    let (global, repo) = scope_hmacs(&v);
    assert_eq!(s(&n["same_hmac"]["scope"]), "repo");
    for spelling in n["same_hmac"]["spellings"].as_array().unwrap() {
        assert_eq!(
            idx.name_hmac(&repo, s(spelling)).unwrap().to_hex(),
            s(&n["same_hmac"]["name_hmac"])
        );
    }
    let name = s(&n["per_scope"]["name"]);
    assert_eq!(
        idx.name_hmac(&global, name).unwrap().to_hex(),
        s(&n["per_scope"]["global"])
    );
    assert_eq!(
        idx.name_hmac(&repo, name).unwrap().to_hex(),
        s(&n["per_scope"]["repo"])
    );
}

// ------------------------------------------- rows, manifests, directory

fn scope_key(v: &Value, scope: &str) -> ([u8; 32], String) {
    let k = &v["inputs"]["scope_keys"][scope];
    (unhex32(s(&k["key"])), s(&k["kid"]).into())
}

fn signer_keys(v: &Value) -> SoftwareKeys {
    list_keys(v)
}

/// What the signer's key signs for `statement` (RFC 6979: byte for byte).
fn sign_as_mgr1(v: &Value, list: &Membership, kind: StatementKind, statement: &[u8]) -> Vec<u8> {
    let request = cred_statement_request(list, kind, statement, "mgr-1").unwrap();
    sign_cred_statement(&signer_keys(v), &KeyId::new("mgr-1"), &request).unwrap()
}

fn scope_from(json: &Value) -> Scope {
    Scope::of(s(&json["scope"]), json["id"].as_str()).unwrap()
}

fn strings(json: &Value) -> Vec<String> {
    json.as_array()
        .map(|a| a.iter().map(|x| s(x).to_owned()).collect())
        .unwrap_or_default()
}

/// A names list as the vectors show one, through the core's constructors.
fn list_from(json: &Value) -> CredResult<NamesList> {
    let entries = json["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            ListEntry::new(
                Reference::parse(s(&e["ref"]))?,
                e["service"].as_str(),
                s(&e["description"]),
                e["scopes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(scope_from)
                    .collect(),
            )
        })
        .collect::<CredResult<Vec<_>>>()?;
    let defaults = json["defaults"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| {
            DefaultFor::new(
                s(&d["service"]),
                Reference::parse(s(&d["ref"]))?,
                d["group_id"].as_str(),
            )
        })
        .collect::<CredResult<Vec<_>>>()?;
    NamesList::new(entries, defaults)
}

/// The agent tools as the vectors show them, through the core's constructor.
fn tools_from(json: &Value) -> Result<AgentTools, ToolsRefusal> {
    let entries = |part: &str| -> Vec<ToolsEntry> {
        let word = |e: &Value, name: &str| e.get(name).map(|word| s(word).to_owned());
        let entries = json[part].as_array().unwrap().iter();
        entries
            .map(|e| ToolsEntry {
                id: s(&e["id"]).into(),
                on: e["on"].as_bool().unwrap(),
                scopes: scopes_from(&e["scopes"]),
                name: word(e, "name"),
                command: word(e, "command"),
                text: word(e, "text"),
            })
            .collect()
    };
    AgentTools::new(entries("tools"), entries("rules"))
}

/// The members of `public` or `secret` as the vectors show them.
fn fields_from(json: &Value) -> Vec<(String, String)> {
    let fields = json.as_object().unwrap().iter();
    fields.map(|(n, v)| (n.clone(), s(v).to_owned())).collect()
}

fn secrets_from(json: &Value) -> Vec<(String, Secret)> {
    let fields = fields_from(json).into_iter();
    fields.map(|(n, v)| (n, Secret::copy_of(&v))).collect()
}

/// A content as the vectors show one, through the core's constructors.
fn content_from(json: &Value) -> Content {
    let content = match s(&json["kind"]) {
        "value" => Content::value(Secret::copy_of(s(&json["value"]))).unwrap(),
        "connection" => {
            Content::connection(fields_from(&json["public"]), secrets_from(&json["secret"]))
                .unwrap()
        }
        "names" => Content::names(list_from(json).unwrap()),
        "tools" => Content::tools(tools_from(json).unwrap()),
        other => panic!("no such kind: {other}"),
    };
    match json.get("sessions") {
        Some(ids) => content.with_sessions(strings(ids)).unwrap(),
        None => content,
    }
}

#[test]
fn sealed_values_are_written_and_read_strictly() {
    let v = vectors();
    let sealed = &v["sealed_values"];
    let valid = sealed["valid"].as_array().unwrap();
    assert_eq!(valid.len(), 15);
    for c in valid {
        let content = content_from(&c["content"]);
        let reference = Reference::parse(s(&c["ref"])).unwrap();
        assert_eq!(content.to_json().unwrap().as_str(), s(&c["json"]), "{c}");
        assert_eq!(Content::parse(s(&c["json"])).unwrap(), content, "{c}");
        content.check(&reference, &scope_from(&c["scope"])).unwrap();
        assert_eq!(content.kind(), reference.kind());
        assert_eq!(content.sessions(), strings(&c["content"]["sessions"]));
    }
    let reads_as = sealed["reads_as"].as_array().unwrap();
    assert_eq!(reads_as.len(), 5);
    for c in reads_as {
        let content = Content::parse(s(&c["json"])).unwrap();
        assert_eq!(content, content_from(&c["content"]), "{c}");
        assert_eq!(content.to_json().unwrap().as_str(), s(&c["written"]));
    }
    let invalid = sealed["invalid"].as_array().unwrap();
    assert_eq!(invalid.len(), 56);
    let mut reasons = BTreeSet::new();
    for c in invalid {
        let refused = Content::parse(s(&c["json"])).unwrap_err();
        assert_eq!(refused.code(), "malformed", "{c}");
        assert_eq!(refused.reason, s(&c["reason"]), "{c}");
        reasons.insert(refused.reason);
    }
    assert_eq!(reasons.len(), 14);
    let refused_for = sealed["refused_for"].as_array().unwrap();
    assert_eq!(refused_for.len(), 19);
    for c in refused_for {
        let content = Content::parse(s(&c["json"])).unwrap();
        let refused = content
            .check(
                &Reference::parse(s(&c["ref"])).unwrap(),
                &scope_from(&c["scope"]),
            )
            .unwrap_err();
        assert_eq!(refused.code(), "malformed", "{c}");
        assert_eq!(refused.reason, s(&c["reason"]), "{c}");
    }
    // The bound is on the JSON as written.
    let bound = usize::try_from(u(&sealed["bound"]["bytes"])).unwrap();
    let fits = usize::try_from(u(&sealed["bound"]["value_bytes_that_fit"])).unwrap();
    let at = Content::value(Secret::copy_of(&"x".repeat(fits))).unwrap();
    assert_eq!(at.to_json().unwrap().len(), bound);
    let over = Content::value(Secret::copy_of(&"x".repeat(fits + 1))).unwrap();
    assert_eq!(
        over.to_json().unwrap_err().reason,
        "a sealed value is at most 65,536 bytes"
    );
}

#[test]
fn sealed_rows_of_each_kind_reproduce_and_open() {
    let v = vectors();
    let idx = index_keys(&v);
    let account = s(&v["inputs"]["account"]);
    let rows = v["sealed_values"]["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 4);
    let binding_of = |r: &Value, scope: &Scope, reference: &str| {
        let scope_hmac = idx.scope_hmac(scope);
        let name_hmac = idx.name_hmac(&scope_hmac, reference).unwrap();
        assert_eq!(name_hmac.to_hex(), s(&r["name_hmac"]));
        TextBinding {
            account: account.into(),
            scope_hmac,
            kid: s(&r["kid"]).into(),
            name_hmac,
            version: u(&r["version"]),
        }
    };
    let mut kinds = BTreeSet::new();
    for r in rows {
        let scope = scope_from(&r["scope"]);
        let reference = Reference::parse(s(&r["ref"])).unwrap();
        let key = unhex32(s(&r["key"]));
        assert_eq!(scope_key(&v, scope.kind()), (key, s(&r["kid"]).to_owned()));
        let binding = binding_of(r, &scope, reference.as_str());
        let content = content_from(&r["content"]);
        assert_eq!(content.to_json().unwrap().as_str(), s(&r["json"]));
        let value_c1 = seal_value_with_nonce(
            &key,
            &binding,
            &reference,
            &scope,
            &content,
            &unhex(s(&r["value_nonce"])).try_into().unwrap(),
        )
        .unwrap();
        assert_eq!(value_c1, s(&r["value_c1"]));
        assert_eq!(
            open_value(&key, &binding, &reference, &scope, &value_c1).unwrap(),
            content
        );
        let name_c1 = seal_name_with_nonce(
            &key,
            &binding,
            &reference,
            &unhex(s(&r["name_nonce"])).try_into().unwrap(),
        )
        .unwrap();
        assert_eq!(name_c1, s(&r["name_c1"]));
        assert_eq!(open_name(&key, &binding, &name_c1).unwrap(), reference);
        kinds.insert(content.kind().as_str());
    }
    assert_eq!(
        kinds.len(),
        3,
        "a connection twice (one for a session), the list and the agent tools"
    );
    // A row whose value isn't a sealed value's JSON: an integrity failure.
    let bare = &v["sealed_values"]["not_sealed_json"];
    let scope = scope_from(&bare["scope"]);
    let reference = Reference::parse(s(&bare["ref"])).unwrap();
    let refused = open_value(
        &unhex32(s(&bare["key"])),
        &binding_of(bare, &scope, reference.as_str()),
        &reference,
        &scope,
        s(&bare["value_c1"]),
    )
    .unwrap_err();
    assert_eq!(refused.code(), s(&bare["class"]));
    assert_eq!(refused.reason, s(&bare["reason"]));
    assert_eq!(refused.exit(), 6);
}

#[test]
fn the_names_list_follows_its_table() {
    let v = vectors();
    let names = &v["names_list"];
    let valid = names["valid"].as_array().unwrap();
    assert_eq!(valid.len(), 3);
    for c in valid {
        let content = content_from(&c["content"]);
        assert_eq!(content.to_json().unwrap().as_str(), s(&c["json"]));
        assert_eq!(Content::parse(s(&c["json"])).unwrap(), content);
    }
    let invalid = names["invalid"].as_array().unwrap();
    assert_eq!(invalid.len(), 48);
    let mut reasons = BTreeSet::new();
    for c in invalid {
        let refused = Content::parse(s(&c["json"])).unwrap_err();
        assert_eq!(refused.code(), "malformed", "{c}");
        assert_eq!(refused.reason, s(&c["reason"]), "{c}");
        reasons.insert(refused.reason);
    }
    assert_eq!(reasons.len(), 17);
    // The counts' bounds: each list by its rule, checked by its JSON's hash.
    let entry = |i: usize| json!({"ref": format!("N{i:04}"), "description": "", "scopes": [{"scope": "global"}]});
    let default = |i: usize| {
        json!({"service": "Agora", "ref": "Agora:dev",
               "group_id": format!("{i:08x}-0000-4000-8000-000000000000")})
    };
    let bounds = names["bounds"].as_array().unwrap();
    assert_eq!(bounds.len(), 4);
    for c in bounds {
        let count = usize::try_from(u(&c["count"])).unwrap();
        let shown = match s(&c["what"]) {
            "entries" => json!({"entries": (0..count).map(entry).collect::<Vec<_>>(),
                                "defaults": []}),
            "defaults" => json!({
                "entries": [{"ref": "Agora:dev", "description": "", "scopes": [{"scope": "global"}]}],
                "defaults": (0..count).map(default).collect::<Vec<_>>()}),
            other => panic!("no such bound: {other}"),
        };
        match c["reason"].as_str() {
            None => {
                let text = Content::names(list_from(&shown).unwrap())
                    .to_json()
                    .unwrap();
                assert_eq!(u(&c["bytes"]), text.len() as u64);
                assert_eq!(Hash32::of(text.as_bytes()).to_hex(), s(&c["sha256"]));
                assert!(Content::parse(&text).is_ok());
            }
            Some(reason) => {
                assert_eq!(list_from(&shown).unwrap_err().reason, reason);
                // The same list as its JSON, written by hand.
                let part = |items: &Value, write: &dyn Fn(&Value) -> String| {
                    let items: Vec<String> = items.as_array().unwrap().iter().map(write).collect();
                    items.join(",")
                };
                let text = format!(
                    r#"{{"v":1,"kind":"names","entries":[{}],"defaults":[{}]}}"#,
                    part(&shown["entries"], &|e| format!(
                        r#"{{"ref":"{}","description":"","scopes":[{{"scope":"global"}}]}}"#,
                        s(&e["ref"])
                    )),
                    part(&shown["defaults"], &|d| format!(
                        r#"{{"service":"Agora","ref":"Agora:dev","group_id":"{}"}}"#,
                        s(&d["group_id"])
                    )),
                );
                assert_eq!(u(&c["bytes"]), text.len() as u64);
                assert_eq!(Hash32::of(text.as_bytes()).to_hex(), s(&c["sha256"]));
                assert_eq!(Content::parse(&text).unwrap_err().reason, reason);
            }
        }
    }
}

fn kind_str(kind: EntryKind) -> &'static str {
    match kind {
        EntryKind::Tool => "tool",
        EntryKind::Rule => "rule",
    }
}

#[test]
fn the_agent_tools_follow_their_table() {
    let v = vectors();
    let tools = &v["agent_tools"];
    let built_in: Vec<Value> = BUILT_IN
        .iter()
        .map(|b| {
            json!({"id": b.id, "kind": kind_str(b.kind), "name": b.name, "command": b.command,
                   "text": b.text, "on": b.on})
        })
        .collect();
    assert_eq!(tools["built_in"], json!(built_in));
    let read = |json: &Value| match Content::parse(s(json)).unwrap() {
        Content::Tools(tools) => tools,
        other => panic!("not the agent tools: {other:?}"),
    };

    let rows = tools["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 5);
    for c in rows {
        let row = read(&c["json"]);
        assert_eq!(
            Content::tools(row.clone()).to_json().unwrap().as_str(),
            s(&c["json"])
        );
        let effective: Vec<Value> = row
            .effective()
            .iter()
            .map(|e| {
                json!({"id": e.id, "kind": kind_str(e.kind), "built_in": e.built_in,
                       "text_changed": e.text_changed, "on": e.on,
                       "scopes": e.scopes.iter().map(scope_json).collect::<Vec<_>>(),
                       "name": e.name, "command": e.command, "text": e.text})
            })
            .collect();
        assert_eq!(c["effective"], json!(effective));
        assert_eq!(row.total_bytes() as u64, u(&c["bytes"]));
        assert_eq!(row.check_to_save(), Ok(()));
    }
    assert_eq!(read(&rows[1]["json"]), AgentTools::empty());

    let refused = tools["refused"].as_array().unwrap();
    assert_eq!(refused.len(), 33);
    let mut codes = BTreeSet::new();
    for c in refused {
        let name = s(&c["name"]);
        let json: Value = serde_json::from_str(s(&c["json"])).unwrap();
        let why = tools_from(&json).unwrap_err();
        assert_eq!(why.code.code(), s(&c["code"]), "{name}");
        assert_eq!(why.kind.map(kind_str), c["kind"].as_str(), "{name}");
        assert_eq!(why.index.map(|i| i as u64), c["index"].as_u64(), "{name}");
        // The reader refuses the row for the same reason.
        let read = Content::parse(s(&c["json"])).unwrap_err();
        assert_eq!(
            (read.code(), read.reason.as_str()),
            ("malformed", s(&c["reason"]))
        );
        codes.insert(why.code.code());
    }
    assert_eq!(codes.len(), 9);

    let limit = &tools["limit"];
    assert_eq!(u(&limit["bytes"]), MAX_TEXTS_BYTES as u64);
    assert_eq!(u(&limit["memory"]), MEMORY_BYTES as u64);
    for c in limit["rows"].as_array().unwrap() {
        let row = read(&c["json"]);
        assert_eq!(row.total_bytes() as u64, u(&c["bytes"]));
        let why = row.check_to_save().err();
        assert_eq!(why.map(|why| why.code.code()), c["code"].as_str());
    }

    let invalid = tools["invalid"].as_array().unwrap();
    assert_eq!(invalid.len(), 14);
    for c in invalid {
        let refused = Content::parse(s(&c["json"])).unwrap_err();
        assert_eq!(refused.code(), "malformed", "{c}");
        assert_eq!(refused.reason, s(&c["reason"]), "{c}");
    }
}

#[test]
fn an_mcp_server_follows_its_table() {
    let v = vectors();
    let servers = &v["mcp_servers"];
    for c in servers["agent_names"].as_array().unwrap() {
        assert_eq!(mcp::agent_name(s(&c["name"])), s(&c["agent_name"]));
        let reference = Reference::parse(&format!("MCP:{}", s(&c["name"]))).unwrap();
        assert_eq!(mcp::server_name(&reference), c["name"].as_str());
    }
    let work = Reference::parse("MCP:work").unwrap();
    let valid = servers["valid"].as_array().unwrap();
    assert_eq!(valid.len(), 9);
    for c in valid {
        let (public, secret) = (fields_from(&c["public"]), secrets_from(&c["secret"]));
        assert_eq!(mcp::check("work", &public, &secret), Ok(()), "{c}");
        let content = Content::connection(public, secret).unwrap();
        content.check(&work, &Scope::Global).unwrap();
    }
    let refused = servers["refused"].as_array().unwrap();
    assert_eq!(refused.len(), 54);
    let mut codes = BTreeSet::new();
    for c in refused {
        let (public, secret) = (fields_from(&c["public"]), secrets_from(&c["secret"]));
        let why = mcp::check(s(&c["name"]), &public, &secret).unwrap_err();
        assert_eq!(why.code.code(), s(&c["code"]), "{c}");
        assert_eq!(why.member.as_deref(), c["member"].as_str(), "{c}");
        codes.insert(why.code.code());
        // A row that holds it is refused, for the reason in words.
        let row = Content::connection(public, secret);
        let row = match why.code {
            McpCode::Name => Reference::parse(&format!("MCP:{}", s(&c["name"]))).map(|_| ()),
            _ => row.and_then(|content| content.check(&work, &Scope::Global)),
        };
        // A name that is no display name at all is refused as one first.
        if !["", " a"].contains(&s(&c["name"])) {
            let row = row.unwrap_err();
            assert_eq!(
                (row.code(), row.reason.as_str()),
                ("malformed", s(&c["reason"]))
            );
        }
    }
    let addresses = servers["addresses"].as_array().unwrap();
    assert_eq!(addresses.len(), 12);
    for c in addresses {
        match mcp::split_address(s(&c["address"])) {
            Ok(split) => {
                let query = split.query.as_ref().map(Secret::expose);
                assert_eq!(Some(split.url.as_str()), c["url"].as_str(), "{c}");
                assert_eq!(query, c["query"].as_str(), "{c}");
            }
            Err(why) => {
                assert_eq!(why.code.code(), s(&c["code"]), "{c}");
                assert_eq!(why.member.as_deref(), c["member"].as_str(), "{c}");
            }
        }
    }
    let pasted = servers["pasted"].as_array().unwrap();
    assert_eq!(pasted.len(), 24);
    for c in pasted {
        let read = match mcp::read_pasted(s(&c["text"])) {
            Ok(read) => read,
            Err(why) => {
                assert_eq!((why.code.code(), why.member), (s(&c["code"]), None), "{c}");
                codes.insert(why.code.code());
                continue;
            }
        };
        let expect = c["servers"].as_array().unwrap();
        assert_eq!(read.len(), expect.len(), "{c}");
        for (server, expect) in read.iter().zip(expect) {
            assert_eq!(server.name, s(&expect["name"]));
            let name_code = server.name_refusal.map(McpCode::code);
            assert_eq!(name_code, expect["name_code"].as_str(), "{expect}");
            codes.extend(name_code);
            match &server.members {
                Ok(members) => {
                    let secret = members.secret.iter();
                    let mut secret: Vec<_> = secret
                        .map(|(name, value)| (name.clone(), value.expose().to_owned()))
                        .collect();
                    let mut public = members.public.clone();
                    public.sort();
                    secret.sort();
                    assert_eq!(public, fields_from(&expect["public"]), "{expect}");
                    assert_eq!(secret, fields_from(&expect["secret"]), "{expect}");
                }
                Err(why) => {
                    assert_eq!(why.code.code(), s(&expect["code"]), "{expect}");
                    assert_eq!(why.member.as_deref(), expect["member"].as_str(), "{expect}");
                    assert_eq!(
                        why.name.as_deref(),
                        expect["in_member"].as_str(),
                        "{expect}"
                    );
                    codes.insert(why.code.code());
                }
            }
        }
    }
    // Every code but the size's, which the module's own test has.
    assert_eq!(codes.len(), 17);
}

#[test]
fn a_service_alone_is_the_lists_default_or_its_one_credential() {
    let v = vectors();
    let lookup = &v["names_list"]["lookup"];
    let Content::Names(list) = Content::parse(s(&lookup["json"])).unwrap() else {
        panic!("not a names list");
    };
    let shown = |reference: Option<&Reference>| match reference {
        Some(reference) => json!(reference.as_str()),
        None => Value::Null,
    };
    let cases = lookup["service_alone"].as_array().unwrap();
    assert_eq!(cases.len(), 9);
    for c in cases {
        let alone = list.service_alone(s(&c["service"]), c["group_id"].as_str());
        assert_eq!(shown(alone.group_default), c["group_default"], "{c}");
        assert_eq!(shown(alone.default), c["default"], "{c}");
        let credentials: Vec<&str> = alone.credentials.iter().map(|r| r.as_str()).collect();
        assert_eq!(json!(credentials), c["credentials"], "{c}");
        assert_eq!(shown(alone.only()), c["only"], "{c}");
    }
    let words = lookup["has_name"].as_array().unwrap();
    assert_eq!(words.len(), 9);
    for c in words {
        assert_eq!(json!(list.has_name(s(&c["word"]))), c["named_value"], "{c}");
    }
    assert!(NamesList::empty().entries().is_empty());
}

#[test]
fn rows_reproduce_byte_for_byte() {
    let v = vectors();
    let list = device_list();
    let idx = index_keys(&v);
    let (global, repo) = scope_hmacs(&v);
    let account = s(&v["inputs"]["account"]);
    let rows = v["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 4);
    for r in rows {
        let scope = s(&r["scope"]);
        let scope_hmac = if scope == "global" { global } else { repo };
        let (key, kid) = scope_key(&v, scope);
        let name_hmac = idx.name_hmac(&scope_hmac, s(&r["name"])).unwrap();
        assert_eq!(name_hmac.to_hex(), s(&r["name_hmac"]));
        let binding = TextBinding {
            account: account.into(),
            scope_hmac,
            kid: kid.clone(),
            name_hmac,
            version: u(&r["version"]),
        };
        assert_eq!(
            hex(&binding.associated_data(CredText::Value)),
            s(&r["value_aad"])
        );
        assert_eq!(
            hex(&binding.associated_data(CredText::DisplayName)),
            s(&r["name_aad"])
        );
        let reference = Reference::parse(s(&r["name"])).unwrap();
        let row_scope = scope_of(&v, scope);
        let content = Content::value(Secret::copy_of(s(&r["value"]))).unwrap();
        assert_eq!(content.to_json().unwrap().as_str(), s(&r["sealed"]));
        let value_c1 = seal_value_with_nonce(
            &key,
            &binding,
            &reference,
            &row_scope,
            &content,
            &unhex(s(&r["value_nonce"])).try_into().unwrap(),
        )
        .unwrap();
        assert_eq!(value_c1, s(&r["value_c1"]));
        let name_c1 = seal_name_with_nonce(
            &key,
            &binding,
            &reference,
            &unhex(s(&r["name_nonce"])).try_into().unwrap(),
        )
        .unwrap();
        assert_eq!(name_c1, s(&r["name_c1"]));
        assert_eq!(ct_hash(&value_c1).to_hex(), s(&r["ct_hash"]));
        assert_eq!(ct_hash(&name_c1).to_hex(), s(&r["name_ct_hash"]));
        assert_eq!(
            open_value(&key, &binding, &reference, &row_scope, &value_c1).unwrap(),
            content
        );
        assert_eq!(open_name(&key, &binding, &name_c1).unwrap(), reference);
        let row = Row::new(Row {
            account: account.into(),
            signer: s(&v["inputs"]["signer"]).into(),
            scope_hmac,
            kid,
            name_hmac,
            version: u(&r["version"]),
            ct_hash: ct_hash(&value_c1),
            name_ct_hash: ct_hash(&name_c1),
        })
        .unwrap();
        assert_eq!(hex(&row.encode()), s(&r["statement"]));
        assert_eq!(
            hex(&sign_as_mgr1(&v, &list, StatementKind::Row, &row.encode())),
            s(&r["signature"])
        );
        let verified = verify_statement(
            &list,
            StatementKind::Row,
            &row.encode(),
            &unhex(s(&r["signature"])),
            &Context {
                device: None,
                value_c1: Some(&value_c1),
            },
        )
        .unwrap();
        assert_eq!(verified, atem_client::credentials::Statement::Row(row));
    }
}

fn manifest_of(v: &Value, m: &Value, scope_hmac: Hash32) -> Manifest {
    Manifest::new(Manifest {
        account: s(&v["inputs"]["account"]).into(),
        signer: s(&v["inputs"]["signer"]).into(),
        scope_hmac,
        kid: s(&m["kid"]).into(),
        counter: u(&m["counter"]),
        // Reversed: the builder sorts.
        entries: m["entries"]
            .as_array()
            .unwrap()
            .iter()
            .rev()
            .map(|e| ManifestEntry {
                name_hmac: h(&e["name_hmac"]),
                version: u(&e["version"]),
                ct_hash: h(&e["ct_hash"]),
            })
            .collect(),
    })
    .unwrap()
}

#[test]
fn manifests_and_the_directory_reproduce_byte_for_byte() {
    let v = vectors();
    let list = device_list();
    let (global, repo) = scope_hmacs(&v);
    for m in v["manifests"].as_array().unwrap() {
        let scope_hmac = if s(&m["scope"]) == "global" {
            global
        } else {
            repo
        };
        let manifest = manifest_of(&v, m, scope_hmac);
        assert_eq!(hex(&manifest.encode()), s(&m["statement"]));
        assert_eq!(manifest.hash().to_hex(), s(&m["manifest_hash"]));
        assert_eq!(
            hex(&sign_as_mgr1(
                &v,
                &list,
                StatementKind::Manifest,
                &manifest.encode()
            )),
            s(&m["signature"])
        );
        verify_statement(
            &list,
            StatementKind::Manifest,
            &manifest.encode(),
            &unhex(s(&m["signature"])),
            &Context::default(),
        )
        .unwrap();
    }
    let d = &v["directory"];
    let directory = Directory::new(Directory {
        account: s(&v["inputs"]["account"]).into(),
        signer: s(&v["inputs"]["signer"]).into(),
        counter: u(&d["counter"]),
        index_kid: s(&d["index_kid"]).into(),
        entries: d["entries"]
            .as_array()
            .unwrap()
            .iter()
            .rev()
            .map(|e| DirectoryPin {
                scope_hmac: h(&e["scope_hmac"]),
                manifest_counter: u(&e["manifest_counter"]),
                manifest_hash: h(&e["manifest_hash"]),
                kid: s(&e["kid"]).into(),
            })
            .collect(),
    })
    .unwrap();
    assert_eq!(hex(&directory.encode()), s(&d["statement"]));
    assert_eq!(
        hex(&sign_as_mgr1(
            &v,
            &list,
            StatementKind::Directory,
            &directory.encode()
        )),
        s(&d["signature"])
    );
    verify_statement(
        &list,
        StatementKind::Directory,
        &directory.encode(),
        &unhex(s(&d["signature"])),
        &Context::default(),
    )
    .unwrap();
    // Each pin is its manifest's counter, hash and kid.
    for m in v["manifests"].as_array().unwrap() {
        let scope_hmac = if s(&m["scope"]) == "global" {
            global
        } else {
            repo
        };
        let pin = directory.pin(&scope_hmac).unwrap();
        assert_eq!(pin.manifest_counter, u(&m["counter"]));
        assert_eq!(pin.manifest_hash.to_hex(), s(&m["manifest_hash"]));
        assert_eq!(pin.kid, s(&m["kid"]));
    }
}

#[test]
fn grants_reproduce_and_open() {
    let v = vectors();
    let list = device_list();
    let dev = device(&v);
    let account = s(&v["inputs"]["account"]);
    let device_secret = unhex32(s(&v["inputs"]["device_x25519_secret"]));
    let grants = v["grants"].as_array().unwrap();
    assert_eq!(grants.len(), 8);
    for g in grants {
        let grant_type = GrantType::parse(s(&g["type"])).unwrap();
        let scope_hmac = (!s(&g["scope_hmac"]).is_empty()).then(|| h(&g["scope_hmac"]));
        let kid = s(&g["kid"]);
        assert_eq!(
            hex(&grant_info(
                account,
                grant_type,
                &dev.device_id,
                &dev.device_pub,
                kid,
                scope_hmac.as_ref()
            )),
            s(&g["info"])
        );
        let sealed = seal_grant_with_ikm(
            &GrantFor {
                account: account.into(),
                grant_type,
                device: dev.clone(),
                kid: kid.into(),
                scope_hmac,
            },
            &unhex32(s(&g["key"])),
            &unhex32(s(&g["ikm_e"])),
        )
        .unwrap();
        assert_eq!(hex(&sealed.encapped_key), s(&g["encapped_key"]));
        assert_eq!(hex(&sealed.ciphertext), s(&g["ciphertext"]));
        assert_eq!(sealed.sealed_hash().to_hex(), s(&g["sealed_hash"]));
        let grant = Grant::new(Grant {
            account: account.into(),
            signer: s(&v["inputs"]["signer"]).into(),
            grant_type,
            device_id: dev.device_id.clone(),
            device_pub: dev.device_pub,
            kid: kid.into(),
            scope_hmac,
            dir_counter: u(&g["dir_counter"]),
            sealed_hash: sealed.sealed_hash(),
        })
        .unwrap();
        assert_eq!(hex(&grant.encode()), s(&g["statement"]));
        assert_eq!(
            hex(&sign_as_mgr1(
                &v,
                &list,
                StatementKind::Grant,
                &grant.encode()
            )),
            s(&g["signature"])
        );
        let verified = verify_statement(
            &list,
            StatementKind::Grant,
            &grant.encode(),
            &unhex(s(&g["signature"])),
            &Context {
                device: Some(&dev),
                value_c1: None,
            },
        )
        .unwrap();
        assert_eq!(
            verified,
            atem_client::credentials::Statement::Grant(grant.clone())
        );
        let verified_grant =
            verify_grant(&list, &dev, &grant.encode(), &unhex(s(&g["signature"]))).unwrap();
        assert_eq!(verified_grant.grant(), &grant);
        let key = open_grant_with_secret(&verified_grant, &sealed, &device_secret).unwrap();
        assert_eq!(hex(&*key), s(&g["key"]));
    }
}

// ------------------------------------------------------------- refusals

fn context_of<'a>(c: &'a Value, dev: &'a Device) -> Context<'a> {
    Context {
        device: Some(dev),
        value_c1: c.get("context").map(|x| s(&x["value_c1"])),
    }
}

#[test]
fn every_refusal_is_its_class_and_reason_in_the_order() {
    let v = vectors();
    let list = device_list();
    let dev = device(&v);
    let refusals = v["refusals"].as_array().unwrap();
    assert_eq!(refusals.len(), 44);
    let mut classes = std::collections::BTreeMap::<String, usize>::new();
    for c in refusals {
        let kind = StatementKind::parse(s(&c["kind"])).unwrap();
        let got = verify_statement(
            &list,
            kind,
            &unhex(s(&c["statement"])),
            &unhex(s(&c["signature"])),
            &context_of(c, &dev),
        )
        .unwrap_err();
        let expect = &c["expect"];
        assert_eq!(got.code(), s(&expect["class"]), "{}", s(&c["name"]));
        assert_eq!(got.reason, s(&expect["reason"]), "{}", s(&c["name"]));
        if kind == StatementKind::Grant {
            assert_eq!(s(&expect["grant"]), "ignored");
            assert!(got.grant_ignored());
        } else {
            assert_eq!(
                u64::from(got.exit()),
                u(&expect["exit"]),
                "{}",
                s(&c["name"])
            );
        }
        *classes.entry(got.code().into()).or_default() += 1;
    }
    // The counts the design gives: 27 malformed, 4 bad signatures, 8 signer
    // classes, 5 mismatches.
    assert_eq!(classes["malformed"], 27);
    assert_eq!(classes["bad_signature"], 4);
    assert_eq!(
        classes["signer_not_p256"] + classes["signer_not_manager"] + classes["signer_unknown"],
        8
    );
    assert_eq!(classes["mismatch"], 5);
    for c in v["at_cap"].as_array().unwrap() {
        let kind = StatementKind::parse(s(&c["kind"])).unwrap();
        assert_eq!(c["expect"], json!({"accepted": true}));
        verify_statement(
            &list,
            kind,
            &unhex(s(&c["statement"])),
            &unhex(s(&c["signature"])),
            &context_of(c, &dev),
        )
        .unwrap_or_else(|e| panic!("{}: {e}", s(&c["name"])));
    }
}

/// The builder refuses, before it asks for a signature, what a reader
/// would refuse of its signer; and `finish` takes only the signer's
/// signature over the held statement.
#[test]
fn the_builder_refuses_a_signer_a_reader_refuses() {
    let v = vectors();
    let list = device_list();
    let keys = signer_keys(&v);
    let row = unhex(s(&v["rows"][2]["statement"]));
    let request = cred_statement_request(&list, StatementKind::Row, &row, "mgr-1").unwrap();
    assert_eq!(request.bytes(), row.as_slice());
    assert_eq!(request.signing_input().as_bytes(), row.as_slice());
    let sig = sign_cred_statement(&keys, &KeyId::new("mgr-1"), &request).unwrap();
    assert_eq!(hex(&sig), s(&v["rows"][2]["signature"]));
    // Another key: refused; a high S: normalized.
    assert_eq!(
        sign_cred_statement(&keys, &KeyId::new("mgr-old"), &request)
            .unwrap_err()
            .code(),
        "bad_signature"
    );
    let high = unhex(s(&v["refusals"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "row signature with high S")
        .unwrap()["signature"]));
    assert_eq!(request.finish(&high).unwrap(), sig);
    assert_eq!(
        request.finish(&sig[..63]).unwrap_err().code(),
        "bad_signature"
    );
    assert_eq!(
        sign_cred_statement(&keys, &KeyId::new("nobody"), &request)
            .unwrap_err()
            .code(),
        "signing_failed"
    );
    // The statement names mgr-1: another signer is a mismatch.
    assert_eq!(
        cred_statement_request(&list, StatementKind::Row, &row, "mgr-ed")
            .unwrap_err()
            .code(),
        "signer_mismatch"
    );
    // Each refused signer of the vectors, by its class.
    for c in v["refusals"].as_array().unwrap() {
        let name = s(&c["name"]);
        let Some(signer) = name.strip_prefix("row signed by ") else {
            continue;
        };
        if !s(&c["expect"]["class"]).starts_with("signer_") {
            continue;
        }
        let signer = signer.split(',').next().unwrap();
        let got = cred_statement_request(
            &list,
            StatementKind::Row,
            &unhex(s(&c["statement"])),
            signer,
        )
        .unwrap_err();
        assert_eq!(got.code(), s(&c["expect"]["class"]), "{name}");
    }
    // A statement that doesn't parse, and another account.
    assert_eq!(
        cred_statement_request(&list, StatementKind::Manifest, &row, "mgr-1")
            .unwrap_err()
            .reason,
        "unexpected label"
    );
    let other = v["refusals"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "row for another account")
        .unwrap();
    assert_eq!(
        cred_statement_request(
            &list,
            StatementKind::Row,
            &unhex(s(&other["statement"])),
            "mgr-1"
        )
        .unwrap_err()
        .reason,
        "another account"
    );
}

// ------------------------------------------------------ reads and floors

fn floor_of(f: &Value) -> Floor {
    Floor::new(
        u(&f["counter"]),
        f["hash"].as_str().map(|x| Hash32::from_hex(x).unwrap()),
    )
    .unwrap()
}

fn floor_json(f: &Floor) -> Value {
    json!({"counter": f.counter(), "hash": f.hash().map(|x| x.to_hex())})
}

/// Each read's outcome and floor; what one that passes opens, with the
/// device's secret alone: its grants give the index key, which gives the
/// names, and the scope's key, which opens the value.
#[test]
fn whole_reads() {
    let v = vectors();
    let list = device_list();
    let dev = device(&v);
    let all_grants: Vec<Signed> = v["grants"].as_array().unwrap().iter().map(signed).collect();
    let device_secret = unhex32(s(&v["inputs"]["device_x25519_secret"]));
    let reads = v["reads"].as_array().unwrap();
    assert_eq!(reads.len(), 15);
    for c in reads {
        let name = s(&c["case"]);
        let grants: Vec<Signed> = c["grant_refs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| all_grants[u(i) as usize].clone())
            .collect();
        let directory = signed(&c["directory"]);
        let refetch = c.get("refetch").map(signed);
        let manifest = signed(&c["manifest"]);
        let row = signed(&c["row"]);
        let outcome = check_read(
            &list,
            &ReadInput {
                device: &dev,
                floor: floor_of(&c["floor"]),
                grants: &grants,
                directory: &directory,
                refetch: refetch.as_ref(),
                scope_hmac: h(&c["scope_hmac"]),
                name_hmac: h(&c["name_hmac"]),
                manifest: &manifest,
                row: &row,
                value_c1: s(&c["value_c1"]),
                name_c1: s(&c["name_c1"]),
            },
        );
        let expect = &c["expect"];
        assert_eq!(
            u64::from(outcome.exit()),
            u(&expect["exit"]),
            "{name}: {outcome:?}"
        );
        match &outcome.result {
            Ok(row) => {
                assert!(expect.get("class").is_none(), "{name}");
                let open = |grant_type: GrantType, kid: &str| {
                    let grant = c["grant_refs"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|i| &v["grants"][u(i) as usize])
                        .find(|g| g["type"] == grant_type.as_str() && g["kid"] == kid)
                        .unwrap();
                    let record = signed(grant);
                    let verified =
                        verify_grant(&list, &dev, &record.statement, &record.signature).unwrap();
                    let sealed = SealedGrant {
                        encapped_key: unhex32(s(&grant["encapped_key"])),
                        ciphertext: unhex(s(&grant["ciphertext"])),
                    };
                    open_grant_with_secret(&verified, &sealed, &device_secret).unwrap()
                };
                let pinned = refetch.as_ref().unwrap_or(&directory);
                let pinned = Directory::parse(&pinned.statement).unwrap();
                let index = IndexKeys::derive(&open(GrantType::Index, &pinned.index_kid));
                let scope = scope_from(&c["scope"]);
                let reference = Reference::parse(s(&c["name"])).unwrap();
                assert_eq!(index.scope_hmac(&scope), row.scope_hmac, "{name}");
                assert_eq!(
                    index.name_hmac(&row.scope_hmac, reference.as_str()),
                    Ok(row.name_hmac),
                    "{name}"
                );
                let binding = TextBinding {
                    account: s(&v["inputs"]["account"]).into(),
                    scope_hmac: row.scope_hmac,
                    kid: row.kid.clone(),
                    name_hmac: row.name_hmac,
                    version: row.version,
                };
                let key = open(GrantType::Scope, &row.kid);
                let content =
                    open_value(&key, &binding, &reference, &scope, s(&c["value_c1"])).unwrap();
                let Content::Value(value) = &content else {
                    panic!("{name}: a named value");
                };
                assert_eq!(value.value().expose(), s(&expect["value"]), "{name}");
            }
            Err(r) => {
                assert_eq!(r.code(), s(&expect["class"]), "{name}");
                assert_eq!(r.reason, s(&expect["reason"]), "{name}");
            }
        }
        assert_eq!(floor_json(&outcome.floor), expect["floor_after"], "{name}");
    }
}

#[test]
fn the_floor_sequence() {
    let v = vectors();
    let f = &v["floor"];
    let mut floor = floor_of(&f["start"]);
    assert_eq!(floor, Floor::START);
    let steps = f["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 9);
    for step in steps {
        if let Some(dc) = step.get("grant_dir_counter") {
            floor = floor.after_grant(u(dc)).unwrap();
        } else {
            let got =
                floor.accept_directory(u(&step["directory_counter"]), h(&step["directory_hash"]));
            assert_eq!(got.is_ok(), step["accepted"].as_bool().unwrap(), "{step}");
            match got {
                Ok(next) => floor = next,
                Err(r) => {
                    assert_eq!(r.reason, s(&step["refused"]));
                    assert_eq!(r.class, RefusalClass::Mismatch);
                }
            }
        }
        assert_eq!(floor_json(&floor), step["floor_after"], "{step}");
    }
}

// ---------------------------------------------- the launch mode's rules

/// The scopes of a resolution case by name.
fn scope_values<'a>(c: &'a Value, scope: &str) -> std::collections::BTreeMap<String, &'a str> {
    c["scopes"][scope]["entries"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, x)| (names::ascii_lowercase(k), s(x)))
        .collect()
}

/// `resolve_anthropic` is the host's read path (next); here its cases check
/// the base-URL and key rules on the scope each outcome names: a resolved
/// credential's key and base URL pass, a `key_invalid` key and a
/// `base_url_invalid` base URL don't.
#[test]
fn the_base_url_and_key_rules_give_the_resolutions() {
    let v = vectors();
    let cases = v["resolve_anthropic"].as_array().unwrap();
    assert_eq!(cases.len(), 39);
    let (mut urls_ok, mut urls_bad, mut keys_bad) = (0, 0, 0);
    for c in cases {
        let name = s(&c["case"]);
        let e = &c["expect"];
        let Some(scope) = e.get("scope").map(s) else {
            continue;
        };
        let values = scope_values(c, scope);
        let key = values
            .get("anthropic_api_key")
            .or(values.get("anthropic_auth_token"));
        let url = values.get("anthropic_base_url");
        match e.get("detail").map(s) {
            None if e.get("refused").is_none() => {
                assert!(base_url::key_ok(key.unwrap()), "{name}");
                let upstream = s(&e["upstream"]);
                match url {
                    Some(url) => {
                        assert!(base_url::base_url_ok(url), "{name}");
                        assert_eq!(*url, upstream);
                        urls_ok += 1;
                    }
                    None => assert_eq!(upstream, base_url::DEFAULT_UPSTREAM),
                }
                let header = if values.contains_key("anthropic_api_key") {
                    "x-api-key"
                } else {
                    "authorization: Bearer"
                };
                assert_eq!(s(&e["header"]), header, "{name}");
            }
            Some("key_invalid") => {
                assert!(!base_url::key_ok(key.unwrap()), "{name}");
                keys_bad += 1;
            }
            Some("base_url_invalid") => {
                assert!(base_url::key_ok(key.unwrap()), "{name}");
                assert!(!base_url::base_url_ok(url.unwrap()), "{name}");
                urls_bad += 1;
            }
            _ => {}
        }
    }
    // Every URL case of the design's list, and the three keys.
    assert_eq!((urls_ok, urls_bad, keys_bad), (4, 17, 3));
}

/// Codex's `credentials` launch (`resolve_openai`, the host's read path):
/// the same rules on `OPENAI_API_KEY` and `OPENAI_BASE_URL`, one key kind
/// sent as a bearer token, the base URL `https://api.openai.com/v1` (with
/// its `/v1`, as OpenAI's SDKs take it) without one.
#[test]
fn the_base_url_and_key_rules_give_the_openai_resolutions() {
    let v = vectors();
    let cases = v["resolve_openai"].as_array().unwrap();
    assert_eq!(cases.len(), 17);
    let (mut ok, mut urls_bad, mut keys_bad) = (0, 0, 0);
    for c in cases {
        let name = s(&c["case"]);
        let e = &c["expect"];
        let Some(scope) = e.get("scope").map(s) else {
            continue;
        };
        let values = scope_values(c, scope);
        let key = values.get("openai_api_key");
        let url = values.get("openai_base_url");
        match e.get("detail").map(s) {
            None if e.get("refused").is_none() => {
                assert!(base_url::key_ok(key.unwrap()), "{name}");
                assert_eq!(s(&e["key"]), "OPENAI_API_KEY", "{name}");
                assert_eq!(s(&e["header"]), "authorization: Bearer", "{name}");
                let upstream = s(&e["upstream"]);
                match url {
                    Some(url) => {
                        assert!(base_url::base_url_ok(url), "{name}");
                        assert_eq!(*url, upstream);
                    }
                    None => assert_eq!(upstream, base_url::DEFAULT_OPENAI_BASE_URL),
                }
                ok += 1;
            }
            Some("key_invalid") => {
                assert!(!base_url::key_ok(key.unwrap()), "{name}");
                keys_bad += 1;
            }
            Some("base_url_invalid") => {
                assert!(base_url::key_ok(key.unwrap()), "{name}");
                assert!(!base_url::base_url_ok(url.unwrap()), "{name}");
                urls_bad += 1;
            }
            _ => {}
        }
    }
    assert_eq!((ok, urls_bad, keys_bad), (6, 3, 2));
}

/// What the vectors' reads leave to the shared core's reading: a manifest
/// above the pin with no directory fetched again, a name the manifest
/// doesn't list, a scope the directory doesn't hold, a display name sealed
/// under another kid, and the grants a read ignored.
#[test]
fn reads_beyond_the_vectors() {
    let v = vectors();
    let list = device_list();
    let dev = device(&v);
    let all_grants: Vec<Signed> = v["grants"].as_array().unwrap().iter().map(signed).collect();
    let case = |name: &str| {
        v["reads"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["case"].as_str().unwrap().starts_with(name))
            .unwrap()
            .clone()
    };
    let run = |c: &Value,
               refetch: Option<&Signed>,
               name_hmac: Hash32,
               scope_hmac: Hash32,
               name_c1: &str,
               grants: &[Signed]| {
        check_read(
            &list,
            &ReadInput {
                device: &dev,
                floor: floor_of(&c["floor"]),
                grants,
                directory: &signed(&c["directory"]),
                refetch,
                scope_hmac,
                name_hmac,
                manifest: &signed(&c["manifest"]),
                row: &signed(&c["row"]),
                value_c1: s(&c["value_c1"]),
                name_c1,
            },
        )
    };
    let grants: Vec<Signed> = all_grants[..3].to_vec();
    let above = case("a manifest above the pin: the directory fetched again");
    let out = run(
        &above,
        None,
        h(&above["name_hmac"]),
        h(&above["scope_hmac"]),
        s(&above["name_c1"]),
        &grants,
    );
    let r = out.result.unwrap_err();
    assert_eq!(
        (r.code(), r.reason.as_str()),
        ("mismatch", "the manifest counter isn't the directory's pin")
    );
    assert_eq!(out.floor.counter(), 7);

    let fresh = case("a fresh host's first read");
    let other_name = index_keys(&v)
        .name_hmac(&h(&fresh["scope_hmac"]), "NOT_LISTED")
        .unwrap();
    let out = run(
        &fresh,
        None,
        other_name,
        h(&fresh["scope_hmac"]),
        s(&fresh["name_c1"]),
        &grants,
    );
    assert_eq!(out.exit(), 2);
    assert_eq!(
        out.result.unwrap_err().reason,
        "the name isn't in its manifest"
    );

    let other_scope =
        index_keys(&v).scope_hmac(&Scope::repo("github.com/agora-build/other").unwrap());
    let out = run(
        &fresh,
        None,
        h(&fresh["name_hmac"]),
        other_scope,
        s(&fresh["name_c1"]),
        &grants,
    );
    assert_eq!(
        out.result.unwrap_err().reason,
        "the scope isn't in the directory"
    );

    // The repo row's display name sealed under the global kid: its text
    // names another kid than the row's.
    let global_name_c1 = s(&v["rows"][0]["name_c1"]);
    let out = run(
        &fresh,
        None,
        h(&fresh["name_hmac"]),
        h(&fresh["scope_hmac"]),
        global_name_c1,
        &grants,
    );
    assert_eq!(
        out.result.unwrap_err().reason,
        "the display name's c1. kid isn't the row's kid"
    );

    // No index grant: exit 3, before any manifest.
    let out = run(
        &fresh,
        None,
        h(&fresh["name_hmac"]),
        h(&fresh["scope_hmac"]),
        s(&fresh["name_c1"]),
        &all_grants[1..3],
    );
    assert_eq!(out.exit(), 3);
    assert_eq!(
        out.result.unwrap_err().reason,
        "no index grant for the directory's index_kid"
    );

    // A grant that fails is ignored, with its refusal kept.
    let refused = v["refusals"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "grant for another device_id")
        .unwrap();
    let mut with_bad = grants.clone();
    with_bad.push(signed(refused));
    let read = atem_client::credentials::ReadGrants::verify(&list, &dev, &with_bad);
    assert_eq!(read.grants().len(), 3);
    assert_eq!(read.ignored()[0].reason, "a grant for another device");
    let out = run(
        &fresh,
        None,
        h(&fresh["name_hmac"]),
        h(&fresh["scope_hmac"]),
        s(&fresh["name_c1"]),
        &with_bad,
    );
    assert_eq!(out.exit(), 0);
}

/// A granted key opens through a `KeyProvider` holding the device key, as
/// the cred agent's software key does.
#[test]
fn a_grant_opens_through_a_key_provider() {
    let v = vectors();
    let mut keys = SoftwareKeys::new();
    keys.insert_x25519(
        KeyId::new("device"),
        &unhex32(s(&v["inputs"]["device_x25519_secret"])),
    );
    let list = device_list();
    let dev = device(&v);
    for g in v["grants"].as_array().unwrap() {
        let grant = verify_grant(
            &list,
            &dev,
            &unhex(s(&g["statement"])),
            &unhex(s(&g["signature"])),
        )
        .unwrap();
        let sealed = atem_client::credentials::SealedGrant {
            encapped_key: unhex32(s(&g["encapped_key"])),
            ciphertext: unhex(s(&g["ciphertext"])),
        };
        let key = atem_client::credentials::grant::open_grant(
            &keys,
            &KeyId::new("device"),
            &grant,
            &sealed,
        )
        .unwrap();
        assert_eq!(hex(&*key), s(&g["key"]));
    }
}

/// A frozen (forked) list verifies and signs nothing: every statement and
/// the builder are refused `list_frozen` (exit 5) before the signer is
/// judged, as every other verifier of the core refuses on a frozen list;
/// only a malformed statement is refused first, by the parse.
#[test]
fn a_frozen_list_verifies_and_signs_nothing() {
    let v = vectors();
    let list = device_list();
    let fork = Entry::parse_bytes(load(DEVICE_LIST)["fork"].to_string().as_bytes()).unwrap();
    let eval = list.evaluate_objects(&[fork.object().clone()], &list_now());
    let frozen = eval.next;
    assert!(frozen.frozen().is_some(), "{:?}", eval.stop);
    let dev = device(&v);
    let cases = [
        (StatementKind::Row, &v["rows"][2]),
        (StatementKind::Manifest, &v["manifests"][1]),
        (StatementKind::Directory, &v["directory"]),
        (StatementKind::Grant, &v["grants"][0]),
    ];
    for (kind, c) in cases {
        let statement = unhex(s(&c["statement"]));
        let signature = unhex(s(&c["signature"]));
        let context = Context {
            device: Some(&dev),
            value_c1: c.get("value_c1").map(s),
        };
        // The same statement verifies on the list before the fork.
        verify_statement(&list, kind, &statement, &signature, &context).unwrap();
        let r = verify_statement(&frozen, kind, &statement, &signature, &context).unwrap_err();
        assert_eq!((r.code(), r.exit()), ("list_frozen", 5), "{kind:?}");
        let r = cred_statement_request(&frozen, kind, &statement, "mgr-1").unwrap_err();
        assert_eq!(r.code(), "list_frozen");
    }
    // The parse still comes first.
    let malformed = v["refusals"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "wrong label")
        .unwrap();
    let r = verify_statement(
        &frozen,
        StatementKind::Row,
        &unhex(s(&malformed["statement"])),
        &unhex(s(&malformed["signature"])),
        &Context::default(),
    )
    .unwrap_err();
    assert_eq!(r.code(), "malformed");
    // A whole read on the frozen list: its grants are ignored, its
    // directory refused, exit 5.
    let c = &v["reads"][0];
    let grants: Vec<Signed> = v["grants"].as_array().unwrap()[..3]
        .iter()
        .map(signed)
        .collect();
    let out = check_read(
        &frozen,
        &ReadInput {
            device: &dev,
            floor: Floor::START,
            grants: &grants,
            directory: &signed(&c["directory"]),
            refetch: None,
            scope_hmac: h(&c["scope_hmac"]),
            name_hmac: h(&c["name_hmac"]),
            manifest: &signed(&c["manifest"]),
            row: &signed(&c["row"]),
            value_c1: s(&c["value_c1"]),
            name_c1: s(&c["name_c1"]),
        },
    );
    assert_eq!(out.exit(), 5);
    assert_eq!(out.floor, Floor::START);
}

/// A host's id, a removed host's and the recovery key are in the list but
/// never members: a statement naming one as its signer is
/// `signer_not_manager` (exit 6), never `signer_unknown`.
#[test]
fn a_host_or_the_recovery_key_is_never_a_signer() {
    let v = vectors();
    let list = device_list();
    let keys = list_keys(&v);
    assert!(list.host("dev-1").is_some());
    assert!(list.removed_host("host-old").is_some());
    let row = Row::parse(&unhex(s(&v["rows"][2]["statement"]))).unwrap();
    for signer in ["dev-1", "host-old", "recovery"] {
        let statement = Row::new(Row {
            signer: signer.into(),
            ..row.clone()
        })
        .unwrap()
        .encode();
        // A signature by the host's own key changes nothing.
        let key = if signer == "recovery" {
            "recovery".to_owned()
        } else {
            format!("{signer}/host")
        };
        let sig = keys
            .sign(
                &KeyId::new(key),
                &atem_client::SigningInput::fields(
                    atem_client::SignLabel::CredRow,
                    &atem_client::encoding::dec(&statement).unwrap()[1..],
                ),
            )
            .unwrap();
        let r = verify_statement(
            &list,
            StatementKind::Row,
            &statement,
            &sig,
            &Context::default(),
        )
        .unwrap_err();
        assert_eq!((r.code(), r.exit()), ("signer_not_manager", 6), "{signer}");
        let r = cred_statement_request(&list, StatementKind::Row, &statement, signer).unwrap_err();
        assert_eq!(r.code(), "signer_not_manager", "{signer}");
    }
}

/// A grant is verified for this host's device only; the Station's check of
/// the grants it stores for every host is its own, separately named entry,
/// and nothing opens from it.
#[test]
fn a_grant_needs_its_device() {
    let v = vectors();
    let list = device_list();
    let g = &v["grants"][2];
    let statement = unhex(s(&g["statement"]));
    let signature = unhex(s(&g["signature"]));
    let r = verify_statement(
        &list,
        StatementKind::Grant,
        &statement,
        &signature,
        &Context::default(),
    )
    .unwrap_err();
    assert_eq!(
        (r.code(), r.reason.as_str()),
        (
            "mismatch",
            "a grant is verified for this host's own device_id and device_pub"
        )
    );
    let any = verify_grant_any_device(&list, &statement, &signature).unwrap();
    assert_eq!(any, Grant::parse(&statement).unwrap());
    // Still the signer, signature and account.
    let mut bad = signature.clone();
    bad[10] ^= 1;
    assert_eq!(
        verify_grant_any_device(&list, &statement, &bad)
            .unwrap_err()
            .code(),
        "bad_signature"
    );
    // Opened only from a grant verified for this device, with its key.
    let dev = device(&v);
    let verified = verify_grant(&list, &dev, &statement, &signature).unwrap();
    assert_eq!(verified.device(), &dev);
    let sealed = atem_client::credentials::SealedGrant {
        encapped_key: unhex32(s(&g["encapped_key"])),
        ciphertext: unhex(s(&g["ciphertext"])),
    };
    let other = open_grant_with_secret(&verified, &sealed, &[0x22; 32]).unwrap_err();
    assert_eq!(
        other.reason,
        "the device key isn't the one the grant was verified for"
    );
}

// ------------------------------------------------------- the commits

fn unhex24(text: &str) -> [u8; 24] {
    unhex(text).try_into().unwrap()
}

/// A directory of the vectors, as a manager verified it.
fn verified_directory(list: &Membership, json: &Value) -> VerifiedDirectory {
    check_directory(list, Floor::START, &signed(json))
        .1
        .unwrap()
}

/// A scope's state as a commit case gives it: its manifest pinned by the
/// case's directory, or by the earlier one the case names. A state given
/// under another scope's name says whose manifest it is (`manifest_of`).
fn scope_state(list: &Membership, index: &CredKey, case: &Value, json: &Value) -> ScopeState {
    let scope = scope_from(&json["scope"]);
    let pinned_by = json.get("pinned_by").unwrap_or(&case["directory"]);
    let directory = verified_directory(list, pinned_by);
    let manifest_of = json.get("manifest_of").map_or(scope.clone(), scope_from);
    let scope_hmac = IndexKeys::derive(index.key()).scope_hmac(&manifest_of);
    let ManifestPin::Pinned(manifest) =
        check_manifest(list, &directory, &scope_hmac, &signed(&json["manifest"])).unwrap()
    else {
        panic!("a manifest above its pin: {json}");
    };
    ScopeState {
        scope,
        key: CredKey::new(s(&json["kid"]), &unhex32(s(&json["key"]))).unwrap(),
        manifest,
        rows: json["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| StoredRow {
                row: signed(r),
                value_c1: s(&r["value_c1"]).into(),
                name_c1: s(&r["name_c1"]).into(),
            })
            .collect(),
    }
}

fn change_from(json: &Value) -> Change {
    let scope = || scope_from(&json["scope"]);
    let reference = || Reference::parse(s(&json["ref"])).unwrap();
    let key = || CredKey::new(s(&json["kid"]), &unhex32(s(&json["key"]))).unwrap();
    match s(&json["change"]) {
        "put" => Change::Put {
            scope: scope(),
            reference: reference(),
            content: content_from(&json["content"]),
        },
        "delete" => Change::Delete {
            scope: scope(),
            reference: reference(),
        },
        "add_scope" => Change::AddScope {
            scope: scope(),
            key: key(),
        },
        "delete_scope" => Change::DeleteScope { scope: scope() },
        "new_key" => Change::NewKey {
            scope: scope(),
            key: key(),
        },
        "new_index_key" => Change::NewIndexKey { key: key() },
        "names" => Change::Names(list_from(&json["content"]).unwrap()),
        "tools" => Change::Tools(tools_from(&json["content"]).unwrap()),
        "remove_sessions" => Change::RemoveSessions {
            scope: scope(),
            reference: reference(),
            sessions: strings(&json["sessions"]),
        },
        other => panic!("no such change: {other}"),
    }
}

/// A commit case built by the core, with the case's nonces.
fn build_case(v: &Value, list: &Membership, case: &Value) -> CredResult<Commit> {
    let index = commit_index(v);
    let directory =
        (!case["directory"].is_null()).then(|| verified_directory(list, &case["directory"]));
    let scopes: Vec<ScopeState> = case["scopes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|json| scope_state(list, &index, case, json))
        .collect();
    let changes: Vec<Change> = case["changes"]
        .as_array()
        .unwrap()
        .iter()
        .map(change_from)
        .collect();
    let mut nonces = case["nonces"].as_array().unwrap().iter();
    let input = CommitInput {
        list,
        signer: s(&case["signer"]),
        index: &index,
        directory: directory.as_ref(),
        scopes: &scopes,
    };
    let commit = build_commit_with_nonces(&input, &changes, &mut || {
        unhex24(s(nonces.next().expect("a nonce for every seal")))
    })?;
    if case.get("expect").is_some() {
        assert_eq!(nonces.next(), None, "every nonce is used: {}", case["name"]);
    }
    Ok(commit)
}

fn commit_index(v: &Value) -> CredKey {
    let index = &v["commits"]["index"];
    CredKey::new(s(&index["kid"]), &unhex32(s(&index["key"]))).unwrap()
}

fn key_to_grant(json: &Value) -> KeyToGrant {
    KeyToGrant {
        grant_type: GrantType::parse(s(&json["type"])).unwrap(),
        scope: (!json["scope"].is_null()).then(|| scope_from(&json["scope"])),
        scope_hmac: json["scope_hmac"]
            .as_str()
            .map(|x| Hash32::from_hex(x).unwrap()),
        kid: s(&json["kid"]).into(),
        dir_counter: u(&json["dir_counter"]),
    }
}

#[test]
fn commits_reproduce_byte_for_byte_and_say_their_confirmation() {
    let v = vectors();
    let list = device_list();
    let keys = signer_keys(&v);
    let cases = v["commits"]["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 37);
    let mut routine = Vec::new();
    for case in cases {
        let name = s(&case["name"]);
        let expect = &case["expect"];
        let commit = build_case(&v, &list, case).unwrap_or_else(|r| panic!("{name}: {r:?}"));
        assert_eq!(
            commit.confirmation.as_str(),
            s(&expect["confirmation"]),
            "{name}"
        );
        if commit.confirmation == Confirmation::Routine {
            routine.push(name);
        }
        let sign = |request: &CredStatementRequest| {
            sign_cred_statement(&keys, &KeyId::new("mgr-1"), request).unwrap()
        };
        // The rows.
        let rows = expect["rows"].as_array().unwrap();
        assert_eq!(commit.rows.len(), rows.len(), "{name}");
        for (row, e) in commit.rows.iter().zip(rows) {
            assert_eq!(row.scope, scope_from(&e["scope"]), "{name}");
            assert_eq!(row.scope_hmac, h(&e["scope_hmac"]), "{name}");
            assert_eq!(row.name_hmac, h(&e["name_hmac"]), "{name}");
            assert_eq!(row.value_c1, s(&e["value_c1"]), "{name}");
            assert_eq!(row.name_c1, s(&e["name_c1"]), "{name}");
            assert_eq!(hex(row.request.bytes()), s(&e["statement"]), "{name}");
            assert_eq!(hex(&sign(&row.request)), s(&e["signature"]), "{name}");
            let Statement::Row(statement) = row.request.statement() else {
                panic!("{name}: a row's request is a row");
            };
            assert_eq!(statement.version, u(&e["version"]), "{name}");
        }
        let deleted: Vec<DeletedRow> = expect["deleted_rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| DeletedRow {
                scope_hmac: h(&e["scope_hmac"]),
                name_hmac: h(&e["name_hmac"]),
            })
            .collect();
        assert_eq!(commit.deleted_rows, deleted, "{name}");
        // Each touched manifest once, and the directory.
        let manifests = expect["manifests"].as_array().unwrap();
        assert_eq!(commit.manifests.len(), manifests.len(), "{name}");
        for (request, e) in commit.manifests.iter().zip(manifests) {
            assert_eq!(hex(request.bytes()), s(&e["statement"]), "{name}");
            assert_eq!(hex(&sign(request)), s(&e["signature"]), "{name}");
        }
        let deleted_scopes: Vec<Hash32> = expect["deleted_scopes"]
            .as_array()
            .unwrap()
            .iter()
            .map(h)
            .collect();
        assert_eq!(commit.deleted_scopes, deleted_scopes, "{name}");
        assert_eq!(
            hex(commit.directory.bytes()),
            s(&expect["directory"]["statement"]),
            "{name}"
        );
        assert_eq!(
            hex(&sign(&commit.directory)),
            s(&expect["directory"]["signature"]),
            "{name}"
        );
        assert_eq!(
            commit.requests().count(),
            rows.len() + manifests.len() + 1,
            "{name}"
        );
        let grants: Vec<KeyToGrant> = expect["grants"]
            .as_array()
            .unwrap()
            .iter()
            .map(key_to_grant)
            .collect();
        assert_eq!(commit.grants, grants, "{name}");
        assert_eq!(commit.size() as u64, u(&expect["size"]), "{name}");

        // A reader takes it: the directory above the one before, each
        // manifest its pin, each row its manifest's entry.
        let before = if case["directory"].is_null() {
            Floor::START
        } else {
            check_directory(&list, Floor::START, &signed(&case["directory"])).0
        };
        let (floor, directory) = check_directory(&list, before, &signed(&expect["directory"]));
        let directory = directory.unwrap();
        assert_eq!(floor.counter(), before.counter() + 1, "{name}");
        for (request, e) in commit.manifests.iter().zip(manifests) {
            let Statement::Manifest(manifest) = request.statement() else {
                panic!("{name}: a manifest's request is a manifest");
            };
            let pinned =
                check_manifest(&list, &directory, &manifest.scope_hmac, &signed(e)).unwrap();
            let ManifestPin::Pinned(pinned) = pinned else {
                panic!("{name}: the manifest is its directory's pin");
            };
            for (row, e) in commit.rows.iter().zip(rows) {
                if row.scope_hmac == manifest.scope_hmac {
                    check_row(
                        &list,
                        &pinned,
                        &row.name_hmac,
                        &signed(e),
                        &row.value_c1,
                        &row.name_c1,
                    )
                    .unwrap();
                }
            }
        }
    }
    assert_eq!(
        routine,
        [
            "a_new_key_from_the_service",
            "a_session_ended",
            "a_new_key_with_its_sessions_row",
            "the_last_session_ended",
            "a_connection_ticked_as_a_whole",
            "another_connection_ticked",
            "only_the_secret_changed",
            "built_in_tools_ticked",
            "agent_tools_ticked_moved_and_removed",
            "a_built_in_tools_text_put_back",
            "an_mcp_server_off"
        ]
    );
}

#[test]
fn the_builder_refuses_a_commit_that_breaks_a_rule() {
    let v = vectors();
    let list = device_list();
    let refused = v["commits"]["refused"].as_array().unwrap();
    assert_eq!(refused.len(), 48);
    let mut reasons = BTreeSet::new();
    for case in refused {
        let refusal = build_case(&v, &list, case).expect_err(s(&case["name"]));
        assert_eq!(refusal.code(), s(&case["class"]), "{}", case["name"]);
        assert_eq!(refusal.reason, s(&case["reason"]), "{}", case["name"]);
        reasons.insert(refusal.reason);
    }
    assert_eq!(reasons.len(), 43);
}

/// The first commit of an account, by the core, with fresh nonces.
fn first_commit(list: &Membership, index: &CredKey, changes: &[Change]) -> CredResult<Commit> {
    build_commit(
        &CommitInput {
            list,
            signer: "mgr-1",
            index,
            directory: None,
            scopes: &[],
        },
        changes,
    )
}

#[test]
fn a_commit_keeps_the_bounds_and_seals_with_fresh_nonces() {
    let v = vectors();
    let list = device_list();
    let index = commit_index(&v);
    let (key, kid) = scope_key(&v, "global");
    let global = || Change::AddScope {
        scope: Scope::Global,
        key: CredKey::new(&kid, &key).unwrap(),
    };
    let entry = |name: &str| {
        ListEntry::new(
            Reference::parse(name).unwrap(),
            None,
            "",
            vec![Scope::Global],
        )
        .unwrap()
    };
    let put = |name: &str, value: &str| Change::Put {
        scope: Scope::Global,
        reference: Reference::parse(name).unwrap(),
        content: Content::value(Secret::copy_of(value)).unwrap(),
    };
    let names = |entries: Vec<ListEntry>| Change::Names(NamesList::new(entries, vec![]).unwrap());

    // Two builds of one commit differ in every seal and open to the same.
    let changes = [global(), names(vec![entry("NAME")]), put("NAME", "v-1")];
    let a = first_commit(&list, &index, &changes).unwrap();
    let b = first_commit(&list, &index, &changes).unwrap();
    assert_eq!(a.confirmation, Confirmation::Fresh);
    assert_eq!(a.rows.len(), 2);
    let keys = IndexKeys::derive(index.key());
    let scope_hmac = keys.scope_hmac(&Scope::Global);
    for (x, y) in a.rows.iter().zip(&b.rows) {
        assert_ne!(x.value_c1, y.value_c1);
        assert_ne!(x.name_c1, y.name_c1);
        let binding = TextBinding {
            account: list.account_id().into(),
            scope_hmac,
            kid: kid.clone(),
            name_hmac: x.name_hmac,
            version: 1,
        };
        let reference = open_name(&key, &binding, &x.name_c1).unwrap();
        assert_eq!(reference, open_name(&key, &binding, &y.name_c1).unwrap());
        assert_eq!(
            open_value(&key, &binding, &reference, &Scope::Global, &x.value_c1).unwrap(),
            open_value(&key, &binding, &reference, &Scope::Global, &y.value_c1).unwrap()
        );
    }

    // A sealed value over 65,536 bytes.
    let big = "x".repeat(names::MAX_VALUE_BYTES);
    let refusal = first_commit(
        &list,
        &index,
        &[global(), names(vec![entry("BIG")]), put("BIG", &big)],
    )
    .unwrap_err();
    assert_eq!(
        (refusal.code(), refusal.reason.as_str()),
        ("malformed", "a sealed value is at most 65,536 bytes")
    );

    // A manifest of more than 1,024 entries: 1,024 values and the list.
    let all: Vec<String> = (0..1024).map(|i| format!("N{i:04}")).collect();
    let mut changes = vec![
        global(),
        names(all.iter().map(|name| entry(name)).collect()),
    ];
    changes.extend(all.iter().map(|name| put(name, "v")));
    let refusal = first_commit(&list, &index, &changes).unwrap_err();
    assert_eq!(
        (refusal.code(), refusal.reason.as_str()),
        ("malformed", "more than 1,024 entries")
    );
    // One fewer fits.
    changes.pop();
    changes[1] = names(all[..1023].iter().map(|name| entry(name)).collect());
    assert_eq!(
        first_commit(&list, &index, &changes).unwrap().rows.len(),
        1024
    );

    // A key never prints.
    assert_eq!(format!("{index:?}"), format!("CredKey({})", index.kid()));
    assert!(CredKey::new("1D2E3F40", &[0; 32]).is_err());
}

#[test]
fn only_the_documented_commits_are_routine() {
    let v = vectors();
    let list = device_list();
    let case = |name: &str| {
        v["commits"]["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == name)
            .unwrap_or_else(|| panic!("no case {name}"))
            .clone()
    };
    let confirmation = |case: &Value| build_case(&v, &list, case).map(|commit| commit.confirmation);
    // The routine commit, as it is.
    let routine = case("a_new_key_from_the_service");
    assert_eq!(confirmation(&routine), Ok(Confirmation::Routine));
    // A named value's new version in the same commit asks the owner.
    let mut with_value = routine.clone();
    with_value["changes"].as_array_mut().unwrap().push(json!({
        "change": "put", "scope": {"scope": "global"}, "ref": "FISH_AUDIO_API_KEY",
        "content": {"kind": "value", "value": "fa-key-2"},
    }));
    with_value["nonces"] = json!([
        "00".repeat(24),
        "01".repeat(24),
        "02".repeat(24),
        "03".repeat(24)
    ]);
    with_value.as_object_mut().unwrap().remove("expect");
    assert_eq!(confirmation(&with_value), Ok(Confirmation::Fresh));
    // So does the list rewritten as it is, with the connection's version.
    let mut with_list = routine.clone();
    let list_as_it_is = case("first")["changes"][2].clone();
    assert_eq!(list_as_it_is["change"], "names");
    with_list["changes"]
        .as_array_mut()
        .unwrap()
        .push(list_as_it_is);
    with_list["nonces"] = with_value["nonces"].clone();
    with_list.as_object_mut().unwrap().remove("expect");
    assert_eq!(confirmation(&with_list), Ok(Confirmation::Fresh));
    // A public field changed with the secret asks the owner: the app the
    // key belongs to is another.
    let mut another_app = routine.clone();
    another_app["changes"][0]["content"]["public"]["app_id"] = json!("f".repeat(32));
    another_app.as_object_mut().unwrap().remove("expect");
    assert_eq!(confirmation(&another_app), Ok(Confirmation::Fresh));
    // So does a public field added, or one taken away.
    let keyed = case("only_the_secret_changed");
    assert_eq!(confirmation(&keyed), Ok(Confirmation::Routine));
    let mut added = keyed.clone();
    added["changes"][0]["content"]["public"]["region"] = json!("eu");
    added.as_object_mut().unwrap().remove("expect");
    assert_eq!(confirmation(&added), Ok(Confirmation::Fresh));
    let mut taken = keyed.clone();
    taken["changes"][0]["content"]["public"] = json!({});
    taken.as_object_mut().unwrap().remove("expect");
    assert_eq!(confirmation(&taken), Ok(Confirmation::Fresh));
    // Without the committed row at hand the builder can't see that only
    // the secret changes, so it asks: a row for every session,
    let mut unseen = routine.clone();
    let group = unseen["scopes"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|scope| scope["scope"]["scope"] == "group")
        .unwrap();
    assert_eq!(group["rows"].as_array().unwrap().len(), 1);
    group["rows"] = json!([]);
    unseen.as_object_mut().unwrap().remove("expect");
    assert_eq!(confirmation(&unseen), Ok(Confirmation::Fresh));
    // and a sessions row, whose sessions it can't see are the same.
    let mut unseen = case("a_new_key_with_its_sessions_row");
    assert_eq!(confirmation(&unseen), Ok(Confirmation::Routine));
    let host = unseen["scopes"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|scope| scope["scope"]["scope"] == "host")
        .unwrap();
    host["rows"] = json!([]);
    unseen.as_object_mut().unwrap().remove("expect");
    assert_eq!(confirmation(&unseen), Ok(Confirmation::Fresh));
    // Session removals beside a connection's new version stay routine.
    let mut both = case("a_new_key_with_its_sessions_row");
    let changes = both["changes"].as_array_mut().unwrap();
    changes[1] = json!({
        "change": "remove_sessions", "scope": changes[1]["scope"], "ref": changes[1]["ref"],
        "sessions": ["ses-zyxwvutsrq76"],
    });
    both["nonces"] = json!(["04".repeat(24), "05".repeat(24)]);
    both.as_object_mut().unwrap().remove("expect");
    let commit = build_case(&v, &list, &both).unwrap();
    assert_eq!(commit.confirmation, Confirmation::Routine);
    assert_eq!((commit.rows.len(), commit.deleted_rows.len()), (1, 1));

    // A connection ticked as a whole: the list with entries added, each a
    // connection's with no scope, and nothing else changed.
    let ticked = case("another_connection_ticked");
    assert_eq!(confirmation(&ticked), Ok(Confirmation::Routine));
    let relisted = |edit: &dyn Fn(&mut Value)| {
        let mut other = ticked.clone();
        edit(&mut other["changes"][0]["content"]);
        other.as_object_mut().unwrap().remove("expect");
        confirmation(&other)
    };
    let entries = |content: &mut Value| content["entries"].as_array_mut().unwrap().clone();
    assert_eq!(
        entries(&mut ticked.clone()["changes"][0]["content"]).len(),
        3
    );
    for (what, edit) in [
        (
            "the entries it held in another order",
            (&|content: &mut Value| {
                let all = entries(content);
                content["entries"] = json!([all[2], all[1], all[0]]);
            }) as &dyn Fn(&mut Value),
        ),
        ("an entry it held dropped", &|content: &mut Value| {
            let all = entries(content);
            content["entries"] = json!([all[0], all[1]]);
        }),
        ("an entry it held changed", &|content: &mut Value| {
            content["entries"][2]["description"] = json!("Another description");
        }),
        ("no entry added", &|content: &mut Value| {
            let all = entries(content);
            content["entries"] = json!([all[0], all[2]]);
        }),
        ("a default", &|content: &mut Value| {
            content["defaults"] = json!([{"service": "ElevenLabs", "ref": "ElevenLabs:studio"}]);
        }),
    ] {
        assert_eq!(relisted(edit), Ok(Confirmation::Fresh), "{what}");
    }
    // Two added at once, anywhere among those it held, is still routine.
    assert_eq!(
        relisted(&|content: &mut Value| {
            let mut all = entries(content);
            all.insert(
                0,
                json!({"ref": "Deepgram:lab", "description": "", "scopes": []}),
            );
            content["entries"] = json!(all);
        }),
        Ok(Confirmation::Routine)
    );
    // Beside any other change it isn't: the same list change with a
    // connection's new version, itself routine, asks the owner.
    let mut beside = case("a_new_key_with_its_sessions_row");
    let mut list_change = case("first")["changes"][2].clone();
    list_change["content"]["entries"]
        .as_array_mut()
        .unwrap()
        .push(json!({"ref": "OpenRouter:work", "description": "", "scopes": []}));
    let alone = json!([list_change]);
    beside["changes"].as_array_mut().unwrap().push(list_change);
    beside["nonces"] = json!(
        (6..12)
            .map(|i| format!("{i:02x}").repeat(24))
            .collect::<Vec<_>>()
    );
    beside.as_object_mut().unwrap().remove("expect");
    assert_eq!(confirmation(&beside), Ok(Confirmation::Fresh));
    beside["changes"] = alone;
    beside["nonces"] = json!(["0c".repeat(24), "0d".repeat(24)]);
    assert_eq!(confirmation(&beside), Ok(Confirmation::Routine));

    // A tick of the agent tools: over the committed ones, no word new.
    let ticked = case("agent_tools_ticked_moved_and_removed");
    assert_eq!(confirmation(&ticked), Ok(Confirmation::Routine));
    let own = |id: &str| {
        json!({"id": id, "name": "One agent merges", "on": true, "scopes": [{"scope": "global"}],
               "text": "Only one agent merges pull requests."})
    };
    type Edit<'a> = (&'a str, &'a dyn Fn(&mut Value));
    let edited = |of: &Value, edit: &dyn Fn(&mut Value)| {
        let mut other = of.clone();
        edit(&mut other["changes"]);
        other.as_object_mut().unwrap().remove("expect");
        confirmation(&other)
    };
    let words: [Edit; 6] = [
        ("another name", &|c| {
            c[0]["content"]["tools"][0]["name"] = json!("GitHub")
        }),
        ("another command", &|c| {
            c[0]["content"]["tools"][0]["command"] = json!("hub")
        }),
        ("another text", &|c| {
            c[0]["content"]["tools"][0]["text"] = json!("Use hub.")
        }),
        ("a text on a built-in entry", &|c| {
            c[0]["content"]["tools"][2]["text"] = json!("Use dialf.")
        }),
        ("another rule", &|c| {
            c[0]["content"]["rules"] = json!([own("my-other")])
        }),
        ("the same words under another id", &|c| {
            c[0]["content"]["rules"][0]["id"] = json!("my-merge")
        }),
    ];
    for (what, edit) in words {
        assert_eq!(edited(&ticked, edit), Ok(Confirmation::Fresh), "{what}");
    }
    let ticks: [Edit; 3] = [
        ("nothing left", &|c| {
            c[0]["content"] = json!({"kind": "tools", "tools": [], "rules": []})
        }),
        ("another scope", &|c| {
            c[0]["content"]["rules"][0]["scopes"] = json!([{"scope": "host", "id": "dev-1"}])
        }),
        ("a built-in entry added", &|c| {
            let review = json!({"id": "review", "on": true, "scopes": [{"scope": "global"}]});
            c[0]["content"]["rules"]
                .as_array_mut()
                .unwrap()
                .push(review);
        }),
    ];
    for (what, edit) in ticks {
        assert_eq!(edited(&ticked, edit), Ok(Confirmation::Routine), "{what}");
    }

    // An MCP server's tick: `off` in its rows, and nothing else.
    let off = case("an_mcp_server_off");
    assert_eq!(confirmation(&off), Ok(Confirmation::Routine));
    let both = |changes: &mut Value, part: &str, member: &str, value: &str| {
        for i in 0..2 {
            changes[i]["content"][part][member] = json!(value);
        }
    };
    let members: [Edit; 3] = [
        ("another address", &|c| {
            both(c, "public", "url", "https://api.example.com/")
        }),
        ("other headers", &|c| {
            both(c, "secret", "headers", r#"{"Authorization":"Bearer t-9"}"#)
        }),
        ("a query", &|c| both(c, "secret", "query", "a=b")),
    ];
    for (what, edit) in members {
        assert_eq!(edited(&off, edit), Ok(Confirmation::Fresh), "{what}");
    }
}

#[test]
fn a_commits_keys_are_granted_to_current_hosts() {
    let v = vectors();
    let list = device_list();
    let keys = signer_keys(&v);
    let dev = device(&v);
    let device_secret = unhex32(s(&v["inputs"]["device_x25519_secret"]));
    let grants = v["commits"]["grants"].as_array().unwrap();
    assert_eq!(grants.len(), 4);
    // The host scope's key, to that host.
    assert_eq!(
        key_to_grant(&grants[3]["grant"]).scope,
        Some(Scope::host(&dev.device_id).unwrap())
    );
    for g in grants {
        let grant = key_to_grant(&g["grant"]);
        let key = CredKey::new(s(&g["kid"]), &unhex32(s(&g["key"]))).unwrap();
        assert_eq!(s(&g["device_id"]), dev.device_id);
        let (sealed, request) =
            grant_request_with_ikm(&list, "mgr-1", &grant, &key, &dev, &unhex32(s(&g["ikm_e"])))
                .unwrap();
        assert_eq!(hex(&sealed.encapped_key), s(&g["encapped_key"]));
        assert_eq!(hex(&sealed.ciphertext), s(&g["ciphertext"]));
        assert_eq!(hex(request.bytes()), s(&g["statement"]));
        let signature = sign_cred_statement(&keys, &KeyId::new("mgr-1"), &request).unwrap();
        assert_eq!(hex(&signature), s(&g["signature"]));
        // The host takes it and opens the key.
        let verified = verify_grant(&list, &dev, request.bytes(), &signature).unwrap();
        let opened = open_grant_with_secret(&verified, &sealed, &device_secret).unwrap();
        assert_eq!(&*opened, key.key());
        // With a fresh ephemeral the seal differs and opens to the same.
        let (fresh, _) = grant_request(&list, "mgr-1", &grant, &key, &dev).unwrap();
        assert_ne!(fresh.encapped_key, sealed.encapped_key);
    }
    let refused = v["commits"]["grants_refused"].as_array().unwrap();
    assert_eq!(refused.len(), 4);
    for g in refused {
        let to = Device {
            device_id: s(&g["device_id"]).into(),
            device_pub: unhex32(s(&g["device_pub"])),
        };
        let key = CredKey::new(s(&g["kid"]), &unhex32(s(&g["key"]))).unwrap();
        let refusal =
            grant_request(&list, "mgr-1", &key_to_grant(&g["grant"]), &key, &to).unwrap_err();
        assert_eq!(refusal.code(), s(&g["class"]), "{g}");
        assert_eq!(refusal.reason, s(&g["reason"]), "{g}");
    }
    // A signer a reader refuses signs no grant.
    let grant = key_to_grant(&grants[0]["grant"]);
    let key = CredKey::new(s(&grants[0]["kid"]), &unhex32(s(&grants[0]["key"]))).unwrap();
    let refusal = grant_request(&list, "viewer-1", &grant, &key, &dev).unwrap_err();
    assert_eq!(refusal.class, RefusalClass::SignerNotManager);
    // A host scope's key goes to that host only: the same grant naming
    // another host's scope is refused for this device, with the vectors'
    // ephemeral too, and a group's or the index key's isn't.
    let host_key = CredKey::new(s(&grants[3]["kid"]), &unhex32(s(&grants[3]["key"]))).unwrap();
    let mut another = key_to_grant(&grants[3]["grant"]);
    another.scope = Some(Scope::host("dev-2").unwrap());
    for refusal in [
        grant_request(&list, "mgr-1", &another, &host_key, &dev).unwrap_err(),
        grant_request_with_ikm(&list, "mgr-1", &another, &host_key, &dev, &[7; 32]).unwrap_err(),
    ] {
        assert_eq!(refusal.class, RefusalClass::Mismatch);
        assert_eq!(
            refusal.reason,
            "a host scope's key is granted only to that host"
        );
    }

    // The keys a committed directory pins.
    let held = &v["commits"]["held"];
    let directory = verified_directory(&list, &held["directory"]);
    let index = commit_index(&v);
    let keys = held["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 5);
    for k in keys {
        let got = if k["scope"].is_null() {
            Ok(KeyToGrant::index(&directory))
        } else {
            KeyToGrant::scope(&directory, &index, &scope_from(&k["scope"]))
        };
        match k.get("expect") {
            Some(expect) => assert_eq!(got.unwrap(), key_to_grant(expect), "{k}"),
            None => {
                let refusal = got.unwrap_err();
                assert_eq!(refusal.code(), s(&k["class"]), "{k}");
                assert_eq!(refusal.reason, s(&k["reason"]), "{k}");
            }
        }
    }
}

// --------------------------------------------------- a new index key

/// An account as its Station holds it, written by the core's own commits,
/// each signed by `mgr-1` and read back as a manager reads it.
#[derive(Clone)]
struct Books {
    index: CredKey,
    directory: Option<VerifiedDirectory>,
    /// Every scope, with every stored row.
    scopes: Vec<ScopeState>,
}

impl Books {
    fn build(&self, list: &Membership, changes: &[Change]) -> CredResult<Commit> {
        build_commit(
            &CommitInput {
                list,
                signer: "mgr-1",
                index: &self.index,
                directory: self.directory.as_ref(),
                scopes: &self.scopes,
            },
            changes,
        )
    }

    /// Commits `changes`: every pin, manifest and row passes a reader's
    /// checks before it is kept.
    fn commit(&mut self, list: &Membership, keys: &SoftwareKeys, changes: &[Change]) -> Commit {
        let commit = self.build(list, changes).unwrap();
        let sign = |request: &CredStatementRequest| Signed {
            statement: request.bytes().to_vec(),
            signature: sign_cred_statement(keys, &KeyId::new("mgr-1"), request).unwrap(),
        };
        let directory = check_directory(list, Floor::START, &sign(&commit.directory))
            .1
            .unwrap();
        let mut scopes: Vec<(Scope, CredKey, Vec<StoredRow>)> = self
            .scopes
            .iter()
            .map(|state| (state.scope.clone(), state.key.clone(), state.rows.clone()))
            .collect();
        for change in changes {
            match change {
                Change::AddScope { scope, key } => {
                    scopes.push((scope.clone(), key.clone(), vec![]))
                }
                Change::DeleteScope { scope } => scopes.retain(|(held, ..)| held != scope),
                Change::NewKey { scope, key } => {
                    let state = scopes.iter_mut().find(|(held, ..)| held == scope).unwrap();
                    state.1 = key.clone();
                }
                Change::NewIndexKey { key } => {
                    self.index = key.clone();
                    scopes.iter_mut().for_each(|state| state.2.clear());
                }
                _ => {}
            }
        }
        let name_of = |row: &StoredRow| Row::parse(&row.row.statement).unwrap().name_hmac;
        let hmacs = IndexKeys::derive(self.index.key());
        self.scopes = scopes
            .into_iter()
            .map(|(scope, key, mut rows)| {
                let scope_hmac = hmacs.scope_hmac(&scope);
                for row in commit.rows.iter().filter(|row| row.scope == scope) {
                    rows.retain(|held| name_of(held) != row.name_hmac);
                    rows.push(StoredRow {
                        row: sign(&row.request),
                        value_c1: row.value_c1.clone(),
                        name_c1: row.name_c1.clone(),
                    });
                }
                let deleted = |row: &StoredRow| {
                    commit.deleted_rows.contains(&DeletedRow {
                        scope_hmac,
                        name_hmac: name_of(row),
                    })
                };
                rows.retain(|row| !deleted(row));
                let written = commit.manifests.iter().find(|request| {
                    matches!(request.statement(), Statement::Manifest(m) if m.scope_hmac == scope_hmac)
                });
                let manifest = match written {
                    None => self.scopes.iter().find(|s| s.scope == scope).unwrap().manifest.clone(),
                    Some(request) => {
                        match check_manifest(list, &directory, &scope_hmac, &sign(request)).unwrap() {
                            ManifestPin::Pinned(manifest) => manifest,
                            ManifestPin::AbovePin(_) => panic!("a manifest above its pin"),
                        }
                    }
                };
                assert_eq!(rows.len(), manifest.entries.len());
                for row in &rows {
                    check_row(list, &manifest, &name_of(row), &row.row, &row.value_c1, &row.name_c1).unwrap();
                }
                ScopeState { scope, key, manifest, rows }
            })
            .collect();
        assert_eq!(directory.entries.len(), self.scopes.len());
        self.directory = Some(directory);
        commit
    }

    fn counter(&self) -> u64 {
        self.directory.as_ref().unwrap().counter
    }

    /// Every row opened: its scope, its reference, its version and content.
    fn contents(&self, account: &str) -> Vec<(Scope, String, u64, Content)> {
        let mut all = Vec::new();
        for state in &self.scopes {
            for row in &state.rows {
                let statement = Row::parse(&row.row.statement).unwrap();
                let binding = TextBinding {
                    account: account.into(),
                    scope_hmac: statement.scope_hmac,
                    kid: statement.kid,
                    name_hmac: statement.name_hmac,
                    version: statement.version,
                };
                let key = state.key.key();
                let reference = open_name(key, &binding, &row.name_c1).unwrap();
                let content =
                    open_value(key, &binding, &reference, &state.scope, &row.value_c1).unwrap();
                let name = reference.as_str().to_owned();
                all.push((state.scope.clone(), name, statement.version, content));
            }
        }
        all.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
        all
    }
}

fn cred_key(kid: &str, byte: u8) -> CredKey {
    CredKey::new(kid, &[byte; 32]).unwrap()
}

fn put_value(scope: &Scope, name: &str, value: &str) -> Change {
    Change::Put {
        scope: scope.clone(),
        reference: Reference::parse(name).unwrap(),
        content: Content::value(Secret::copy_of(value)).unwrap(),
    }
}

/// A named value for one session of a host: a row the list doesn't name.
fn put_for_session(scope: &Scope, name: &str, value: &str) -> Change {
    Change::Put {
        scope: scope.clone(),
        reference: Reference::parse(name).unwrap(),
        content: Content::value(Secret::copy_of(value))
            .unwrap()
            .with_sessions(vec!["ses-abcdefghij23".into()])
            .unwrap(),
    }
}

fn names_change(entries: &[(&str, &Scope)]) -> Change {
    let entries = entries
        .iter()
        .map(|(name, scope)| {
            let reference = Reference::parse(name).unwrap();
            ListEntry::new(reference, None, "", vec![(*scope).clone()]).unwrap()
        })
        .collect();
    Change::Names(NamesList::new(entries, vec![]).unwrap())
}

/// Five scopes: `global` (the list and a named value, at its second
/// version), a group's and a repo's with one named value each, the host
/// `dev-1`'s with one for a session, and the removed host `host-old`'s,
/// with no row left.
fn an_account(list: &Membership, keys: &SoftwareKeys) -> Books {
    let group = Scope::group("3f0c9a52-7d1e-4b8a-9c46-2e5d8f71a0b3").unwrap();
    let repo = Scope::repo("github.com/agora-build/dialf").unwrap();
    let (host, old) = (
        Scope::host("dev-1").unwrap(),
        Scope::host("host-old").unwrap(),
    );
    let mut books = Books {
        index: cred_key("1d2e3f40", 0x12),
        directory: None,
        scopes: vec![],
    };
    let add = |scope: &Scope, key: CredKey| Change::AddScope {
        scope: scope.clone(),
        key,
    };
    let global = Scope::Global;
    books.commit(
        list,
        keys,
        &[
            add(&global, cred_key("2a3b4c5d", 0x13)),
            add(&group, cred_key("6f708192", 0x17)),
            names_change(&[("SHARED", &global), ("GROUP_KEY", &group)]),
            put_value(&global, "SHARED", "shared-1"),
            put_value(&group, "GROUP_KEY", "group-1"),
        ],
    );
    books.commit(
        list,
        keys,
        &[
            add(&repo, cred_key("3c4d5e6f", 0x14)),
            names_change(&[
                ("SHARED", &global),
                ("GROUP_KEY", &group),
                ("Repo_Key", &repo),
            ]),
            put_value(&repo, "Repo_Key", "repo-1"),
            put_value(&global, "SHARED", "shared-2"),
        ],
    );
    books.commit(
        list,
        keys,
        &[
            add(&host, cred_key("5e6f7081", 0x16)),
            add(&old, cred_key("60718293", 0x19)),
            put_for_session(&host, "FOR_ONE", "session-1"),
            put_for_session(&old, "OLD", "old-1"),
        ],
    );
    let ended = Change::RemoveSessions {
        scope: old,
        reference: Reference::parse("OLD").unwrap(),
        sessions: vec!["ses-abcdefghij23".into()],
    };
    books.commit(list, keys, &[ended]);
    books
}

#[test]
fn a_new_index_key_renames_the_whole_account() {
    let v = vectors();
    let list = device_list();
    let keys = signer_keys(&v);
    let account = list.account_id();
    let before = an_account(&list, &keys);
    let held = before.contents(account);
    assert_eq!((before.scopes.len(), held.len()), (5, 5));
    let old_index = IndexKeys::derive(before.index.key());

    let new_index = cred_key("0a1b2c3d", 0x2a);
    let rotation = Change::NewIndexKey {
        key: new_index.clone(),
    };
    let mut after = before.clone();
    let commit = after.commit(&list, &keys, std::slice::from_ref(&rotation));
    assert_eq!(commit.confirmation, Confirmation::Fresh);
    // The same credentials at the same versions, under other names.
    assert_eq!(after.contents(account), held);
    let directory = after.directory.as_ref().unwrap();
    assert_eq!(directory.index_kid, "0a1b2c3d");
    assert_eq!(directory.counter, before.counter() + 1);
    let index = IndexKeys::derive(new_index.key());
    let mut dropped = Vec::new();
    for state in &after.scopes {
        let (was, is) = (
            old_index.scope_hmac(&state.scope),
            index.scope_hmac(&state.scope),
        );
        assert_eq!(directory.pin(&was), None);
        // A scope_hmac that never appeared before: its manifest starts at
        // the directory's counter, at the scope's own kid.
        let pin = directory.pin(&is).unwrap();
        assert_eq!(pin.manifest_counter, directory.counter);
        assert_eq!(pin.kid, state.key.kid());
        for entry in &state.manifest.entries {
            let same = before
                .scopes
                .iter()
                .any(|old| old.manifest.entry(&entry.name_hmac).is_some());
            assert!(!same, "a name_hmac under the old index key");
        }
        dropped.push(was);
    }
    // Every scope and row of the old directory goes, and no row is deleted
    // by itself.
    dropped.sort_by_key(|hmac| hmac.0);
    assert_eq!(commit.deleted_scopes, dropped);
    assert_eq!(commit.deleted_rows, vec![]);
    assert_eq!((commit.rows.len(), commit.manifests.len()), (5, 5));
    // Every key again: the index key, then each scope's at its kid under
    // its new scope_hmac.
    assert_eq!(commit.grants[0], KeyToGrant::index(directory));
    let mut granted: Vec<KeyToGrant> = after
        .scopes
        .iter()
        .map(|state| KeyToGrant::scope(directory, &new_index, &state.scope).unwrap())
        .collect();
    granted.sort_by_key(|grant| grant.scope_hmac.unwrap().0);
    assert_eq!(commit.grants[1..], granted);

    // With the changes of a removal: the removed host's scope deleted, and
    // the scope it held under a new key, sealed once.
    let mut removed = before.clone();
    let new_global = cred_key("71829304", 0x2b);
    let commit = removed.commit(
        &list,
        &keys,
        &[
            Change::DeleteScope {
                scope: Scope::host("host-old").unwrap(),
            },
            Change::NewKey {
                scope: Scope::Global,
                key: new_global.clone(),
            },
            rotation,
        ],
    );
    assert_eq!(removed.contents(account), held);
    assert_eq!((commit.rows.len(), commit.manifests.len()), (5, 4));
    assert_eq!(commit.deleted_scopes, dropped);
    assert_eq!(commit.grants.len(), 5);
    for row in commit.rows.iter().filter(|row| row.scope == Scope::Global) {
        assert!(row.value_c1.starts_with("c1.71829304."), "{}", row.value_c1);
    }

    // The next commit builds on it as on any other.
    let repo = Scope::repo("github.com/agora-build/dialf").unwrap();
    let commit = removed.commit(&list, &keys, &[put_value(&repo, "Repo_Key", "repo-2")]);
    assert_eq!((commit.rows.len(), commit.manifests.len()), (1, 1));
    assert_eq!(removed.counter(), before.counter() + 2);
    let state = removed
        .scopes
        .iter()
        .find(|state| state.scope == repo)
        .unwrap();
    assert_eq!(state.manifest.counter, before.counter() + 2);
    assert!(
        removed
            .contents(account)
            .iter()
            .any(|(_, name, version, _)| name == "Repo_Key" && *version == 2)
    );
}

/// `row` of `state` with the display name of `name`, signed again by
/// `mgr-1`: its manifest's entry names the value's hash only, so a reader
/// takes the row.
fn renamed_row(
    list: &Membership,
    keys: &SoftwareKeys,
    state: &ScopeState,
    row: &StoredRow,
    name: &str,
) -> StoredRow {
    let statement = Row::parse(&row.row.statement).unwrap();
    let binding = TextBinding {
        account: statement.account.clone(),
        scope_hmac: statement.scope_hmac,
        kid: statement.kid.clone(),
        name_hmac: statement.name_hmac,
        version: statement.version,
    };
    let reference = Reference::parse(name).unwrap();
    let name_c1 = seal_name(state.key.key(), &binding, &reference).unwrap();
    let statement = Row::new(Row {
        name_ct_hash: ct_hash(&name_c1),
        ..statement
    })
    .unwrap()
    .encode();
    let request = cred_statement_request(list, StatementKind::Row, &statement, "mgr-1").unwrap();
    let signature = sign_cred_statement(keys, &KeyId::new("mgr-1"), &request).unwrap();
    StoredRow {
        row: Signed {
            statement,
            signature,
        },
        value_c1: row.value_c1.clone(),
        name_c1,
    }
}

/// Every adjacent pair of a new index key's refusals, and the refusals
/// before and after them: a commit with both faults is refused for the
/// first.
#[test]
fn a_new_index_keys_refusals_are_in_their_order() {
    let v = vectors();
    let list = device_list();
    let keys = signer_keys(&v);
    let account = an_account(&list, &keys);
    let empty = Books {
        index: account.index.clone(),
        directory: None,
        scopes: vec![],
    };
    let index_hmacs = IndexKeys::derive(account.index.key());
    let rotate = |kid: &str| Change::NewIndexKey {
        key: cred_key(kid, 0x2a),
    };
    let beside = put_value(&Scope::Global, "SHARED", "shared-3");
    let edited = |edit: &dyn Fn(&mut Books)| {
        let mut books = account.clone();
        edit(&mut books);
        books
    };
    let position = |scope: &Scope| {
        account
            .scopes
            .iter()
            .position(|s| s.scope == *scope)
            .unwrap()
    };
    let (global, host) = (
        position(&Scope::Global),
        position(&Scope::host("dev-1").unwrap()),
    );
    let repo = Scope::repo("github.com/agora-build/dialf").unwrap();

    let state_twice = ("malformed", "a scope's state is given once".to_owned());
    let another_change = (
        "malformed",
        "beside a new index key a commit only deletes scopes and gives scopes new keys".to_owned(),
    );
    let no_directory = (
        "mismatch",
        "a new index key replaces a directory's: the account has no directory".to_owned(),
    );
    let used_kid = (
        "mismatch",
        "the new index key's kid was used before".to_owned(),
    );
    let no_scope = (
        "mismatch",
        format!(
            "a new index key renames every scope: the commit lacks {}",
            index_hmacs.scope_hmac(&repo).to_hex()
        ),
    );
    let lost = Row::parse(&account.scopes[host].rows[0].row.statement).unwrap();
    let no_row = (
        "mismatch",
        format!(
            "a new index key renames every row: the commit lacks {} of the scope {}",
            lost.name_hmac.to_hex(),
            lost.scope_hmac.to_hex()
        ),
    );
    let used_scope_kid = (
        "malformed",
        "a scope key's kid is used once in the account".to_owned(),
    );
    let without_repo = |books: &mut Books| books.scopes.retain(|state| state.scope != repo);
    let without_row = |books: &mut Books| books.scopes[host].rows.clear();
    let new_key_at_a_used_kid = Change::NewKey {
        scope: Scope::Global,
        key: cred_key("3c4d5e6f", 0x2c),
    };
    for (what, books, changes, refusal) in [
        // The state, then what may stand beside a new index key.
        (
            "a state twice, a row put beside",
            edited(&|books| books.scopes.push(books.scopes[global].clone())),
            vec![rotate("0a1b2c3d"), beside.clone()],
            &state_twice,
        ),
        (
            "a row put beside",
            account.clone(),
            vec![rotate("0a1b2c3d"), beside.clone()],
            &another_change,
        ),
        (
            "a scope added beside, no directory",
            empty.clone(),
            vec![
                rotate("0a1b2c3d"),
                Change::AddScope {
                    scope: Scope::Global,
                    key: cred_key("2a3b4c5d", 0x13),
                },
            ],
            &another_change,
        ),
        (
            "two new index keys, one at a used kid",
            account.clone(),
            vec![rotate("0a1b2c3d"), rotate("1d2e3f40")],
            &another_change,
        ),
        // Then the directory, then the kid.
        (
            "no directory, the first index key's own kid",
            empty,
            vec![rotate("1d2e3f40")],
            &no_directory,
        ),
        (
            "the directory's index_kid, a scope missing",
            edited(&without_repo),
            vec![rotate("1d2e3f40")],
            &used_kid,
        ),
        (
            "a scope key's kid, a scope missing",
            edited(&without_repo),
            vec![rotate("3c4d5e6f")],
            &used_kid,
        ),
        // Then every scope, then every row.
        (
            "a scope missing, and another's row",
            edited(&|books| {
                without_row(books);
                without_repo(books);
            }),
            vec![rotate("0a1b2c3d")],
            &no_scope,
        ),
        (
            "a scope missing that the commit deletes",
            edited(&without_repo),
            vec![
                rotate("0a1b2c3d"),
                Change::DeleteScope {
                    scope: repo.clone(),
                },
            ],
            &no_scope,
        ),
        (
            "a row missing, a scope's new key at a used kid",
            edited(&without_row),
            vec![rotate("0a1b2c3d"), new_key_at_a_used_kid.clone()],
            &no_row,
        ),
        // Then the other changes' own rules.
        (
            "a scope's new key at a used kid",
            account.clone(),
            vec![rotate("0a1b2c3d"), new_key_at_a_used_kid],
            &used_scope_kid,
        ),
    ] {
        let refused = books.build(&list, &changes).expect_err(what);
        assert_eq!(
            (refused.code(), &refused.reason),
            (refusal.0, &refusal.1),
            "{what}"
        );
    }

    // Then the directory's counter, then each row's name: a row whose
    // display name is another's can't be renamed by it.
    let misnamed = edited(&|books| {
        let state = &books.scopes[host];
        books.scopes[host].rows = vec![renamed_row(&list, &keys, state, &state.rows[0], "OTHER")];
    });
    let mut at_the_cap = misnamed.clone();
    let last = Directory {
        counter: COUNTER_MAX,
        ..misnamed.directory.as_ref().unwrap().directory().clone()
    }
    .encode();
    let request = cred_statement_request(&list, StatementKind::Directory, &last, "mgr-1").unwrap();
    let signature = sign_cred_statement(&keys, &KeyId::new("mgr-1"), &request).unwrap();
    let last = Signed {
        statement: last,
        signature,
    };
    at_the_cap.directory = Some(check_directory(&list, Floor::START, &last).1.unwrap());
    for (books, refusal) in [
        (at_the_cap, ("counter_refused", "counter is above 2^62")),
        (
            misnamed,
            ("mismatch", "a row's display name isn't its name"),
        ),
    ] {
        let refused = books.build(&list, &[rotate("0a1b2c3d")]).unwrap_err();
        assert_eq!((refused.code(), refused.reason.as_str()), refusal);
    }
}

// ---------------------------------------------------- a commit's size

/// The committed list with `actions` added, each signed one ms after the
/// last.
fn list_with(v: &Value, actions: Vec<Action>) -> Membership {
    let keys = list_keys(v);
    let mut list = device_list();
    for (i, action) in actions.iter().enumerate() {
        let draft = list.draft("mgr-1", T0 + 200 + i as u64, action);
        let entry = sign_entry(&keys, &KeyId::new("mgr-1"), draft).unwrap();
        let eval = list.evaluate_objects(&[entry.object().clone()], &list_now());
        assert_eq!(eval.stop, None, "{action:?}");
        list = eval.next;
    }
    list
}

fn add_host(v: &Value, host_id: &str) -> Action {
    let host_key = list_keys(v).public_key(&KeyId::new("host-old/host"));
    let host = HostRecord {
        host_id: host_id.into(),
        host_trust_gen: 1,
        host_key: host_key.unwrap(),
        machine: None,
    };
    Action::AddHost { host }
}

/// A commit's size is the length of every text its request carries, with
/// each key's grant sealed, signed and written to every host it goes to:
/// the constants of a grant (its statement for that host, a signature, the
/// two sealed parts) are what one sealed here has.
#[test]
fn a_commits_size_is_the_text_its_request_carries() {
    let v = vectors();
    let keys = signer_keys(&v);
    // A second host, whose id is longer, and a group on the first.
    let group = Group {
        id: "3f0c9a52-7d1e-4b8a-9c46-2e5d8f71a0b3".into(),
        name: "DialF".into(),
        address: "dialf".into(),
        hosts: vec!["dev-1".into()],
        messaging: false,
        repos_hash: None,
    };
    let list = list_with(
        &v,
        vec![
            add_host(&v, "a-second-host-with-a-longer-id"),
            group_set(group, T0 + 201).unwrap(),
        ],
    );
    let account = an_account(&list, &keys);
    let commit = account
        .build(
            &list,
            &[
                Change::DeleteScope {
                    scope: Scope::host("host-old").unwrap(),
                },
                Change::NewIndexKey {
                    key: cred_key("0a1b2c3d", 0x2a),
                },
            ],
        )
        .unwrap();
    let text = |bytes: &[u8]| STANDARD.encode(bytes);
    let signed = |request: &CredStatementRequest| {
        let signature = sign_cred_statement(&keys, &KeyId::new("mgr-1"), request).unwrap();
        text(request.bytes()) + &text(&signature)
    };
    let mut body: Vec<String> = commit.requests().map(signed).collect();
    for row in &commit.rows {
        body.push(row.value_c1.clone());
        body.push(row.name_c1.clone());
    }
    let group = Scope::group("3f0c9a52-7d1e-4b8a-9c46-2e5d8f71a0b3").unwrap();
    let repo = Scope::repo("github.com/agora-build/dialf").unwrap();
    let mut grants = Vec::new();
    for host in list.hosts() {
        let device = Device {
            device_id: host.host_id.clone(),
            device_pub: device(&v).device_pub,
        };
        for grant in &commit.grants {
            // A group's key goes to its hosts, a host's own to that host.
            let first = host.host_id == "dev-1";
            let own = Some(Scope::host("dev-1").unwrap());
            if !first && (grant.scope == own || grant.scope.as_ref() == Some(&group)) {
                continue;
            }
            let key = CredKey::new(&grant.kid, &[7; 32]).unwrap();
            let (sealed, request) = grant_request(&list, "mgr-1", grant, &key, &device).unwrap();
            let sealed = text(&sealed.encapped_key) + &text(&sealed.ciphertext);
            assert_eq!(sealed.len(), 44 + 64);
            grants.push((grant.scope.clone(), signed(&request) + &sealed));
        }
    }
    // The index key, global's and the repo's to both, the others to one.
    assert_eq!(grants.len(), 3 * 2 + 2);
    assert_eq!(
        grants
            .iter()
            .filter(|(scope, _)| scope.as_ref() == Some(&repo))
            .count(),
        2
    );
    body.extend(grants.into_iter().map(|(_, text)| text));
    assert_eq!(commit.size(), body.iter().map(String::len).sum::<usize>());
    // A host scope whose host isn't current is granted to no one, nor is a
    // group's that the list doesn't hold.
    let first = |scope: Scope| {
        let add = Change::AddScope {
            scope,
            key: cred_key("2a3b4c5d", 0x13),
        };
        first_commit(&list, &account.index, &[add]).unwrap().size()
    };
    let nobody = first(Scope::host("host-old").unwrap());
    assert_eq!(
        first(Scope::group("9b2e4c10-5a6f-4d3e-8c7b-1f0a2b3c4d5e").unwrap()),
        nobody
    );
    assert!(first(Scope::host("dev-1").unwrap()) > nobody);
}

/// The vectors' bound: a commit of rows with the largest value, at the
/// bound and 4 characters over it.
#[test]
fn a_commit_at_its_size_is_taken_and_one_over_it_refused() {
    let v = vectors();
    let list = device_list();
    let index = commit_index(&v);
    let size = &v["commits"]["size"];
    assert_eq!(u(&size["max"]), MAX_COMMIT_SIZE as u64);
    let scope = scope_from(&size["scope"]);
    let (rows, largest) = (u(&size["rows"]), u(&size["largest"]) as usize);
    let put = |i: u64, value: &str| {
        let content = Content::value(Secret::copy_of(value))
            .and_then(|content| content.with_sessions(vec![s(&size["session"]).into()]));
        content.map(|content| Change::Put {
            scope: scope.clone(),
            reference: Reference::parse(&format!("LARGE_{i:03}")).unwrap(),
            content,
        })
    };
    let cases = size["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 2);
    for case in cases {
        let mut changes = vec![Change::AddScope {
            scope: scope.clone(),
            key: CredKey::new(s(&size["kid"]), &unhex32(s(&size["key"]))).unwrap(),
        }];
        changes.extend((1..rows).map(|i| put(i - 1, &"x".repeat(largest)).unwrap()));
        let last = "x".repeat(u(&case["last"]) as usize);
        changes.push(put(rows - 1, &last).unwrap());
        match first_commit(&list, &index, &changes) {
            Ok(commit) => assert_eq!(commit.size() as u64, u(&case["size"])),
            Err(refusal) => {
                assert_eq!(refusal.code(), s(&case["class"]));
                assert_eq!(refusal.reason, s(&case["reason"]));
            }
        }
    }
    // The largest value is the largest a row takes.
    let one_more = put(0, &"x".repeat(largest + 1)).unwrap();
    let add = Change::AddScope {
        scope: scope.clone(),
        key: cred_key("5e6f7081", 0x16),
    };
    let refusal = first_commit(&list, &index, &[add, one_more]).unwrap_err();
    assert_eq!(refusal.reason, "a sealed value is at most 65,536 bytes");
}

/// The size is the last refusal: a commit over it that breaks another rule
/// is refused for that rule. Here the grants make it: every repo's key may
/// go to every one of 64 hosts. A new index key is refused so when the
/// account grew past it in two commits. (The vectors' `size` has the bound
/// itself, made of rows.)
#[test]
fn a_commit_over_its_size_is_refused_last() {
    let v = vectors();
    let keys = signer_keys(&v);
    let hosts = (1..64).map(|n| add_host(&v, &format!("{n:0>128}")));
    let list = list_with(&v, hosts.collect());
    let repos = |numbers: std::ops::Range<usize>| -> Vec<Change> {
        numbers
            .map(|n| Change::AddScope {
                scope: Scope::repo(&format!("example.com/repo/{n}")).unwrap(),
                key: cred_key(&format!("{n:08x}"), 0x16),
            })
            .collect()
    };
    let mut account = Books {
        index: commit_index(&v),
        directory: None,
        scopes: vec![],
    };
    let refused = |account: &Books, changes: &[Change]| {
        let refusal = account.build(&list, changes).unwrap_err();
        (refusal.code(), refusal.reason)
    };
    let malformed = |reason: &str| ("malformed", reason.to_owned());
    let too_large = |(code, reason): (&str, String)| {
        assert_eq!(code, "too_large");
        let size = reason
            .strip_prefix("a commit puts at most 15 MiB into its request, not ")
            .and_then(|rest| rest.strip_suffix(" bytes"))
            .unwrap_or_else(|| panic!("{reason}"));
        assert!(size.parse::<usize>().unwrap() > MAX_COMMIT_SIZE);
    };
    too_large(refused(&account, &repos(0..1024)));
    assert_eq!(
        refused(&account, &repos(0..1025)),
        malformed("more than 1,024 entries")
    );

    let mut changes = repos(0..200);
    changes.push(Change::AddScope {
        scope: Scope::host("dev-1").unwrap(),
        key: cred_key("5e6f7081", 0x16),
    });
    changes.push(put_for_session(
        &Scope::host("dev-1").unwrap(),
        "FOR_ONE",
        "session-1",
    ));
    account.commit(&list, &keys, &changes);
    account.commit(&list, &keys, &repos(200..400));
    let rotation = [Change::NewIndexKey {
        key: cred_key("0a1b2c3d", 0x2a),
    }];
    too_large(refused(&account, &rotation));
    let host = account
        .scopes
        .iter_mut()
        .find(|state| !state.rows.is_empty());
    let host = host.unwrap();
    host.rows[0] = renamed_row(&list, &keys, host, &host.rows[0], "OTHER");
    assert_eq!(
        refused(&account, &rotation),
        ("mismatch", "a row's display name isn't its name".to_owned())
    );
}

// ------------------------------------------------ who holds which key

fn view_from(json: &Value) -> CredResult<ListView> {
    let groups: Vec<LiveGroup> = json["groups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| LiveGroup {
            group_id: s(&p["group_id"]).into(),
            hosts: strings(&p["hosts"]),
            repos: strings(&p["repos"]),
        })
        .collect();
    ListView::new(&strings(&json["hosts"]), &groups)
}

fn scopes_from(json: &Value) -> Vec<Scope> {
    json.as_array().unwrap().iter().map(scope_from).collect()
}

#[test]
fn a_list_says_who_holds_which_key_and_what_a_change_calls_for() {
    let v = vectors();
    let holders = &v["holders"];
    let invalid = holders["invalid"].as_array().unwrap();
    assert_eq!(invalid.len(), 10);
    for case in invalid {
        let refusal = view_from(case).unwrap_err();
        assert_eq!(refusal.class, RefusalClass::Malformed, "{case}");
        assert_eq!(refusal.reason, s(&case["reason"]), "{case}");
    }
    let called = holders["called_for"].as_array().unwrap();
    assert_eq!(called.len(), 4);
    for case in called {
        let view = view_from(&case["view"]).unwrap();
        let got = keys_called_for(&view, &scopes_from(&case["scopes"]));
        let expect: Vec<HostKeys> = case["expect"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| HostKeys {
                host_id: s(&e["host_id"]).into(),
                scopes: scopes_from(&e["scopes"]),
            })
            .collect();
        assert_eq!(got, expect, "{case}");
    }
    let changes = holders["changes"].as_array().unwrap();
    assert_eq!(changes.len(), 6);
    for case in changes {
        let got = change_calls_for(
            &view_from(&case["before"]).unwrap(),
            &view_from(&case["after"]).unwrap(),
            &scopes_from(&case["scopes"]),
        );
        let expect = KeyChanges {
            index_key: case["expect"]["index_key"].as_bool().unwrap(),
            new_keys: scopes_from(&case["expect"]["new_keys"]),
            deleted: scopes_from(&case["expect"]["deleted"]),
        };
        assert_eq!(got, expect, "{}", case["name"]);
    }
}
