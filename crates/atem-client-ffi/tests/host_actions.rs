//! The device-list actions of projects and of a host's encryption key
//! through the bindings (`project_set`, `project_remove`, `host_enc_key`):
//! the builders return action JSON the verifier takes (`draft_entry`,
//! `check_change`), the log's queries read the derived state the shared
//! vectors' `expect` writes down (the live projects, the pairs of hosts
//! that may message each other, a host's machine proof), a list held at an
//! unknown action says so, an address is made from a name, and the signing
//! purposes name what a manager is asked to confirm.
//!
//! The vectors are `designs/protocol/fixtures/r9-vectors-membership-log.json`
//! (`others`: `P*`, `F*`, `H*`, `SV*`, `U*`, `EK*`): each has the `chain`
//! of labels it follows on log L and `expect` (valid), `hold` (held at an
//! unknown action) or `valid: false` and `reason`; and its `addresses`.
#![cfg(feature = "uniffi")]

#[path = "../../atem-client/tests/support/mod.rs"]
#[allow(unused_imports)]
mod support;

use std::sync::{Arc, Mutex};

use atem_client::KeyProvider as _;
use atem_client::provider::KeyId;
use atem_client_ffi::AtemError;
use atem_client_ffi::host_actions::{
    host_enc_key_action, project_address_from_name, project_remove_action, project_set_action,
    verify_host_enc_sig,
};
use atem_client_ffi::log::MembershipLog;
use atem_client_ffi::provider::{AppKeyProvider, ProviderError};
use atem_client_ffi::publish::EntryPublisher;
use atem_client_ffi::service::service_set_roles_action;
use atem_client_ffi::types::{
    CarriageStop, ChangeAdvisoryInfo, ChangeRefusalInfo, HostClock, KeyAlg, MembershipEffect,
    ProjectInfo, PublicKeyData, PublishOutcome, ServiceScopeInfo, SignRequest, SigningPurpose,
    UnknownActionInfo,
};
use serde_json::Value;
use support::*;

const WALL: u64 = 1_793_264_001_000;
const L: [&str; 6] = ["E1", "E2", "E3", "E4", "E5", "E6"];
/// The actions this file's builders write.
const BUILT: [&str; 3] = ["project_set", "project_remove", "host_enc_key"];
/// The projects the `P*` vectors use.
const PROJECTS: [&str; 3] = [
    "3f0c9a52-7d1e-4b8a-9c46-2e5d8f71a0b3",
    "8b1d4c7e-2a6f-4e39-b05d-71c8e3f9a4d2",
    "c5e2a1f8-93b4-4d07-8a6e-0f4b7d2c9e15",
];

fn now() -> HostClock {
    HostClock {
        wall_ms: WALL,
        mono_ms: 1_000,
        boot_id: "boot-1".into(),
    }
}

/// The entry's wire JSON as the vector holds it (one the signed-object
/// parse refuses, a set out of order, included).
fn wire(v: &Vectors, label: &str) -> String {
    v.wire(label).to_string()
}

fn wires(v: &Vectors, labels: &[&str]) -> Vec<String> {
    labels.iter().map(|l| wire(v, l)).collect()
}

/// Log L, then the labels of a vector's `chain`.
fn log_after(v: &Vectors, chain: &[&str]) -> Arc<MembershipLog> {
    let log = MembershipLog::verify(ACCOUNT.into(), genesis_hash().to_hex(), wires(v, &L), now())
        .unwrap();
    // A carriage holds at most 64 entries.
    for part in chain.chunks(32) {
        let result = log.extend(wires(v, part), now()).unwrap();
        assert_eq!(result.stop, None, "{chain:?}");
    }
    log
}

/// `signed_at` of the entry at `seq` of log L and then `chain`.
fn signed_at_of(v: &Vectors, chain: &[&str], seq: u64) -> u64 {
    L.iter()
        .chain(chain.iter())
        .map(|label| &v.wire(label)["body"])
        .find(|body| body["seq"] == seq)
        .and_then(|body| body["signed_at"].as_u64())
        .unwrap()
}

fn chain_of(vector: &Value) -> Vec<String> {
    vector["chain"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l.as_str().unwrap().to_owned())
        .collect()
}

fn strs(value: &Value) -> Vec<String> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_owned())
        .collect()
}

fn x25519(b64u: &str) -> PublicKeyData {
    PublicKeyData {
        alg: KeyAlg::X25519,
        raw: atem_client::encoding::b64u_decode(b64u).unwrap(),
    }
}

/// A key object of a body, with the alg it names.
fn key_of(key: &Value) -> PublicKeyData {
    PublicKeyData {
        alg: match key["alg"].as_str().unwrap() {
            "x25519" => KeyAlg::X25519,
            "ed25519" => KeyAlg::Ed25519,
            "p256" => KeyAlg::P256,
            other => panic!("{other}"),
        },
        raw: atem_client::encoding::b64u_decode(key["pub"].as_str().unwrap()).unwrap(),
    }
}

/// The project a `project_set` body carries, when every field has the
/// type the builder takes (`None` for a body no caller of the builder can
/// express: a field missing or of another type).
fn project_info_of(project: &Value) -> Option<ProjectInfo> {
    let o = project.as_object()?;
    let repos_hash = match o.get("repos_hash") {
        Some(hash) => Some(hash.as_str()?.to_owned()),
        None => None,
    };
    Some(ProjectInfo {
        id: o.get("id")?.as_str()?.to_owned(),
        name: o.get("name")?.as_str()?.to_owned(),
        address: o.get("address")?.as_str()?.to_owned(),
        hosts: o
            .get("hosts")?
            .as_array()?
            .iter()
            .map(|h| h.as_str().map(str::to_owned))
            .collect::<Option<_>>()?,
        messaging: o.get("messaging")?.as_bool()?,
        repos_hash,
    })
}

/// A body no builder writes: another signer's entry (a builder's action is
/// drafted for the signer that asks), or a shape outside the builders'
/// inputs (`retire_previous: false`, a field of another type or missing, a
/// field the action doesn't have, a set out of order).
fn unbuildable(vector: &Value) -> bool {
    let body = &vector["entry"]["body"];
    body["signer"] != "dev-mac"
        || body.get("retire_previous") == Some(&Value::Bool(false))
        || (body["action"] == "project_set" && project_info_of(&body["project"]).is_none())
        || (body["action"] == "project_remove" && !body["project_id"].is_string())
        || matches!(
            vector.get("reason").and_then(Value::as_str),
            Some("unknown_field" | "array_not_canonical")
        )
}

/// The chained vectors (each has a `chain`): valid ones with `expect`,
/// held ones with `hold`, refused ones with `valid: false` and `reason`.
/// Some are `add_host` / `remove_host` entries that set up (or end) a
/// host's membership.
fn chained_vectors(v: &Vectors) -> Vec<&Value> {
    v.file["others"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|vector| vector.get("chain").is_some())
        .collect()
}

fn is_built(vector: &Value) -> bool {
    BUILT.contains(
        &vector["entry"]["body"]["action"]
            .as_str()
            .unwrap_or_default(),
    )
}

/// The builder's action JSON for a vector's body (one `unbuildable`
/// doesn't refuse).
fn built(body: &Value) -> Result<String, AtemError> {
    let at = body["signed_at"].as_u64().unwrap();
    match body["action"].as_str().unwrap() {
        "project_set" => project_set_action(project_info_of(&body["project"]).unwrap(), at),
        "project_remove" => project_remove_action(body["project_id"].as_str().unwrap().into(), at),
        "host_enc_key" => host_enc_key_action(
            body["host_id"].as_str().unwrap().into(),
            body["host_trust_gen"].as_u64().unwrap(),
            key_of(&body["enc_key"]),
            body["enc_sig"].as_str().unwrap().into(),
            body.get("retire_previous") == Some(&Value::Bool(true)),
            at,
        ),
        other => panic!("{other}"),
    }
}

fn detail(e: &AtemError) -> String {
    match e {
        AtemError::Membership { detail, .. } => detail.clone(),
        other => other.code(),
    }
}

/// Every vector's body, rebuilt by the builder, is what `draft_entry` makes
/// on the vector's chain (`jcs`, byte for byte); `check_change` agrees with
/// the verifier on a new project beside 64 live ones and on a reused host
/// key, and `change_advisories` reports `previous_key_window` for a host
/// key rotation on a list whose previous key isn't retired; a shape the
/// verifier refuses on its own is refused by the builder with its detail.
#[test]
fn every_builder_goes_through_draft_entry_and_check_change() {
    let v = Vectors::load();
    let mut built_ok = 0;
    let mut refused_by_builder = 0;
    let mut full = 0;
    let mut advised = 0;
    let mut unbuilt = Vec::new();
    for vector in chained_vectors(&v).into_iter().filter(|x| is_built(x)) {
        let label = vector["label"].as_str().unwrap();
        let body = &vector["entry"]["body"];
        let chain = chain_of(vector);
        let chain: Vec<&str> = chain.iter().map(String::as_str).collect();
        let reason = vector.get("reason").and_then(Value::as_str);
        if unbuildable(vector) {
            unbuilt.push(label);
            continue;
        }
        let action = match built(body) {
            Ok(action) => action,
            Err(e) => {
                // A shape the verifier refuses by itself: the builder says so.
                assert_eq!(Some(detail(&e).as_str()), reason, "{label}: {e:?}");
                assert!(
                    ["bad_project", "malformed", "wrong_alg"].contains(&detail(&e).as_str()),
                    "{label}"
                );
                refused_by_builder += 1;
                continue;
            }
        };
        built_ok += 1;
        let log = log_after(&v, &chain);
        let signed_at = body["signed_at"].as_u64().unwrap();
        assert_eq!(
            log.draft_entry("dev-mac".into(), signed_at, action.clone())
                .unwrap(),
            vector["jcs"].as_str().unwrap(),
            "{label}"
        );
        let advice = log.check_change(action.clone(), signed_at).unwrap();
        // A project that isn't live, beside 64 live ones.
        let new_at_the_limit = body["action"] == "project_set"
            && log.projects().len() == 64
            && log
                .project(body["project"]["id"].as_str().unwrap().into())
                .is_none();
        let want = if new_at_the_limit {
            full += 1;
            Some(ChangeRefusalInfo::ProjectsFull)
        } else if reason == Some("enc_key_reused") {
            Some(ChangeRefusalInfo::EncKeyReused)
        } else {
            None
        };
        assert_eq!(advice, want, "{label}");
        if reason == Some("too_many_projects") {
            assert_eq!(advice, Some(ChangeRefusalInfo::ProjectsFull), "{label}");
        }
        // `change_advisories`: the refusal as check_change gives it, and
        // `previous_key_window` for a host_enc_key of a host whose previous
        // key isn't retired and was replaced within 24 h of this signing,
        // for a change check_change lets through only.
        let review = log.change_advisories(action, signed_at).unwrap();
        assert_eq!(review.refusal, advice, "{label}");
        let host = body["host_id"].as_str().unwrap_or_default();
        let window = match log.host_enc_key(host.into()) {
            Some(keys) if body["action"] == "host_enc_key" && advice.is_none() => keys
                .previous
                .filter(|p| !p.retired)
                .map(|p| {
                    let replaced_signed_at = signed_at_of(&v, &chain, p.replaced_at_seq);
                    (p, replaced_signed_at)
                })
                .filter(|(_, at)| signed_at < at + 86_400_000)
                .map(
                    |(p, replaced_signed_at)| ChangeAdvisoryInfo::PreviousKeyWindow {
                        host_id: host.into(),
                        previous_enc_kid: p.key.enc_kid,
                        replaced_at_seq: p.replaced_at_seq,
                        replaced_signed_at,
                    },
                ),
            _ => None,
        };
        advised += usize::from(window.is_some());
        assert_eq!(
            review.advisories,
            window.into_iter().collect::<Vec<_>>(),
            "{label}"
        );
    }
    assert!(
        advised >= 1,
        "a rotation on a list with a previous key: {advised}"
    );
    // A new project beside 64: the one the verifier refuses for it, the one
    // it refuses for its address first, and the one that follows a removal
    // is let through.
    assert_eq!(full, 2);
    // Every vector of the three actions reproduces through its builder, but
    // those no builder writes and the shapes the builder itself refuses.
    assert_eq!(
        unbuilt,
        [
            "P9_bad_before_signer",
            "P11_signer_before_removed",
            "P8_id_missing",
            "P8_name_number",
            "P8_hosts_missing",
            "P8_messaging_missing",
            "P8_messaging_string",
            "P8_project_string",
            "P8_hosts_unsorted",
            "P8_hosts_duplicate",
            "P8_unknown_field",
            "P9_remove_with_project",
            "P9_set_by_service",
            "P9_set_by_recovery",
            "P9_set_by_phone",
            "EK8_retire_false",
        ]
    );
    assert!(
        built_ok >= 100 && refused_by_builder >= 20,
        "{built_ok} built, {refused_by_builder} refused by the builder"
    );
}

fn alg_name(alg: KeyAlg) -> &'static str {
    match alg {
        KeyAlg::P256 => "p256",
        KeyAlg::Ed25519 => "ed25519",
        KeyAlg::X25519 => "x25519",
    }
}

/// A project as the vectors' `expect` states it.
fn project_json(p: &ProjectInfo) -> Value {
    let mut v = serde_json::json!({
        "name": p.name,
        "address": p.address,
        "hosts": p.hosts,
        "messaging": p.messaging,
    });
    if let Some(hash) = &p.repos_hash {
        v["repos_hash"] = hash.as_str().into();
    }
    v
}

fn ids(projects: &[ProjectInfo]) -> Vec<String> {
    projects.iter().map(|p| p.id.clone()).collect()
}

/// What the vectors' `expect` writes down, read through the queries.
fn state_of(log: &MembershipLog) -> Value {
    let mut hosts = serde_json::Map::new();
    let mut machines = serde_json::Map::new();
    let mut keys = serde_json::Map::new();
    for host in ["host-a", "host-b"] {
        if let Some(h) = log.host(host.into()) {
            hosts.insert(host.into(), h.host_trust_gen.into());
            if let Some(m) = h.machine {
                let mut machine = serde_json::json!({"kind": m.kind});
                if let Some(key) = m.key {
                    machine["key"] = serde_json::json!({
                        "alg": alg_name(key.alg),
                        "pub": atem_client::encoding::b64u(&key.raw),
                    });
                }
                if let Some(value) = m.value {
                    machine["value"] = value.into();
                }
                machines.insert(host.into(), machine);
            }
            assert!(log.host_membership_epoch(host.into()).is_some());
        } else {
            assert_eq!(log.host_membership_epoch(host.into()), None);
        }
        if let Some(k) = log.host_enc_key(host.into()) {
            let key = |k: &atem_client_ffi::types::HostEncKeyInfo| {
                assert_eq!(k.key.alg, KeyAlg::X25519);
                serde_json::json!({
                    "enc_kid": k.enc_kid,
                    "pub": atem_client::encoding::b64u(&k.key.raw),
                    "seq": k.seq,
                    "host_trust_gen": k.host_trust_gen,
                })
            };
            let mut entry = serde_json::Map::new();
            entry.insert("current".into(), key(&k.current));
            if let Some(p) = &k.previous {
                let mut previous = key(&p.key);
                previous["retired"] = p.retired.into();
                previous["replaced_at_seq"] = p.replaced_at_seq.into();
                entry.insert("previous".into(), previous);
            }
            keys.insert(host.into(), Value::Object(entry));
        }
    }
    let projects: serde_json::Map<String, Value> = log
        .projects()
        .iter()
        .map(|p| (p.id.clone(), project_json(p)))
        .collect();
    let removed: Vec<&str> = PROJECTS
        .into_iter()
        .filter(|id| log.project_removed((*id).into()))
        .collect();
    let granted = ids(&log.messaging_projects("host-a".into(), "host-b".into()));
    let messaging: Vec<Value> = if granted.is_empty() {
        Vec::new()
    } else {
        vec![serde_json::json!({"hosts": ["host-a", "host-b"], "projects": granted})]
    };
    let mut state = serde_json::json!({
        "hosts": hosts,
        "projects": projects,
        "removed_projects": removed,
        "messaging": messaging,
        "host_enc_keys": keys,
    });
    if !machines.is_empty() {
        state["machines"] = Value::Object(machines);
    }
    state
}

/// A valid vector applies on its chain and the queries read its `expect`
/// (the live projects, the removed ones, who may message whom, a host's
/// machine proof); a refused one stops with its `reason`; a held one stops
/// the carriage at its unknown action and the log says where it is held.
#[test]
fn the_queries_read_the_vectors_expect_and_refusals_carry_their_reason() {
    let v = Vectors::load();
    let mut valid = 0;
    let mut stated = 0;
    let mut refused = 0;
    let mut held = 0;
    for vector in chained_vectors(&v) {
        let label = vector["label"].as_str().unwrap();
        let chain = chain_of(vector);
        let chain: Vec<&str> = chain.iter().map(String::as_str).collect();
        let log = log_after(&v, &chain);
        let before = log.head();
        let entry = wire(&v, label);
        if let Some(hold) = vector.get("hold") {
            held += 1;
            let unknown = UnknownActionInfo {
                seq: hold["seq"].as_u64().unwrap(),
                action: hold["action"].as_str().unwrap().into(),
            };
            let stop = Some(CarriageStop::UnknownAction {
                index: 0,
                seq: unknown.seq,
                action: unknown.action.clone(),
            });
            // A look changes nothing; an extend remembers where it stopped.
            let looked = log.evaluate(vec![entry.clone()], now()).unwrap();
            assert_eq!((looked.stop, looked.appended), (stop.clone(), 0), "{label}");
            assert_eq!(log.unknown_action(), None, "{label}");
            let result = log.extend(vec![entry.clone()], now()).unwrap();
            assert_eq!((result.stop, result.appended), (stop, 0), "{label}");
            assert_eq!(log.head(), before, "{label}: nothing committed");
            assert_eq!(log.frozen(), None, "{label}: nothing frozen");
            assert_eq!(log.unknown_action(), Some(unknown.clone()), "{label}");
            assert_eq!(log.snapshot().unknown_action(), Some(unknown.clone()));
            // The whole chain read at once: the entries before it, and the hold.
            let mut all = wires(&v, &L);
            all.extend(wires(&v, &chain));
            all.push(entry);
            let read =
                MembershipLog::verify(ACCOUNT.into(), genesis_hash().to_hex(), all, now()).unwrap();
            assert_eq!(read.head(), before, "{label}");
            assert_eq!(read.unknown_action(), Some(unknown), "{label}");
            continue;
        }
        if vector.get("valid") == Some(&Value::Bool(false)) {
            refused += 1;
            let reason = vector["reason"].as_str().unwrap();
            match log.evaluate(vec![entry], now()) {
                // The signed-object parse refuses it before the log sees
                // it: `evaluate` fails with that code, nothing is carried.
                Err(e) => {
                    assert_eq!(e.code(), reason, "{label}");
                    assert!(
                        ["array_not_canonical", "too_large"].contains(&reason),
                        "{label}"
                    );
                }
                Ok(result) => {
                    assert_eq!(
                        result.stop,
                        Some(CarriageStop::Invalid {
                            index: 0,
                            code: reason.into()
                        }),
                        "{label}"
                    );
                    assert_eq!(result.appended, 0, "{label}");
                }
            }
            assert_eq!(log.unknown_action(), None, "{label}: no hold");
            continue;
        }
        valid += 1;
        let result = log.extend(vec![entry], now()).unwrap();
        assert_eq!(result.stop, None, "{label}");
        assert_eq!(result.appended, 1, "{label}");
        assert_eq!(log.unknown_action(), None, "{label}");
        let Some(expect) = vector.get("expect") else {
            continue;
        };
        stated += 1;
        assert_eq!(state_of(&log), *expect, "{label}");
        let granted: Vec<String> = expect["messaging"]
            .as_array()
            .unwrap()
            .first()
            .map(|pair| strs(&pair["projects"]))
            .unwrap_or_default();
        for (a, b) in [("host-a", "host-b"), ("host-b", "host-a")] {
            assert_eq!(
                ids(&log.messaging_projects(a.into(), b.into())),
                granted,
                "{label}: {a} {b}"
            );
            assert_eq!(
                log.may_message(a.into(), b.into()),
                !granted.is_empty(),
                "{label}: {a} {b}"
            );
        }
        // A host and itself are not two hosts.
        assert!(
            !log.may_message("host-a".into(), "host-a".into()),
            "{label}"
        );
        assert!(
            log.messaging_projects("host-a".into(), "host-a".into())
                .is_empty(),
            "{label}"
        );
        let projects = expect["projects"].as_object().unwrap();
        for host in ["host-a", "host-b"] {
            let mut of_host: Vec<String> = projects
                .iter()
                .filter(|(_, p)| strs(&p["hosts"]).iter().any(|h| h == host))
                .map(|(id, _)| id.clone())
                .collect();
            of_host.sort();
            assert_eq!(
                ids(&log.host_projects(host.into())),
                of_host,
                "{label}: {host}"
            );
        }
        for p in log.projects() {
            assert_eq!(log.project(p.id.clone()), Some(p.clone()), "{label}");
            assert_eq!(
                log.project_by_address(p.address.to_ascii_uppercase()),
                Some(p.clone()),
                "{label}: an address is compared ignoring ASCII case"
            );
            assert!(!log.project_removed(p.id.clone()), "{label}");
        }
        for id in strs(&expect["removed_projects"]) {
            assert_eq!(log.project(id), None, "{label}");
        }
    }
    assert_eq!(held, 3);
    assert!(
        valid >= 100 && stated >= 29 && refused >= 87,
        "{valid} valid ({stated} with expect), {refused} refused"
    );
}

/// A carriage commits up to an entry whose action the verifier doesn't know
/// and stops there; the hold is forgotten once the head moves past it, and
/// an unknown action that doesn't hold is refused as before.
#[test]
fn a_list_is_held_at_an_unknown_action_until_its_head_moves() {
    let v = Vectors::load();
    let log = log_after(&v, &[]);
    let result = log
        .extend(wires(&v, &["P7_add_host_b", "P8_set", "U9_hold"]), now())
        .unwrap();
    assert_eq!(result.appended, 2);
    assert_eq!(
        result.stop,
        Some(CarriageStop::UnknownAction {
            index: 2,
            seq: 9,
            action: "project_archive".into()
        })
    );
    assert_eq!(log.head().seq, 8);
    let held = log.unknown_action().unwrap();
    assert_eq!((held.seq, held.action.as_str()), (9, "project_archive"));
    // The entries before it count: the project is live.
    assert_eq!(log.projects().len(), 1);
    // Nothing behind the held entry is read.
    let again = log
        .extend(wires(&v, &["U9_hold", "P9_second"]), now())
        .unwrap();
    assert_eq!(again.appended, 0);
    assert_eq!(log.head().seq, 8);
    // Another entry at that seq this verifier knows moves the head: the
    // hold it remembered names no next entry any more.
    let moved = log.extend(wires(&v, &["P9_second"]), now()).unwrap();
    assert_eq!((moved.appended, moved.stop), (1, None));
    assert_eq!(log.unknown_action(), None);
    // An unknown action that doesn't hold (not one past the head) refuses
    // the chain it is read in, and a carriage whole.
    let mut chain = wires(&v, &L);
    chain.push(wire(&v, "U7_wrong_seq"));
    let e = MembershipLog::verify(ACCOUNT.into(), genesis_hash().to_hex(), chain, now())
        .map(|_| ())
        .unwrap_err();
    assert!(
        matches!(&e, AtemError::Membership { detail, index: Some(6), .. } if detail == "malformed"),
        "{e:?}"
    );
    let log = log_after(&v, &[]);
    let refused = log
        .extend(wires(&v, &["P7_add_host_b", "U7_wrong_seq"]), now())
        .unwrap();
    assert_eq!(
        (refused.appended, refused.stop),
        (
            0,
            Some(CarriageStop::Invalid {
                index: 1,
                code: "malformed".into()
            })
        )
    );
    assert_eq!(log.head().seq, 6);
    assert_eq!(log.unknown_action(), None);
}

/// The address an app gives a project: the vectors' `addresses` through
/// the export, and the log's own form passing its live projects' addresses.
#[test]
fn an_address_is_made_from_a_name() {
    let v = Vectors::load();
    let cases = v.file["addresses"].as_array().unwrap();
    assert!(cases.len() >= 18);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        assert_eq!(
            project_address_from_name(name.into(), strs(&case["taken"])),
            case["address"].as_str().unwrap(),
            "{name:?}"
        );
    }
    // P8_set's project has the address `atem`.
    let log = log_after(&v, &["P7_add_host_b", "P8_set"]);
    assert_eq!(log.project_address("Atem".into()), "Atem-2");
    assert_eq!(
        log.project_address("Truck and Genie".into()),
        "Truck-and-Genie"
    );
    assert_eq!(
        log.project_address("Atem".into()),
        project_address_from_name("Atem".into(), vec!["atem".into()])
    );
}

/// A service scope's `projects` are project ids: the builder writes the
/// `SV7*` vectors' bodies and refuses what the verifier refuses, and the
/// log reads the grant back.
#[test]
fn a_service_scope_lists_project_ids() {
    let v = Vectors::load();
    let mut built_ok = 0;
    let mut refused = 0;
    for vector in chained_vectors(&v) {
        let label = vector["label"].as_str().unwrap();
        if !label.starts_with("SV7_") {
            continue;
        }
        let reason = vector.get("reason").and_then(Value::as_str);
        if reason == Some("array_not_canonical") {
            // A set out of order: the builder sorts what it is given.
            continue;
        }
        let body = &vector["entry"]["body"];
        let scope = &body["scope"];
        let list = |name: &str| scope.get(name).map(strs);
        let info = ServiceScopeInfo {
            hosts: strs(&scope["hosts"]),
            projects: list("projects"),
            sessions: list("sessions"),
            ops: strs(&scope["ops"]),
        };
        let signed_at = body["signed_at"].as_u64().unwrap();
        let action = service_set_roles_action(
            body["device_id"].as_str().unwrap().into(),
            info.clone(),
            body["expires_at"].as_u64().unwrap(),
            signed_at,
        );
        match reason {
            Some(reason) => {
                refused += 1;
                assert_eq!(detail(&action.unwrap_err()), reason, "{label}");
            }
            None => {
                built_ok += 1;
                let log = log_after(&v, &[]);
                assert_eq!(
                    log.draft_entry("dev-mac".into(), signed_at, action.unwrap())
                        .unwrap(),
                    vector["jcs"].as_str().unwrap(),
                    "{label}"
                );
                assert_eq!(log.extend(vec![wire(&v, label)], now()).unwrap().stop, None);
                let grant = log.service_grant("svc-discord".into()).unwrap();
                assert_eq!(grant.scope, info, "{label}");
            }
        }
    }
    assert_eq!((built_ok, refused), (3, 5));
}

#[test]
fn the_effects_name_what_a_host_replays() {
    let v = Vectors::load();
    let effects = |label: &str| {
        let chain = chain_of(v.vector(label));
        let chain: Vec<&str> = chain.iter().map(String::as_str).collect();
        let r = log_after(&v, &chain)
            .evaluate(vec![wire(&v, label)], now())
            .unwrap();
        assert_eq!(r.stop, None, "{label}");
        r.effects
    };
    assert!(effects("P8_set").contains(&MembershipEffect::ProjectSet {
        project_id: PROJECTS[0].into()
    }));
    assert!(
        effects("P10_remove").contains(&MembershipEffect::ProjectRemoved {
            project_id: PROJECTS[0].into()
        })
    );
    assert!(
        effects("EK9_rotate_retire").contains(&MembershipEffect::HostEncKeySet {
            host_id: "host-a".into(),
            retire_previous: true,
        })
    );
}

/// The builders refuse what the verifier refuses on its own, with its detail
/// (`bad_project`, `malformed`, `wrong_alg`), and nothing is drafted; a
/// project's hosts are a set, in any order.
#[test]
fn the_builders_refuse_shapes_the_verifier_refuses() {
    let good = || ProjectInfo {
        id: PROJECTS[0].into(),
        name: "Atem".into(),
        address: "atem".into(),
        hosts: vec!["host-b".into(), "host-a".into(), "host-b".into()],
        messaging: true,
        repos_hash: None,
    };
    assert_eq!(
        project_set_action(good(), 1).unwrap(),
        format!(
            r#"{{"action":"project_set","project":{{"address":"atem","hosts":["host-a","host-b"],"id":"{}","messaging":true,"name":"Atem"}}}}"#,
            PROJECTS[0]
        )
    );
    let bad = |r: Result<String, AtemError>, want: &str| {
        let e = r.unwrap_err();
        assert_eq!(e.code(), "membership_invalid", "{e:?}");
        assert_eq!(detail(&e), want, "{e:?}");
    };
    let edits: [fn(&mut ProjectInfo); 10] = [
        |p| p.id = p.id.to_ascii_uppercase(),
        |p| p.id = "atem".into(),
        |p| p.name = String::new(),
        |p| p.name = "a\nb".into(),
        |p| p.address = "astation".into(),
        |p| p.address = "AStation".into(),
        |p| p.address = "a_b".into(),
        |p| p.hosts = vec!["Not an id".into()],
        |p| p.repos_hash = Some("AB".repeat(32)),
        |p| p.repos_hash = Some("ab".repeat(31)),
    ];
    for (i, edit) in edits.iter().enumerate() {
        let mut project = good();
        edit(&mut project);
        let e = project_set_action(project, 1).unwrap_err();
        assert_eq!(detail(&e), "bad_project", "edit {i}: {e:?}");
    }
    bad(project_remove_action("atem".into(), 1), "bad_project");
    bad(
        project_remove_action(PROJECTS[0].to_ascii_uppercase(), 1),
        "bad_project",
    );
    assert_eq!(
        project_remove_action(PROJECTS[0].into(), 1).unwrap(),
        format!(
            r#"{{"action":"project_remove","project_id":"{}"}}"#,
            PROJECTS[0]
        )
    );
    // `enc_key` is X25519; `enc_sig` is 64 bytes of strict base64url.
    let v = Vectors::load();
    let body = &v.wire("EK7_set")["body"];
    let key = x25519(body["enc_key"]["pub"].as_str().unwrap());
    let sig = body["enc_sig"].as_str().unwrap().to_owned();
    let book = Book::load();
    for wrong in [
        PublicKeyData::from(&book.public("host-a/host_key")),
        PublicKeyData::from(&book.public("dev-mac/auth")),
    ] {
        assert_eq!(
            host_enc_key_action("host-a".into(), 1, wrong, sig.clone(), false, 1)
                .map_err(|e| detail(&e))
                .unwrap_err(),
            "wrong_alg"
        );
    }
    for bad_sig in ["", "AAAA", &format!("{sig}="), &sig[1..]] {
        let e = host_enc_key_action("host-a".into(), 1, key.clone(), bad_sig.into(), false, 1)
            .unwrap_err();
        assert!(
            matches!(e.code().as_str(), "malformed" | "membership_invalid")
                || matches!(e, AtemError::Invalid { .. }),
            "{bad_sig}: {e:?}"
        );
    }
    // A time above 2^53 - 1 is outside the canonical domain.
    assert_eq!(
        project_remove_action(PROJECTS[0].into(), 1 << 53)
            .unwrap_err()
            .code(),
        "not_canonical"
    );
    assert_eq!(
        project_set_action(good(), 1 << 53).unwrap_err().code(),
        "not_canonical"
    );
    assert_eq!(
        host_enc_key_action("host-a".into(), 1 << 53, key, sig, false, 1)
            .unwrap_err()
            .code(),
        "not_canonical"
    );
}

/// The host's `enc_sig` is checked with the host's own key, the account, the
/// genesis, the host id, the generation and the key: any other value is
/// false, and so is a key that can't be one.
#[test]
fn verify_host_enc_sig_binds_every_field() {
    let book = Book::load();
    let v = Vectors::load();
    let host_key = |name: &str| PublicKeyData {
        alg: KeyAlg::Ed25519,
        raw: hex_to_bytes(book.keys[name]["host_key"]["pub_hex"].as_str().unwrap()),
    };
    let genesis = genesis_hash().to_hex();
    let body = &v.wire("EK7_set")["body"];
    let key = x25519(body["enc_key"]["pub"].as_str().unwrap());
    let sig = body["enc_sig"].as_str().unwrap().to_owned();
    let check = |host: &PublicKeyData,
                 account: &str,
                 genesis: &str,
                 host_id: &str,
                 gen_: u64,
                 key: &PublicKeyData,
                 sig: &str| {
        verify_host_enc_sig(
            host.clone(),
            account.into(),
            genesis.into(),
            host_id.into(),
            gen_,
            key.clone(),
            sig.into(),
        )
    };
    let a = host_key("host-a");
    assert!(check(&a, ACCOUNT, &genesis, "host-a", 1, &key, &sig));
    // Every field is bound.
    assert!(!check(
        &host_key("host-b"),
        ACCOUNT,
        &genesis,
        "host-a",
        1,
        &key,
        &sig
    ));
    assert!(!check(&a, "acct-other", &genesis, "host-a", 1, &key, &sig));
    assert!(!check(
        &a,
        ACCOUNT,
        &"0".repeat(64),
        "host-a",
        1,
        &key,
        &sig
    ));
    assert!(!check(&a, ACCOUNT, &genesis, "host-b", 1, &key, &sig));
    assert!(!check(&a, ACCOUNT, &genesis, "host-a", 2, &key, &sig));
    let other = x25519(
        v.wire("EK8_rotate")["body"]["enc_key"]["pub"]
            .as_str()
            .unwrap(),
    );
    assert!(!check(&a, ACCOUNT, &genesis, "host-a", 1, &other, &sig));
    // Another binding's signature (EK8_bad_enc_sig carries EK7_set's).
    let bad = v.wire("EK8_bad_enc_sig")["body"].clone();
    assert!(!check(
        &a,
        ACCOUNT,
        &genesis,
        "host-a",
        1,
        &x25519(bad["enc_key"]["pub"].as_str().unwrap()),
        bad["enc_sig"].as_str().unwrap()
    ));
    // Not keys, not hashes, not signatures: false, never a panic.
    let p256 = PublicKeyData {
        alg: KeyAlg::P256,
        raw: hex_to_bytes(book.keys["dev-mac"]["auth"]["pub_hex"].as_str().unwrap()),
    };
    assert!(!check(&p256, ACCOUNT, &genesis, "host-a", 1, &key, &sig));
    let ed_as_enc = PublicKeyData {
        alg: KeyAlg::Ed25519,
        raw: key.raw.clone(),
    };
    assert!(!check(&a, ACCOUNT, &genesis, "host-a", 1, &ed_as_enc, &sig));
    assert!(!check(&a, ACCOUNT, "not hex", "host-a", 1, &key, &sig));
    assert!(!check(
        &a,
        ACCOUNT,
        &genesis,
        "host-a",
        1,
        &key,
        "not base64url!"
    ));
    assert!(!check(&a, ACCOUNT, &genesis, "host-a", 1, &key, "AAAA"));
    // Every enc_sig of the vectors whose binding fields parse (they carry
    // `enc_sig_input_hex`) verifies with the host key of its generation,
    // except the one that is bad.
    for vector in chained_vectors(&v) {
        let body = &vector["entry"]["body"];
        if vector.get("enc_sig_input_hex").is_none() {
            continue;
        }
        let label = vector["label"].as_str().unwrap();
        let host_id = body["host_id"].as_str().unwrap();
        let gen_ = body["host_trust_gen"].as_u64().unwrap();
        let name = if gen_ == 1 {
            host_id.to_owned()
        } else {
            format!("{host_id}-gen-{gen_}")
        };
        let ok = check(
            &host_key(&name),
            ACCOUNT,
            &genesis,
            host_id,
            gen_,
            &x25519(body["enc_key"]["pub"].as_str().unwrap()),
            body["enc_sig"].as_str().unwrap(),
        );
        assert_eq!(ok, label != "EK8_bad_enc_sig", "{label}");
    }
}

fn hex_to_bytes(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// A provider that records every request and signs entries with the test
/// book's keys.
struct Recorder {
    book: Book,
    requests: Mutex<Vec<SignRequest>>,
}

impl AppKeyProvider for Recorder {
    fn public_key(&self, key_id: String) -> Result<PublicKeyData, ProviderError> {
        let key = self
            .book
            .provider
            .public_key(&KeyId::new(key_id))
            .map_err(|e| ProviderError::Failed {
                reason: e.to_string(),
            })?;
        Ok((&key).into())
    }

    fn sign(&self, request: SignRequest) -> Result<Vec<u8>, ProviderError> {
        self.requests.lock().unwrap().push(request.clone());
        let fields =
            atem_client::encoding::dec(&request.input).map_err(|e| ProviderError::Failed {
                reason: e.to_string(),
            })?;
        assert_eq!(fields[0], b"atem-membership-entry-v1");
        let input =
            atem_client::SigningInput::new(atem_client::SignLabel::MembershipEntry, fields[1]);
        self.book
            .provider
            .sign(&KeyId::new(request.key_id), &input)
            .map_err(|e| ProviderError::Failed {
                reason: e.to_string(),
            })
    }

    fn x25519(&self, _: String, _: Vec<u8>) -> Result<Vec<u8>, ProviderError> {
        Err(ProviderError::UnknownKey)
    }

    fn hpke_open(
        &self,
        _: String,
        _: Vec<u8>,
        _: Vec<u8>,
        _: Vec<u8>,
        _: Vec<u8>,
    ) -> Result<Vec<u8>, ProviderError> {
        Err(ProviderError::UnknownKey)
    }
}

/// A manager (dev-mac) drafts, signs and publishes each of the three actions
/// through the entry publisher: the provider is asked for a fresh
/// confirmation of the exact body under a purpose that names the action, and
/// the verifier takes the signed entry.
#[test]
fn a_manager_signs_each_action_under_its_own_purpose() {
    let v = Vectors::load();
    let book = Book::load();
    let provider = Arc::new(Recorder {
        book: Book::load(),
        requests: Mutex::new(Vec::new()),
    });
    // L plus host-b (P7_add_host_b), so a project can hold two hosts.
    let log = log_after(&v, &["P7_add_host_b"]);
    let host_a_enc = atem_client::provider::KeyProvider::public_key(
        &book.provider,
        &KeyId::new("host-a-enc-1/enc"),
    )
    .unwrap();
    let enc_pub: [u8; 32] = host_a_enc.as_bytes().try_into().unwrap();
    let enc_sig = atem_client::membership::sign_host_enc_key(
        &book.provider,
        &KeyId::new("host-a/host_key"),
        ACCOUNT,
        &genesis_hash(),
        "host-a",
        1,
        &enc_pub,
    )
    .unwrap();
    let enc_key = PublicKeyData::from(&host_a_enc);
    let enc_sig = atem_client::encoding::b64u(&enc_sig);
    assert!(verify_host_enc_sig(
        PublicKeyData::from(&book.public("host-a/host_key")),
        ACCOUNT.into(),
        genesis_hash().to_hex(),
        "host-a".into(),
        1,
        enc_key.clone(),
        enc_sig.clone()
    ));
    let at = |n: u64| 1_793_620_800_000 + n * 1000;
    let project = ProjectInfo {
        id: PROJECTS[1].into(),
        name: "Truck and Genie".into(),
        address: log.project_address("Truck and Genie".into()),
        hosts: vec!["host-b".into(), "host-a".into()],
        messaging: true,
        repos_hash: None,
    };
    let actions = [
        (
            project_set_action(project.clone(), at(8)).unwrap(),
            SigningPurpose::Project,
            "project_set",
        ),
        (
            host_enc_key_action("host-a".into(), 1, enc_key, enc_sig, false, at(9)).unwrap(),
            SigningPurpose::HostEncKey,
            "host_enc_key",
        ),
        (
            project_remove_action(project.id.clone(), at(10)).unwrap(),
            SigningPurpose::Project,
            "project_remove",
        ),
    ];
    for (i, (action, purpose, name)) in actions.into_iter().enumerate() {
        assert_eq!(
            log.check_change(action.clone(), at(8 + i as u64)).unwrap(),
            None
        );
        let body = log
            .draft_entry("dev-mac".into(), at(8 + i as u64), action)
            .unwrap();
        let publisher = EntryPublisher::new();
        publisher.prepare(log.clone(), body.clone()).unwrap();
        let request = publisher
            .sign(provider.clone(), "dev-mac/auth".into(), None)
            .unwrap();
        let sent = provider.requests.lock().unwrap().last().cloned().unwrap();
        assert_eq!(sent.purpose, purpose, "{name}");
        assert!(sent.fresh_confirmation, "{name}: R9.6 rule 4");
        assert_eq!(sent.body_json.as_deref(), Some(body.as_str()), "{name}");
        assert_eq!(sent.label, "atem-membership-entry-v1");
        assert!(sent.body_json.unwrap().contains(name));
        assert!(
            matches!(
                publisher.reply_stored(log.clone(), now()).unwrap(),
                PublishOutcome::Committed { .. }
            ),
            "{name}: {request:?}"
        );
        if name == "project_set" {
            // The two hosts are in one live project whose messaging is on.
            assert!(log.may_message("host-a".into(), "host-b".into()));
            assert_eq!(
                log.project_address("Truck and Genie".into()),
                "Truck-and-Genie-2"
            );
        }
    }
    assert_eq!(log.head().seq, 10);
    // The end state: the project is gone for good, host-a has its key.
    assert!(log.projects().is_empty());
    assert!(log.project_removed(project.id.clone()));
    assert!(!log.may_message("host-a".into(), "host-b".into()));
    assert_eq!(
        log.project_address("Truck and Genie".into()),
        "Truck-and-Genie"
    );
    let keys = log.host_enc_key("host-a".into()).unwrap();
    assert_eq!(keys.current.key.raw, host_a_enc.as_bytes());
    assert_eq!(
        keys.current.enc_kid,
        atem_client::keys::enc_kid(&host_a_enc).unwrap()
    );
    assert!(keys.previous.is_none());
}
