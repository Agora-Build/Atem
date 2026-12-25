//! `designs/protocol/fixtures/custody/custody-v1.json` through the bindings
//! (`atem_client_ffi::custody`, unlock custody, #234): the chain's
//! custodians and standings at every head; every object's strict read and
//! its derived values (`jcs`, signing input, the seal's `info`, `key_check`,
//! `sealed_hash`), the malformed ones refused, and (features `host` and
//! `test-vectors`) every copy the core builds rebuilt byte for byte; every
//! read in the bindings' two phases (`custody_check_copy`, the app's own
//! HPKE open, `finish_open`) and through the provider
//! (`custody_read_copy`); every bridge; every Station sequence through
//! `custody_put_check` with the deletions of `custody_station_keeps`, and
//! `station_keeps`; every host answer's frame written and read back; the
//! requests, the request checks (each refusal's `denied`, ready to send),
//! the release logs, the grants (their statements and wire, the two
//! custodians' grants rebuilt by `UnlockGrantRequest` and signed through the
//! provider, purpose `UnlockGrant`) and the host's grant checks; and the
//! file's `unlock_hints`. The `unlock_runs` and the host's reading of its
//! answers (`read_answer`) are the host's own, not exported: the core's
//! tests run them.
//!
//! The file holds `epoch` 2^53 (`epoch-too-big`), beyond strict I-JSON, so
//! it is read with plain `serde_json` and each object handed to the
//! bindings as its compact JSON.
// The provider-taking calls are the UniFFI layer's (default feature).
#![cfg(feature = "uniffi")]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use atem_client::encoding::{dec, hex};
use atem_client::{KeyId, KeyProvider as _, SignLabel, SigningInput, SoftwareKeys, hpke};
use atem_client_ffi::AtemError;
use atem_client_ffi::custody::*;
use atem_client_ffi::encoding::signed_object_info;
use atem_client_ffi::log::MembershipLog;
use atem_client_ffi::provider::{AppKeyProvider, ProviderError};
use atem_client_ffi::push::{PushHintBook, UnlockHintStateInfo, UnlockReason, verify_unlock_hint};
use atem_client_ffi::station::{
    relay_custody_put, relay_custody_put_answer, relay_custody_put_result, relay_decode_to_host,
    relay_decode_to_station,
};
use atem_client_ffi::types::{
    HintOffer, HostClock, PublicKeyData, PushVerifier, RelayToHost, RelayToStation, SignRequest,
    SigningPurpose,
};
use serde_json::{Value, json};

/// The verifier's clock for the chain: after every entry's `signed_at`.
const LIST_NOW: u64 = 1_793_264_500_000;
/// The custodian's clock of the grants (the request checks' `prompt`).
const CHECK_NOW: u64 = 1_793_264_160_000;
const ACCOUNT: &str = "acct-test-1";
const EPOCH_2_KEY: [u8; 32] = [0xf2; 32];

fn s(v: &Value) -> String {
    v.as_str()
        .unwrap_or_else(|| panic!("not a string: {v}"))
        .to_owned()
}

fn u(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a u64: {v}"))
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn unhex32(text: &str) -> [u8; 32] {
    unhex(text).try_into().unwrap()
}

fn code(e: &AtemError) -> String {
    e.code()
}

/// A custody refusal's code, detail and denial.
fn custody(e: AtemError) -> (String, String, Option<UnlockDenied>) {
    match e {
        AtemError::Custody {
            code,
            detail,
            denied,
        } => (code, detail, denied),
        other => panic!("not a custody refusal: {other:?}"),
    }
}

/// The vectors' keys as the app's provider (each device's `auth` and `enc`,
/// each host's `host_key`), recording each request.
struct Keys {
    keys: SoftwareKeys,
    requests: Mutex<Vec<SignRequest>>,
}

const LABELS: [SignLabel; 3] = [
    SignLabel::UnlockGrantV2,
    SignLabel::Custody,
    SignLabel::PushHint,
];

impl AppKeyProvider for Keys {
    fn public_key(&self, key_id: String) -> Result<PublicKeyData, ProviderError> {
        let key = self
            .keys
            .public_key(&KeyId::new(key_id))
            .map_err(|_| ProviderError::UnknownKey)?;
        Ok((&key).into())
    }

    fn sign(&self, request: SignRequest) -> Result<Vec<u8>, ProviderError> {
        self.requests.lock().unwrap().push(request.clone());
        let fields = dec(&request.input).unwrap();
        let label = LABELS
            .into_iter()
            .find(|l| l.as_str().as_bytes() == fields[0])
            .unwrap();
        self.keys
            .sign(
                &KeyId::new(request.key_id),
                &SigningInput::fields(label, &fields[1..]),
            )
            .map_err(|_| ProviderError::UnknownKey)
    }

    fn x25519(&self, key_id: String, peer: Vec<u8>) -> Result<Vec<u8>, ProviderError> {
        let peer: [u8; 32] = peer.try_into().unwrap();
        Ok(self
            .keys
            .x25519(&KeyId::new(key_id), &peer)
            .map_err(|_| ProviderError::UnknownKey)?
            .to_vec())
    }

    fn hpke_open(
        &self,
        key_id: String,
        enc: Vec<u8>,
        ct: Vec<u8>,
        info: Vec<u8>,
        aad: Vec<u8>,
    ) -> Result<Vec<u8>, ProviderError> {
        match self
            .keys
            .hpke_open(&KeyId::new(key_id), &enc, &ct, &info, &aad)
        {
            Ok(plain) => Ok(plain.to_vec()),
            Err(atem_client::Error::OpenFailed) => Err(ProviderError::OpenFailed),
            Err(_) => Err(ProviderError::UnknownKey),
        }
    }
}

/// The custodian's clock for `sign_unlock_grant`, read after the prompt.
struct Fixed(u64);

impl CustodianClock for Fixed {
    fn now_ms(&self) -> u64 {
        self.0
    }
}

/// The file, the list at every head, the objects as compact JSON, the keys.
struct Rig {
    v: Value,
    entries: Vec<String>,
    lists: BTreeMap<u64, Arc<MembershipLog>>,
    objects: BTreeMap<String, Value>,
    keys: Arc<Keys>,
}

impl Rig {
    fn load() -> Rig {
        let v: Value = serde_json::from_str(include_str!(
            "../../../designs/protocol/fixtures/custody/custody-v1.json"
        ))
        .unwrap();
        let entries: Vec<String> = v["chain"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["entry"].to_string())
            .collect();
        let lists = (1..=entries.len())
            .map(|head| {
                let log = MembershipLog::verify(
                    s(&v["inputs"]["account_id"]),
                    s(&v["inputs"]["genesis_hash"]),
                    entries[..head].to_vec(),
                    HostClock {
                        wall_ms: LIST_NOW,
                        mono_ms: 1_000,
                        boot_id: "boot-1".into(),
                    },
                )
                .unwrap();
                (head as u64, log)
            })
            .collect();
        let objects = v["objects"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| (s(&o["name"]), o.clone()))
            .collect();
        let mut keys = SoftwareKeys::new();
        for (name, k) in v["inputs"]["keys"].as_object().unwrap() {
            if let Some(secret) = k.get("auth_secret") {
                let secret = unhex32(&s(secret));
                match s(&k["auth_alg"]).as_str() {
                    "p256" => keys.insert_p256(KeyId::new(name.clone()), &secret).unwrap(),
                    _ => keys.insert_ed25519(KeyId::new(name.clone()), &secret),
                }
                keys.insert_x25519(
                    KeyId::new(format!("{name}/enc")),
                    &unhex32(&s(&k["enc_secret"])),
                );
            }
            if let Some(secret) = k.get("host_secret") {
                keys.insert_ed25519(KeyId::new(name.clone()), &unhex32(&s(secret)));
            }
        }
        Rig {
            v,
            entries,
            lists,
            objects,
            keys: Arc::new(Keys {
                keys,
                requests: Mutex::new(Vec::new()),
            }),
        }
    }

    fn cases(&self, part: &str) -> &Vec<Value> {
        self.v[part].as_array().unwrap()
    }

    fn list(&self, head: &Value) -> Arc<MembershipLog> {
        self.lists[&u(head)].clone()
    }

    /// An object's wire JSON (compact).
    fn json(&self, name: &str) -> String {
        self.objects[name]["object"].to_string()
    }

    fn request(&self, name: &str) -> (Vec<u8>, Vec<u8>) {
        let r = self
            .cases("requests")
            .iter()
            .find(|r| r["name"] == name)
            .unwrap();
        (unhex(&s(&r["statement"])), unhex(&s(&r["signature"])))
    }

    fn grant(&self, name: &str) -> &Value {
        self.cases("grants")
            .iter()
            .find(|g| g["name"] == name)
            .unwrap_or_else(|| panic!("no grant {name}"))
    }

    fn provider(&self) -> Arc<dyn AppKeyProvider> {
        self.keys.clone()
    }

    fn secret(&self, key: &str, field: &str) -> [u8; 32] {
        unhex32(&s(&self.v["inputs"]["keys"][key][field]))
    }
}

// ------------------------------------------------------ chain, custodians

#[test]
fn the_chains_custodians_and_standings() {
    let rig = Rig::load();
    for (head, log) in &rig.lists {
        assert_eq!(
            log.head().hash,
            s(&rig.v["heads"][head.to_string()]["hash"]),
            "head {head}"
        );
        let Some(want) = rig.v["custodians"].get(head.to_string()) else {
            continue;
        };
        let got: Vec<String> = custody_custodians(log.clone())
            .into_iter()
            .map(|c| {
                assert_eq!(c.auth_key.alg, atem_client_ffi::types::KeyAlg::P256);
                assert_eq!(
                    c.enc_kid,
                    s(&rig.v["inputs"]["keys"][&c.device_id]["enc_kid"])
                );
                c.device_id
            })
            .collect();
        assert_eq!(json!(got), *want, "custodians at {head}");
        for device in &got {
            assert_eq!(
                custody_standing(log.clone(), device.clone()),
                CustodyStanding::Custodian
            );
        }
    }
    let at13 = rig.lists[&13].clone();
    assert_eq!(
        custody_standing(at13.clone(), "dev-desk".into()),
        CustodyStanding::NotP256
    );
    assert_eq!(
        custody_standing(at13.clone(), "nobody".into()),
        CustodyStanding::Absent
    );
    assert_eq!(
        custody_standing(at13, "dev-ipad".into()),
        CustodyStanding::Removed
    );
    assert_eq!(custody_read_label(), "astation-custody-read-v1");
    assert_eq!(rows_request_label(), "astation-rows-request-v1");
    assert_eq!(host_unlocked_label(), "astation-host-unlocked-v1");
}

// ----------------------------------------------------------------- objects

/// Copies the core's builder makes (the others are tampered after it).
#[cfg(all(feature = "host", feature = "test-vectors"))]
const BUILT_BY_THE_CORE: [&str; 26] = [
    "e1-dev-mac",
    "e1-dev-phone",
    "e2-dev-mac",
    "e2-dev-phone",
    "e3-dev-mac",
    "g2e1-dev-mac",
    "reset-dev-mac",
    "hostb-e1-dev-mac",
    "hostb-e1-dev-phone",
    "e2-dev-mac-again",
    "restored-e2-dev-mac",
    "forged-e4-dev-mac",
    "forged-max-current-kid",
    "own-max-dev-mac",
    "honest-e4-dev-mac",
    "e1-future-at-bound",
    "e1-future",
    "e1-conflict",
    "ipad-head-4",
    "dev-desk-copy",
    "other-enc-kid",
    "signed-by-host-evil",
    "gen-1-body-gen-2-key",
    "other-account",
    "head-7",
    "head-other-hash",
];

/// Every object: those with their making written down read strictly, with
/// their `jcs`, signing input, `info`, `key_check` and `sealed_hash` as the
/// bindings derive them; the others refused `malformed`.
#[test]
fn every_object_reads_with_its_derived_values() {
    let rig = Rig::load();
    let (mut read, mut refused) = (0, 0);
    for (name, o) in &rig.objects {
        let d = &o["details"];
        let parsed = custody_parse(rig.json(name));
        if d.as_object().unwrap().is_empty() || name == "plaintext-31" {
            let (code, _, denied) = custody(parsed.unwrap_err());
            assert_eq!(code, "malformed", "{name}");
            assert_eq!(denied, None);
            refused += 1;
            continue;
        }
        read += 1;
        let info = parsed.unwrap_or_else(|e| panic!("{name}: {e}"));
        let body = &info.body;
        assert_eq!(info.jcs, s(&d["jcs"]), "{name}: jcs");
        let object_info = signed_object_info(rig.json(name)).unwrap();
        // The body's own input under atem-custody-v1, but the two signed
        // over another (an edit after signing, another label).
        assert_eq!(
            hex(&object_info.signing_input) == s(&d["signing_input"]),
            !matches!(name.as_str(), "edited-after-signing" | "push-hint-label"),
            "{name}: signing input"
        );
        assert_eq!(
            info.floor,
            CustodyFloor {
                host_trust_gen: body.rotation.host_trust_gen,
                epoch: body.rotation.epoch,
                body_hash: info.body_hash.clone(),
            }
        );
        let derived = custody_seal_info(body.rotation.clone(), body.custodian.clone()).unwrap();
        match name.as_str() {
            "other-info" | "edited-after-signing" => assert_ne!(hex(&derived), s(&d["info"])),
            _ => assert_eq!(hex(&derived), s(&d["info"]), "{name}: info"),
        }
        let key_check =
            custody_key_check(body.rotation.clone(), unhex(&s(&d["storage_key"]))).unwrap();
        assert_eq!(
            key_check == body.key_check,
            !matches!(name.as_str(), "key-check-other" | "edited-after-signing"),
            "{name}: key_check"
        );
        assert_eq!(
            custody_sealed_hash(info.enc.clone(), info.ct.clone()) == body.sealed_hash,
            name != "sealed-hash-other",
            "{name}: sealed_hash"
        );
        assert_eq!(
            custody_slot_of(rig.json(name)),
            Some(CustodySlot {
                host_id: body.rotation.host_id.clone(),
                device_id: body.custodian.device_id.clone(),
            })
        );
    }
    assert_eq!((read, refused), (32, 17));
    // A key that isn't 32 bytes, a rotation whose fields don't read.
    let body = custody_parse(rig.json("e1-dev-mac")).unwrap().body;
    assert_eq!(
        code(&custody_key_check(body.rotation.clone(), vec![0xee; 31]).unwrap_err()),
        "malformed"
    );
    let mut rotation = body.rotation.clone();
    rotation.genesis_hash = "zz".into();
    assert!(custody_seal_info(rotation, body.custodian.clone()).is_err());
    assert_eq!(custody_slot_of("{}".into()), None);
}

/// The host's builder (features `host` and `test-vectors`): every copy the
/// core builds, byte for byte, from its rotation, custodian, key and
/// `ikm_e`, signed through the provider (purpose `HostSigning`).
#[cfg(all(feature = "host", feature = "test-vectors"))]
#[test]
fn every_copy_the_core_builds_is_rebuilt() {
    let rig = Rig::load();
    for name in BUILT_BY_THE_CORE {
        let d = &rig.objects[name]["details"];
        let body = custody_parse(rig.json(name)).unwrap().body;
        let device = &body.custodian.device_id;
        // The enc_key its enc_kid names (a copy may be sealed to another
        // device's key).
        let enc_owner = rig.v["inputs"]["keys"]
            .as_object()
            .unwrap()
            .iter()
            .find(|(_, k)| k.get("enc_kid") == Some(&json!(body.custodian.enc_kid)))
            .map(|(n, _)| n.clone())
            .unwrap();
        let custodian = CustodianInfo {
            device_id: device.clone(),
            auth_key: rig.provider().public_key(device.clone()).unwrap(),
            enc_key: rig
                .provider()
                .public_key(format!("{enc_owner}/enc"))
                .unwrap(),
            enc_kid: body.custodian.enc_kid.clone(),
        };
        let built = custody_seal_copy_with_ikm(
            rig.provider(),
            s(&d["signed_by"]),
            body.rotation.clone(),
            custodian,
            unhex(&s(&d["storage_key"])),
            unhex(&s(&d["ikm_e"])),
        )
        .unwrap_or_else(|e| panic!("{name}: {e}"));
        let built: Value = serde_json::from_str(&built).unwrap();
        assert_eq!(built, rig.objects[name]["object"], "{name}");
    }
    let requests = rig.keys.requests.lock().unwrap();
    assert!(
        requests
            .iter()
            .all(|r| r.purpose == SigningPurpose::HostSigning && r.label == "atem-custody-v1")
    );
}

// ------------------------------------------------------------------- reads

/// Every read in the bindings' two phases (the app's own open between
/// them), and through the provider: its outcome, key and floor.
#[test]
fn every_read_gives_its_outcome_key_and_floor() {
    let rig = Rig::load();
    let reads = rig.cases("reads");
    assert_eq!(reads.len(), 50);
    let mut accepted = 0;
    for case in reads {
        let name = s(&case["name"]);
        let log = rig.list(&case["head"]);
        let reader = s(&case["reader"]);
        let floor = (!case["floor"].is_null()).then(|| CustodyFloor {
            host_trust_gen: u(&case["floor"]["host_trust_gen"]),
            epoch: u(&case["floor"]["epoch"]),
            body_hash: s(&case["floor"]["body_hash"]),
        });
        let now = custodian_now(u(&case["custodian_now"]), 0);
        let object = rig.json(&s(&case["object"]));
        let expect = &case["expect"];
        let secret = rig.secret(&reader, "enc_secret");
        let phased = custody_check_copy(
            log.clone(),
            object.clone(),
            reader.clone(),
            floor.clone(),
            now,
        )
        .and_then(|checked| {
            let opened = hpke::open_with_secret(
                &secret,
                &checked.enc(),
                &checked.ct(),
                &checked.info(),
                b"",
            )
            .ok()
            .map(|p| p.to_vec());
            checked.finish_open(opened)
        });
        let through = custody_read_copy(
            rig.provider(),
            log,
            object,
            reader.clone(),
            floor.clone(),
            now,
            format!("{reader}/enc"),
        );
        for got in [&phased, &through] {
            match got {
                Ok(opened) => {
                    assert_eq!(s(&expect["outcome"]), "accepted", "{name}");
                    assert_eq!(
                        hex(&opened.storage_key),
                        s(&expect["storage_key"]),
                        "{name}"
                    );
                    let after = &expect["floor_after"];
                    assert_eq!(
                        json!({"host_trust_gen": opened.floor.host_trust_gen,
                               "epoch": opened.floor.epoch,
                               "body_hash": opened.floor.body_hash}),
                        *after,
                        "{name}"
                    );
                    assert_eq!(opened.host_id, opened.body.rotation.host_id);
                }
                Err(e) => {
                    let (code, _, denied) = custody(e.clone());
                    assert_eq!(code, s(&expect["outcome"]), "{name}");
                    assert_eq!(denied, None);
                }
            }
        }
        if phased.is_ok() {
            accepted += 1;
        }
    }
    assert_eq!(accepted, 10);
}

/// A key store that fails decides nothing: `unavailable`, never
/// `open_failed`; a plaintext not 32 bytes is `open_failed`.
#[test]
fn a_key_store_failure_decides_nothing() {
    let rig = Rig::load();
    let case = &rig.cases("reads")[0];
    let log = rig.list(&case["head"]);
    let now = u(&case["custodian_now"]);
    let object = rig.json(&s(&case["object"]));
    let got = custody_read_copy(
        rig.provider(),
        log.clone(),
        object.clone(),
        "dev-mac".into(),
        None,
        now,
        "no such key".into(),
    );
    assert_eq!(custody(got.unwrap_err()).0, "unavailable");
    let got = custody_read_copy(
        rig.provider(),
        log.clone(),
        object.clone(),
        "dev-mac".into(),
        None,
        now,
        "dev-phone/enc".into(),
    );
    assert_eq!(custody(got.unwrap_err()).0, "unavailable");
    let checked = custody_check_copy(log, object, "dev-mac".into(), None, now).unwrap();
    assert_eq!(
        custody(checked.finish_open(Some(vec![0xee; 31])).unwrap_err()).0,
        "open_failed"
    );
    assert_eq!(
        custody(checked.finish_open(Some(vec![0xef; 32])).unwrap_err()).0,
        "key_check_mismatch"
    );
    assert_eq!(
        custody(checked.finish_open(None).unwrap_err()).0,
        "open_failed"
    );
    assert_eq!(
        checked
            .finish_open(Some(vec![0xee; 32]))
            .unwrap()
            .storage_key,
        vec![0xee; 32]
    );
    assert_eq!(checked.object().body.rotation.epoch, 1);
}

#[test]
fn every_bridge_gives_its_outcome_and_floor() {
    let rig = Rig::load();
    let now = u(&rig.cases("reads")[0]["custodian_now"]);
    let bridges = rig.cases("bridges");
    assert_eq!(bridges.len(), 4);
    for case in bridges {
        let name = s(&case["name"]);
        let got = custody_check_bridge(
            rig.list(&case["head"]),
            rig.json(&s(&case["object"])),
            s(&case["handing"]),
            s(&case["receiver"]),
            None,
            now,
            unhex(&s(&case["storage_key"])),
        );
        let expect = &case["expect"];
        match got {
            Ok(floor) => {
                assert_eq!(s(&expect["outcome"]), "accepted", "{name}");
                assert_eq!(
                    json!({"host_trust_gen": floor.host_trust_gen, "epoch": floor.epoch,
                           "body_hash": floor.body_hash}),
                    expect["floor_after"],
                    "{name}"
                );
            }
            Err(e) => assert_eq!(custody(e).0, s(&expect["outcome"]), "{name}"),
        }
    }
}

// ----------------------------------------------------------------- Station

/// The Station's store as the bindings let a Station keep it: at each
/// put's head the deletions (`custody_station_keeps`), then the put judged
/// (`custody_put_check`) and a `stored` one written, one step per slot.
#[derive(Default)]
struct Slots(BTreeMap<(String, String), Vec<u8>>);

impl Slots {
    fn put(&mut self, object: &str, link_host: &str, log: Arc<MembershipLog>) -> CustodyPutAnswer {
        self.0.retain(|(host_id, device_id), copy| {
            custody_station_keeps(
                CustodySlot {
                    host_id: host_id.clone(),
                    device_id: device_id.clone(),
                },
                copy.clone(),
                log.clone(),
            )
        });
        let slot = custody_slot_of(object.into());
        let held = slot.as_ref().and_then(|s| {
            self.0
                .get(&(s.host_id.clone(), s.device_id.clone()))
                .cloned()
        });
        let answer = custody_put_check(object.into(), link_host.into(), log, held);
        if answer.outcome == "stored" {
            let slot = answer.slot.clone().unwrap();
            assert_eq!(answer.stored.as_deref(), Some(object.as_bytes()));
            self.0
                .insert((slot.host_id, slot.device_id), object.as_bytes().to_vec());
        }
        answer
    }
}

#[test]
fn every_station_sequence_gives_each_outcome_and_slot() {
    let rig = Rig::load();
    let sequences = rig.cases("station");
    assert_eq!(sequences.len(), 8);
    let mut puts = 0;
    let mut outcomes = std::collections::BTreeSet::new();
    for sequence in sequences {
        let mut slots = Slots::default();
        for (i, step) in sequence["steps"].as_array().unwrap().iter().enumerate() {
            let what = format!("{} step {i}", s(&sequence["name"]));
            let answer = slots.put(
                &rig.json(&s(&step["put"])),
                &s(&step["link_host"]),
                rig.list(&step["head"]),
            );
            let expect = &step["expect"];
            assert_eq!(answer.outcome, s(&expect["outcome"]), "{what}: {answer:?}");
            let stored = answer
                .stored
                .as_ref()
                .map(|b| String::from_utf8(b.clone()).unwrap());
            match &expect["stored"] {
                Value::Null => assert_eq!(stored, None, "{what}"),
                name => assert_eq!(stored, Some(rig.json(&s(name))), "{what}"),
            }
            // The answer's frame, written from the answer itself and from
            // its parts, and read back.
            let request_id = "5d6c7b8a-9e0f-4a1b-8c2d-3e4f5a6b7c8d";
            let frame = relay_custody_put_answer(request_id.into(), answer.clone()).unwrap();
            assert_eq!(
                relay_custody_put_result(request_id.into(), answer.outcome.clone(), stored.clone())
                    .unwrap(),
                frame
            );
            assert_eq!(
                relay_decode_to_host(frame).unwrap(),
                RelayToHost::CustodyPutResult {
                    request_id: request_id.into(),
                    outcome: answer.outcome.clone(),
                    stored_json: stored,
                },
                "{what}"
            );
            outcomes.insert(answer.outcome);
            puts += 1;
        }
    }
    assert_eq!(puts, 38);
    assert_eq!(outcomes.len(), 15, "{outcomes:?}");
}

#[test]
fn the_station_keeps_a_copy_only_while_it_counts() {
    let rig = Rig::load();
    let cases = rig.cases("station_keeps");
    assert_eq!(cases.len(), 5);
    for case in cases {
        let copy = rig.json(&s(&case["copy"]));
        let slot = custody_slot_of(copy.clone()).unwrap();
        for (head, kept) in case["kept_at"].as_object().unwrap() {
            assert_eq!(
                custody_station_keeps(
                    slot.clone(),
                    copy.clone().into_bytes(),
                    rig.lists[&head.parse::<u64>().unwrap()].clone()
                ),
                kept.as_bool().unwrap(),
                "{} at {head}",
                s(&case["copy"])
            );
        }
    }
}

/// The Station's slot bytes cross as bytes (the core takes bytes): a slot
/// that isn't UTF-8 counts as empty (`slot_unreadable`), a put replaces it,
/// and it is judged by its slot at a head (kept on a live slot, deleted with
/// its custodian).
#[test]
fn a_slot_that_isnt_utf8_counts_as_empty() {
    let rig = Rig::load();
    let at6 = rig.lists[&6].clone();
    let object = rig.json("e1-dev-mac");
    let garbage = vec![0xff, 0xfe, b'{', 0x80];
    let answer = custody_put_check(
        object.clone(),
        "host-a".into(),
        at6.clone(),
        Some(garbage.clone()),
    );
    assert_eq!(answer.outcome, "stored");
    assert!(answer.slot_unreadable);
    assert_eq!(answer.stored, Some(object.into_bytes()));
    let slot = CustodySlot {
        host_id: "host-a".into(),
        device_id: "dev-mac".into(),
    };
    assert!(custody_station_keeps(slot.clone(), garbage.clone(), at6));
    // dev-phone stopped being a custodian at 8: its slot's bytes go.
    let phone = CustodySlot {
        host_id: "host-a".into(),
        device_id: "dev-phone".into(),
    };
    assert!(!custody_station_keeps(
        phone,
        garbage,
        rig.lists[&8].clone()
    ));
    // An answer whose stored isn't UTF-8 makes no frame (never lossy).
    let bad = CustodyPutAnswer {
        outcome: "unchanged".into(),
        reason: String::new(),
        slot: Some(slot),
        stored: Some(vec![0xff]),
        slot_unreadable: false,
    };
    assert_eq!(
        code(
            &relay_custody_put_answer("5d6c7b8a-9e0f-4a1b-8c2d-3e4f5a6b7c8d".into(), bad)
                .unwrap_err()
        ),
        "malformed"
    );
}

/// Each host answer's put and answer as frames: written by the bindings,
/// read back to the same object text (the host's reading of them is its
/// own, `read_answer`, run by the core's tests).
#[test]
fn every_host_answers_frames_round_trip() {
    let rig = Rig::load();
    let cases = rig.cases("host_answers");
    assert_eq!(cases.len(), 13);
    let request_id = "ac240611-8e62-43f0-a68b-b3c4bc7c0e54";
    for case in cases {
        let name = s(&case["name"]);
        let put = rig.json(&s(&case["put"]));
        assert_eq!(
            relay_decode_to_station(relay_custody_put(request_id.into(), put.clone()).unwrap())
                .unwrap(),
            RelayToStation::CustodyPut {
                request_id: request_id.into(),
                object_json: put,
            },
            "{name}"
        );
        let stored = match &case["answer"]["stored"] {
            Value::Null => None,
            name => Some(rig.json(&s(name))),
        };
        let outcome = s(&case["answer"]["outcome"]);
        let frame =
            relay_custody_put_result(request_id.into(), outcome.clone(), stored.clone()).unwrap();
        assert_eq!(
            relay_decode_to_host(frame).unwrap(),
            RelayToHost::CustodyPutResult {
                request_id: request_id.into(),
                outcome,
                stored_json: stored,
            },
            "{name}"
        );
    }
}

// ----------------------------------------------------------------- unlock

#[test]
fn every_request_reads_with_its_hash() {
    let rig = Rig::load();
    let requests = rig.cases("requests");
    assert_eq!(requests.len(), 10);
    for r in requests {
        let statement = unhex(&s(&r["statement"]));
        assert_eq!(
            unlock_request_hash(statement.clone()),
            s(&r["request_hash"])
        );
        let info = unlock_request_parse(statement).unwrap();
        assert_eq!(info.ticket, "");
        assert_eq!(info.e_pub.len(), 32);
        assert_eq!(
            info.e_pub,
            hpke::public_of(&rig.secret("E", "secret")).unwrap()
        );
    }
    let (statement, _) = rig.request("for-epoch-2");
    let info = unlock_request_parse(statement.clone()).unwrap();
    assert_eq!(
        (
            info.account.as_str(),
            info.device_id.as_str(),
            info.storage_kid.as_str()
        ),
        (ACCOUNT, "host-a", "5c6d7e8f")
    );
    assert_eq!(
        hex(&unlock_info(
            info.account,
            info.device_id,
            info.storage_kid,
            unlock_request_hash(statement.clone())
        )
        .unwrap()),
        s(&rig.grant("by-dev-mac")["details"]["info"])
    );
    let (code, _, denied) = custody(unlock_request_parse(statement[..20].to_vec()).unwrap_err());
    assert_eq!((code.as_str(), denied), ("malformed", None));
}

fn confirmations(cs: &[UnlockConfirmation]) -> Value {
    json!(
        cs.iter()
            .map(|c| match c {
                UnlockConfirmation::Fresh => "fresh",
                UnlockConfirmation::StaleKey => "stale_key",
            })
            .collect::<Vec<_>>()
    )
}

fn mode(text: &str) -> UnlockMode {
    match text {
        "prompt" => UnlockMode::Prompt,
        "stale" => UnlockMode::Stale,
        "auto" => UnlockMode::Auto,
        other => panic!("{other}"),
    }
}

/// Every request check: its verdict and confirmations (and the stale-key
/// facts), or its refusal with the `denied` to send (its `held` for
/// `storage_kid_not_current`), which the wire's builder takes as it is.
#[test]
fn every_request_check_gives_its_outcome() {
    let rig = Rig::load();
    let cases = rig.cases("request_checks");
    assert_eq!(cases.len(), 13);
    for case in cases {
        let name = s(&case["name"]);
        let custodian = s(&case["custodian"]);
        let (statement, signature) = rig.request(&s(&case["request"]));
        let now = custodian_now(u(&case["custodian_wall"]), u(&case["custodian_high_water"]));
        let expect = &case["expect"];
        let got = unlock_check_request(
            rig.list(&case["head"]),
            custodian.clone(),
            Some(rig.json(&s(&case["held"]))),
            statement.clone(),
            signature,
            now,
            mode(&s(&case["mode"])),
        );
        match got {
            Ok(checked) => {
                let verdict = checked.verdict();
                let outcome = match &verdict {
                    UnlockVerdict::Prompt => "prompt",
                    UnlockVerdict::StaleKeyPrompt { .. } => "stale_key_prompt",
                    UnlockVerdict::AutoRelease => "auto_release",
                };
                assert_eq!(outcome, s(&expect["outcome"]), "{name}");
                assert_eq!(
                    confirmations(&checked.confirmations()),
                    expect["confirmations"]
                );
                if let UnlockVerdict::StaleKeyPrompt { stale_key } = verdict {
                    assert_eq!(stale_key.days, u(&expect["days"]), "{name}");
                    assert_eq!(stale_key.host, s(&expect["host"]), "{name}");
                    assert_eq!(stale_key.date, s(&expect["date"]), "{name}");
                    assert_eq!(stale_key.text, s(&expect["text"]), "{name}");
                }
                assert_eq!(checked.custodian(), custodian);
                assert_eq!(checked.statement(), statement);
                assert_eq!(checked.request_hash(), unlock_request_hash(statement));
                assert_eq!(
                    checked.held(),
                    custody_parse(rig.json(&s(&case["held"]))).unwrap().body
                );
                assert_eq!(checked.mode(), mode(&s(&case["mode"])));
            }
            Err(e) => {
                let (code, detail, denied) = custody(e);
                assert_eq!(code, s(&expect["outcome"]), "{name}");
                let denied = denied.unwrap_or_else(|| panic!("{name}: a denial"));
                assert_eq!(denied.reason, detail, "{name}");
                assert_eq!(denied.revoked, None);
                match expect.get("held") {
                    Some(h) => assert_eq!(
                        denied.held,
                        Some(UnlockHeldKid {
                            storage_kid: s(&h["storage_kid"]),
                            epoch: u(&h["epoch"])
                        }),
                        "{name}"
                    ),
                    None => assert_eq!(denied.held, None, "{name}"),
                }
                // Ready to send: the wire's builder takes it as it is.
                let id = "aaaaaaaa-0000-4000-8000-0000000000d3";
                let unlock_id = "3f2a9c4e-8b1d-4e6f-9a7b-2c5d8e1f4a6b";
                let message = unlock_answer_message(
                    id.into(),
                    unlock_id.into(),
                    UnlockAnswerBody::Denied { denied },
                )
                .unwrap();
                assert!(message.contains(&format!("\"code\":\"{code}\"")));
            }
        }
    }
}

/// A held copy that doesn't read is the app's error; none held is
/// `no_custody`.
#[test]
fn the_held_copy_is_read_strictly() {
    let rig = Rig::load();
    let (statement, signature) = rig.request("for-epoch-2");
    let check = |held: Option<String>| {
        unlock_check_request(
            rig.lists[&7].clone(),
            "dev-mac".into(),
            held,
            statement.clone(),
            signature.clone(),
            CHECK_NOW,
            UnlockMode::Prompt,
        )
    };
    let (code, _, denied) = custody(check(None).err().unwrap());
    assert_eq!(code, "no_custody");
    assert_eq!(denied.unwrap().code, UnlockDeniedCode::NoCustody);
    let (code, _, denied) = custody(check(Some("{}".into())).err().unwrap());
    assert_eq!((code.as_str(), denied), ("malformed", None));
    assert!(check(Some(rig.json("e2-dev-mac"))).is_ok());
}

#[test]
fn every_release_log_gives_its_alarm() {
    let rig = Rig::load();
    let cases = rig.cases("release_logs");
    assert_eq!(cases.len(), 5);
    for case in cases {
        let name = s(&case["name"]);
        let log: Vec<UnlockReleased> = case["log"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| UnlockReleased {
                host_trust_gen: u(&r["host_trust_gen"]),
                epoch: u(&r["epoch"]),
                storage_kid: s(&r["storage_kid"]),
                created_at: u(&r["created_at"]),
                released_at: u(&r["released_at"]),
            })
            .collect();
        let alarm = unlock_release_alarm(log, rig.json(&s(&case["read"]))).unwrap();
        let expect = &case["expect"];
        assert_eq!(
            alarm.is_some(),
            expect["alarm"].as_bool().unwrap(),
            "{name}"
        );
        if let Some(alarm) = alarm {
            assert_eq!(alarm.released, s(&expect["released"]), "{name}");
            assert_eq!(alarm.text, s(&expect["text"]), "{name}");
        }
    }
    // The entry a release adds.
    let entry = unlock_released(rig.json("e1-dev-mac"), 1_793_267_700_000).unwrap();
    assert_eq!(
        entry,
        UnlockReleased {
            host_trust_gen: 1,
            epoch: 1,
            storage_kid: "4e5f6a7b".into(),
            created_at: 1_793_264_000_000,
            released_at: 1_793_267_700_000,
        }
    );
    let bad = UnlockReleased { epoch: 0, ..entry };
    assert_eq!(
        code(&unlock_release_alarm(vec![bad], rig.json("e2-dev-mac")).unwrap_err()),
        "malformed"
    );
}

fn wire_of(v: &Value) -> UnlockGrantWire {
    unlock_grant_from_json(v.to_string()).unwrap()
}

/// Every grant: its wire read and written back, its statement read (the v1
/// and eight-field ones refused `malformed`).
#[test]
fn every_grant_reads_and_writes_back() {
    let rig = Rig::load();
    let grants = rig.cases("grants");
    assert_eq!(grants.len(), 15);
    for case in grants {
        let name = s(&case["name"]);
        let d = &case["details"];
        let wire = wire_of(&case["wire"]);
        assert_eq!(hex(&wire.statement), s(&d["statement"]), "{name}");
        assert_eq!(hex(&wire.signature), s(&d["signature"]), "{name}");
        assert_eq!(hex(&wire.encapped_key), s(&d["encapped_key"]), "{name}");
        assert_eq!(hex(&wire.ciphertext), s(&d["ciphertext"]), "{name}");
        let back: Value =
            serde_json::from_str(&unlock_grant_to_json(wire.clone()).unwrap()).unwrap();
        assert_eq!(back, case["wire"], "{name}");
        match unlock_grant_parse(wire.statement.clone()) {
            Ok(g) => assert_eq!(
                g.sealed_hash == s(&d["sealed_hash"]),
                name != "other-sealed-hash",
                "{name}"
            ),
            Err(e) => {
                assert!(matches!(name.as_str(), "v1" | "extra-field"), "{name}");
                assert_eq!(custody(e).0, "malformed");
            }
        }
    }
    let (code, _, _) = custody(unlock_grant_from_json(r#"{"grant":{}}"#.into()).unwrap_err());
    assert_eq!(code, "malformed");
}

/// Every grant check: the host's steps 1 to 4 at its committed head, then
/// the open with `E` and step 5.
#[test]
fn every_grant_check_gives_its_outcome() {
    let rig = Rig::load();
    let cases = rig.cases("grant_checks");
    assert_eq!(cases.len(), 16);
    let e = rig.secret("E", "secret");
    for case in cases {
        let name = s(&case["name"]);
        let (request, _) = rig.request(&s(&case["request"]));
        let wire = wire_of(&rig.grant(&s(&case["grant"]))["wire"]);
        let got = unlock_check_grant(
            rig.list(&case["host_head"]),
            wire,
            request,
            ACCOUNT.into(),
            "host-a".into(),
        )
        .and_then(|checked| {
            let opened = hpke::open_with_secret(
                &e,
                &checked.encapped_key(),
                &checked.ciphertext(),
                &checked.info(),
                b"",
            )
            .ok()
            .map(|p| p.to_vec());
            checked.finish_open(opened)
        });
        let expect = &case["expect"];
        match got {
            Ok(key) => {
                assert_eq!(s(&expect["outcome"]), "accepted", "{name}");
                assert_eq!(hex(&key), s(&expect["storage_key"]), "{name}");
            }
            Err(err) => assert_eq!(custody(err).0, s(&expect["outcome"]), "{name}"),
        }
    }
}

/// The two custodians' grants: `UnlockGrantRequest` from their checked
/// request and the key they hold, its sign request (purpose `UnlockGrant`,
/// a fresh confirmation, `body_json` naming the confirmation), `finish`
/// with the vector's signature at the list and clock after the prompt; and
/// `sign_unlock_grant` through the provider, which the host accepts.
#[test]
fn the_custodians_grants_are_the_builders() {
    let rig = Rig::load();
    let (statement, signature) = rig.request("for-epoch-2");
    let at7 = rig.lists[&7].clone();
    for (name, custodian) in [("by-dev-mac", "dev-mac"), ("by-dev-phone", "dev-phone")] {
        let case = rig.grant(name);
        let checked = unlock_check_request(
            at7.clone(),
            custodian.into(),
            Some(rig.json(&format!("e2-{custodian}"))),
            statement.clone(),
            signature.clone(),
            CHECK_NOW,
            UnlockMode::Prompt,
        )
        .unwrap();
        let request = UnlockGrantRequest::new(
            at7.clone(),
            checked.clone(),
            EPOCH_2_KEY.to_vec(),
            CHECK_NOW,
            custodian.into(),
        )
        .unwrap();
        assert_eq!(request.signer(), custodian);
        assert_eq!(request.confirmations(), vec![UnlockConfirmation::Fresh]);
        assert_eq!(request.stale_key(), None);
        assert_eq!(request.verdict(), UnlockVerdict::Prompt);
        let sr = request.sign_request();
        assert_eq!(sr.purpose, SigningPurpose::UnlockGrant);
        assert!(sr.fresh_confirmation);
        assert_eq!(sr.label, "atem-unlock-grant-v2");
        assert_eq!(sr.input, request.statement_bytes());
        assert_eq!(sr.key_id, custodian);
        let body: Value = serde_json::from_str(sr.body_json.as_deref().unwrap()).unwrap();
        let g = request.statement();
        assert_eq!(
            body,
            json!({"type": "atem-unlock-grant-v2", "account": g.account, "signer": custodian,
                   "device_id": "host-a", "storage_kid": "5c6d7e8f",
                   "request_hash": g.request_hash, "sealed_hash": g.sealed_hash,
                   "confirmations": ["fresh"]})
        );
        // A fresh ephemeral: not the vector's seal, but the vector's
        // statement but for sealed_hash.
        assert_eq!(g.request_hash, unlock_request_hash(statement.clone()));
        // Signed through the provider, read after the prompt.
        let wire = sign_unlock_grant(
            rig.provider(),
            request.clone(),
            vec![UnlockConfirmation::Fresh],
            at7.clone(),
            Arc::new(Fixed(CHECK_NOW)),
        )
        .unwrap();
        let checked_grant = unlock_check_grant(
            at7.clone(),
            wire,
            statement.clone(),
            ACCOUNT.into(),
            "host-a".into(),
        )
        .unwrap();
        assert_eq!(checked_grant.signer(), custodian);
        let opened = hpke::open_with_secret(
            &rig.secret("E", "secret"),
            &checked_grant.encapped_key(),
            &checked_grant.ciphertext(),
            &checked_grant.info(),
            b"",
        )
        .unwrap();
        assert_eq!(
            checked_grant.finish_open(Some(opened.to_vec())).unwrap(),
            EPOCH_2_KEY.to_vec()
        );
        let _ = case;
    }
    // The provider was asked with the request's own sign request.
    let asked = rig.keys.requests.lock().unwrap();
    assert!(
        asked
            .iter()
            .all(|r| r.purpose == SigningPurpose::UnlockGrant && r.body_json.is_some())
    );
}

/// Features `test-vectors`: the custodians' grants rebuilt byte for byte
/// from the vector's `ikm_e`, finished with the vector's signature.
#[cfg(feature = "test-vectors")]
#[test]
fn the_custodians_grants_are_rebuilt_byte_for_byte() {
    let rig = Rig::load();
    let (statement, signature) = rig.request("for-epoch-2");
    let at7 = rig.lists[&7].clone();
    for (name, custodian) in [("by-dev-mac", "dev-mac"), ("by-dev-phone", "dev-phone")] {
        let case = rig.grant(name);
        let checked = unlock_check_request(
            at7.clone(),
            custodian.into(),
            Some(rig.json(&format!("e2-{custodian}"))),
            statement.clone(),
            signature.clone(),
            CHECK_NOW,
            UnlockMode::Prompt,
        )
        .unwrap();
        let request = UnlockGrantRequest::with_ikm(
            at7.clone(),
            checked,
            EPOCH_2_KEY.to_vec(),
            CHECK_NOW,
            custodian.into(),
            unhex(&s(&case["details"]["ikm_e"])),
        )
        .unwrap();
        assert_eq!(
            hex(&request.statement_bytes()),
            s(&case["details"]["statement"])
        );
        let wire = request
            .finish(
                unhex(&s(&case["details"]["signature"])),
                vec![UnlockConfirmation::Fresh],
                at7.clone(),
                CHECK_NOW,
            )
            .unwrap();
        assert_eq!(wire, wire_of(&case["wire"]), "{name}");
    }
}

/// `finish` after the prompt: the owner's confirmations must be the
/// verdict's; the checks run again at the list and clock then, a refusal
/// carrying the `denied` to send; a signature that isn't the custodian's,
/// or a provider that declines, releases nothing.
#[test]
fn a_grant_is_released_only_if_it_still_holds_after_the_prompt() {
    let rig = Rig::load();
    let (statement, signature) = rig.request("for-epoch-2");
    let at7 = rig.lists[&7].clone();
    let checked = unlock_check_request(
        at7.clone(),
        "dev-mac".into(),
        Some(rig.json("e2-dev-mac")),
        statement.clone(),
        signature,
        CHECK_NOW,
        UnlockMode::Prompt,
    )
    .unwrap();
    let request = UnlockGrantRequest::new(
        at7.clone(),
        checked.clone(),
        EPOCH_2_KEY.to_vec(),
        CHECK_NOW,
        "dev-mac".into(),
    )
    .unwrap();
    let signed = rig.provider().sign(request.sign_request()).unwrap();
    // Not the confirmations the verdict asks.
    for confirmed in [
        vec![],
        vec![UnlockConfirmation::Fresh, UnlockConfirmation::StaleKey],
    ] {
        let (code, _, denied) = custody(
            request
                .finish(signed.clone(), confirmed, at7.clone(), CHECK_NOW)
                .unwrap_err(),
        );
        assert_eq!((code.as_str(), denied), ("confirmations", None));
    }
    // The request's time is 300 s and 1 ms away once the owner answers.
    let (code, _, denied) = custody(
        request
            .finish(
                signed.clone(),
                vec![UnlockConfirmation::Fresh],
                at7.clone(),
                CHECK_NOW + 310_000,
            )
            .unwrap_err(),
    );
    assert_eq!(code, "time");
    assert_eq!(denied.unwrap().code, UnlockDeniedCode::Time);
    // dev-phone was demoted at 8: at the list after the prompt, dev-mac's
    // standing still holds; a custodian demoted is refused.
    let phone = unlock_check_request(
        at7.clone(),
        "dev-phone".into(),
        Some(rig.json("e2-dev-phone")),
        statement.clone(),
        rig.request("for-epoch-2").1,
        CHECK_NOW,
        UnlockMode::Prompt,
    )
    .unwrap();
    let phone_request = UnlockGrantRequest::new(
        at7.clone(),
        phone,
        EPOCH_2_KEY.to_vec(),
        CHECK_NOW,
        "dev-phone".into(),
    )
    .unwrap();
    let phone_signed = rig.provider().sign(phone_request.sign_request()).unwrap();
    let (code, _, denied) = custody(
        phone_request
            .finish(
                phone_signed,
                vec![UnlockConfirmation::Fresh],
                rig.lists[&8].clone(),
                CHECK_NOW,
            )
            .unwrap_err(),
    );
    assert_eq!(code, "not_a_custodian");
    assert_eq!(denied.unwrap().code, UnlockDeniedCode::NotACustodian);
    // Another key's signature.
    let mut forged = signed.clone();
    forged[5] ^= 1;
    let (code, _, denied) = custody(
        request
            .finish(
                forged,
                vec![UnlockConfirmation::Fresh],
                at7.clone(),
                CHECK_NOW,
            )
            .unwrap_err(),
    );
    assert_eq!((code.as_str(), denied), ("bad_signature", None));
    // The key isn't the held copy's: refused before anything is sealed.
    let (code, _, denied) = custody(
        UnlockGrantRequest::new(
            at7.clone(),
            checked.clone(),
            vec![0xee; 32],
            CHECK_NOW,
            "dev-mac".into(),
        )
        .err()
        .unwrap(),
    );
    assert_eq!(code, "no_custody");
    assert!(denied.is_some());
    // The owner cancels: `cancelled` (answer nothing); a provider that
    // fails: `signing_failed`. Nothing released either way.
    struct Declines(bool);
    impl AppKeyProvider for Declines {
        fn public_key(&self, _: String) -> Result<PublicKeyData, ProviderError> {
            Err(ProviderError::UnknownKey)
        }
        fn sign(&self, _: SignRequest) -> Result<Vec<u8>, ProviderError> {
            if self.0 {
                Err(ProviderError::Cancelled {
                    reason: "the owner cancelled".into(),
                })
            } else {
                Err(ProviderError::Failed {
                    reason: "the key store failed".into(),
                })
            }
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
    for (cancels, want) in [(true, "cancelled"), (false, "signing_failed")] {
        let (code, _, denied) = custody(
            sign_unlock_grant(
                Arc::new(Declines(cancels)),
                request.clone(),
                vec![UnlockConfirmation::Fresh],
                at7.clone(),
                Arc::new(Fixed(CHECK_NOW)),
            )
            .unwrap_err(),
        );
        assert_eq!((code.as_str(), denied), (want, None));
    }
    // The clock is read after the provider returned: a host removed (head
    // 10) meanwhile is never released to.
    let (code, _, denied) = custody(
        sign_unlock_grant(
            rig.provider(),
            request,
            vec![UnlockConfirmation::Fresh],
            rig.lists[&10].clone(),
            Arc::new(Fixed(CHECK_NOW)),
        )
        .unwrap_err(),
    );
    assert_eq!(code, "no_custody");
    assert!(denied.is_some());
}

/// The stale-key path: a copy beyond W, the verdict's two confirmations and
/// its facts in the sign request's `body_json`.
#[test]
fn a_stale_key_prompt_names_its_facts() {
    let rig = Rig::load();
    let case = rig
        .cases("request_checks")
        .iter()
        .find(|c| c["name"] == "stale-key-confirmation")
        .unwrap()
        .clone();
    let (statement, signature) = rig.request(&s(&case["request"]));
    let now = custodian_now(u(&case["custodian_wall"]), u(&case["custodian_high_water"]));
    let held = rig.json(&s(&case["held"]));
    let log = rig.list(&case["head"]);
    let checked = unlock_check_request(
        log.clone(),
        s(&case["custodian"]),
        Some(held.clone()),
        statement,
        signature,
        now,
        UnlockMode::Stale,
    )
    .unwrap();
    let key = unhex(&s(
        &rig.objects[&s(&case["held"])]["details"]["storage_key"],
    ));
    let request =
        UnlockGrantRequest::new(log.clone(), checked, key, now, s(&case["custodian"])).unwrap();
    assert_eq!(
        request.confirmations(),
        vec![UnlockConfirmation::Fresh, UnlockConfirmation::StaleKey]
    );
    let facts = request.stale_key().unwrap();
    let expect = &case["expect"];
    assert_eq!(
        (facts.days, facts.host.as_str(), facts.date.as_str()),
        (
            u(&expect["days"]),
            s(&expect["host"]).as_str(),
            s(&expect["date"]).as_str()
        )
    );
    let body: Value =
        serde_json::from_str(request.sign_request().body_json.as_deref().unwrap()).unwrap();
    assert_eq!(body["confirmations"], json!(["fresh", "stale_key"]));
    assert_eq!(
        body["stale_key"],
        json!({"days": facts.days, "host": facts.host, "date": facts.date})
    );
    // The owner gave only the first: nothing released.
    let signed = rig.provider().sign(request.sign_request()).unwrap();
    assert_eq!(
        custody(
            request
                .finish(
                    signed.clone(),
                    vec![UnlockConfirmation::Fresh],
                    log.clone(),
                    now
                )
                .unwrap_err()
        )
        .0,
        "confirmations"
    );
    assert!(
        request
            .finish(
                signed,
                vec![UnlockConfirmation::Fresh, UnlockConfirmation::StaleKey],
                log,
                now
            )
            .is_ok()
    );
}

// ------------------------------------------------------------------- ops

/// The ops' messages: a denial's rules, a grant's wire, the readers.
#[test]
fn the_ops_messages() {
    let rig = Rig::load();
    let id = "aaaaaaaa-0000-4000-8000-0000000000d3";
    let unlock_id = "3f2a9c4e-8b1d-4e6f-9a7b-2c5d8e1f4a6b";
    assert!(unlock_allowed(vec!["host.unlock".into()]));
    assert!(!unlock_allowed(vec!["host.delegated".into()]));
    let get: Value =
        serde_json::from_str(&unlock_get_message(id.into(), unlock_id.into()).unwrap()).unwrap();
    assert_eq!(
        get,
        json!({"type": "session", "data": {"v": 1, "op": "unlock_get", "id": id, "unlock_id": unlock_id}})
    );
    let denied = unlock_denied(UnlockDeniedCode::OwnerDenied, "the owner denied".into()).unwrap();
    let revoked = UnlockDenied {
        revoked: Some(true),
        ..denied.clone()
    };
    let message = unlock_answer_message(
        id.into(),
        unlock_id.into(),
        UnlockAnswerBody::Denied { denied: revoked },
    )
    .unwrap();
    assert!(message.contains("\"revoked\":true"));
    for reason in ["", " ", "a\nb", &"r".repeat(257)] {
        assert_eq!(
            code(&unlock_denied(UnlockDeniedCode::Time, reason.into()).unwrap_err()),
            "malformed",
            "{reason:?}"
        );
        let bad = UnlockDenied {
            reason: reason.into(),
            ..denied.clone()
        };
        assert!(
            unlock_answer_message(
                id.into(),
                unlock_id.into(),
                UnlockAnswerBody::Denied { denied: bad }
            )
            .is_err()
        );
    }
    let bad_held = UnlockDenied {
        held: Some(UnlockHeldKid {
            storage_kid: "4E5F6A7B".into(),
            epoch: 1,
        }),
        ..denied
    };
    assert!(
        unlock_answer_message(
            id.into(),
            unlock_id.into(),
            UnlockAnswerBody::Denied { denied: bad_held }
        )
        .is_err()
    );
    let grant = wire_of(&rig.grant("by-dev-mac")["wire"]);
    let message = unlock_answer_message(
        id.into(),
        unlock_id.into(),
        UnlockAnswerBody::Grant { grant },
    )
    .unwrap();
    let value: Value = serde_json::from_str(&message).unwrap();
    assert_eq!(value["data"]["grant"], rig.grant("by-dev-mac")["wire"]);
    assert!(
        unlock_answer_message(
            "not-a-uuid".into(),
            unlock_id.into(),
            UnlockAnswerBody::Grant {
                grant: wire_of(&rig.grant("by-dev-mac")["wire"])
            }
        )
        .is_err()
    );
}

// ---------------------------------------------------------------- hints

/// The file's `unlock_hints`: verified by both verifiers at head 7, the
/// opens opened by their custodian (the request's hash), kept by a book
/// (a resolved hint dominating), their ack entries.
#[test]
fn the_custody_files_hints() {
    let rig = Rig::load();
    let at7 = rig.lists[&7].clone();
    let cases = rig.cases("unlock_hints");
    assert_eq!(cases.len(), 3);
    let book = PushHintBook::new();
    let mut opens = Vec::new();
    for case in cases {
        let json_ = case["object"].to_string();
        let created_at = u(&case["object"]["body"]["created_at"]);
        for verifier in [PushVerifier::Client, PushVerifier::Relay] {
            verify_unlock_hint(json_.clone(), at7.clone(), created_at, verifier).unwrap();
        }
        let hint =
            verify_unlock_hint(json_, at7.clone(), created_at, PushVerifier::Client).unwrap();
        hint.check_sealed().unwrap();
        assert_eq!(
            hint.unlock().unlock_id,
            s(&case["object"]["body"]["unlock_id"])
        );
        let ack: Value = serde_json::from_str(&hint.ack_json()).unwrap();
        assert_eq!(ack["kind"], "unlock_requested");
        match hint.state() {
            UnlockHintStateInfo::Open { device_id, .. } => {
                let plain = hint
                    .open(
                        rig.provider(),
                        format!("{device_id}/enc"),
                        device_id.clone(),
                    )
                    .unwrap();
                assert_eq!(
                    format!(r#"{{"request_hash":"{}"}}"#, plain.request_hash),
                    s(&case["details"]["plain_jcs"])
                );
                let other = if device_id == "dev-mac" {
                    "dev-phone"
                } else {
                    "dev-mac"
                };
                assert_eq!(
                    code(
                        &hint
                            .open(rig.provider(), format!("{other}/enc"), other.into())
                            .unwrap_err()
                    ),
                    "malformed"
                );
                assert_eq!(
                    book.offer_unlock(hint.clone()).unwrap(),
                    HintOffer::Accepted
                );
                assert_eq!(book.offer_unlock(hint).unwrap(), HintOffer::Idempotent);
                opens.push(device_id);
            }
            UnlockHintStateInfo::Resolved { reason, .. } => {
                assert_eq!(reason, UnlockReason::Granted);
                assert_eq!(
                    book.offer_unlock(hint.clone()).unwrap(),
                    HintOffer::Accepted
                );
                assert!(book.is_unlock_resolved(hint.unlock()).unwrap());
            }
        }
    }
    let custodians: Vec<String> = custody_custodians(at7)
        .into_iter()
        .map(|c| c.device_id)
        .collect();
    assert_eq!(opens, custodians);
    let _ = &rig.entries;
}

/// A provider must refuse an `UnlockGrant` sign request without
/// `body_json` (it couldn't know which confirmations to ask): this test's
/// provider does, as an app's must. The core's own request always carries
/// the body (`sign_unlock_grant` succeeds through it); `describe()` of a
/// bare `atem-unlock-grant-v2` input carries none, and is refused.
#[test]
fn a_bodyless_unlock_grant_request_is_refused_by_the_provider() {
    struct Strict(Arc<Keys>);
    impl AppKeyProvider for Strict {
        fn public_key(&self, key_id: String) -> Result<PublicKeyData, ProviderError> {
            self.0.public_key(key_id)
        }
        fn sign(&self, request: SignRequest) -> Result<Vec<u8>, ProviderError> {
            if request.purpose == SigningPurpose::UnlockGrant {
                let Some(body) = request.body_json.as_deref() else {
                    return Err(ProviderError::Cancelled {
                        reason: "an unlock grant without its confirmations".into(),
                    });
                };
                let body: Value = serde_json::from_str(body).unwrap();
                assert!(body["confirmations"].is_array());
            }
            self.0.sign(request)
        }
        fn x25519(&self, key_id: String, peer: Vec<u8>) -> Result<Vec<u8>, ProviderError> {
            self.0.x25519(key_id, peer)
        }
        fn hpke_open(
            &self,
            key_id: String,
            enc: Vec<u8>,
            ct: Vec<u8>,
            info: Vec<u8>,
            aad: Vec<u8>,
        ) -> Result<Vec<u8>, ProviderError> {
            self.0.hpke_open(key_id, enc, ct, info, aad)
        }
    }
    let rig = Rig::load();
    let strict = Arc::new(Strict(rig.keys.clone()));
    let (statement, signature) = rig.request("for-epoch-2");
    let at7 = rig.lists[&7].clone();
    let checked = unlock_check_request(
        at7.clone(),
        "dev-mac".into(),
        Some(rig.json("e2-dev-mac")),
        statement,
        signature,
        CHECK_NOW,
        UnlockMode::Prompt,
    )
    .unwrap();
    let request = UnlockGrantRequest::new(
        at7.clone(),
        checked,
        EPOCH_2_KEY.to_vec(),
        CHECK_NOW,
        "dev-mac".into(),
    )
    .unwrap();
    assert!(
        sign_unlock_grant(
            strict.clone(),
            request.clone(),
            vec![UnlockConfirmation::Fresh],
            at7,
            Arc::new(Fixed(CHECK_NOW)),
        )
        .is_ok()
    );
    let bytes = request.statement_bytes();
    let fields = dec(&bytes).unwrap();
    let bare = atem_client_ffi::provider::sign_request(
        &KeyId::new("dev-mac"),
        &SigningInput::fields(SignLabel::UnlockGrantV2, &fields[1..]),
    );
    assert_eq!(
        (bare.purpose, bare.body_json.as_deref()),
        (SigningPurpose::UnlockGrant, None)
    );
    assert!(matches!(
        strict.sign(bare),
        Err(ProviderError::Cancelled { .. })
    ));
}
