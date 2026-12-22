//! K rotation v2 through the bindings (`atem_client_ffi::account_key`,
//! `atem_client_ffi::push`'s `key_needed` hint; e2e-encryption.md "K
//! rotation v2 (#234)"), over `keys/keys-v1.json` and
//! `r9-vectors-push-hint`'s `key_*` entries: a manager's
//! `KeyStatementRequest` (purpose `KeyState` or `KeyGrant`, both routine:
//! no confirmation) and synchronous signer, its refusals before any
//! signature as `AtemError::Keys{code, detail}`, a state judged against a
//! `MembershipLog` at each head, the `host.keys` messages built and read,
//! the migration report, and every `key_needed` hint verified, opened and
//! booked (and, features `host` and `test-vectors`, rebuilt byte for byte).
#![cfg(feature = "uniffi")]

use std::sync::Arc;

use atem_client::provider::{KeyId, KeyProvider as _};
use atem_client::{SignLabel, SigningInput, SoftwareKeys};
use atem_client_ffi::AtemError;
use atem_client_ffi::account_key::*;
use atem_client_ffi::log::MembershipLog;
use atem_client_ffi::provider::{AppKeyProvider, ProviderError};
use atem_client_ffi::push::{
    KeyHintStateInfo, PushHintBook, verify_key_hint, verify_push_hint, verify_unlock_hint,
};
use atem_client_ffi::types::{
    HintOffer, HostClock, PublicKeyData, PushVerifier, SignRequest, SigningPurpose,
};
use serde_json::Value;

fn keys_file() -> Value {
    serde_json::from_str(include_str!(
        "../../../designs/protocol/fixtures/keys/keys-v1.json"
    ))
    .unwrap()
}

fn push_file() -> Value {
    serde_json::from_str(include_str!(
        "../../../designs/protocol/fixtures/r9-vectors-push-hint.json"
    ))
    .unwrap()
}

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

fn code(e: AtemError) -> String {
    match e {
        AtemError::Keys { code, .. } => code,
        other => panic!("not a Keys refusal: {other:?}"),
    }
}

/// A reader's refusal, by the bindings' one rule: `Invalid{not_strict_json}`
/// for JSON that isn't strict, `Keys{malformed}` for a shape it refuses.
fn assert_refusal(e: &AtemError, what: &str) {
    match e {
        AtemError::Keys { code, .. } => assert_eq!(code, "malformed", "{what}"),
        AtemError::Invalid { code, .. } => assert_eq!(code, "not_strict_json", "{what}"),
        other => panic!("{what}: {other:?}"),
    }
}

/// The keys chain at `seq`, as an app verifies it on the judge's clock.
fn log_at(f: &Value, seq: usize) -> Arc<MembershipLog> {
    MembershipLog::verify(
        s(&f["inputs"]["account_id"]),
        s(&f["inputs"]["genesis_hash"]),
        f["chain"].as_array().unwrap()[..seq]
            .iter()
            .map(|e| e["entry"].to_string())
            .collect(),
        HostClock {
            wall_ms: u(&f["inputs"]["judge_now"]),
            mono_ms: 1_000,
            boot_id: "boot-1".into(),
        },
    )
    .unwrap()
}

/// A software store as the app's provider: it signs the K statements, a
/// host's push hints and seals, and opens with X25519 keys.
struct Keys(SoftwareKeys);

impl Keys {
    fn provider(self: &Arc<Self>) -> Arc<dyn AppKeyProvider> {
        self.clone()
    }
}

fn input_of(input: &[u8]) -> SigningInput {
    let fields = atem_client::encoding::dec(input).unwrap();
    let label = [
        SignLabel::AccountStateV2,
        SignLabel::GrantV2,
        SignLabel::PushHint,
    ]
    .into_iter()
    .find(|l| l.as_str().as_bytes() == fields[0])
    .unwrap();
    SigningInput::fields(label, &fields[1..])
}

impl AppKeyProvider for Keys {
    fn public_key(&self, key_id: String) -> Result<PublicKeyData, ProviderError> {
        let key = self
            .0
            .public_key(&KeyId::new(key_id))
            .map_err(|_| ProviderError::UnknownKey)?;
        Ok((&key).into())
    }

    fn sign(&self, request: SignRequest) -> Result<Vec<u8>, ProviderError> {
        self.0
            .sign(&KeyId::new(request.key_id), &input_of(&request.input))
            .map_err(|_| ProviderError::UnknownKey)
    }

    fn x25519(&self, key_id: String, peer: Vec<u8>) -> Result<Vec<u8>, ProviderError> {
        let peer: [u8; 32] = peer.try_into().map_err(|_| ProviderError::UnknownKey)?;
        self.0
            .x25519(&KeyId::new(key_id), &peer)
            .map(|k| k.to_vec())
            .map_err(|_| ProviderError::UnknownKey)
    }

    fn hpke_open(
        &self,
        key_id: String,
        enc: Vec<u8>,
        ct: Vec<u8>,
        info: Vec<u8>,
        aad: Vec<u8>,
    ) -> Result<Vec<u8>, ProviderError> {
        self.0
            .hpke_open(&KeyId::new(key_id), &enc, &ct, &info, &aad)
            .map(|p| p.to_vec())
            .map_err(|_| ProviderError::OpenFailed)
    }
}

fn secret(text: &str) -> [u8; 32] {
    unhex(text).try_into().unwrap()
}

/// The managers' keys and host-a's device key, from the file's inputs.
fn store(f: &Value) -> Arc<Keys> {
    let mut keys = SoftwareKeys::new();
    for (name, k) in f["inputs"]["keys"].as_object().unwrap() {
        match k.get("auth_alg").and_then(Value::as_str) {
            Some("p256") => keys
                .insert_p256(
                    KeyId::new(format!("{name}/auth")),
                    &secret(&s(&k["auth_secret"])),
                )
                .unwrap(),
            Some("ed25519") => keys.insert_ed25519(
                KeyId::new(format!("{name}/auth")),
                &secret(&s(&k["auth_secret"])),
            ),
            _ => {}
        }
        if let Some(enc) = k.get("enc_secret") {
            keys.insert_x25519(KeyId::new(format!("{name}/enc")), &secret(&s(enc)));
        }
    }
    keys.insert_x25519(
        KeyId::new("host-a/device"),
        &secret(&s(&f["inputs"]["host"]["device_secret"])),
    );
    Arc::new(Keys(keys))
}

fn record<'a>(f: &'a Value, name: &str) -> &'a Value {
    ["statements", "grants"]
        .iter()
        .flat_map(|k| f[*k].as_array().unwrap())
        .find(|r| r["name"] == name)
        .unwrap()
}

fn host(f: &Value) -> KeyHost {
    KeyHost {
        device_id: s(&f["inputs"]["host"]["device_id"]),
        device_pub: unhex(&s(&f["inputs"]["host"]["device_pub"])),
    }
}

fn k(f: &Value, kid: &str) -> Vec<u8> {
    unhex(&s(&f["inputs"]["k"][kid]["secret"]))
}

const KID1: &str = "b982533d";
const KID2: &str = "7a3c9e10";

/// A manager's states, built and signed through the binding at the heads
/// where it signs, are the vectors' byte for byte; its signing request
/// is routine (`KeyState`, no confirmation: owner decision 2026-12-20).
#[test]
fn a_managers_states_are_the_vectors() {
    let f = keys_file();
    let store = store(&f);
    for (name, head, signer, mode, kid) in [
        ("S1", 8, "dev-mac", KeyModeKind::Enabling, KID1),
        ("S2", 8, "dev-mac", KeyModeKind::On, KID1),
        ("S4", 11, "dev-mac", KeyModeKind::Enabling, KID2),
        ("S5", 11, "dev-mac", KeyModeKind::On, KID2),
        ("S6", 11, "dev-laptop", KeyModeKind::Enabling, KID2),
    ] {
        let request = key_state_request(log_at(&f, head), signer.into(), mode, kid.into()).unwrap();
        let KeyStatementInfo::State { fields } = request.statement() else {
            panic!("a state")
        };
        assert_eq!(
            (fields.signer.as_str(), fields.mode, fields.kid.as_str()),
            (signer, mode, kid)
        );
        let sign = request.signing_request(format!("{signer}/auth"));
        assert_eq!(sign.purpose, SigningPurpose::KeyState);
        assert!(!sign.fresh_confirmation);
        assert_eq!(sign.label, "atem-account-state-v2");
        assert_eq!(sign.input, request.statement_bytes());
        assert_eq!(sign.body_json, None);
        let KeySigned::State { state } =
            sign_key_statement(store.provider(), format!("{signer}/auth"), request.clone())
                .unwrap()
        else {
            panic!("a state")
        };
        let r = record(&f, name);
        assert_eq!(state.statement, unhex(&s(&r["statement_hex"])), "{name}");
        assert_eq!(state.signature, unhex(&s(&r["signature_hex"])), "{name}");
        // `finish` takes the signature as the provider gave it.
        let KeySigned::State { state: again } = request.finish(state.signature.clone()).unwrap()
        else {
            panic!()
        };
        assert_eq!(again, state);
        assert_eq!(
            key_state_to_json(state.clone()).unwrap(),
            atem_client::canonical::jcs(&r["wire"]).unwrap()
        );
        assert_eq!(key_state_parse(state.statement).unwrap(), fields);
    }
}

/// A manager's grant: sealed to the host's device key with a fresh
/// ephemeral, routine (`KeyGrant`), opening to the kid's `K` with the
/// host's key; with the vectors' ephemeral (feature `test-vectors`), the
/// vectors' grant byte for byte.
#[test]
fn a_managers_grants() {
    let f = keys_file();
    let store = store(&f);
    let log = log_at(&f, 11);
    let request = key_grant_request(
        log.clone(),
        "dev-mac".into(),
        host(&f),
        KID2.into(),
        k(&f, KID2),
    )
    .unwrap();
    let sign = request.signing_request("dev-mac/auth".into());
    assert_eq!(sign.purpose, SigningPurpose::KeyGrant);
    assert!(!sign.fresh_confirmation);
    assert_eq!(sign.label, "atem-grant-v2");
    let KeySigned::Grant { grant } =
        sign_key_statement(store.provider(), "dev-mac/auth".into(), request.clone()).unwrap()
    else {
        panic!("a grant")
    };
    let fields = key_grant_parse(grant.statement.clone()).unwrap();
    assert_eq!(
        (fields.device_id.as_str(), fields.kid.as_str()),
        ("host-a", KID2)
    );
    assert_eq!(fields.device_pub, host(&f).device_pub);
    let info = key_grant_info(
        fields.account,
        fields.device_id,
        fields.device_pub,
        fields.kid,
    )
    .unwrap();
    let opened = atem_client::hpke::open_with_secret(
        &unhex(&s(&f["inputs"]["host"]["device_secret"]))
            .try_into()
            .unwrap(),
        &grant.encapped_key,
        &grant.ciphertext,
        &info,
        b"",
    )
    .unwrap();
    assert_eq!(*opened, k(&f, KID2));
    let json = key_grant_to_json(grant.clone()).unwrap();
    assert_eq!(key_grant_from_json(json).unwrap(), grant);
    #[cfg(feature = "test-vectors")]
    for (name, head, signer, kid) in [
        ("G1", 8, "dev-mac", KID1),
        ("G2", 11, "dev-mac", KID2),
        ("G3", 11, "dev-laptop", KID2),
        ("G10", 8, "dev-phone", KID1),
    ] {
        let r = record(&f, name);
        let request = key_grant_request_with_ikm(
            log_at(&f, head),
            signer.into(),
            host(&f),
            kid.into(),
            k(&f, kid),
            unhex(&s(&r["ikmE_hex"])),
        )
        .unwrap();
        let KeySigned::Grant { grant } =
            sign_key_statement(store.provider(), format!("{signer}/auth"), request).unwrap()
        else {
            panic!()
        };
        assert_eq!(
            key_grant_to_json(grant).unwrap(),
            atem_client::canonical::jcs(&r["wire"]).unwrap(),
            "{name}"
        );
    }
}

/// The builders refuse before any signature what a host would refuse.
#[test]
fn the_builders_refuse_as_a_host_would() {
    let f = keys_file();
    let at11 = log_at(&f, 11);
    let state = |log: &Arc<MembershipLog>, signer: &str, kid: &str| {
        key_state_request(log.clone(), signer.into(), KeyModeKind::On, kid.into())
            .err()
            .map(code)
    };
    assert_eq!(
        state(&at11, "dev-mac", KID1).as_deref(),
        Some("not_current_kid")
    );
    assert_eq!(
        state(&at11, "dev-mac", "00000000").as_deref(),
        Some("kid_not_listed")
    );
    assert_eq!(
        state(&at11, "dev-phone", KID2).as_deref(),
        Some("signer_not_manager")
    );
    assert_eq!(
        state(&at11, "dev-desk", KID2).as_deref(),
        Some("signer_not_p256")
    );
    assert_eq!(
        state(&at11, "dev-nobody", KID2).as_deref(),
        Some("signer_unknown")
    );
    assert_eq!(
        state(&log_at(&f, 7), "dev-mac", KID1).as_deref(),
        Some("kid_not_listed")
    );
    let other_host = KeyHost {
        device_id: "host-b".into(),
        ..host(&f)
    };
    assert_eq!(
        code(
            key_grant_request(
                at11.clone(),
                "dev-mac".into(),
                other_host,
                KID2.into(),
                k(&f, KID2)
            )
            .err()
            .unwrap()
        ),
        "mismatch"
    );
    let short = KeyHost {
        device_pub: vec![1; 31],
        ..host(&f)
    };
    assert_eq!(
        code(
            key_grant_request(
                at11.clone(),
                "dev-mac".into(),
                short,
                KID2.into(),
                k(&f, KID2)
            )
            .err()
            .unwrap()
        ),
        "malformed"
    );
    assert_eq!(
        code(
            key_grant_request(at11, "dev-mac".into(), host(&f), KID2.into(), vec![1; 31])
                .err()
                .unwrap()
        ),
        "malformed"
    );
}

/// Every state's judgement at every head (the host's steps 1 to 5), and the
/// order the log gives.
#[test]
fn every_state_judged_at_every_head() {
    let f = keys_file();
    let mut logs = std::collections::BTreeMap::new();
    for head in 7..=f["chain"].as_array().unwrap().len() {
        logs.insert(head.to_string(), log_at(&f, head));
    }
    for head in f["heads"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|h| u(&h["seq"]) >= 7)
    {
        let log = &logs[&head["seq"].to_string()];
        assert_eq!(
            key_current_kid(log.clone()),
            head["current_kid"].as_str().map(str::to_owned)
        );
        assert_eq!(
            key_listed_kids(log.clone()),
            head["listed"]
                .as_array()
                .unwrap()
                .iter()
                .map(s)
                .collect::<Vec<_>>()
        );
    }
    let mut judged = 0;
    for j in f["judgements"].as_array().unwrap() {
        if j["kind"] != "state" || !j["head"].is_u64() {
            continue;
        }
        let r = record(&f, &s(&j["item"]));
        let got = key_check_state(
            logs[&j["head"].to_string()].clone(),
            unhex(&s(&r["statement_hex"])),
            unhex(&s(&r["signature_hex"])),
        );
        match (got, j["code"].as_str()) {
            (Ok(_), None) => {}
            (Err(e), Some(want)) => assert_eq!(code(e), want, "{j}"),
            (other, _) => panic!("{j}: {other:?}"),
        }
        judged += 1;
    }
    assert!(judged > 100);
}

/// The `host.keys` messages: built here and read by the host's readers;
/// each of the vectors' `key_info` and `key_put_result` read (or refused)
/// by the binding's readers.
#[test]
fn the_key_ops() {
    let f = keys_file();
    let id = "aaaaaaaa-0000-4000-8000-0000000000f1".to_owned();
    assert!(keys_allowed(vec!["host.keys".into()]));
    assert!(!keys_allowed(vec!["host.unlock".into()]));
    let get = key_get_message(id.clone()).unwrap();
    assert_eq!(
        get,
        format!(r#"{{"data":{{"id":"{id}","op":"key_get","v":1}},"type":"session"}}"#)
    );
    let r4 = record(&f, "S4");
    let state = KeySignedState {
        statement: unhex(&s(&r4["statement_hex"])),
        signature: unhex(&s(&r4["signature_hex"])),
    };
    let grant = key_grant_from_json(record(&f, "G2")["wire"].to_string()).unwrap();
    let put = key_put_message(id.clone(), Some(state.clone()), vec![grant.clone()]).unwrap();
    assert!(atem_client::session::keys::KeyPut::decode(put.as_bytes()).is_ok());
    assert_eq!(
        code(key_put_message(id.clone(), None, vec![]).err().unwrap()),
        "malformed"
    );
    assert_eq!(
        code(
            key_put_message(id.clone(), None, vec![grant; 9])
                .err()
                .unwrap()
        ),
        "malformed"
    );
    assert_eq!(
        code(key_get_message("not-a-uuid".into()).err().unwrap()),
        "malformed"
    );
    for case in f["key_ops"]["key_info"].as_array().unwrap() {
        let read = key_info_read(s(&case["text"]));
        assert_eq!(
            read.is_ok(),
            case["valid"].as_bool().unwrap(),
            "key_info {}",
            case["name"]
        );
        if let Err(e) = &read {
            assert_refusal(e, &format!("key_info {}", case["name"]));
        }
        if let Ok(info) = read {
            assert_eq!(key_info_host(info.clone()).device_pub, host(&f).device_pub);
            assert_eq!(info.device_id, "host-a");
        }
    }
    for case in f["key_ops"]["key_put_result"].as_array().unwrap() {
        let read = key_put_result_read(s(&case["text"]));
        if let Err(e) = &read {
            assert_refusal(e, &format!("key_put_result {}", case["name"]));
        }
        assert_eq!(
            read.is_ok(),
            case["valid"].as_bool().unwrap(),
            "key_put_result {}",
            case["name"]
        );
    }
    let on = f["key_ops"]["key_info"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "on_needed")
        .unwrap();
    let info = key_info_read(s(&on["text"])).unwrap();
    assert_eq!(info.need, Some(KeyNeedKind::On));
    assert_eq!(info.state.unwrap().mode, KeyModeKind::Enabling);
    // The report it carries checks with the kid's K, for the enabling the
    // custodian expects (S4's).
    let report = info.migration.unwrap();
    let s4 = f["statements"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "S4")
        .unwrap();
    let check = |kid_k: &str, kid: &str, hash: String, report: KeyMigrationReport| {
        key_verify_migration_report(
            k(&f, kid_k),
            "acct-test-1".into(),
            "host-a".into(),
            kid.into(),
            hash,
            report,
        )
        .unwrap()
    };
    assert!(check(KID2, KID2, s(&s4["state_hash"]), report.clone()));
    assert!(!check(KID1, KID2, s(&s4["state_hash"]), report.clone()));
    assert!(!check(KID2, KID2, "00".repeat(32), report.clone()));
    assert!(!check(KID2, KID1, s(&s4["state_hash"]), report.clone()));
    // `remaining` is bound by the proof, and past 2^53-1 refused.
    let edited = KeyMigrationReport {
        remaining: 1,
        ..report.clone()
    };
    assert!(!check(KID2, KID2, s(&s4["state_hash"]), edited));
    let over = KeyMigrationReport {
        remaining: 1 << 53,
        ..report.clone()
    };
    assert!(
        key_verify_migration_report(
            k(&f, KID2),
            "acct-test-1".into(),
            "host-a".into(),
            KID2.into(),
            s(&s4["state_hash"]),
            over
        )
        .is_err()
    );
    // The one with rows left checks with its own count.
    let left = f["key_ops"]["key_info"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "migrating_with_rows_left")
        .unwrap();
    let left = key_info_read(s(&left["text"])).unwrap().migration.unwrap();
    assert_eq!(left.remaining, 37);
    assert!(check(KID2, KID2, s(&s4["state_hash"]), left));
    // A state hash that isn't 64 lowercase hex.
    assert!(
        key_verify_migration_report(
            k(&f, KID2),
            "acct-test-1".into(),
            "host-a".into(),
            KID2.into(),
            "zz".into(),
            report
        )
        .is_err()
    );
}

/// The migration reports, made with each `K` (host role and vectors only:
/// `key_migration_report` is never in an app package).
#[cfg(any(feature = "host", feature = "test-vectors"))]
#[test]
fn the_migration_reports_are_made() {
    let f = keys_file();
    for r in f["migration_reports"]["reports"].as_array().unwrap() {
        let made = key_migration_report(
            k(&f, &s(&r["kid"])),
            s(&r["account"]),
            s(&r["device_id"]),
            s(&r["kid"]),
            s(&r["state_hash"]),
            r["remaining"].as_u64().unwrap(),
        )
        .unwrap();
        assert_eq!(made.key_proof, s(&r["key_proof"]));
        assert_eq!(made.remaining, r["remaining"].as_u64().unwrap());
    }
}

/// The migration reports checked as the file says.
#[test]
fn the_migration_reports_are_checked() {
    let f = keys_file();
    for c in f["migration_reports"]["checks"].as_array().unwrap() {
        let r = f["migration_reports"]["reports"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == c["report"])
            .unwrap();
        let report = KeyMigrationReport {
            kid: s(&r["kid"]),
            state_hash: s(&r["state_hash"]),
            remaining: c["remaining"].as_u64().unwrap(),
            key_proof: s(&r["key_proof"]),
        };
        assert_eq!(
            key_verify_migration_report(
                k(&f, &s(&c["k_kid"])),
                s(&c["account"]),
                s(&c["device_id"]),
                s(&c["kid"]),
                s(&c["state_hash"]),
                report
            )
            .unwrap(),
            c["verified"].as_bool().unwrap(),
            "{c}"
        );
    }
}

/// Log L, the push-hint file's verifier log (the keys chain's first six
/// entries are log L's).
fn log_l(now: u64) -> Arc<MembershipLog> {
    let keys = keys_file();
    MembershipLog::verify(
        s(&keys["inputs"]["account_id"]),
        s(&keys["inputs"]["genesis_hash"]),
        keys["chain"].as_array().unwrap()[..6]
            .iter()
            .map(|e| e["entry"].to_string())
            .collect(),
        HostClock {
            wall_ms: now,
            mono_ms: 1_000,
            boot_id: "boot-1".into(),
        },
    )
    .unwrap()
}

/// `r9-vectors-push-hint`'s key entries: every hint verified by a client
/// and by the relay, opened by its custodian only, booked (a resolved
/// dominating its need's opens); each kind's verifier refusing the others.
#[test]
fn the_key_needed_hints() {
    let f = push_file();
    let now = u(&f["verifier_now"]);
    let log = log_l(now);
    let mut keys = SoftwareKeys::new();
    for (device, hex) in f["recipient_secrets"].as_object().unwrap() {
        keys.insert_x25519(KeyId::new(format!("{device}/enc")), &secret(&s(hex)));
    }
    let store = Arc::new(Keys(keys));
    let hints = f["key_needed"].as_array().unwrap();
    let acks = f["key_needed_acks"].as_array().unwrap();
    let details = f["key_needed_details"].as_array().unwrap();
    for ((wire, ack), d) in hints.iter().zip(acks).zip(details) {
        for verifier in [PushVerifier::Client, PushVerifier::Relay] {
            let hint = verify_key_hint(wire.to_string(), log.clone(), now, verifier).unwrap();
            hint.check_sealed().unwrap();
            assert_eq!(hint.ack_json(), atem_client::canonical::jcs(ack).unwrap());
            assert_eq!(hint.expires_at() - hint.created_at(), 900_000);
            if let KeyHintStateInfo::Open { device_id, .. } = hint.state() {
                let plain = hint
                    .open(
                        store.provider(),
                        format!("{device_id}/enc"),
                        device_id.clone(),
                    )
                    .unwrap();
                let need = match plain.need {
                    KeyNeedKind::Grant => "grant",
                    KeyNeedKind::State => "state",
                    KeyNeedKind::On => "on",
                };
                assert_eq!(
                    s(&d["plain_jcs"]),
                    format!(r#"{{"kid":"{}","need":"{need}"}}"#, plain.kid)
                );
            }
        }
        // Another kind's verifiers refuse it.
        assert_eq!(
            verify_push_hint(wire.to_string(), log.clone(), now, PushVerifier::Client)
                .err()
                .map(|e| e.code())
                .as_deref(),
            Some("malformed")
        );
        assert_eq!(
            verify_unlock_hint(wire.to_string(), log.clone(), now, PushVerifier::Client)
                .err()
                .map(|e| e.code())
                .as_deref(),
            Some("malformed")
        );
    }
    let hint = |i: usize| {
        verify_key_hint(hints[i].to_string(), log.clone(), now, PushVerifier::Client).unwrap()
    };
    let book = PushHintBook::new();
    assert_eq!(book.offer_key(hint(0)).unwrap(), HintOffer::Accepted);
    assert_eq!(book.offer_key(hint(0)).unwrap(), HintOffer::Idempotent);
    assert!(!book.is_key_resolved(hint(0).need()).unwrap());
    assert_eq!(book.offer_key(hint(3)).unwrap(), HintOffer::Accepted);
    assert!(book.is_key_resolved(hint(0).need()).unwrap());
    assert_eq!(
        book.offer_key(hint(1)).unwrap(),
        HintOffer::IgnoredAfterResolved
    );
    for c in f["key_needed_invalid"].as_array().unwrap() {
        let at = u(&c["now"]);
        let got = verify_key_hint(c["hint"].to_string(), log.clone(), at, PushVerifier::Client)
            .and_then(|h| {
                let b = PushHintBook::new();
                for i in c["book"].as_array().unwrap() {
                    b.offer_key(
                        verify_key_hint(
                            hints[u(i) as usize].to_string(),
                            log.clone(),
                            at,
                            PushVerifier::Client,
                        )
                        .unwrap(),
                    )
                    .unwrap();
                }
                b.offer_key(h)
            });
        let got = match got {
            Ok(_) => "accepted".to_owned(),
            Err(e) => e.code(),
        };
        assert_eq!(got, s(&c["client"]), "{}", c["name"]);
    }
}

/// Host role: every hint rebuilt byte for byte from its ephemeral.
#[cfg(all(feature = "host", feature = "test-vectors"))]
#[test]
fn the_hosts_key_hints_are_the_vectors() {
    use atem_client_ffi::push::{
        KeyNeedRef, KeyPlainInfo, KeyReason, sign_key_hint_with_ikm, sign_key_resolved_hint,
    };
    use atem_client_ffi::types::KeyAlg;
    let f = push_file();
    let keys: Value = serde_json::from_str(include_str!(
        "../../../designs/protocol/fixtures/r9-vectors-keys.json"
    ))
    .unwrap();
    let mut soft = SoftwareKeys::new();
    soft.insert_ed25519(
        KeyId::new("host-a/host_key"),
        &secret(&s(&keys["keys"]["host-a"]["host_key"]["secret_hex"])),
    );
    let store = Arc::new(Keys(soft));
    let details = f["key_needed_details"].as_array().unwrap();
    for (wire, d) in f["key_needed"].as_array().unwrap().iter().zip(details) {
        let body = &wire["body"];
        let need = KeyNeedRef {
            account_id: s(&body["account_id"]),
            genesis_hash: s(&body["genesis_hash"]),
            host_id: s(&body["host_id"]),
            host_trust_gen: u(&body["host_trust_gen"]),
            need_id: s(&body["need_id"]),
        };
        let json = if body["state"] == "open" {
            let device = s(&d["device_id"]);
            let plain: Value = serde_json::from_str(&s(&d["plain_jcs"])).unwrap();
            sign_key_hint_with_ikm(
                store.provider(),
                "host-a/host_key".into(),
                need,
                u(&body["created_at"]),
                u(&body["expires_at"]),
                device.clone(),
                PublicKeyData {
                    alg: KeyAlg::X25519,
                    raw: unhex(&s(&keys["keys"][&device]["enc"]["pub_hex"])),
                },
                KeyPlainInfo {
                    kid: s(&plain["kid"]),
                    need: match plain["need"].as_str().unwrap() {
                        "grant" => KeyNeedKind::Grant,
                        "state" => KeyNeedKind::State,
                        _ => KeyNeedKind::On,
                    },
                },
                unhex(&s(&d["ikmE_hex"])),
            )
            .unwrap()
        } else {
            sign_key_resolved_hint(
                store.provider(),
                "host-a/host_key".into(),
                need,
                u(&body["created_at"]),
                u(&body["expires_at"]),
                if body["reason"] == "applied" {
                    KeyReason::Applied
                } else {
                    KeyReason::Ended
                },
                u(&body["resolved_at"]),
            )
            .unwrap()
        };
        assert_eq!(json, atem_client::canonical::jcs(wire).unwrap());
    }
}
