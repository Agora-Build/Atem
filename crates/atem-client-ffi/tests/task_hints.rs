//! `r9-vectors-push-hint`'s task part through the bindings
//! (designs/offline-tasks.md §4.4, feature `host.task_hints`): every
//! `task_status` hint verified by a client and by the relay through the one
//! entry point (`verify_push_hint`), its state, task, ack entry and sealed
//! part, opened by its sender only; each refused case's codes from the
//! verifier and `PushHintBook::offer`; each sequence's verdicts (a task's
//! later hint dominating its earlier one); the facts a sender refuses at
//! open; the unlock verifier refusing a task hint; the ack entries that
//! don't read.
#![cfg(feature = "uniffi")]

use std::sync::Arc;

use atem_client::{KeyId, KeyProvider as _, SoftwareKeys};
use atem_client_ffi::AtemError;
use atem_client_ffi::log::MembershipLog;
use atem_client_ffi::provider::{AppKeyProvider, ProviderError};
use atem_client_ffi::push::{
    PushHintBook, parse_push_ack, push_ack_message, verify_push_hint, verify_unlock_hint,
};
use atem_client_ffi::types::{
    HintContent, HintOffer, HintStateInfo, HostClock, PublicKeyData, PushVerifier, SignRequest,
};
use serde_json::{Value, json};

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
    e.code()
}

fn file() -> Value {
    serde_json::from_str(include_str!(
        "../../../designs/protocol/fixtures/r9-vectors-push-hint.json"
    ))
    .unwrap()
}

fn log_file() -> Value {
    serde_json::from_str(include_str!(
        "../../../designs/protocol/fixtures/r9-vectors-membership-log.json"
    ))
    .unwrap()
}

/// Log L (E1 to E6).
fn log_l() -> Arc<MembershipLog> {
    let m = log_file();
    let entries: Vec<String> = m["log"].as_array().unwrap()[..6]
        .iter()
        .map(|v| v["entry"].to_string())
        .collect();
    MembershipLog::verify(
        s(&m["account_id"]),
        s(&m["genesis_hash"]),
        entries,
        HostClock {
            wall_ms: 1_793_264_000_000,
            mono_ms: 1_000,
            boot_id: "boot-1".into(),
        },
    )
    .unwrap()
}

/// The senders' `enc` keys (the file's `recipient_secrets`).
struct Keys(SoftwareKeys);

impl AppKeyProvider for Keys {
    fn public_key(&self, key_id: String) -> Result<PublicKeyData, ProviderError> {
        Ok((&self
            .0
            .public_key(&KeyId::new(key_id))
            .map_err(|_| ProviderError::UnknownKey)?)
            .into())
    }
    fn sign(&self, _: SignRequest) -> Result<Vec<u8>, ProviderError> {
        Err(ProviderError::UnknownKey)
    }
    fn x25519(&self, _: String, _: Vec<u8>) -> Result<Vec<u8>, ProviderError> {
        Err(ProviderError::UnknownKey)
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

fn keys() -> Arc<dyn AppKeyProvider> {
    let f = file();
    let mut keys = SoftwareKeys::new();
    for device in ["dev-mac", "dev-phone"] {
        keys.insert_x25519(
            KeyId::new(format!("{device}/enc")),
            &unhex(&s(&f["recipient_secrets"][device]))
                .try_into()
                .unwrap(),
        );
    }
    Arc::new(Keys(keys))
}

fn verifier(name: &str) -> PushVerifier {
    match name {
        "client" => PushVerifier::Client,
        _ => PushVerifier::Relay,
    }
}

fn offer_code(offer: HintOffer) -> &'static str {
    match offer {
        HintOffer::Accepted => "accepted",
        HintOffer::Idempotent => "idempotent",
        HintOffer::IgnoredAfterResolved => "ignored_after_resolved",
    }
}

#[test]
fn every_task_hint_verifies_and_opens_for_its_sender_only() {
    let f = file();
    let log = log_l();
    let now = u(&f["verifier_now"]);
    let keys = keys();
    let hints = f["task_status"].as_array().unwrap();
    let details = f["task_status_details"].as_array().unwrap();
    let acks = f["task_status_acks"].as_array().unwrap();
    assert_eq!((hints.len(), details.len(), acks.len()), (3, 3, 3));
    let mut entries = Vec::new();
    for ((h, d), ack) in hints.iter().zip(details).zip(acks) {
        let json = h.to_string();
        let relay = verify_push_hint(json.clone(), log.clone(), now, PushVerifier::Relay).unwrap();
        let hint = verify_push_hint(json, log.clone(), now, PushVerifier::Client).unwrap();
        assert_eq!(relay.json(), hint.json());
        hint.check_sealed().unwrap();
        let body = &h["body"];
        assert_eq!(hint.created_at(), u(&body["created_at"]));
        assert_eq!(hint.expires_at(), u(&body["expires_at"]));
        let task = hint.task().unwrap();
        assert_eq!(
            (task.hint_id, task.host_id, task.host_trust_gen),
            (
                s(&body["hint_id"]),
                s(&body["host_id"]),
                u(&body["host_trust_gen"])
            )
        );
        assert_eq!(code(hint.approval().unwrap_err()), "malformed");
        assert_eq!(code(hint.alert().unwrap_err()), "malformed");
        let entry: Value = serde_json::from_str(&hint.ack_json()).unwrap();
        assert_eq!(entry, *ack);
        entries.push(hint.ack_json());
        let HintStateInfo::TaskStatus {
            device_id,
            enc_kid,
            sealed_hash,
        } = hint.state()
        else {
            panic!("a task_status hint's state");
        };
        assert_eq!(device_id, s(&d["device_id"]));
        assert_eq!(enc_kid, s(&d["enc_kid"]));
        assert_eq!(sealed_hash, s(&d["sealed_hash"]));
        let HintContent::TaskStatus {
            task_id,
            state,
            detail,
        } = hint
            .open(keys.clone(), format!("{device_id}/enc"), device_id.clone())
            .unwrap()
        else {
            panic!("a task_status hint's content");
        };
        assert_eq!(
            json!({"detail": detail, "state": state, "task_id": task_id}),
            d["facts"]
        );
        let other = if device_id == "dev-mac" {
            "dev-phone"
        } else {
            "dev-mac"
        };
        assert_eq!(
            code(
                hint.open(keys.clone(), format!("{other}/enc"), other.into())
                    .unwrap_err()
            ),
            "malformed"
        );
        assert_eq!(
            code(
                hint.open(keys.clone(), format!("{other}/enc"), device_id.clone())
                    .unwrap_err()
            ),
            "malformed"
        );
    }
    // The ack entries through the existing ack path.
    assert_eq!(
        parse_push_ack(push_ack_message(entries.clone()).unwrap()).unwrap(),
        entries
    );
    for c in f["task_status_invalid_acks"].as_array().unwrap() {
        assert!(
            push_ack_message(vec![c["ack"].to_string()]).is_err(),
            "{}",
            c["name"]
        );
    }
}

#[test]
fn every_refused_task_hint_gives_its_code() {
    let f = file();
    let log = log_l();
    let hints = f["task_status"].as_array().unwrap();
    let cases = f["task_status_invalid"].as_array().unwrap();
    assert!(cases.len() >= 30, "{}", cases.len());
    for c in cases {
        let at = u(&c["now"]);
        for field in ["client", "relay"] {
            let book = PushHintBook::new();
            for i in c["book"].as_array().unwrap() {
                let first = verify_push_hint(
                    hints[u(i) as usize].to_string(),
                    log.clone(),
                    at,
                    verifier(field),
                )
                .unwrap();
                book.offer(first).unwrap();
            }
            let got =
                match verify_push_hint(c["hint"].to_string(), log.clone(), at, verifier(field)) {
                    Err(e) => code(e),
                    Ok(hint) => match book.offer(hint) {
                        Err(e) => code(e),
                        Ok(offer) => offer_code(offer).into(),
                    },
                };
            assert_eq!(got, s(&c[field]), "{} ({field})", c["name"]);
        }
    }
}

/// The book's verdicts as each sequence's hints come: a task's later hint
/// dominates its earlier one, whatever order they come in.
#[test]
fn every_sequence_gives_its_verdicts() {
    let f = file();
    let log = log_l();
    let now = u(&f["verifier_now"]);
    let hints = f["task_status"].as_array().unwrap();
    for seq in f["task_status_sequences"].as_array().unwrap() {
        let book = PushHintBook::new();
        let verdicts: Vec<&str> = seq["hints"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| {
                let hint = verify_push_hint(
                    hints[u(i) as usize].to_string(),
                    log.clone(),
                    now,
                    PushVerifier::Relay,
                )
                .unwrap();
                offer_code(book.offer(hint).unwrap())
            })
            .collect();
        assert_eq!(json!(verdicts), seq["verdicts"], "{}", seq["name"]);
    }
}

/// Well signed and well sealed, but sealed facts the sender refuses at open.
#[test]
fn the_refused_facts_are_refused_at_open() {
    let f = file();
    let log = log_l();
    let now = u(&f["verifier_now"]);
    let keys = keys();
    for c in f["task_status_invalid_facts"].as_array().unwrap() {
        let device = s(&c["device_id"]);
        for v in [PushVerifier::Client, PushVerifier::Relay] {
            verify_push_hint(c["hint"].to_string(), log.clone(), now, v).unwrap();
        }
        let hint = verify_push_hint(
            c["hint"].to_string(),
            log.clone(),
            now,
            PushVerifier::Client,
        )
        .unwrap();
        hint.check_sealed().unwrap();
        assert_eq!(
            code(
                hint.open(keys.clone(), format!("{device}/enc"), device.clone())
                    .unwrap_err()
            ),
            s(&c["code"]),
            "{}",
            c["name"]
        );
    }
}

/// The one entry point tells the kinds apart by `kind`; the unlock
/// verifier refuses a task hint, `malformed`.
#[test]
fn each_kind_reads_as_its_own() {
    let f = file();
    let log = log_l();
    let now = u(&f["verifier_now"]);
    let task = f["task_status"][0].to_string();
    for v in [PushVerifier::Client, PushVerifier::Relay] {
        assert_eq!(
            verify_unlock_hint(task.clone(), log.clone(), now, v)
                .err()
                .map(code)
                .as_deref(),
            Some("malformed")
        );
    }
    let open = verify_push_hint(
        f["open"][0].to_string(),
        log.clone(),
        now,
        PushVerifier::Client,
    )
    .unwrap();
    assert!(matches!(open.state(), HintStateInfo::Open { .. }));
    assert_eq!(code(open.task().unwrap_err()), "malformed");
    let alert = verify_push_hint(
        f["outcome_unknown"][0].to_string(),
        log.clone(),
        now,
        PushVerifier::Client,
    )
    .unwrap();
    assert!(matches!(
        alert.state(),
        HintStateInfo::OutcomeUnknown { .. }
    ));
    assert_eq!(code(alert.task().unwrap_err()), "malformed");
    // An unknown kind is still the alert verifier's `malformed`.
    let mut other: Value = f["task_status"][0].clone();
    other["body"]["kind"] = json!("task_settled");
    assert_eq!(
        verify_push_hint(other.to_string(), log, now, PushVerifier::Client)
            .err()
            .map(code)
            .as_deref(),
        Some("malformed")
    );
}
