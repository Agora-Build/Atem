//! `r9-vectors-push-hint`'s `astation_message` part through the bindings
//! (designs/messages-and-tasks.md §4.3: an agent's message to the people in
//! Astation, told to every member device holding `manage`): every hint
//! verified by a client and by the relay (`verify_astation_message_hint`),
//! its key, recipient, ack entry and sealed part, opened by its recipient
//! only; each refused case's codes from the verifier and
//! `PushHintBook::offer_astation_message`; each sequence's verdicts; the
//! facts a recipient refuses at open; each kind's verifier refusing the
//! others' hints; the ack entries that don't read; and the host's builder,
//! byte for byte.
#![cfg(feature = "uniffi")]

use std::sync::Arc;

use atem_client::{KeyId, KeyProvider as _, SoftwareKeys};
use atem_client_ffi::AtemError;
use atem_client_ffi::log::MembershipLog;
use atem_client_ffi::provider::{AppKeyProvider, ProviderError};
use atem_client_ffi::push::{
    PushHintBook, parse_push_ack, push_ack_message, verify_astation_message_hint, verify_key_hint,
    verify_push_hint, verify_unlock_hint,
};
use atem_client_ffi::types::{HintOffer, HostClock, PublicKeyData, PushVerifier, SignRequest};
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

fn custody_file() -> Value {
    serde_json::from_str(include_str!(
        "../../../designs/protocol/fixtures/custody/custody-v1.json"
    ))
    .unwrap()
}

/// Log L (E1 to E6): the custody chain's first six entries.
fn log_l() -> Arc<MembershipLog> {
    let c = custody_file();
    let chain = c["chain"].as_array().unwrap();
    let labels: Vec<String> = chain[..6].iter().map(|e| s(&e["label"])).collect();
    assert_eq!(labels, ["E1", "E2", "E3", "E4", "E5", "E6"]);
    MembershipLog::verify(
        s(&c["inputs"]["account_id"]),
        s(&c["inputs"]["genesis_hash"]),
        chain[..6].iter().map(|e| e["entry"].to_string()).collect(),
        HostClock {
            wall_ms: 1_793_264_000_000,
            mono_ms: 1_000,
            boot_id: "boot-1".into(),
        },
    )
    .unwrap()
}

/// The managers' `enc` keys and host-a's `host_key`.
struct Keys(SoftwareKeys);

impl AppKeyProvider for Keys {
    fn public_key(&self, key_id: String) -> Result<PublicKeyData, ProviderError> {
        Ok((&self
            .0
            .public_key(&KeyId::new(key_id))
            .map_err(|_| ProviderError::UnknownKey)?)
            .into())
    }
    fn sign(&self, request: SignRequest) -> Result<Vec<u8>, ProviderError> {
        let fields = atem_client::encoding::dec(&request.input).unwrap();
        self.0
            .sign(
                &KeyId::new(request.key_id),
                &atem_client::SigningInput::new(atem_client::SignLabel::PushHint, fields[1]),
            )
            .map_err(|_| ProviderError::UnknownKey)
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
    let c = custody_file();
    let k = &c["inputs"]["keys"];
    let mut keys = SoftwareKeys::new();
    for device in ["dev-mac", "dev-phone"] {
        keys.insert_x25519(
            KeyId::new(format!("{device}/enc")),
            &unhex(&s(&k[device]["enc_secret"])).try_into().unwrap(),
        );
    }
    keys.insert_ed25519(
        KeyId::new("host-a"),
        &unhex(&s(&k["host-a"]["host_secret"])).try_into().unwrap(),
    );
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

fn other(device: &str) -> &'static str {
    if device == "dev-mac" {
        "dev-phone"
    } else {
        "dev-mac"
    }
}

#[test]
fn every_astation_message_hint_verifies_and_opens_for_its_recipient_only() {
    let f = file();
    let log = log_l();
    let now = u(&f["verifier_now"]);
    let keys = keys();
    let hints = f["astation_message"].as_array().unwrap();
    let details = f["astation_message_details"].as_array().unwrap();
    let acks = f["astation_message_acks"].as_array().unwrap();
    assert_eq!((hints.len(), details.len(), acks.len()), (4, 4, 4));
    let mut entries = Vec::new();
    for ((h, d), ack) in hints.iter().zip(details).zip(acks) {
        let text = h.to_string();
        let relay =
            verify_astation_message_hint(text.clone(), log.clone(), now, PushVerifier::Relay)
                .unwrap();
        let hint =
            verify_astation_message_hint(text, log.clone(), now, PushVerifier::Client).unwrap();
        assert_eq!(relay.json(), hint.json());
        assert_eq!(serde_json::from_str::<Value>(&hint.json()).unwrap(), *h);
        hint.check_sealed().unwrap();
        let body = &h["body"];
        assert_eq!(hint.created_at(), u(&body["created_at"]));
        assert_eq!(hint.expires_at(), u(&body["expires_at"]));
        let key = hint.hint();
        assert_eq!(
            (
                key.account_id,
                key.genesis_hash,
                key.host_id,
                key.host_trust_gen,
                key.hint_id
            ),
            (
                s(&body["account_id"]),
                s(&body["genesis_hash"]),
                s(&body["host_id"]),
                u(&body["host_trust_gen"]),
                s(&body["hint_id"])
            )
        );
        let device = hint.device_id();
        assert_eq!(device, s(&d["device_id"]));
        assert_eq!(hint.enc_kid(), s(&d["enc_kid"]));
        assert_eq!(hint.sealed_hash(), s(&d["sealed_hash"]));
        let entry: Value = serde_json::from_str(&hint.ack_json()).unwrap();
        assert_eq!(entry, *ack);
        entries.push(hint.ack_json());
        let plain = hint
            .open(keys.clone(), format!("{device}/enc"), device.clone())
            .unwrap();
        let mut facts = json!({"message_id": plain.message_id, "text": plain.text});
        if let Some(session) = &plain.from_session {
            facts["from_session"] = json!(session);
        }
        assert_eq!(facts, d["facts"]);
        // Another device, and this one's name with another's key.
        let other = other(&device);
        for (key, name) in [(other, other), (other, device.as_str())] {
            assert_eq!(
                code(
                    hint.open(keys.clone(), format!("{key}/enc"), name.into())
                        .unwrap_err()
                ),
                "malformed"
            );
        }
    }
    // The third is from the owner's terminal, its text at the bound.
    assert!(details[0]["facts"].get("from_session").is_some());
    assert!(details[2]["facts"].get("from_session").is_none());
    assert_eq!(s(&details[2]["facts"]["text"]).len(), 256);
    // The ack entries through the existing ack path.
    assert_eq!(
        parse_push_ack(push_ack_message(entries.clone()).unwrap()).unwrap(),
        entries
    );
    let bad = f["astation_message_invalid_acks"].as_array().unwrap();
    assert_eq!(bad.len(), 9);
    for c in bad {
        assert!(
            push_ack_message(vec![c["ack"].to_string()]).is_err(),
            "{}",
            c["name"]
        );
    }
}

/// The host's builder (features `host` and `test-vectors`): each hint byte
/// for byte from its `ikmE`.
#[cfg(all(feature = "host", feature = "test-vectors"))]
#[test]
fn the_host_builds_every_astation_message_hint() {
    use atem_client_ffi::push::sign_astation_message_hint_with_ikm;
    let f = file();
    let log = log_l();
    let now = u(&f["verifier_now"]);
    let keys = keys();
    for (h, d) in f["astation_message"]
        .as_array()
        .unwrap()
        .iter()
        .zip(f["astation_message_details"].as_array().unwrap())
    {
        let hint =
            verify_astation_message_hint(h.to_string(), log.clone(), now, PushVerifier::Client)
                .unwrap();
        let device = hint.device_id();
        let plain = hint
            .open(keys.clone(), format!("{device}/enc"), device.clone())
            .unwrap();
        let built = sign_astation_message_hint_with_ikm(
            keys.clone(),
            "host-a".into(),
            hint.hint(),
            hint.created_at(),
            hint.expires_at(),
            device.clone(),
            keys.public_key(format!("{device}/enc")).unwrap(),
            plain,
            unhex(&s(&d["ikmE_hex"])),
        )
        .unwrap();
        assert_eq!(built, hint.json());
    }
}

/// Each refused case, by a client and by the relay, after the hints its
/// `book` lists were offered: the verifier's code, or the book's.
#[test]
fn every_refused_astation_message_hint_gives_its_code() {
    let f = file();
    let log = log_l();
    let hints = f["astation_message"].as_array().unwrap();
    let cases = f["astation_message_invalid"].as_array().unwrap();
    assert_eq!(cases.len(), 29);
    for c in cases {
        let at = u(&c["now"]);
        for field in ["client", "relay"] {
            let book = PushHintBook::new();
            for i in c["book"].as_array().unwrap() {
                let first = verify_astation_message_hint(
                    hints[u(i) as usize].to_string(),
                    log.clone(),
                    at,
                    verifier(field),
                )
                .unwrap();
                book.offer_astation_message(first).unwrap();
            }
            let got = match verify_astation_message_hint(
                c["hint"].to_string(),
                log.clone(),
                at,
                verifier(field),
            ) {
                Err(e) => code(e),
                Ok(hint) => match book.offer_astation_message(hint) {
                    Err(e) => code(e),
                    Ok(offer) => offer_code(offer).into(),
                },
            };
            assert_eq!(got, s(&c[field]), "{} ({field})", c["name"]);
        }
    }
}

/// The book's verdicts as each sequence's hints come: nothing dominates a
/// message's hint, the same bytes again are idempotent, and another hint
/// for the same message and device is a duplicate.
#[test]
fn every_sequence_gives_its_verdicts() {
    let f = file();
    let log = log_l();
    let now = u(&f["verifier_now"]);
    let hints = f["astation_message"].as_array().unwrap();
    let sequences = f["astation_message_sequences"].as_array().unwrap();
    assert_eq!(sequences.len(), 6);
    for seq in sequences {
        let book = PushHintBook::new();
        let verdicts: Vec<String> = seq["hints"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| {
                let hint = verify_astation_message_hint(
                    hints[u(i) as usize].to_string(),
                    log.clone(),
                    now,
                    PushVerifier::Relay,
                )
                .unwrap();
                match book.offer_astation_message(hint) {
                    Err(e) => code(e),
                    Ok(offer) => offer_code(offer).into(),
                }
            })
            .collect();
        assert_eq!(json!(verdicts), seq["verdicts"], "{}", seq["name"]);
    }
}

/// Well signed and well sealed, but sealed facts the recipient refuses at
/// open.
#[test]
fn the_refused_facts_are_refused_at_open() {
    let f = file();
    let log = log_l();
    let now = u(&f["verifier_now"]);
    let keys = keys();
    let cases = f["astation_message_invalid_facts"].as_array().unwrap();
    assert_eq!(cases.len(), 11);
    for c in cases {
        let device = s(&c["device_id"]);
        for v in [PushVerifier::Client, PushVerifier::Relay] {
            let hint =
                verify_astation_message_hint(c["hint"].to_string(), log.clone(), now, v).unwrap();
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
}

/// Each kind's verifier refuses the other kinds' hints, `malformed`: this
/// kind by the approvals', alerts' and task hints' one entry point, the
/// unlock verifier and the key verifier, and theirs by this kind's.
#[test]
fn each_kind_refuses_the_others() {
    let f = file();
    let log = log_l();
    let now = u(&f["verifier_now"]);
    let cases = f["astation_message_cross_kind"].as_array().unwrap();
    assert_eq!(cases.len(), 11);
    for c in cases {
        let source = &f[s(&c["from"])];
        let hint = match c.get("index") {
            Some(i) => &source[u(i) as usize],
            None => source,
        };
        assert!(hint.is_object(), "{}", c["name"]);
        for v in [PushVerifier::Client, PushVerifier::Relay] {
            let text = hint.to_string();
            let got = match s(&c["verifier"]).as_str() {
                "astation_message" => verify_astation_message_hint(text, log.clone(), now, v)
                    .err()
                    .map(code),
                "unlock" => verify_unlock_hint(text, log.clone(), now, v)
                    .err()
                    .map(code),
                "key" => verify_key_hint(text, log.clone(), now, v).err().map(code),
                // The bindings' one entry point for approvals, alerts and
                // task hints.
                "approval" | "alert" | "task" => {
                    verify_push_hint(text, log.clone(), now, v).err().map(code)
                }
                other => panic!("{other}"),
            };
            assert_eq!(
                got.as_deref(),
                Some(s(&c["code"]).as_str()),
                "{}",
                c["name"]
            );
        }
    }
}
