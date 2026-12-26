//! `r9-vectors-push-hint`'s unlock part through the bindings (unlock
//! custody, #234): every `unlock_requested` hint verified by a client and by
//! the relay (`verify_unlock_hint`), opened by its custodian only, its
//! state, ack entry and sealed part, and (features `host` and
//! `test-vectors`) rebuilt byte for byte by the host's builders; each
//! refused case's codes from the verifier and `PushHintBook::offer_unlock`;
//! each sequence's verdicts; every kind's verifier refusing the others'
//! hints; the ack entries that don't read; each op's message read (or
//! refused) by its reader; the host's refusals as session errors; the
//! answers a resend repeats (`unlock_answer_read`'s digest, feature
//! `host`).
#![cfg(feature = "uniffi")]

use std::sync::Arc;

use atem_client::{KeyId, KeyProvider as _, SoftwareKeys};
use atem_client_ffi::AtemError;
use atem_client_ffi::custody::*;
use atem_client_ffi::log::MembershipLog;
use atem_client_ffi::provider::{AppKeyProvider, ProviderError};
use atem_client_ffi::push::{
    PushHintBook, UnlockHintStateInfo, parse_push_ack, push_ack_message, verify_push_hint,
    verify_unlock_hint,
};
use atem_client_ffi::types::{HintOffer, HostClock, PublicKeyData, PushVerifier, SignRequest};
use serde_json::Value;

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

/// The custodians' `enc` keys and host-a's `host_key`.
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

#[test]
fn every_unlock_hint_verifies_and_opens_for_its_custodian_only() {
    let f = file();
    let log = log_l();
    let now = u(&f["verifier_now"]);
    let keys = keys();
    let hints = f["unlock_requested"].as_array().unwrap();
    let details = f["unlock_requested_details"].as_array().unwrap();
    let acks = f["unlock_requested_acks"].as_array().unwrap();
    assert_eq!((hints.len(), details.len(), acks.len()), (7, 7, 7));
    let mut entries = Vec::new();
    for ((h, d), ack) in hints.iter().zip(details).zip(acks) {
        let json = h.to_string();
        let relay =
            verify_unlock_hint(json.clone(), log.clone(), now, PushVerifier::Relay).unwrap();
        let hint = verify_unlock_hint(json, log.clone(), now, PushVerifier::Client).unwrap();
        assert_eq!(relay.json(), hint.json());
        hint.check_sealed().unwrap();
        let body = &h["body"];
        assert_eq!(hint.created_at(), u(&body["created_at"]));
        assert_eq!(hint.expires_at(), u(&body["expires_at"]));
        let unlock = hint.unlock();
        assert_eq!(
            (unlock.unlock_id, unlock.host_id, unlock.host_trust_gen),
            (
                s(&body["unlock_id"]),
                s(&body["host_id"]),
                u(&body["host_trust_gen"])
            )
        );
        let entry: Value = serde_json::from_str(&hint.ack_json()).unwrap();
        assert_eq!(entry, *ack);
        entries.push(hint.ack_json());
        match hint.state() {
            UnlockHintStateInfo::Open {
                device_id,
                enc_kid,
                sealed_hash,
            } => {
                assert_eq!(device_id, s(&d["device_id"]));
                assert_eq!(enc_kid, s(&d["enc_kid"]));
                assert_eq!(sealed_hash, s(&d["sealed_hash"]));
                let plain = hint
                    .open(keys.clone(), format!("{device_id}/enc"), device_id.clone())
                    .unwrap();
                assert_eq!(
                    format!(r#"{{"request_hash":"{}"}}"#, plain.request_hash),
                    s(&d["plain_jcs"])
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
            UnlockHintStateInfo::Resolved { .. } => {
                assert_eq!(
                    code(
                        hint.open(keys.clone(), "dev-mac/enc".into(), "dev-mac".into())
                            .unwrap_err()
                    ),
                    "malformed"
                );
            }
        }
    }
    // The ack entries through the existing ack path.
    assert_eq!(
        parse_push_ack(push_ack_message(entries.clone()).unwrap()).unwrap(),
        entries
    );
    for c in f["unlock_requested_invalid_acks"].as_array().unwrap() {
        assert!(
            push_ack_message(vec![c["ack"].to_string()]).is_err(),
            "{}",
            c["name"]
        );
    }
}

/// The host's builders (features `host` and `test-vectors`): each hint
/// byte for byte, the opens from their `ikmE`.
#[cfg(all(feature = "host", feature = "test-vectors"))]
#[test]
fn the_host_builds_every_unlock_hint() {
    use atem_client_ffi::push::{sign_unlock_hint_with_ikm, sign_unlock_resolved_hint};
    let f = file();
    let log = log_l();
    let now = u(&f["verifier_now"]);
    let keys = keys();
    for (h, d) in f["unlock_requested"]
        .as_array()
        .unwrap()
        .iter()
        .zip(f["unlock_requested_details"].as_array().unwrap())
    {
        let hint =
            verify_unlock_hint(h.to_string(), log.clone(), now, PushVerifier::Client).unwrap();
        let built = match hint.state() {
            UnlockHintStateInfo::Open { device_id, .. } => {
                let plain = hint
                    .open(keys.clone(), format!("{device_id}/enc"), device_id.clone())
                    .unwrap();
                sign_unlock_hint_with_ikm(
                    keys.clone(),
                    "host-a".into(),
                    hint.unlock(),
                    hint.created_at(),
                    hint.expires_at(),
                    device_id.clone(),
                    keys.public_key(format!("{device_id}/enc")).unwrap(),
                    plain,
                    unhex(&s(&d["ikmE_hex"])),
                )
                .unwrap()
            }
            UnlockHintStateInfo::Resolved {
                reason,
                resolved_at,
            } => sign_unlock_resolved_hint(
                keys.clone(),
                "host-a".into(),
                hint.unlock(),
                hint.created_at(),
                hint.expires_at(),
                reason,
                resolved_at,
            )
            .unwrap(),
        };
        assert_eq!(built, hint.json());
    }
}

/// Each refused case, by a client and by the relay, after the hints its
/// `book` lists were offered: the verifier's code, or the book's.
#[test]
fn every_refused_unlock_hint_gives_its_code() {
    let f = file();
    let log = log_l();
    let hints = f["unlock_requested"].as_array().unwrap();
    let cases = f["unlock_requested_invalid"].as_array().unwrap();
    assert_eq!(cases.len(), 33);
    for c in cases {
        let at = u(&c["now"]);
        for field in ["client", "relay"] {
            let book = PushHintBook::new();
            for i in c["book"].as_array().unwrap() {
                let first = verify_unlock_hint(
                    hints[u(i) as usize].to_string(),
                    log.clone(),
                    at,
                    verifier(field),
                )
                .unwrap();
                book.offer_unlock(first).unwrap();
            }
            let got =
                match verify_unlock_hint(c["hint"].to_string(), log.clone(), at, verifier(field)) {
                    Err(e) => code(e),
                    Ok(hint) => match book.offer_unlock(hint) {
                        Err(e) => code(e),
                        Ok(_) => "accepted".into(),
                    },
                };
            assert_eq!(got, s(&c[field]), "{} ({field})", c["name"]);
        }
    }
}

/// The book's verdicts as each sequence's hints come; a resolved hint
/// closes its unlock.
#[test]
fn every_sequence_gives_its_verdicts() {
    let f = file();
    let log = log_l();
    let now = u(&f["verifier_now"]);
    let hints = f["unlock_requested"].as_array().unwrap();
    for seq in f["unlock_requested_sequences"].as_array().unwrap() {
        let book = PushHintBook::new();
        let verdicts: Vec<&str> = seq["hints"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| {
                let hint = verify_unlock_hint(
                    hints[u(i) as usize].to_string(),
                    log.clone(),
                    now,
                    PushVerifier::Relay,
                )
                .unwrap();
                match book.offer_unlock(hint).unwrap() {
                    HintOffer::Accepted => "accepted",
                    HintOffer::Idempotent => "idempotent",
                    HintOffer::IgnoredAfterResolved => "ignored_after_resolved",
                }
            })
            .collect();
        assert_eq!(
            serde_json::json!(verdicts),
            seq["verdicts"],
            "{}",
            seq["name"]
        );
    }
    let book = PushHintBook::new();
    let resolved =
        verify_unlock_hint(hints[5].to_string(), log.clone(), now, PushVerifier::Client).unwrap();
    let unlock = resolved.unlock();
    assert!(!book.is_unlock_resolved(unlock.clone()).unwrap());
    book.offer_unlock(resolved).unwrap();
    assert!(book.is_unlock_resolved(unlock).unwrap());
}

/// Each kind's verifier refuses the other kinds' hints, `malformed`.
#[test]
fn each_kind_refuses_the_others() {
    let f = file();
    let log = log_l();
    let now = u(&f["verifier_now"]);
    let cases = f["unlock_cross_kind"].as_array().unwrap();
    assert_eq!(cases.len(), 4);
    for c in cases {
        let source = &f[s(&c["from"])];
        let hint = match c.get("index") {
            Some(i) => &source[u(i) as usize],
            None => source,
        };
        for v in [PushVerifier::Client, PushVerifier::Relay] {
            let got = match s(&c["verifier"]).as_str() {
                "unlock" => verify_unlock_hint(hint.to_string(), log.clone(), now, v)
                    .err()
                    .map(code),
                // The bindings' one entry point for approvals (and tasks).
                _ => verify_push_hint(hint.to_string(), log.clone(), now, v)
                    .err()
                    .map(code),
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

/// Each op's message, read (or refused) by its reader: the custodian's
/// readers of the host's messages, and (feature `host`) the host's of the
/// custodian's; a pending request matched against U's hint.
#[test]
fn every_op_message_is_read_or_refused() {
    let f = file();
    let mut seen = std::collections::BTreeSet::new();
    for c in f["unlock_ops"].as_array().unwrap() {
        let op = s(&c["op"]);
        let message = c["message"].to_string();
        let valid = c["valid"].as_bool().unwrap();
        let read = match op.as_str() {
            "unlock_pending" => unlock_pending_read(message).map(|_| ()),
            "unlock_result" => unlock_result_read(message).map(|_| ()),
            #[cfg(feature = "host")]
            "unlock_get" => unlock_get_read(message).map(|_| ()),
            #[cfg(feature = "host")]
            "unlock_answer" => unlock_answer_read(message.clone()).map(|answer| {
                // Built again from what was read: the same message.
                let built =
                    unlock_answer_message(answer.id, answer.unlock_id, answer.body).unwrap();
                assert_eq!(serde_json::from_str::<Value>(&built).unwrap(), c["message"]);
            }),
            _ => continue,
        };
        assert_eq!(read.is_ok(), valid, "{}: {read:?}", c["name"]);
        if let Err(e) = read {
            assert_eq!(code(e), "malformed", "{}", c["name"]);
        }
        seen.insert((op, valid));
    }
    #[cfg(feature = "host")]
    assert_eq!(seen.len(), 8);
    // The valid ones, field by field.
    let pending = f["unlock_ops"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "unlock_pending")
        .unwrap();
    let pending = unlock_pending_read(pending["message"].to_string()).unwrap();
    let log = log_l();
    let now = u(&f["verifier_now"]);
    let hint = verify_unlock_hint(
        f["unlock_requested"][0].to_string(),
        log,
        now,
        PushVerifier::Client,
    )
    .unwrap();
    let plain = hint
        .open(keys(), "dev-mac/enc".into(), "dev-mac".into())
        .unwrap();
    assert!(unlock_pending_matches(pending.clone(), plain.clone()).unwrap());
    assert_eq!(pending.request_hash, plain.request_hash);
    assert_eq!(pending.signature.len(), 64);
    let other = UnlockPlain {
        request_hash: "00".repeat(32),
    };
    assert!(!unlock_pending_matches(pending, other).unwrap());
    let result = f["unlock_ops"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "unlock_result_ended")
        .unwrap();
    let result = unlock_result_read(result["message"].to_string()).unwrap();
    assert_eq!(result.outcome, UnlockOutcome::Ended);
    // The host's refusals: session-v1 §7's errors with `re` and `detail`.
    let codes: std::collections::BTreeSet<String> = f["unlock_errors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            assert_eq!(e["type"], "session");
            assert!(e["data"]["re"].is_string() && e["data"]["detail"].is_string());
            s(&e["data"]["code"])
        })
        .collect();
    assert_eq!(
        codes.into_iter().collect::<Vec<_>>(),
        [
            "forbidden",
            "invalid_request",
            "stale_target",
            "unsupported_version"
        ]
    );
}

/// A resend gets its first copy's outcome: the same digest for the same
/// JSON content (feature `host`, the host's reader).
#[cfg(feature = "host")]
#[test]
fn the_answers_a_resend_repeats() {
    let f = file();
    for c in f["unlock_same_answers"].as_array().unwrap() {
        let a = unlock_answer_read(c["a"].to_string()).unwrap();
        let b = match c.get("b_raw") {
            Some(raw) => unlock_answer_read(s(raw)).unwrap(),
            None => unlock_answer_read(c["b"].to_string()).unwrap(),
        };
        assert_eq!(a.digest, s(&c["a_digest_hex"]));
        assert_eq!(
            a.digest == b.digest,
            c["same"].as_bool().unwrap(),
            "{}",
            c["name"]
        );
    }
}
