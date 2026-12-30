//! Credential requests, lock states and automatic unlock through the
//! bindings (`atem_client_ffi::cred_requests`, `auto_unlock`;
//! designs/credentials.md "Requests", "Lock states", "Unlock"), over
//! `designs/protocol/fixtures/credentials/cred-requests-v1.json`: the
//! access requests, the `host.creds` messages both ways (the host's builders
//! writing what the vectors hold), an unlock's `ask`, the machine proofs,
//! automatic unlock with its grant (purpose `UnlockGrantRoutine`, no
//! confirmation) and the lock states; and over `r9-vectors-push-hint`'s
//! `cred_*`: every hint verified, opened, acknowledged, booked and rebuilt.
//! The connection's four sends are in `no_lock_during_signing.rs`.
// The provider-taking calls are the UniFFI layer's (default feature).
#![cfg(feature = "uniffi")]

use std::sync::{Arc, Mutex};

use atem_client::canonical::jcs;
use atem_client::encoding::dec;
use atem_client::{KeyId, KeyProvider as _, SignLabel, SigningInput, SoftwareKeys};
use atem_client_ffi::AtemError;
use atem_client_ffi::auto_unlock::*;
use atem_client_ffi::cred_requests::*;
use atem_client_ffi::credentials::CredSigned;
use atem_client_ffi::custody::{
    UnlockGrantRequest, UnlockVerdict, unlock_check_grant, unlock_pending_read,
};
use atem_client_ffi::log::MembershipLog;
use atem_client_ffi::provider::{AppKeyProvider, ProviderError};
use atem_client_ffi::push::{
    PushHintBook, push_ack_message, verify_key_hint, verify_push_hint, verify_unlock_hint,
};
use atem_client_ffi::types::{
    HintOffer, HostClock, PublicKeyData, PushVerifier, SignRequest, SigningPurpose,
};
use serde_json::{Value, json};

macro_rules! fixture {
    ($path:literal) => {
        serde_json::from_str::<Value>(include_str!(concat!(
            "../../../designs/protocol/fixtures/",
            $path
        )))
        .unwrap()
    };
}

fn file() -> Value {
    fixture!("credentials/cred-requests-v1.json")
}

fn s(v: &Value) -> String {
    v.as_str()
        .unwrap_or_else(|| panic!("not a string: {v}"))
        .to_owned()
}

fn u(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a u64: {v}"))
}

fn list(v: &Value) -> &Vec<Value> {
    v.as_array().unwrap_or_else(|| panic!("not a list: {v}"))
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// The credentials vectors' device list with this file's hosts.
fn log(file: &Value) -> Arc<MembershipLog> {
    let f = fixture!("credentials/device-list-v1.json");
    let entries = list(&f["entries"])
        .iter()
        .chain(list(&file["inputs"]["entries"]))
        .map(Value::to_string)
        .collect();
    let clock = HostClock {
        wall_ms: u(&f["now"]["wall_ms"]),
        mono_ms: u(&f["now"]["mono_ms"]),
        boot_id: s(&f["now"]["boot_id"]),
    };
    MembershipLog::verify(s(&f["account_id"]), s(&f["genesis_hash"]), entries, clock).unwrap()
}

/// The reason a reader gave, or nothing: as the case expects. Whether it
/// was read.
fn judged<T>(case: &Value, got: &Result<T, AtemError>) -> bool {
    let expect = match got {
        Ok(_) => json!({"accepted": true}),
        Err(AtemError::Invalid { code, detail }) if code == "malformed" => {
            json!({"refused": detail})
        }
        Err(other) => panic!("{}: {other:?}", case["name"]),
    };
    assert_eq!(expect, case["expect"], "{}", case["name"]);
    got.is_ok()
}

/// A provider of `SoftwareKeys`, recording each request.
struct Keys {
    keys: SoftwareKeys,
    requests: Mutex<Vec<SignRequest>>,
}

impl Keys {
    fn new(keys: SoftwareKeys) -> Arc<Self> {
        Arc::new(Keys {
            keys,
            requests: Mutex::new(Vec::new()),
        })
    }

    fn provider(self: &Arc<Self>) -> Arc<dyn AppKeyProvider> {
        self.clone()
    }
}

impl AppKeyProvider for Keys {
    fn public_key(&self, key_id: String) -> Result<PublicKeyData, ProviderError> {
        self.keys
            .public_key(&KeyId::new(key_id))
            .map(|key| (&key).into())
            .map_err(|_| ProviderError::UnknownKey)
    }

    fn sign(&self, request: SignRequest) -> Result<Vec<u8>, ProviderError> {
        self.requests.lock().unwrap().push(request.clone());
        let fields = dec(&request.input).unwrap();
        let label = [SignLabel::PushHint, SignLabel::UnlockGrantV2]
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
        self.keys
            .x25519(&KeyId::new(key_id), &peer.try_into().unwrap())
            .map(|shared| shared.to_vec())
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
        self.keys
            .hpke_open(&KeyId::new(key_id), &enc, &ct, &info, &aad)
            .map(|plain| plain.to_vec())
            .map_err(|_| ProviderError::UnknownKey)
    }
}

// ----------------------------------------------- requests and messages

/// Every request body: read, and written again by the host's builder.
#[test]
fn the_request_bodies() {
    for case in list(&file()["requests"]) {
        let got = cred_request_read(s(&case["json"]));
        if !judged(case, &got) {
            continue;
        }
        let request = got.unwrap();
        assert_eq!(request.expires_at - request.created_at, 86_400_000);
        #[cfg(feature = "host")]
        assert_eq!(cred_request_json(request).unwrap(), s(&case["json"]));
    }
}

/// `message` under `case`'s id (a builder draws a fresh one).
#[cfg(feature = "host")]
fn same_message(case: &Value, message: String) {
    let mut message: Value = serde_json::from_str(&message).unwrap();
    let wanted: Value = serde_json::from_str(&s(&case["json"])).unwrap();
    assert_ne!(message["data"]["id"], wanted["data"]["id"], "a fresh id");
    message["data"]["id"] = wanted["data"]["id"].clone();
    assert_eq!(message, wanted, "{}", case["name"]);
}

/// The answers an app reads; the host's builders write the same.
#[test]
fn the_answers_to_an_app() {
    for case in list(&file()["messages"]) {
        if case["to"] != "client" {
            continue;
        }
        let message = s(&case["json"]);
        match case["op"].as_str().unwrap() {
            "cred_requests_result" => {
                let got = cred_requests_result_read(message);
                if judged(case, &got) {
                    let _result = got.unwrap();
                    #[cfg(feature = "host")]
                    same_message(
                        case,
                        cred_requests_result_message(_result.re, _result.requests).unwrap(),
                    );
                }
            }
            "cred_answer_result" => {
                let got = cred_answer_result_read(message);
                if judged(case, &got) {
                    let _result = got.unwrap();
                    #[cfg(feature = "host")]
                    same_message(
                        case,
                        cred_answer_result_message(_result.re, _result.request_id, _result.outcome)
                            .unwrap(),
                    );
                }
            }
            "host_lock_result" => {
                let got = host_lock_result_read(message);
                if judged(case, &got) {
                    let _result = got.unwrap();
                    #[cfg(feature = "host")]
                    same_message(
                        case,
                        host_lock_result_message(_result.re, _result.counter).unwrap(),
                    );
                }
            }
            other => panic!("{other}"),
        }
    }
}

/// The four requests as the host reads them.
#[cfg(feature = "host")]
#[test]
fn the_requests_to_a_host() {
    let mut read = Vec::new();
    for case in list(&file()["messages"]) {
        if case["to"] != "host" {
            continue;
        }
        let got = creds_request_read(s(&case["json"]));
        if !judged(case, &got) {
            continue;
        }
        let data = &serde_json::from_str::<Value>(&s(&case["json"])).unwrap()["data"];
        let (op, id) = match got.unwrap() {
            CredsRequest::CredRequests { id } => ("cred_requests", id),
            CredsRequest::CredAnswer {
                id,
                request_id,
                answer,
            } => {
                assert_eq!(request_id, s(&data["request_id"]));
                let name = match answer {
                    CredAnswer::Session => "session",
                    CredAnswer::Repo => "repo",
                    CredAnswer::Group => "group",
                    CredAnswer::Host => "host",
                    CredAnswer::Global => "global",
                    CredAnswer::Denied => "denied",
                };
                assert_eq!(name, s(&data["answer"]));
                read.push(name);
                ("cred_answer", id)
            }
            CredsRequest::HostLock { id, lock } => {
                assert_eq!((lock.statement.len(), lock.signature.len()), (86, 64));
                ("host_lock", id)
            }
            CredsRequest::UnlockBegin { id } => ("unlock_begin", id),
        };
        assert_eq!((op, id), (data["op"].as_str().unwrap(), s(&data["id"])));
        read.push(op);
    }
    read.sort();
    read.dedup();
    assert_eq!(
        read,
        [
            "cred_answer",
            "cred_requests",
            "denied",
            "global",
            "group",
            "host",
            "host_lock",
            "repo",
            "session",
            "unlock_begin"
        ]
    );
}

// --------------------------------------------- the ask, the proof, auto

/// Every `unlock_pending` with its `ask`; the host's builder writes it.
#[test]
fn what_an_unlock_says_of_itself() {
    for case in list(&file()["asks"]) {
        let got = unlock_pending_read(s(&case["json"]));
        if !judged(case, &got) {
            continue;
        }
        let pending = got.unwrap();
        let ask = &serde_json::from_str::<Value>(&s(&case["json"])).unwrap()["data"]["ask"];
        let by = match &pending.ask.by {
            UnlockAskedBy::Auto => json!({"by": "auto"}),
            UnlockAskedBy::Person => json!({"by": "person"}),
            UnlockAskedBy::Session { session_id } => {
                json!({"by": "session", "session_id": session_id})
            }
        };
        assert_eq!(by["by"], ask["by"]);
        assert_eq!(by.get("session_id"), ask.get("session_id"));
        assert_eq!(pending.ask.machine.is_some(), ask.get("machine").is_some());
        #[cfg(feature = "host")]
        same_message(
            case,
            unlock_pending_message(
                pending.re,
                pending.unlock_id,
                pending.request,
                pending.signature,
                pending.ask,
            )
            .unwrap(),
        );
    }
}

fn proof(wire: &Value) -> MachineProof {
    use atem_client::custody::unlock::MachineProof as Core;
    match Core::from_json(wire).unwrap() {
        Core::SecureEnclave { sig } => MachineProof::SecureEnclave { sig: sig.into() },
        Core::Tpm2 { sig } => MachineProof::Tpm2 { sig: sig.into() },
        Core::Fingerprint { value } => MachineProof::Fingerprint {
            value: value.to_hex(),
        },
    }
}

#[test]
fn the_machine_proofs() {
    let file = file();
    let log = log(&file);
    for case in list(&file["machine_proofs"]) {
        let (host, hash) = (s(&case["host_id"]), s(&case["request_hash"]));
        let given = proof(&case["proof"]);
        let got = verify_machine_proof(log.clone(), host.clone(), hash.clone(), given);
        let expect = match got {
            Ok(()) => json!({"accepted": true}),
            Err(AtemError::Custody {
                code, denied: None, ..
            }) => json!({"refused": code}),
            Err(other) => panic!("{other:?}"),
        };
        assert_eq!(expect, case["expect"], "{}", case["name"]);
        #[cfg(feature = "host")]
        if let Some(raw) = case.get("key_signature") {
            let account = s(&file["inputs"]["account"]);
            assert_eq!(
                machine_proof_input(account, host, hash).unwrap(),
                unhex(&s(&case["input"]))
            );
            // The key's own signature has a high S; the proof's is low.
            let kind = s(&case["proof"]["kind"]);
            let made = machine_proof_signed(kind, unhex(&s(raw))).unwrap();
            assert!(made == proof(&case["proof"]), "{}", case["name"]);
        }
    }
    let short = MachineProof::Tpm2 { sig: vec![1; 63] };
    let refused = verify_machine_proof(log, "host-tpm".into(), "ab".repeat(32), short);
    assert_eq!(refused.unwrap_err().code(), "malformed");
    #[cfg(feature = "host")]
    assert_eq!(
        machine_proof_signed("fingerprint".into(), vec![1; 64])
            .unwrap_err()
            .code(),
        "malformed"
    );
}

/// Every case as an app runs it. A release's grant is signed under
/// `UnlockGrantRoutine`, with no confirmation, and the host takes it.
#[test]
fn automatic_unlock() {
    let file = file();
    let log = log(&file);
    let lock_file = fixture!("credentials/host-lock-v1.json");
    let mut keys = SoftwareKeys::new();
    let manager = list(&lock_file["inputs"]["signers"])
        .iter()
        .find(|k| k["device_id"] == "mgr-1")
        .unwrap();
    let secret = unhex(&s(&manager["secret"])).try_into().unwrap();
    keys.insert_p256(KeyId::new("mgr-1/auth"), &secret).unwrap();
    let store = Keys::new(keys);
    let storage_key = unhex(&s(&file["auto"]["storage_key"]));
    let mut released = 0;
    for case in list(&file["auto"]["cases"]) {
        let name = &case["name"];
        let pending = unlock_pending_read(s(&case["pending"])).unwrap();
        let evidence = &case["evidence"];
        let now = u(&case["now"]);
        let decided = unlock_check_request_auto(
            log.clone(),
            s(&case["custodian"]),
            case["held"].as_str().map(|c| s(&file["auto"]["copies"][c])),
            pending.request.clone(),
            pending.signature.clone(),
            now,
            pending.ask,
            AutoUnlockEvidence {
                own_channel: evidence["own_channel"] == true,
                lock: match evidence["lock"].as_object() {
                    Some(lock) => StationLock::Statement {
                        signed: CredSigned {
                            statement: unhex(&s(&lock["statement"])),
                            signature: unhex(&s(&lock["signature"])),
                        },
                    },
                    None => StationLock::HasNone,
                },
                highest_seen: s(&evidence["highest_seen"]).parse().unwrap(),
                same_network: evidence["same_network"] == true,
                only_link: evidence["only_link"] == true,
            },
        );
        let expect = match decided {
            Err(AtemError::Custody { code, denied, .. }) => {
                assert!(denied.is_some(), "{name}: the denial to send");
                json!({"refused": code})
            }
            Err(other) => panic!("{name}: {other:?}"),
            Ok(AutoUnlock::AskPerson { condition, reason }) => {
                json!({"condition": condition, "reason": reason})
            }
            Ok(AutoUnlock::Release { checked }) => {
                assert!(matches!(checked.verdict(), UnlockVerdict::AutoRelease));
                assert_eq!(checked.mode(), None, "{name}: no mode of a caller's");
                let request = UnlockGrantRequest::new(
                    log.clone(),
                    checked,
                    storage_key.clone(),
                    now,
                    "mgr-1/auth".into(),
                )
                .unwrap();
                assert!(request.confirmations().is_empty());
                let ask = request.sign_request();
                assert_eq!(ask.purpose, SigningPurpose::UnlockGrantRoutine);
                assert!(!ask.fresh_confirmation);
                let body: Value = serde_json::from_str(ask.body_json.as_deref().unwrap()).unwrap();
                assert_eq!(body["confirmations"], json!([]));
                let signature = store.provider().sign(ask).unwrap();
                let grant = request.finish(signature, vec![], log.clone(), now).unwrap();
                unlock_check_grant(
                    log.clone(),
                    grant,
                    pending.request,
                    s(&file["inputs"]["account"]),
                    "host-tpm".into(),
                )
                .unwrap();
                released += 1;
                json!({"released": true})
            }
        };
        assert_eq!(expect, case["expect"], "{name}");
    }
    assert_eq!(released, 4);
    assert_eq!(store.requests.lock().unwrap().len(), 4);
}

// ------------------------------------------------------- the lock state

#[cfg(feature = "test-vectors")]
#[test]
fn the_lock_states() {
    for case in list(&file()["states"]) {
        let got = cred_state_read(s(&case["json"]));
        if !judged(case, &got) {
            continue;
        }
        let state = got.unwrap();
        let wire: Value = serde_json::from_str(&s(&case["json"])).unwrap();
        assert_eq!(state.lock, u(&wire["lock"]));
        assert_eq!(state.defaults.len(), list(&wire["defaults"]).len());
        let tools = state.tools.as_ref();
        assert_eq!(
            tools.map(|tools| (tools.version, tools.missing.clone())),
            wire.get("tools").map(|tools| {
                let missing = list(&tools["missing"]).iter().map(s).collect();
                (u(&tools["version"]), missing)
            })
        );
        #[cfg(feature = "host")]
        assert_eq!(cred_state_json(state).unwrap(), s(&case["json"]));
    }
}

// ------------------------------------------------- the cred_requested hint

/// Log L, the push-hint file's verifier log (the keys chain's first six
/// entries are log L's).
fn log_l(now: u64) -> Arc<MembershipLog> {
    let keys = fixture!("keys/keys-v1.json");
    MembershipLog::verify(
        s(&keys["inputs"]["account_id"]),
        s(&keys["inputs"]["genesis_hash"]),
        list(&keys["chain"])[..6]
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

fn code<T>(got: Result<T, AtemError>) -> String {
    got.map_or_else(|e| e.code(), |_| "accepted".into())
}

/// Every hint verified by a client and by the relay, opened by its
/// custodian only, acknowledged; the book; the refused forms; each kind's
/// verifier refusing the others.
#[test]
fn the_cred_requested_hints() {
    let f = fixture!("r9-vectors-push-hint.json");
    let now = u(&f["verifier_now"]);
    let log = log_l(now);
    let mut keys = SoftwareKeys::new();
    for (device, hex) in f["recipient_secrets"].as_object().unwrap() {
        let secret = unhex(&s(hex)).try_into().unwrap();
        keys.insert_x25519(KeyId::new(format!("{device}/enc")), &secret);
    }
    let store = Keys::new(keys);
    let hints = list(&f["cred_requested"]);
    let (acks, details) = (
        list(&f["cred_requested_acks"]),
        list(&f["cred_requested_details"]),
    );
    let verified = |wire: &Value, at: u64, verifier: PushVerifier| {
        verify_cred_request_hint(wire.to_string(), log.clone(), at, verifier)
    };
    for ((wire, ack), d) in hints.iter().zip(acks).zip(details) {
        for verifier in [PushVerifier::Client, PushVerifier::Relay] {
            let hint = verified(wire, now, verifier).unwrap();
            hint.check_sealed().unwrap();
            assert_eq!(hint.json(), jcs(wire).unwrap());
            assert_eq!(hint.ack_json(), jcs(ack).unwrap());
            assert_eq!(hint.expires_at() - hint.created_at(), 900_000);
            assert_eq!(hint.request().request_id, s(&wire["body"]["request_id"]));
            let open =
                |device: &str| hint.open(store.provider(), format!("{device}/enc"), device.into());
            match hint.state() {
                CredRequestHintStateInfo::Open { device_id, .. } => {
                    let request = open(&device_id).unwrap();
                    let plain = cred_request_read(s(&d["plain_jcs"])).unwrap();
                    assert!(request == plain, "{}", d["request"]);
                    assert_eq!(request.request_id, hint.request().request_id);
                    let other = ["dev-mac", "dev-phone"][usize::from(device_id == "dev-mac")];
                    assert!(open(other).is_err());
                }
                CredRequestHintStateInfo::Resolved { resolved_at, .. } => {
                    assert_eq!(resolved_at, hint.created_at());
                    assert_eq!(code(open("dev-mac")), "malformed");
                }
            }
        }
        push_ack_message(vec![jcs(ack).unwrap()]).unwrap();
        let (wire, log) = (wire.to_string(), log.clone());
        let client = PushVerifier::Client;
        assert_eq!(
            [
                code(verify_push_hint(wire.clone(), log.clone(), now, client)),
                code(verify_unlock_hint(wire.clone(), log.clone(), now, client)),
                code(verify_key_hint(wire, log, now, client)),
            ],
            ["malformed"; 3]
        );
    }
    let client = |i: usize| verified(&hints[i], now, PushVerifier::Client).unwrap();

    let book = PushHintBook::new();
    let about = client(0).request();
    let offer = |i: usize| book.offer_cred_request(client(i)).unwrap();
    assert_eq!(offer(0), HintOffer::Accepted);
    assert_eq!(offer(0), HintOffer::Idempotent);
    assert!(!book.is_cred_request_resolved(about.clone()).unwrap());
    assert_eq!(offer(3), HintOffer::Accepted);
    assert!(book.is_cred_request_resolved(about).unwrap());
    assert!(!book.is_cred_request_resolved(client(2).request()).unwrap());
    assert_eq!(offer(1), HintOffer::IgnoredAfterResolved);

    for c in list(&f["cred_requested_invalid"]) {
        let at = u(&c["now"]);
        for (verifier, want) in [
            (PushVerifier::Client, "client"),
            (PushVerifier::Relay, "relay"),
        ] {
            let got = verified(&c["hint"], at, verifier).and_then(|hint| {
                let book = PushHintBook::new();
                for i in list(&c["book"]) {
                    let before = verified(&hints[u(i) as usize], at, verifier).unwrap();
                    book.offer_cred_request(before).unwrap();
                }
                book.offer_cred_request(hint)
            });
            assert_eq!(code(got), s(&c[want]), "{}: {want}", c["name"]);
        }
    }
    for c in list(&f["cred_cross_kind"]) {
        if c["verifier"] == "cred" {
            let wire = &f[c["from"].as_str().unwrap()][u(&c["index"]) as usize];
            let got = code(verified(wire, now, PushVerifier::Client));
            assert_eq!(got, s(&c["code"]), "{}", c["name"]);
        }
    }
    for c in list(&f["cred_requested_invalid_acks"]) {
        assert_eq!(
            code(push_ack_message(vec![c["ack"].to_string()])),
            "malformed",
            "{}",
            c["name"]
        );
    }
}

/// Host role: every hint rebuilt byte for byte from its ephemeral.
#[cfg(all(feature = "host", feature = "test-vectors"))]
#[test]
fn the_hosts_hints_are_the_vectors() {
    use atem_client_ffi::types::KeyAlg;
    let f = fixture!("r9-vectors-push-hint.json");
    let vectors_keys = fixture!("r9-vectors-keys.json");
    let mut keys = SoftwareKeys::new();
    let host_key = &vectors_keys["keys"]["host-a"]["host_key"]["secret_hex"];
    keys.insert_ed25519(
        KeyId::new("host-a/host_key"),
        &unhex(&s(host_key)).try_into().unwrap(),
    );
    let store = Keys::new(keys);
    for (wire, d) in list(&f["cred_requested"])
        .iter()
        .zip(list(&f["cred_requested_details"]))
    {
        let body = &wire["body"];
        let about = CredRequestRef {
            account_id: s(&body["account_id"]),
            genesis_hash: s(&body["genesis_hash"]),
            host_id: s(&body["host_id"]),
            host_trust_gen: u(&body["host_trust_gen"]),
            request_id: s(&body["request_id"]),
        };
        let host_key: String = "host-a/host_key".into();
        let at = u(&body["created_at"]);
        let json = if body["state"] == "open" {
            let device = s(&d["device_id"]);
            let enc_key = PublicKeyData {
                alg: KeyAlg::X25519,
                raw: unhex(&s(&vectors_keys["keys"][&device]["enc"]["pub_hex"])),
            };
            let request = cred_request_read(s(&d["plain_jcs"])).unwrap();
            // With an ephemeral of its own the hint is the same but its seal.
            let fresh = sign_cred_request_hint(
                store.provider(),
                host_key.clone(),
                about.clone(),
                at,
                device.clone(),
                enc_key.clone(),
                request.clone(),
            )
            .unwrap();
            let mut fresh: Value = serde_json::from_str(&fresh).unwrap();
            assert_ne!(fresh["body"], *body);
            fresh["body"]["sealed_hash"] = body["sealed_hash"].clone();
            assert_eq!(fresh["body"], *body);
            sign_cred_request_hint_with_ikm(
                store.provider(),
                host_key,
                about,
                at,
                device,
                enc_key,
                request,
                unhex(&s(&d["ikmE_hex"])),
            )
        } else {
            let reason = match body["reason"].as_str().unwrap() {
                "approved" => CredRequestReason::Approved,
                "denied" => CredRequestReason::Denied,
                _ => CredRequestReason::Ended,
            };
            sign_cred_request_resolved_hint(store.provider(), host_key, about, reason, at)
        };
        assert_eq!(json.unwrap(), jcs(wire).unwrap());
    }
}
