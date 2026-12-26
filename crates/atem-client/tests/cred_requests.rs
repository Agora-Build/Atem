//! The vectors of credential requests and unlock
//! (`credentials/cred-requests-v1.json`, written by
//! `scripts/gen-cred-request-vectors.py` from designs/credentials.md, a
//! second implementation), run through the public API: an access request's
//! body, the `host.creds` messages both ways, an unlock's `ask`, the machine
//! proof, automatic unlock with its grant, and a host's `cred` state. The
//! `cred_requested` hint's vectors are the push hints' own
//! (`tests/cred_request_hint.rs`).
mod support;

use atem_client::KeyId;
use atem_client::KeyProvider;
use atem_client::SoftwareKeys;
use atem_client::credentials::CredRequest;
use atem_client::credentials::read::Signed;
use atem_client::custody::CustodyObject;
use atem_client::custody::unlock::{
    AutoEvidence, AutoUnlock, MachineProof, StationLock, UnlockGrantRequest, Verdict,
    check_request_auto, machine_proof_input, sign_unlock_grant, verify_machine_proof,
};
use atem_client::encoding::Hash32;
use atem_client::membership::{Entry, HostNow, Membership};
use atem_client::session::creds::{
    CredAnswerResult, CredRequestsResult, CredState, CredsRequest, HostLockResult,
};
use atem_client::session::unlock::UnlockPending;
use serde_json::{Value, json};
use support::{load, unhex32};

const VECTORS: &str = "credentials/cred-requests-v1";

fn cases<'a>(file: &'a Value, group: &str) -> &'a Vec<Value> {
    file[group].as_array().unwrap()
}

fn text<'a>(case: &'a Value, member: &str) -> &'a str {
    case[member].as_str().unwrap()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn json_of(case: &Value) -> Value {
    serde_json::from_str(text(case, "json")).unwrap()
}

/// The device list the vectors are over: the credentials vectors' with the
/// file's own `entries`.
fn list(file: &Value) -> Membership {
    let f = load("credentials/device-list-v1");
    let entries: Vec<_> = f["entries"]
        .as_array()
        .unwrap()
        .iter()
        .chain(file["inputs"]["entries"].as_array().unwrap())
        .map(|e| Entry::parse_bytes(e.to_string().as_bytes()).unwrap())
        .collect();
    let genesis = Hash32::from_hex(text(&f, "genesis_hash")).unwrap();
    let now = HostNow {
        wall_ms: f["now"]["wall_ms"].as_u64().unwrap(),
        mono_ms: f["now"]["mono_ms"].as_u64().unwrap(),
        boot_id: text(&f["now"], "boot_id").into(),
    };
    let list = Membership::verify_chain(text(&f, "account_id"), &genesis, &entries, &now)
        .unwrap()
        .membership;
    assert_eq!(list.head().to_json(), file["inputs"]["head"]);
    list
}

/// What a reader gave for a case: the JSON written back, or the reason.
fn judge(case: &Value, got: Result<Value, String>) {
    let expect = match &got {
        Ok(_) => json!({"accepted": true}),
        Err(reason) => json!({"refused": reason}),
    };
    assert_eq!(expect, case["expect"], "{}", case["name"]);
    if let Ok(written) = got {
        assert_eq!(written, json_of(case), "{}", case["name"]);
    }
}

#[test]
fn the_request_bodies() {
    let file = load(VECTORS);
    for case in cases(&file, "requests") {
        judge(
            case,
            CredRequest::from_json(&json_of(case))
                .map(|r| r.to_json())
                .map_err(|refusal| refusal.reason),
        );
    }
}

#[test]
fn the_messages_both_ways() {
    let file = load(VECTORS);
    for case in cases(&file, "messages") {
        let message = json_of(case);
        let data = &message["data"];
        let got = match (text(case, "to"), text(case, "op")) {
            ("host", _) => CredsRequest::decode(text(case, "json").as_bytes()).map(|r| r.to_json()),
            (_, "cred_requests_result") => CredRequestsResult::from_data(data).map(|r| r.to_json()),
            (_, "cred_answer_result") => CredAnswerResult::from_data(data).map(|r| r.to_json()),
            (_, "host_lock_result") => HostLockResult::from_data(data).map(|r| r.to_json()),
            other => panic!("{other:?}"),
        };
        judge(case, got.map_err(str::to_owned));
    }
}

#[test]
fn what_an_unlock_says_of_itself() {
    let file = load(VECTORS);
    for case in cases(&file, "asks") {
        judge(
            case,
            UnlockPending::from_data(&json_of(case)["data"])
                .map(|p| p.to_json())
                .map_err(str::to_owned),
        );
    }
}

/// Each proof against the list, and what the host signs for one: the input,
/// and its builder's low S from the key's high one.
#[test]
fn the_machine_proofs() {
    let file = load(VECTORS);
    let list = list(&file);
    for case in cases(&file, "machine_proofs") {
        let name = &case["name"];
        let hash = Hash32(unhex32(text(case, "request_hash")));
        let host = text(case, "host_id");
        let proof = MachineProof::from_json(&case["proof"]).unwrap();
        assert_eq!(proof.to_json(), case["proof"], "{name}");
        let expect = match verify_machine_proof(&list, host, &hash, &proof) {
            Ok(()) => json!({"accepted": true}),
            Err(refusal) => json!({"refused": refusal.code()}),
        };
        assert_eq!(expect, case["expect"], "{name}");
        if let Some(raw) = case.get("key_signature") {
            let input = machine_proof_input(list.account_id(), host, &hash);
            assert_eq!(input.as_bytes(), unhex(text(case, "input")), "{name}");
            let raw = unhex(raw.as_str().unwrap());
            assert_eq!(
                MachineProof::signed(proof.kind(), &raw),
                Ok(proof),
                "{name}"
            );
        }
    }
}

/// Each case as an app runs it: the `unlock_pending`, the copy it holds,
/// its evidence. An automatic unlock's grant asks nobody.
#[test]
fn automatic_unlock() {
    let file = load(VECTORS);
    let list = list(&file);
    let mut keys = SoftwareKeys::new();
    let manager = KeyId::new("mgr-1/auth");
    let signers = &load("credentials/host-lock-v1")["inputs"]["signers"];
    let secret = signers
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["device_id"] == "mgr-1")
        .map(|s| unhex32(text(s, "secret")))
        .unwrap();
    keys.insert_p256(manager.clone(), &secret).unwrap();
    let storage_key = unhex32(text(&file["auto"], "storage_key"));
    for case in cases(&file["auto"], "cases") {
        let name = &case["name"];
        let pending: Value = serde_json::from_str(text(case, "pending")).unwrap();
        let pending = UnlockPending::from_data(&pending["data"]).unwrap();
        let held = case["held"].as_str().map(|copy| {
            let copy = file["auto"]["copies"][copy].as_str().unwrap();
            CustodyObject::parse(copy.as_bytes()).unwrap()
        });
        let now = case["now"].as_u64().unwrap();
        let evidence = &case["evidence"];
        let lock = evidence["lock"].as_object().map(|lock| Signed {
            statement: unhex(lock["statement"].as_str().unwrap()),
            signature: unhex(lock["signature"].as_str().unwrap()),
        });
        let decided = check_request_auto(
            &list,
            text(case, "custodian"),
            held.as_ref().map(|copy| copy.body()),
            &pending.request,
            &pending.signature,
            now,
            &pending.ask,
            &AutoEvidence {
                own_channel: evidence["own_channel"] == true,
                lock: lock
                    .as_ref()
                    .map_or(StationLock::HasNone, StationLock::Statement),
                highest_seen: text(evidence, "highest_seen").parse().unwrap(),
                same_network: evidence["same_network"] == true,
                only_link: evidence["only_link"] == true,
            },
        );
        let expect = match decided {
            Err(refusal) => json!({"refused": refusal.code.as_str()}),
            Ok(AutoUnlock::AskPerson(person)) => {
                json!({"condition": person.condition, "reason": person.reason})
            }
            Ok(AutoUnlock::Release(checked)) => {
                assert_eq!(checked.verdict(), &Verdict::AutoRelease, "{name}");
                let request = UnlockGrantRequest::new(&list, &checked, &storage_key, now).unwrap();
                assert!(request.confirmations().is_empty(), "{name}");
                sign_unlock_grant(&keys, &manager, &request, &[], || (&list, now)).unwrap();
                json!({"released": true})
            }
        };
        assert_eq!(expect, case["expect"], "{name}");
    }
    // The managers' key above is the list's.
    assert_eq!(
        keys.public_key(&manager).unwrap(),
        list.member("mgr-1").unwrap().member.auth_key
    );
}

#[test]
fn the_lock_states() {
    let file = load(VECTORS);
    for case in cases(&file, "states") {
        judge(
            case,
            CredState::from_json(&json_of(case))
                .map(|s| s.to_json())
                .map_err(str::to_owned),
        );
    }
}
