//! `designs/protocol/fixtures/credentials/host-lock-v1.json` through the
//! bindings (`atem_client_ffi::host_lock`): the host lock statement read
//! strictly, a manager's `HostLockRequest` (its counter, the confirmation
//! the core says it asks and the purpose its `sign_request()` carries:
//! `HostLockRoutine`, no confirmation, or `HostLock`, a fresh one), the
//! synchronous signer, and both verifiers against a `MembershipLog` of
//! `credentials/device-list-v1.json`, every refusal as
//! `AtemError::Credential{code, detail}`.
// The provider-taking calls are the UniFFI layer's (default feature).
#![cfg(feature = "uniffi")]

use std::sync::{Arc, Mutex};

use atem_client::KeyProvider as _;
use atem_client::encoding::dec;
use atem_client::provider::KeyId;
use atem_client::{SignLabel, SigningInput, SoftwareKeys};
use atem_client_ffi::AtemError;
use atem_client_ffi::credentials::CredConfirmation;
use atem_client_ffi::host_lock::*;
use atem_client_ffi::log::MembershipLog;
use atem_client_ffi::provider::{AppKeyProvider, ProviderError};
use atem_client_ffi::types::{HostClock, PublicKeyData, SignRequest, SigningPurpose};
use serde_json::Value;

fn file() -> Value {
    serde_json::from_str(include_str!(
        "../../../designs/protocol/fixtures/credentials/host-lock-v1.json"
    ))
    .unwrap()
}

fn list_file() -> Value {
    serde_json::from_str(include_str!(
        "../../../designs/protocol/fixtures/credentials/device-list-v1.json"
    ))
    .unwrap()
}

fn s(v: &Value) -> String {
    v.as_str()
        .unwrap_or_else(|| panic!("not a string: {v}"))
        .to_owned()
}

/// A counter or a time: a decimal string.
fn n(v: &Value) -> u64 {
    s(v).parse().unwrap_or_else(|_| panic!("not a u64: {v}"))
}

fn flag(v: &Value) -> bool {
    v.as_bool().unwrap_or_else(|| panic!("not a flag: {v}"))
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    atem_client::encoding::hex(bytes)
}

fn clock() -> HostClock {
    let f = list_file();
    HostClock {
        wall_ms: f["now"]["wall_ms"].as_u64().unwrap(),
        mono_ms: f["now"]["mono_ms"].as_u64().unwrap(),
        boot_id: s(&f["now"]["boot_id"]),
    }
}

/// The committed device list, as an app verifies it.
fn log() -> Arc<MembershipLog> {
    let f = list_file();
    MembershipLog::verify(
        s(&f["account_id"]),
        s(&f["genesis_hash"]),
        f["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(Value::to_string)
            .collect(),
        clock(),
    )
    .unwrap()
}

/// The list with its `fork` carried to it: frozen.
fn frozen_log() -> Arc<MembershipLog> {
    let frozen = log().snapshot();
    frozen
        .extend(vec![list_file()["fork"].to_string()], clock())
        .unwrap();
    assert!(frozen.frozen().is_some());
    frozen
}

fn log_of(
    case: &Value,
    log: &Arc<MembershipLog>,
    frozen: &Arc<MembershipLog>,
) -> Arc<MembershipLog> {
    if flag(&case["frozen"]) {
        frozen.clone()
    } else {
        log.clone()
    }
}

fn refused<T: std::fmt::Debug>(got: Result<T, AtemError>) -> (String, String) {
    match got {
        Ok(got) => panic!("not refused: {got:?}"),
        Err(AtemError::Credential { code, detail }) => (code, detail),
        Err(other) => panic!("not a credential refusal: {other:?}"),
    }
}

fn expected(case: &Value) -> Option<(String, String)> {
    let expect = &case["expect"];
    expect
        .get("class")
        .map(|class| (s(class), s(&expect["reason"])))
}

/// The vectors' signers as the app's provider, recording each request.
struct Keys {
    keys: SoftwareKeys,
    requests: Mutex<Vec<SignRequest>>,
    declines: bool,
}

impl Keys {
    fn new(v: &Value, declines: bool) -> Arc<Self> {
        let mut keys = SoftwareKeys::new();
        for m in v["inputs"]["signers"].as_array().unwrap() {
            let id = KeyId::new(s(&m["device_id"]));
            let secret: [u8; 32] = unhex(&s(&m["secret"])).try_into().unwrap();
            match m["alg"].as_str().unwrap() {
                "p256" => keys.insert_p256(id, &secret).unwrap(),
                _ => keys.insert_ed25519(id, &secret),
            }
        }
        Arc::new(Keys {
            keys,
            requests: Mutex::new(Vec::new()),
            declines,
        })
    }
}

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
        if self.declines {
            return Err(ProviderError::Cancelled {
                reason: "declined".into(),
            });
        }
        // The statement is its own signing input, under its label.
        let fields = dec(&request.input).unwrap();
        assert_eq!(fields[0], SignLabel::HostLock.as_str().as_bytes());
        let input = SigningInput::fields(SignLabel::HostLock, &fields[1..]);
        self.keys
            .sign(&KeyId::new(request.key_id), &input)
            .map_err(|_| ProviderError::UnknownKey)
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

fn fields_of(c: &Value) -> HostLock {
    HostLock {
        account: s(&c["account"]),
        signer: s(&c["signer"]),
        host_id: s(&c["host_id"]),
        counter: n(&c["counter"]),
        locked: flag(&c["locked"]),
        auto: flag(&c["auto"]),
        time: n(&c["time"]),
    }
}

#[test]
fn statements_are_read_strictly() {
    let v = file();
    let statements = v["statements"].as_array().unwrap();
    assert_eq!(statements.len(), 10);
    for c in statements {
        assert_eq!(
            host_lock_parse(unhex(&s(&c["statement"]))).unwrap(),
            fields_of(c),
            "{}",
            s(&c["name"])
        );
    }
    let cases = v["parse_refused"].as_array().unwrap();
    assert_eq!(cases.len(), 28);
    let log = log();
    for c in cases {
        let statement = unhex(&s(&c["statement"]));
        let expect = (s(&c["class"]), s(&c["reason"]));
        assert_eq!(refused(host_lock_parse(statement.clone())), expect);
        // And so by every function that takes a statement.
        assert_eq!(
            refused(verify_host_lock(
                log.clone(),
                statement.clone(),
                vec![0; 64],
                0
            )),
            expect
        );
        assert_eq!(
            refused(verify_host_lock_for_host(
                log.clone(),
                statement.clone(),
                vec![0; 64],
                "dev-1".into(),
                0
            )),
            expect
        );
        assert_eq!(
            refused(
                HostLockRequest::new(
                    log.clone(),
                    "mgr-1".into(),
                    "dev-1".into(),
                    true,
                    true,
                    1,
                    Some(statement),
                    "mgr-1".into()
                )
                .map(|_| ())
            ),
            expect
        );
    }
}

fn request_of(c: &Value, log: Arc<MembershipLog>) -> Result<Arc<HostLockRequest>, AtemError> {
    HostLockRequest::new(
        log,
        s(&c["signer"]),
        s(&c["host_id"]),
        flag(&c["locked"]),
        flag(&c["auto"]),
        n(&c["time"]),
        c["previous"].as_str().map(unhex),
        s(&c["signer"]),
    )
}

#[test]
fn a_request_sets_the_counter_and_says_the_confirmation() {
    let v = file();
    let (log, frozen) = (log(), frozen_log());
    let keys = Keys::new(&v, false);
    let cases = v["requests"].as_array().unwrap();
    assert_eq!(cases.len(), 50);
    let (mut routine, mut fresh, mut refusals) = (0, 0, 0);
    for c in cases {
        let name = s(&c["name"]);
        let log = log_of(c, &log, &frozen);
        let got = request_of(c, log.clone());
        if let Some(expect) = expected(c) {
            assert_eq!(refused(got.map(|_| ())), expect, "{name}");
            refusals += 1;
            continue;
        }
        let request = got.unwrap_or_else(|e| panic!("{name}: {e:?}"));
        let expect = &c["expect"];
        // The confirmation, and the purpose the key is asked with.
        let confirmation = request.confirmation();
        let (word, purpose) = match confirmation {
            CredConfirmation::Routine => ("routine", SigningPurpose::HostLockRoutine),
            CredConfirmation::Fresh => ("fresh", SigningPurpose::HostLock),
        };
        assert_eq!(word, s(&expect["confirmation"]), "{name}");
        match confirmation {
            CredConfirmation::Routine => routine += 1,
            CredConfirmation::Fresh => fresh += 1,
        }
        let statement = unhex(&s(&expect["statement"]));
        let sign_request = request.sign_request();
        assert_eq!(sign_request.purpose, purpose, "{name}");
        assert_eq!(
            sign_request.fresh_confirmation,
            confirmation == CredConfirmation::Fresh,
            "{name}"
        );
        assert_eq!(sign_request.key_id, s(&c["signer"]));
        assert_eq!(sign_request.label, "atem-host-lock-v1");
        assert_eq!(sign_request.input, statement, "{name}");
        assert_eq!(sign_request.body_json, None);
        // The statement: the counter set, the fields as asked.
        assert_eq!(request.statement_bytes(), statement, "{name}");
        let lock = request.statement();
        assert_eq!(lock, host_lock_parse(statement.clone()).unwrap());
        assert_eq!(lock.counter, n(&expect["counter"]), "{name}");
        assert_eq!(
            (
                lock.signer.clone(),
                lock.host_id.clone(),
                lock.locked,
                lock.auto,
                lock.time
            ),
            (
                s(&c["signer"]),
                s(&c["host_id"]),
                flag(&c["locked"]),
                flag(&c["auto"]),
                n(&c["time"])
            )
        );
        // Signed at once: the provider is asked exactly that request, and
        // the signature is the vectors' (RFC 6979), which a Station takes.
        let asked = keys.requests.lock().unwrap().len();
        let signature = sign_host_lock(keys.clone(), request.clone()).unwrap();
        assert_eq!(hex(&signature), s(&expect["signature"]), "{name}");
        let recorded = keys.requests.lock().unwrap();
        assert_eq!(recorded.len(), asked + 1);
        assert_eq!(recorded[asked], sign_request, "{name}");
        drop(recorded);
        assert_eq!(request.finish(signature.clone()).unwrap(), signature);
        assert_eq!(
            verify_host_lock(log, statement, signature, lock.counter - 1).unwrap(),
            lock
        );
    }
    assert_eq!((routine, fresh, refusals), (18, 10, 22));
}

#[test]
fn finish_and_the_signer_refuse() {
    let v = file();
    let log = log();
    let keys = Keys::new(&v, false);
    let request = HostLockRequest::new(
        log.clone(),
        "mgr-1".into(),
        "dev-1".into(),
        false,
        true,
        7,
        None,
        "mgr-1".into(),
    )
    .unwrap();
    let signature = sign_host_lock(keys.clone(), request.clone()).unwrap();
    assert_eq!(
        refused(request.finish(signature[..63].to_vec())),
        (
            "bad_signature".to_owned(),
            "a signature is 64 bytes".to_owned()
        )
    );
    // Another key than the signer's in the log.
    let other = HostLockRequest::new(
        log.clone(),
        "mgr-1".into(),
        "dev-1".into(),
        false,
        true,
        7,
        None,
        "mgr-old".into(),
    )
    .unwrap();
    assert_eq!(
        refused(sign_host_lock(keys.clone(), other)).0,
        "bad_signature"
    );
    // The owner declines: nothing is signed.
    let declines = Keys::new(&v, true);
    assert_eq!(
        refused(sign_host_lock(declines.clone(), request)),
        (
            "signing_failed".to_owned(),
            "cancelled: declined".to_owned()
        )
    );
    assert_eq!(declines.requests.lock().unwrap().len(), 1);
}

#[test]
fn a_station_and_a_custodian_verify() {
    let v = file();
    let (log, frozen) = (log(), frozen_log());
    let cases = v["verify"].as_array().unwrap();
    assert_eq!(cases.len(), 40);
    let mut accepted = 0;
    for c in cases {
        let name = s(&c["name"]);
        let statement = unhex(&s(&c["statement"]));
        let got = verify_host_lock(
            log_of(c, &log, &frozen),
            statement.clone(),
            unhex(&s(&c["signature"])),
            n(&c["held_counter"]),
        );
        match expected(c) {
            Some(expect) => assert_eq!(refused(got), expect, "{name}"),
            None => {
                let lock = got.unwrap_or_else(|e| panic!("{name}: {e:?}"));
                assert_eq!(lock, host_lock_parse(statement).unwrap(), "{name}");
                accepted += 1;
            }
        }
    }
    assert_eq!(accepted, 8);
}

#[test]
fn the_host_verifies_its_own() {
    let v = file();
    let (log, frozen) = (log(), frozen_log());
    let cases = v["verify_for_host"].as_array().unwrap();
    assert_eq!(cases.len(), 41);
    let mut accepted = 0;
    for c in cases {
        let name = s(&c["name"]);
        let statement = unhex(&s(&c["statement"]));
        let got = verify_host_lock_for_host(
            log_of(c, &log, &frozen),
            statement.clone(),
            unhex(&s(&c["signature"])),
            s(&c["host_id"]),
            n(&c["applied_counter"]),
        );
        match expected(c) {
            Some(expect) => assert_eq!(refused(got), expect, "{name}"),
            None => {
                let lock = got.unwrap_or_else(|e| panic!("{name}: {e:?}"));
                assert_eq!(lock, host_lock_parse(statement).unwrap(), "{name}");
                accepted += 1;
            }
        }
    }
    assert_eq!(accepted, 10);
}
