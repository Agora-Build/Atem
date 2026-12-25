//! The `host.creds` ops on an r9 channel (designs/credentials.md
//! "Requests", "Unlock"; `atem_client::session::creds`), through the public
//! API: the feature, who may send them, the four requests and their
//! answers, what the builders refuse, what answers what, and the errors.
//! What the readers accept and refuse is in the vectors
//! (`credentials/cred-requests-v1.json`, `tests/cred_requests.rs`); the ops
//! over a channel are in `tests/client_e2e.rs` (`creds_ops`).
use atem_client::account_key::SignedStatement;
use atem_client::credentials::{CredRequest, REQUEST_LIFETIME_MS};
use atem_client::principal::Need;
use atem_client::session::creds::{
    CREDS_FEATURE, CredAnswer, CredAnswerOutcome, CredAnswerResult, CredRequestsResult, CredsError,
    CredsRequest, HostLockResult, MAX_REQUESTS, creds_allowed,
};
use atem_client::session::r9::Incoming;
use atem_client::session::unlock::UnlockError;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};

const ID: &str = "aaaaaaaa-0000-4000-8000-0000000000e1";
const RE: &str = "aaaaaaaa-0000-4000-8000-0000000000e2";
const ASKED: &str = "3f2a9c4e-8b1d-4e6f-9a7b-2c5d8e1f4a6b";
const OTHER: &str = "7c1e5a2b-9d3f-4a8e-b6c4-1f2e3d4c5b6a";
const V5: &str = "6ba7b810-9dad-51d1-80b4-00c04fd430c8";

fn bytes(message: &Value) -> Vec<u8> {
    message.to_string().into_bytes()
}

fn asked(created_at: u64) -> CredRequest {
    CredRequest {
        request_id: ASKED.into(),
        reference: "FISH_AUDIO_DEMO_KEY".into(),
        why: "Run the audio test".into(),
        session_id: None,
        project_id: None,
        repo: None,
        created_at,
        expires_at: created_at + REQUEST_LIFETIME_MS,
    }
}

fn statement() -> SignedStatement {
    SignedStatement {
        statement: vec![1; 120],
        signature: vec![2; 64],
    }
}

fn requests() -> [CredsRequest; 4] {
    [
        CredsRequest::Requests { id: ID.into() },
        CredsRequest::Answer {
            id: ID.into(),
            request_id: ASKED.into(),
            answer: CredAnswer::Repo,
        },
        CredsRequest::HostLock {
            id: ID.into(),
            lock: statement(),
        },
        CredsRequest::UnlockBegin { id: ID.into() },
    ]
}

#[test]
fn the_feature_and_who_may_send_the_ops() {
    assert_eq!(CREDS_FEATURE, "host.creds");
    assert!(creds_allowed(&["host.creds".to_owned()]));
    assert!(!creds_allowed(&["host.unlock".to_owned()]));
    for request in requests() {
        assert_eq!(
            Need::of_request("session", &request.to_json()["data"]),
            Ok(Need::Unlock),
            "{}: unlock_get's need",
            request.op()
        );
    }
    // An answer is no request.
    for op in [
        "cred_requests_result",
        "cred_answer_result",
        "host_lock_result",
    ] {
        assert!(Need::of_request("session", &json!({"op": op})).is_err());
    }
}

/// Each request's wire form, read back as the host reads it.
#[test]
fn each_request_is_written_and_read() {
    let forms = [
        json!({"v": 1, "op": "cred_requests", "id": ID}),
        json!({"v": 1, "op": "cred_answer", "id": ID, "request_id": ASKED, "answer": "repo"}),
        json!({"v": 1, "op": "host_lock", "id": ID, "lock": {
            "statement": STANDARD.encode([1u8; 120]), "signature": STANDARD.encode([2u8; 64])}}),
        json!({"v": 1, "op": "unlock_begin", "id": ID}),
    ];
    for (request, data) in requests().into_iter().zip(forms) {
        let message = json!({"type": "session", "data": data});
        assert_eq!(request.to_json(), message);
        assert_eq!(CredsRequest::decode(&bytes(&message)), Ok(request.clone()));
        assert_eq!(request.id(), ID);
        // The client classifies its own op as nothing it reads.
        assert_eq!(Incoming::parse(&bytes(&message)), Ok(Incoming::Other));
    }
    for answer in CredAnswer::ALL {
        assert_eq!(CredAnswer::of_str(answer.as_str()), Some(answer));
    }
    assert_eq!(CredAnswer::of_str("everywhere"), None);
}

/// Each answer's wire form, read back by the client, for its own request
/// only.
#[test]
fn each_answer_is_written_and_read_for_its_request() {
    let list = CredRequestsResult::new(ID, vec![asked(1_000), asked(1_000), asked(2_000)]).unwrap();
    let recorded = CredAnswerResult::new(ID, ASKED, CredAnswerOutcome::Recorded).unwrap();
    let locked = HostLockResult::new(ID, 7).unwrap();
    assert_ne!(list.id, ID, "an answer's own fresh id");
    assert_eq!(
        list.to_json(),
        json!({"type": "session", "data": {"v": 1, "op": "cred_requests_result", "id": list.id,
            "re": ID, "requests": [asked(1_000).to_json(), asked(1_000).to_json(), asked(2_000).to_json()]}})
    );
    assert_eq!(
        recorded.to_json(),
        json!({"type": "session", "data": {"v": 1, "op": "cred_answer_result", "id": recorded.id,
            "re": ID, "request_id": ASKED, "outcome": "recorded"}})
    );
    assert_eq!(
        locked.to_json(),
        json!({"type": "session", "data": {"v": 1, "op": "host_lock_result", "id": locked.id,
            "re": ID, "counter": 7}})
    );
    assert_eq!(
        Incoming::parse(&bytes(&list.to_json())),
        Ok(Incoming::CredRequestsResult(Box::new(list.clone())))
    );
    assert_eq!(
        Incoming::parse(&bytes(&recorded.to_json())),
        Ok(Incoming::CredAnswerResult(recorded.clone()))
    );
    assert_eq!(
        Incoming::parse(&bytes(&locked.to_json())),
        Ok(Incoming::HostLockResult(locked.clone()))
    );

    for (at, request) in requests().iter().enumerate() {
        assert_eq!(list.answers(request), at == 0, "{}", request.op());
        assert_eq!(recorded.answers(request), at == 1, "{}", request.op());
        assert_eq!(locked.answers(request), at == 2, "{}", request.op());
    }
    let of = |id: &str, request_id: &str| CredsRequest::Answer {
        id: id.into(),
        request_id: request_id.into(),
        answer: CredAnswer::Repo,
    };
    assert!(!recorded.answers(&of(RE, ASKED)), "another request");
    assert!(!recorded.answers(&of(ID, OTHER)), "another access request");
    assert!(!list.answers(&CredsRequest::Requests { id: RE.into() }));
    assert!(!locked.answers(&CredsRequest::HostLock {
        id: RE.into(),
        lock: statement(),
    }));
}

/// The host's builders refuse what the client's readers refuse.
#[test]
fn the_builders_refuse_what_the_readers_refuse() {
    assert!(CredRequestsResult::new(ID, vec![]).is_ok());
    assert!(CredRequestsResult::new(ID, vec![asked(1); MAX_REQUESTS]).is_ok());
    assert_eq!(
        CredRequestsResult::new(ID, vec![asked(1); MAX_REQUESTS + 1]),
        Err("requests")
    );
    assert_eq!(
        CredRequestsResult::new(ID, vec![asked(2), asked(1)]),
        Err("requests"),
        "not oldest first"
    );
    let outside = CredRequest {
        why: " ".into(),
        ..asked(1)
    };
    assert_eq!(CredRequestsResult::new(ID, vec![outside]), Err("requests"));
    assert_eq!(CredRequestsResult::new("re", vec![]), Err("re"));
    assert_eq!(
        CredAnswerResult::new(ID, V5, CredAnswerOutcome::Ended),
        Err("request_id")
    );
    assert_eq!(
        CredAnswerResult::new(V5, ASKED, CredAnswerOutcome::Ended),
        Err("re")
    );
    assert_eq!(HostLockResult::new(ID, 0), Err("counter"));
    assert_eq!(HostLockResult::new(ID, 1 << 53), Err("counter"));
    assert!(HostLockResult::new(ID, (1 << 53) - 1).is_ok());
    assert_eq!(HostLockResult::new("re", 1), Err("re"));
}

/// The refusals are `unlock_get`'s session errors, code by code.
#[test]
fn the_errors_are_unlock_gets() {
    let pairs = [
        (
            CredsError::UnsupportedVersion,
            UnlockError::UnsupportedVersion,
        ),
        (
            CredsError::InvalidRequest("why".into()),
            UnlockError::InvalidRequest("why"),
        ),
        (CredsError::Forbidden, UnlockError::Forbidden),
        (
            CredsError::StaleTarget("the host is unlocked"),
            UnlockError::StaleTarget,
        ),
    ];
    for (creds, unlock) in pairs {
        let error = creds.to_error(Some(RE));
        assert_eq!(error.code, unlock.to_error(Some(RE)).code);
        assert_eq!(error.re.as_deref(), Some(RE));
        assert_eq!(error.detail.as_deref(), Some(creds.detail()));
    }
}
