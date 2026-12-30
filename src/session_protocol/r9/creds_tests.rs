//! The host's lock state and `host.creds` on the host's r9 side (session-v1
//! R9.17) in process, as `unlock_tests` has it: the apps are the shared
//! core, the runtime's side is played by the test.
use super::tests::{Rig, bot, phone};
use super::*;
use crate::session_protocol::membership::r9log::{self, MAC};
use atem_client::connect::{Event as CEvent, Identity};
use atem_client::session::creds::{
    CREDS_FEATURE, CredAnswer, CredCause, CredRequestsResult, CredState, CredsRequest, LockState,
};
use serde_json::json;

const HOST: &str = super::tests::HOST;

fn state(state: LockState, cause: CredCause, since: u64) -> CredState {
    CredState::new(CredState {
        state,
        since,
        cause,
        by: (cause == CredCause::Grant).then(|| MAC.to_string()),
        lock: 0,
        defaults: Vec::new(),
        tools: None,
    })
    .unwrap()
}

fn mac() -> Identity {
    Identity::native(MAC, r9log::auth(MAC))
}

fn give(rig: &mut Rig, cred: Option<CredState>) {
    let mono = rig.now.host.mono_ms;
    rig.engine.set_cred(cred, mono);
}

fn send_raw(rig: &mut Rig, handle: &str, message: &Value) {
    let mono = rig.now.host.mono_ms;
    let frame = rig.attached(handle).seal_unchecked(message, mono).unwrap();
    rig.send_frame(handle, &frame);
}

/// `handle`'s lock states told since the last look, and its session
/// messages and errors.
fn told(rig: &mut Rig, handle: &str) -> (Vec<CredState>, Vec<Value>) {
    rig.pump();
    let (mut states, mut replies) = (Vec::new(), Vec::new());
    for event in rig.events(handle) {
        match event {
            CEvent::CredChanged(cred) => states.push(*cred),
            CEvent::Family(f) if f.family == "session" => replies.extend(f.data),
            CEvent::Error(e) => replies.push(json!({"code": e.code, "detail": e.detail})),
            _ => {}
        }
    }
    (states, replies)
}

#[test]
fn a_native_reads_the_lock_state_in_its_welcome_and_when_it_changes() {
    let mut rig = Rig::new();
    rig.link_up();
    rig.connect("ch-before", mac());
    let welcome = rig.attached("ch-before").welcome();
    assert!(!welcome.features.iter().any(|f| f == CREDS_FEATURE));
    assert_eq!(welcome.cred, None);

    let locked = state(LockState::Locked, CredCause::Start, 5);
    give(&mut rig, Some(locked.clone()));
    rig.advance(1000);
    rig.connect("ch-phone", phone());
    rig.advance(1000);
    rig.connect("ch-bot", bot());
    let welcome = rig.attached("ch-phone").welcome();
    assert!(welcome.features.iter().any(|f| f == CREDS_FEATURE));
    assert_eq!(welcome.cred, Some(locked.clone()), "any native member");
    assert_eq!(rig.attached("ch-bot").welcome().cred, None, "a service");
    told(&mut rig, "ch-phone");
    told(&mut rig, "ch-bot");

    give(&mut rig, Some(locked));
    assert_eq!(told(&mut rig, "ch-phone").0, [], "nothing changed");
    let open = state(LockState::Unlocked, CredCause::Grant, 9);
    give(&mut rig, Some(open.clone()));
    assert_eq!(told(&mut rig, "ch-phone").0, [open]);
    assert_eq!(told(&mut rig, "ch-bot"), (vec![], vec![]));
}

#[test]
fn the_four_requests_refuse_in_unlock_gets_order() {
    let mut rig = Rig::new();
    rig.link_up();
    rig.connect("ch-mac", mac());
    rig.advance(1000);
    rig.connect("ch-phone", phone());
    rig.advance(1000);
    rig.connect("ch-bot", bot());
    let id = || uuid::Uuid::new_v4().to_string();
    let lock = rig.log.host_lock(MAC, HOST, 1, (true, true));
    let requests = [
        CredsRequest::Requests { id: id() },
        CredsRequest::Answer {
            id: id(),
            request_id: id(),
            answer: CredAnswer::Denied,
        },
        CredsRequest::HostLock { id: id(), lock },
        CredsRequest::UnlockBegin { id: id() },
    ]
    .map(|request| request.to_json());
    // Not listed.
    for request in &requests {
        send_raw(&mut rig, "ch-mac", request);
        let reply = told(&mut rig, "ch-mac").1.remove(0);
        assert_eq!(reply["code"], "unsupported_version", "{request}");
    }
    give(
        &mut rig,
        Some(state(LockState::Locked, CredCause::Start, 5)),
    );
    for request in &requests {
        // A service, and a native that isn't a custodian; one that doesn't
        // read is refused for that first.
        send_raw(&mut rig, "ch-bot", request);
        assert_eq!(told(&mut rig, "ch-bot").1[0]["code"], "forbidden");
        send_raw(&mut rig, "ch-phone", request);
        assert_eq!(told(&mut rig, "ch-phone").1[0]["code"], "forbidden");
        let mut bad = request.clone();
        bad["data"]["more"] = json!(1);
        send_raw(&mut rig, "ch-phone", &bad);
        let reply = told(&mut rig, "ch-phone").1.remove(0);
        assert_eq!(reply["code"], "invalid_request", "{request}");
    }
    assert!(rig.engine.take_creds_calls().is_empty());

    // A custodian's reach the runtime, in order, and its answer the app.
    for request in &requests {
        send_raw(&mut rig, "ch-mac", request);
    }
    let calls = rig.engine.take_creds_calls();
    let came: Vec<Value> = calls.iter().map(|call| call.request.to_json()).collect();
    assert_eq!(came, requests);
    // An app whose welcome listed the feature.
    rig.advance(1000);
    rig.connect("ch-mac-2", mac());
    let mono = rig.now.host.mono_ms;
    let mac = rig.attached("ch-mac-2");
    let (id, frame) = mac.send_cred_requests(mono).unwrap();
    rig.send_frame("ch-mac-2", &frame);
    let calls = rig.engine.take_creds_calls();
    let answer = CredRequestsResult::new(&id, Vec::new()).unwrap();
    let bytes = answer.to_json().to_string().into_bytes();
    rig.engine.creds_reply(&calls[0].attachment, &bytes, mono);
    let got = told(&mut rig, "ch-mac-2").1;
    assert_eq!(CredRequestsResult::from_data(&got[0]).unwrap(), answer);

    // Without a list any more, what still waits is dropped.
    send_raw(&mut rig, "ch-mac", &requests[0]);
    give(&mut rig, None);
    assert!(rig.engine.take_creds_calls().is_empty());
}
