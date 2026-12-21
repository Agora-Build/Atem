use super::*;
use atem_client::account_key::{KeyCode, KeyMode, KeyNeed};
use atem_client::session::keys::{ItemOutcome, KeyGet, KeyPut};
use serde_json::Value;

use crate::memory::crypto::EncryptionMode;
use crate::memory::fake_astation::{DEVICE_ID, UnlockedDevice, signed_state};
use crate::runtime::custody::jobs::{Given, NoAgent};

/// The carrier's jobs until `count` are done (each on a thread of its own).
fn wait(carrier: &mut Carrier, count: usize) -> Vec<Done> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut done = Vec::new();
    while done.len() < count {
        assert!(
            std::time::Instant::now() < deadline,
            "the agent never answered"
        );
        done.extend(carrier.poll());
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    done
}

fn data(reply: &Reply) -> Value {
    let message: Value = serde_json::from_slice(&reply.bytes).unwrap();
    message["data"].clone()
}

fn get(id: &str) -> KeysCall {
    KeysCall {
        attachment: "att-1".into(),
        manager: "dev-mac".into(),
        op: KeysOp::Get(KeyGet { id: id.into() }),
    }
}

const RE: &str = "11111111-2222-4333-8444-555555555555";
const RE2: &str = "11111111-2222-4333-8444-666666666666";

/// `key_get` gets `key_info` from what the agent says counts: the host's
/// device id and pinned device key, the current kid, what it holds and
/// needs.
#[test]
fn key_get_answers_with_what_counts() {
    let dir = tempfile::tempdir().unwrap();
    let mut device = UnlockedDevice::new(dir.path());
    crate::memory::fake_astation::make_current(&device.paths, &device.server.astation, "0123abcd");
    let mut carrier = Carrier::new(Arc::new(Given(device.agent.clone(), None)));
    carrier.call(get(RE));
    let done = wait(&mut carrier, 1);
    let Done::Answered(reply, Some(report)) = &done[0] else {
        panic!("{done:?}")
    };
    assert_eq!(reply.attachment, "att-1");
    let info = KeyInfo::from_data(&data(reply)).unwrap();
    assert_eq!(info.re, RE);
    assert_eq!(info.device_id, DEVICE_ID);
    assert_eq!(info.device_pub, device.keys.device_pub());
    assert_eq!(info.current_kid.as_deref(), Some("0123abcd"));
    assert_eq!(info.lacking.as_deref(), Some("0123abcd"));
    assert_eq!(info.need, Some(KeyNeed::Grant));
    assert_eq!(report.status.need, Some(KeyNeed::Grant));
    // Once K is put, a later get says so.
    device.set_key(EncryptionMode::Enabling, "0123abcd", [3; 32]);
    carrier.call(get(RE2));
    let done = wait(&mut carrier, 1);
    let Done::Answered(reply, _) = &done[0] else {
        panic!()
    };
    let info = KeyInfo::from_data(&data(reply)).unwrap();
    assert_eq!(info.held, ["0123abcd"]);
    assert_eq!(info.lacking, None);
    assert_eq!(info.state.map(|s| s.mode), Some(KeyMode::Enabling));
}

/// `key_info.held_plain` (R-20): what the runtime's last pass under the
/// counting `enabling` held without a report, only while that kid's
/// `enabling` counts with none; 0 for another kid.
#[test]
fn key_get_says_what_the_last_pass_held_without_a_report() {
    let dir = tempfile::tempdir().unwrap();
    let mut device = UnlockedDevice::new(dir.path());
    device.set_key(EncryptionMode::Enabling, "0123abcd", [3; 32]);
    let mut carrier = Carrier::new(Arc::new(Given(device.agent.clone(), None)));
    let held_plain = |carrier: &mut Carrier, re: &str| {
        carrier.call(get(re));
        let done = wait(carrier, 1);
        let Done::Answered(reply, _) = &done[0] else {
            panic!("{done:?}")
        };
        let info = KeyInfo::from_data(&data(reply)).unwrap();
        (info.held_plain, info.held_vaults)
    };
    // 3 plain items, one of them the summary of a vault that waits whole.
    let held = crate::memory::crypto::HeldPlain {
        memories: 2,
        vault_fields: 1,
        vaults_waiting: 1,
        waiting_sealed: 4,
        ..Default::default()
    };
    assert_eq!(held_plain(&mut carrier, RE), (0, 0));
    carrier.set_held_plain(Some(("0123abcd".into(), held)));
    assert_eq!(held_plain(&mut carrier, RE2), (3, 1));
    carrier.set_held_plain(Some(("89abcdef".into(), held)));
    assert_eq!(held_plain(&mut carrier, RE), (0, 0), "another kid's");
    // Under `on` nothing is held for the owner any more.
    carrier.set_held_plain(Some(("0123abcd".into(), held)));
    device.state(EncryptionMode::On, Some("0123abcd"));
    assert_eq!(held_plain(&mut carrier, RE2), (0, 0));
}

/// `key_put` gets each item as the agent judged it; a resend is judged
/// again (no memo, Atem's reading R-12): `duplicate` for what applied.
#[test]
fn key_put_answers_each_item_and_a_resend_is_a_duplicate() {
    let dir = tempfile::tempdir().unwrap();
    let device = UnlockedDevice::new(dir.path());
    let state = signed_state(
        &device.paths,
        &device.server.astation,
        KeyMode::On,
        "0123abcd",
    );
    let grant = device.grant("0123abcd", [9; 32]);
    let put = KeyPut {
        id: RE.into(),
        state: Some(state),
        grants: vec![grant],
    };
    let mut carrier = Carrier::new(Arc::new(Given(device.agent.clone(), None)));
    let call = |put: &KeyPut| KeysCall {
        attachment: "att-1".into(),
        manager: "dev-mac".into(),
        op: KeysOp::Put(Box::new(put.clone())),
    };
    carrier.call(call(&put));
    let done = wait(&mut carrier, 1);
    let Done::Answered(reply, Some(report)) = &done[0] else {
        panic!("{done:?}")
    };
    let result = KeyPutResult::from_data(&data(reply)).unwrap();
    assert_eq!(result.re, RE);
    assert_eq!(result.state.unwrap().outcome, ItemOutcome::Applied);
    assert_eq!(result.grants[0].outcome, ItemOutcome::Applied);
    assert_eq!(report.status.held, ["0123abcd"]);
    carrier.call(call(&KeyPut {
        id: RE2.into(),
        ..put.clone()
    }));
    let done = wait(&mut carrier, 1);
    let Done::Answered(reply, _) = &done[0] else {
        panic!()
    };
    let result = KeyPutResult::from_data(&data(reply)).unwrap();
    assert_eq!(result.state.unwrap().outcome, ItemOutcome::Duplicate);
    assert_eq!(result.grants[0].outcome, ItemOutcome::Duplicate);
    // A grant of a kid not listed waits.
    let later = KeyPut {
        id: "11111111-2222-4333-8444-777777777777".into(),
        state: None,
        grants: vec![{
            let mut log =
                crate::memory::fake_astation::manager_log(&device.paths, &device.server.astation);
            let committed = log.log.clone();
            let grant = device.grant("89abcdef", [1; 32]);
            // Back to the list before it listed 89abcdef.
            log.log = committed;
            crate::memory::fake_astation::commit_list(&device.paths, &log.log, DEVICE_ID);
            grant
        }],
    };
    carrier.call(call(&later));
    let done = wait(&mut carrier, 1);
    let Done::Answered(reply, _) = &done[0] else {
        panic!()
    };
    let result = KeyPutResult::from_data(&data(reply)).unwrap();
    assert_eq!(result.grants[0].outcome, ItemOutcome::Pending);
    assert_eq!(result.grants[0].code, Some(KeyCode::KidNotListed));
}

/// With no agent running a custodian gets `busy` (`the cred agent is
/// unavailable`), and a refresh says why.
#[test]
fn no_agent_is_busy() {
    let mut carrier = Carrier::new(Arc::new(NoAgent));
    carrier.call(get(RE));
    carrier.refresh(true);
    let done = wait(&mut carrier, 2);
    let Done::Answered(reply, None) = &done[0] else {
        panic!("{done:?}")
    };
    let error = data(reply);
    assert_eq!(error["op"], "error");
    assert_eq!(error["code"], "busy");
    assert_eq!(error["detail"], BUSY_AGENT);
    assert_eq!(error["re"], RE);
    assert!(matches!(&done[1], Done::Status(Err(_))));
    assert!(carrier.idle());
}

/// Refreshes queue once: a reconcile asked while one is queued joins it.
#[test]
fn refreshes_coalesce() {
    let dir = tempfile::tempdir().unwrap();
    let device = UnlockedDevice::new(dir.path());
    let mut carrier = Carrier::new(Arc::new(Given(device.agent.clone(), None)));
    carrier.call(get(RE));
    carrier.refresh(false);
    carrier.refresh(true);
    carrier.refresh(false);
    let done = wait(&mut carrier, 2);
    assert!(matches!(&done[1], Done::Status(Ok(_))));
    std::thread::sleep(std::time::Duration::from_millis(50));
    assert!(carrier.poll().is_empty(), "one refresh");
    assert!(carrier.idle());
}

/// An agent that answers nothing until released (then fails each call).
struct Held(std::sync::atomic::AtomicBool);

impl crate::memory::cred_agent::CredAgentApi for Held {
    fn call(
        &self,
        _request: crate::memory::cred_agent::Request,
    ) -> anyhow::Result<crate::memory::cred_agent::Reply> {
        while !self.0.load(std::sync::atomic::Ordering::SeqCst) {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        anyhow::bail!("released")
    }
}

/// At most 16 calls wait (queued or with the agent): the 17th is answered
/// at once `busy`, `too many key calls`, and once they are answered calls
/// are taken again (review 2 of PR B, I1).
#[test]
fn key_calls_waiting_for_the_agent_are_bounded() {
    let held = Arc::new(Held(std::sync::atomic::AtomicBool::new(false)));
    let agent: Arc<dyn crate::memory::cred_agent::CredAgentApi> = held.clone();
    let mut carrier = Carrier::new(Arc::new(Given(agent, None)));
    for n in 0..17 {
        carrier.call(get(&format!("11111111-2222-4333-8444-{n:012}")));
    }
    let done = carrier.poll();
    assert_eq!(done.len(), 1, "only the 17th, at once");
    let Done::Answered(reply, None) = &done[0] else {
        panic!("{done:?}")
    };
    let error: Value = serde_json::from_slice(&reply.bytes).unwrap();
    assert_eq!(error["data"]["code"], "busy", "{error}");
    assert_eq!(error["data"]["detail"], BUSY_CALLS);
    assert_eq!(error["data"]["re"], "11111111-2222-4333-8444-000000000016");
    held.0.store(true, std::sync::atomic::Ordering::SeqCst);
    let answered = wait(&mut carrier, 16);
    assert_eq!(answered.len(), 16);
    assert!(carrier.idle());
    carrier.call(get(RE));
    assert_eq!(wait(&mut carrier, 1).len(), 1, "taken again");
}
