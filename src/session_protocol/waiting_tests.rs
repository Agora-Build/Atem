//! Chat messages that wait (session-v1 §J), over the fake runtime: what keeps
//! one, the order, the limit, the lease, `cancel`, the end of a session, a
//! restart, and who may still ask what became of one.
use super::fake_runtime::{FailFsync, FakeRuntime};
use super::file_journal::FileJournal;
use super::fixtures::{HostEvent, HostUnderTest};
use super::host::*;
use super::journal::{Journal, MemJournal, Provenance};
use super::wire::{MAX_IN_FLIGHT, Permission, ReceiptState};
use atem_client::principal::{self, Authority, ClientKind, Op, ScopeView};
use serde_json::{Value, json};
use std::collections::HashSet;

const S1: &str = "ses-aaaaaaaaaaaa";
const S2: &str = "ses-bbbbbbbbbbbb";
const P1: &str = "22222222-2222-4222-8222-222222222222";
const P2: &str = "22222222-2222-4222-8222-bbbbbbbbbbbb";
/// Two own devices, an integration, a browser grant, and one that may look.
const MAC: &str = "member:mac";
const PHONE: &str = "member:phone";
const BOT: &str = "service:bot";
const WEB: &str = "browser:aaaaaaaa-2222-4222-8222-000000000001";
const LOOK: &str = "member:tablet";

fn uuid(n: u64) -> String {
    format!("33333333-3333-4333-8333-{n:012}")
}

fn rid(n: u64) -> String {
    format!("44444444-4444-4444-8444-{n:012}")
}

fn setup_json() -> Value {
    let client = |name: &str, n: u64, may: &[&str]| json!({"name": name, "attachment_gen": uuid(n), "permissions": may, "client_kind": "native"});
    json!({
        "host": {"account_id": "account-a", "atem_device_id": "host-a", "host_trust_gen": 1,
                 "runtime_gen": "55555555-5555-4555-8555-555555555555", "runtime_epoch": 7},
        "sessions": [{"session_id": S1, "process_gen": P1, "chat": true},
                     {"session_id": S2, "process_gen": P2, "chat": true}],
        "clients": [client(MAC, 1, &["view", "control"]), client(PHONE, 2, &["view", "control"]),
                    client(BOT, 3, &["view", "control"]), client(WEB, 4, &["view", "control"]),
                    client(LOOK, 5, &["view"])]
    })
}

/// The rights of an integration or a browser grant that may prompt.
fn may_prompt(name: &str, expires_at: Option<u64>) -> Authority {
    let browser = name == WEB;
    Authority {
        principal: match browser {
            true => atem_client::channel::Principal::Browser {
                grant_id: name.strip_prefix("browser:").unwrap().into(),
                grant_hash: atem_client::Hash32([7; 32]),
            },
            false => atem_client::channel::Principal::Service {
                device_id: "bot".into(),
            },
        },
        client_kind: match browser {
            true => ClientKind::Browser,
            false => ClientKind::Service,
        },
        key: atem_client::keys::PublicKey::new(atem_client::keys::Alg::X25519, &[7; 32]).unwrap(),
        permissions: [principal::Permission::View, principal::Permission::Control].into(),
        scope: Some(ScopeView {
            ops: [Op::View, Op::Prompt].into(),
            hosts: None,
            sessions: None,
            groups: None,
        }),
        expires_at,
        issuer: None,
    }
}

type Rt<J = MemJournal> = FakeRuntime<J>;

fn with<J: Journal + FailFsync>(journal: J) -> Rt<J> {
    let mut rt = FakeRuntime::from_json_with(setup_json(), HostConfig::default(), journal);
    scope(&mut rt, None);
    rt
}

fn scope<J: Journal + FailFsync>(rt: &mut Rt<J>, web_expires: Option<u64>) {
    for (name, expires) in [(BOT, None), (WEB, web_expires)] {
        let att = rt.attachment(name);
        rt.host.scope_attachment(&att, may_prompt(name, expires));
    }
}

fn setup() -> Rt {
    with(MemJournal::default())
}

/// `setup`, S1's agent unable to take a message for `reason`.
fn waiting(reason: WaitReason) -> Rt {
    let mut rt = setup();
    rt.host.set_wait_reason(S1, Some(reason));
    rt
}

/// `client`'s message `n` for `sid` as Astation sends it; the reply.
fn send_to<J: Journal + FailFsync>(
    rt: &mut Rt<J>,
    client: &str,
    sid: &str,
    n: u64,
    edit: impl Fn(&mut Value),
) -> Value {
    let id = uuid(9_000_000 + n);
    let mut data = json!({"v": 1, "op": "submit", "id": id,
        "binding": binding(rt, client, sid, None),
        "request_id": rid(n), "kind": "prompt", "payload": {"text": format!("message {n}")},
        "acquire": true, "deliver": "queue"});
    edit(&mut data);
    rt.send(client, &json!({"type": "session", "data": data}));
    let mut replies = rt.take(client).into_iter().map(|m| m["data"].clone());
    let reply = replies.find(|m| m["re"] == json!(id)).expect("a reply");
    // The next sender takes no lease over.
    if rt.host.lease_holder(sid) == Some(rt.attachment(client).as_str()) {
        lease(rt, client, "release", sid);
    }
    reply
}

fn binding<J: Journal + FailFsync>(
    rt: &Rt<J>,
    client: &str,
    sid: &str,
    epoch: Option<u64>,
) -> Value {
    let mut binding = json!({"target": {"account_id": "account-a", "atem_device_id": "host-a",
        "host_trust_gen": 1, "session_id": sid,
        "process_gen": if sid == S1 { P1 } else { P2 }}, "attachment_gen": rt.attachment(client)});
    if let Some(epoch) = epoch {
        binding["lease_epoch"] = json!(epoch);
    }
    binding
}

/// `client` acquires or releases the lease of `sid`.
fn lease<J: Journal + FailFsync>(rt: &mut Rt<J>, client: &str, op: &str, sid: &str) {
    let epoch = rt.host.lease_epoch(sid).filter(|_| op == "release");
    let mut data = json!({"v": 1, "op": op, "id": uuid(8),
        "binding": binding(rt, client, sid, epoch)});
    if op == "acquire" {
        data["takeover"] = json!(false);
    }
    rt.send(client, &json!({"type": "session", "data": data}));
    rt.take(client);
}

fn send<J: Journal + FailFsync>(rt: &mut Rt<J>, client: &str, n: u64) -> Value {
    send_to(rt, client, S1, n, |_| {})
}

fn accepted(reply: &Value) {
    assert_eq!(reply["op"], "receipt", "{reply}");
    assert_eq!(reply["state"], "accepted", "{reply}");
}

fn busy(reply: &Value, detail: &str) {
    assert_eq!(
        (&reply["code"], &reply["detail"]),
        (&json!("busy"), &json!(detail)),
        "{reply}"
    );
}

/// The numbers of the messages that wait on S1, in order.
fn kept<J: Journal + FailFsync>(rt: &Rt<J>) -> Vec<u64> {
    let ids = rt.host.kept(S1).iter();
    ids.map(|k| k.request_id[30..].parse().unwrap()).collect()
}

fn reason<J: Journal + FailFsync>(rt: &mut Rt<J>, reason: Option<WaitReason>) {
    rt.host.set_wait_reason(S1, reason);
    let fx = rt.host.take_effects();
    rt.apply(fx);
}

/// The numbers of the requests given to the agent since the last call.
fn given<J: Journal + FailFsync>(rt: &mut Rt<J>) -> Vec<u64> {
    let mut given = Vec::new();
    rt.effects.retain(|e| match e {
        Effect::Dispatch { request_id, .. } => {
            given.push(request_id[30..].parse().unwrap());
            false
        }
        _ => true,
    });
    given
}

/// The `waiting_gone`s since the last call.
fn gone<J: Journal + FailFsync>(rt: &mut Rt<J>) -> Vec<(u64, Gone)> {
    let mut gone = Vec::new();
    rt.effects.retain(|e| match e {
        Effect::WaitingGone {
            request_id,
            outcome,
            ..
        } => {
            gone.push((request_id[30..].parse().unwrap(), *outcome));
            false
        }
        _ => true,
    });
    gone
}

fn state<J: Journal + FailFsync>(rt: &Rt<J>, n: u64) -> (ReceiptState, String) {
    let r = rt.host.receipt(&rid(n)).expect("a receipt");
    (r.state, r.detail.unwrap_or_default())
}

fn rejected(detail: &str) -> (ReceiptState, String) {
    (ReceiptState::Rejected, detail.to_string())
}

fn report<J: Journal + FailFsync>(rt: &mut Rt<J>, n: u64, report: DispatchReport) {
    let fx = rt.host.dispatch_report(&rid(n), report);
    rt.apply(fx);
}

fn while_busy() -> DispatchReport {
    DispatchReport::Completed {
        detail: Some(DETAIL_DELIVERED_WHILE_BUSY.into()),
        turn_id: None,
        user_message_id: None,
    }
}

fn cancel<J: Journal + FailFsync>(rt: &mut Rt<J>, client: &str, n: u64) -> Cancel {
    let att = rt.attachment(client);
    let (done, fx) = rt.host.cancel(&att, S1, &rid(n));
    rt.apply(fx);
    done
}

fn event<J: Journal + FailFsync>(rt: &mut Rt<J>, e: HostEvent) {
    let now = rt.now();
    rt.event(&e, now).unwrap();
}

/// The runtime again, after an orderly end or a crash; the agents run on.
fn restart<J: Journal + FailFsync>(rt: &mut Rt<J>, orderly: bool) {
    let runtime_epoch = rt.host.context().runtime_epoch + 1;
    let runtime_gen = uuid(70 + runtime_epoch);
    event(
        rt,
        match orderly {
            true => HostEvent::RestartRuntime {
                runtime_gen,
                runtime_epoch,
            },
            false => HostEvent::CrashRuntime {
                runtime_gen,
                runtime_epoch,
            },
        },
    );
}

fn back<J: Journal + FailFsync>(rt: &mut Rt<J>, client: &str, n: u64) {
    rt.attach(client, &uuid(n)).unwrap();
    if [BOT, WEB].contains(&client) {
        let att = rt.attachment(client);
        rt.host.scope_attachment(&att, may_prompt(client, None));
    }
}

fn advance<J: Journal + FailFsync>(rt: &mut Rt<J>, ms: u64) {
    let now = rt.now() + ms;
    HostUnderTest::advance(rt, now);
}

fn members(names: &[&str]) -> Option<HashSet<String>> {
    Some(names.iter().map(|n| n.to_string()).collect())
}

const REASONS: [WaitReason; 7] = [
    WaitReason::Task,
    WaitReason::Typing,
    WaitReason::Approval,
    WaitReason::Question,
    WaitReason::ReadyQuestion,
    WaitReason::Menu,
    WaitReason::Agent,
];

/// Messages that wait take no place of the device's other requests: with 64 of
/// them, on four agents, its `interrupt` goes in.
#[test]
fn messages_that_wait_are_no_requests_in_flight() {
    let sids = [S1, S2, "ses-cccccccccccc", "ses-dddddddddddd"];
    let mut setup = setup_json();
    let gen_of = |sid: &str| if sid == S1 { P1 } else { P2 };
    setup["sessions"] = (sids.iter())
        .map(|sid| json!({"session_id": sid, "process_gen": gen_of(sid), "chat": true}))
        .collect();
    let mut rt = FakeRuntime::from_json_with(setup, HostConfig::default(), MemJournal::default());
    for sid in sids {
        rt.host.set_wait_reason(sid, Some(WaitReason::Task));
    }
    for n in 0..MAX_IN_FLIGHT as u64 {
        let sid = sids[n as usize / MAX_MESSAGES_WAITING];
        accepted(&send_to(&mut rt, MAC, sid, n, |_| {}));
    }
    lease(&mut rt, MAC, "acquire", S1);
    let epoch = rt.host.lease_epoch(S1);
    let interrupt = send_to(&mut rt, MAC, S1, 100, |m| {
        m["binding"]["lease_epoch"] = json!(epoch);
        m["kind"] = json!("interrupt");
        m["payload"] = json!({});
        m.as_object_mut()
            .unwrap()
            .retain(|k, _| k != "deliver" && k != "acquire");
    });
    assert_eq!(interrupt["op"], "receipt", "{interrupt}");
}

/// Whatever the reason: the message is taken, waits, and goes by itself once
/// nothing is in the way.
#[test]
fn a_message_waits_for_every_reason_and_then_goes() {
    for why in REASONS {
        let mut rt = waiting(why);
        accepted(&send(&mut rt, MAC, 1));
        assert_eq!((kept(&rt), given(&mut rt)), (vec![1], vec![]), "{why:?}");
        assert!(rt.effects.iter().any(|e| matches!(e,
            Effect::Waiting { request_id, .. } if *request_id == rid(1))));
        // Another reason in between changes nothing.
        reason(&mut rt, Some(WaitReason::Agent));
        assert_eq!(given(&mut rt), [0; 0]);
        reason(&mut rt, None);
        assert_eq!((kept(&rt), given(&mut rt)), (vec![], vec![1]), "{why:?}");
        assert_eq!(gone(&mut rt), [(1, Gone::Given)]);
        assert_eq!(state(&rt, 1).0, ReceiptState::Executing);
    }
}

/// With nothing in the way none waits, not even for the one before.
#[test]
fn a_message_that_can_go_never_waits() {
    let mut rt = setup();
    for n in [1, 2] {
        accepted(&send(&mut rt, MAC, n));
        assert_eq!((kept(&rt), given(&mut rt)), (vec![], vec![n]));
    }
    assert!(
        !rt.effects
            .iter()
            .any(|e| matches!(e, Effect::Waiting { .. } | Effect::WaitingGone { .. }))
    );
}

/// The order is the host's, whoever sent them: the next goes once the text of
/// the one before is written. Once the first may go, a new one lines up too.
#[test]
fn messages_go_in_order_one_write_after_the_other() {
    let mut rt = waiting(WaitReason::Task);
    rt.hold_messages = true;
    for (n, who) in [(1, MAC), (2, BOT), (3, PHONE)] {
        accepted(&send(&mut rt, who, n));
    }
    assert_eq!(kept(&rt), [1, 2, 3]);
    reason(&mut rt, None);
    assert_eq!(given(&mut rt), [1]);
    assert_eq!(kept(&rt), [1, 2, 3], "not written yet");
    assert_eq!(gone(&mut rt), []);
    accepted(&send(&mut rt, WEB, 4));
    assert_eq!((kept(&rt), given(&mut rt)), (vec![1, 2, 3, 4], vec![]));
    // The first began a turn, the others go into it.
    let fx = rt.host.written(&rid(1));
    rt.apply(fx);
    assert_eq!((kept(&rt), given(&mut rt)), (vec![2, 3, 4], vec![2]));
    report(&mut rt, 2, while_busy());
    assert_eq!((kept(&rt), given(&mut rt)), (vec![3, 4], vec![3]));
    // A dialog opens: the rest waits for that.
    rt.host.set_wait_reason(S1, Some(WaitReason::Approval));
    report(&mut rt, 3, while_busy());
    assert_eq!((kept(&rt), given(&mut rt)), (vec![4], vec![]));
    assert_eq!(
        gone(&mut rt),
        [(1, Gone::Given), (2, Gone::Given), (3, Gone::Given)]
    );
}

/// A dialog at the write boundary has the last word: that message wasn't sent,
/// and the next has its turn.
#[test]
fn a_message_held_at_the_write_is_not_sent() {
    let mut rt = waiting(WaitReason::Task);
    rt.hold_messages = true;
    send(&mut rt, MAC, 1);
    send(&mut rt, MAC, 2);
    reason(&mut rt, None);
    given(&mut rt);
    report(
        &mut rt,
        1,
        DispatchReport::Refused {
            detail: DETAIL_APPROVAL_WAITING.into(),
        },
    );
    assert_eq!(state(&rt, 1), rejected(DETAIL_APPROVAL_WAITING));
    assert_eq!(gone(&mut rt), [(1, Gone::NotSent)]);
    assert_eq!(given(&mut rt), [2]);
}

/// What is never kept doesn't pass those that wait: `busy`, nothing recorded.
#[test]
fn nothing_passes_the_messages_that_wait() {
    let mut rt = waiting(WaitReason::Typing);
    send(&mut rt, MAC, 1);
    let plain = |d: &mut Value| {
        d.as_object_mut().unwrap().remove("deliver");
    };
    let command = |d: &mut Value| d["payload"]["text"] = json!("/context");
    let m = send_to(&mut rt, PHONE, S1, 2, plain);
    busy(&m, "other messages wait");
    let m = send_to(&mut rt, PHONE, S1, 2, command);
    busy(&m, "other messages wait");
    assert!(rt.host.receipt(&rid(2)).is_none());
    assert_eq!(kept(&rt), [1]);
    // Another session's agent is another matter.
    accepted(&send_to(&mut rt, PHONE, S2, 3, plain));
}

/// A text no agent would take isn't kept: `invalid_request` with `acquire`,
/// else refused by its dispatch.
#[test]
fn a_text_that_cant_be_sent_never_waits() {
    let mut rt = waiting(WaitReason::Task);
    let empty = |d: &mut Value| d["payload"]["text"] = json!(" \n");
    let m = send_to(&mut rt, MAC, S1, 1, empty);
    assert_eq!(m["code"], "invalid_request", "{m}");
    lease(&mut rt, MAC, "acquire", S1);
    let epoch = rt.host.lease_epoch(S1);
    let held = |d: &mut Value| {
        empty(d);
        d.as_object_mut().unwrap().remove("acquire");
        d["binding"]["lease_epoch"] = json!(epoch);
    };
    accepted(&send_to(&mut rt, MAC, S1, 1, held));
    assert_eq!((kept(&rt), given(&mut rt)), (vec![], vec![1]));
}

/// A `!` command is refused, whatever its rights and its blanks, and never
/// kept.
#[test]
fn a_shell_command_never_waits() {
    for text in ["!ls", " \n!ls", "\u{feff}!ls"] {
        for client in [MAC, BOT, WEB] {
            let mut rt = waiting(WaitReason::Task);
            let shell = |d: &mut Value| d["payload"]["text"] = json!(text);
            let m = send_to(&mut rt, client, S1, 1, shell);
            assert_eq!(m["code"], "invalid_request", "{m}");
            assert_eq!((kept(&rt), given(&mut rt)), (vec![], vec![]));
        }
    }
}

/// 20 at most: one more is `busy`, nothing recorded and no lease moved, so the
/// same request goes in once there is room.
#[test]
fn twenty_messages_wait_at_most() {
    let mut rt = waiting(WaitReason::Task);
    for n in 1..=20 {
        accepted(&send(&mut rt, MAC, n));
    }
    let att = rt.attachment(PHONE);
    let more = send(&mut rt, PHONE, 21);
    busy(&more, "20 messages wait already");
    assert!(rt.host.receipt(&rid(21)).is_none());
    assert_eq!(rt.host.lease_holder(S1), None);
    assert!(rt.host.leases_of(&att).is_empty());
    // The other session keeps its own.
    rt.host.set_wait_reason(S2, Some(WaitReason::Task));
    accepted(&send_to(&mut rt, PHONE, S2, 30, |_| {}));
    assert_eq!(cancel(&mut rt, MAC, 7), Cancel::Now("cancelled"));
    accepted(&send(&mut rt, PHONE, 21));
    assert_eq!(kept(&rt).len(), 20);
    assert_eq!(kept(&rt).last(), Some(&21));
}

/// While host work holds the lease a message is taken without it, `takeover`
/// or not. Another device's lease keeps its rule.
#[test]
fn a_message_needs_no_lease_that_host_work_holds() {
    let mut rt = waiting(WaitReason::Task);
    rt.host_work_connect();
    let hw = rt.attachment(super::wire::HOST_WORK_PRINCIPAL);
    let now = rt.now();
    let fx = rt.host.submit_host_work(
        &hw,
        json!({"v": 1, "op": "submit", "id": uuid(6),
            "binding": binding(&rt, super::wire::HOST_WORK_PRINCIPAL, S1, None),
            "request_id": rid(900), "kind": "prompt", "payload": {"text": "a task"},
            "acquire": true}),
        Provenance {
            task_id: "cb94f3de-6b83-4a6c-9ae5-0a9d1f1a0001".into(),
            sender: MAC.into(),
        },
    );
    rt.apply(fx);
    assert_eq!(rt.host.lease_holder(S1), Some(hw.as_str()));
    let epoch = rt.host.lease_epoch(S1);
    let m = send(&mut rt, MAC, 1);
    accepted(&m);
    assert_eq!(m.get("lease"), None, "{m}");
    let held = send_to(&mut rt, PHONE, S1, 2, |d| {
        d.as_object_mut().unwrap().remove("deliver");
    });
    assert_eq!(held["code"], "lease_held", "a plain prompt: {held}");
    let m = send_to(&mut rt, PHONE, S1, 2, |d| {
        d["takeover"] = json!(true);
        d["expected_controller"] = held["controller"].clone();
    });
    accepted(&m);
    assert_eq!(m.get("lease"), None, "{m}");
    assert_eq!(rt.host.lease_holder(S1), Some(hw.as_str()));
    assert_eq!(rt.host.lease_epoch(S1), epoch, "no lease moved");
    let _ = rt.host.release(&hw, S1, now);
    let fx = rt.host.take_effects();
    rt.apply(fx);

    lease(&mut rt, PHONE, "acquire", S1);
    let m = send(&mut rt, MAC, 5);
    assert_eq!(m["code"], "lease_held", "{m}");
    assert!(rt.host.receipt(&rid(5)).is_none());
    // Its own message took the lease; one taken before waits on.
    assert_eq!(kept(&rt)[0], 1);
}

/// An own device takes any message back, an integration or a browser grant
/// only its own; asked again it is `cancelled` still.
#[test]
fn who_takes_a_waiting_message_back() {
    let mut rt = waiting(WaitReason::Task);
    let senders = [MAC, PHONE, BOT, WEB];
    let all = (1..).zip([MAC, PHONE, BOT, WEB, PHONE, BOT, WEB]);
    for (n, who) in all {
        accepted(&send(&mut rt, who, n));
    }
    for who in [BOT, WEB] {
        for (n, sender) in (1..).zip(senders) {
            if sender != who {
                assert_eq!(cancel(&mut rt, who, n), Cancel::Forbidden, "{who} {n}");
            }
        }
    }
    assert_eq!(gone(&mut rt), []);
    for (who, n) in [(MAC, 1), (MAC, 2), (PHONE, 3), (MAC, 4), (BOT, 6), (WEB, 7)] {
        assert_eq!(cancel(&mut rt, who, n), Cancel::Now("cancelled"));
        assert_eq!(gone(&mut rt), [(n, Gone::Cancelled)]);
        assert_eq!(state(&rt, n), rejected("cancelled"));
        assert_eq!(cancel(&mut rt, who, n), Cancel::Now("cancelled"));
        assert_eq!(gone(&mut rt), []);
    }
    assert_eq!(kept(&rt), [5]);
    reason(&mut rt, None);
    assert_eq!(given(&mut rt), [5]);
    assert_eq!(cancel(&mut rt, PHONE, 5), Cancel::Now("given"));
    assert_eq!(cancel(&mut rt, PHONE, 99), Cancel::Now("unknown"));
    // It is asked for in the session it is in.
    let att = rt.attachment(MAC);
    assert_eq!(rt.host.cancel(&att, S2, &rid(5)).0, Cancel::Now("unknown"));
}

/// While a message is being written its `cancel` waits for the write; one that
/// failed is the sender's again. So it is with one that never waited.
#[test]
fn a_message_being_written_is_not_taken_back() {
    for waited in [true, false] {
        let mut rt = waiting(WaitReason::Task);
        rt.hold_messages = true;
        if !waited {
            reason(&mut rt, None);
        }
        send(&mut rt, MAC, 1);
        send(&mut rt, MAC, 2);
        reason(&mut rt, None);
        let told = |all: Vec<(u64, Gone)>| if waited { all } else { vec![] };
        assert_eq!(cancel(&mut rt, MAC, 1), Cancel::AfterTheWrite);
        report(&mut rt, 1, while_busy());
        assert_eq!(gone(&mut rt), told(vec![(1, Gone::Given)]));
        assert_eq!(cancel(&mut rt, MAC, 1), Cancel::Now("given"));
        assert_eq!(cancel(&mut rt, MAC, 2), Cancel::AfterTheWrite);
        report(&mut rt, 2, DispatchReport::FailedNoEffect);
        assert_eq!(gone(&mut rt), told(vec![(2, Gone::NotSent)]));
        assert_eq!(cancel(&mut rt, MAC, 2), Cancel::Now("unknown"));
    }
}

/// `cancel` needs `control`: one that may only look is refused, with the
/// request it named.
#[test]
fn one_that_may_only_look_takes_nothing_back() {
    let mut rt = waiting(WaitReason::Task);
    send(&mut rt, MAC, 1);
    let b = binding(&rt, LOOK, S1, None);
    rt.send(
        LOOK,
        &json!({"type": "agentChat", "data": {"v": 1, "op": "cancel", "conversationId": "conv-1",
            "agentId": S1, "requestId": rid(1), "binding": b}}),
    );
    let m = rt.take(LOOK).pop().unwrap()["data"].clone();
    assert_eq!(
        (&m["op"], &m["code"], &m["requestId"]),
        (&json!("error"), &json!("forbidden"), &json!(rid(1))),
        "{m}"
    );
    assert_eq!(kept(&rt), [1]);
}

/// A message's file is read by the user's own devices, with `view` alone, and
/// by no service or browser grant (`file_get`, session-v1 §6 "Files").
#[test]
fn only_an_own_device_reads_a_messages_file() {
    let mut rt = waiting(WaitReason::Task);
    for (who, may) in [(MAC, true), (LOOK, true), (BOT, false), (WEB, false)] {
        let get = json!({"type": "session", "data": {"v": 1, "op": "file_get", "id": rid(90),
            "binding": binding(&rt, who, S1, None), "file_id": rid(91), "offset": 0}});
        rt.take(who);
        rt.host.take_effects();
        rt.effects.clear();
        rt.send(who, &get);
        let asked = |e: &Effect| matches!(e, Effect::File { .. });
        assert_eq!(rt.effects.iter().any(asked), may, "{who}");
        let codes: Vec<Value> = (rt.take(who).iter())
            .map(|m| m["data"]["code"].clone())
            .collect();
        let refused = if may {
            vec![]
        } else {
            vec![json!("forbidden")]
        };
        assert_eq!(codes, refused, "{who}");
    }
}

/// `send_anyway` is an own device's with `control`; the runtime gets it then.
#[test]
fn only_an_own_device_with_control_sends_anyway() {
    let mut rt = waiting(WaitReason::Typing);
    for (who, may) in [
        (MAC, true),
        (PHONE, true),
        (LOOK, false),
        (BOT, false),
        (WEB, false),
    ] {
        let b = binding(&rt, who, S1, None);
        rt.host.take_effects();
        rt.effects.clear();
        rt.send(
            who,
            &json!({"type": "agentChat", "data": {"v": 1, "op": "send_anyway",
                "conversationId": "conv-1", "agentId": S1, "binding": b}}),
        );
        let forwarded =
            |e: &Effect| matches!(e, Effect::Forward { session_id, .. } if session_id == S1);
        assert_eq!(rt.effects.iter().any(forwarded), may, "{who}");
        let codes: Vec<Value> = (rt.take(who).iter())
            .map(|m| m["data"]["code"].clone())
            .collect();
        assert_eq!(
            codes.contains(&json!("forbidden")),
            !may,
            "{who}: {codes:?}"
        );
    }
}

/// The session's end, however it comes: `the session ended; not sent`.
#[test]
fn a_sessions_end_sends_nothing() {
    for end in [
        "exits",
        "is closed",
        "is lost",
        "is removed",
        "starts again",
    ] {
        let mut rt = waiting(WaitReason::Task);
        send(&mut rt, MAC, 1);
        send(&mut rt, BOT, 2);
        let fx = match end {
            "exits" => rt.host.process_exited(S1, Some("0".into())),
            "is closed" => rt.host.close_session(S1, false),
            "is lost" => {
                let interrupted = super::wire::SessionState::Interrupted;
                rt.host.process_lost(S1, interrupted, None)
            }
            "is removed" => rt.host.remove_session(S1),
            _ => rt.host.replace_process(S1, P2).unwrap(),
        };
        rt.apply(fx);
        for n in [1, 2] {
            assert_eq!(state(&rt, n), rejected("the session ended; not sent"));
        }
        assert_eq!(
            gone(&mut rt),
            [(1, Gone::NotSent), (2, Gone::NotSent)],
            "{end}"
        );
        assert_eq!((kept(&rt), given(&mut rt)), (vec![], vec![]), "{end}");
    }
}

/// A session that is out of the list: a sender still hears of its own
/// requests there, and of no other's; one that sent none knows no such
/// session.
#[test]
fn a_sender_hears_of_its_messages_after_the_session_is_gone() {
    let mut rt = waiting(WaitReason::Task);
    send(&mut rt, MAC, 1);
    send(&mut rt, BOT, 2);
    let fx = rt.host.remove_session(S1);
    rt.apply(fx);
    let ask = |rt: &mut Rt, who: &str| {
        let b = binding(rt, who, S1, None);
        rt.take(who);
        rt.send(
            who,
            &json!({"type": "session", "data": {"v": 1, "op": "receipt_query", "id": uuid(8),
                "binding": b, "request_ids": [rid(1), rid(2)]}}),
        );
        rt.take(who).pop().unwrap()["data"].clone()
    };
    for (who, n) in [(MAC, 1), (BOT, 2)] {
        let m = ask(&mut rt, who);
        let receipts = m["receipts"].as_array().expect("receipts");
        assert_eq!(receipts.len(), 1, "{m}");
        assert_eq!(receipts[0]["request_id"], json!(rid(n)));
        assert_eq!(receipts[0]["detail"], "the session ended; not sent");
    }
    assert_eq!(ask(&mut rt, PHONE)["code"], "unknown_session");
}

/// A sender's right is asked for as long as its message waits: lost, the
/// message is `control revoked` at once, and the others stay.
#[test]
fn a_sender_that_may_no_longer_isnt_heard() {
    let mut rt = waiting(WaitReason::Task);
    let expires = rt.host.wall_ms() + 30_000;
    scope(&mut rt, Some(expires));
    send(&mut rt, PHONE, 1);
    send(&mut rt, WEB, 2);
    send(&mut rt, MAC, 3);
    let fx = rt.host.fence_principal(PHONE, 1);
    rt.apply(fx);
    assert_eq!(state(&rt, 1), rejected("control revoked"));
    // The grant ran out while its message waited.
    advance(&mut rt, 31_000);
    assert_eq!(state(&rt, 2), rejected("control revoked"));
    assert_eq!(kept(&rt), [3]);
    reason(&mut rt, None);
    assert_eq!(given(&mut rt), [3]);
    assert_eq!(
        gone(&mut rt),
        [(1, Gone::NotSent), (2, Gone::NotSent), (3, Gone::Given)]
    );
}

/// The session leaves the group its sender may see: the message isn't given.
/// While the session's group can't be told, it waits, and those behind it.
#[test]
fn a_message_of_a_session_out_of_its_senders_scope_isnt_given() {
    let mut rt = waiting(WaitReason::Task);
    let mut may = may_prompt(BOT, None);
    may.scope.as_mut().unwrap().groups = Some(vec!["mine".into()]);
    rt.host.registry_rescope(S1, Some("mine".into()));
    rt.host.scope_attachment(&rt.attachment(BOT), may);
    send(&mut rt, BOT, 1);
    send(&mut rt, MAC, 2);
    rt.host.group_untold(S1, true);
    rt.host.registry_rescope(S1, None);
    reason(&mut rt, None);
    advance(&mut rt, 10 * CONFIRM_MS);
    assert_eq!((kept(&rt), given(&mut rt)), (vec![1, 2], vec![]));
    // Its group is read: it is the bot's after all.
    rt.host.registry_rescope(S1, Some("mine".into()));
    reason(&mut rt, Some(WaitReason::Task));
    rt.host.group_untold(S1, false);
    advance(&mut rt, 1);
    assert_eq!(kept(&rt), [1, 2]);
    // It joins another.
    rt.host.registry_rescope(S1, Some("other".into()));
    advance(&mut rt, 1);
    assert_eq!(state(&rt, 1), rejected("control revoked"));
    reason(&mut rt, None);
    assert_eq!(given(&mut rt), [2]);
}

/// After a restart, an orderly one or a crash, an own device's messages still
/// wait, in order, and go without the device as the pinned list allows it.
#[test]
fn own_messages_wait_through_a_restart_and_a_crash() {
    for orderly in [true, false] {
        let mut rt = waiting(WaitReason::Task);
        send(&mut rt, MAC, 1);
        send(&mut rt, PHONE, 2);
        send(&mut rt, MAC, 3);
        restart(&mut rt, orderly);
        assert_eq!(kept(&rt), [1, 2, 3]);
        assert_eq!(rt.host.kept(S1)[1].text, "message 2");
        assert!(rt.host.asks_the_list());
        // The list can't be read: they wait, however long.
        reason(&mut rt, None);
        advance(&mut rt, 10 * CONFIRM_MS);
        assert_eq!((kept(&rt), given(&mut rt)), (vec![1, 2, 3], vec![]));
        // It lost the phone.
        rt.host.set_members(members(&[MAC]));
        advance(&mut rt, 1);
        assert_eq!(given(&mut rt), [1, 3], "orderly {orderly}");
        assert_eq!(state(&rt, 2), rejected("control revoked"));
        assert!(!rt.host.asks_the_list());
    }
}

/// A message goes as soon as its session is adopted, and `recover` comes when
/// every one is: what this run gave isn't the last run's.
#[test]
fn a_message_given_before_the_recovery_runs_on() {
    let mut rt = waiting(WaitReason::Task);
    send(&mut rt, MAC, 1);
    restart(&mut rt, true);
    rt.host.set_members(members(&[MAC]));
    reason(&mut rt, None);
    assert_eq!(given(&mut rt), [1]);
    let settles = |fx: &[Effect]| fx.iter().any(|e| matches!(e, Effect::Reconcile { .. }));
    assert!(!settles(&rt.host.recover()));
    assert_eq!(state(&rt, 1).0, ReceiptState::Executing);
    // The next run settles it.
    rt.effects.clear();
    restart(&mut rt, true);
    assert!(settles(&rt.effects));
}

/// An integration's or a browser grant's waits 60 s for its sender after an
/// orderly end, holding up those behind it, and doesn't outlive a crash.
#[test]
fn anothers_message_waits_for_its_sender_after_a_restart() {
    for who in [BOT, WEB] {
        let mut rt = waiting(WaitReason::Task);
        send(&mut rt, who, 1);
        send(&mut rt, MAC, 2);
        restart(&mut rt, true);
        rt.host.set_members(members(&[MAC]));
        reason(&mut rt, None);
        advance(&mut rt, CONFIRM_MS - 1);
        assert_eq!((kept(&rt), given(&mut rt)), (vec![1, 2], vec![]));
        advance(&mut rt, 1);
        assert_eq!(state(&rt, 1), rejected("control not confirmed"));
        assert_eq!(given(&mut rt), [2]);

        let mut rt = waiting(WaitReason::Task);
        send(&mut rt, who, 1);
        send(&mut rt, MAC, 2);
        restart(&mut rt, true);
        rt.host.set_members(members(&[MAC]));
        reason(&mut rt, None);
        back(&mut rt, who, 50);
        assert_eq!(given(&mut rt), [1, 2], "{who} is back");

        let mut rt = waiting(WaitReason::Task);
        send(&mut rt, who, 1);
        send(&mut rt, MAC, 2);
        restart(&mut rt, false);
        assert_eq!(state(&rt, 1), rejected("authorization history unknown"));
        assert_eq!(kept(&rt), [2]);
    }
}

/// The journal on disk has the messages: their order, texts and times.
#[test]
fn the_file_journal_keeps_the_messages() {
    let dir = tempfile::tempdir().unwrap();
    let journal = FileJournal::open(&dir.path().join("state")).unwrap();
    let mut rt = with(journal);
    rt.host.set_wait_reason(S1, Some(WaitReason::Task));
    for n in 1..=3 {
        send(&mut rt, MAC, n);
    }
    let before = rt.host.kept(S1).to_vec();
    assert_eq!(before.len(), 3);
    assert_eq!(cancel(&mut rt, MAC, 2), Cancel::Now("cancelled"));
    restart(&mut rt, false);
    assert_eq!(rt.host.kept(S1), [before[0].clone(), before[2].clone()]);
}

/// A waiting message's files are known to wait, and only while it does.
#[test]
fn a_waiting_messages_files_wait_with_it() {
    let mut rt = waiting(WaitReason::Task);
    let file = uuid(1234);
    rt.host.file_ready(S1, &file, MAC);
    let with_file = |d: &mut Value| d["payload"]["files"] = json!([file]);
    accepted(&send_to(&mut rt, MAC, S1, 1, with_file));
    assert_eq!(rt.host.kept(S1)[0].file_ids, std::slice::from_ref(&file));
    assert!(rt.host.file_waits(S1, &file));
    assert!(!rt.host.file_waits(S2, &file));
    reason(&mut rt, None);
    assert!(!rt.host.file_waits(S1, &file));
}

/// The rights of the fake clients are what the tests above assume.
#[test]
fn the_senders_are_who_they_say() {
    let rt = setup();
    for who in [MAC, PHONE, BOT, WEB] {
        let att = rt.attachment(who);
        assert!(rt.host.attachment_can(&att, Permission::Control));
        assert_eq!(rt.host.attachment_principal(&att), Some(who));
    }
}
