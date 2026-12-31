//! Host authority rules beyond the shared fixtures (contract §8 first set):
//! the welcome and the refused `hello`, takeover, repeat acquire, stale
//! epochs and the write boundary, trust change before dispatch, closed
//! sessions, receipt-query scoping and limits, fenced attachments, runtime
//! restarts, the registry's per-attachment `seq`, durable-write failures and
//! the crash rules.

use super::chat_command::{ChatCommand, Door};
use super::client::{RegistryClient, RegistryOutcome};
use super::fake_runtime::{AUTHORIZATION_MS, FailFsync, FakeRuntime, connect_welcomed};
use super::file_journal::FileJournal;
use super::host::*;
use super::journal::{Journal, MemJournal, Record};
use super::wire::{self, Envelope, ErrorCode, Op, Permission, ReceiptKind, ReceiptState, Target};
use crate::session_protocol::membership::r9log::{TestLog, secret};
use atem_client::principal::Authority;
use serde_json::{Value, json};
use std::sync::atomic::{AtomicU64, Ordering};

const S1: &str = "ses-aaaaaaaaaaaa";
const S2: &str = "ses-bbbbbbbbbbbb";
const P1: &str = "22222222-2222-4222-8222-222222222222";
const P2: &str = "22222222-2222-4222-8222-bbbbbbbbbbbb";
const C1: &str = "33333333-3333-4333-8333-333333333333";
const C2: &str = "66666666-6666-4666-8666-666666666666";
const V: &str = "77777777-7777-4777-8777-777777777777";
const C1B: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const GEN2: &str = "99999999-9999-4999-8999-999999999999";

fn id() -> String {
    static N: AtomicU64 = AtomicU64::new(1);
    format!(
        "11111111-1111-4111-8111-{:012}",
        N.fetch_add(1, Ordering::Relaxed)
    )
}

fn rid(n: u64) -> String {
    format!("44444444-4444-4444-8444-{n:012}")
}

fn setup_with(config: HostConfig) -> FakeRuntime {
    FakeRuntime::from_json(setup_json(), config)
}

/// The same setup with receipts in a `FileJournal` under `dir`.
fn setup_file(dir: &std::path::Path) -> FakeRuntime<FileJournal> {
    let journal = FileJournal::open(&dir.join("state")).unwrap();
    FakeRuntime::from_json_with(setup_json(), HostConfig::default(), journal)
}

fn setup_json() -> Value {
    let client = |name: &str, att_gen: &str, perms: Value| json!({"name": name, "attachment_gen": att_gen, "permissions": perms, "client_kind": "native"});
    json!({
            "host": {"account_id": "account-a", "atem_device_id": "host-a", "host_trust_gen": 1,
                     "runtime_gen": "55555555-5555-4555-8555-555555555555", "runtime_epoch": 7},
            "sessions": [{"session_id": S1, "process_gen": P1, "chat": true},
                         {"session_id": S2, "process_gen": P2}],
            "clients": [client("c1", C1, json!(["view", "control"])),
                        client("c2", C2, json!(["view", "control"])),
                        client("v", V, json!(["view"]))]
    })
}

fn setup() -> FakeRuntime {
    setup_with(HostConfig::default())
}

fn pg(session: &str) -> &'static str {
    if session == S1 { P1 } else { P2 }
}

fn target_with(session: &str, trust: u64) -> Value {
    json!({"account_id": "account-a", "atem_device_id": "host-a", "host_trust_gen": trust,
           "session_id": session, "process_gen": pg(session)})
}

fn binding(
    rt: &FakeRuntime<impl Journal + FailFsync>,
    client: &str,
    session: &str,
    epoch: Option<u64>,
) -> Value {
    let mut b = json!({"target": target_with(session, 1), "attachment_gen": rt.attachment(client)});
    if let Some(e) = epoch {
        b["lease_epoch"] = json!(e);
    }
    b
}

fn session(op: &str, fields: Value) -> Value {
    let mut data = json!({"v": 1, "op": op, "id": id()});
    data.as_object_mut()
        .unwrap()
        .extend(fields.as_object().unwrap().clone());
    json!({"type": "session", "data": data})
}

fn acquire(
    rt: &FakeRuntime<impl Journal + FailFsync>,
    client: &str,
    s: &str,
    takeover: bool,
) -> Value {
    session(
        "acquire",
        json!({"binding": binding(rt, client, s, None), "takeover": takeover}),
    )
}

fn renew(rt: &FakeRuntime<impl Journal + FailFsync>, client: &str, s: &str, epoch: u64) -> Value {
    session(
        "renew",
        json!({"binding": binding(rt, client, s, Some(epoch))}),
    )
}

fn submit(
    rt: &FakeRuntime<impl Journal + FailFsync>,
    client: &str,
    s: &str,
    epoch: u64,
    n: u64,
    kind: &str,
) -> Value {
    let payload = match kind {
        "prompt" => json!({"text": "run the tests"}),
        "model" => json!({"model": "opus"}),
        _ => json!({}),
    };
    session(
        "submit",
        json!({"binding": binding(rt, client, s, Some(epoch)), "request_id": rid(n),
               "kind": kind, "payload": payload}),
    )
}

fn query(
    rt: &FakeRuntime<impl Journal + FailFsync>,
    client: &str,
    target: Value,
    ids: Vec<String>,
) -> Value {
    session(
        "receipt_query",
        json!({"binding": {"target": target, "attachment_gen": rt.attachment(client)},
               "request_ids": ids}),
    )
}

fn terminal(
    rt: &FakeRuntime<impl Journal + FailFsync>,
    client: &str,
    op: &str,
    epoch: Option<u64>,
    extra: Value,
) -> Value {
    let mut data = json!({"v": 1, "op": op, "terminal_id": S1, "generation": P1,
                          "binding": binding(rt, client, S1, epoch)});
    data.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    json!({"type": "terminal", "data": data})
}

/// Takes `client`'s queued messages and returns the `data` of each.
fn got(rt: &mut FakeRuntime<impl Journal + FailFsync>, client: &str) -> Vec<Value> {
    rt.take(client)
        .into_iter()
        .map(|m| m["data"].clone())
        .collect()
}

fn ops(msgs: &[Value]) -> Vec<String> {
    msgs.iter()
        .map(|m| m["op"].as_str().unwrap_or("?").to_string())
        .collect()
}

fn only(rt: &mut FakeRuntime<impl Journal + FailFsync>, client: &str) -> Value {
    let msgs = got(rt, client);
    assert_eq!(msgs.len(), 1, "{client} got {msgs:#?}");
    msgs[0].clone()
}

fn assert_error(msg: &Value, code: &str) {
    assert_eq!(msg["op"], "error", "{msg}");
    assert_eq!(msg["code"], code, "{msg}");
}

/// Acquires `s` for `client` and returns the lease epoch.
fn hold(rt: &mut FakeRuntime<impl Journal + FailFsync>, client: &str, s: &str) -> u64 {
    let m = acquire(rt, client, s, false);
    rt.send(client, &m);
    let reply = got(rt, client)
        .into_iter()
        .find(|m| m["op"] == "lease")
        .expect("lease");
    reply["binding"]["lease_epoch"].as_u64().unwrap()
}

fn subscribe(rt: &mut FakeRuntime<impl Journal + FailFsync>, client: &str) -> String {
    let m = terminal(rt, client, "subscribe", None, json!({}));
    rt.send(client, &m);
    let attached = got(rt, client)
        .into_iter()
        .find(|m| m["op"] == "attached")
        .expect("attached");
    attached["stream_id"].as_str().unwrap().to_string()
}

fn input(
    rt: &FakeRuntime<impl Journal + FailFsync>,
    client: &str,
    stream: &str,
    epoch: u64,
) -> Value {
    terminal(
        rt,
        client,
        "input",
        Some(epoch),
        json!({"stream_id": stream, "sequence": 0, "bytes": "aGkN"}),
    )
}

fn receipts_of(
    rt: &mut FakeRuntime<impl Journal + FailFsync>,
    client: &str,
) -> Vec<(String, String)> {
    got(rt, client)
        .into_iter()
        .filter(|m| m["op"] == "receipt")
        .map(|m| {
            (
                m["state"].as_str().unwrap().to_string(),
                m["detail"].as_str().unwrap_or_default().to_string(),
            )
        })
        .collect()
}

fn st(state: &str, detail: &str) -> (String, String) {
    (state.to_string(), detail.to_string())
}

// ── `session.model` (designs/agent-auth.md §4, §5) ──

fn model_submit(
    rt: &FakeRuntime<impl Journal + FailFsync>,
    client: &str,
    epoch: Option<u64>,
    n: u64,
    payload: Value,
) -> Value {
    session(
        "submit",
        json!({"binding": binding(rt, client, S1, epoch), "request_id": rid(n),
               "kind": "model", "payload": payload}),
    )
}

/// A `model` submission is admitted as a prompt is (`control`, then the
/// lease; never an acquiring Send) with exactly `{"model": name}`, goes to
/// the runtime at once with its payload, and its receipt follows the
/// runtime's report: completed when the keys were written (no detail),
/// rejected with the runtime's detail when it refused (a name the session
/// doesn't offer, a busy agent).
#[test]
fn a_model_submission_needs_the_lease_and_follows_its_dispatch() {
    let mut rt = setup();
    let opus = json!({"model": "opus[1m]"});
    let m = model_submit(&rt, "v", Some(1), 1, opus.clone());
    rt.send("v", &m);
    assert_error(&only(&mut rt, "v"), "forbidden");
    let m = model_submit(&rt, "c1", Some(1), 1, opus.clone());
    rt.send("c1", &m);
    assert_error(&only(&mut rt, "c1"), "stale_lease");
    let epoch = hold(&mut rt, "c1", S1);
    let mut acquiring = model_submit(&rt, "c1", None, 1, opus.clone());
    acquiring["data"]["acquire"] = json!(true);
    rt.send("c1", &acquiring);
    assert_error(&only(&mut rt, "c1"), "invalid_request");
    for bad in [
        json!({}),
        json!({"model": ""}),
        json!({"model": "opus 4"}),
        json!({"model": "opus", "effort": "high"}),
        json!({"text": "/model opus"}),
    ] {
        let m = model_submit(&rt, "c1", Some(epoch), 1, bad.clone());
        rt.send("c1", &m);
        assert_eq!(only(&mut rt, "c1")["op"], "error", "{bad}");
    }
    assert!(rt.host.receipt(&rid(1)).is_none(), "nothing was recorded");

    rt.effects.clear();
    let m = model_submit(&rt, "c1", Some(epoch), 1, opus.clone());
    rt.send("c1", &m);
    assert!(rt.effects.iter().any(|e| matches!(e,
        Effect::Dispatch { request_id, kind: ReceiptKind::Model, payload, .. }
            if *request_id == rid(1) && *payload == opus)));
    assert_eq!(
        rt.host.receipt(&rid(1)).unwrap().state,
        ReceiptState::Executing
    );
    rt.dispatch_report(
        &rid(1),
        DispatchReport::Completed {
            detail: None,
            turn_id: None,
            user_message_id: None,
        },
    );
    let r = rt.host.receipt(&rid(1)).unwrap();
    assert_eq!((r.state, r.detail), (ReceiptState::Completed, None));
    assert_eq!(r.kind, ReceiptKind::Model);

    for (n, detail) in [
        (2, "model is not offered by this session"),
        (3, "the agent is busy"),
    ] {
        let m = model_submit(&rt, "c1", Some(epoch), n, opus.clone());
        rt.send("c1", &m);
        rt.dispatch_report(
            &rid(n),
            DispatchReport::Refused {
                detail: detail.into(),
            },
        );
        let r = rt.host.receipt(&rid(n)).unwrap();
        assert_eq!(
            (r.state, r.detail.as_deref()),
            (ReceiptState::Rejected, Some(detail))
        );
    }
}

/// The descriptor's `model`, `models` and `sign_in` are omitted when
/// absent; the runtime's model and sign-in changes reach every viewer as a
/// `session_changed`, once per change; a replaced process starts with no
/// `sign_in` and keeps its model.
#[test]
fn the_descriptor_carries_the_model_and_sign_in_state() {
    const S3: &str = "ses-cccccccccccc";
    const P3: &str = "22222222-2222-4222-8222-cccccccccccc";
    let mut rt = setup();
    rt.send("v", &session("list", json!({})));
    let snapshot = only(&mut rt, "v");
    for d in snapshot["sessions"].as_array().unwrap() {
        for key in ["model", "models", "sign_in"] {
            assert!(d.get(key).is_none(), "{d}");
        }
    }
    let changed = |rt: &mut FakeRuntime| {
        let m = only(rt, "v");
        assert_eq!(m["op"], "session_changed", "{m}");
        m["descriptor"].clone()
    };
    let mut claude = spec(S3, P3);
    claude.provider = "claude".into();
    claude.model = Some("sonnet".into());
    claude.models = vec!["sonnet".into(), "opus[1m]".into()];
    let fx = rt.host.add_session(claude).unwrap();
    rt.apply(fx);
    let d = changed(&mut rt);
    assert_eq!(
        (&d["model"], &d["models"]),
        (&json!("sonnet"), &json!(["sonnet", "opus[1m]"]))
    );
    assert!(d.get("sign_in").is_none(), "{d}");

    let fx = rt.host.set_model_state(S3, Some("opus[1m]".into()), true);
    rt.apply(fx);
    let d = changed(&mut rt);
    assert_eq!(
        (&d["model"], &d["models"], &d["sign_in"]),
        (
            &json!("opus[1m]"),
            &json!(["sonnet", "opus[1m]"]),
            &json!("needed")
        )
    );
    assert!(
        rt.host
            .set_model_state(S3, Some("opus[1m]".into()), true)
            .is_empty(),
        "no change, nothing sent"
    );
    assert!(
        rt.host
            .set_model_state("ses-dddddddddddd", None, true)
            .is_empty()
    );
    assert_eq!(
        rt.host.descriptor_of(S3).unwrap().sign_in.as_deref(),
        Some("needed")
    );

    let fx = rt.host.replace_process(S3, GEN2).unwrap();
    rt.apply(fx);
    let d = changed(&mut rt);
    assert_eq!(d["process_gen"], GEN2);
    assert_eq!(d["model"], "opus[1m]");
    assert!(d.get("sign_in").is_none(), "{d}");

    let fx = rt.host.set_model_state(S3, Some("opus[1m]".into()), false);
    assert!(fx.is_empty());
}

// ── `session.last_message` ──

/// The host leaves `last_message` out of every descriptor it builds (the
/// runtime fills each viewer's own in as it is sent); a resend to some
/// viewers reaches only those subscribed among them, each in its own
/// sequence, and nobody else.
#[test]
fn a_descriptor_resend_reaches_only_the_viewers_it_names() {
    let mut rt = setup();
    for client in ["c1", "v"] {
        rt.send(client, &session("list", json!({})));
        let snapshot = only(&mut rt, client);
        for d in snapshot["sessions"].as_array().unwrap() {
            assert!(d.get("last_message").is_none(), "{d}");
        }
    }
    let seq = |m: &Value| m["seq"].as_u64().unwrap();
    let v = rt.attachment("v");
    rt.host.registry_resend_where(S1, |a| a == v);
    let fx = rt.host.take_effects();
    rt.apply(fx);
    let changed = only(&mut rt, "v");
    assert_eq!(
        (&changed["op"], &changed["descriptor"]["session_id"]),
        (&json!("session_changed"), &json!(S1))
    );
    assert_eq!(seq(&changed), 2, "the viewer's own sequence");
    assert!(rt.take("c1").is_empty(), "not named");
    assert!(rt.take("c2").is_empty(), "not subscribed");
    let subscribers = rt.host.registry_subscribers();
    assert!(subscribers.contains(&rt.attachment("c1")) && subscribers.contains(&v));
    assert!(!subscribers.contains(&rt.attachment("c2")));
}

// ── welcome (§3, "Channels only") ──

#[test]
fn nothing_works_before_the_welcome() {
    let mut rt = setup();
    let fresh = "88888888-8888-4888-8888-888888888888";
    rt.connect_only("n", fresh, vec![Permission::View], AUTHORIZATION_MS);
    rt.send("n", &session("list", json!({})));
    assert_error(&only(&mut rt, "n"), "unsupported_version");
    let m = terminal(&rt, "n", "subscribe", None, json!({}));
    rt.send("n", &m);
    assert_error(&only(&mut rt, "n"), "unsupported_version");

    rt.set_now(1000);
    let (controller_session, ms_left) = rt.host.welcome_r9(fresh, 1000).unwrap();
    assert!(wire::is_uuid_v4(&controller_session));
    assert_eq!(ms_left, AUTHORIZATION_MS - 1000);
    assert_eq!(
        rt.host.welcome_r9(fresh, 1000),
        Err(wire::ErrorCode::InvalidRequest),
        "welcomed once"
    );
    rt.send("n", &session("list", json!({})));
    assert_eq!(only(&mut rt, "n")["op"], "sessions");
    // Host-only ops are not requests.
    rt.send("n", &session("lease_released", json!({})));
    assert_error(&only(&mut rt, "n"), "unsupported_version");
}

/// r8 §A: `open.before`/`open.generation` are removed: each is refused in
/// chat-v1 with `unsupported_version`, and nothing reaches the runtime. A
/// `history` (advertised) is forwarded to the runtime, which serves it.
#[test]
fn removed_chat_forms_are_refused_and_history_is_forwarded() {
    let mut rt = setup();
    let chat = |rt: &FakeRuntime, op: &str, extra: Value| {
        let mut data = json!({"v": 1, "op": op, "conversationId": "conv-1", "agentId": S1,
            "binding": binding(rt, "c1", S1, None)});
        data.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        json!({"type": "agentChat", "data": data})
    };
    for (op, extra) in [
        ("open", json!({"before": "m-0003"})),
        ("open", json!({"generation": P1})),
        ("open", json!({"before": "m-0003", "generation": P1})),
    ] {
        let forwarded = rt.effects.len();
        let m = chat(&rt, op, extra.clone());
        rt.send("c1", &m);
        let msgs = rt.take("c1");
        assert_eq!(msgs.len(), 1, "{op} {extra}: {msgs:#?}");
        assert_eq!(msgs[0]["type"], "agentChat");
        assert_eq!(msgs[0]["data"]["op"], "error");
        assert_eq!(msgs[0]["data"]["code"], "unsupported_version");
        assert_eq!(msgs[0]["data"]["conversationId"], "conv-1");
        assert!(
            !rt.effects[forwarded..]
                .iter()
                .any(|e| matches!(e, Effect::Forward { .. })),
            "{op} {extra}"
        );
    }
    // A plain open and a history go to the runtime.
    for (op, extra) in [
        ("open", json!({})),
        (
            "history",
            json!({"generation": P1, "page_id": "p1", "turn_id": "turn-1"}),
        ),
    ] {
        let forwarded = rt.effects.len();
        rt.send("c1", &chat(&rt, op, extra));
        assert!(
            rt.effects[forwarded..]
                .iter()
                .any(|e| matches!(e, Effect::Forward { message, .. }
                    if message.data.as_ref().unwrap()["op"] == op)),
            "{op}"
        );
    }
}

#[test]
fn every_attachment_gets_its_own_controller_and_no_lease() {
    let mut rt = setup();
    hold(&mut rt, "c1", S1);
    rt.event_reconnect("c1", C1B);
    assert_eq!(rt.host.lease_holder(S1), Some(C1));
    // The new attachment is another controller: the old lease is held.
    let m = acquire(&rt, "c1", S1, false);
    rt.send("c1", &m);
    assert_error(&only(&mut rt, "c1"), "lease_held");
}

#[test]
fn authorization_bounds_leases_and_then_pauses() {
    let mut rt = setup();
    let short = "88888888-8888-4888-8888-888888888888";
    rt.connect_welcomed(
        "s",
        short,
        vec![Permission::View, Permission::Control],
        5000,
    );
    got(&mut rt, "s");
    rt.set_now(1000);
    let m = acquire(&rt, "s", S1, false);
    rt.send("s", &m);
    let lease = only(&mut rt, "s");
    assert_eq!(lease["ms_left"], 4000);
    rt.set_now(5000);
    let changed = only(&mut rt, "s");
    assert_eq!(changed["reason"], "expired");
    rt.send("s", &session("list", json!({})));
    assert_error(&only(&mut rt, "s"), "paused");
    // Past its deadline an attachment is welcomed no more.
    let late = "99999999-9999-4999-8999-888888888888";
    rt.connect_only("t", late, vec![Permission::View], 1);
    rt.set_now(5001);
    assert_eq!(rt.host.welcome_r9(late, 5001), Err(wire::ErrorCode::Paused));
}

// ── leases (§5) ──

#[test]
fn takeover_moves_the_lease_and_the_old_holder_becomes_a_viewer() {
    let mut rt = setup();
    assert_eq!(hold(&mut rt, "c1", S1), 1);
    got(&mut rt, "v");
    got(&mut rt, "c2");
    let m = acquire(&rt, "c2", S1, false);
    rt.send("c2", &m);
    assert_error(&only(&mut rt, "c2"), "lease_held");

    let m = acquire(&rt, "c2", S1, true);
    rt.send("c2", &m);
    let lease = only(&mut rt, "c2");
    assert_eq!(lease["op"], "lease");
    assert_eq!(lease["binding"]["lease_epoch"], 2);
    assert_eq!(lease["ms_left"], LEASE_MS);
    for viewer in ["c1", "v"] {
        let c = only(&mut rt, viewer);
        assert_eq!(c["op"], "lease_changed");
        assert_eq!(c["reason"], "takeover");
        assert_eq!(c["lease_epoch"], 2);
        assert_eq!(c["controller"]["lease_epoch"], 2);
    }
    assert_eq!(rt.host.lease_holder(S1), Some(C2));
    let m = renew(&rt, "c1", S1, 1);
    rt.send("c1", &m);
    assert_error(&only(&mut rt, "c1"), "stale_lease");
    // Takeover needs control.
    let m = acquire(&rt, "v", S1, true);
    rt.send("v", &m);
    assert_error(&only(&mut rt, "v"), "forbidden");
    assert_eq!(rt.host.lease_holder(S1), Some(C2));
}

#[test]
fn repeat_acquire_returns_the_current_lease_unchanged() {
    let mut rt = setup();
    assert_eq!(hold(&mut rt, "c1", S1), 1);
    rt.set_now(4000);
    let m = acquire(&rt, "c1", S1, false);
    rt.send("c1", &m);
    let lease = only(&mut rt, "c1");
    assert_eq!(lease["binding"]["lease_epoch"], 1);
    assert_eq!(lease["ms_left"], 11_000);
    // Renew extends from now; expiry is now >= deadline.
    rt.set_now(5000);
    let m = renew(&rt, "c1", S1, 1);
    rt.send("c1", &m);
    assert_eq!(only(&mut rt, "c1")["ms_left"], LEASE_MS);
    rt.set_now(19_999);
    assert!(got(&mut rt, "c1").is_empty());
    assert_eq!(rt.host.lease_holder(S1), Some(C1));
    rt.set_now(20_000);
    let expired = only(&mut rt, "c1");
    assert_eq!(expired["reason"], "expired");
    assert_eq!(expired["lease_epoch"], 2);
    assert_eq!(expired["controller"], Value::Null);
    let m = renew(&rt, "c1", S1, 1);
    rt.send("c1", &m);
    assert_error(&only(&mut rt, "c1"), "stale_lease");
}

#[test]
fn stale_epochs_are_refused_without_effect() {
    let mut rt = setup();
    let stream = subscribe(&mut rt, "c1");
    let epoch = hold(&mut rt, "c1", S1);
    for wrong in [0, epoch + 1] {
        let m = input(&rt, "c1", &stream, wrong);
        rt.send("c1", &m);
        assert_error(&only(&mut rt, "c1"), "stale_lease");
        let m = submit(&rt, "c1", S1, wrong, 1, "prompt");
        rt.send("c1", &m);
        assert_error(&only(&mut rt, "c1"), "stale_lease");
    }
    // Another attachment's binding on this one is a stale target.
    let mut m = input(&rt, "c1", &stream, epoch);
    m["data"]["binding"]["attachment_gen"] = json!(C2);
    rt.send("c1", &m);
    assert_error(&only(&mut rt, "c1"), "stale_target");
    // A stream from another subscription is stale too.
    let m = input(&rt, "c1", "not-the-stream", epoch);
    rt.send("c1", &m);
    assert_error(&only(&mut rt, "c1"), "stale_target");
    assert!(
        !rt.effects
            .iter()
            .any(|e| matches!(e, Effect::PtyWrite { .. } | Effect::Dispatch { .. }))
    );
    // The right epoch writes.
    let m = input(&rt, "c1", &stream, epoch);
    rt.send("c1", &m);
    assert_eq!(rt.pty.writes_remote, 1);
}

#[test]
fn queued_remote_bytes_are_dropped_at_the_write_boundary() {
    type Revoke = fn(&mut FakeRuntime);
    let revokes: &[(&str, Revoke)] = &[
        ("takeover", |rt| {
            let m = acquire(rt, "c2", S1, true);
            rt.send("c2", &m);
        }),
        ("local input", |rt| rt.local_input(S1, b"x")),
        ("release", |rt| {
            let m = session(
                "release",
                json!({"binding": binding(rt, "c1", S1, Some(1))}),
            );
            rt.send("c1", &m);
        }),
        ("expiry", |rt| rt.set_now(LEASE_MS)),
    ];
    for (name, revoke) in revokes {
        let mut rt = setup();
        let stream = subscribe(&mut rt, "c1");
        assert_eq!(hold(&mut rt, "c1", S1), 1);
        rt.hold_writes = true;
        let m = input(&rt, "c1", &stream, 1);
        rt.send("c1", &m);
        revoke(&mut rt);
        rt.flush_writes();
        assert_eq!(rt.pty.writes_remote, 0, "{name}");
        assert_eq!(rt.pty.dropped_remote, 1, "{name}");
    }
}

#[test]
fn local_input_revokes_the_lease_before_it_is_written() {
    let mut rt = setup();
    hold(&mut rt, "c1", S1);
    rt.effects.clear();
    rt.local_input(S1, b"x");
    let changed = rt
        .effects
        .iter()
        .position(|e| matches!(e, Effect::Send { message: Envelope::Session(m), .. } if matches!(m.op, Op::LeaseChanged { .. })))
        .expect("lease_changed");
    let write = rt
        .effects
        .iter()
        .position(|e| matches!(e, Effect::PtyWrite { .. }))
        .expect("write");
    assert!(changed < write);
    let c = only(&mut rt, "c1");
    assert_eq!(c["reason"], "local_input");
    assert_eq!(c["lease_epoch"], 2);
    assert_eq!(rt.pty.writes_local, 1);
    assert_eq!(rt.host.lease_holder(S1), None);
}

#[test]
fn terminal_mutations_need_the_lease() {
    let mut rt = setup();
    let stream = subscribe(&mut rt, "c1");
    let resize = |rt: &FakeRuntime, e| {
        terminal(
            rt,
            "c1",
            "resize",
            Some(e),
            json!({"stream_id": stream, "rows": 40, "cols": 120}),
        )
    };
    let stop =
        |rt: &FakeRuntime, e| terminal(rt, "c1", "stop", Some(e), json!({"stream_id": stream}));
    let m = resize(&rt, 1);
    rt.send("c1", &m);
    assert_error(&only(&mut rt, "c1"), "stale_lease");
    let m = stop(&rt, 1);
    rt.send("c1", &m);
    assert_error(&only(&mut rt, "c1"), "stale_lease");
    assert_eq!((rt.pty.resizes, rt.pty.stops), (0, 0));
    let e = hold(&mut rt, "c1", S1);
    let m = resize(&rt, e);
    rt.send("c1", &m);
    let m = stop(&rt, e);
    rt.send("c1", &m);
    assert_eq!((rt.pty.resizes, rt.pty.stops), (1, 1));
    assert!(got(&mut rt, "c1").is_empty());
    // A viewer can subscribe but never mutate.
    let vs = subscribe(&mut rt, "v");
    let m = terminal(
        &rt,
        "v",
        "input",
        Some(e),
        json!({"stream_id": vs, "sequence": 0, "bytes": "eA=="}),
    );
    rt.send("v", &m);
    assert_error(&only(&mut rt, "v"), "forbidden");
}

// ── registry (§4) ──

fn registry_feed(client: &mut RegistryClient, msgs: Vec<Value>) -> Vec<RegistryOutcome> {
    msgs.into_iter()
        .filter(|m| matches!(m["op"].as_str(), Some("sessions" | "session_changed")))
        .map(|m| {
            let env =
                wire::decode(&serde_json::to_vec(&json!({"type": "session", "data": m})).unwrap())
                    .unwrap();
            let Envelope::Session(s) = env else { panic!() };
            client.on_message(&s.op)
        })
        .collect()
}

#[test]
fn registry_seq_is_per_attachment_and_a_gap_recovers_with_a_new_snapshot() {
    let mut rt = setup();
    rt.send("c1", &session("list", json!({})));
    let snap = only(&mut rt, "c1");
    assert_eq!(snap["op"], "sessions");
    assert_eq!(snap["seq"], 1);
    assert_eq!(snap["runtime_epoch"], 7);
    assert_eq!(snap["sessions"].as_array().unwrap().len(), 2);
    assert_eq!(
        snap["sessions"][0]["capabilities"],
        json!(["terminal-v1", "chat-v1"])
    );
    assert_eq!(snap["sessions"][0]["activity"], "unknown");
    let mut client = RegistryClient::default();
    registry_feed(&mut client, vec![snap]);

    // c2 never listed: it gets lease_changed but no registry changes.
    hold(&mut rt, "c2", S1);
    let c2_msgs = got(&mut rt, "c2");
    assert!(c2_msgs.iter().all(|m| m["op"] != "session_changed"));

    // c1 got lease_changed and a session_changed with seq 2; the change is
    // lost to simulate a gap.
    let c1_msgs = got(&mut rt, "c1");
    assert_eq!(ops(&c1_msgs), vec!["lease_changed", "session_changed"]);
    let lost: Vec<&Value> = c1_msgs
        .iter()
        .filter(|m| m["op"] == "session_changed")
        .collect();
    assert_eq!(lost[0]["seq"], 2);
    assert_eq!(lost[0]["descriptor"]["controller"]["lease_epoch"], 1);

    rt.local_input(S1, b"x");
    let next: Vec<Value> = got(&mut rt, "c1");
    let change = next.iter().find(|m| m["op"] == "session_changed").unwrap();
    assert_eq!(change["seq"], 3);
    assert_eq!(change["descriptor"]["controller"], Value::Null);
    let outcomes = registry_feed(&mut client, vec![change.clone()]);
    assert_eq!(outcomes, vec![RegistryOutcome::Buffered]);
    assert!(client.take_list_request(), "gap → list");
    rt.send("c1", &session("list", json!({})));
    let resync = only(&mut rt, "c1");
    assert_eq!(resync["seq"], 4);
    registry_feed(&mut client, vec![resync]);
    assert_eq!(client.seq(), Some(4));
    assert_eq!(client.session(S1).unwrap().controller, None);

    // Removal: the last descriptor with state removed, then unknown_session.
    rt.remove_session(S2);
    let removed = only(&mut rt, "c1");
    assert_eq!(removed["seq"], 5);
    assert_eq!(removed["descriptor"]["state"], "removed");
    assert_eq!(removed["descriptor"]["session_id"], S2);
    registry_feed(&mut client, vec![removed]);
    assert_eq!(client.session_ids(), vec![S1.to_string()]);
    got(&mut rt, "c2");
    let m = acquire(&rt, "c2", S2, false);
    rt.send("c2", &m);
    assert_error(&only(&mut rt, "c2"), "unknown_session");
    assert!(rt.host.add_session(spec(S2, P2)).is_err(), "tombstoned id");
    // A viewer without `view` gets no registry.
    let blind = "88888888-8888-4888-8888-888888888888";
    rt.connect_welcomed("b", blind, vec![Permission::Control], AUTHORIZATION_MS);
    got(&mut rt, "b");
    rt.send("b", &session("list", json!({})));
    assert_error(&only(&mut rt, "b"), "forbidden");
    let m = acquire(&rt, "b", S1, false);
    rt.send("b", &m);
    assert_error(&only(&mut rt, "b"), "unknown_session");
}

fn spec(session_id: &str, process_gen: &str) -> SessionSpec {
    SessionSpec {
        session_id: session_id.into(),
        process_gen: process_gen.into(),
        provider: "codex".into(),
        cwd_label: "Atem".into(),
        chat: false,
        rows: 24,
        cols: 80,
        model: None,
        models: Vec::new(),
        sign_in: false,
    }
}

// ── attachments and restarts ──

#[test]
fn old_attachment_input_after_reconnect_is_refused() {
    let mut rt = setup();
    let stream = subscribe(&mut rt, "c1");
    hold(&mut rt, "c1", S1);
    rt.event_reconnect("c1", C1B);
    rt.effects.clear();
    let mut m = input(&rt, "c1", &stream, 1);
    m["data"]["binding"]["attachment_gen"] = json!(C1);
    rt.send_on(C1, &m);
    let refused = rt.effects.iter().any(|e| matches!(e,
        Effect::Send { attachment, message: Envelope::Session(s) }
            if attachment == C1 && matches!(s.op, Op::Error { code: wire::ErrorCode::Unauthorized, .. })));
    assert!(refused);
    assert!(
        !rt.effects
            .iter()
            .any(|e| matches!(e, Effect::PtyWrite { .. }))
    );
    assert_eq!(rt.pty.writes_remote, 0);
    // The new attachment can't use the old epoch either.
    let m = renew(&rt, "c1", S1, 1);
    rt.send("c1", &m);
    assert_error(&only(&mut rt, "c1"), "stale_lease");
    // Disconnect stops renewal; the lease then expires and can be acquired.
    rt.set_now(LEASE_MS);
    got(&mut rt, "c1");
    assert_eq!(hold(&mut rt, "c1", S1), 3);
}

#[test]
fn runtime_restart_invalidates_attachments_and_leases() {
    let mut rt = setup();
    assert_eq!(hold(&mut rt, "c1", S1), 1);
    rt.restart(GEN2, 8);
    assert_eq!(rt.host.lease_holder(S1), None);
    let m = renew(&rt, "c1", S1, 1);
    rt.effects.clear();
    rt.send_on(C1, &m);
    assert!(rt.effects.iter().any(|e| matches!(e,
        Effect::Send { message: Envelope::Session(s), .. }
            if matches!(s.op, Op::Error { code: wire::ErrorCode::Unauthorized, .. }))));
    rt.event_reconnect("c1", C1B);
    rt.send("c1", &session("list", json!({})));
    let snap = only(&mut rt, "c1");
    assert_eq!(
        (snap["runtime_epoch"].clone(), snap["seq"].clone()),
        (json!(8), json!(1))
    );
    assert_eq!(snap["runtime_gen"], GEN2);
    // Lease epochs never repeat across the restart.
    let e = hold(&mut rt, "c1", S1);
    assert!(e > 2, "epoch {e} after restart");
    // A restart needs a higher runtime epoch.
    assert!(rt.host.restart(GEN2, 8).is_err());
}

// ── submissions and receipts (§6) ──

#[test]
fn prompt_runs_to_completion_and_duplicates_return_the_receipt() {
    let mut rt = setup();
    let e = hold(&mut rt, "c1", S1);
    let m = submit(&rt, "c1", S1, e, 1, "prompt");
    rt.send("c1", &m);
    let msgs = got(&mut rt, "c1");
    assert_eq!(msgs[0]["re"], m["data"]["id"]);
    assert_eq!(msgs[0]["state"], "accepted");
    assert_eq!(msgs[1]["state"], "executing");
    assert_eq!(msgs[0]["target"], target_with(S1, 1));
    rt.dispatch_report(
        &rid(1),
        DispatchReport::Completed {
            detail: None,
            turn_id: None,
            user_message_id: None,
        },
    );
    assert_eq!(receipts_of(&mut rt, "c1"), vec![st("completed", "")]);
    // A duplicate needs no lease, only view of the target.
    rt.set_now(LEASE_MS);
    got(&mut rt, "c1");
    rt.send("c1", &m);
    let dup = only(&mut rt, "c1");
    assert_eq!(dup["state"], "completed");
    assert_eq!(rt.pty.dispatch_attempts, 1);
    // Same id on another target is reuse.
    let e2 = hold(&mut rt, "c1", S2);
    let mut other = submit(&rt, "c1", S2, e2, 1, "prompt");
    rt.send("c1", &other);
    assert_error(&only(&mut rt, "c1"), "request_id_reused");
    other["data"]["kind"] = json!("interrupt");
    other["data"]["payload"] = json!({});
    other["data"]["binding"]["target"] = target_with(S1, 1);
    rt.send("c1", &other);
    assert_error(&only(&mut rt, "c1"), "request_id_reused");
}

#[test]
fn trust_change_before_dispatch_rejects_and_revokes() {
    let mut rt = setup();
    let e = hold(&mut rt, "c1", S1);
    let a = submit(&rt, "c1", S1, e, 1, "prompt");
    rt.send("c1", &a);
    let b = submit(&rt, "c1", S1, e, 2, "prompt");
    rt.send("c1", &b);
    // B waits behind the executing A.
    let states: Vec<_> = receipts_of(&mut rt, "c1");
    assert_eq!(
        states,
        vec![st("accepted", ""), st("executing", ""), st("accepted", "")]
    );
    rt.change_trust_gen(2);
    let msgs = got(&mut rt, "c1");
    assert!(
        msgs.iter()
            .any(|m| m["op"] == "lease_changed" && m["reason"] == "revoked")
    );
    let rejected = msgs.iter().find(|m| m["op"] == "receipt").unwrap();
    assert_eq!(rejected["request_id"], rid(2));
    assert_eq!(rejected["state"], "rejected");
    assert_eq!(rejected["detail"], DETAIL_TRUST_CHANGED);
    assert_eq!(rt.pty.dispatch_attempts, 1);
    // Bindings at the old generation are stale; A still finishes.
    let m = acquire(&rt, "c1", S1, false);
    rt.send("c1", &m);
    assert_error(&only(&mut rt, "c1"), "stale_target");
    rt.dispatch_report(
        &rid(1),
        DispatchReport::Completed {
            detail: None,
            turn_id: None,
            user_message_id: None,
        },
    );
    assert_eq!(receipts_of(&mut rt, "c1"), vec![st("completed", "")]);
    assert_eq!(rt.pty.dispatch_attempts, 1);
    assert!(rt.host.change_trust_gen(2).is_err(), "never goes back");
}

fn ctx(trust: u64) -> HostContext {
    HostContext {
        account_id: "account-a".into(),
        atem_device_id: "host-a".into(),
        host_trust_gen: trust,
        runtime_gen: GEN2.into(),
        runtime_epoch: 9,
    }
}

fn target_struct(trust: u64) -> Target {
    serde_json::from_value(target_with(S1, trust)).unwrap()
}

/// `c1` holds `control` durably (written before any work it submits).
fn control_record() -> Record {
    Record::Control {
        principal: "c1".into(),
        control: true,
        control_gen: 1,
        fence_seq: 0,
    }
}

fn accepted_record(n: u64, trust: u64) -> Record {
    Record::Accepted {
        request_id: rid(n),
        target: target_struct(trust),
        kind: ReceiptKind::Prompt,
        payload_digest: "0".repeat(64),
        payload: json!({"text": "hi"}),
        updated_at: 1,
        principal: "c1".into(),
        control_gen: 1,
        provenance: None,
        queue: false,
    }
}

#[test]
fn crash_rules_dispatch_accepted_once_and_reconcile_executing() {
    crash_rules(MemJournal::default);
    let dir = tempfile::tempdir().unwrap();
    let mut n = 0;
    crash_rules(|| {
        n += 1;
        FileJournal::open(&dir.path().join(format!("state{n}"))).unwrap()
    });
}

/// A host over `j` at a runtime start whose previous run (epoch 8) ended
/// cleanly or not (r8 §H).
fn start_host<J: Journal>(mut j: J, trust: u64, clean: bool) -> SessionHost<J> {
    if clean {
        j.write_clean_close(8).unwrap();
    }
    SessionHost::open(ctx(trust), HostConfig::default(), j, random_ids(), Some(8)).unwrap()
}

/// `principal` connects with `control` on `att` and is welcomed: its
/// recovered work may run (r8 §H confirmation).
fn welcome_principal<J: Journal>(
    host: &mut SessionHost<J>,
    principal: &str,
    att: &str,
) -> Vec<Effect> {
    let attach = Attach {
        client: principal.into(),
        principal: principal.into(),
        attachment_gen: att.into(),
        permissions: vec![Permission::View, Permission::Control],
        authorization_ms: AUTHORIZATION_MS,
    };
    let now = host.now();
    let (fx, refused) = connect_welcomed(host, attach, now).unwrap();
    assert_eq!(refused, None);
    fx
}

fn crash_rules<J: Journal>(mut journal: impl FnMut() -> J) {
    // No clean close: accepted work is rejected whatever the journal holds.
    let mut j = journal();
    j.append_ok(control_record());
    j.append_ok(accepted_record(1, 1));
    let mut host = start_host(j, 1, false);
    host.restore_session(spec(S1, P1)).unwrap();
    let mut fx = host.recover();
    fx.extend(welcome_principal(&mut host, "c1", C1));
    assert!(!fx.iter().any(|e| matches!(e, Effect::Dispatch { .. })));
    let r = host.receipt(&rid(1)).unwrap();
    assert_eq!(r.state, ReceiptState::Rejected);
    assert_eq!(r.detail.as_deref(), Some(DETAIL_HISTORY_UNKNOWN));

    // After a clean close, accepted under an older trust generation:
    // rejected, never dispatched.
    let mut j = journal();
    j.append_ok(control_record());
    j.append_ok(accepted_record(1, 1));
    let mut host = start_host(j, 2, true);
    host.restore_session(spec(S1, P1)).unwrap();
    let fx = host.recover();
    assert!(!fx.iter().any(|e| matches!(e, Effect::Dispatch { .. })));
    let r = host.receipt(&rid(1)).unwrap();
    assert_eq!(r.state, ReceiptState::Rejected);
    assert_eq!(r.detail.as_deref(), Some(DETAIL_TRUST_CHANGED));

    // Same trust generation: it waits for its principal (another one
    // doesn't confirm it), is dispatched once, and a second restart only
    // reconciles it.
    let mut j = journal();
    j.append_ok(control_record());
    j.append_ok(accepted_record(1, 1));
    let mut host = start_host(j, 1, true);
    host.restore_session(spec(S1, P1)).unwrap();
    let mut fx = host.recover();
    fx.extend(welcome_principal(&mut host, "c2", C2));
    assert!(!fx.iter().any(|e| matches!(e, Effect::Dispatch { .. })));
    assert_eq!(host.receipt(&rid(1)).unwrap().state, ReceiptState::Accepted);
    let fx = welcome_principal(&mut host, "c1", C1);
    let dispatches = fx
        .iter()
        .filter(|e| matches!(e, Effect::Dispatch { .. }))
        .count();
    assert_eq!(dispatches, 1);
    assert_eq!(
        host.receipt(&rid(1)).unwrap().state,
        ReceiptState::Executing
    );
    let fx = host
        .restart("12121212-1212-4212-8212-121212121212", 10)
        .unwrap();
    assert!(!fx.iter().any(|e| matches!(e, Effect::Dispatch { .. })));
    assert!(fx.iter().any(|e| matches!(e, Effect::Reconcile { .. })));
    host.dispatch_report(&rid(1), DispatchReport::Unknown);
    let r = host.receipt(&rid(1)).unwrap();
    assert_eq!(r.state, ReceiptState::OutcomeUnknown);
    assert_eq!(r.detail.as_deref(), Some(DETAIL_UNRECONCILED));

    // Accepted for a process that is gone: rejected, session closed, once
    // its principal is confirmed.
    let mut j = journal();
    j.append_ok(control_record());
    j.append_ok(accepted_record(1, 1));
    let mut host = start_host(j, 1, true);
    host.restore_session(spec(S1, "33333333-3333-4333-8333-000000000001"))
        .unwrap();
    host.recover();
    welcome_principal(&mut host, "c1", C1);
    assert_eq!(
        host.receipt(&rid(1)).unwrap().detail.as_deref(),
        Some(DETAIL_SESSION_CLOSED)
    );

    // A clean-close record naming another epoch is stale: no clean close.
    let mut j = journal();
    j.append_ok(control_record());
    j.append_ok(accepted_record(1, 1));
    j.write_clean_close(5).unwrap();
    let mut host =
        SessionHost::open(ctx(1), HostConfig::default(), j, random_ids(), Some(8)).unwrap();
    host.restore_session(spec(S1, P1)).unwrap();
    host.recover();
    let r = host.receipt(&rid(1)).unwrap();
    assert_eq!(r.detail.as_deref(), Some(DETAIL_HISTORY_UNKNOWN));
    assert_eq!(
        host.journal_mut().take_clean_close(),
        None,
        "removed at start"
    );
}

#[test]
fn crash_after_executing_is_outcome_unknown_and_queued_work_runs_once() {
    crash_after_executing(setup);
    let dir = tempfile::tempdir().unwrap();
    let mut n = 0;
    crash_after_executing(|| {
        n += 1;
        setup_file(&dir.path().join(n.to_string()))
    });
}

fn crash_after_executing<J: Journal + FailFsync>(mut setup: impl FnMut() -> FakeRuntime<J>) {
    let mut rt = setup();
    let e = hold(&mut rt, "c1", S1);
    for n in [1, 2] {
        let m = submit(&rt, "c1", S1, e, n, "prompt");
        rt.send("c1", &m);
    }
    assert_eq!(rt.pty.dispatch_attempts, 1);
    rt.restart(GEN2, 8);
    // An orderly restart (clean close): A is reconciled (unknown); B —
    // accepted, trust and control unchanged — waits for its principal and
    // runs once when it is welcomed with control (r8 §H rule 3).
    let a = rt.host.receipt(&rid(1)).unwrap();
    assert_eq!(a.state, ReceiptState::OutcomeUnknown);
    assert_eq!(
        rt.host.receipt(&rid(2)).unwrap().state,
        ReceiptState::Accepted
    );
    rt.event_reconnect("c1", C1B);
    assert_eq!(
        rt.host.receipt(&rid(2)).unwrap().state,
        ReceiptState::Executing
    );
    assert_eq!(rt.pty.dispatch_attempts, 2);
    rt.restart("12121212-1212-4212-8212-121212121212", 9);
    assert_eq!(
        rt.pty.dispatch_attempts, 2,
        "executing is never dispatched again"
    );
    assert_eq!(
        rt.host.receipt(&rid(2)).unwrap().state,
        ReceiptState::OutcomeUnknown
    );
    // A reconciliation that establishes the outcome reports it.
    let mut rt = setup();
    let e = hold(&mut rt, "c1", S1);
    let m = submit(&rt, "c1", S1, e, 1, "prompt");
    rt.send("c1", &m);
    rt.reconcile_answer = DispatchReport::Completed {
        detail: None,
        turn_id: None,
        user_message_id: None,
    };
    rt.restart(GEN2, 8);
    assert_eq!(
        rt.host.receipt(&rid(1)).unwrap().state,
        ReceiptState::Completed
    );
}

/// A host process crash with receipts on disk: a new host over the reopened
/// `FileJournal` reconciles the executing prompt, rejects the accepted one
/// (no clean close: "authorization history unknown", r8 §H) and never
/// issues a lease epoch at or below the reserved floor.
#[test]
fn a_crashed_host_reloads_receipts_and_lease_floors_from_disk() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = setup_file(dir.path());
    let e = hold(&mut rt, "c1", S1);
    for n in [1, 2] {
        let m = submit(&rt, "c1", S1, e, n, "prompt");
        rt.send("c1", &m);
    }
    assert!(rt.host.index_matches_receipts());
    let before: Vec<_> = [1, 2].map(|n| rt.host.receipt(&rid(n)).unwrap()).into();
    assert_eq!(before[0].state, ReceiptState::Executing);
    assert_eq!(before[1].state, ReceiptState::Accepted);
    drop(rt);

    let journal = FileJournal::open(&dir.path().join("state")).unwrap();
    let mut host = SessionHost::new(ctx(1), HostConfig::default(), journal, random_ids()).unwrap();
    assert!(host.index_matches_receipts());
    let after: Vec<_> = [1, 2].map(|n| host.receipt(&rid(n)).unwrap()).into();
    assert_eq!(
        after, before,
        "reloaded as they were, before the start's rules"
    );
    // The session id stays used; the surviving worker is restored.
    assert!(host.add_session(spec(S1, P1)).is_err());
    host.restore_session(spec(S1, P1)).unwrap();
    assert!(host.lease_epoch(S1).unwrap() >= e);
    let fx = host.recover();
    let reconciled: Vec<_> = fx
        .iter()
        .filter_map(|f| match f {
            Effect::Reconcile { request_id, .. } => Some(request_id.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(reconciled, vec![rid(1)]);
    let b = host.receipt(&rid(2)).unwrap();
    assert_eq!(b.state, ReceiptState::Rejected);
    assert_eq!(b.detail.as_deref(), Some(DETAIL_HISTORY_UNKNOWN));
    // `A`'s outcome dispatches nothing, nor does `B`'s principal returning.
    let mut fx = host.dispatch_report(&rid(1), DispatchReport::Unknown);
    fx.extend(welcome_principal(&mut host, "c1", C1B));
    assert!(!fx.iter().any(|f| matches!(f, Effect::Dispatch { .. })));
    assert_eq!(
        host.receipt(&rid(1)).unwrap().state,
        ReceiptState::OutcomeUnknown
    );
}

/// After a write error the file journal admits nothing until the process
/// restarts; the failed `accepted` is not there after the restart.
#[test]
fn a_failed_file_journal_refuses_submissions_until_restart() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = setup_file(dir.path());
    let e = hold(&mut rt, "c1", S1);
    rt.host.journal_mut().fail_next_fsync();
    for n in [1, 2] {
        let m = submit(&rt, "c1", S1, e, n, "prompt");
        rt.send("c1", &m);
        assert_error(&only(&mut rt, "c1"), "busy");
    }
    assert!(rt.host.journal().failed().is_some());
    assert_eq!(rt.pty.dispatch_attempts, 0);
    drop(rt);
    let journal = FileJournal::open(&dir.path().join("state")).unwrap();
    let host = SessionHost::new(ctx(1), HostConfig::default(), journal, random_ids()).unwrap();
    assert!(host.receipt(&rid(1)).is_none());
    assert!(host.journal().failed().is_none());
}

/// Retention eviction is durable: after a reload the evicted receipts are
/// gone, the lease floor isn't, and compaction leaves no payload behind.
#[test]
fn evicted_receipts_stay_gone_after_a_reload() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = setup_file(dir.path());
    let e = hold(&mut rt, "c1", S1);
    let m = submit(&rt, "c1", S1, e, 1, "prompt");
    rt.send("c1", &m);
    rt.close_session(S1, true);
    rt.set_now(RECEIPT_RETENTION_MS);
    assert!(rt.host.receipt(&rid(1)).is_none());
    assert!(rt.host.index_matches_receipts());
    rt.host.journal_mut().compact_all().unwrap();
    drop(rt);
    let log = dir.path().join("state/receipts").join(format!("{S1}.log"));
    let text = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(!text.contains("run the tests"), "no payload left");
    assert!(!text.contains(&rid(1)), "no evicted receipt left");
    let journal = FileJournal::open(&dir.path().join("state")).unwrap();
    let mut host = SessionHost::new(ctx(1), HostConfig::default(), journal, random_ids()).unwrap();
    assert!(host.receipt(&rid(1)).is_none());
    assert!(
        host.add_session(spec(S1, P1)).is_err(),
        "the lease floor is kept"
    );
}

/// r8 §I: every failed journal write halts the journal until the restart.
#[test]
fn failed_durable_writes_halt_the_journal() {
    // `accepted` can't be recorded: busy ("acceptance not recorded"),
    // nothing recorded, the refusal listed; the retry is busy (halted).
    let mut rt = setup();
    let e = hold(&mut rt, "c1", S1);
    rt.host.journal_mut().fail_next_fsync();
    let m = submit(&rt, "c1", S1, e, 1, "prompt");
    rt.send("c1", &m);
    let err = only(&mut rt, "c1");
    assert_error(&err, "busy");
    assert_eq!(err["detail"], DETAIL_ACCEPTANCE_NOT_RECORDED);
    assert!(rt.host.receipt(&rid(1)).is_none());
    assert!(rt.host.journal_halted());
    assert_eq!(rt.host.journal().refusals().unwrap().len(), 1);
    rt.send("c1", &m);
    let err = only(&mut rt, "c1");
    assert_eq!(err["detail"], DETAIL_JOURNAL_HALTED);
    assert_eq!(rt.pty.dispatch_attempts, 0);

    // `executing` can't be recorded: nothing reaches the agent, the request
    // stays accepted (unreported) and the journal halts.
    let mut rt = setup();
    let e = hold(&mut rt, "c1", S1);
    rt.host.journal_mut().fail_fsync_of(2);
    let m = submit(&rt, "c1", S1, e, 1, "prompt");
    rt.send("c1", &m);
    assert_eq!(receipts_of(&mut rt, "c1"), vec![st("accepted", "")]);
    assert_eq!(rt.pty.dispatch_attempts, 0);
    assert!(rt.host.journal_halted());

    // A final state that can't be recorded isn't reported; the restart
    // reconciles it.
    let mut rt = setup();
    let e = hold(&mut rt, "c1", S1);
    let m = submit(&rt, "c1", S1, e, 1, "prompt");
    rt.send("c1", &m);
    got(&mut rt, "c1");
    rt.host.journal_mut().fail_next_fsync();
    rt.dispatch_report(&rid(1), DispatchReport::FailedAfterPossibleEffect);
    assert!(got(&mut rt, "c1").is_empty());
    assert_eq!(
        rt.host.receipt(&rid(1)).unwrap().state,
        ReceiptState::Executing
    );
    rt.set_now(1);
    assert!(got(&mut rt, "c1").is_empty(), "never retried while halted");
    // The lease grant's epoch reservation is durable too.
    let mut rt = setup();
    rt.host.journal_mut().fail_next_fsync();
    let m = acquire(&rt, "c1", S1, false);
    rt.send("c1", &m);
    assert_error(&only(&mut rt, "c1"), "busy");
    assert_eq!(rt.host.lease_holder(S1), None);
    assert!(rt.host.journal_halted());
}

#[test]
fn process_end_and_observation_windows() {
    let mut rt = setup();
    let e = hold(&mut rt, "c1", S1);
    let m = submit(&rt, "c1", S1, e, 1, "prompt");
    rt.send("c1", &m);
    got(&mut rt, "c1");
    rt.process_exited(S1);
    let msgs = got(&mut rt, "c1");
    let ended = msgs.iter().find(|m| m["op"] == "lease_changed").unwrap();
    assert_eq!(ended["reason"], "process_ended");
    let r = msgs.iter().find(|m| m["op"] == "receipt").unwrap();
    assert_eq!(
        (r["state"].clone(), r["detail"].clone()),
        (json!("outcome_unknown"), json!(DETAIL_AGENT_EXITED))
    );
    let m = submit(&rt, "c1", S1, e + 1, 2, "prompt");
    rt.send("c1", &m);
    assert_error(&only(&mut rt, "c1"), "session_closed");

    // interrupt: nothing observed within 10 s; stop: completes on exit.
    let mut rt = setup();
    let e = hold(&mut rt, "c1", S2);
    let m = submit(&rt, "c1", S2, e, 1, "interrupt");
    rt.send("c1", &m);
    let m = submit(&rt, "c1", S2, e, 2, "stop");
    rt.send("c1", &m);
    got(&mut rt, "c1");
    rt.set_now(OBSERVE_MS - 1);
    assert!(receipts_of(&mut rt, "c1").is_empty());
    rt.set_now(OBSERVE_MS);
    let r = rt.host.receipt(&rid(1)).unwrap();
    assert_eq!(r.detail.as_deref(), Some(DETAIL_NO_INTERRUPT));
    let r = rt.host.receipt(&rid(2)).unwrap();
    assert_eq!(r.detail.as_deref(), Some(DETAIL_STILL_RUNNING));

    let mut rt = setup();
    let e = hold(&mut rt, "c1", S2);
    let m = submit(&rt, "c1", S2, e, 1, "stop");
    rt.send("c1", &m);
    rt.process_exited(S2);
    assert_eq!(
        rt.host.receipt(&rid(1)).unwrap().state,
        ReceiptState::Completed
    );
    // A stop that could not be delivered is rejected.
    let mut rt = setup();
    let e = hold(&mut rt, "c1", S2);
    rt.pty.fail_next_enqueue = true;
    let m = submit(&rt, "c1", S2, e, 1, "stop");
    rt.send("c1", &m);
    let r = rt.host.receipt(&rid(1)).unwrap();
    assert_eq!(
        (r.state, r.detail.as_deref()),
        (ReceiptState::Rejected, Some(DETAIL_STOP_FAILED))
    );
}

#[test]
fn closed_session_refuses_submissions_and_rejects_queued_work() {
    let mut rt = setup();
    let e = hold(&mut rt, "c1", S1);
    for n in [1, 2] {
        let m = submit(&rt, "c1", S1, e, n, "prompt");
        rt.send("c1", &m);
    }
    got(&mut rt, "c1");
    rt.close_session(S1, false);
    let msgs = got(&mut rt, "c1");
    let r = msgs.iter().find(|m| m["op"] == "receipt").unwrap();
    assert_eq!(r["request_id"], rid(2));
    assert_eq!(r["detail"], DETAIL_SESSION_CLOSED);
    let m = acquire(&rt, "c1", S1, false);
    rt.send("c1", &m);
    assert_error(&only(&mut rt, "c1"), "session_closed");
    // Receipts stay readable while the session is retained.
    let q = query(&rt, "c1", target_with(S1, 1), vec![rid(1), rid(2)]);
    rt.send("c1", &q);
    assert_eq!(only(&mut rt, "c1")["receipts"].as_array().unwrap().len(), 2);
    // ... for 7 days after it closed.
    rt.set_now(RECEIPT_RETENTION_MS);
    assert!(rt.host.receipt(&rid(1)).is_none());
}

#[test]
fn receipt_query_is_scoped_to_the_exact_target() {
    let mut rt = setup();
    let e1 = hold(&mut rt, "c1", S1);
    let e2 = hold(&mut rt, "c1", S2);
    let m = submit(&rt, "c1", S1, e1, 1, "prompt");
    rt.send("c1", &m);
    let m = submit(&rt, "c1", S2, e2, 2, "prompt");
    rt.send("c1", &m);
    got(&mut rt, "c1");
    let unknown = rid(99);
    let q = query(
        &rt,
        "c1",
        target_with(S1, 1),
        vec![rid(1), rid(2), unknown, rid(1)],
    );
    rt.send("c1", &q);
    let r = only(&mut rt, "c1");
    let ids: Vec<&str> = r["receipts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["request_id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec![rid(1).as_str()]);
    // Another client with view sees the target's receipts; no view, none.
    got(&mut rt, "v");
    let q = query(&rt, "v", target_with(S2, 1), vec![rid(1), rid(2)]);
    rt.send("v", &q);
    assert_eq!(only(&mut rt, "v")["receipts"][0]["request_id"], rid(2));
    let blind = "88888888-8888-4888-8888-888888888888";
    rt.connect_welcomed("b", blind, vec![Permission::Control], AUTHORIZATION_MS);
    got(&mut rt, "b");
    let q = query(&rt, "b", target_with(S1, 1), vec![rid(1)]);
    rt.send("b", &q);
    let err = only(&mut rt, "b");
    assert_error(&err, "unknown_session");
    // Errors never carry current values or details.
    assert_eq!(
        err.as_object().unwrap().keys().collect::<Vec<_>>(),
        vec!["code", "id", "op", "re", "v"]
    );
    let q = query(&rt, "c1", target_with(S1, 5), vec![rid(1)]);
    rt.send("c1", &q);
    assert_error(&only(&mut rt, "c1"), "stale_target");
    assert_eq!(rt.counter_receipts_visible(), (2, 2, 0));
    // Of a session out of the list only its senders hear.
    rt.remove_session(S2);
    for client in ["c1", "v"] {
        got(&mut rt, client);
        let q = query(&rt, client, target_with(S2, 1), vec![rid(2)]);
        rt.send(client, &q);
    }
    assert_eq!(only(&mut rt, "c1")["receipts"][0]["request_id"], rid(2));
    assert_error(&only(&mut rt, "v"), "unknown_session");
}

#[test]
fn receipt_and_in_flight_limits() {
    let mut rt = setup_with(HostConfig {
        max_receipts_per_session: 2,
        ..HostConfig::default()
    });
    let e = hold(&mut rt, "c1", S1);
    for n in [1, 2, 3] {
        let m = submit(&rt, "c1", S1, e, n, "prompt");
        rt.send("c1", &m);
    }
    let msgs = got(&mut rt, "c1");
    assert_error(msgs.last().unwrap(), "receipt_limit");
    // Recorded receipts are still answered at the limit.
    let m = submit(&rt, "c1", S1, e, 2, "prompt");
    rt.send("c1", &m);
    assert_eq!(only(&mut rt, "c1")["op"], "receipt");

    let mut rt = setup();
    let e = hold(&mut rt, "c1", S1);
    for n in 0..wire::MAX_IN_FLIGHT as u64 {
        let m = submit(&rt, "c1", S1, e, n, "prompt");
        rt.send("c1", &m);
    }
    got(&mut rt, "c1");
    let m = submit(&rt, "c1", S1, e, 1000, "prompt");
    rt.send("c1", &m);
    assert_error(&only(&mut rt, "c1"), "busy");
}

#[test]
fn chat_submit_results_use_chat_ops() {
    let mut rt = setup();
    let e = hold(&mut rt, "c1", S1);
    let chat = |rt: &FakeRuntime, agent: &str, n: u64, epoch: u64| {
        json!({"type": "agentChat", "data": {"v": 1, "op": "submit", "conversationId": "conv-1",
            "agentId": agent, "generation": P1, "requestId": rid(n), "text": "run the tests",
            "binding": binding(rt, "c1", S1, Some(epoch))}})
    };
    let m = chat(&rt, S1, 1, e);
    rt.send("c1", &m);
    let msgs = rt.take("c1");
    assert_eq!(msgs.len(), 1, "{msgs:#?}");
    assert_eq!(msgs[0]["type"], "agentChat");
    let a = &msgs[0]["data"];
    assert_eq!(
        (
            a["op"].clone(),
            a["requestId"].clone(),
            a["conversationId"].clone()
        ),
        (json!("accepted"), json!(rid(1)), json!("conv-1"))
    );
    rt.dispatch_report(
        &rid(1),
        DispatchReport::Completed {
            detail: None,
            turn_id: Some("turn-7".into()),
            user_message_id: None,
        },
    );
    let msgs = rt.take("c1");
    assert_eq!(
        msgs.len(),
        1,
        "no session receipt for a chat submit: {msgs:#?}"
    );
    let c = &msgs[0]["data"];
    assert_eq!(c["op"], "complete");
    assert_eq!(c["requestId"], rid(1));
    assert_eq!(c["turnId"], "turn-7");
    assert_eq!(c["outcome"], "done");
    // A session-v1 duplicate of it gets a session receipt (its own channel).
    let m = submit(&rt, "c1", S1, e, 1, "prompt");
    rt.send("c1", &m);
    assert_eq!(only(&mut rt, "c1")["state"], "completed");
    assert_eq!(rt.pty.dispatch_attempts, 1);
    // A chat duplicate maps the recorded final state.
    let m = chat(&rt, S1, 1, e);
    rt.send("c1", &m);
    assert_eq!(only(&mut rt, "c1")["op"], "complete");

    // Admission refusals and failures are chat errors with requestId and code.
    let m = chat(&rt, S1, 2, e + 5);
    rt.send("c1", &m);
    let err = only(&mut rt, "c1");
    assert_eq!(
        (err["op"].clone(), err["code"].clone()),
        (json!("error"), json!("stale_lease"))
    );
    assert_eq!(err["requestId"], rid(2));
    assert!(err["text"].is_string());
    rt.pty.fail_next_partial = true;
    let m = chat(&rt, S1, 3, e);
    rt.send("c1", &m);
    let msgs = got(&mut rt, "c1");
    assert_eq!(ops(&msgs), vec!["accepted", "error"]);
    assert_eq!(msgs[1]["code"], "outcome_unknown");
    assert_eq!(msgs[1]["text"], DETAIL_WRITE_INTERRUPTED);
    rt.pty.fail_next_enqueue = true;
    let m = chat(&rt, S1, 4, e);
    rt.send("c1", &m);
    let msgs = got(&mut rt, "c1");
    assert_eq!(msgs[1]["code"], "rejected");
    assert_eq!(msgs[1]["text"], DETAIL_NO_TERMINAL_WRITE);
    // agentId must equal the binding's session.
    let m = chat(&rt, S2, 5, e);
    rt.send("c1", &m);
    let err = only(&mut rt, "c1");
    assert_eq!(
        (err["op"].clone(), err["code"].clone()),
        (json!("error"), json!("stale_target"))
    );
}

#[test]
fn refused_terminal_requests_get_terminal_errors_and_undecodable_ones_session_errors() {
    let mut rt = setup();
    let stream = subscribe(&mut rt, "c1");
    let m = input(&rt, "c1", &stream, 1);
    rt.send("c1", &m);
    let msgs = rt.take("c1");
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0]["type"], "terminal");
    let d = &msgs[0]["data"];
    assert_eq!(d["op"], "error");
    assert_eq!(d["code"], "stale_lease");
    assert_eq!(d["terminal_id"], S1);
    assert_eq!(d["stream_id"], json!(stream));
    assert!(d["message"].is_string());
    // One that doesn't decode is a session error without re.
    let control = json!({"type": "terminal", "data": {"v": 1, "op": "control", "terminal_id": S1,
        "generation": P1, "stream_id": stream, "take": true}});
    rt.send("c1", &control);
    let msgs = rt.take("c1");
    assert_eq!(msgs[0]["type"], "session");
    assert_eq!(msgs[0]["data"]["code"], "unsupported_version");
    assert!(msgs[0]["data"].get("re").is_none());
}

#[test]
fn closed_and_exited_sessions_answer_session_closed() {
    for end in ["close", "exit"] {
        let mut rt = setup();
        let stream = subscribe(&mut rt, "c1");
        let e = hold(&mut rt, "c1", S1);
        if end == "close" {
            rt.close_session(S1, false);
        } else {
            rt.process_exited(S1);
        }
        got(&mut rt, "c1");
        let m = submit(&rt, "c1", S1, e, 1, "prompt");
        rt.send("c1", &m);
        assert_error(&only(&mut rt, "c1"), "session_closed");
        let m = input(&rt, "c1", &stream, e);
        rt.send("c1", &m);
        assert_error(&only(&mut rt, "c1"), "session_closed");
        assert_eq!(rt.pty.writes_remote + rt.pty.dispatch_attempts, 0, "{end}");
    }
}

#[test]
fn ending_a_session_finishes_executing_work() {
    type End = fn(&mut FakeRuntime);
    let ends: &[(&str, End, Option<&str>)] = &[
        (
            "remove",
            |rt| rt.remove_session(S1),
            Some(DETAIL_AGENT_EXITED),
        ),
        (
            "close, process gone",
            |rt| rt.close_session(S1, true),
            Some(DETAIL_AGENT_EXITED),
        ),
        (
            "close, process alive",
            |rt| rt.close_session(S1, false),
            None,
        ),
    ];
    for (name, end, expect) in ends {
        let mut rt = setup();
        let e = hold(&mut rt, "c1", S1);
        let m = submit(&rt, "c1", S1, e, 1, "prompt");
        rt.send("c1", &m);
        end(&mut rt);
        let r = rt.host.receipt(&rid(1)).unwrap();
        match expect {
            Some(d) => {
                assert_eq!(r.state, ReceiptState::OutcomeUnknown, "{name}");
                assert_eq!(r.detail.as_deref(), Some(*d), "{name}");
            }
            None => assert_eq!(r.state, ReceiptState::Executing, "{name}"),
        }
    }
}

#[test]
fn expiry_does_not_need_a_timer_tick() {
    let mut rt = setup();
    rt.ticks = false;
    let stream = subscribe(&mut rt, "c1");
    assert_eq!(hold(&mut rt, "c1", S1), 1);
    rt.hold_writes = true;
    rt.set_now(LEASE_MS - 1);
    let m = input(&rt, "c1", &stream, 1);
    rt.send("c1", &m);
    rt.set_now(LEASE_MS);
    // The queued chunk reaches the writer at the deadline: dropped.
    rt.flush_writes();
    assert_eq!((rt.pty.writes_remote, rt.pty.dropped_remote), (0, 1));
    for m in [renew(&rt, "c1", S1, 1), input(&rt, "c1", &stream, 1)] {
        rt.send("c1", &m);
        let msgs = got(&mut rt, "c1");
        assert_error(
            msgs.iter().find(|m| m["op"] == "error").unwrap(),
            "stale_lease",
        );
    }
    assert_eq!(rt.pty.writes_remote, 0);
}

#[test]
fn failure_details_are_kind_specific() {
    let cases = [
        (
            "stop",
            DispatchReport::FailedNoEffect,
            ReceiptState::Rejected,
            DETAIL_STOP_FAILED,
        ),
        (
            "stop",
            DispatchReport::FailedAfterPossibleEffect,
            ReceiptState::OutcomeUnknown,
            DETAIL_STILL_RUNNING,
        ),
        (
            "interrupt",
            DispatchReport::FailedAfterPossibleEffect,
            ReceiptState::OutcomeUnknown,
            DETAIL_NO_INTERRUPT,
        ),
        (
            "prompt",
            DispatchReport::FailedAfterPossibleEffect,
            ReceiptState::OutcomeUnknown,
            DETAIL_WRITE_INTERRUPTED,
        ),
        (
            "prompt",
            DispatchReport::FailedNoEffect,
            ReceiptState::Rejected,
            DETAIL_NO_TERMINAL_WRITE,
        ),
        // A `model` switch's keys fail as a prompt's paste does.
        (
            "model",
            DispatchReport::FailedAfterPossibleEffect,
            ReceiptState::OutcomeUnknown,
            DETAIL_WRITE_INTERRUPTED,
        ),
        (
            "model",
            DispatchReport::FailedNoEffect,
            ReceiptState::Rejected,
            DETAIL_NO_TERMINAL_WRITE,
        ),
    ];
    for (kind, report, state, detail) in cases {
        let mut rt = setup();
        let e = hold(&mut rt, "c1", S2);
        let m = submit(&rt, "c1", S2, e, 1, kind);
        rt.send("c1", &m);
        rt.dispatch_report(&rid(1), report.clone());
        let r = rt.host.receipt(&rid(1)).unwrap();
        assert_eq!(
            (r.state, r.detail.as_deref()),
            (state, Some(detail)),
            "{kind} {report:?}"
        );
    }
}

#[test]
fn a_fenced_or_disconnected_holder_loses_its_queued_bytes() {
    for how in ["disconnect", "reconnect"] {
        let mut rt = setup();
        let stream = subscribe(&mut rt, "c1");
        hold(&mut rt, "c1", S1);
        rt.hold_writes = true;
        let m = input(&rt, "c1", &stream, 1);
        rt.send("c1", &m);
        if how == "disconnect" {
            rt.disconnect("c1");
        } else {
            rt.event_reconnect("c1", C1B);
        }
        rt.flush_writes();
        assert_eq!(
            (rt.pty.writes_remote, rt.pty.dropped_remote),
            (0, 1),
            "{how}"
        );
        // The lease itself still expires normally.
        assert_eq!(rt.host.lease_holder(S1), Some(C1), "{how}");
        rt.set_now(LEASE_MS);
        assert_eq!(rt.host.lease_holder(S1), None, "{how}");
    }
}

#[test]
fn dispatches_count_only_what_reached_the_agent() {
    use super::fixtures::HostUnderTest;
    let mut rt = setup();
    let e = hold(&mut rt, "c1", S1);
    rt.pty.fail_next_enqueue = true;
    let m = submit(&rt, "c1", S1, e, 1, "prompt");
    rt.send("c1", &m);
    let m = submit(&rt, "c1", S1, e, 2, "prompt");
    rt.send("c1", &m);
    assert_eq!(rt.counter("dispatch_attempts").unwrap(), 2);
    assert_eq!(rt.counter("dispatches").unwrap(), 1);
}

#[test]
fn activity_and_process_replacement() {
    let mut rt = setup();
    rt.send("v", &session("list", json!({})));
    got(&mut rt, "v");
    rt.set_activity(S1, wire::Activity::Working, 1_760_500_000_123);
    let c = only(&mut rt, "v");
    assert_eq!(c["descriptor"]["activity"], "working");
    assert_eq!(c["descriptor"]["activity_since"], 1_760_500_000_123u64);

    let e = hold(&mut rt, "c1", S1);
    for n in [1, 2] {
        let m = submit(&rt, "c1", S1, e, n, "prompt");
        rt.send("c1", &m);
    }
    got(&mut rt, "c1");
    got(&mut rt, "v");
    let new_gen = "22222222-2222-4222-8222-000000000002";
    rt.replace_process(S1, new_gen);
    let a = rt.host.receipt(&rid(1)).unwrap();
    assert_eq!(
        (a.state, a.detail.as_deref()),
        (ReceiptState::OutcomeUnknown, Some(DETAIL_AGENT_EXITED))
    );
    assert_eq!(
        rt.host.receipt(&rid(2)).unwrap().state,
        ReceiptState::Rejected
    );
    let msgs = got(&mut rt, "v");
    let ended = msgs.iter().find(|m| m["op"] == "lease_changed").unwrap();
    assert_eq!(ended["reason"], "process_ended");
    assert_eq!(ended["process_gen"], P1);
    let change = msgs.iter().rfind(|m| m["op"] == "session_changed").unwrap();
    assert_eq!(change["descriptor"]["process_gen"], new_gen);
    assert_eq!(change["descriptor"]["state"], "running");
    assert_eq!(rt.host.lease_holder(S1), None);
    got(&mut rt, "c1");
    // Old-generation bindings are stale; receipts of it stay queryable.
    let m = acquire(&rt, "c1", S1, false);
    rt.send("c1", &m);
    assert_error(&only(&mut rt, "c1"), "stale_target");
    let q = query(&rt, "c1", target_with(S1, 1), vec![rid(1)]);
    rt.send("c1", &q);
    assert_eq!(only(&mut rt, "c1")["receipts"][0]["request_id"], rid(1));
    assert!(rt.host.replace_process(S1, new_gen).is_err(), "must be new");
}

#[test]
fn prompt_payloads_are_dropped_once_past_accepted() {
    let mut rt = setup();
    let e = hold(&mut rt, "c1", S1);
    let m = submit(&rt, "c1", S1, e, 1, "prompt");
    rt.send("c1", &m);
    let accepted = rt
        .host
        .journal()
        .records()
        .iter()
        .find_map(|r| match r {
            Record::Accepted {
                payload,
                payload_digest,
                ..
            } => Some((payload.clone(), payload_digest.clone())),
            _ => None,
        })
        .unwrap();
    assert_eq!(accepted.0, Value::Null, "payload dropped once executing");
    assert!(wire::is_digest(&accepted.1));
    let replayed = super::journal::replay(rt.host.journal().records().to_vec()).unwrap();
    let s = &replayed.receipts[&rid(1)];
    assert_eq!(s.payload, None);
    assert_eq!(s.payload_digest, accepted.1);
    // The digest still identifies duplicates.
    got(&mut rt, "c1");
    rt.send("c1", &m);
    assert_eq!(only(&mut rt, "c1")["state"], "executing");
}

#[test]
fn a_closed_session_stays_closed() {
    let mut rt = setup();
    let e = hold(&mut rt, "c1", S1);
    let m = submit(&rt, "c1", S1, e, 1, "prompt");
    rt.send("c1", &m);
    rt.close_session(S1, true);
    let new_gen = "22222222-2222-4222-8222-000000000002";
    assert!(rt.host.replace_process(S1, new_gen).is_err());
    assert_eq!(
        rt.host.descriptor_of(S1).unwrap().state,
        wire::SessionState::Closed
    );
    assert!(
        rt.host
            .set_activity(S1, wire::Activity::Working, 1)
            .is_err()
    );
    // Its receipts are evicted only after retention, and it never comes back.
    rt.set_now(RECEIPT_RETENTION_MS - 1);
    assert!(rt.host.receipt(&rid(1)).is_some());
    rt.set_now(RECEIPT_RETENTION_MS);
    assert!(rt.host.receipt(&rid(1)).is_none());
}

#[test]
fn removal_closes_streams_and_the_id_is_never_reused() {
    let mut rt = setup();
    subscribe(&mut rt, "c1");
    let e = hold(&mut rt, "c1", S1);
    let m = submit(&rt, "c1", S1, e, 1, "prompt");
    rt.send("c1", &m);
    rt.effects.clear();
    rt.remove_session(S1);
    assert!(rt.effects.iter().any(|x| matches!(x,
        Effect::StreamClosed { attachment, session_id, .. } if attachment == C1 && session_id == S1)));
    // After the tombstone, its receipts and lease floor still block the id.
    rt.set_now(TOMBSTONE_MS);
    assert!(rt.host.add_session(spec(S1, P1)).is_err());
    rt.set_now(RECEIPT_RETENTION_MS);
    assert!(rt.host.receipt(&rid(1)).is_none());
    assert!(rt.host.add_session(spec(S1, P1)).is_err(), "lease floor");
}

#[test]
fn a_restart_over_a_corrupt_journal_changes_nothing() {
    use super::journal::Journal;
    let mut rt = setup();
    hold(&mut rt, "c1", S1);
    rt.host
        .journal_mut()
        .append(Record::Evicted { request_id: rid(1) })
        .unwrap();
    rt.host
        .journal_mut()
        .append(Record::Transition {
            request_id: rid(9),
            state: ReceiptState::Executing,
            detail: None,
            updated_at: 0,
            result: None,
        })
        .unwrap();
    let before = rt.host.context().clone();
    assert!(rt.host.restart(GEN2, 8).is_err());
    assert_eq!(rt.host.context(), &before);
    assert_eq!(rt.host.lease_holder(S1), Some(C1));
}

impl<J: Journal + FailFsync> FakeRuntime<J> {
    fn event_reconnect(&mut self, client: &str, att_gen: &str) {
        self.attach(client, att_gen).unwrap();
    }

    fn restart(&mut self, att_gen: &str, epoch: u64) {
        use super::fixtures::{HostEvent, HostUnderTest};
        let now = self.now();
        let event = HostEvent::RestartRuntime {
            runtime_gen: att_gen.into(),
            runtime_epoch: epoch,
        };
        self.event(&event, now).unwrap();
    }

    fn local_input(&mut self, s: &str, bytes: &[u8]) {
        let fx = self.host.local_input(s, bytes.to_vec());
        self.apply(fx);
    }

    fn dispatch_report(&mut self, request_id: &str, report: DispatchReport) {
        let fx = self.host.dispatch_report(request_id, report);
        self.apply(fx);
    }

    fn process_exited(&mut self, s: &str) {
        let fx = self.host.process_exited(s, Some("0".into()));
        self.apply(fx);
    }

    fn close_session(&mut self, s: &str, process_gone: bool) {
        let fx = self.host.close_session(s, process_gone);
        self.apply(fx);
    }

    fn remove_session(&mut self, s: &str) {
        let fx = self.host.remove_session(s);
        self.apply(fx);
    }

    fn disconnect(&mut self, client: &str) {
        use super::fixtures::{HostEvent, HostUnderTest};
        let now = self.now();
        let event = HostEvent::Disconnect {
            client: client.into(),
        };
        self.event(&event, now).unwrap();
    }

    fn set_activity(&mut self, s: &str, activity: wire::Activity, since: u64) {
        let fx = self.host.set_activity(s, activity, since).unwrap();
        self.apply(fx);
    }

    fn replace_process(&mut self, s: &str, process_gen: &str) {
        let fx = self.host.replace_process(s, process_gen).unwrap();
        self.apply(fx);
    }

    fn change_trust_gen(&mut self, n: u64) {
        let fx = self.host.change_trust_gen(n).unwrap();
        self.apply(fx);
    }

    fn counter_receipts_visible(&self) -> (usize, usize, usize) {
        let h = &self.host;
        (
            h.receipts_visible(C1),
            h.receipts_visible(V),
            h.receipts_visible("88888888-8888-4888-8888-888888888888"),
        )
    }
}

trait AppendOk {
    fn append_ok(&mut self, r: Record);
}

impl<J: Journal> AppendOk for J {
    fn append_ok(&mut self, r: Record) {
        self.append(r).unwrap();
    }
}

// ── receipt result (r8 §D) ──

fn with_result() -> HostConfig {
    HostConfig {
        receipt_result: true,
        ..HostConfig::default()
    }
}

fn turn_done(detail: &str, turn: &str, user: Option<&str>) -> DispatchReport {
    DispatchReport::Completed {
        detail: Some(detail.into()),
        turn_id: Some(turn.into()),
        user_message_id: user.map(str::to_string),
    }
}

/// A completed prompt's receipt carries its turn's `result` (ids journaled
/// with the outcome; replies unavailable without a history) on the state
/// change, a duplicate submit, `receipt_query` and after a restart.
#[test]
fn a_completed_prompt_receipt_carries_its_turns_result() {
    let mut rt = setup_with(with_result());
    let e = hold(&mut rt, "c1", S1);
    let m = submit(&rt, "c1", S1, e, 1, "prompt");
    rt.send("c1", &m);
    let early = got(&mut rt, "c1");
    assert!(early.iter().all(|r| r.get("result").is_none()), "{early:?}");
    rt.dispatch_report(&rid(1), turn_done("done", "turn-7", Some("turn-7-u")));
    let want = json!({"turn_id": "turn-7", "user_message_id": "turn-7-u", "outcome": "done",
                      "reply_message_ids": [], "more": false, "replies": "unavailable"});
    let done = only(&mut rt, "c1");
    assert_eq!(done["state"], "completed");
    assert_eq!(done["result"], want);
    // Journaled: the ids with the transition, never the prompt text.
    let records = rt.host.journal().load().unwrap();
    let journaled = format!("{records:?}");
    assert!(journaled.contains("turn-7-u") && !journaled.contains("run the tests"));
    // A duplicate and a query return the same result.
    rt.send("c1", &m);
    assert_eq!(only(&mut rt, "c1")["result"], want);
    let q = query(&rt, "c1", target_with(S1, 1), vec![rid(1)]);
    rt.send("c1", &q);
    assert_eq!(only(&mut rt, "c1")["receipts"][0]["result"], want);
    // After an orderly restart the journal gives the same ids back.
    rt.restart(GEN2, 8);
    let r = rt.host.receipt(&rid(1)).unwrap();
    assert_eq!(serde_json::to_value(r.result).unwrap(), want);
}

#[test]
fn an_interrupted_turn_has_the_interrupted_outcome() {
    let mut rt = setup_with(with_result());
    let e = hold(&mut rt, "c1", S1);
    let m = submit(&rt, "c1", S1, e, 1, "prompt");
    rt.send("c1", &m);
    got(&mut rt, "c1");
    rt.dispatch_report(&rid(1), turn_done("interrupted", "t9", Some("u9")));
    let r = only(&mut rt, "c1");
    assert_eq!(r["detail"], "interrupted");
    assert_eq!(r["result"]["outcome"], "interrupted");
    assert_eq!(r["result"]["turn_id"], "t9");
}

/// No `result`: an `outcome_unknown` prompt, a turn without a known user
/// message or with ids that can't be named, other kinds, and a host
/// without `receipt.result`.
#[test]
fn receipts_without_a_result() {
    let cases: Vec<(HostConfig, &str, DispatchReport)> = vec![
        (
            with_result(),
            "prompt",
            DispatchReport::FailedAfterPossibleEffect,
        ),
        (with_result(), "prompt", turn_done("done", "t1", None)),
        (
            with_result(),
            "prompt",
            turn_done("done", "t 1", Some("u1")),
        ),
        (
            with_result(),
            "prompt",
            turn_done("done", "t1", Some(&"u".repeat(129))),
        ),
        (
            with_result(),
            "prompt",
            turn_done("no turn", "t1", Some("u1")),
        ),
        (
            with_result(),
            "interrupt",
            turn_done("done", "t1", Some("u1")),
        ),
        (
            HostConfig {
                receipt_result: false,
                ..HostConfig::default()
            },
            "prompt",
            turn_done("done", "t1", Some("u1")),
        ),
    ];
    for (n, (config, kind, report)) in cases.into_iter().enumerate() {
        let mut rt = setup_with(config);
        let e = hold(&mut rt, "c1", S1);
        if kind == "interrupt" {
            // An interrupt dispatches only with a turn to stop.
            let p = submit(&rt, "c1", S1, e, 1, "prompt");
            rt.send("c1", &p);
        }
        let m = submit(&rt, "c1", S1, e, 2, kind);
        rt.send("c1", &m);
        got(&mut rt, "c1");
        rt.dispatch_report(&rid(2), report);
        let r = rt.host.receipt(&rid(2)).unwrap();
        assert!(journal_final(r.state), "case {n}: {r:?}");
        assert_eq!(r.result, None, "case {n}");
        rt.send("c1", &m);
        let msgs = got(&mut rt, "c1");
        assert!(
            !msgs.is_empty() && msgs.iter().all(|r| r.get("result").is_none()),
            "case {n}"
        );
    }
}

fn journal_final(state: ReceiptState) -> bool {
    super::journal::is_final(state)
}

/// A crash with the result on disk: a new host over the reopened
/// `FileJournal` returns the same ids.
#[test]
fn a_reloaded_file_journal_keeps_the_result() {
    let dir = tempfile::tempdir().unwrap();
    let journal = FileJournal::open(&dir.path().join("state")).unwrap();
    let mut rt = FakeRuntime::from_json_with(setup_json(), with_result(), journal);
    let e = hold(&mut rt, "c1", S1);
    let m = submit(&rt, "c1", S1, e, 1, "prompt");
    rt.send("c1", &m);
    rt.dispatch_report(&rid(1), turn_done("done", "turn-7", Some("turn-7-u")));
    let before = rt.host.receipt(&rid(1)).unwrap();
    assert!(before.result.is_some());
    drop(rt);
    let journal = FileJournal::open(&dir.path().join("state")).unwrap();
    let host = SessionHost::new(ctx(1), with_result(), journal, random_ids()).unwrap();
    assert_eq!(host.receipt(&rid(1)).unwrap(), before);
}

/// The replies: the first 32 in timeline order, `more` when more are
/// retained, the coverage as given; no history, unavailable.
#[test]
fn fill_result_bounds_the_reply_ids() {
    let mut rt = setup_with(with_result());
    let e = hold(&mut rt, "c1", S1);
    let m = submit(&rt, "c1", S1, e, 1, "prompt");
    rt.send("c1", &m);
    rt.dispatch_report(&rid(1), turn_done("done", "turn-7", Some("turn-7-u")));
    let base = rt.host.receipt(&rid(1)).unwrap();
    let ids = |n: usize| -> Vec<String> { (1..=n).map(|i| format!("turn-7-a-{i:04}")).collect() };
    for (n, more) in [(0, false), (1, false), (32, false), (33, true), (40, true)] {
        let mut r = base.clone();
        fill_result(
            &mut r,
            Some(TurnReplies {
                ids: ids(n),
                coverage: wire::Coverage::Complete,
            }),
        );
        let res = r.result.as_ref().unwrap();
        assert_eq!(res.reply_message_ids, ids(n.min(32)), "{n}");
        assert_eq!(res.more, more, "{n}");
        assert_eq!(res.replies, wire::Coverage::Complete);
    }
    let mut r = base.clone();
    fill_result(&mut r, None);
    let res = r.result.unwrap();
    assert!(res.reply_message_ids.is_empty() && !res.more);
    assert_eq!(res.replies, wire::Coverage::Unavailable);
}

/// §D bounds on the wire: a receipt with the largest `result` stays within
/// 6 KiB, at most 32 reply ids and 64 receipts are accepted, and `result`
/// belongs to a completed prompt only.
#[test]
fn receipt_result_wire_bounds() {
    let id128 = |i: usize| format!("{i:0>128}");
    let result = json!({"turn_id": id128(0), "user_message_id": id128(1),
        "outcome": "interrupted",
        "reply_message_ids": (0..32).map(id128).collect::<Vec<_>>(),
        "more": true, "replies": "partial"});
    let receipt = json!({"request_id": rid(1), "target": target_with(S1, 1), "kind": "prompt",
        "state": "completed", "detail": "interrupted", "updated_at": 9_007_199_254_740_991u64,
        "result": result});
    let msg = |op: &str, body: Value| {
        let mut data = json!({"v": 1, "op": op, "id": id()});
        data.as_object_mut()
            .unwrap()
            .extend(body.as_object().unwrap().clone());
        serde_json::to_vec(&json!({"type": "session", "data": data})).unwrap()
    };
    let one = msg("receipt", receipt.clone());
    assert!(wire::decode(&one).is_ok());
    assert!(
        one.len() <= wire::MAX_RESULT_RECEIPT_BYTES,
        "{} bytes",
        one.len()
    );
    let bad = |edit: &dyn Fn(&mut Value)| {
        let mut r = receipt.clone();
        edit(&mut r);
        wire::decode(&msg("receipt", r)).is_err()
    };
    assert!(bad(&|r| r["result"]["reply_message_ids"]
        .as_array_mut()
        .unwrap()
        .push(json!("x"))));
    assert!(bad(
        &|r| r["result"]["reply_message_ids"][0] = json!(id128(0) + "0")
    ));
    assert!(bad(&|r| r["result"]["outcome"] = json!("done")));
    assert!(bad(&|r| r["kind"] = json!("interrupt")));
    assert!(bad(&|r| r["state"] = json!("outcome_unknown")));
    assert!(bad(&|r| r["result"]["replies"] = json!("some")));
    assert!(bad(&|r| r["result"]["extra"] = json!(1)));
    let many = |n: usize| msg("receipts", json!({"receipts": vec![receipt.clone(); n]}));
    let full = many(64);
    assert!(wire::decode(&full).is_ok());
    assert!(full.len() < wire::MAX_MESSAGE_BYTES);
    assert!(wire::decode(&many(65)).is_err());
}

// ── A prompt's `deliver` (session-v1 §J; what waits: `waiting_tests`) ──

/// A prompt submit of `c1` on S1 marked `deliver`, with the lease
/// `epoch` (else an acquiring Send).
fn marked(
    rt: &FakeRuntime<impl Journal + FailFsync>,
    epoch: Option<u64>,
    n: u64,
    deliver: Option<&str>,
) -> Value {
    let mut fields = json!({"binding": binding(rt, "c1", S1, epoch), "request_id": rid(n),
                            "kind": "prompt", "payload": {"text": "also run the linter"}});
    if epoch.is_none() {
        fields["acquire"] = json!(true);
    }
    if let Some(d) = deliver {
        fields["deliver"] = json!(d);
    }
    session("submit", fields)
}

/// The shared vectors (`fixtures/session/submit-v1.json`) against this
/// host: each that decodes gets the verdict the file names, from a fresh
/// host whose S1 runs with chat and whose lease nobody holds (the case's
/// binding pointed at S1 and `c1`'s attachment). A `!` command goes through its
/// door with what the r9 host finds of it, for a service with all five
/// permissions and for an own device. No statement here fits its signature.
#[test]
fn submit_vectors_meet_the_host_as_they_say() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/designs/protocol/fixtures/session/submit-v1.json"
    );
    let file: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let mut seen = 0;
    for case in file["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let mut rt = setup();
        let mut data = file["base"].clone();
        for (k, v) in case["set"].as_object().unwrap() {
            data[k] = v.clone();
        }
        for k in case["unset"].as_array().unwrap() {
            data.as_object_mut().unwrap().remove(k.as_str().unwrap());
        }
        data["binding"]["target"] = target_with(S1, 1);
        data["binding"]["attachment_gen"] = json!(rt.attachment("c1"));
        rt.send("c1", &json!({"type": "session", "data": data}));
        let reply = got(&mut rt, "c1")
            .into_iter()
            .find(|m| m["re"] == data["id"])
            .unwrap_or_else(|| panic!("{name}: no reply"));
        if case["decodes"] == false {
            assert_error(&reply, "unsupported_version");
            continue;
        }
        seen += 1;
        let Some(verdict) = case["host"].as_str() else {
            assert_eq!(reply["detail"], "shell commands (!) are not available here");
            let m = json!({"type": "session", "data": data});
            for by in ["own_device", "service"] {
                shell_vector(&mut rt, &m, by, &case["chat_command"][by], name);
            }
            continue;
        };
        match verdict {
            "accepted" => {
                assert_eq!(reply["op"], "receipt", "{name}: {reply}");
                assert_eq!(reply["state"], "accepted", "{name}");
            }
            code => {
                assert_error(&reply, code);
                assert!(
                    rt.host.receipt(&rid(1)).is_none(),
                    "{name}: nothing recorded"
                );
            }
        }
    }
    assert_eq!(seen, 40);
}

fn shell_vector(rt: &mut FakeRuntime, m: &Value, by: &str, detail: &Value, name: &str) {
    use atem_client::channel::Principal;
    use atem_client::principal::Op;
    let mut authority = scoped(&Op::ALL, false);
    if by == "own_device" {
        authority.principal = Principal::Native {
            device_id: "mgr-1".into(),
        };
        authority.scope = None;
    }
    let mut log = TestLog::genesis("account-a", &secret("vectors mac"));
    log.add_native("mgr-1", &["control", "view"]);
    let command = ChatCommand::of(&wire::decode(m.to_string().as_bytes()).unwrap()).expect(name);
    let judged = command.judge(&authority, Some(&log.log), "host-a", &"0".repeat(32));
    assert!(judged.statement.is_none(), "{name}");
    let door = Door {
        refused: judged.refused,
        busy: None,
    };
    rt.send_command("c1", m, door);
    let mut replies = got(rt, "c1").into_iter();
    let reply = replies.find(|r| r["re"] == m["data"]["id"]).expect(name);
    let recorded = rt.host.receipt(&rid(1)).is_some();
    if let Some(detail) = detail.as_str() {
        assert_error(&reply, "invalid_request");
        assert_eq!(reply["detail"], detail, "{name} {by}");
    } else if m["data"]["payload"].get("command").is_some() {
        assert_error(&reply, "forbidden");
        assert_eq!(reply["detail"], "the signature doesn't fit", "{name}");
    } else {
        assert_eq!(reply["state"], "accepted", "{name}: {reply}");
        assert!(recorded, "{name}");
        return;
    }
    assert!(!recorded, "{name} {by}");
    assert_eq!(rt.host.lease_holder(S1), None, "{name} {by}");
}

/// A chat message starts at once beside the executing prompt (never queued
/// behind it, as a plain prompt is) and completes with what the runtime
/// reports: `delivered while busy`, no `result`. Its digest and immutable
/// request don't hold the mark: a duplicate without it is the same request.
#[test]
fn a_message_goes_into_the_running_turn() {
    let mut rt = setup();
    let epoch = hold(&mut rt, "c1", S1);
    let m = submit(&rt, "c1", S1, epoch, 1, "prompt");
    rt.send("c1", &m);
    assert_eq!(
        rt.host.receipt(&rid(1)).unwrap().state,
        ReceiptState::Executing
    );
    let m = submit(&rt, "c1", S1, epoch, 2, "prompt");
    rt.send("c1", &m);
    assert_eq!(
        rt.host.receipt(&rid(2)).unwrap().state,
        ReceiptState::Accepted,
        "a plain prompt waits for the executing one"
    );
    rt.effects.clear();
    let m = marked(&rt, Some(epoch), 3, Some("queue"));
    rt.send("c1", &m);
    assert!(rt.host.is_message(&rid(3)));
    assert!(!rt.host.is_message(&rid(1)));
    assert!(rt.effects.iter().any(|e| matches!(e,
        Effect::Dispatch { request_id, kind: ReceiptKind::Prompt, .. } if *request_id == rid(3))));
    assert_eq!(
        rt.host.receipt(&rid(3)).unwrap().state,
        ReceiptState::Executing
    );
    rt.dispatch_report(
        &rid(3),
        DispatchReport::Completed {
            detail: Some(DETAIL_DELIVERED_WHILE_BUSY.into()),
            turn_id: None,
            user_message_id: None,
        },
    );
    let r = rt.host.receipt(&rid(3)).unwrap();
    assert_eq!(
        (r.state, r.detail.as_deref(), r.result.is_none()),
        (
            ReceiptState::Completed,
            Some(DETAIL_DELIVERED_WHILE_BUSY),
            true
        )
    );
    assert_eq!(
        rt.host.receipt(&rid(2)).unwrap().state,
        ReceiptState::Accepted
    );
    // The same request again, without the mark: its receipt, nothing run.
    rt.effects.clear();
    let m = marked(&rt, Some(epoch), 3, None);
    rt.send("c1", &m);
    assert!(
        !rt.effects
            .iter()
            .any(|e| matches!(e, Effect::Dispatch { .. }))
    );
    let reply = got(&mut rt, "c1").pop().unwrap();
    assert_eq!(
        (reply["op"].clone(), reply["state"].clone()),
        (json!("receipt"), json!("completed"))
    );
}

/// chat-v1 takes no `deliver` (`chat.queue` is session-v1's): a chat
/// `submit` carrying one is refused `invalid_request`, nothing recorded.
#[test]
fn a_chat_submit_with_deliver_is_refused() {
    let mut rt = setup();
    let e = hold(&mut rt, "c1", S1);
    for deliver in [json!("force_send"), json!("queue")] {
        let m = json!({"type": "agentChat", "data": {"v": 1, "op": "submit",
            "conversationId": "conv-1", "agentId": S1, "generation": P1,
            "requestId": rid(1), "text": "run the tests", "deliver": deliver,
            "binding": binding(&rt, "c1", S1, Some(e))}});
        rt.send("c1", &m);
        let msgs = got(&mut rt, "c1");
        assert_eq!(msgs.len(), 1, "{msgs:#?}");
        assert_eq!(
            (&msgs[0]["op"], &msgs[0]["code"]),
            (&json!("error"), &json!("invalid_request")),
            "{msgs:#?}"
        );
        assert!(rt.host.receipt(&rid(1)).is_none());
    }
}

// ── Commands of the agent's own (designs/agent-chat-api.md §3.7) ──

/// A prompt submit of `c1` on S1 with `text`, with the lease `epoch` (else
/// an acquiring Send).
fn text_submit(rt: &FakeRuntime, epoch: Option<u64>, n: u64, text: &str) -> Value {
    let mut m = marked(rt, epoch, n, None);
    m["data"]["payload"]["text"] = json!(text);
    m
}

fn sent_as_a_command() -> DispatchReport {
    DispatchReport::Completed {
        detail: Some(DETAIL_SENT_AS_COMMAND.into()),
        turn_id: None,
        user_message_id: None,
    }
}

/// A command starts at once, beside the executing prompt and before those
/// queued behind it, whatever `deliver` says; its receipt has a detail and
/// no `result`.
#[test]
fn a_command_starts_beside_the_executing_prompt() {
    let mut rt = setup();
    let epoch = hold(&mut rt, "c1", S1);
    for n in [1, 2] {
        let m = submit(&rt, "c1", S1, epoch, n, "prompt");
        rt.send("c1", &m);
    }
    for (n, deliver) in [(3, None), (4, Some("queue"))] {
        let mut m = text_submit(&rt, Some(epoch), n, "  /context");
        if let Some(deliver) = deliver {
            m["data"]["deliver"] = json!(deliver);
        }
        rt.send("c1", &m);
        let state = |rt: &FakeRuntime, n| rt.host.receipt(&rid(n)).unwrap().state;
        assert_eq!(state(&rt, n), ReceiptState::Executing);
        rt.dispatch_report(&rid(n), sent_as_a_command());
        let r = rt.host.receipt(&rid(n)).unwrap();
        assert_eq!(r.state, ReceiptState::Completed);
        assert_eq!(r.detail.as_deref(), Some("sent as a command"));
        assert!(r.result.is_none());
        assert_eq!(state(&rt, 2), ReceiptState::Accepted);
    }
}

/// Agreed point 2: the chat form's `complete` has `outcome: "done"` and no
/// `turnId`.
#[test]
fn a_commands_complete_has_an_outcome_and_no_turn() {
    let mut rt = setup();
    let e = hold(&mut rt, "c1", S1);
    let m = json!({"type": "agentChat", "data": {"v": 1, "op": "submit",
        "conversationId": "conv-1", "agentId": S1, "generation": P1,
        "requestId": rid(1), "text": "/context",
        "binding": binding(&rt, "c1", S1, Some(e))}});
    rt.send("c1", &m);
    got(&mut rt, "c1");
    rt.dispatch_report(&rid(1), sent_as_a_command());
    let msgs = got(&mut rt, "c1");
    let complete = msgs.iter().find(|m| m["op"] == "complete");
    let complete = complete.unwrap_or_else(|| panic!("{msgs:#?}"));
    assert_eq!(complete["outcome"], "done");
    assert_eq!(complete["requestId"], json!(rid(1)));
    assert_eq!(complete.get("turnId"), None);
}

/// A command is refused where a message waits, but for unsent typing and an
/// agent that starts (its dispatch says why then); nothing is recorded and no
/// lease moves, so the same request goes in afterwards (agreed point 5).
#[test]
fn a_command_is_refused_where_a_message_waits() {
    let mut rt = setup();
    let send = |rt: &mut FakeRuntime| {
        let m = text_submit(rt, None, 1, "/context");
        rt.send("c1", &m);
    };
    for (reason, detail) in [
        (WaitReason::Task, DETAIL_TASK_RUNNING),
        (WaitReason::Approval, DETAIL_APPROVAL_WAITING),
        (WaitReason::Question, DETAIL_QUESTION_ON_SCREEN),
        (WaitReason::ReadyQuestion, DETAIL_QUESTION_ON_SCREEN),
        (WaitReason::Menu, DETAIL_MENU_OPEN),
    ] {
        rt.host.set_wait_reason(S1, Some(reason));
        send(&mut rt);
        let reply = only(&mut rt, "c1");
        assert_error(&reply, "busy");
        assert_eq!(reply["detail"], detail);
        assert!(rt.host.receipt(&rid(1)).is_none());
        assert_eq!(rt.host.lease_holder(S1), None, "no lease moved");
    }
    rt.host.set_wait_reason(S1, None);
    send(&mut rt);
    let r = rt.host.receipt(&rid(1)).expect("the same request goes in");
    assert_eq!(r.state, ReceiptState::Executing);
}

/// Agreed points 5 and 5b: while a menu is open every `model` switch and every
/// prompt without `deliver` is `busy` with these words, nothing recorded; an
/// `interrupt`, which closes it, goes in. The menu closed, the same requests
/// go in.
#[test]
fn an_open_menu_refuses_what_never_waits() {
    let mut rt = setup();
    let epoch = hold(&mut rt, "c1", S1);
    rt.host.set_wait_reason(S1, Some(WaitReason::Menu));
    let sends = [
        submit(&rt, "c1", S1, epoch, 1, "prompt"),
        text_submit(&rt, Some(epoch), 2, "/context"),
        submit(&rt, "c1", S1, epoch, 3, "model"),
    ];
    let mut n = 0;
    for m in &sends {
        n += 1;
        rt.send("c1", m);
        let reply = only(&mut rt, "c1");
        assert_error(&reply, "busy");
        assert_eq!(
            reply["detail"],
            "a menu is open in the agent; close it, then send"
        );
        assert!(rt.host.receipt(&rid(n)).is_none(), "{m}");
    }
    let m = submit(&rt, "c1", S1, epoch, 9, "interrupt");
    rt.send("c1", &m);
    assert!(rt.host.receipt(&rid(9)).is_some());
    rt.host.set_wait_reason(S1, None);
    for (n, m) in (1..).zip(&sends) {
        rt.send("c1", m);
        assert!(rt.host.receipt(&rid(n)).is_some(), "{m}");
    }
}

/// A question of a running turn refuses commands only: a prompt without
/// `deliver` and a `model` switch are taken as while the agent works, the
/// second prompt behind the first (§6). A question shown while the agent reads
/// ready refuses them (§J).
#[test]
fn a_question_refuses_a_plain_prompt_only_while_the_agent_is_ready() {
    for refused in [true, false] {
        let mut rt = setup();
        let epoch = hold(&mut rt, "c1", S1);
        let reason = match refused {
            true => WaitReason::ReadyQuestion,
            false => WaitReason::Question,
        };
        rt.host.set_wait_reason(S1, Some(reason));
        for (n, kind) in [(1, "prompt"), (2, "prompt"), (3, "model")] {
            let m = submit(&rt, "c1", S1, epoch, n, kind);
            rt.send("c1", &m);
            let replies = got(&mut rt, "c1");
            if refused {
                assert_error(&replies[0], "busy");
                assert_eq!(replies[0]["detail"], DETAIL_QUESTION_ON_SCREEN);
            } else {
                assert_eq!(replies[0]["op"], "receipt", "{kind}: {replies:#?}");
            }
        }
        let state = |n| rt.host.receipt(&rid(n)).map(|r| r.state);
        let taken = [Some(ReceiptState::Executing), Some(ReceiptState::Accepted)];
        assert_eq!(
            [state(1), state(2)],
            if refused { [None; 2] } else { taken }
        );
        assert_eq!(state(3).is_some(), !refused);
    }
}

/// What an integration or a browser grant with `ops` may.
fn scoped(ops: &[atem_client::principal::Op], browser: bool) -> Authority {
    use atem_client::keys::{Alg, PublicKey};
    use atem_client::principal::{self, ClientKind, ScopeView};
    Authority {
        principal: match browser {
            true => atem_client::channel::Principal::Browser {
                grant_id: "aaaaaaaa-2222-4222-8222-000000000001".into(),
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
        key: PublicKey::new(Alg::X25519, &[7; 32]).expect("a key"),
        permissions: [principal::Permission::Control].into(),
        scope: Some(ScopeView {
            ops: ops.iter().copied().collect(),
            hosts: None,
            sessions: None,
            groups: None,
        }),
        expires_at: None,
        issuer: None,
    }
}

/// Agreed point 6: by rights, not by name. A service or a browser grant needs
/// all of `prompt`, `interrupt`, `stop`, `launch` and `approval`; with any of
/// them missing it is `forbidden`, nothing recorded and no lease moved. A
/// native device with `control` always may.
#[test]
fn only_who_runs_the_session_sends_a_command() {
    use atem_client::principal::Op;
    let five = [
        Op::Prompt,
        Op::Interrupt,
        Op::Stop,
        Op::Launch,
        Op::Approval,
    ];
    let without = |missing: Op| Op::ALL.into_iter().filter(|op| *op != missing).collect();
    let cases = (five.map(|op| (without(op), false)).into_iter())
        .chain([(five.to_vec(), true), (Op::ALL.to_vec(), true)]);
    for ((ops, may), browser) in cases.flat_map(|case| [(case.clone(), false), (case, true)]) {
        let mut rt = setup();
        let att = rt.attachment("c1");
        rt.host.scope_attachment(&att, scoped(&ops, browser));
        let m = text_submit(&rt, None, 1, "\u{feff}\n /config");
        rt.send("c1", &m);
        assert_eq!(rt.host.receipt(&rid(1)).is_some(), may, "{ops:?}");
        assert_eq!(rt.host.lease_holder(S1).is_some(), may, "{ops:?}");
        if !may {
            assert_error(&only(&mut rt, "c1"), "forbidden");
            // Its prompts go in as before (who may prompt is r9's to say).
            let m = text_submit(&rt, None, 1, "run the tests");
            rt.send("c1", &m);
            assert!(rt.host.receipt(&rid(1)).is_some(), "{ops:?}");
        }
    }
    let mut rt = setup();
    let m = text_submit(&rt, None, 1, "/config");
    rt.send("c1", &m);
    assert!(rt.host.receipt(&rid(1)).is_some(), "a native device");
    // One that may only look.
    let mut rt = setup();
    let mut m = text_submit(&rt, None, 1, "/config");
    m["data"]["binding"] = binding(&rt, "v", S1, None);
    rt.send("v", &m);
    assert_error(&only(&mut rt, "v"), "forbidden");
}

// ── `!` commands (session-v1 R9.19), which have one door ──

/// A `!` command that came another way than through `receive_command` is
/// refused in both its forms, signed or not, nothing recorded and no lease
/// moved.
#[test]
fn a_shell_command_has_one_door() {
    let mut rt = setup();
    let signed = json!({"statement": "AA==", "signature": "AA=="});
    let mut sends = Vec::new();
    for text in ["!ls", " \u{feff}!ls"] {
        sends.push(text_submit(&rt, None, 1, text));
        sends.push(chat_text(&rt, None, 1, text));
    }
    for text in ["!ls", "run the tests"] {
        let mut m = text_submit(&rt, None, 1, text);
        m["data"]["payload"]["command"] = signed.clone();
        sends.push(m);
    }
    for m in sends {
        rt.send("c1", &m);
        let reply = only(&mut rt, "c1");
        assert_error(&reply, "invalid_request");
        let detail = [&reply["detail"], &reply["text"]];
        assert!(detail.contains(&&json!("shell commands (!) are not available here")));
    }
    assert!(rt.host.receipt(&rid(1)).is_none());
    assert_eq!(rt.host.lease_holder(S1), None);
}

/// A chat-v1 submit of `text` on S1, acquiring without an `epoch`.
fn chat_text(rt: &FakeRuntime, epoch: Option<u64>, n: u64, text: &str) -> Value {
    let mut m = json!({"type": "agentChat", "data": {"v": 1, "op": "submit",
        "conversationId": "conv-1", "agentId": S1, "generation": P1,
        "requestId": rid(n), "text": text, "binding": binding(rt, "c1", S1, epoch)}});
    if epoch.is_none() {
        m["data"]["acquire"] = json!(true);
    }
    m
}

/// Through its door it goes in as any prompt, with the lease it acquires,
/// starts at once and is typed as it is: its receipt has a detail and no
/// `result`, and comes again when it is sent again. chat-v1 says `accepted`:
/// its `complete` comes when the command is over.
#[test]
fn a_shell_command_goes_in_through_its_door() {
    for chat in [false, true] {
        let mut rt = setup();
        let text = "!echo  \"a\"";
        let m = match chat {
            true => chat_text(&rt, None, 1, text),
            false => text_submit(&rt, None, 1, text),
        };
        rt.send_command("c1", &m, Door::default());
        assert!(rt.host.is_shell(&rid(1)));
        assert!(rt.host.lease_holder(S1).is_some());
        let typed = rt.effects.iter().find_map(|e| match e {
            Effect::Dispatch {
                request_id,
                payload,
                ..
            } if *request_id == rid(1) => Some(payload["text"].clone()),
            _ => None,
        });
        assert_eq!(typed, Some(json!(text)));
        got(&mut rt, "c1");
        rt.dispatch_report(&rid(1), sent_as_a_command());
        let r = rt.host.receipt(&rid(1)).unwrap();
        assert_eq!(
            (r.state, r.detail.as_deref(), r.result.is_none()),
            (ReceiptState::Completed, Some("sent as a command"), true)
        );
        let msgs = got(&mut rt, "c1");
        if chat {
            assert!(msgs.iter().all(|m| m["op"] != "complete"), "{msgs:#?}");
        }
        rt.effects.clear();
        // Sent again, whatever its door says then.
        let refused = Some((ErrorCode::RequestIdReused, None));
        let door = Door {
            refused,
            ..Door::default()
        };
        rt.send_command("c1", &m, door);
        let msgs = got(&mut rt, "c1");
        let again = if chat { "accepted" } else { "receipt" };
        assert!(msgs.iter().any(|m| m["op"] == again), "{msgs:#?}");
        let typed = |e: &Effect| matches!(e, Effect::Dispatch { .. });
        assert!(!rt.effects.iter().any(typed), "{:?}", rt.effects);
    }
}

/// What its door refuses comes before the lease, the lease before what the
/// agent does; none records anything or moves a lease. With a `takeover` it
/// goes in, as any prompt.
#[test]
fn a_shell_commands_refusals_come_in_their_order() {
    let mut rt = setup();
    hold(&mut rt, "c2", S1);
    let controller = only(&mut rt, "c1")["controller"].clone();
    let holder = rt.host.lease_holder(S1).map(str::to_owned);
    let off = Some((ErrorCode::Forbidden, Some("commands are off on this host")));
    let busy = Some(DETAIL_AGENT_BUSY);
    let m = text_submit(&rt, None, 1, "!ls");
    let cases = [
        (
            off,
            busy,
            "forbidden",
            json!("commands are off on this host"),
        ),
        (None, busy, "lease_held", Value::Null),
    ];
    for (refused, busy, code, detail) in cases {
        rt.send_command("c1", &m, Door { refused, busy });
        let reply = only(&mut rt, "c1");
        assert_error(&reply, code);
        assert_eq!(reply["detail"], detail);
        assert_eq!(rt.host.lease_holder(S1).map(str::to_owned), holder);
    }
    let mut over = m.clone();
    over["data"]["takeover"] = json!(true);
    over["data"]["expected_controller"] = controller;
    let door = Door {
        refused: None,
        busy,
    };
    rt.send_command("c1", &over, door);
    let reply = only(&mut rt, "c1");
    assert_error(&reply, "busy");
    assert_eq!(reply["detail"], DETAIL_AGENT_BUSY);
    assert_eq!(rt.host.lease_holder(S1).map(str::to_owned), holder);
    assert!(rt.host.receipt(&rid(1)).is_none());
    rt.send_command("c1", &over, Door::default());
    assert!(rt.host.receipt(&rid(1)).is_some());
    let c1 = rt.attachment("c1");
    assert_eq!(rt.host.lease_holder(S1), Some(c1.as_str()));
}

/// One that was accepted and not typed when Atem stopped is `rejected` after
/// the restart, a clean one or a crash, and says why.
#[test]
fn a_restart_types_no_shell_command() {
    for clean in [true, false] {
        restarts_without_a_shell_command(clean);
    }
}

fn restarts_without_a_shell_command(clean: bool) {
    let mut j = MemJournal::default();
    j.append_ok(control_record());
    let mut record = accepted_record(1, 1);
    if let Record::Accepted { payload, .. } = &mut record {
        *payload = json!({"text": "!ls"});
    }
    j.append_ok(record);
    let mut host = start_host(j, 1, clean);
    host.restore_session(spec(S1, P1)).unwrap();
    let mut fx = host.recover();
    fx.extend(welcome_principal(&mut host, "c1", C1));
    assert!(!fx.iter().any(|e| matches!(e, Effect::Dispatch { .. })));
    let r = host.receipt(&rid(1)).unwrap();
    assert_eq!(
        (r.state, r.detail.as_deref()),
        (ReceiptState::Rejected, Some(DETAIL_COMMAND_NOT_TYPED))
    );
}

/// Messages that wait go first: the last of its refusals.
#[test]
fn a_shell_command_passes_no_message_that_waits() {
    let mut rt = setup();
    rt.host.set_wait_reason(S1, Some(WaitReason::Task));
    let m = marked(&rt, None, 1, Some("queue"));
    rt.send("c1", &m);
    got(&mut rt, "c1");
    let epoch = rt.host.lease_epoch(S1);
    let m = text_submit(&rt, epoch, 2, "!ls");
    for (busy, detail) in [
        (Some(DETAIL_TASK_RUNNING), DETAIL_TASK_RUNNING),
        (None, "other messages wait"),
    ] {
        let door = Door {
            refused: None,
            busy,
        };
        rt.send_command("c1", &m, door);
        let reply = only(&mut rt, "c1");
        assert_error(&reply, "busy");
        assert_eq!(reply["detail"], detail);
    }
}

/// A command takes no files and is one line.
#[test]
fn a_command_with_files_or_two_lines_is_refused() {
    let mut rt = setup();
    let mut m = text_submit(&rt, None, 1, "/context");
    m["data"]["payload"]["files"] = json!([fid(1)]);
    rt.send("c1", &m);
    assert_error(&only(&mut rt, "c1"), "invalid_request");
    let m = text_submit(&rt, None, 1, "/context\ngo");
    rt.send("c1", &m);
    let reply = only(&mut rt, "c1");
    assert_error(&reply, "invalid_request");
    assert_eq!(reply["detail"], "a command is one line");
    assert!(rt.host.receipt(&rid(1)).is_none());
    assert_eq!(rt.host.lease_holder(S1), None);
}

// ── A prompt's files (session-v1 §6 "Files") ──

fn fid(n: u64) -> String {
    format!("77777777-7777-4777-8777-{n:012}")
}

fn file_message(rt: &FakeRuntime, client: &str, s: &str, op: &str, fields: Value) -> Value {
    let mut m = session(op, fields);
    m["data"]["binding"] = binding(rt, client, s, None);
    m
}

fn file_open(rt: &FakeRuntime, client: &str, s: &str, n: u64) -> Value {
    let file = json!({"file_id": fid(n), "name": "a.txt", "size": 3, "digest": "0".repeat(64),
                      "media_type": "text/plain"});
    file_message(rt, client, s, "file_open", json!({ "file": file }))
}

fn file_drop(rt: &FakeRuntime, client: &str, s: &str, n: u64) -> Value {
    file_message(rt, client, s, "file_drop", json!({ "file_id": fid(n) }))
}

/// The file requests the runtime was asked for: session, principal, request.
fn file_effects(rt: &FakeRuntime) -> Vec<(String, String, FileRequest)> {
    let of = |e: &Effect| match e {
        Effect::File {
            session_id,
            principal,
            request,
            ..
        } => Some((session_id.clone(), principal.clone(), request.clone())),
        _ => None,
    };
    rt.effects.iter().filter_map(of).collect()
}

/// The principal `client`'s requests come from.
fn principal_of(rt: &mut FakeRuntime, client: &str) -> String {
    let m = file_drop(rt, client, S1, 99);
    rt.send(client, &m);
    got(rt, client);
    file_effects(rt).pop().expect("asked").1
}

/// A prompt on S1 with `files`, as a session submit or in its chat form.
fn prompt_with(
    rt: &FakeRuntime,
    client: &str,
    epoch: u64,
    n: u64,
    files: Value,
    chat: bool,
) -> Value {
    let b = binding(rt, client, S1, Some(epoch));
    if chat {
        return json!({"type": "agentChat", "data": {"v": 1, "op": "submit",
            "conversationId": "conv-1", "agentId": S1, "generation": P1, "requestId": rid(n),
            "text": "", "files": files, "binding": b}});
    }
    session(
        "submit",
        json!({"binding": b, "request_id": rid(n), "kind": "prompt",
               "payload": {"text": "", "files": files}}),
    )
}

#[test]
fn whoever_may_prompt_a_session_may_send_it_files() {
    let mut rt = setup();
    // No lease needed: another device holds it.
    hold(&mut rt, "c2", S1);
    got(&mut rt, "c1");
    got(&mut rt, "v");
    let m = file_open(&rt, "c1", S1, 1);
    rt.send("c1", &m);
    let put = json!({"file_id": fid(1), "offset": 0, "data": "YWJj"});
    let put = file_message(&rt, "c1", S1, "file_put", put);
    rt.send("c1", &put);
    let m = file_drop(&rt, "c1", S1, 1);
    rt.send("c1", &m);
    assert_eq!(
        got(&mut rt, "c1"),
        Vec::<Value>::new(),
        "the runtime answers"
    );
    let asked = file_effects(&rt);
    assert_eq!(asked.len(), 3);
    assert!(matches!(&asked[0].2, FileRequest::Open(f) if f.file_id == fid(1)));
    assert!(
        matches!(&asked[1].2, FileRequest::Put { offset: 0, data, .. } if data == "YWJj"),
        "{asked:?}"
    );
    assert!(asked.iter().all(|(s, p, _)| s == S1 && *p == asked[0].1));

    // Its answers go to who asked, about the message they sent.
    let att = rt.attachment("c1");
    let state = atem_client::session::files::FileState {
        file_id: fid(1),
        received: 3,
        ready: true,
    };
    let re = put["data"]["id"].as_str().unwrap().to_string();
    let fx = rt
        .host
        .file_answer(&att, re.clone(), Ok(wire::Op::FileState(state)));
    rt.apply(fx);
    let m = only(&mut rt, "c1");
    assert_eq!((&m["op"], &m["re"]), (&json!("file_state"), &json!(re)));
    assert_eq!((&m["received"], &m["ready"]), (&json!(3), &json!(true)));
    let full = Err((wire::ErrorCode::NoSpace, "full"));
    let fx = rt.host.file_answer(&att, re.clone(), full);
    rt.apply(fx);
    let m = only(&mut rt, "c1");
    assert_error(&m, "no_space");
    assert_eq!((&m["re"], &m["detail"]), (&json!(re), &json!("full")));

    // A viewer can't; nor on a target that isn't this one.
    let before = file_effects(&rt).len();
    let m = file_open(&rt, "v", S1, 2);
    rt.send("v", &m);
    assert_error(&only(&mut rt, "v"), "forbidden");
    let mut m = file_open(&rt, "c1", S1, 2);
    m["data"]["binding"]["target"]["process_gen"] = json!(P2);
    rt.send("c1", &m);
    assert_error(&only(&mut rt, "c1"), "stale_target");
    // An id of any other form names no file.
    let mut m = file_drop(&rt, "c1", S1, 1);
    m["data"]["file_id"] = json!("x");
    rt.send("c1", &m);
    assert_error(&only(&mut rt, "c1"), "invalid_request");
    assert_eq!(file_effects(&rt).len(), before);
}

/// A message's file is every own device's to read that sees the chat: with
/// `view` alone, whoever holds the lease, also once the session ended.
#[test]
fn whoever_sees_a_chat_may_read_its_files() {
    let mut rt = setup();
    hold(&mut rt, "c2", S1);
    got(&mut rt, "v");
    let get = |rt: &FakeRuntime, file_id: &str| {
        let fields = json!({"file_id": file_id, "offset": 98_304});
        file_message(rt, "v", S1, "file_get", fields)
    };
    let m = get(&rt, &fid(1));
    rt.send("v", &m);
    let asked = file_effects(&rt).pop().unwrap();
    let file_id = fid(1);
    let offset = 98_304;
    assert_eq!(
        (asked.0.as_str(), asked.2),
        (S1, FileRequest::Get { file_id, offset })
    );

    let att = rt.attachment("v");
    let re = m["data"]["id"].as_str().unwrap().to_string();
    let piece = wire::Op::FileData {
        file_id: fid(1),
        offset,
        data: "YWJj".into(),
    };
    let fx = rt.host.file_answer(&att, re.clone(), Ok(piece));
    rt.apply(fx);
    let m = only(&mut rt, "v");
    assert_eq!((&m["op"], &m["re"]), (&json!("file_data"), &json!(re)));
    assert_eq!((&m["offset"], &m["data"]), (&json!(offset), &json!("YWJj")));

    let m = get(&rt, "x");
    rt.send("v", &m);
    assert_error(&only(&mut rt, "v"), "invalid_request");
    rt.process_exited(S1);
    got(&mut rt, "v");
    let before = file_effects(&rt).len();
    let m = get(&rt, &fid(1));
    rt.send("v", &m);
    assert_eq!(file_effects(&rt).len(), before + 1);
}

/// An accepted prompt's files are a message's from then on, also while it
/// waits its turn.
#[test]
fn a_waiting_prompts_files_are_named_already() {
    let mut rt = setup();
    let me = principal_of(&mut rt, "c1");
    let e = hold(&mut rt, "c1", S1);
    let m = submit(&rt, "c1", S1, e, 1, "prompt");
    rt.send("c1", &m);
    rt.host.file_ready(S1, &fid(1), &me);
    let m = prompt_with(&rt, "c1", e, 2, json!([fid(1)]), false);
    let named = |rt: &FakeRuntime| {
        let of = |e: &&Effect| matches!(e, Effect::FilesNamed { .. });
        rt.effects.iter().filter(of).cloned().collect::<Vec<_>>()
    };
    for _ in 0..2 {
        rt.send("c1", &m);
        assert_eq!(
            rt.host.receipt(&rid(2)).unwrap().state,
            ReceiptState::Accepted
        );
        assert_eq!(
            named(&rt),
            [Effect::FilesNamed {
                session_id: S1.into(),
                file_ids: vec![fid(1)]
            }]
        );
    }
}

#[test]
fn a_prompt_names_only_its_senders_ready_files() {
    for chat in [false, true] {
        let mut rt = setup();
        let me = principal_of(&mut rt, "c1");
        let e = hold(&mut rt, "c1", S1);
        rt.host.file_ready(S1, &fid(1), &me);
        rt.host.file_ready(S1, &fid(2), "member:someone-else");
        rt.host.file_ready(S2, &fid(3), &me);
        rt.host.file_ready(S1, &fid(4), &me);
        rt.host.file_gone(S1, &fid(4));
        let all = json!([fid(1), fid(2), fid(3), fid(4)]);
        let m = prompt_with(&rt, "c1", e, 1, all, chat);
        rt.send("c1", &m);
        let refused = only(&mut rt, "c1");
        assert_error(&refused, "files_not_ready");
        assert_eq!(refused["file_ids"], json!([fid(2), fid(3), fid(4)]));
        assert!(rt.host.receipt(&rid(1)).is_none(), "nothing recorded");
        // The same request goes once they are here.
        rt.host.file_ready(S1, &fid(2), &me);
        let m = prompt_with(&rt, "c1", e, 1, json!([fid(2), fid(1)]), chat);
        rt.send("c1", &m);
        let accepted = &got(&mut rt, "c1")[0];
        if chat {
            assert_eq!(accepted["op"], "accepted", "{accepted}");
        } else {
            assert_eq!(accepted["state"], "accepted", "{accepted}");
        }
        let payload = rt.effects.iter().find_map(|e| match e {
            Effect::Dispatch { payload, .. } => Some(payload.clone()),
            _ => None,
        });
        assert_eq!(
            payload.unwrap(),
            json!({"text": "", "files": [fid(2), fid(1)]})
        );
        // That request with other files is another one.
        let m = prompt_with(&rt, "c1", e, 1, json!([fid(1)]), chat);
        rt.send("c1", &m);
        let refused = got(&mut rt, "c1");
        assert_error(refused.last().unwrap(), "request_id_reused");
    }
}

#[test]
fn refused_files_move_no_lease_and_break_no_rule() {
    let mut rt = setup();
    let me = principal_of(&mut rt, "c1");
    let send = |rt: &FakeRuntime, payload: Value, kind: &str| {
        session(
            "submit",
            json!({"binding": binding(rt, "c1", S1, None), "request_id": rid(1),
                   "acquire": true, "kind": kind, "payload": payload}),
        )
    };
    let m = send(
        &rt,
        json!({"text": "see this", "files": [fid(1)]}),
        "prompt",
    );
    rt.send("c1", &m);
    assert_error(&only(&mut rt, "c1"), "files_not_ready");
    assert_eq!(rt.host.lease_holder(S1), None, "no lease moved");
    rt.host.file_ready(S1, &fid(1), &me);
    let eleven: Vec<String> = (0..11).map(fid).collect();
    for files in [
        json!([]),
        json!([fid(1), fid(1)]),
        json!(["../etc/passwd"]),
        json!(eleven),
    ] {
        let m = send(&rt, json!({"text": "see this", "files": files}), "prompt");
        rt.send("c1", &m);
        assert_error(&only(&mut rt, "c1"), "invalid_request");
    }
    // Without files, a prompt still needs a text.
    let m = send(&rt, json!({"text": " "}), "prompt");
    rt.send("c1", &m);
    assert_error(&only(&mut rt, "c1"), "invalid_request");
    // An acquiring Send with its files takes the lease and goes.
    let m = send(&rt, json!({"text": "", "files": [fid(1)]}), "prompt");
    rt.send("c1", &m);
    let ops = ops(&got(&mut rt, "c1"));
    assert!(ops.contains(&"receipt".to_string()), "{ops:?}");
    assert!(rt.host.lease_holder(S1).is_some());
}

#[test]
fn an_ended_session_takes_no_new_file_but_lets_one_be_dropped() {
    let mut rt = setup();
    rt.process_exited(S1);
    got(&mut rt, "c1");
    let m = file_open(&rt, "c1", S1, 1);
    rt.send("c1", &m);
    assert_error(&only(&mut rt, "c1"), "session_closed");
    let m = file_drop(&rt, "c1", S1, 1);
    rt.send("c1", &m);
    assert_eq!(got(&mut rt, "c1"), Vec::<Value>::new());
    assert_eq!(file_effects(&rt).len(), 1);
}
