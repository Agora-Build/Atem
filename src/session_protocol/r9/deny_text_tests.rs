//! A deny's text needs `prompt` (owner decision 2026-11-08, #129;
//! session-v1 §G "`message` needs `prompt`"), in process on the r9 engine
//! with the real device list and session host.
use super::tests::{PGEN, Rig, SID, phone};
use crate::session_protocol::host::ApprovalInfo;
use crate::session_protocol::membership::r9log;
use atem_client::connect::Identity;
use serde_json::json;

const WHY: &str = "deny text needs the prompt permission";

fn svc() -> Identity {
    Identity::service("svc-d", r9log::auth("svc-d"))
}

fn rig_with(ops: &[&str]) -> Rig {
    let wall = r9log::host_now().wall_ms;
    Rig::with(|log| {
        log.add_service(
            "svc-d",
            &[super::tests::HOST],
            Some(&[SID]),
            ops,
            wall + 3_600_000,
        );
    })
}

fn open(rig: &mut Rig) -> String {
    let info = ApprovalInfo {
        tool: "Bash".into(),
        summary: "ls".into(),
        always_rules: Vec::new(),
    };
    let (opened, fx) =
        rig.rt
            .host
            .open_approval_at(SID, PGEN, info, rig.now.mono, rig.now.host.wall_ms);
    rig.rt.apply(fx);
    rig.route();
    opened.unwrap()
}

fn answer(rig: &mut Rig, handle: &str, approval: &str, message: Option<&str>) {
    let b = rig.binding(handle, SID);
    let mut payload = json!({"approval_id": approval, "decision": "deny"});
    if let Some(m) = message {
        payload["message"] = json!(m);
    }
    rig.send(
        handle,
        &json!({"type": "session", "data": {"v": 1, "op": "submit",
            "id": uuid::Uuid::new_v4().to_string(), "binding": b, "kind": "approval",
            "request_id": uuid::Uuid::new_v4().to_string(), "payload": payload}}),
    );
}

fn answer_chat(rig: &mut Rig, handle: &str, approval: &str, message: &str) {
    let b = rig.binding(handle, SID);
    rig.send(
        handle,
        &json!({"type": "agentChat", "data": {"v": 1, "op": "submit",
            "conversationId": "c1", "agentId": "a1", "binding": b,
            "requestId": uuid::Uuid::new_v4().to_string(),
            "approval": {"approval_id": approval, "decision": "deny", "message": message}}}),
    );
}

fn refused_text(rig: &mut Rig, handle: &str) {
    let events = rig.events(handle);
    assert_eq!(
        Rig::last_error(&events),
        Some(("invalid_request".into(), Some(WHY.into()))),
        "{events:?}"
    );
}

#[test]
fn a_service_with_approval_but_no_prompt_may_not_attach_text() {
    let mut rig = rig_with(&["approval", "view"]);
    rig.link_up();
    rig.connect("s", svc());
    let ap = open(&mut rig);
    answer(&mut rig, "s", &ap, Some("do it differently"));
    refused_text(&mut rig, "s");
    assert_eq!(rig.rt.host.pending_approvals(SID), vec![ap.clone()]);
    assert!(rig.rt.pty.approval_decisions.is_empty());
    // The same deny without text is admitted.
    answer(&mut rig, "s", &ap, None);
    assert_eq!(rig.rt.pty.approval_decisions.len(), 1);
}

#[test]
fn a_service_with_prompt_may_attach_text() {
    let mut rig = rig_with(&["approval", "prompt", "view"]);
    rig.link_up();
    rig.connect("s", svc());
    let ap = open(&mut rig);
    answer(&mut rig, "s", &ap, Some("do it differently"));
    assert_eq!(rig.rt.pty.approval_decisions.len(), 1);
}

#[test]
fn a_native_member_may_attach_text() {
    let mut rig = Rig::new();
    rig.link_up();
    rig.connect("phone", phone());
    let ap = open(&mut rig);
    answer(&mut rig, "phone", &ap, Some("do it differently"));
    assert_eq!(rig.rt.pty.approval_decisions.len(), 1);
}

#[test]
fn the_chat_form_is_refused_the_same_way() {
    let mut rig = rig_with(&["approval", "view"]);
    rig.link_up();
    rig.connect("s", svc());
    let ap = open(&mut rig);
    answer_chat(&mut rig, "s", &ap, "no");
    let events = rig.events("s");
    assert_eq!(
        Rig::last_error(&events).map(|e| e.0),
        Some("invalid_request".into()),
        "{events:?}"
    );
    assert_eq!(rig.rt.host.pending_approvals(SID), vec![ap]);
}

#[test]
fn without_approval_it_is_still_forbidden() {
    let mut rig = rig_with(&["prompt", "view"]);
    rig.link_up();
    rig.connect("s", svc());
    let ap = open(&mut rig);
    answer(&mut rig, "s", &ap, Some("no"));
    let events = rig.events("s");
    assert_eq!(
        Rig::last_error(&events).map(|e| e.0),
        Some("forbidden".into()),
        "{events:?}"
    );
    answer_chat(&mut rig, "s", &ap, "no");
    let events = rig.events("s");
    assert_eq!(
        Rig::last_error(&events).map(|e| e.0),
        Some("forbidden".into()),
        "{events:?}"
    );
}
