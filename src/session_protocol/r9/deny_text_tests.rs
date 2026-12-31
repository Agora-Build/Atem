//! A deny's text and own words in an answer need `prompt` (session-v1 §G "Own
//! words need `prompt`"), in process on the r9 engine with the real device
//! list and session host.
use super::tests::{PGEN, Rig, SID, phone};
use crate::session_protocol::host::ApprovalInfo;
use crate::session_protocol::membership::r9log;
use atem_client::connect::Identity;
use serde_json::{Value, json};

const DENY: &str = "deny text needs the prompt permission";
const OWN_WORDS: &str = "own words need the prompt permission";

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
        ..Default::default()
    };
    open_info(rig, info)
}

/// A question with the options Tea and Coffee.
fn open_question(rig: &mut Rig) -> String {
    let option = |label| json!({"label": label, "description": ""});
    let question = json!({"header": "Drink", "question": "Tea or coffee?",
        "multi_select": false, "options": [option("Tea"), option("Coffee")]});
    let info = ApprovalInfo {
        tool: "AskUserQuestion".into(),
        summary: "Tea or coffee?".into(),
        questions: Some(vec![serde_json::from_value(question).unwrap()]),
        ..Default::default()
    };
    open_info(rig, info)
}

fn open_info(rig: &mut Rig, info: ApprovalInfo) -> String {
    let (opened, fx) =
        rig.rt
            .host
            .open_approval_at(SID, PGEN, info, rig.now.mono, rig.now.host.wall_ms);
    rig.rt.apply(fx);
    rig.route();
    opened.unwrap()
}

fn answer(rig: &mut Rig, handle: &str, approval: &str, message: Option<&str>) {
    let mut payload = json!({"approval_id": approval, "decision": "deny"});
    if let Some(m) = message {
        payload["message"] = json!(m);
    }
    submit(rig, handle, payload);
}

/// `question` answered with the option Coffee, or with `text`.
fn choose(question: &str, text: Option<&str>) -> Value {
    let answer = match text {
        None => json!({"options": [1]}),
        Some(text) => json!({"options": [], "text": text}),
    };
    json!({"approval_id": question, "decision": "answer", "answers": [answer]})
}

fn submit(rig: &mut Rig, handle: &str, payload: Value) {
    let b = rig.binding(handle, SID);
    rig.send(
        handle,
        &json!({"type": "session", "data": {"v": 1, "op": "submit",
            "id": uuid::Uuid::new_v4().to_string(), "binding": b, "kind": "approval",
            "request_id": uuid::Uuid::new_v4().to_string(), "payload": payload}}),
    );
}

fn answer_chat(rig: &mut Rig, handle: &str, approval: &str, message: &str) {
    submit_chat(
        rig,
        handle,
        json!({"approval_id": approval, "decision": "deny", "message": message}),
    );
}

fn submit_chat(rig: &mut Rig, handle: &str, approval: Value) {
    let b = rig.binding(handle, SID);
    rig.send(
        handle,
        &json!({"type": "agentChat", "data": {"v": 1, "op": "submit",
            "conversationId": "c1", "agentId": "a1", "binding": b,
            "requestId": uuid::Uuid::new_v4().to_string(),
            "approval": approval}}),
    );
}

fn refused_text(rig: &mut Rig, handle: &str, why: &str) {
    let events = rig.events(handle);
    assert_eq!(
        Rig::last_error(&events),
        Some(("invalid_request".into(), Some(why.into()))),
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
    refused_text(&mut rig, "s", DENY);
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

/// Options are for whoever may answer; own words only with `prompt`, in both
/// forms, and the question stays open when they are refused.
#[test]
fn own_words_to_a_question_need_prompt() {
    let mut rig = rig_with(&["approval", "view"]);
    rig.link_up();
    rig.connect("s", svc());
    let q = open_question(&mut rig);
    submit(&mut rig, "s", choose(&q, Some("Water")));
    refused_text(&mut rig, "s", OWN_WORDS);
    submit_chat(&mut rig, "s", choose(&q, Some("Water")));
    let refused = Rig::last_error(&rig.events("s")).map(|e| e.0);
    assert_eq!(refused.as_deref(), Some("invalid_request"));
    assert_eq!(rig.rt.host.pending_approvals(SID), vec![q.clone()]);
    submit(&mut rig, "s", choose(&q, None));
    assert_eq!(rig.rt.pty.approval_decisions.len(), 1);

    let mut rig = rig_with(&["approval", "prompt", "view"]);
    rig.link_up();
    rig.connect("s", svc());
    let q = open_question(&mut rig);
    submit(&mut rig, "s", choose(&q, Some("Water")));
    assert_eq!(rig.rt.pty.approval_decisions.len(), 1);
}

/// An answer the question can't take is refused, and the question stays.
#[test]
fn a_question_takes_no_yes_and_no_wrong_choice() {
    let mut rig = Rig::new();
    rig.link_up();
    rig.connect("phone", phone());
    let q = open_question(&mut rig);
    let with = |answers: Value| json!({"approval_id": q, "decision": "answer", "answers": answers});
    for bad in [
        json!({"approval_id": q, "decision": "allow_once"}),
        json!({"approval_id": q, "decision": "allow_always", "rule_id": "r-1"}),
        with(json!([{"options": [2]}])),
        with(json!([{"options": [0, 1]}])),
        with(json!([{"options": []}])),
        with(json!([{"options": [0]}, {"options": [0]}])),
    ] {
        submit(&mut rig, "phone", bad.clone());
        let refused = Rig::last_error(&rig.events("phone"));
        assert!(refused.is_some(), "{bad}");
    }
    assert_eq!(rig.rt.host.pending_approvals(SID), vec![q.clone()]);
    assert!(rig.rt.pty.approval_decisions.is_empty());
    // An answer to a prompt that isn't a question.
    let bash = open(&mut rig);
    submit(&mut rig, "phone", choose(&bash, None));
    assert!(Rig::last_error(&rig.events("phone")).is_some());
    submit(&mut rig, "phone", choose(&q, None));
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
