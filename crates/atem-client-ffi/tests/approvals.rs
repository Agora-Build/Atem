//! `session/approvals-v1` through the production exports: every card read, the
//! reason of every one refused, and every answer against its question (the
//! core's runner is `crates/atem-client/tests/session_approvals.rs`). What an
//! app sends is checked end to end in `e2e_bindings.rs`.
use atem_client_ffi::approvals::{
    ApprovalOption, ApprovalQuestion, QuestionAnswer, QuestionAnswerProblem, approval_request_read,
    question_answer_problem,
};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!(
        "../../../designs/protocol/fixtures/session/approvals-v1.json"
    ))
    .unwrap()
}

fn cases(section: &str, count: usize) -> Vec<Value> {
    let cases = vectors()[section].as_array().unwrap().clone();
    assert_eq!(cases.len(), count, "{section}");
    cases
}

fn text(v: &Value) -> String {
    v.as_str().unwrap().to_owned()
}

fn question(v: &Value) -> ApprovalQuestion {
    let option = |o: &Value| ApprovalOption {
        label: text(&o["label"]),
        description: text(&o["description"]),
    };
    ApprovalQuestion {
        header: text(&v["header"]),
        question: text(&v["question"]),
        multi_select: v["multi_select"].as_bool().unwrap(),
        options: v["options"]
            .as_array()
            .unwrap()
            .iter()
            .map(option)
            .collect(),
    }
}

#[test]
fn shared_cards_through_the_production_binding() {
    let read = cases("read", 12);
    for case in &read {
        let data = &case["message"]["data"];
        let card = approval_request_read(case["message"].to_string())
            .unwrap_or_else(|e| panic!("{}: {e}", case["name"]));
        assert_eq!(card.approval_id, data["approval_id"]);
        assert_eq!(card.session_id, data["session_id"]);
        assert_eq!(card.process_gen, data["process_gen"]);
        assert_eq!(
            (card.tool, card.summary),
            (text(&data["tool"]), text(&data["summary"]))
        );
        assert_eq!(card.created_at, data["created_at"]);
        assert_eq!(
            card.always_rules.len(),
            data["always_rules"].as_array().unwrap().len()
        );
        let questions = data["questions"].as_array();
        let questions = questions.map(|qs| qs.iter().map(question).collect::<Vec<_>>());
        assert_eq!(card.questions, questions, "{}", case["name"]);
        assert_eq!(card.plan, data["plan"].as_str().map(str::to_owned));
    }
    for case in cases("refused", 33) {
        let refusal = approval_request_read(case["message"].to_string()).unwrap_err();
        assert_eq!(refusal.code(), "malformed", "{}", case["name"]);
        if let Some(why) = case["why"].as_str() {
            assert_eq!(refusal.to_string(), format!("malformed: {why}"));
        }
    }
    let data = read[0]["message"]["data"].to_string();
    let refusal = approval_request_read(data).unwrap_err();
    assert_eq!(refusal.to_string(), "malformed: not a session message");
    let other = r#"{"type":"session","data":{"v":1,"op":"list","id":"77777777-7777-4777-8777-000000000001"}}"#;
    let refusal = approval_request_read(other.into()).unwrap_err();
    assert_eq!(refusal.to_string(), "malformed: not an approval_request");
    let refusal = approval_request_read("not json".into()).unwrap_err();
    assert_eq!(refusal.code(), "not_strict_json");
}

#[test]
fn shared_answers_through_the_production_binding() {
    for case in cases("problems", 25) {
        let options = case["answer"]["options"].as_array().unwrap();
        let answer = QuestionAnswer {
            options: options.iter().map(|n| n.as_u64().unwrap() as u32).collect(),
            text: case["answer"]["text"].as_str().map(str::to_owned),
        };
        let want = case["problem"].as_str().map(|name| match name {
            "unknown_option" => QuestionAnswerProblem::UnknownOption,
            "nothing" => QuestionAnswerProblem::Nothing,
            "text_empty" => QuestionAnswerProblem::TextEmpty,
            "text_too_long" => QuestionAnswerProblem::TextTooLong,
            "text_character" => QuestionAnswerProblem::TextCharacter,
            "too_many" => QuestionAnswerProblem::TooMany,
            other => panic!("{other}"),
        });
        let problem = question_answer_problem(question(&case["question"]), answer);
        assert_eq!(problem, want, "{}", case["name"]);
    }
}
