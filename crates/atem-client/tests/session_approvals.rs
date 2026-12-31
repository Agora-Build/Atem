//! `designs/protocol/fixtures/session/approvals-v1.json`: an approval's card
//! with Claude Code's questions or its plan, and the answer to it (session-v1
//! §6a): cards that read and cards the strict decoder refuses; one answer
//! against one question; payloads by themselves; and payloads against whole
//! cards.
//!
//! `write_approval_vectors` (ignored) writes the file from
//! `approval_vectors`, whose expected results are written here by hand. The
//! other tests read the file. The Swift, Kotlin and WASM suites and the FFI's
//! own test read the cards and check the answers through their exports;
//! `scripts/check-r9-vectors.py` checks it with rules of its own.
mod support;

use atem_client::session::questions::{Question, QuestionAnswer};
use atem_client::session::wire::{self, ApprovalAnswer, ApprovalRequest, Envelope, Op};
use serde_json::{Value, json};
use support::{fixtures_dir, load};

const FILE: &str = "session/approvals-v1";

const NOTE: &str = "An approval's card with Claude Code's questions or its plan, and its answer (session-v1 §6a). read: approval_request messages that read; what they say is what a reader returns. refused: messages no reader takes, each with why, the reason a reader gives; null for a missing field or a value of another type, whose reason isn't the same in every reader. A card has questions, a plan or neither, never null. questions: 1 to 4, each with header (0 to 64 bytes), question (1 to 2048, line feeds allowed), multi_select and 1 to 8 options, an option with label (1 to 256) and description (0 to 1024, line feeds allowed). plan: 1 to 32768 bytes, line feeds and tabs allowed. No other control character, and always_rules is empty with either. problems: one answer against one question; problem is the first that applies, in the order unknown_option, nothing, text_empty, text_too_long, text_character, too_many, null when the answer can be sent. options: numbers from 0, rising. text: 1 to 2048 bytes, line feeds and tabs allowed. Without multi_select exactly one option or a text. payloads: the payload of a kind approval submit by itself; decodes whether the strict decoder takes it (the host refuses another unsupported_version). answers: a payload that decodes against the card named, one of read; refused is the detail of the host's invalid_request and of the app's own refusal, null when it is taken. A rule that wasn't offered is no matter of this check: the host answers stale_target.";

const AID: &str = "88888888-8888-4888-8888-000000000001";

fn option(label: &str, description: &str) -> Value {
    json!({"label": label, "description": description})
}

/// The page's example.
fn merge_question() -> Value {
    json!({
        "header": "Pull requests",
        "question": "Should I merge both pull requests?",
        "multi_select": false,
        "options": [
            option("Merge and deploy dev", "Squash-merge both and remove the branches."),
            option("Not yet", "Leave both open."),
        ],
    })
}

fn add_ins_question() -> Value {
    json!({
        "header": "Add-ins",
        "question": "What goes in it?\nChoose any.",
        "multi_select": true,
        "options": [option("Milk", ""), option("Sugar", "Brown"), option("Lemon", "")],
    })
}

const PLAN: &str =
    "## Move the auth code\n\n1. Extract the module\n\t- keep its tests\n2. Delete the old one";

fn card(set: Value) -> Value {
    with(
        json!({
            "v": 1, "op": "approval_request", "id": "77777777-7777-4777-8777-000000000001",
            "approval_id": AID, "session_id": "ses-aaaaaaaaaaaa",
            "process_gen": "22222222-2222-4222-8222-222222222222",
            "tool": "AskUserQuestion", "summary": "Should I merge both pull requests?",
            "created_at": 1_760_500_000_000_u64, "always_rules": [],
        }),
        set,
    )
}

/// `object` with the members of `set`.
fn with(mut object: Value, set: Value) -> Value {
    for (k, v) in set.as_object().unwrap() {
        object[k] = v.clone();
    }
    object
}

/// `object` without its member `field`.
fn without(mut object: Value, field: &str) -> Value {
    object.as_object_mut().unwrap().remove(field).unwrap();
    object
}

fn message(data: Value) -> Value {
    json!({"type": "session", "data": data})
}

/// A card with the one question `set` makes of the example's.
fn one(set: Value) -> Value {
    card(json!({"questions": [with(merge_question(), set)]}))
}

/// A card with a plan.
fn planned(plan: &str) -> Value {
    card(json!({"tool": "ExitPlanMode", "summary": "Move the auth code", "plan": plan}))
}

fn read_cards() -> Vec<Value> {
    let case = |name: &str, data: Value| json!({"name": name, "message": message(data)});
    let rules = json!([{"rule_id": "r-1", "label": "Bash(npm test:*)", "scope": "this project"}]);
    let widest = json!({
        "header": "h".repeat(64),
        "question": "q".repeat(2048),
        "multi_select": true,
        "options": vec![option(&"l".repeat(256), &"d".repeat(1024)); 8],
    });
    vec![
        case("question", card(json!({"questions": [merge_question()]}))),
        case(
            "questions",
            card(json!({"questions": [merge_question(), add_ins_question()]})),
        ),
        case("plan", planned(PLAN)),
        case(
            "neither",
            card(json!({"tool": "Bash", "summary": "npm test", "always_rules": rules})),
        ),
        case(
            "one_option_without_a_description",
            one(json!({"options": [option("Go on", "")]})),
        ),
        case("without_a_header", one(json!({"header": ""}))),
        case(
            "line_feeds",
            one(
                json!({"question": "One\ntwo?", "options": [option("Yes", "a\nb"), option("No", "")]}),
            ),
        ),
        case(
            "in_another_script",
            one(json!({"header": "é".repeat(32), "question": "合併嗎？"})),
        ),
        case(
            "two_questions_that_read_the_same",
            card(json!({"questions": [merge_question(), merge_question()]})),
        ),
        case(
            "the_most_questions",
            card(json!({"questions": vec![widest; 4]})),
        ),
        case("the_longest_plan", planned(&"p".repeat(32_768))),
        case(
            "an_unknown_field_is_ignored",
            one(
                json!({"options": [with(option("Yes", ""), json!({"preview": "…"})), option("No", "")]}),
            ),
        ),
    ]
}

fn refused_cards() -> Vec<Value> {
    let case = |name: &str, data: Value, why: Option<&str>| {
        let why = why.map(|w| format!("invalid {w}"));
        json!({"name": name, "message": message(data), "why": why})
    };
    let bad = |name: &str, set: Value, why: &str| case(name, one(set), Some(why));
    let option_bad = |name: &str, bad_option: Value, why: &str| {
        case(
            name,
            one(json!({"options": [option("Yes", ""), bad_option]})),
            Some(why),
        )
    };
    let shape = |name: &str, data: Value| case(name, data, None);
    let count = |name: &str, n: usize| {
        let questions = vec![merge_question(); n];
        case(
            name,
            card(json!({"questions": questions})),
            Some("questions count"),
        )
    };
    let options = |name: &str, n: usize| {
        let options = vec![option("Yes", ""); n];
        bad(name, json!({"options": options}), "options count")
    };
    let rules = json!([{"rule_id": "r-1", "label": "Any", "scope": "session"}]);
    let beside = Some("always_rules beside a question or a plan");
    vec![
        case(
            "questions_and_plan",
            with(planned(PLAN), json!({"questions": [merge_question()]})),
            Some("questions and plan"),
        ),
        case(
            "rules_beside_a_question",
            with(one(json!({})), json!({"always_rules": rules})),
            beside,
        ),
        case(
            "rules_beside_a_plan",
            with(planned(PLAN), json!({"always_rules": rules})),
            beside,
        ),
        count("no_question", 0),
        count("five_questions", 5),
        options("no_option", 0),
        options("nine_options", 9),
        bad(
            "header_of_65_bytes",
            json!({"header": "h".repeat(65)}),
            "header",
        ),
        bad(
            "header_of_33_letters_over_64_bytes",
            json!({"header": "é".repeat(33)}),
            "header",
        ),
        bad(
            "header_with_a_line_feed",
            json!({"header": "a\nb"}),
            "header",
        ),
        bad("question_empty", json!({"question": ""}), "question"),
        bad(
            "question_of_2049_bytes",
            json!({"question": "q".repeat(2049)}),
            "question",
        ),
        bad(
            "question_with_a_tab",
            json!({"question": "a\tb"}),
            "question",
        ),
        bad(
            "question_with_a_carriage_return",
            json!({"question": "a\r\nb"}),
            "question",
        ),
        option_bad("label_empty", option("", ""), "label"),
        option_bad("label_of_257_bytes", option(&"l".repeat(257), ""), "label"),
        option_bad("label_with_a_line_feed", option("a\nb", ""), "label"),
        option_bad(
            "description_of_1025_bytes",
            option("No", &"d".repeat(1025)),
            "description",
        ),
        option_bad(
            "description_with_a_tab",
            option("No", "a\tb"),
            "description",
        ),
        option_bad(
            "description_with_an_escape",
            option("No", "a\u{1b}[31mb"),
            "description",
        ),
        case("plan_empty", planned(""), Some("plan")),
        case(
            "plan_of_32769_bytes",
            planned(&"p".repeat(32_769)),
            Some("plan"),
        ),
        case(
            "plan_with_a_carriage_return",
            planned("a\r\nb"),
            Some("plan"),
        ),
        case("plan_with_a_c1_control", planned("a\u{85}b"), Some("plan")),
        case(
            "summary_with_a_line_feed",
            card(json!({"summary": "a\nb"})),
            Some("summary"),
        ),
        shape("questions_null", card(json!({"questions": null}))),
        shape(
            "questions_an_object",
            card(json!({"questions": merge_question()})),
        ),
        shape("plan_null", card(json!({"plan": null}))),
        shape("plan_a_list", card(json!({"plan": [PLAN]}))),
        shape(
            "without_header",
            card(json!({"questions": [without(merge_question(), "header")]})),
        ),
        shape(
            "without_multi_select",
            card(json!({"questions": [without(merge_question(), "multi_select")]})),
        ),
        shape(
            "multi_select_a_string",
            one(json!({"multi_select": "false"})),
        ),
        shape(
            "without_description",
            one(json!({"options": [{"label": "Yes"}]})),
        ),
    ]
}

/// The example's two options, one or a text; the add-ins' three, any of them.
fn problems() -> Vec<Value> {
    let case = |name: &str, question: Value, answer: Value, problem: Option<&str>| json!({"name": name, "question": question, "answer": answer, "problem": problem});
    let one = |name: &str, answer: Value, problem: Option<&str>| {
        case(&format!("one_{name}"), merge_question(), answer, problem)
    };
    let any = |name: &str, answer: Value, problem: Option<&str>| {
        case(&format!("any_{name}"), add_ins_question(), answer, problem)
    };
    let text = |text: &str| json!({"options": [], "text": text});
    vec![
        one("first_option", json!({"options": [0]}), None),
        one("last_option", json!({"options": [1]}), None),
        one("text", text("only the first one"), None),
        one("text_with_lines_and_tabs", text("a\n\tb"), None),
        one("text_of_2048_bytes", text(&"é".repeat(1024)), None),
        one("text_of_a_blank", text(" "), None),
        any("one_option", json!({"options": [2]}), None),
        any("all_options", json!({"options": [0, 1, 2]}), None),
        any(
            "options_and_text",
            json!({"options": [0, 2], "text": "and ice"}),
            None,
        ),
        any("text", text("only ice"), None),
        one(
            "option_not_there",
            json!({"options": [2]}),
            Some("unknown_option"),
        ),
        any(
            "option_not_there",
            json!({"options": [0, 3]}),
            Some("unknown_option"),
        ),
        any(
            "a_huge_number",
            json!({"options": [4_294_967_295_u32]}),
            Some("unknown_option"),
        ),
        any(
            "option_twice",
            json!({"options": [1, 1]}),
            Some("unknown_option"),
        ),
        any(
            "options_not_rising",
            json!({"options": [2, 0]}),
            Some("unknown_option"),
        ),
        one("nothing", json!({"options": []}), Some("nothing")),
        any("nothing", json!({"options": []}), Some("nothing")),
        one("text_empty", text(""), Some("text_empty")),
        any(
            "option_and_an_empty_text",
            json!({"options": [0], "text": ""}),
            Some("text_empty"),
        ),
        one(
            "text_of_2049_bytes",
            text(&"x".repeat(2049)),
            Some("text_too_long"),
        ),
        one(
            "text_with_a_carriage_return",
            text("a\r\nb"),
            Some("text_character"),
        ),
        one(
            "text_with_an_escape",
            text("\u{1b}[2J"),
            Some("text_character"),
        ),
        one("two_options", json!({"options": [0, 1]}), Some("too_many")),
        one(
            "option_and_text",
            json!({"options": [0], "text": "now"}),
            Some("too_many"),
        ),
        one(
            "the_first_problem_is_named",
            json!({"options": [0, 9], "text": ""}),
            Some("unknown_option"),
        ),
    ]
}

fn payload(decision: &str, set: Value) -> Value {
    with(json!({"approval_id": AID, "decision": decision}), set)
}

fn payloads() -> Vec<Value> {
    let case = |name: &str, payload: Value, decodes: bool| json!({"name": name, "payload": payload, "decodes": decodes});
    let answers = |answers: Value| payload("answer", json!({"answers": answers}));
    let first = json!([{"options": [0]}]);
    vec![
        case("answer", answers(first.clone()), true),
        case(
            "answer_to_four",
            answers(
                json!([{"options": [7]}, {"options": [0, 7]}, {"options": [], "text": "x"}, {"options": [1], "text": "x"}]),
            ),
            true,
        ),
        case(
            "deny_with_2048_bytes",
            payload("deny", json!({"message": "x".repeat(2048)})),
            true,
        ),
        case(
            "deny_with_lines_and_tabs",
            payload("deny", json!({"message": "a\n\tb"})),
            true,
        ),
        case(
            "answer_without_answers",
            payload("answer", json!({})),
            false,
        ),
        case("answers_null", answers(json!(null)), false),
        case("answers_empty", answers(json!([])), false),
        case(
            "answers_to_five",
            answers(json!(vec![json!({"options": [0]}); 5])),
            false,
        ),
        case(
            "answers_with_allow_once",
            payload("allow_once", json!({"answers": first})),
            false,
        ),
        case(
            "answers_with_deny",
            payload("deny", json!({"answers": first})),
            false,
        ),
        case(
            "answer_with_a_message",
            with(answers(first.clone()), json!({"message": "x"})),
            false,
        ),
        case(
            "answer_with_a_rule",
            with(answers(first), json!({"rule_id": "r-1"})),
            false,
        ),
        case("a_ninth_option", answers(json!([{"options": [8]}])), false),
        case(
            "options_not_rising",
            answers(json!([{"options": [1, 0]}])),
            false,
        ),
        case("nothing", answers(json!([{"options": []}])), false),
        case(
            "text_empty",
            answers(json!([{"options": [], "text": ""}])),
            false,
        ),
        case(
            "text_of_2049_bytes",
            answers(json!([{"options": [], "text": "x".repeat(2049)}])),
            false,
        ),
        case(
            "text_null",
            answers(json!([{"options": [0], "text": null}])),
            false,
        ),
        case("text_alone", answers(json!([{"text": "x"}])), false),
        case(
            "an_unknown_field",
            answers(json!([{"options": [0], "label": "Yes"}])),
            false,
        ),
        case(
            "a_number_as_text",
            answers(json!([{"options": ["0"]}])),
            false,
        ),
        case(
            "a_negative_number",
            answers(json!([{"options": [-1]}])),
            false,
        ),
        case(
            "deny_with_a_carriage_return",
            payload("deny", json!({"message": "a\r\nb"})),
            false,
        ),
    ]
}

fn answers() -> Vec<Value> {
    let case = |name: &str, card: &str, payload: Value, refused: Option<&str>| json!({"name": name, "card": card, "payload": payload, "refused": refused});
    let answer = |answers: Value| payload("answer", json!({"answers": answers}));
    let first = || json!([{"options": [0]}]);
    vec![
        case("question_answered", "question", answer(first()), None),
        case(
            "questions_answered",
            "questions",
            answer(json!([{"options": [], "text": "only the first one"}, {"options": [0, 2]}])),
            None,
        ),
        case(
            "question_denied",
            "question",
            payload("deny", json!({})),
            None,
        ),
        case(
            "plan_allowed",
            "plan",
            payload("allow_once", json!({})),
            None,
        ),
        case(
            "plan_denied_with_a_wish",
            "plan",
            payload("deny", json!({"message": "Keep the old one."})),
            None,
        ),
        case(
            "permission_allowed",
            "neither",
            payload("allow_once", json!({})),
            None,
        ),
        case(
            "question_allowed",
            "question",
            payload("allow_once", json!({})),
            Some("a question needs an answer"),
        ),
        case(
            "plan_answered",
            "plan",
            answer(first()),
            Some("this approval asks no question"),
        ),
        case(
            "permission_answered",
            "neither",
            answer(first()),
            Some("this approval asks no question"),
        ),
        case(
            "one_answer_missing",
            "questions",
            answer(first()),
            Some("one answer for each question"),
        ),
        case(
            "one_answer_too_many",
            "question",
            answer(json!([{"options": [0]}, {"options": [0]}])),
            Some("one answer for each question"),
        ),
        case(
            "option_not_there",
            "question",
            answer(json!([{"options": [2]}])),
            Some("no such option"),
        ),
        case(
            "two_options_for_the_first",
            "questions",
            answer(json!([{"options": [0, 1]}, {"options": [0, 1]}])),
            Some("one option or a text, not more"),
        ),
    ]
}

fn approval_vectors() -> Value {
    json!({
        "name": FILE,
        "kind": "vectors",
        "requires": "approvals",
        "note": NOTE,
        "read": read_cards(),
        "refused": refused_cards(),
        "problems": problems(),
        "payloads": payloads(),
        "answers": answers(),
    })
}

fn cases(section: &str, count: usize) -> Vec<Value> {
    let file = load(FILE);
    let cases = file[section].as_array().unwrap().clone();
    assert_eq!(cases.len(), count, "{section}");
    cases
}

fn read(message: &Value) -> Result<ApprovalRequest, String> {
    let read = wire::decode(message.to_string().as_bytes()).map_err(|e| e.reason)?;
    match read {
        Envelope::Session(m) => match m.op {
            Op::ApprovalRequest(card) => Ok(card),
            other => panic!("{other:?}"),
        },
        other => panic!("{other:?}"),
    }
}

#[test]
#[ignore = "writes the approval vectors"]
fn write_approval_vectors() {
    let mut text = serde_json::to_string_pretty(&approval_vectors()).unwrap();
    text.push('\n');
    let path = fixtures_dir().join(format!("{FILE}.json"));
    std::fs::write(path, text).unwrap();
}

#[test]
fn approvals_file_is_what_the_generator_makes() {
    assert_eq!(
        load(FILE),
        approval_vectors(),
        "regenerate with write_approval_vectors"
    );
}

#[test]
fn cards_read_as_the_vectors_say() {
    for case in cases("read", 12) {
        let data = &case["message"]["data"];
        let card = read(&case["message"]).unwrap_or_else(|e| panic!("{}: {e}", case["name"]));
        let again = serde_json::to_value(&card).unwrap();
        for (field, value) in again.as_object().unwrap() {
            if case["name"] != "an_unknown_field_is_ignored" {
                assert_eq!(*value, data[field], "{}: {field}", case["name"]);
            }
        }
        for field in ["questions", "plan"] {
            let there = data.get(field).is_some();
            assert_eq!(again.get(field).is_some(), there, "{}", case["name"]);
        }
    }
    for case in cases("refused", 33) {
        let refusal = read(&case["message"]).unwrap_err();
        if let Some(why) = case["why"].as_str() {
            assert_eq!(refusal, why, "{}", case["name"]);
        }
    }
}

#[test]
fn answers_fit_their_question_as_the_vectors_say() {
    for case in cases("problems", 25) {
        let question: Question = serde_json::from_value(case["question"].clone()).unwrap();
        let answer: QuestionAnswer = serde_json::from_value(case["answer"].clone()).unwrap();
        let problem = answer.problem(&question).map(|p| format!("{p:?}"));
        let want = case["problem"].as_str().map(|name| {
            // `unknown_option` is `UnknownOption`.
            let word = |w: &str| w[..1].to_uppercase() + &w[1..];
            name.split('_').map(word).collect::<String>()
        });
        assert_eq!(problem, want, "{}", case["name"]);
    }
}

#[test]
fn payloads_decode_and_fit_their_card_as_the_vectors_say() {
    for case in cases("payloads", 23) {
        let parsed = ApprovalAnswer::parse(&case["payload"]);
        let decodes = case["decodes"].as_bool().unwrap();
        assert_eq!(parsed.is_ok(), decodes, "{}: {parsed:?}", case["name"]);
        if let Ok(answer) = parsed {
            // What is sent is what was read: a payload is digested as it is.
            assert_eq!(serde_json::to_value(answer).unwrap(), case["payload"]);
        }
    }
    let fraction = r#"{"approval_id": "88888888-8888-4888-8888-000000000001",
        "decision": "answer", "answers": [{"options": [0.5]}]}"#;
    assert!(ApprovalAnswer::parse(&serde_json::from_str(fraction).unwrap()).is_err());
    let cards = cases("read", 12);
    for case in cases("answers", 13) {
        let card = cards.iter().find(|c| c["name"] == case["card"]).unwrap();
        let card = read(&card["message"]).unwrap();
        let answer = ApprovalAnswer::parse(&case["payload"]).unwrap();
        assert_eq!(
            card.check(&answer).err(),
            case["refused"].as_str(),
            "{}",
            case["name"]
        );
    }
}
