//! Host work through the bindings' exports: a task's `result_id`
//! (`host_work_result_id`, host-work-v1 §11.5, "`result_id`"), the shared
//! core's one derivation, with the known answers of
//! `designs/protocol/fixtures/host-work/requests-v1.json` (`result_ids`),
//! and an app's own check of its reply `answers` cases (a reply answers its
//! `reply_query` only with the asked task's `result_id`; no reply yet
//! always does); the core's request reader (`host_work_request_valid`) over
//! every request case, the owner's ops naming a host sender's selector task
//! (§11.2) among them; and its result correlation
//! (`host_work_result_answers`) over every `answers` case, the owner's
//! `reply_query` of a selector task in each reply state among them, every
//! `work` result as the answer to its own task's `work_query` (a completed
//! status naming its task's own reply among them, designs/task-results.md
//! §1.2), and `host_routes` (`host.routes`, agreed with Astation, #120 comment
//! 7370905131) with every `routes` result, and agent workspaces
//! (`host.workspaces`: `host_launch` with its required `workspace`,
//! `workspace_list`, `workspace_browse`, `workspace_delete`) with every
//! `workspaces`, `browse` and `workspace_deleted` result. The Swift, Kotlin
//! and JS suites run the same vectors against the same exports.
use atem_client_ffi::host_work::host_work_result_id;
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!(
        "../../../designs/protocol/fixtures/host-work/requests-v1.json"
    ))
    .unwrap()
}

#[test]
fn result_ids_match_the_known_answers() {
    let file = vectors();
    let known = file["result_ids"].as_array().unwrap();
    assert_eq!(known.len(), 2);
    for case in known {
        assert_eq!(
            host_work_result_id(case["task_id"].as_str().unwrap().into()),
            case["result_id"].as_str().unwrap(),
            "{}",
            case["name"]
        );
        assert_eq!(
            host_work_result_id(case["task_id"].as_str().unwrap().into()),
            atem_client::session::host_work::result_id(case["task_id"].as_str().unwrap()),
        );
    }
}

/// An app that holds a `reply_query` and its result checks the reply as
/// the core does (`Response::answers`, applied by `ClientConnection` to
/// every result it reads): every `reply_query` answered by a reply, a host
/// sender's selector task's among them.
#[test]
fn an_app_checks_a_reply_against_its_task() {
    let file = vectors();
    let cases: Vec<&Value> = file["answers"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| {
            c["result"]["result"]["kind"] == "reply" && c["request"]["data"]["op"] == "reply_query"
        })
        .collect();
    assert_eq!(cases.len(), 9);
    for case in cases {
        let task = case["request"]["data"]["task_id"].as_str().unwrap();
        let reply = &case["result"]["result"]["reply"];
        let answers = reply.is_null()
            || reply["result_id"].as_str() == Some(&host_work_result_id(task.into()));
        assert_eq!(
            answers,
            case["answers"].as_bool().unwrap(),
            "{}",
            case["name"]
        );
    }
}

/// Every request case of the vectors through the bindings' export
/// (`host_work_request_valid`): what the shared core's reader takes, so
/// what `ClientConnection::send_json` seals; the owner's four ops with a
/// host sender's selector task (its UUID v5, host-work-v1 §11.2, §11.5)
/// among the valid, their uppercase, other versions and variants refused,
/// and the other task ops keeping a UUID v4.
#[test]
fn every_request_case_reads_as_the_vectors_say() {
    use atem_client_ffi::host_work::host_work_request_valid;
    let file = vectors();
    let cases = file["cases"].as_array().unwrap();
    for case in cases {
        let text = match case.get("raw") {
            Some(raw) => raw.as_str().unwrap().to_owned(),
            None => case["message"].to_string(),
        };
        assert_eq!(
            host_work_request_valid(text),
            case["valid"].as_bool().unwrap(),
            "{}",
            case["name"]
        );
    }
    for name in [
        "work_query_selector_task",
        "reply_query_selector_task",
        "work_interrupt_selector_task",
        "work_resolve_selector_task",
        "list_routes",
        "list_routes_of_a_session",
        "list_workspace_routes",
        "list_workspace_routes_of_a_session",
        "approved_profile_launch_workspace_id",
        "approved_profile_launch_workspace_path",
        "approved_profile_launch_workspace_create",
        "workspace_list",
        "workspace_browse_root",
        "workspace_delete",
        "agent_options",
        "launch_report",
        "launch_sign_in_code",
        "launch_with_auth_none",
        "launch_with_auth_and_model",
        "work_interrupt_with_rollback",
        "work_interrupt_selector_task_with_rollback",
    ] {
        assert!(
            cases
                .iter()
                .any(|c| c["name"] == name && c["valid"] == true),
            "{name}"
        );
    }
    // `work_interrupt`'s `rollback` (owner decision 2026-12-15): exactly
    // `{task_id}`, a lowercase UUID v4 other than the interrupted task's.
    for name in [
        "work_interrupt_rollback_of_itself",
        "work_interrupt_rollback_task_id_must_be_uuid_v4",
        "work_interrupt_rollback_task_id_upper_case",
        "work_interrupt_rollback_unknown_field",
        "work_interrupt_rollback_null",
    ] {
        assert!(
            cases
                .iter()
                .any(|c| c["name"] == name && c["valid"] == false),
            "{name}"
        );
    }
    // A launch without its workspace isn't sealed any more.
    for name in [
        "approved_profile_launch_without_workspace",
        "launch_without_workspace_is_refused",
    ] {
        assert!(
            cases
                .iter()
                .any(|c| c["name"] == name && c["valid"] == false),
            "{name}"
        );
    }
    assert!(!host_work_request_valid("not json".into()));
}

/// Every `answers` case through `host_work_result_answers`: the result
/// read as the connection reads it and taken only when it answers the
/// request, a selector task's status answering what named it.
#[test]
fn every_answers_case_correlates_as_the_vectors_say() {
    use atem_client_ffi::host_work::host_work_result_answers;
    let file = vectors();
    let cases = file["answers"].as_array().unwrap();
    assert_eq!(cases.len(), 90);
    for case in cases {
        assert_eq!(
            host_work_result_answers(case["request"].to_string(), case["result"].to_string()),
            case["answers"].as_bool().unwrap(),
            "{}",
            case["name"]
        );
    }
    // A result the reader refuses answers nothing.
    let first = &cases[0];
    let mut bad = first["result"].clone();
    bad["id"] = serde_json::json!("not-a-uuid");
    assert!(!host_work_result_answers(
        first["request"].to_string(),
        bad.to_string()
    ));
}

/// The owner's `reply_query` of a host sender's selector task (host-work-v1
/// §11.2; Astation's ask, #120 comment 7082465179), through the exports:
/// the request reads, its uppercase, version 3 and variant forms don't; no
/// reply yet and a reply in each state (`publishing`, `submitted`,
/// `refused`, dropped) answer it, each with the selector task's own
/// `result_id`; another task's reply, the same reply to a `work_query` and
/// a status to the `reply_query` answer nothing.
#[test]
fn the_owners_reply_query_of_a_selector_task() {
    use atem_client_ffi::host_work::{host_work_request_valid, host_work_result_answers};
    let file = vectors();
    let named = |list: &str, name: &str| -> Value {
        file[list]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == name)
            .unwrap_or_else(|| panic!("{name}"))
            .clone()
    };
    for (name, valid) in [
        ("reply_query_selector_task", true),
        ("reply_query_selector_task_upper_case", false),
        ("reply_query_task_id_version_3", false),
        ("reply_query_task_id_variant", false),
    ] {
        let case = named("cases", name);
        assert_eq!(case["valid"], valid, "{name}");
        assert_eq!(
            host_work_request_valid(case["message"].to_string()),
            valid,
            "{name}"
        );
    }
    let selector = named("cases", "reply_query_selector_task")["message"]["data"]["task_id"]
        .as_str()
        .unwrap()
        .to_owned();
    for (name, state) in [
        ("null_reply_answers_its_selector_task", None),
        (
            "reply_publishing_answers_its_selector_task",
            Some("publishing"),
        ),
        (
            "reply_submitted_answers_its_selector_task",
            Some("submitted"),
        ),
        ("reply_refused_answers_its_selector_task", Some("refused")),
        ("reply_dropped_answers_its_selector_task", Some("submitted")),
    ] {
        let case = named("answers", name);
        assert_eq!(case["request"]["data"]["op"], "reply_query", "{name}");
        assert_eq!(case["request"]["data"]["task_id"], selector, "{name}");
        let reply = &case["result"]["result"]["reply"];
        match state {
            None => assert!(reply.is_null(), "{name}"),
            Some(state) => {
                assert_eq!(reply["state"], state, "{name}");
                assert_eq!(
                    reply["result_id"].as_str(),
                    Some(host_work_result_id(selector.clone()).as_str()),
                    "{name}"
                );
            }
        }
        assert!(
            host_work_result_answers(case["request"].to_string(), case["result"].to_string()),
            "{name}"
        );
    }
    assert_eq!(
        named("answers", "reply_dropped_answers_its_selector_task")["result"]["result"]["reply"]["dropped"],
        true
    );
    for name in [
        "another_tasks_reply_does_not_answer_a_selector_task",
        "a_reply_does_not_answer_a_work_query",
        "a_work_status_does_not_answer_a_reply_query",
    ] {
        let case = named("answers", name);
        assert_eq!(case["request"]["data"]["task_id"], selector, "{name}");
        assert!(
            !host_work_result_answers(case["request"].to_string(), case["result"].to_string()),
            "{name}"
        );
    }
}

/// Every `reply` result of the vectors (`results`, host-work-v1 §4
/// "Reply") through `host_work_result_answers`, as the answer to the
/// owner's `reply_query` of the selector task (`reply_query_selector_task`,
/// whose `id` and `host` every result names): as written, a case answers
/// exactly when it is valid and its `result_id` is the selector task's
/// (`reply_submitted`'s and `reply_dropped`'s name no task, so they don't);
/// and moved to the selector task's `result_id` (each case whose own is a
/// lowercase UUID v5: not the two about the id's form), exactly when it is
/// valid. So every reply form, positive and negative, is read by the
/// bindings as the core reads it.
#[test]
fn every_reply_result_reads_as_the_vectors_say() {
    use atem_client_ffi::host_work::host_work_result_answers;
    let file = vectors();
    let request = file["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "reply_query_selector_task")
        .unwrap()["message"]
        .clone();
    let derived = host_work_result_id(request["data"]["task_id"].as_str().unwrap().into());
    let replies: Vec<&Value> = file["results"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["result"]["result"]["kind"] == "reply")
        .collect();
    assert_eq!(replies.len(), 15);
    let lowercase_v5 = |id: &str| {
        id.len() == 36
            && id.bytes().enumerate().all(|(i, c)| match i {
                8 | 13 | 18 | 23 => c == b'-',
                _ => c.is_ascii_digit() || (b'a'..=b'f').contains(&c),
            })
            && id.as_bytes()[14] == b'5'
            && matches!(id.as_bytes()[19], b'8' | b'9' | b'a' | b'b')
    };
    let mut moved_cases = 0;
    for case in replies {
        let valid = case["valid"].as_bool().unwrap();
        let reply = &case["result"]["result"]["reply"];
        let id = reply["result_id"].as_str().unwrap();
        assert_eq!(
            host_work_result_answers(request.to_string(), case["result"].to_string()),
            valid && id == derived,
            "{}",
            case["name"]
        );
        if lowercase_v5(id) {
            let mut moved = case["result"].clone();
            moved["result"]["reply"]["result_id"] = Value::String(derived.clone());
            assert_eq!(
                host_work_result_answers(request.to_string(), moved.to_string()),
                valid,
                "{}: as the selector task's",
                case["name"]
            );
            moved_cases += 1;
        }
    }
    assert_eq!(moved_cases, 13);
}

/// Every `work` result of the vectors (`results`, host-work-v1 §4
/// "Status") through `host_work_result_answers`, as the answer to the
/// `work_query` of its own task (`work_query`, whose `id` and `host` every
/// result names, with the result's `task_id`): it answers exactly when it
/// is valid. Among them a `completed` status whose `result` is the snapshot
/// naming its task's own reply, with the reply's digest and without, a
/// selector task's too (designs/task-results.md §1.2, agreed with
/// Astation, #120 7689758065), and every other `result` snapshot refused:
/// the form reaches an app as the core reads it.
#[test]
fn every_work_result_reads_as_the_vectors_say() {
    use atem_client_ffi::host_work::{host_work_request_valid, host_work_result_answers};
    let file = vectors();
    let query = file["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "work_query")
        .unwrap()["message"]
        .clone();
    assert!(host_work_request_valid(query.to_string()));
    let works: Vec<&Value> = file["results"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["result"]["result"]["kind"] == "work")
        .collect();
    assert_eq!(works.len(), 48);
    let mut naming = 0;
    for case in works {
        let work = &case["result"]["result"]["work"];
        let mut request = query.clone();
        request["data"]["task_id"] = work["task_id"].clone();
        assert_eq!(
            host_work_result_answers(request.to_string(), case["result"].to_string()),
            case["valid"].as_bool().unwrap(),
            "{}",
            case["name"]
        );
        if case["valid"] == true && work["result"]["kind"] == "result" {
            naming += 1;
        }
    }
    assert_eq!(naming, 5);
    for name in [
        "work_completed_naming_another_tasks_reply",
        "work_completed_result_copies_the_reply",
        "work_completed_naming_another_version",
    ] {
        assert!(
            file["results"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["name"] == name && c["valid"] == false),
            "{name}"
        );
    }
}

/// `host_work_result_answers` reads a result as strictly as the connection
/// reads its record (review L1): a duplicate key, whether or not one copy
/// is escaped, anywhere in the result, is no result, so it answers nothing,
/// even when the last copy is the one that would answer.
#[test]
fn a_result_with_a_duplicate_key_answers_nothing() {
    use atem_client_ffi::host_work::host_work_result_answers;
    let file = vectors();
    let case = file["answers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "work_status_answers_its_selector_task")
        .unwrap();
    let request = case["request"].to_string();
    let text = case["result"].to_string();
    assert!(host_work_result_answers(request.clone(), text.clone()));
    let re = case["result"]["re"].as_str().unwrap();
    let task = case["result"]["result"]["work"]["task_id"]
        .as_str()
        .unwrap();
    let other = "99999999-9999-4999-8999-999999999999";
    for (what, damaged) in [
        (
            "re twice",
            text.replacen(
                &format!(r#""re":"{re}""#),
                &format!(r#""re":"{other}","re":"{re}""#),
                1,
            ),
        ),
        (
            "re twice, one escaped",
            text.replacen(
                &format!(r#""re":"{re}""#),
                &format!(r#""\u0072e":"{other}","re":"{re}""#),
                1,
            ),
        ),
        (
            "the work's task_id twice",
            text.replacen(
                &format!(r#""task_id":"{task}""#),
                &format!(r#""task_id":"{other}","task_id":"{task}""#),
                1,
            ),
        ),
    ] {
        assert_ne!(damaged, text, "{what}");
        assert!(
            serde_json::from_str::<Value>(&damaged).is_ok(),
            "{what}: a lenient reader takes it"
        );
        assert!(
            !host_work_result_answers(request.clone(), damaged),
            "{what}"
        );
    }
}

/// Every `routes` result of the vectors (`results`) through
/// `host_work_result_answers`, as the answer to `host_routes`
/// (`list_routes`, whose `id` and `host` every result names): it answers
/// exactly when it is valid, so every routes form, positive and negative, is
/// read by the bindings as the core reads it; and asked for one session, a
/// result answers only when every route lists that session at the process
/// generation asked.
#[test]
fn every_routes_result_reads_as_the_vectors_say() {
    use atem_client_ffi::host_work::{host_work_request_valid, host_work_result_answers};
    let file = vectors();
    let named = |name: &str| -> Value {
        file["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == name)
            .unwrap_or_else(|| panic!("{name}"))["message"]
            .clone()
    };
    let all = named("list_routes");
    assert!(host_work_request_valid(all.to_string()));
    let routes: Vec<&Value> = file["results"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["result"]["result"]["kind"] == "routes")
        .collect();
    assert_eq!(routes.len(), 36);
    for case in &routes {
        assert_eq!(
            host_work_result_answers(all.to_string(), case["result"].to_string()),
            case["valid"].as_bool().unwrap(),
            "{}",
            case["name"]
        );
    }
    let one = named("list_routes_of_a_session");
    let (session_id, process_gen) = (&one["data"]["session_id"], &one["data"]["process_gen"]);
    let mut listed = 0;
    for case in routes.iter().filter(|c| c["valid"] == true) {
        let lists_it = case["result"]["result"]["routes"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| {
                r["sessions"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|s| &s["session_id"] == session_id && &s["process_gen"] == process_gen)
            });
        listed += usize::from(lists_it);
        assert_eq!(
            host_work_result_answers(one.to_string(), case["result"].to_string()),
            lists_it,
            "{}: asked for one session",
            case["name"]
        );
    }
    assert!(listed > 0);
}

/// Every `workspaces`, `browse`, `workspace_deleted`, `launch` and
/// `launch_report` result of the vectors (`results`; `host.workspaces`,
/// `host.agent_options`) through `host_work_result_answers`, as the answer
/// to its request (`workspace_list`, `workspace_browse_subdirectory`,
/// `workspace_delete`, `recover_launch` and `launch_report`, whose `id`,
/// `host`, directory, workspace and launch every result of that kind
/// names): it answers exactly when it is valid, so every form, positive and
/// negative, is read by the bindings as the core reads it. A launch's
/// refusal is a string: `settings_args` (the agent's `CLAUDE_CLI_ARGS`
/// passing `--settings`) apart from `settings_key` (a key found in
/// settings), and `codex_args` (Codex's arguments that would take a
/// `credentials` launch past the key proxy).
#[test]
fn every_workspace_result_reads_as_the_vectors_say() {
    use atem_client_ffi::host_work::{host_work_request_valid, host_work_result_answers};
    let file = vectors();
    let named = |name: &str| -> Value {
        file["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == name)
            .unwrap_or_else(|| panic!("{name}"))["message"]
            .clone()
    };
    for (kind, request, count) in [
        ("workspaces", "workspace_list", 73),
        ("browse", "workspace_browse_subdirectory", 44),
        ("workspace_deleted", "workspace_delete", 6),
        // A launch's status: a detail only on a failed launch (Stage 2).
        ("launch", "recover_launch", 22),
        // A launch's report (designs/agent-auth.md §3): its refusal a
        // string the core reads, `settings_args` and `codex_args` among
        // them.
        ("launch_report", "launch_report", 79),
    ] {
        let request = named(request);
        assert!(host_work_request_valid(request.to_string()), "{kind}");
        let results: Vec<&Value> = file["results"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| c["result"]["result"]["kind"] == kind)
            .collect();
        assert_eq!(results.len(), count, "{kind}");
        assert!(results.iter().any(|c| c["valid"] == true), "{kind}");
        for case in results {
            assert_eq!(
                host_work_result_answers(request.to_string(), case["result"].to_string()),
                case["valid"].as_bool().unwrap(),
                "{}",
                case["name"]
            );
        }
    }
    // `settings_args`, in every mode (Claude Code takes no `--settings`
    // from Atem's callers), read as valid reports.
    let refused: Vec<(&str, &str)> = file["results"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["valid"] == true)
        .map(|c| &c["result"]["result"]["report"])
        .filter(|r| r["refusal"] == "settings_args")
        .map(|r| {
            (
                r["auth"]["mode"].as_str().unwrap(),
                r["auth"]["check"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        refused,
        [
            ("oauth", "refused"),
            ("credentials", "refused"),
            ("none", "refused"),
            ("env", "refused")
        ],
        "{refused:?}"
    );
}

/// `host_routes`' workspace form (Astation's choice, #120 comment
/// 7476817767) through the exports: every `workspace_routes` result of the
/// vectors answers `list_workspace_routes` (`include_workspace: true`,
/// whose `id` and `host` every result names) exactly when it is valid, and
/// one naming a session only when every route lists it; no valid result of
/// either form answers the other form's request; and the gate
/// (`host_work_workspace_routes_allowed`) holds only with both
/// `host.routes` and `host.workspaces` listed.
#[test]
fn every_workspace_routes_result_reads_as_the_vectors_say() {
    use atem_client_ffi::host_work::{
        host_work_request_valid, host_work_result_answers, host_work_workspace_routes_allowed,
    };
    let file = vectors();
    let named = |name: &str| -> Value {
        file["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == name)
            .unwrap_or_else(|| panic!("{name}"))["message"]
            .clone()
    };
    let opted = named("list_workspace_routes");
    let plain = named("list_routes");
    assert!(host_work_request_valid(opted.to_string()));
    for (name, valid) in [
        ("host_routes_include_workspace_false", false),
        ("host_routes_include_workspace_string", false),
        ("list_workspace_routes_of_a_session", true),
    ] {
        assert_eq!(
            host_work_request_valid(named(name).to_string()),
            valid,
            "{name}"
        );
    }
    let of_kind = |kind: &str| -> Vec<Value> {
        file["results"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| c["result"]["result"]["kind"] == kind)
            .cloned()
            .collect()
    };
    let workspace_routes = of_kind("workspace_routes");
    assert_eq!(workspace_routes.len(), 46);
    for case in &workspace_routes {
        let valid = case["valid"].as_bool().unwrap();
        assert_eq!(
            host_work_result_answers(opted.to_string(), case["result"].to_string()),
            valid,
            "{}",
            case["name"]
        );
        assert!(
            !host_work_result_answers(plain.to_string(), case["result"].to_string()),
            "{}: the ordinary request",
            case["name"]
        );
    }
    for case in of_kind("routes").iter().filter(|c| c["valid"] == true) {
        assert!(
            !host_work_result_answers(opted.to_string(), case["result"].to_string()),
            "{}: the workspace request",
            case["name"]
        );
    }
    let one = named("list_workspace_routes_of_a_session");
    let (session_id, process_gen) = (&one["data"]["session_id"], &one["data"]["process_gen"]);
    let mut listed = 0;
    for case in workspace_routes.iter().filter(|c| c["valid"] == true) {
        let lists_it = case["result"]["result"]["routes"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| {
                r["sessions"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|s| &s["session_id"] == session_id && &s["process_gen"] == process_gen)
            });
        listed += usize::from(lists_it);
        assert_eq!(
            host_work_result_answers(one.to_string(), case["result"].to_string()),
            lists_it,
            "{}: asked for one session",
            case["name"]
        );
    }
    assert!(listed > 0);
    // One session runs in one workspace: listed under two routes in two
    // workspaces, the whole list is refused, for every request; in one
    // workspace, it answers both.
    let result_named = |name: &str| -> String {
        workspace_routes
            .iter()
            .find(|c| c["name"] == name)
            .unwrap_or_else(|| panic!("{name}"))["result"]
            .to_string()
    };
    for name in [
        "workspace_routes_one_session_in_two_workspaces",
        "workspace_routes_named_session_in_two_workspaces",
    ] {
        for request in [&opted, &one] {
            assert!(
                !host_work_result_answers(request.to_string(), result_named(name)),
                "{name}"
            );
        }
    }
    for request in [&opted, &one] {
        assert!(host_work_result_answers(
            request.to_string(),
            result_named("workspace_routes_one_session_in_two_routes_one_workspace")
        ));
    }
    let features = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
    assert!(host_work_workspace_routes_allowed(features(&[
        "host.routes",
        "host.workspaces"
    ])));
    for names in [
        &["host.routes"][..],
        &["host.workspaces"][..],
        &[][..],
        &["host.work", "host.launch"][..],
    ] {
        assert!(
            !host_work_workspace_routes_allowed(features(names)),
            "{names:?}"
        );
    }
}

/// The `gates` vectors through `host_work_request_available`: whether a
/// host whose welcome lists `features` takes each named request, as
/// `ClientConnection::send_json` checks it before sealing (`work_interrupt`
/// with `rollback` needs `host.interrupt_rollback` beside `host.delegated`;
/// owner decision 2026-12-15, for Astation's agreement). And
/// `host_work_interrupt_rollback_allowed`, the gate alone: both listed.
#[test]
fn every_gate_case_reads_as_the_vectors_say() {
    use atem_client_ffi::host_work::{
        host_work_interrupt_rollback_allowed, host_work_request_available,
    };
    let file = vectors();
    let cases = file["cases"].as_array().unwrap();
    let gates = file["gates"].as_array().unwrap();
    assert_eq!(gates.len(), 14);
    for gate in gates {
        let named = cases
            .iter()
            .find(|c| c["name"] == gate["request"])
            .unwrap_or_else(|| panic!("{}", gate["name"]));
        let features: Vec<String> = serde_json::from_value(gate["features"].clone()).unwrap();
        assert_eq!(
            host_work_request_available(named["message"].to_string(), features),
            gate["available"].as_bool().unwrap(),
            "{}",
            gate["name"]
        );
    }
    assert!(!host_work_request_available(
        "not json".into(),
        vec!["host.delegated".into()]
    ));
    let features = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
    assert!(host_work_interrupt_rollback_allowed(features(&[
        "host.delegated",
        "host.interrupt_rollback"
    ])));
    for names in [
        &["host.delegated"][..],
        &["host.interrupt_rollback"][..],
        &[][..],
    ] {
        assert!(
            !host_work_interrupt_rollback_allowed(features(names)),
            "{names:?}"
        );
    }
}

/// A `work_interrupt` refused for its `rollback` part (host-work-v1 §11.2;
/// agreed with Astation, #120 7808168877), through the bindings' exports:
/// every `rollback_refusals` case's verdict is `host_work_rollback_refused`'s,
/// and the host's own reasons are `host_work_rollback_refusal_texts`' after
/// its prefix.
#[test]
fn an_app_reads_a_rollback_refusal() {
    use atem_client_ffi::host_work::{
        host_work_rollback_refusal_texts, host_work_rollback_refused,
    };
    let file = vectors();
    let cases = file["rollback_refusals"].as_array().unwrap();
    assert_eq!(cases.len(), 11);
    for case in cases {
        assert_eq!(
            host_work_rollback_refused(case["detail"].as_str().unwrap().into()),
            case["rollback_refused"].as_bool().unwrap(),
            "{}",
            case["name"]
        );
    }
    let texts = host_work_rollback_refusal_texts();
    let detail = |name: &str| {
        cases.iter().find(|c| c["name"] == name).unwrap()["detail"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    for (name, why) in [
        ("rollback_of_a_rollback", &texts.rollback_of_a_rollback),
        ("already_rolled_back", &texts.already_rolled_back),
        ("hosting_paused", &texts.hosting_paused),
    ] {
        assert_eq!(detail(name), format!("{}{why}", texts.prefix), "{name}");
    }
}
