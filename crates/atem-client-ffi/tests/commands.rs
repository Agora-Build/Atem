//! `session/commands-v1` through the production exports: every statement
//! read, built, signed and finished, every refusal of the reader and of the
//! builder, and every message a host sends (the core's runner, which also
//! has the host's side, is `crates/atem-client/tests/commands.rs`). The
//! connection's requests and its five sends are in
//! `no_lock_during_signing.rs`.
use std::sync::Arc;

use atem_client_ffi::AtemError;
use atem_client_ffi::commands::*;
use atem_client_ffi::log::MembershipLog;
use atem_client_ffi::types::{HostClock, SigningPurpose};
use serde_json::Value;

macro_rules! fixture {
    ($path:literal) => {
        serde_json::from_str::<Value>(include_str!(concat!(
            "../../../designs/protocol/fixtures/",
            $path
        )))
        .unwrap()
    };
}

fn vectors() -> Value {
    fixture!("session/commands-v1.json")
}

fn s(v: &Value) -> String {
    v.as_str()
        .unwrap_or_else(|| panic!("not a string: {v}"))
        .to_owned()
}

fn u(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a u64: {v}"))
}

fn all(v: &Value) -> &Vec<Value> {
    v.as_array().unwrap_or_else(|| panic!("not a list: {v}"))
}

fn unhex(v: &Value) -> Vec<u8> {
    let text = s(v);
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// The credentials vectors' device list; `frozen`: its fork carried to it.
fn log(frozen: bool) -> Arc<MembershipLog> {
    let f = fixture!("credentials/device-list-v1.json");
    let entries = all(&f["entries"]).iter().map(Value::to_string).collect();
    let clock = || HostClock {
        wall_ms: u(&f["now"]["wall_ms"]),
        mono_ms: u(&f["now"]["mono_ms"]),
        boot_id: s(&f["now"]["boot_id"]),
    };
    let (account, genesis) = (s(&f["account_id"]), s(&f["genesis_hash"]));
    let log = MembershipLog::verify(account, genesis, entries, clock()).unwrap();
    if frozen {
        log.extend(vec![f["fork"].to_string()], clock()).unwrap();
        assert!(log.frozen().is_some());
    }
    log
}

/// The statement a case's `fields` are of.
fn statement_of(fields: &Value) -> CommandStatement {
    CommandStatement {
        account: s(&fields["account"]),
        signer: s(&fields["signer"]),
        host_id: s(&fields["host_id"]),
        channel_id: s(&fields["channel_id"]),
        age_ms: u(&fields["age_ms"]),
        run_id: s(&fields["run_id"]),
        run: (fields["kind"] != "on").then(|| CommandRunStatement {
            session_id: s(&fields["session_id"]),
            process_gen: s(&fields["process_gen"]),
            text: s(&fields["text"]),
            in_chat: fields["kind"] == "chat",
        }),
    }
}

#[test]
fn shared_statements_through_the_production_binding() {
    let v = vectors();
    let list = log(false);
    for case in all(&v["statements"]) {
        let name = s(&case["name"]);
        let statement = statement_of(&case["fields"]);
        let key_id = format!("{}/auth", statement.signer);
        let request = CommandRequest::new(list.clone(), statement.clone(), key_id.clone()).unwrap();
        let bytes = unhex(&case["statement"]);
        assert_eq!(request.statement(), statement, "{name}");
        assert_eq!(request.statement_bytes(), bytes, "{name}");
        assert_eq!(
            command_statement_read(bytes.clone()).as_ref(),
            Ok(&statement)
        );
        if let Some(run) = &statement.run {
            assert_eq!(command_text_problem(run.text.clone()), None, "{name}");
        }
        let asked = request.sign_request();
        assert_eq!(asked.purpose, SigningPurpose::Command);
        assert!(asked.fresh_confirmation);
        assert_eq!(
            (asked.key_id, asked.label.as_str(), &asked.input),
            (key_id, "atem-command-v1", &bytes)
        );
        assert_eq!(asked.body_json, None);
        let signed = request.finish(unhex(&case["signature"])).unwrap();
        assert_eq!(signed.statement, bytes, "{name}");
        assert_eq!(signed.signature, unhex(&case["signature"]), "{name}");
        let refused = request.finish(vec![1; 64]).unwrap_err();
        assert_eq!(
            refused,
            AtemError::Invalid {
                code: "bad_signature".into(),
                detail: "the signature doesn't fit".into()
            }
        );
    }
    for case in all(&v["parse_refused"]) {
        let refused = command_statement_read(unhex(&case["statement"])).unwrap_err();
        let why = format!("malformed: {}", s(&case["why"]));
        assert_eq!(refused.to_string(), why, "{}", case["name"]);
    }
    for case in all(&v["requests_refused"]) {
        let list = log(case["frozen"] == true);
        let built = CommandRequest::new(list, statement_of(&case["fields"]), "k".into());
        let detail = s(&case["detail"]);
        assert_eq!(built.err(), Some(AtemError::Request { detail }), "{case}");
    }
}

#[test]
fn a_text_says_why_it_cant_run() {
    for case in all(&vectors()["texts"]) {
        let problem = case["problem"].as_str().map(|name| match name {
            "empty" => CommandTextProblem::Empty,
            "too_long" => CommandTextProblem::TooLong,
            "control_character" => CommandTextProblem::ControlCharacter,
            "hidden_character" => CommandTextProblem::HiddenCharacter,
            "other_space" => CommandTextProblem::OtherSpace,
            "blank_after_backslash" => CommandTextProblem::BlankAfterBackslash,
            other => panic!("{other}"),
        });
        let got = command_text_problem(s(&case["text"]));
        assert_eq!(got, problem, "{}", case["name"]);
    }
}

#[test]
fn a_text_says_whether_it_is_a_chat_command() {
    for case in all(&vectors()["chat_texts"]) {
        let is = is_chat_command(s(&case["text"]));
        assert_eq!(Value::Bool(is), case["chat"], "{}", case["name"]);
    }
}

/// A run as the file writes it.
fn run_of(run: &Value) -> CommandRun {
    CommandRun {
        run_id: s(&run["run_id"]),
        device_id: s(&run["device_id"]),
        text: s(&run["text"]),
        started_at: u(&run["started_at"]),
        ended_at: run["ended_at"].as_u64(),
        elapsed_ms: u(&run["elapsed_ms"]),
        state: match run["state"].as_str().unwrap() {
            "running" => CommandRunState::Running,
            "exited" => CommandRunState::Exited,
            "stopped" => CommandRunState::Stopped,
            "timed_out" => CommandRunState::TimedOut,
            "failed" => CommandRunState::Failed,
            other => panic!("{other}"),
        },
        exit_code: run["exit_code"].as_u64().map(|code| code as u8),
        size: u(&run["size"]),
    }
}

#[test]
fn shared_messages_through_the_production_binding() {
    let v = vectors();
    for case in all(&v["read"]) {
        let data = &case["message"]["data"];
        let re = data["re"].as_str().map(str::to_owned);
        let session_id = data["session_id"].as_str().map(str::to_owned);
        let want = match data["op"].as_str().unwrap() {
            "commands" => CommandMessage::Commands {
                re,
                on: data["on"] == true,
            },
            "command" => CommandMessage::Command {
                re,
                session_id: session_id.unwrap(),
                run: run_of(&data["run"]),
            },
            "command_runs" => CommandMessage::CommandRuns {
                re: re.unwrap(),
                session_id,
                runs: all(&data["runs"]).iter().map(run_of).collect(),
            },
            _ => CommandMessage::CommandText {
                re: re.unwrap(),
                run_id: s(&data["run_id"]),
                from: u(&data["from"]),
                text: s(&data["text"]),
                next: u(&data["next"]),
            },
        };
        let got = command_message_read(case["message"].to_string());
        assert_eq!(got, Ok(want), "{}", case["name"]);
    }
    for case in all(&v["refused"]) {
        let refused = command_message_read(case["message"].to_string()).unwrap_err();
        let why = format!("malformed: {}", s(&case["why"]));
        assert_eq!(refused.to_string(), why, "{}", case["name"]);
    }
    // Neither a request nor another message of a host's is one of the four.
    for case in all(&v["requests"]) {
        let refused = command_message_read(case["message"].to_string()).unwrap_err();
        assert_eq!(refused.to_string(), "malformed: op", "{}", case["name"]);
    }
    for case in all(&v["not_strict"]) {
        let refused = command_message_read(s(&case["message_json"])).unwrap_err();
        assert_eq!(refused.code(), "not_strict_json", "{}", case["name"]);
    }
}
