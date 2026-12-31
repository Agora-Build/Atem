//! The owner's commands (session-v1 R9.19) through the public API, over
//! `designs/protocol/fixtures/session/commands-v1.json` (written and checked
//! by `scripts/gen-command-vectors.py`): each statement written, signed, read
//! and verified byte for byte, each refusal of its reader, of the app's
//! builder and of the host's verifier, each text's problem, a statement's age,
//! and each message both ways, read or refused with its reason. What the
//! vectors don't hold is tested by itself: every character there is that shows
//! as nothing, rights a list takes away, what answers what, what the host's
//! builders refuse, and the `!` commands of the chat: their text, their submit
//! and their statement. The ops over a channel are in
//! `tests/client_e2e.rs` (`commands_ops`).
mod support;

use atem_client::account_key::SignedStatement;
use atem_client::channel::Principal;
use atem_client::commands::{
    ChatSubmit, Command, CommandKind, CommandRun, MAX_AHEAD_MS, MAX_DELAY_MS, Refusal, TextProblem,
    check_chat_text, check_rights, check_text, command_request, is_chat_command,
    verify_chat_command, verify_command,
};
use atem_client::encoding::Hash32;
use atem_client::membership::{Action, Entry, HostNow, Membership, Role, RolesChange, sign_entry};
use atem_client::principal::Need;
use atem_client::provider::sign;
use atem_client::session::commands::{
    COMMANDS_FEATURE, CommandChanged, CommandRuns, CommandText, Commands, CommandsRequest,
    MAX_READ_BYTES, MAX_RUNS, Run, RunState, commands_allowed, read_chat_command,
};
use atem_client::session::r9::Incoming;
use atem_client::{KeyId, KeyProvider, SoftwareKeys};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use support::{load, unhex32};

const HOST: &str = "dev-1";
const CHANNEL: &str = "0123456789abcdef0123456789abcdef";
const SES: &str = "ses-aaaaaaaaaaaa";
const OTHER_SES: &str = "ses-bbbbbbbbbbbb";
const GEN: &str = "44444444-4444-4444-8444-444444444444";
const RUN: &str = "3f2a9c4e-8b1d-4e6f-9a7b-2c5d8e1f4a6b";
const OTHER_RUN: &str = "7c1e5a2b-9d3f-4a8e-b6c4-1f2e3d4c5b6a";
const ID: &str = "aaaaaaaa-0000-4000-8000-0000000000e1";
const OTHER_ID: &str = "aaaaaaaa-0000-4000-8000-0000000000e2";

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

fn vectors() -> Value {
    load("session/commands-v1")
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

/// A case's `statement` and `signature`.
fn signed_in(case: &Value) -> SignedStatement {
    SignedStatement {
        statement: unhex(&case["statement"]),
        signature: unhex(&case["signature"]),
    }
}

/// The command a case's `fields` are of.
fn command_of(fields: &Value) -> Command {
    let text = |key: &str| s(&fields[key]).to_owned();
    Command {
        account: text("account"),
        signer: text("signer"),
        host_id: text("host_id"),
        channel_id: text("channel_id"),
        age_ms: fields["age_ms"].as_u64().unwrap(),
        run_id: text("run_id"),
        kind: match s(&fields["kind"]) {
            "on" => CommandKind::On,
            kind => {
                let run = CommandRun {
                    session_id: text("session_id"),
                    process_gen: text("process_gen"),
                    text: text("text"),
                };
                match kind {
                    "chat" => CommandKind::Chat(run),
                    _ => CommandKind::Run(run),
                }
            }
        },
    }
}

fn expected(case: &Value) -> (&str, &str) {
    (s(&case["code"]), s(&case["detail"]))
}

fn words(refusal: Refusal) -> (&'static str, &'static str) {
    (refusal.code(), refusal.detail())
}

fn list_of(case: &Value) -> Membership {
    match case["frozen"].as_bool().unwrap() {
        true => frozen_list(),
        false => device_list(),
    }
}

fn list_now(f: &Value) -> HostNow {
    HostNow {
        wall_ms: f["now"]["wall_ms"].as_u64().unwrap(),
        mono_ms: f["now"]["mono_ms"].as_u64().unwrap(),
        boot_id: s(&f["now"]["boot_id"]).into(),
    }
}

/// The credentials vectors' device list: `mgr-1` (P-256) and `mgr-ed`
/// (Ed25519) manage, `viewer-1` controls, `mgr-old` was removed, `svc-1` is a
/// service.
fn device_list() -> Membership {
    let f = load("credentials/device-list-v1");
    let entries: Vec<_> = f["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| Entry::parse_bytes(e.to_string().as_bytes()).unwrap())
        .collect();
    Membership::verify_chain(
        s(&f["account_id"]),
        &Hash32::from_hex(s(&f["genesis_hash"])).unwrap(),
        &entries,
        &list_now(&f),
    )
    .unwrap()
    .membership
}

/// The same list with the fixture's fork carried to it: frozen.
fn frozen_list() -> Membership {
    let f = load("credentials/device-list-v1");
    let fork = Entry::parse_bytes(f["fork"].to_string().as_bytes()).unwrap();
    let eval = device_list().evaluate_objects(&[fork.object().clone()], &list_now(&f));
    assert!(eval.next.frozen().is_some());
    eval.next
}

/// The same list with `viewer-1` allowed to view only.
fn list_with_a_viewer(keys: &SoftwareKeys) -> Membership {
    let f = load("credentials/device-list-v1");
    let now = list_now(&f);
    let list = device_list();
    let action = Action::SetRoles {
        device_id: "viewer-1".into(),
        change: RolesChange::Native([Role::View].into()),
    };
    let entry = sign_entry(
        keys,
        &KeyId::new("mgr-1"),
        list.draft("mgr-1", now.wall_ms, &action),
    )
    .unwrap();
    let eval = list.evaluate_objects(&[entry.object().clone()], &now);
    assert_eq!(eval.stop, None);
    eval.next
}

/// The list's signers, each under its `device_id`.
fn keys() -> SoftwareKeys {
    let f = load("credentials/host-lock-v1");
    let mut keys = SoftwareKeys::new();
    for m in f["inputs"]["signers"].as_array().unwrap() {
        let id = KeyId::new(s(&m["device_id"]));
        let secret = unhex32(s(&m["secret"]));
        match s(&m["alg"]) {
            "p256" => keys.insert_p256(id, &secret).unwrap(),
            _ => keys.insert_ed25519(id, &secret),
        }
    }
    keys
}

fn on(signer: &str) -> Command {
    Command {
        account: "acct-1".into(),
        signer: signer.into(),
        host_id: HOST.into(),
        channel_id: CHANNEL.into(),
        age_ms: 1200,
        run_id: RUN.into(),
        kind: CommandKind::On,
    }
}

fn run(signer: &str, text: &str) -> Command {
    Command {
        kind: CommandKind::Run(CommandRun {
            session_id: SES.into(),
            process_gen: GEN.into(),
            text: text.into(),
        }),
        ..on(signer)
    }
}

/// The `!` command `text` of the chat.
fn chat(signer: &str, text: &str) -> Command {
    let CommandKind::Run(asked) = run(signer, text).kind else {
        panic!("a run");
    };
    Command {
        kind: CommandKind::Chat(asked),
        ..on(signer)
    }
}

/// `command` signed by its signer, or by `by`.
fn signed_by(command: &Command, by: &str) -> SignedStatement {
    let signature = sign(&keys(), &KeyId::new(by), &command.signing_input()).unwrap();
    SignedStatement {
        statement: command.encode(),
        signature,
    }
}

fn signed(command: &Command) -> SignedStatement {
    signed_by(command, &command.signer)
}

/// The same P-256 signature with its other S, a high one.
fn high_s(signature: &[u8]) -> Vec<u8> {
    let low = p256::ecdsa::Signature::from_slice(signature).unwrap();
    let (r, s) = low.split_scalars();
    p256::ecdsa::Signature::from_scalars(r, -s)
        .unwrap()
        .to_vec()
}

fn native(device_id: &str) -> Principal {
    Principal::Native {
        device_id: device_id.into(),
    }
}

// ------------------------------------------------------------ statement

fn problem_name(problem: TextProblem) -> &'static str {
    match problem {
        TextProblem::Empty => "empty",
        TextProblem::TooLong => "too_long",
        TextProblem::ControlCharacter => "control_character",
        TextProblem::HiddenCharacter => "hidden_character",
        TextProblem::OtherSpace => "other_space",
        TextProblem::BlankAfterBackslash => "blank_after_backslash",
    }
}

/// What the person reads is what runs.
#[test]
fn the_vectors_texts() {
    let v = vectors();
    for case in all(&v["texts"]) {
        let problem = check_text(s(&case["text"])).err().map(problem_name);
        assert_eq!(problem, case["problem"].as_str(), "{}", case["name"]);
    }
    assert_eq!(all(&v["texts"]).len(), 164);
}

/// Every character there is that shows as nothing or as a space is refused
/// between a space and a `#`, so what looks like a comment is one.
#[test]
fn nothing_unseen_stands_before_a_comments_sign() {
    let mut refused = 0;
    let unseen = atem_client::identity::is_blank_like;
    for c in ('\u{80}'..=char::MAX).filter(|c| unseen(*c)) {
        let problem = check_text(&format!("echo done {c}# ; echo RAN")).unwrap_err();
        let control = problem == TextProblem::ControlCharacter;
        assert_eq!(control, c.is_control(), "{c:?}");
        refused += 1;
    }
    assert!(refused > 4000, "the reserved ones too: {refused}");
}

/// Every statement of the vectors: the builder writes its bytes, the reader
/// reads its fields, its signer's signature is the file's (Ed25519 and
/// RFC 6979 are deterministic) and the host takes it.
#[test]
fn the_vectors_statements() {
    let v = vectors();
    let list = device_list();
    for case in all(&v["statements"]) {
        let name = s(&case["name"]);
        let command = command_of(&case["fields"]);
        let vector = signed_in(case);
        let request = command_request(&list, command.clone()).unwrap();
        assert_eq!(request.statement(), &command, "{name}");
        assert_eq!(request.bytes(), vector.statement, "{name}");
        assert_eq!(Command::parse(&vector.statement).as_ref(), Ok(&command));
        let key = KeyId::new(&command.signer);
        let signature = keys().sign(&key, request.signing_input()).unwrap();
        assert_eq!(request.finish(&signature).as_ref(), Ok(&vector), "{name}");
        let judged = verify_command(&list, &native(&command.signer), HOST, CHANNEL, &vector);
        assert_eq!(judged, Ok(command), "{name}");
    }
    assert_eq!(all(&v["statements"]).len(), 8);
}

#[test]
fn the_vectors_statements_the_reader_refuses() {
    let v = vectors();
    for case in all(&v["parse_refused"]) {
        let read = Command::parse(&unhex(&case["statement"]));
        assert_eq!(read, Err(s(&case["why"])), "{}", case["name"]);
    }
    assert_eq!(all(&v["parse_refused"]).len(), 38);
}

/// Refused before the person is asked.
#[test]
fn the_vectors_requests_the_builder_refuses() {
    let v = vectors();
    for case in all(&v["requests_refused"]) {
        let built = command_request(&list_of(case), command_of(&case["fields"]));
        assert_eq!(
            words(built.unwrap_err()),
            expected(case),
            "{}",
            case["name"]
        );
    }
    assert_eq!(all(&v["requests_refused"]).len(), 12);
}

#[test]
fn the_vectors_statements_the_host_refuses() {
    let v = vectors();
    for case in all(&v["verify_refused"]) {
        let device_id = s(&case["principal"]["device_id"]).to_owned();
        let principal = match s(&case["principal"]["kind"]) {
            "native" => Principal::Native { device_id },
            _ => Principal::Service { device_id },
        };
        let (host_id, channel_id) = (s(&case["host_id"]), s(&case["channel_id"]));
        let list = list_of(case);
        let judged = verify_command(&list, &principal, host_id, channel_id, &signed_in(case));
        assert_eq!(
            words(judged.unwrap_err()),
            expected(case),
            "{}",
            case["name"]
        );
    }
    assert_eq!(all(&v["verify_refused"]).len(), 23);
}

/// Both count from the channel's welcome: a statement is taken for five
/// minutes after it was built, and not from an app far ahead of the host.
#[test]
fn the_vectors_ages() {
    let v = vectors();
    for case in all(&v["ages"]) {
        let command = Command {
            age_ms: case["age_ms"].as_u64().unwrap(),
            ..run("mgr-1", "ls")
        };
        let judged = command.check_age(case["elapsed_ms"].as_u64().unwrap());
        let want = case["code"].as_str().map(|_| expected(case));
        assert_eq!(judged.err().map(words), want, "{}", case["name"]);
    }
    assert_eq!(all(&v["ages"]).len(), 8);
    assert_eq!((MAX_DELAY_MS, MAX_AHEAD_MS), (300_000, 30_000));
}

/// A signature with either S is finished with the low one; one of another key
/// or of other bytes isn't taken.
#[test]
fn finish_takes_only_the_signers_signature_of_these_bytes() {
    let request = command_request(&device_list(), run("mgr-1", "ls")).unwrap();
    let good = signed(&run("mgr-1", "ls"));
    assert_eq!(request.finish(&high_s(&good.signature)), Ok(good.clone()));
    for bad in [
        signed_by(&run("mgr-1", "ls"), "viewer-1").signature,
        signed(&run("mgr-1", "ls -l")).signature,
        good.signature[..63].to_vec(),
        Vec::new(),
    ] {
        assert_eq!(request.finish(&bad), Err(Refusal::SignatureDoesntFit));
    }
}

/// The rights are those of the list's head: a device that may only view now
/// runs nothing, whatever it signed before; and a browser runs nothing.
#[test]
fn the_rights_are_those_of_the_lists_head() {
    let command = run("viewer-1", "ls");
    let signed = signed(&command);
    let judge = |list: &Membership| {
        let principal = native("viewer-1");
        verify_command(list, &principal, HOST, CHANNEL, &signed)
    };
    assert_eq!(judge(&device_list()), Ok(command));
    let demoted = list_with_a_viewer(&keys());
    assert_eq!(judge(&demoted), Err(Refusal::NeedsControl));
    let browser = Principal::Browser {
        grant_id: ID.into(),
        grant_hash: Hash32([0; 32]),
    };
    assert_eq!(
        verify_command(&device_list(), &browser, HOST, CHANNEL, &signed),
        Err(Refusal::SignatureDoesntFit)
    );
}

#[test]
fn a_request_without_a_statement_needs_control_and_the_switch_manage() {
    let list = device_list();
    let rights = |list: &Membership, device, manage| check_rights(list, &native(device), manage);
    assert_eq!(rights(&list, "viewer-1", false), Ok(()));
    assert_eq!(rights(&list, "viewer-1", true), Err(Refusal::NeedsManage));
    // What needs no signature needs no P-256 key.
    assert_eq!(rights(&list, "mgr-ed", true), Ok(()));
    assert_eq!(rights(&list, "mgr-old", true), Err(Refusal::NeedsControl));
    assert_eq!(
        rights(&list_with_a_viewer(&keys()), "viewer-1", false),
        Err(Refusal::NeedsControl)
    );
    assert_eq!(
        rights(&frozen_list(), "mgr-1", false),
        Err(Refusal::NeedsControl)
    );
    let service = Principal::Service {
        device_id: "svc-1".into(),
    };
    assert_eq!(
        check_rights(&list, &service, false),
        Err(Refusal::NeedsControl)
    );
}

// ------------------------------------------------------ `!` in the chat

/// Its first character that isn't blank is `!`, whatever kind of blank: what
/// isn't a `!` command may go to the agent as an ordinary message.
#[test]
fn what_is_a_chat_command() {
    for text in [
        "!ls",
        "!",
        "!!",
        " !ls",
        "\n\t!ls",
        "\u{feff}!ls",
        "\u{a0}\u{200b} !ls",
    ] {
        assert!(is_chat_command(text), "{text:?}");
    }
    for text in [
        "",
        " ",
        "ls",
        "ls !",
        "/config",
        "\\!ls",
        "\u{ff01}ls",
        "\u{1b}!ls",
    ] {
        assert!(!is_chat_command(text), "{text:?}");
    }
}

/// A command's text first, then the page's three; the first one broken is told.
#[test]
fn a_chat_commands_text() {
    for text in ["!ls", "!!", "! ls -l", "!echo naïve\tx", "!ls "] {
        assert_eq!(check_chat_text(text), Ok(()), "{text:?}");
        let command = chat("mgr-1", text);
        assert_eq!(Command::parse(&command.encode()), Ok(command), "{text:?}");
    }
    for (text, why) in [
        ("", "text is empty"),
        (" \n", "a ! command starts with the !"),
        ("ls\u{1b}", "text has a control character"),
        ("!ls\r\n", "text has a control character"),
        ("\u{feff}!ls", "text has a hidden character"),
        ("ls", "a ! command starts with the !"),
        (" !ls", "a ! command starts with the !"),
        ("\u{ff01}ls", "a ! command starts with the !"),
        ("!", "a ! command is empty"),
        ("! \t", "a ! command is empty"),
        ("!\n", "a ! command is empty"),
        ("!ls\npwd", "a command is one line"),
        ("!ls\n", "a command is one line"),
    ] {
        assert_eq!(check_chat_text(text), Err(why), "{text:?}");
        let command = chat("mgr-1", text);
        assert_eq!(Command::parse(&command.encode()), Err(why), "{text:?}");
        let built = command_request(&device_list(), command);
        assert_eq!(built.unwrap_err(), Refusal::Invalid(why), "{text:?}");
    }
}

/// The payload of `signed`'s submit, `text` its prompt.
fn payload(text: &str, signed: &SignedStatement) -> Value {
    json!({"text": text, "command": {
        "statement": STANDARD.encode(&signed.statement),
        "signature": STANDARD.encode(&signed.signature),
    }})
}

/// What the submit itself breaks, in the order it is told.
#[test]
fn the_submit_of_a_chat_command() {
    let statement = signed(&chat("mgr-1", "!ls"));
    let good = payload("!ls", &statement);
    assert_eq!(read_chat_command(&good, false, true), Ok(Some(statement)));
    // A service or a browser grant has nobody to ask.
    let alone = json!({"text": "!ls"});
    assert_eq!(read_chat_command(&alone, false, false), Ok(None));
    let confirmation = Err("a ! command needs its confirmation");
    assert_eq!(read_chat_command(&alone, false, true), confirmation);

    let with = |fields: &[(&str, Value)]| {
        let mut payload = good.clone();
        for (key, value) in fields {
            payload[*key] = value.clone();
        }
        payload
    };
    let of = |command: &Command| payload("!ls", &signed(command));
    let text = |text: &str| ("text", json!(text));
    let files = ("files", json!([ID]));
    let extra = json!({"statement": "", "signature": "", "more": ""});
    for (payload, deliver, why) in [
        (
            with(&[text("ls"), files.clone()]),
            true,
            "a ! command starts with the !",
        ),
        (
            with(&[text(" !ls")]),
            false,
            "a ! command starts with the !",
        ),
        (with(&[text("!")]), false, "a ! command is empty"),
        (with(&[text("!ls\npwd")]), false, "a command is one line"),
        (with(&[files]), true, "a ! command takes no files"),
        (with(&[]), true, "a ! command never waits"),
        (with(&[("command", extra)]), false, "command"),
        (
            with(&[("command", json!({"statement": "?", "signature": ""}))]),
            false,
            "statement",
        ),
        (
            of(&run("mgr-1", "!ls")),
            false,
            "the statement's kind isn't chat",
        ),
        (of(&on("mgr-1")), false, "the statement's kind isn't chat"),
    ] {
        for own_device in [true, false] {
            let read = read_chat_command(&payload, deliver, own_device);
            assert_eq!(read, Err(why), "{payload}");
        }
    }
}

/// The statement of a `!` command counts for the submit it says and for no
/// other, and one kind never for another.
#[test]
fn a_chat_statement_fits_its_submit_only() {
    let list = device_list();
    let asked = ChatSubmit {
        request_id: RUN,
        session_id: SES,
        process_gen: GEN,
        text: "!ls",
    };
    let judge = |command: &Command, submit: &ChatSubmit<'_>| {
        let principal = native(&command.signer);
        verify_chat_command(&list, &principal, HOST, CHANNEL, &signed(command), submit)
    };
    // `control` is enough, as for a run.
    for signer in ["mgr-1", "viewer-1"] {
        let command = chat(signer, "!ls");
        assert_eq!(judge(&command, &asked), Ok(command));
    }
    let command = chat("mgr-1", "!ls");
    let unfit = Err(Refusal::SignatureDoesntFit);
    for other in [
        ChatSubmit {
            request_id: OTHER_RUN,
            ..asked
        },
        ChatSubmit {
            session_id: OTHER_SES,
            ..asked
        },
        ChatSubmit {
            process_gen: ID,
            ..asked
        },
        ChatSubmit {
            text: "!ls ",
            ..asked
        },
        ChatSubmit {
            text: "!ls -l",
            ..asked
        },
    ] {
        assert_eq!(judge(&command, &other), unfit, "{other:?}");
    }
    // The CMD tab's, with the same text; and this one as the CMD tab's.
    assert_eq!(judge(&run("mgr-1", "!ls"), &asked), unfit);
    assert_eq!(judge(&on("mgr-1"), &asked), unfit);
    let message = |op: &str, command: &Command| {
        let signed = signed(command);
        json!({"type": "session", "data": {"v": 1, "op": op, "id": ID,
            "statement": STANDARD.encode(&signed.statement),
            "signature": STANDARD.encode(&signed.signature)}})
    };
    let read = CommandsRequest::decode(message("command_run", &command).to_string().as_bytes());
    assert_eq!(read, Err("the statement's kind isn't run"));
    let mut set = message("commands_set", &command);
    set["data"]["on"] = json!(true);
    let read = CommandsRequest::decode(set.to_string().as_bytes());
    assert_eq!(read, Err("the statement's kind isn't on"));
    // Every check of a run's statement is this one's too.
    let elsewhere = Command {
        channel_id: "f".repeat(32),
        ..command.clone()
    };
    assert_eq!(judge(&elsewhere, &asked), unfit);
    let service = Principal::Service {
        device_id: "svc-1".into(),
    };
    let signed = signed(&command);
    let judged = verify_chat_command(&list, &service, HOST, CHANNEL, &signed, &asked);
    assert_eq!(judged, unfit);
    let viewer = chat("viewer-1", "!ls");
    let judged = verify_chat_command(
        &list_with_a_viewer(&keys()),
        &native("viewer-1"),
        HOST,
        CHANNEL,
        &signed_by(&viewer, "viewer-1"),
        &asked,
    );
    assert_eq!(judged, Err(Refusal::NeedsControl));
}

#[test]
fn a_refusal_is_a_session_error() {
    for (refusal, code, detail) in [
        (
            Refusal::Invalid("text is empty"),
            "invalid_request",
            "text is empty",
        ),
        (Refusal::NeedsControl, "forbidden", "needs control"),
        (Refusal::NeedsManage, "forbidden", "needs manage"),
        (
            Refusal::SignatureDoesntFit,
            "forbidden",
            "the signature doesn't fit",
        ),
        (
            Refusal::TooLongAgo,
            "stale_target",
            "confirmed too long ago",
        ),
        (
            Refusal::TimeDoesntFit,
            "stale_target",
            "its time doesn't fit",
        ),
    ] {
        let error = refusal.to_error(Some(ID));
        assert_eq!(
            (
                error.code.as_str(),
                error.detail.as_deref(),
                error.re.as_deref()
            ),
            (code, Some(detail), Some(ID))
        );
    }
}

// ------------------------------------------------------------- messages

fn requests() -> Vec<(CommandsRequest, Value)> {
    let b64 = |b: &[u8]| STANDARD.encode(b);
    let (on, ls) = (signed(&on("mgr-1")), signed(&run("mgr-1", "ls")));
    let id = || ID.to_owned();
    vec![
        (
            CommandsRequest::Set {
                id: id(),
                on: Some(on.clone()),
            },
            json!({"v": 1, "op": "commands_set", "id": ID, "on": true,
                "statement": b64(&on.statement), "signature": b64(&on.signature)}),
        ),
        (
            CommandsRequest::Set { id: id(), on: None },
            json!({"v": 1, "op": "commands_set", "id": ID, "on": false}),
        ),
        (
            CommandsRequest::Open {
                id: id(),
                session_id: Some(SES.into()),
            },
            json!({"v": 1, "op": "command_open", "id": ID, "session_id": SES}),
        ),
        (
            CommandsRequest::Open {
                id: id(),
                session_id: None,
            },
            json!({"v": 1, "op": "command_open", "id": ID, "session_id": null}),
        ),
        (
            CommandsRequest::Run {
                id: id(),
                signed: ls.clone(),
            },
            json!({"v": 1, "op": "command_run", "id": ID,
                "statement": b64(&ls.statement), "signature": b64(&ls.signature)}),
        ),
        (
            CommandsRequest::Stop {
                id: id(),
                session_id: SES.into(),
                run_id: RUN.into(),
            },
            json!({"v": 1, "op": "command_stop", "id": ID, "session_id": SES, "run_id": RUN}),
        ),
        (
            CommandsRequest::Read {
                id: id(),
                session_id: SES.into(),
                run_id: RUN.into(),
                from: 7,
            },
            json!({"v": 1, "op": "command_read", "id": ID, "session_id": SES, "run_id": RUN,
                "from": 7}),
        ),
    ]
}

fn message(data: Value) -> Value {
    json!({"type": "session", "data": data})
}

fn bytes(message: &Value) -> Vec<u8> {
    message.to_string().into_bytes()
}

#[test]
fn the_feature_and_who_may_send_the_requests() {
    assert!(commands_allowed(&[COMMANDS_FEATURE.to_owned()]));
    assert!(!commands_allowed(&["host.creds".to_owned()]));
    for (request, data) in requests() {
        assert!(CommandsRequest::is_op(request.op()));
        assert_eq!(Need::of_request("session", &data), Ok(Need::Command));
    }
    // What the host sends is no request.
    for op in ["commands", "command", "command_runs", "command_text"] {
        assert!(!CommandsRequest::is_op(op));
        assert!(Need::of_request("session", &json!({"op": op})).is_err());
    }
}

#[test]
fn each_request_is_written_and_read() {
    for (request, data) in requests() {
        let message = message(data);
        assert_eq!(request.to_json(), message);
        assert_eq!(request.id(), ID);
        assert_eq!(CommandsRequest::decode(&bytes(&message)), Ok(request));
        assert_eq!(Incoming::parse(&bytes(&message)), Ok(Incoming::Other));
    }
}

/// Every message of the vectors, read and written back whole, or refused with
/// its reason.
#[test]
fn the_vectors_messages() {
    let v = vectors();
    for case in all(&v["requests"]) {
        let read = CommandsRequest::decode(&bytes(&case["message"]));
        let request = read.unwrap_or_else(|why| panic!("{}: {why}", case["name"]));
        assert_eq!(request.to_json(), case["message"], "{}", case["name"]);
    }
    for case in all(&v["requests_malformed"]) {
        let read = CommandsRequest::decode(&bytes(&case["message"]));
        assert_eq!(read, Err(s(&case["why"])), "{}", case["name"]);
    }
    for case in all(&v["read"]) {
        let read = Incoming::parse(&bytes(&case["message"]));
        let written = match read.unwrap_or_else(|why| panic!("{}: {why}", case["name"])) {
            Incoming::Commands(message) => message.to_json(),
            Incoming::Command(message) => message.to_json(),
            Incoming::CommandRuns(message) => message.to_json(),
            Incoming::CommandText(message) => message.to_json(),
            other => panic!("{}: {other:?}", case["name"]),
        };
        assert_eq!(written, case["message"], "{}", case["name"]);
    }
    for case in all(&v["refused"]) {
        let read = Incoming::parse(&bytes(&case["message"]));
        assert_eq!(read, Err(s(&case["why"])), "{}", case["name"]);
    }
    let counts = ["requests", "requests_malformed", "read", "refused"].map(|k| all(&v[k]).len());
    assert_eq!(counts, [8, 20, 17, 39]);
    // A number above 2^53-1 is no strict JSON.
    for case in all(&v["not_strict"]) {
        let plain = s(&case["message_json"]).as_bytes();
        let refused = match s(&case["sender"]) {
            "app" => CommandsRequest::decode(plain).err(),
            _ => Incoming::parse(plain).err(),
        };
        assert_eq!(refused, Some("not strict JSON"), "{}", case["name"]);
    }
    assert_eq!(all(&v["not_strict"]).len(), 4);
}

fn a_run(run_id: &str, state: RunState) -> Run {
    Run {
        run_id: run_id.into(),
        device_id: "mgr-1".into(),
        text: "ls".into(),
        started_at: 1_793_264_005_000,
        ended_at: (state != RunState::Running).then_some(1_793_264_006_000),
        elapsed_ms: 1_000,
        state,
        size: 12,
    }
}

/// Each of the host's messages, written, read back, and taken only for its
/// own request.
#[test]
fn each_answer_is_read_for_its_request() {
    let requests: Vec<_> = requests().into_iter().map(|(request, _)| request).collect();
    let [set_on, set_off, open, close, run, stop, read] = &requests[..] else {
        panic!("seven requests");
    };
    let answered = |answers: &dyn Fn(&CommandsRequest) -> bool| -> Vec<&'static str> {
        requests
            .iter()
            .filter(|request| answers(request))
            .map(CommandsRequest::op)
            .collect()
    };
    let parsed = |message: Value| Incoming::parse(&bytes(&message)).unwrap();

    let commands = Commands::new(Some(ID), true);
    assert_eq!(
        parsed(commands.to_json()),
        Incoming::Commands(commands.clone())
    );
    assert!(commands.answers(set_on) && commands.answers(set_off));
    assert_eq!(answered(&|r| commands.answers(r)).len(), 2);
    assert!(!Commands::new(Some(OTHER_ID), true).answers(set_on));
    assert!(!Commands::new(None, true).answers(set_on));

    let changed = CommandChanged::new(Some(ID), SES, a_run(RUN, RunState::Running)).unwrap();
    assert_eq!(
        parsed(changed.to_json()),
        Incoming::Command(Box::new(changed.clone()))
    );
    assert!(changed.answers(run) && changed.answers(stop));
    assert_eq!(answered(&|r| changed.answers(r)).len(), 2);
    for other in [
        CommandChanged::new(None, SES, a_run(RUN, RunState::Running)),
        CommandChanged::new(Some(OTHER_ID), SES, a_run(RUN, RunState::Running)),
        CommandChanged::new(Some(ID), OTHER_SES, a_run(RUN, RunState::Running)),
        CommandChanged::new(Some(ID), SES, a_run(OTHER_RUN, RunState::Running)),
    ] {
        let other = other.unwrap();
        assert!(!other.answers(run) && !other.answers(stop));
    }
    // A run with another text or from another device than the statement's
    // isn't what was signed. A stop names neither.
    for other in [
        Run {
            text: "ls -l".into(),
            ..a_run(RUN, RunState::Running)
        },
        Run {
            device_id: "viewer-1".into(),
            ..a_run(RUN, RunState::Running)
        },
    ] {
        let other = CommandChanged::new(Some(ID), SES, other).unwrap();
        assert!(!other.answers(run) && other.answers(stop));
    }

    let runs = vec![
        a_run(RUN, RunState::Exited(101)),
        a_run(OTHER_RUN, RunState::Running),
    ];
    let runs = CommandRuns::new(ID, Some(SES), runs).unwrap();
    assert_eq!(
        parsed(runs.to_json()),
        Incoming::CommandRuns(Box::new(runs.clone()))
    );
    assert!(runs.answers(open));
    assert_eq!(answered(&|r| runs.answers(r)).len(), 1);
    assert!(
        CommandRuns::new(ID, None, Vec::new())
            .unwrap()
            .answers(close)
    );

    let text = CommandText::new(ID, RUN, 9, "héllo\n".into()).unwrap();
    assert_eq!(text.next, 16, "bytes, not characters");
    assert_eq!(
        parsed(text.to_json()),
        Incoming::CommandText(Box::new(text.clone()))
    );
    assert!(text.answers(read), "from 9 on, asked from 7: two left out");
    assert_eq!(answered(&|r| text.answers(r)).len(), 1);
    assert!(
        !CommandText::new(ID, RUN, 6, "x".into())
            .unwrap()
            .answers(read)
    );
    assert!(
        !CommandText::new(ID, OTHER_RUN, 7, "x".into())
            .unwrap()
            .answers(read)
    );
}

/// The host's builders make nothing an app would refuse.
#[test]
fn the_hosts_builders_keep_the_readers_rules() {
    for state in [
        RunState::Running,
        RunState::Exited(0),
        RunState::Stopped,
        RunState::TimedOut,
        RunState::Failed,
    ] {
        assert!(CommandChanged::new(None, SES, a_run(RUN, state)).is_ok());
    }
    let ended_while_running = Run {
        ended_at: Some(1),
        ..a_run(RUN, RunState::Running)
    };
    assert_eq!(
        CommandChanged::new(None, SES, ended_while_running),
        Err("ended_at")
    );
    let ids = |n: usize| -> Vec<Run> {
        (0..n)
            .map(|i| {
                let id = format!("aaaaaaaa-0000-4000-8000-{i:012x}");
                a_run(&id, RunState::Stopped)
            })
            .collect()
    };
    assert!(CommandRuns::new(ID, Some(SES), ids(MAX_RUNS)).is_ok());
    assert_eq!(
        CommandRuns::new(ID, Some(SES), ids(MAX_RUNS + 1)),
        Err("runs")
    );
    assert_eq!(CommandRuns::new(ID, None, ids(1)), Err("runs"));
    let text = |len: usize| CommandText::new(ID, RUN, 0, "x".repeat(len));
    assert!(text(MAX_READ_BYTES).is_ok());
    assert_eq!(text(MAX_READ_BYTES + 1), Err("text"));
    assert_eq!(
        CommandText::new(ID, RUN, 0, "\u{1b}[0m".into()),
        Err("text")
    );
}
