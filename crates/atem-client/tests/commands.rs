//! The owner's commands (session-v1 R9.19) through the public API: the
//! statement and its text rule, the app's request, the host's verifier and
//! its order, the five requests with their answers and events, and who may
//! send them. The ops over a channel are in `tests/client_e2e.rs`
//! (`commands_ops`).
mod support;

use atem_client::account_key::SignedStatement;
use atem_client::channel::Principal;
use atem_client::commands::{
    Command, CommandKind, CommandRequest, CommandRun, MAX_TEXT_BYTES, Refusal, check_rights,
    check_text, command_request, verify_command,
};
use atem_client::encoding::{Hash32, enc};
use atem_client::membership::{Action, Entry, HostNow, Membership, Role, RolesChange, sign_entry};
use atem_client::principal::Need;
use atem_client::provider::sign;
use atem_client::session::commands::{
    COMMANDS_FEATURE, CommandChanged, CommandRuns, CommandText, Commands, CommandsRequest,
    MAX_READ_BYTES, MAX_RUNS, Run, RunState, commands_allowed,
};
use atem_client::session::r9::Incoming;
use atem_client::{KeyId, KeyProvider, SoftwareKeys};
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
        kind: CommandKind::On,
    }
}

fn run(signer: &str, text: &str) -> Command {
    Command {
        kind: CommandKind::Run(CommandRun {
            session_id: SES.into(),
            process_gen: GEN.into(),
            run_id: RUN.into(),
            text: text.into(),
        }),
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

/// The host's verdict on `signed`, which came over `device`'s channel.
fn judge(list: &Membership, device: &str, signed: &SignedStatement) -> Result<Command, Refusal> {
    verify_command(list, &native(device), HOST, CHANNEL, signed)
}

// ------------------------------------------------------------ statement

#[test]
fn a_statement_reads_back_as_it_was_written() {
    for command in [on("mgr-1"), run("viewer-1", "git log\t-1\ncargo test é")] {
        let bytes = command.encode();
        assert_eq!(command.signing_input().as_bytes(), bytes);
        assert_eq!(Command::parse(&bytes), Ok(command));
    }
}

/// Its fields' bytes, and `on`'s four empty ones.
#[test]
fn the_fields_are_in_the_contracts_order() {
    assert_eq!(
        run("mgr-1", "ls").encode(),
        enc(&[
            b"atem-command-v1",
            b"acct-1",
            b"mgr-1",
            HOST.as_bytes(),
            CHANNEL.as_bytes(),
            b"run",
            SES.as_bytes(),
            GEN.as_bytes(),
            RUN.as_bytes(),
            b"ls",
        ])
    );
    assert_eq!(
        on("mgr-1").encode(),
        enc(&[
            b"atem-command-v1",
            b"acct-1",
            b"mgr-1",
            HOST.as_bytes(),
            CHANNEL.as_bytes(),
            b"on",
            b"",
            b"",
            b"",
            b"",
        ])
    );
}

/// What the person reads is what runs.
#[test]
fn the_texts_rule() {
    for text in [
        "a",
        "one\ntwo\tthree",
        "naïve 日本 \u{1F680}",
        "\u{200E}",
        &"x".repeat(MAX_TEXT_BYTES),
    ] {
        assert_eq!(check_text(text), Ok(()));
    }
    assert_eq!(check_text(""), Err("text is empty"));
    assert_eq!(
        check_text(&"é".repeat(MAX_TEXT_BYTES / 2 + 1)),
        Err("text is over 16 KiB")
    );
    for c in ['\0', '\r', '\u{1b}', '\u{7f}', '\u{85}'] {
        assert_eq!(
            check_text(&format!("ls{c}")),
            Err("text has a control character"),
            "{c:?}"
        );
    }
    for c in ('\u{202A}'..='\u{202E}').chain('\u{2066}'..='\u{2069}') {
        assert_eq!(
            check_text(&format!("ls{c}")),
            Err("text has a character that changes the reading direction"),
            "{c:?}"
        );
    }
}

// -------------------------------------------------------------- the app

#[test]
fn a_request_is_signed_and_verifies_at_the_host() {
    let list = device_list();
    for command in [
        on("mgr-1"),
        on("mgr-ed"),
        run("mgr-ed", "make"),
        run("viewer-1", "make test"),
    ] {
        let request = command_request(&list, command.clone()).unwrap();
        assert_eq!(request.statement(), &command);
        assert_eq!(request.bytes(), command.encode());
        let signature = keys()
            .sign(&KeyId::new(&command.signer), request.signing_input())
            .unwrap();
        // A device's signature has either S; the finished one a low S.
        let signed = request.finish(&signature).unwrap();
        assert_eq!(signed.statement, request.bytes());
        assert_eq!(judge(&list, &command.signer, &signed), Ok(command));
    }
}

/// Refused before the person is asked.
#[test]
fn the_request_is_refused_as_the_host_would_refuse_it() {
    let list = device_list();
    let refused =
        |list: &Membership, command| command_request(list, command).map(|_| ()).unwrap_err();
    assert_eq!(
        refused(&list, run("mgr-1", "ls\u{202E}")),
        Refusal::Invalid("text has a character that changes the reading direction")
    );
    assert_eq!(refused(&list, on("viewer-1")), Refusal::NeedsManage);
    assert_eq!(refused(&list, run("mgr-old", "ls")), Refusal::NeedsControl);
    assert_eq!(
        refused(&frozen_list(), run("mgr-1", "ls")),
        Refusal::SignatureDoesntFit
    );
    let elsewhere = Command {
        account: "acct-2".into(),
        ..run("mgr-1", "ls")
    };
    assert_eq!(refused(&list, elsewhere), Refusal::SignatureDoesntFit);
}

#[test]
fn finish_takes_only_the_signers_signature_of_these_bytes() {
    let request: CommandRequest = command_request(&device_list(), run("mgr-1", "ls")).unwrap();
    for bad in [
        signed_by(&run("mgr-1", "ls"), "viewer-1").signature,
        signed(&run("mgr-1", "ls -l")).signature,
        vec![1; 64],
        vec![1; 63],
        Vec::new(),
    ] {
        assert_eq!(request.finish(&bad), Err(Refusal::SignatureDoesntFit));
    }
}

// ------------------------------------------------------------- the host

/// Each check alone.
#[test]
fn the_host_refuses_each_thing_that_isnt_right() {
    let list = device_list();
    let ls = run("mgr-1", "ls");
    assert_eq!(judge(&list, "mgr-1", &signed(&ls)), Ok(ls.clone()));
    // Another device's statement on this channel, signed right.
    assert_eq!(
        judge(&list, "viewer-1", &signed(&ls)),
        Err(Refusal::SignatureDoesntFit)
    );
    for principal in [
        Principal::Service {
            device_id: "mgr-1".into(),
        },
        Principal::Browser {
            grant_id: "3f2a9c4e-8b1d-4e6f-9a7b-2c5d8e1f4a6b".into(),
            grant_hash: Hash32([0; 32]),
        },
    ] {
        assert_eq!(
            verify_command(&list, &principal, HOST, CHANNEL, &signed(&ls)),
            Err(Refusal::SignatureDoesntFit)
        );
    }
    assert_eq!(
        judge(&frozen_list(), "mgr-1", &signed(&ls)),
        Err(Refusal::SignatureDoesntFit)
    );
    // The rights at the head it is judged at.
    let viewer = signed(&run("viewer-1", "ls"));
    assert!(judge(&list, "viewer-1", &viewer).is_ok());
    assert_eq!(
        judge(&list_with_a_viewer(&keys()), "viewer-1", &viewer),
        Err(Refusal::NeedsControl)
    );
    assert_eq!(
        judge(&list, "viewer-1", &signed(&on("viewer-1"))),
        Err(Refusal::NeedsManage)
    );
    for gone in ["mgr-old", "svc-1", "mgr-new"] {
        assert_eq!(
            judge(&list, gone, &signed(&run(gone, "ls"))),
            Err(Refusal::NeedsControl),
            "{gone}"
        );
    }
    // The signature: another key's, of another text, and with a high S.
    let mut other_text = signed(&ls);
    other_text.statement = run("mgr-1", "ls -l").encode();
    let mut high = signed(&ls);
    high.signature = high_s(&high.signature);
    for bad in [signed_by(&ls, "mgr-ed"), other_text, high] {
        assert_eq!(
            judge(&list, "mgr-1", &bad),
            Err(Refusal::SignatureDoesntFit)
        );
    }
    // Signed right, for another account, host or channel.
    for elsewhere in [
        Command {
            account: "acct-2".into(),
            ..ls.clone()
        },
        Command {
            host_id: "dev-2".into(),
            ..ls.clone()
        },
        Command {
            channel_id: CHANNEL.replace('0', "1"),
            ..ls.clone()
        },
    ] {
        assert_eq!(
            judge(&list, "mgr-1", &signed(&elsewhere)),
            Err(Refusal::SignatureDoesntFit)
        );
    }
}

/// Of two things that are wrong, the one that is checked first is the one
/// named.
#[test]
fn the_hosts_checks_come_in_their_order() {
    let list = device_list();
    let forged = |command: &Command| SignedStatement {
        statement: command.encode(),
        signature: vec![1; 64],
    };
    // The reader's rules, before the channel's device.
    let bad_text = forged(&run("mgr-new", ""));
    assert_eq!(
        judge(&list, "mgr-1", &bad_text),
        Err(Refusal::Invalid("text is empty"))
    );
    // The channel's device, before the signer's rights.
    assert_eq!(
        judge(&list, "mgr-1", &forged(&run("mgr-old", "ls"))),
        Err(Refusal::SignatureDoesntFit)
    );
    // The rights, before the signature.
    assert_eq!(
        judge(&list, "mgr-old", &forged(&run("mgr-old", "ls"))),
        Err(Refusal::NeedsControl)
    );
    assert_eq!(
        judge(&list, "viewer-1", &forged(&on("viewer-1"))),
        Err(Refusal::NeedsManage)
    );
    // `control`, before `manage`.
    assert_eq!(
        judge(&list, "mgr-old", &forged(&on("mgr-old"))),
        Err(Refusal::NeedsControl)
    );
}

#[test]
fn a_request_without_a_statement_needs_control_and_the_switch_manage() {
    let list = device_list();
    let rights = |list: &Membership, device, manage| check_rights(list, &native(device), manage);
    assert_eq!(rights(&list, "viewer-1", false), Ok(()));
    assert_eq!(rights(&list, "viewer-1", true), Err(Refusal::NeedsManage));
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
    use base64::Engine;
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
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

/// A statement goes with the request of its kind only, and its reader's
/// reason is the request's.
#[test]
fn a_statement_goes_with_its_kind() {
    let (on, ls) = (signed(&on("mgr-1")), signed(&run("mgr-1", "ls")));
    let decode = |request: CommandsRequest| CommandsRequest::decode(&bytes(&request.to_json()));
    let run_with = |signed| CommandsRequest::Run {
        id: ID.into(),
        signed,
    };
    assert_eq!(decode(run_with(on)), Err("the statement's kind isn't run"));
    assert_eq!(
        decode(CommandsRequest::Set {
            id: ID.into(),
            on: Some(ls)
        }),
        Err("the statement's kind isn't on")
    );
    assert_eq!(
        decode(run_with(signed(&run("mgr-1", "ls\r")))),
        Err("text has a control character")
    );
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
