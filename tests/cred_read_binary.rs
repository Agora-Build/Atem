//! `atem cred get` and `atem cred list`, the real binary end to end
//! (e2e-encryption.md "Reading", "Commands"): a temp profile paired and
//! verified as the vectors' device `dev-1`, the vectors' device list
//! pinned, a real `atem cred-agent` unlocked with `dev-1`'s keys, and the
//! Station's answers for the vectors' reads (made with the shared core's
//! builders) served over HTTP by a fake Station (`station_over_http`, at
//! the profile's `astation_relay_url`), or through the debug builds'
//! stand-in (`ATEM_TEST_CRED_STATION`). Each case's exit code, stdout (the
//! value, only on exit 0) and the floor `cred/cred_floors.json` keeps after
//! it are the vectors'; the steps before any read (pairing, verification,
//! the device list, the cred agent) give their own exit codes.
//!
//! The stand-in is compiled out of release builds (they always call the
//! Station over HTTP), so every test that needs it is ignored there and run
//! in a debug build (CI's "Run the debug-hook tests" step); the tests over
//! HTTP run in every build.
#![cfg(unix)]
mod support;

use serde_json::Value;
use support::Sandbox;
use support::cred_station::fake_http::{Answer, FakeHttp};
use support::cred_station::{
    self as cs, Ran, kept_floor, ready_host, run, run_http, run_over_http, scenario, start_agent,
    write_list, write_trust,
};

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

/// The value a case's scope holds for its name (any spelling).
fn value_of<'a>(case: &'a Value, scope: &str) -> &'a str {
    case["scopes"][scope]["entries"]
        .as_object()
        .unwrap()
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(s(&case["name"])))
        .map(|(_, v)| s(v))
        .unwrap()
}

/// The vectors' 11 `atem cred get` cases through the binary: the exit
/// code, the value on stdout alone, a reason on stderr otherwise, and a
/// value fetched only for the one returned.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "debug-only: the Station stand-in (ATEM_TEST_CRED_STATION)"
)]
fn the_vectors_cred_get_cases_through_the_binary() {
    let sandbox = Sandbox::new();
    let _agent = ready_host(&sandbox);
    let v = scenario::vectors();
    let account = scenario::Account::new();
    for case in v["cred_get"].as_array().unwrap() {
        let name = s(&case["case"]);
        // Each case's statements are signed afresh: another directory at
        // the same counter, which the floor kept by the case before would
        // refuse (as it should). Start each case at (0, none).
        write_trust(&sandbox.config(), None);
        let doc = scenario::case_doc(&account, &v, case);
        let project = s(&case["project"]);
        let (ran, fetched) = run(
            &sandbox,
            &["cred", "get", s(&case["name"]), "--project", project],
            &sandbox.home,
            Some(&doc),
        );
        let exit = case["expect"]["exit"].as_i64().unwrap();
        assert_eq!(i64::from(ran.code), exit, "{name}: {ran:?}");
        if exit == 0 {
            let scope = s(&case["expect"]["scope"]);
            // The value exactly: no newline on a pipe.
            assert_eq!(ran.stdout, value_of(case, scope), "{name}");
            assert_eq!(ran.stderr, "", "{name}");
            assert_eq!(
                fetched.iter().filter(|f| f.starts_with("row ")).count(),
                1,
                "{name}"
            );
        } else {
            assert_eq!(ran.stdout, "", "{name}");
            assert!(ran.stderr.starts_with("atem cred: "), "{name}: {ran:?}");
        }
        if let Some(scope) = case["expect"]["scope"].as_str()
            && exit == 3
        {
            assert!(
                ran.stderr.contains(&format!("the {scope} scope")),
                "{name}: {ran:?}"
            );
        }
    }
}

/// The current repository's `origin` names the project (no `--project`),
/// in any spelling of the remote; outside a repository only global is read.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "debug-only: the Station stand-in (ATEM_TEST_CRED_STATION)"
)]
fn the_current_repository_names_the_project() {
    let sandbox = Sandbox::new();
    let _agent = ready_host(&sandbox);
    let v = scenario::vectors();
    let account = scenario::Account::new();
    let repo = sandbox.home.join("DialF");
    std::fs::create_dir_all(&repo).unwrap();
    for args in [
        &["init", "-q"][..],
        &[
            "remote",
            "add",
            "origin",
            "git@github.com:Agora-Build/DialF.git",
        ],
    ] {
        let ok = std::process::Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .status()
            .unwrap()
            .success();
        assert!(ok, "git {args:?}");
    }
    // "not in the project's manifest: global": the project scope read first.
    let case = &v["cred_get"][1];
    let doc = scenario::case_doc(&account, &v, case);
    let (ran, fetched) = run(
        &sandbox,
        &["cred", "get", "openai_api_key"],
        &repo,
        Some(&doc),
    );
    assert_eq!((ran.code, ran.stdout.as_str()), (0, "sk-o"), "{ran:?}");
    let project = account
        .index
        .scope_hmac(
            &atem_client::credentials::Scope::project("github.com/agora-build/dialf").unwrap(),
        )
        .to_hex();
    assert!(
        fetched[1].starts_with(&format!("manifests {project},")),
        "{fetched:?}"
    );
    // Outside a repository: global only, the same value.
    let (ran, fetched) = run(
        &sandbox,
        &["cred", "get", "OPENAI_API_KEY"],
        &sandbox.home,
        Some(&doc),
    );
    assert_eq!((ran.code, ran.stdout.as_str()), (0, "sk-o"), "{ran:?}");
    assert!(!fetched[1].contains(&project), "{fetched:?}");
    // `--global` too; `--project` and `--global` together are refused.
    let (ran, _) = run(
        &sandbox,
        &["cred", "get", "OPENAI_API_KEY", "--global"],
        &repo,
        Some(&doc),
    );
    assert_eq!((ran.code, ran.stdout.as_str()), (0, "sk-o"), "{ran:?}");
    let (ran, _) = run(
        &sandbox,
        &["cred", "get", "X", "--global", "--project", "a/b"],
        &repo,
        Some(&doc),
    );
    // clap's own usage error: exit 2, told apart from "not found" by its
    // stderr.
    assert_eq!(ran.code, 2, "{ran:?}");
    assert!(ran.stderr.starts_with("error:"), "{ran:?}");
    let (ran, _) = run(
        &sandbox,
        &["cred", "get", "NOWHERE", "--global"],
        &repo,
        Some(&doc),
    );
    assert_eq!(ran.code, 2, "{ran:?}");
    assert_eq!(
        ran.stderr,
        "atem cred: NOWHERE not found in this project or global\n"
    );
}

/// The vectors' 13 whole reads through the binary: the floor each starts
/// from in `cred/state.json`, the exit code and the floor after.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "debug-only: the Station stand-in (ATEM_TEST_CRED_STATION)"
)]
fn the_vectors_whole_reads_through_the_binary() {
    let sandbox = Sandbox::new();
    let _agent = ready_host(&sandbox);
    let v = scenario::vectors();
    for case in v["reads"].as_array().unwrap() {
        let name = s(&case["case"]);
        write_trust(&sandbox.config(), Some(&case["floor"]));
        let doc = scenario::read_case_doc(&v, case);
        let (ran, _) = run(
            &sandbox,
            &[
                "cred",
                "get",
                "ANTHROPIC_API_KEY",
                "--project",
                "github.com/agora-build/dialf",
            ],
            &sandbox.home,
            Some(&doc),
        );
        let expect = &case["expect"];
        assert_eq!(
            i64::from(ran.code),
            expect["exit"].as_i64().unwrap(),
            "{name}: {ran:?}"
        );
        match expect.get("reason") {
            None => assert_eq!(ran.stdout, "sk-ant-test-dialf", "{name}"),
            Some(reason) => {
                assert_eq!(ran.stdout, "", "{name}");
                assert!(ran.stderr.contains(s(reason)), "{name}: {ran:?}");
            }
        }
        assert_eq!(
            kept_floor(&sandbox.config()),
            expect["floor_after"],
            "{name}"
        );
    }
}

/// `atem cred list`: names, scopes and versions, never a value, and no
/// value fetched.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "debug-only: the Station stand-in (ATEM_TEST_CRED_STATION)"
)]
fn a_listing_shows_names_never_values() {
    let sandbox = Sandbox::new();
    let _agent = ready_host(&sandbox);
    let v = scenario::vectors();
    let account = scenario::Account::new();
    let doc = scenario::case_doc(&account, &v, &v["resolve_anthropic"][0]);
    let repo = sandbox.home.join("dialf");
    std::fs::create_dir_all(&repo).unwrap();
    for args in [
        &["init", "-q"][..],
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/agora-build/dialf",
        ],
    ] {
        assert!(
            std::process::Command::new("git")
                .arg("-C")
                .arg(&repo)
                .args(args)
                .status()
                .unwrap()
                .success()
        );
    }
    let (ran, fetched) = run(&sandbox, &["cred", "list"], &repo, Some(&doc));
    assert_eq!(ran.code, 0, "{ran:?}");
    assert!(
        fetched.iter().all(|f| !f.starts_with("row ")),
        "{fetched:?}"
    );
    for value in [
        "sk-ant-test-dialf",
        "sk-ant-test-global",
        "gateway.example.com",
    ] {
        assert!(
            !ran.stdout.contains(value) && !ran.stderr.contains(value),
            "{ran:?}"
        );
    }
    let rows: Vec<Vec<&str>> = ran
        .stdout
        .lines()
        .map(|l| l.split_whitespace().collect())
        .collect();
    assert_eq!(rows[0], ["NAME", "SCOPE", "VERSION"]);
    let mut listed = rows[1..].to_vec();
    listed.sort();
    assert_eq!(
        listed,
        [
            ["ANTHROPIC_API_KEY", "github.com/agora-build/dialf", "1"],
            ["ANTHROPIC_API_KEY", "global", "1"],
            ["ANTHROPIC_BASE_URL", "github.com/agora-build/dialf", "1"],
        ]
    );
}

fn get(sandbox: &Sandbox, doc: Option<&Value>) -> Ran {
    run(
        sandbox,
        &["cred", "get", "OPENAI_API_KEY", "--global"],
        &sandbox.home,
        doc,
    )
    .0
}

/// Before any read: not paired, not verified, no device list or one that
/// can't judge a signer is exit 5; a locked or absent cred agent exit 4,
/// at once and asking nothing without a terminal (no runtime started); the
/// Station unreachable (the stand-in's, or no Station listening over
/// HTTP) exit 1; a name outside the name rule exit 1.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "debug-only: the Station stand-in (ATEM_TEST_CRED_STATION)"
)]
fn the_steps_before_a_read_give_their_exit_codes() {
    let sandbox = Sandbox::new();
    let v = scenario::vectors();
    let account = scenario::Account::new();
    let doc = scenario::case_doc(&account, &v, &v["cred_get"][0]);
    let config = sandbox.config();
    let ran = get(&sandbox, Some(&doc));
    assert_eq!(ran.code, 5, "{ran:?}");
    assert!(ran.stderr.contains("atem pair"), "{ran:?}");
    support::profile::write_pairing(&config, cs::ASTATION, 1);
    let ran = get(&sandbox, Some(&doc));
    assert_eq!(ran.code, 5, "{ran:?}");
    assert!(ran.stderr.contains("isn't verified"), "{ran:?}");
    write_trust(&config, None);
    let ran = get(&sandbox, Some(&doc));
    assert_eq!(ran.code, 5, "{ran:?}");
    assert!(ran.stderr.contains("atem pair verify"), "{ran:?}");
    write_list(&config);
    let pairing = support::profile::ProfilePaths::in_dir(&config).pairing;
    std::fs::write(&pairing.freeze, "{}").unwrap();
    let ran = get(&sandbox, Some(&doc));
    assert_eq!(ran.code, 5, "{ran:?}");
    assert!(ran.stderr.contains("frozen"), "{ran:?}");
    std::fs::remove_file(&pairing.freeze).unwrap();
    // Held: a device-list write fault is recorded.
    std::fs::write(&pairing.fault, "{}").unwrap();
    let ran = get(&sandbox, Some(&doc));
    assert_eq!(ran.code, 5, "{ran:?}");
    assert!(ran.stderr.contains("held"), "{ran:?}");
    std::fs::remove_file(&pairing.fault).unwrap();
    // No cred agent running: exit 4, nothing asked, nothing started.
    let ran = get(&sandbox, Some(&doc));
    assert_eq!(ran.code, 4, "{ran:?}");
    assert!(ran.stderr.contains("atem cred unlock"), "{ran:?}");
    assert_eq!(sandbox.runtime_pid(), None);
    assert_eq!(sandbox.cred_agent_pid(), None);
    // Locked: exit 4.
    let _agent = start_agent(&sandbox);
    assert_eq!(cs::agent_status(&sandbox)["creds"], 1);
    let ran = get(&sandbox, Some(&doc));
    assert_eq!(ran.code, 4, "{ran:?}");
    assert_eq!(sandbox.runtime_pid(), None);
    cs::unlock_agent(&sandbox);
    assert_eq!(get(&sandbox, Some(&doc)).stdout, "sk-o");
    // The Station unreachable: exit 1; without the stand-in, over HTTP to
    // the sandbox's relay URL, where nothing listens: exit 1, naming it.
    let mut down = doc.clone();
    down["unreachable"] = Value::from("connection refused");
    let ran = get(&sandbox, Some(&down));
    assert_eq!(ran.code, 1, "{ran:?}");
    assert!(ran.stderr.contains("connection refused"), "{ran:?}");
    let ran = get(&sandbox, None);
    assert_eq!(ran.code, 1, "{ran:?}");
    assert!(ran.stderr.contains("/api/cred/v1"), "{ran:?}");
    // A name outside the name rule.
    let (ran, fetched) = run(
        &sandbox,
        &["cred", "get", "has space"],
        &sandbox.home,
        Some(&doc),
    );
    assert_eq!(ran.code, 1, "{ran:?}");
    assert!(fetched.is_empty());
    // `atem unpair` keeps the floor (only a directory above it moves it),
    // and an unpaired host reads nothing (exit 5).
    let floor = kept_floor(&config);
    assert_eq!(floor["counter"], scenario::SCENARIO_COUNTER);
    let (ran, _) = run(&sandbox, &["unpair", "--yes"], &sandbox.home, None);
    assert_eq!(ran.code, 0, "{ran:?}");
    assert_eq!(kept_floor(&config), floor);
    assert_eq!(get(&sandbox, Some(&doc)).code, 5);
}

/// From a terminal, a locked agent makes `get` ask for an unlock (in `atem
/// runtime`, on its Astation link); one that doesn't complete (here: no
/// Astation answers) is exit 4, with the unlock's reason.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "debug-only: the Station stand-in (ATEM_TEST_CRED_STATION)"
)]
fn a_terminal_asks_for_the_unlock() {
    let sandbox = Sandbox::new();
    support::profile::write_pairing(&sandbox.config(), cs::ASTATION, 1);
    write_trust(&sandbox.config(), None);
    write_list(&sandbox.config());
    let _agent = start_agent(&sandbox);
    // A Station to fetch from: without one nothing is asked.
    let v = scenario::vectors();
    let doc = scenario::case_doc(&scenario::Account::new(), &v, &v["cred_get"][0]);
    let station = sandbox.config().join("station.json");
    std::fs::write(&station, doc.to_string()).unwrap();
    let mut frontend = sandbox.spawn(
        &["cred", "get", "OPENAI_API_KEY", "--global"],
        &sandbox.home,
        &[("ATEM_TEST_CRED_STATION", station.to_str().unwrap())],
    );
    // The runtime waits up to 15 s for its Astation link, which never comes.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
    let status = loop {
        if let Some(status) = frontend.child.try_wait().unwrap() {
            break status;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "{}",
            frontend.written()
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    sandbox.track();
    let written = frontend.written();
    assert_eq!(status.exit_code(), 4, "{written}");
    assert!(written.contains("the unlock didn't complete"), "{written}");
    assert!(!written.contains("sk-o"), "{written}");
}

/// A value goes out exactly: a multi-line one (a PEM key) byte for byte on
/// a pipe, a newline after it only on a terminal.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "debug-only: the Station stand-in (ATEM_TEST_CRED_STATION)"
)]
fn a_value_goes_out_exactly() {
    let sandbox = Sandbox::new();
    let _agent = ready_host(&sandbox);
    let account = scenario::Account::new();
    let pem = "-----BEGIN PRIVATE KEY-----\nMIIB\"q\"\n-----END PRIVATE KEY-----\n";
    let scope = scenario::ScenarioScope {
        scope_hmac: account
            .index
            .scope_hmac(&atem_client::credentials::Scope::Global),
        in_directory: true,
        kid: "2a3b4c5d".into(),
        key: [0x13; 32],
        granted: Some(("2a3b4c5d".into(), [0x13; 32])),
        manifest_counter: 3,
        entries: vec![("PEM_KEY".into(), pem.into())],
        manifest_served: true,
        rows_served: true,
    };
    let doc = scenario::scenario_doc(&account, &[scope], true);
    let (ran, _) = run(
        &sandbox,
        &["cred", "get", "pem_key", "--global"],
        &sandbox.home,
        Some(&doc),
    );
    assert_eq!((ran.code, ran.stdout.as_str()), (0, pem), "{ran:?}");
    let mut frontend = sandbox.spawn(
        &["cred", "get", "PEM_KEY", "--global"],
        &sandbox.home,
        &[(
            "ATEM_TEST_CRED_STATION",
            sandbox.config().join("station.json").to_str().unwrap(),
        )],
    );
    assert!(frontend.exits(), "{}", frontend.written());
    assert!(
        frontend
            .written()
            .ends_with("-----END PRIVATE KEY-----\r\n\r\n"),
        "{:?}",
        frontend.written()
    );
}

/// An unlocked cred agent of a build before the credential ops (no
/// `"creds": 1`) is exit 1 with what to do, never exit 4.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "debug-only: the Station stand-in (ATEM_TEST_CRED_STATION)"
)]
fn an_older_agent_is_exit_1() {
    use std::io::{BufRead, BufReader, Write};
    let sandbox = Sandbox::new();
    support::profile::write_pairing(&sandbox.config(), cs::ASTATION, 1);
    write_trust(&sandbox.config(), None);
    write_list(&sandbox.config());
    // An agent that answers every line as an older, unlocked build.
    let socket = support::profile::agent_sock(&sandbox.run);
    std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
    std::fs::set_permissions(
        socket.parent().unwrap(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let mut writer = stream.try_clone().unwrap();
                for line in BufReader::new(stream).lines().map_while(Result::ok) {
                    let reply = if line.contains("\"status\"") {
                        r#"{"v":2,"ok":true,"reply":{"kind":"status","unlocked":true,"storage_kid":"0a1b2c3d","escrowed":true,"build":"0.0.0+older"}}"#
                    } else {
                        r#"{"v":2,"ok":false,"error":"cred agent request is malformed: unknown variant `cred_hmacs`"}"#
                    };
                    if writeln!(writer, "{reply}").is_err() {
                        break;
                    }
                }
            });
        }
    });
    let v = scenario::vectors();
    let doc = scenario::case_doc(&scenario::Account::new(), &v, &v["cred_get"][0]);
    let ran = get(&sandbox, Some(&doc));
    assert_eq!(ran.code, 1, "{ran:?}");
    assert!(ran.stderr.contains("atem cred lock"), "{ran:?}");
}

/// From a terminal with no Station to fetch from (none listening at the
/// relay URL), a locked agent asks for no unlock: `GET device` comes
/// first, so exit 1 at once, nothing started.
#[test]
fn no_unlock_is_asked_when_nothing_can_be_fetched() {
    let sandbox = Sandbox::new();
    support::profile::write_pairing(&sandbox.config(), cs::ASTATION, 1);
    write_trust(&sandbox.config(), None);
    write_list(&sandbox.config());
    let _agent = start_agent(&sandbox);
    let mut frontend = sandbox.spawn(&["cred", "get", "OPENAI_API_KEY"], &sandbox.home, &[]);
    assert!(!frontend.exits());
    let written = frontend.written();
    assert!(written.contains("/api/cred/v1"), "{written}");
    assert!(!written.contains("unlock"), "{written}");
    sandbox.track();
    assert_eq!(sandbox.runtime_pid(), None);
}

/// Inside an agent session, from the session's terminal, `get` asks the
/// runtime for the unlock as the owner's own (`owner_only`), and the
/// runtime refuses it: the caller has an agent of its in its process
/// ancestry. Exit 4, nothing unlocked.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "debug-only: the Station stand-in (ATEM_TEST_CRED_STATION)"
)]
fn the_runtime_refuses_an_unlock_asked_inside_an_agent_session() {
    let sandbox = Sandbox::new();
    support::profile::write_pairing(&sandbox.config(), cs::ASTATION, 1);
    write_trust(&sandbox.config(), None);
    write_list(&sandbox.config());
    let _agent = start_agent(&sandbox);
    let v = scenario::vectors();
    let doc = scenario::case_doc(&scenario::Account::new(), &v, &v["cred_get"][0]);
    let station = sandbox.config().join("station.json");
    std::fs::write(&station, doc.to_string()).unwrap();
    let out = sandbox.dir.path().join("out");
    std::fs::create_dir_all(&out).unwrap();
    // The agent: `atem cred get` on the session's terminal (stdin and
    // stdout), its stderr and exit code kept.
    let agent = sandbox.script(
        "agent",
        "\"$CRED_ATEM\" cred get OPENAI_API_KEY --global 2> \"$CRED_OUT/stderr\"\necho $? > \"$CRED_OUT/code.partial\"\nmv \"$CRED_OUT/code.partial\" \"$CRED_OUT/code\"\necho AGENT_READY\nwhile IFS= read -r line; do :; done",
    );
    let atem = support::atem_bin();
    let mut frontend = sandbox.spawn(
        &["agent", "launch", "claude"],
        &sandbox.home,
        &[
            ("CLAUDE_CLI_BIN", agent.to_str().unwrap()),
            ("CRED_ATEM", atem.to_str().unwrap()),
            ("CRED_OUT", out.to_str().unwrap()),
            ("ATEM_TEST_CRED_STATION", station.to_str().unwrap()),
        ],
    );
    support::within("the agent's `atem cred get`", || out.join("code").exists());
    let code = std::fs::read_to_string(out.join("code")).unwrap();
    let stderr = std::fs::read_to_string(out.join("stderr")).unwrap();
    assert_eq!(code.trim(), "4", "{stderr}\n{}", frontend.text());
    assert!(
        stderr.contains(
            "an unlock is asked only from the owner's terminal, not inside an Atem session"
        ),
        "{stderr}"
    );
    assert_eq!(cs::agent_status(&sandbox)["unlocked"], false);
    frontend.send(b"\x1dx");
    sandbox.track();
}

/// What every build answers with no Station listening at its relay URL
/// (a release build whatever `ATEM_TEST_CRED_STATION` says: its stand-in
/// is compiled out): `get` and `list` stop at the fetch with exit 1,
/// naming the URL they asked, after the local checks and before the
/// agent's (a locked agent is never asked to unlock), with nothing on
/// stdout.
#[test]
fn with_no_station_listening_a_read_is_exit_1() {
    let sandbox = Sandbox::new();
    let _agent = ready_host(&sandbox);
    let v = scenario::vectors();
    let doc = scenario::case_doc(&scenario::Account::new(), &v, &v["cred_get"][0]);
    let mut runs = vec![
        run(
            &sandbox,
            &["cred", "get", "OPENAI_API_KEY"],
            &sandbox.home,
            None,
        )
        .0,
        run(&sandbox, &["cred", "list"], &sandbox.home, None).0,
    ];
    if !cfg!(debug_assertions) {
        // Release: the stand-in's variable changes nothing.
        runs.push(
            run(
                &sandbox,
                &["cred", "get", "OPENAI_API_KEY"],
                &sandbox.home,
                Some(&doc),
            )
            .0,
        );
    }
    for ran in runs {
        assert_eq!(ran.code, 1, "{ran:?}");
        assert_eq!(ran.stdout, "", "{ran:?}");
        assert!(ran.stderr.contains("/api/cred/v1"), "{ran:?}");
        assert!(!ran.stderr.contains("unlock"), "{ran:?}");
    }
    // The local checks still come first: no pairing is exit 5.
    let unpaired = Sandbox::new();
    let ran = run(
        &unpaired,
        &["cred", "get", "OPENAI_API_KEY"],
        &unpaired.home,
        None,
    )
    .0;
    assert_eq!(ran.code, 5, "{ran:?}");
}

/// `atem cred get`'s exit codes 0 to 6 ("Commands"), the real binary over
/// HTTP, in every build: the Station a fake at the profile's
/// `astation_relay_url`, every request on `?id=dev-1` with the pairing's
/// session. 5 (not paired, not verified) asks the Station nothing; 4 (no
/// agent, a locked one) comes after `GET device`, so a read that can't
/// fetch asks for no unlock; 0 the value alone on stdout; 2 not found; 3
/// no directory yet (Astation's answer until a manager commits one); 6 a
/// directory below the floor; 1 every refusal (403 "this session names no
/// host yet", 429, 503), its words plain.
#[test]
fn the_exit_codes_through_http() {
    let sandbox = Sandbox::new();
    let config = sandbox.config();
    let v = scenario::vectors();
    let account = scenario::Account::new();
    let doc = scenario::case_doc(&account, &v, &v["cred_get"][0]);
    let get = |name: &str, base: &str| {
        run_http(
            &sandbox,
            &["cred", "get", name, "--global"],
            &sandbox.home,
            base,
        )
    };
    let http = cs::station_over_http(doc.clone());
    // 5: not paired, then not verified; nothing asked.
    assert_eq!(get("OPENAI_API_KEY", &http.base).code, 5);
    support::profile::write_pairing(&config, cs::ASTATION, 1);
    let ran = get("OPENAI_API_KEY", &http.base);
    assert_eq!(ran.code, 5, "{ran:?}");
    assert!(http.asked().is_empty());
    write_trust(&config, None);
    write_list(&config);
    // 4: no agent, then a locked one; `GET device` asked first each time.
    let ran = get("OPENAI_API_KEY", &http.base);
    assert_eq!(ran.code, 4, "{ran:?}");
    assert_eq!(cs::lines(&http.asked()), ["device"]);
    let _agent = start_agent(&sandbox);
    let ran = get("OPENAI_API_KEY", &http.base);
    assert_eq!(ran.code, 4, "{ran:?}");
    assert!(ran.stderr.contains("atem cred unlock"), "{ran:?}");
    assert_eq!(sandbox.runtime_pid(), None);
    cs::unlock_agent(&sandbox);
    // 0: the value alone; one value fetched.
    let (ran, fetched) = run_over_http(
        &sandbox,
        &["cred", "get", "OPENAI_API_KEY", "--global"],
        &sandbox.home,
        &doc,
    );
    assert_eq!(
        (ran.code, ran.stdout.as_str(), ran.stderr.as_str()),
        (0, "sk-o", "")
    );
    assert_eq!(fetched.len(), 3, "{fetched:?}");
    assert!(fetched[2].starts_with("row "), "{fetched:?}");
    // 2: not found.
    let (ran, _) = run_over_http(
        &sandbox,
        &["cred", "get", "NOWHERE", "--global"],
        &sandbox.home,
        &doc,
    );
    assert_eq!(ran.code, 2, "{ran:?}");
    assert_eq!(
        ran.stderr,
        "atem cred: NOWHERE not found in this project or global\n"
    );
    // 1: the Station refusing, plainly; nothing on stdout.
    for (answer, words) in [
        (
            Answer::json(
                403,
                r#"{"error":"forbidden","detail":"this session names no host yet"}"#,
            ),
            "GET device refused: 403 forbidden (this session names no host yet)",
        ),
        (
            Answer::json(429, r#"{"error":"rate_limited"}"#).header("Retry-After", "1"),
            "GET device refused: 429 rate_limited; retry after 1 s",
        ),
        (
            Answer::new(429, "Too Many Requests").header("x-ratelimit-after", "1"),
            "GET device refused: 429 rate limited (Too Many Requests); retry after 1 s",
        ),
        (
            Answer::json(503, r#"{"error":"unavailable"}"#),
            "GET device refused: 503 unavailable",
        ),
        (
            Answer::new(302, "").header("Location", "http://127.0.0.1:1/"),
            "GET device refused: 302 (a redirect, never followed)",
        ),
    ] {
        let refusing = FakeHttp::start(move |_| Some(answer.clone()));
        let ran = get("OPENAI_API_KEY", &refusing.base);
        assert_eq!((ran.code, ran.stdout.as_str()), (1, ""), "{ran:?}");
        assert_eq!(ran.stderr, format!("atem cred: the Station: {words}\n"));
        assert_eq!(refusing.asked().len(), 1);
    }
    // 3: no directory yet.
    let (ran, _) = run_over_http(
        &sandbox,
        &["cred", "get", "OPENAI_API_KEY", "--global"],
        &sandbox.home,
        &serde_json::json!({"device": [{"v": 1, "directory": null, "grants": []}]}),
    );
    // This host's floor shows a directory existed (the read before): a
    // withheld one, exit 1; on a fresh floor, exit 3.
    assert_eq!(ran.code, 1, "{ran:?}");
    write_trust(&config, None);
    let (ran, fetched) = run_over_http(
        &sandbox,
        &["cred", "get", "OPENAI_API_KEY", "--global"],
        &sandbox.home,
        &serde_json::json!({"device": [{"v": 1, "directory": null, "grants": []}]}),
    );
    assert_eq!(ran.code, 3, "{ran:?}");
    assert!(ran.stderr.contains("no credentials grant yet"), "{ran:?}");
    assert_eq!(fetched, ["device"]);
    // 6: a directory below this host's floor.
    let case = v["reads"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["expect"]["exit"] == 6)
        .unwrap();
    write_trust(&config, Some(&case["floor"]));
    let (ran, _) = run_over_http(
        &sandbox,
        &[
            "cred",
            "get",
            "ANTHROPIC_API_KEY",
            "--project",
            "github.com/agora-build/dialf",
        ],
        &sandbox.home,
        &scenario::read_case_doc(&v, case),
    );
    assert_eq!((ran.code, ran.stdout.as_str()), (6, ""), "{ran:?}");
    assert!(
        ran.stderr.starts_with("atem cred: integrity failure"),
        "{ran:?}"
    );
    assert_eq!(kept_floor(&config), case["expect"]["floor_after"]);
}

/// The vectors' 11 `atem cred get` cases and 13 whole reads through the
/// binary over HTTP, in every build: the exit code, the value alone on
/// stdout, a value fetched only for the one returned, and the floor kept.
#[test]
fn the_vectors_through_http() {
    let sandbox = Sandbox::new();
    let _agent = ready_host(&sandbox);
    let v = scenario::vectors();
    let account = scenario::Account::new();
    for case in v["cred_get"].as_array().unwrap() {
        let name = s(&case["case"]);
        write_trust(&sandbox.config(), None);
        let doc = scenario::case_doc(&account, &v, case);
        let (ran, fetched) = run_over_http(
            &sandbox,
            &[
                "cred",
                "get",
                s(&case["name"]),
                "--project",
                s(&case["project"]),
            ],
            &sandbox.home,
            &doc,
        );
        let exit = case["expect"]["exit"].as_i64().unwrap();
        assert_eq!(i64::from(ran.code), exit, "{name}: {ran:?}");
        if exit == 0 {
            assert_eq!(
                ran.stdout,
                value_of(case, s(&case["expect"]["scope"])),
                "{name}"
            );
            assert_eq!(ran.stderr, "", "{name}");
            assert_eq!(
                fetched.iter().filter(|f| f.starts_with("row ")).count(),
                1,
                "{name}"
            );
        } else {
            assert_eq!(ran.stdout, "", "{name}");
            assert!(ran.stderr.starts_with("atem cred: "), "{name}: {ran:?}");
        }
    }
    for case in v["reads"].as_array().unwrap() {
        let name = s(&case["case"]);
        write_trust(&sandbox.config(), Some(&case["floor"]));
        let (ran, _) = run_over_http(
            &sandbox,
            &[
                "cred",
                "get",
                "ANTHROPIC_API_KEY",
                "--project",
                "github.com/agora-build/dialf",
            ],
            &sandbox.home,
            &scenario::read_case_doc(&v, case),
        );
        let expect = &case["expect"];
        assert_eq!(
            i64::from(ran.code),
            expect["exit"].as_i64().unwrap(),
            "{name}: {ran:?}"
        );
        match expect.get("reason") {
            None => assert_eq!(ran.stdout, "sk-ant-test-dialf", "{name}"),
            Some(reason) => {
                assert_eq!(ran.stdout, "", "{name}");
                assert!(ran.stderr.contains(s(reason)), "{name}: {ran:?}");
            }
        }
        assert_eq!(
            kept_floor(&sandbox.config()),
            expect["floor_after"],
            "{name}"
        );
    }
}

/// `atem cred list` over HTTP: names, scopes and versions, never a value,
/// and no value fetched (display-name-only reads).
#[test]
fn a_listing_over_http_shows_names_never_values() {
    let sandbox = Sandbox::new();
    let _agent = ready_host(&sandbox);
    let v = scenario::vectors();
    let doc = scenario::case_doc(&scenario::Account::new(), &v, &v["resolve_anthropic"][0]);
    let (ran, fetched) = run_over_http(&sandbox, &["cred", "list", "--all"], &sandbox.home, &doc);
    assert_eq!(ran.code, 0, "{ran:?}");
    assert!(
        fetched.iter().any(|f| f.starts_with("names ")),
        "{fetched:?}"
    );
    assert!(
        fetched.iter().all(|f| !f.starts_with("row ")),
        "{fetched:?}"
    );
    for value in [
        "sk-ant-test-dialf",
        "sk-ant-test-global",
        "gateway.example.com",
    ] {
        assert!(
            !ran.stdout.contains(value) && !ran.stderr.contains(value),
            "{ran:?}"
        );
    }
    assert!(ran.stdout.starts_with("NAME"), "{ran:?}");
    assert!(ran.stdout.contains("ANTHROPIC_API_KEY"), "{ran:?}");
}
