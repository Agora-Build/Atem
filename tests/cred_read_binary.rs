//! `atem cred get` and `atem cred list`, the real binary end to end
//! (e2e-encryption.md "Reading", "Commands"): a temp profile paired and
//! verified as the vectors' device `dev-1`, the vectors' device list
//! pinned, a real `atem cred-agent` unlocked with `dev-1`'s keys, and the
//! Station's answers for the vectors' reads (made with the shared core's
//! builders) served through the debug builds' stand-in
//! (`ATEM_TEST_CRED_STATION`). Each case's exit code, stdout (the value,
//! only on exit 0) and the floor `cred/state.json` keeps after it are the
//! vectors'; the steps before any read (pairing, verification, the device
//! list, the cred agent) give their own exit codes.
#![cfg(unix)]
mod support;

use serde_json::Value;
use support::Sandbox;
use support::cred_station::{
    self as cs, Ran, kept_floor, ready_host, run, scenario, start_agent, write_list, write_trust,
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
            assert_eq!(ran.stdout, format!("{}\n", value_of(case, scope)), "{name}");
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
    assert_eq!((ran.code, ran.stdout.as_str()), (0, "sk-o\n"), "{ran:?}");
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
    assert_eq!((ran.code, ran.stdout.as_str()), (0, "sk-o\n"), "{ran:?}");
    assert!(!fetched[1].contains(&project), "{fetched:?}");
    // `--global` too; `--project` and `--global` together are refused.
    let (ran, _) = run(
        &sandbox,
        &["cred", "get", "OPENAI_API_KEY", "--global"],
        &repo,
        Some(&doc),
    );
    assert_eq!((ran.code, ran.stdout.as_str()), (0, "sk-o\n"), "{ran:?}");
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
            None => assert_eq!(ran.stdout, "sk-ant-test-dialf\n", "{name}"),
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
/// Station unreachable, or no Station API at all, exit 1; a name outside
/// the name rule exit 1.
#[test]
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
    assert_eq!(get(&sandbox, Some(&doc)).stdout, "sk-o\n");
    // The Station unreachable: exit 1; no Station API (no stand-in): exit 1.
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
fn a_terminal_asks_for_the_unlock() {
    let sandbox = Sandbox::new();
    support::profile::write_pairing(&sandbox.config(), cs::ASTATION, 1);
    write_trust(&sandbox.config(), None);
    write_list(&sandbox.config());
    let _agent = start_agent(&sandbox);
    let mut frontend = sandbox.spawn(
        &["cred", "get", "OPENAI_API_KEY", "--global"],
        &sandbox.home,
        &[],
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
