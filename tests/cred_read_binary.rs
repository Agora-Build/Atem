//! `atem cred get`, `atem cred list`, `atem cred default` and, from a
//! terminal, `atem cred request`, the real binary end to end
//! (designs/credentials.md "Lookup", "What an agent may do", "Requests";
//! e2e-encryption.md "Reading"): a temp profile paired and verified as
//! the vectors' device `dev-1`, a device list pinned (the vectors', or one
//! with a project that holds the repo of a checkout), a real `atem
//! cred-agent` unlocked with `dev-1`'s keys, a real `atem runtime`, which
//! says whether a command is in a session, and the Station's answers (made
//! with the shared core's own writer) served over HTTP by a fake Station
//! (`station_over_http`, at the profile's `astation_relay_url`), or through
//! the debug builds' stand-in (`ATEM_TEST_CRED_STATION`). The steps before
//! any read (pairing, verification, the device list, the cred agent) give
//! their own exit codes; inside an agent session the runtime says where the
//! caller looks from.
//!
//! The stand-in is compiled out of release builds (they always call the
//! Station over HTTP), so every test that needs it is ignored there and run
//! in a debug build (CI's "Run the debug-hook tests" step); the tests over
//! HTTP run in every build.
#![cfg(unix)]
mod support;

use atem_client::credentials::Scope;
use serde_json::Value;
use support::Sandbox;
use support::cred_station::fake_http::{Answer, FakeHttp};
use support::cred_station::scenario::{
    self, Books, entry, for_sessions, put_connection, put_names, put_value,
};
use support::cred_station::{
    self as cs, Ran, kept_floor, openai_doc, project_host, ready_host, run, run_http,
    run_over_http, start_agent, start_runtime, write_list, write_trust,
};

/// The apps' Agora app ids: the repo's project's, and everyone's.
const APP_ID: &str = "0123456789abcdef0123456789abcdef";
const OTHER_APP_ID: &str = "fedcba9876543210fedcba9876543210";

/// What `books` of a [`project_host`] hold: `KEY` in the repo, in this
/// host's scope and in `global`; `ONLY_HERE` for this host; the connections
/// `Agora:dev` (the project's) and `Agora:prod` and `Slack:bot` (every
/// host's), with every host's Agora default `Agora:prod`; and `ELSEWHERE`
/// on another host. `(repo, project, host)`'s scopes.
fn write_books(books: &mut Books) -> (Scope, Scope, Scope) {
    let global = Scope::Global;
    let repo = Scope::repo("github.com/agora-build/dialf").unwrap();
    let project = support::r9log::project_id(cs::PROJECT);
    let project = Scope::project(&project).unwrap();
    let host = Scope::host("dev-1").unwrap();
    let other = Scope::host("dev-2").unwrap();
    let app_id = [("app_id", APP_ID)];
    let secret = [("certificate", "00112233445566778899aabbccddeeff")];
    books.commit(vec![
        put_value(&repo, "KEY", "sk-repo"),
        put_value(&host, "KEY", "sk-host"),
        put_value(&global, "KEY", "sk-global"),
        put_value(&host, "ONLY_HERE", "sk-here"),
        put_value(&other, "ELSEWHERE", "sk-elsewhere"),
        put_connection(&project, "Agora:dev", &app_id, &secret),
        put_connection(&global, "Agora:prod", &[("app_id", OTHER_APP_ID)], &[]),
        put_connection(&global, "Slack:bot", &[], &[("token", "xoxb-1")]),
        put_names(
            vec![
                entry("KEY", None, "", &[&repo]),
                entry("KEY", None, "", &[&host]),
                entry("KEY", None, "", &[&global]),
                entry("ONLY_HERE", None, "", &[&host]),
                entry("ELSEWHERE", None, "", &[&other]),
                entry("Agora:dev", None, "For tests", &[&project]),
                entry("Agora:prod", None, "", &[&global]),
                entry("Slack:bot", None, "", &[&global]),
            ],
            &[("Agora", "Agora:prod", None)],
        ),
    ]);
    (repo, project, host)
}

/// What a command gave: its exit code, and its stdout (on exit 0) or its
/// stderr.
fn said(ran: &Ran) -> (i32, &str) {
    match ran.code {
        0 => (0, &ran.stdout),
        code => {
            assert_eq!(ran.stdout, "", "{ran:?}");
            (code, &ran.stderr)
        }
    }
}

/// `atem cred get` over HTTP, in every build: in a checkout, the repo's
/// value before this host's and every host's, and its project's connection;
/// outside it, or with `--repo`, `--project` or `--global`, by those scopes;
/// only the value on stdout, and for a connection only an Agora app id. Exit
/// 2 for what the list doesn't have, 3 for what is only elsewhere.
#[test]
fn a_lookup_through_the_binary() {
    let sandbox = Sandbox::new();
    let (_host, mut books) = project_host(&sandbox, true);
    write_books(&mut books);
    let doc = books.doc();
    let (home, checkout) = (sandbox.home.clone(), sandbox.home.join(cs::CHECKOUT));
    let repo = "https://github.com/Agora-Build/DialF";
    let project = "--project=DIALF";
    for (cwd, args, out) in [
        (&checkout, &["key"][..], "sk-repo"),
        (&home, &["KEY"], "sk-host"),
        (&home, &["KEY", "--repo", repo], "sk-repo"),
        (&home, &["KEY", project], "sk-host"),
        (&checkout, &["KEY", "--global"], "sk-global"),
        (&checkout, &["ONLY_HERE"], "sk-here"),
        (&checkout, &["Agora:dev"], APP_ID),
        (&home, &["agora:DEV", project], APP_ID),
        (&checkout, &["Agora"], OTHER_APP_ID),
    ] {
        let args = [&["cred", "get"], args].concat();
        let (ran, fetched) = run_over_http(&sandbox, &args, cwd, &doc);
        assert_eq!(said(&ran), (0, out), "{args:?} {ran:?}");
        assert_eq!(ran.stderr, "", "{args:?}");
        // The list's row and the one returned.
        let rows = fetched.iter().filter(|f| f.starts_with("row "));
        assert_eq!(rows.count(), 2, "{args:?} {fetched:?}");
    }
    let nowhere = ["--project", "nowhere"];
    for (cwd, args, code, err) in [
        (&home, &["NOWHERE"][..], 2, "No such credential: NOWHERE"),
        (&home, &["has space"], 2, "No such credential: has space"),
        (
            &home,
            &["ELSEWHERE"],
            3,
            "No access here: ELSEWHERE is for host dev-2",
        ),
        (
            &home,
            &["Agora:dev"],
            3,
            "No access here: Agora:dev is for project dialf",
        ),
        (
            &checkout,
            &["ONLY_HERE", "--global"],
            3,
            "No access here: ONLY_HERE is for this host",
        ),
        (
            &home,
            &["KEY", nowhere[0], nowhere[1]],
            3,
            "No access here: this host is in no project nowhere",
        ),
        (
            &home,
            &["Slack"],
            1,
            "Slack:bot is a connection and has no value to print; `atem cred run` uses it",
        ),
    ] {
        let args = [&["cred", "get"], args].concat();
        let (ran, _) = run_over_http(&sandbox, &args, cwd, &doc);
        let err = format!("atem cred: {err}\n");
        assert_eq!(said(&ran), (code, err.as_str()), "{args:?}");
    }
    // clap's own usage error is exit 2 as well, told apart by its stderr.
    let args = ["cred", "get", "KEY", "--global", "--repo", "a/b/c"];
    let ran = run_http(&sandbox, &args, &home, "http://127.0.0.1:1");
    assert!(ran.code == 2 && ran.stderr.starts_with("error:"), "{ran:?}");
}

/// `atem cred list` and `atem cred default` over HTTP, in every build: the
/// names, never a value, no row read but the list's; a default set for the
/// project in its checkout and for this host outside it, used by `get`,
/// cleared; and the list as last read, with a line on stderr, while the
/// Station can't be reached and while the host is locked, where `get` reads
/// nothing. `atem unpair` removes both files.
#[test]
fn a_listing_and_the_defaults_through_the_binary() {
    let sandbox = Sandbox::new();
    let (_host, mut books) = project_host(&sandbox, true);
    write_books(&mut books);
    let doc = books.doc();
    let (home, checkout) = (sandbox.home.clone(), sandbox.home.join(cs::CHECKOUT));
    let cred = |args: &[&str], cwd: &std::path::Path| {
        let args = [&["cred"], args].concat();
        run_over_http(&sandbox, &args, cwd, &doc)
    };
    let all = "\
NAME        SERVICE  WHERE          HERE  DESCRIPTION
KEY         -        this repo      yes
KEY         -        this host      yes
KEY         -        every host     yes
ONLY_HERE   -        this host      yes
ELSEWHERE   -        host dev-2     no
Agora:dev   Agora    project dialf  yes   For tests
Agora:prod  Agora    every host     yes
Slack:bot   Slack    every host     yes
Default for Agora: Agora:prod (every host, set in Astation)
";
    let (ran, fetched) = cred(&["list"], &checkout);
    assert_eq!((said(&ran), ran.stderr.as_str()), ((0, all), ""));
    let rows = fetched.iter().filter(|f| f.starts_with("row "));
    assert_eq!(rows.count(), 1, "the list's: {fetched:?}");
    let (ran, _) = cred(&["list", "slack"], &home);
    assert_eq!(ran.stdout.lines().count(), 2, "{ran:?}");
    let (ran, _) = cred(&["list", "Stripe"], &home);
    assert_eq!(said(&ran), (2, "atem cred: No such credential: Stripe\n"));

    let get = |cwd: &std::path::Path| cred(&["get", "Agora", "--project=dialf"], cwd).0.stdout;
    let default = |args: &[&str], cwd: &std::path::Path| {
        let (ran, _) = cred(&[&["default"], args].concat(), cwd);
        assert_eq!((ran.code, ran.stderr.as_str()), (0, ""), "{ran:?}");
        ran.stdout
    };
    assert_eq!(get(&checkout), OTHER_APP_ID);
    assert_eq!(
        default(&["agora:dev"], &checkout),
        "Agora now means Agora:dev for project dialf on this host\n"
    );
    assert_eq!(get(&checkout), APP_ID);
    let shown = default(&["Agora"], &checkout);
    let last = "Default: Agora:dev (set for this project on this host)";
    assert_eq!(shown.lines().last(), Some(last));
    assert_eq!(
        default(&["Agora:prod"], &home),
        "Agora now means Agora:prod for this host\n"
    );

    // Locked: what was last read, said; nothing else is read.
    let own = "\
Default for Agora: Agora:dev (project dialf on this host)
Default for Agora: Agora:prod (this host)
Default for Agora: Agora:prod (every host, set in Astation)
";
    let kept = all.replace(
        "Default for Agora: Agora:prod (every host, set in Astation)\n",
        own,
    );
    let ran = run_http(&sandbox, &["cred", "list"], &checkout, "http://127.0.0.1:1");
    assert_eq!(said(&ran), (0, kept.as_str()));
    let last_read = "this is the list as this host last read it\n";
    assert!(ran.stderr.ends_with(last_read), "{ran:?}");
    assert!(ran.stderr.contains("the Station"), "{ran:?}");
    let (_, _, locked) = sandbox.atem(&["cred", "lock"]);
    assert!(locked);
    let (ran, fetched) = cred(&["list"], &checkout);
    assert_eq!(said(&ran), (0, kept.as_str()));
    let line = format!("atem cred: this host is locked; {last_read}");
    assert_eq!((ran.stderr, fetched.len()), (line.clone(), 0));
    // That is said too when the defaults can't be read.
    let paths = support::profile::CredPaths::in_dir(&sandbox.config());
    let defaults = std::fs::read(&paths.cred_defaults).unwrap();
    std::fs::write(&paths.cred_defaults, "no defaults").unwrap();
    for args in [&["list"][..], &["request", "ELSEWHERE", "--why", "Run it"]] {
        let (ran, _) = cred(args, &checkout);
        let after = ran.stderr.strip_prefix(&line).unwrap_or_default();
        assert_eq!(ran.code, 1, "{ran:?}");
        assert!(
            after.starts_with("atem cred: this host's defaults: "),
            "{ran:?}"
        );
    }
    std::fs::write(&paths.cred_defaults, defaults).unwrap();
    let (ran, _) = cred(&["get", "KEY"], &checkout);
    assert_eq!(ran.code, 4, "{ran:?}");
    assert!(ran.stderr.starts_with("atem cred: Locked: "), "{ran:?}");
    // A default is set and cleared from the kept list too.
    assert_eq!(
        default(&["Agora", "--clear"], &checkout),
        "Agora no longer means Agora:dev for project dialf on this host\n"
    );
    assert!(paths.cred_names.exists() && paths.cred_defaults.exists());
    let (_, _, unpaired) = sandbox.atem(&["unpair", "--yes"]);
    assert!(unpaired);
    assert!(!paths.cred_names.exists() && !paths.cred_defaults.exists());
    let (ran, _) = cred(&["list"], &checkout);
    assert_eq!(ran.code, 5, "{ran:?}");
    assert!(ran.stderr.starts_with("atem cred: Not paired: "), "{ran:?}");
}

/// An agent in a session in `cwd`: once [`agents_creds`] says the Station's
/// answers are there, it runs `commands`, each `cred …` in them an `atem
/// cred …` whose output, error and exit code it keeps.
fn agent(sandbox: &Sandbox, cwd: &std::path::Path, commands: &str) -> support::Frontend {
    let out = sandbox.dir.path().join("out");
    std::fs::create_dir_all(&out).unwrap();
    let script = sandbox.script(
        "agent",
        &format!(
            "echo AGENT_READY
n=0
cred() {{
  n=$((n+1))
  \"$CRED_ATEM\" cred \"$@\" > \"$CRED_OUT/$n.out\" 2> \"$CRED_OUT/$n.err\" < /dev/null
  echo $? > \"$CRED_OUT/$n.code\"
}}
while [ ! -e \"$CRED_OUT/go\" ]; do sleep 0.1; done
{commands}
touch \"$CRED_OUT/done\"
while IFS= read -r line; do :; done"
        ),
    );
    let frontend = sandbox.spawn(
        &["agent", "launch", "claude"],
        cwd,
        &[
            ("CLAUDE_CLI_BIN", script.to_str().unwrap()),
            ("CRED_ATEM", support::atem_bin().to_str().unwrap()),
            ("CRED_OUT", out.to_str().unwrap()),
            (
                "ATEM_TEST_CRED_STATION",
                sandbox.config().join("station.json").to_str().unwrap(),
            ),
        ],
    );
    frontend.shows("AGENT_READY");
    frontend
}

/// What each `atem cred` of [`agent`] gave with the Station's answers `doc`:
/// its exit code, stdout and stderr.
fn agents_creds(sandbox: &Sandbox, doc: &Value) -> Vec<(i32, String, String)> {
    let out = sandbox.dir.path().join("out");
    std::fs::write(sandbox.config().join("station.json"), doc.to_string()).unwrap();
    std::fs::write(out.join("go"), "").unwrap();
    support::within("the agent's `atem cred`s", || out.join("done").exists());
    let read = |n: usize, what: &str| std::fs::read_to_string(out.join(format!("{n}.{what}")));
    (1..)
        .map_while(|n| {
            let code = read(n, "code").ok()?.trim().parse().unwrap();
            Some((code, read(n, "out").unwrap(), read(n, "err").unwrap()))
        })
        .collect()
}

fn ok(stdout: &str) -> (i32, String, String) {
    (0, stdout.to_string(), String::new())
}

/// Inside an agent session the runtime says where `atem cred` looks from:
/// the session's own scopes, whatever folder it is in, the rows kept to the
/// session among them; `default` is the session's; a flag that names other
/// scopes is refused. That holds for the first one too, asked with no
/// runtime running. A terminal beside it sees none of that.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "debug-only: the Station stand-in (ATEM_TEST_CRED_STATION)"
)]
fn inside_a_session_the_runtime_says_the_scopes() {
    let sandbox = Sandbox::new();
    let (_host, mut books) = project_host(&sandbox, true);
    let (_, _, host) = write_books(&mut books);
    let checkout = sandbox.home.join(cs::CHECKOUT);
    let mut frontend = agent(
        &sandbox,
        &checkout,
        "cd /
cred get KEY
cred get FOR_ONE
cred get FOR_ONE --global
cred default Agora:dev
cred get Agora
cred default Agora",
    );
    let records = sandbox.records();
    let sid = records[0]["session_id"].as_str().unwrap().to_string();
    // Approved for this session only: a row the list doesn't name.
    let other = Scope::host("dev-2").unwrap();
    books.commit(vec![
        put_value(&other, "FOR_ONE", "sk-elsewhere"),
        for_sessions(put_value(&host, "FOR_ONE", "sk-one"), &[&sid]),
    ]);
    let doc = books.doc();
    sandbox.kill_runtime();
    let ran = agents_creds(&sandbox, &doc);
    assert_eq!(ran[0], ok("sk-repo"));
    assert_eq!(ran[1], ok("sk-one"));
    let refused = "atem cred: --repo, --project and --global are for a terminal outside any session; a session looks in its own scopes\n";
    assert_eq!(ran[2], (1, String::new(), refused.into()));
    assert_eq!(ran[3], ok("Agora now means Agora:dev for this session\n"));
    assert_eq!(ran[4], ok(APP_ID));
    let (code, shown, _) = &ran[5];
    let last = "Default: Agora:dev (set for this session)";
    assert_eq!((*code, shown.lines().last()), (0, Some(last)), "{shown}");

    // A terminal in the same folder, with the same runtime running.
    let cred = |args: &[&str]| {
        let args = [&["cred"], args].concat();
        run(&sandbox, &args, &checkout, Some(&doc)).0
    };
    assert_eq!(said(&cred(&["get", "KEY"])), (0, "sk-repo"));
    assert_eq!(
        said(&cred(&["get", "FOR_ONE"])),
        (3, "atem cred: No access here: FOR_ONE is for host dev-2\n")
    );
    assert_eq!(said(&cred(&["get", "Agora"])), (0, OTHER_APP_ID));
    frontend.send(b"\x1dx");
    sandbox.track();
}

/// While the host hasn't read the repos of its project, no project holds a
/// folder's repo for certain: `get` is refused, in a session as in a
/// terminal, and `list` says what it leaves out. A session still sets and
/// clears its own default, which needs its id alone.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "debug-only: the Station stand-in (ATEM_TEST_CRED_STATION)"
)]
fn a_place_that_cant_be_told_is_never_guessed() {
    let sandbox = Sandbox::new();
    let (_host, mut books) = project_host(&sandbox, false);
    write_books(&mut books);
    let doc = books.doc();
    let checkout = sandbox.home.join(cs::CHECKOUT);
    let why = "the repos of project dialf aren't read on this host yet, so the project here can't be told; `atem status` says why";
    let untold = format!("atem cred: {why}\n");
    let mut frontend = agent(
        &sandbox,
        &checkout,
        "cred get KEY
cred default Agora:prod
cred list Agora
cred default Agora
cred default Agora --clear",
    );
    let ran = agents_creds(&sandbox, &doc);
    let refused = (1, String::new(), untold.clone());
    assert_eq!(ran[0], refused);
    assert_eq!(ran[1], ok("Agora now means Agora:prod for this session\n"));
    let (code, listed, line) = &ran[2];
    let set = "Default for Agora: Agora:prod (this session)\n";
    assert!(*code == 0 && listed.contains(set), "{listed}");
    let left_out = "only this host's and every host's credentials are shown as usable\n";
    assert_eq!(*line, format!("atem cred: {why}; {left_out}"));
    assert_eq!(ran[3], refused);
    assert_eq!(
        ran[4],
        ok("Agora no longer means Agora:prod for this session\n")
    );
    for args in [["cred", "get", "KEY"], ["cred", "default", "Agora:prod"]] {
        let (ran, _) = run(&sandbox, &args, &checkout, Some(&doc));
        assert_eq!(said(&ran), (1, untold.as_str()), "{args:?}");
    }
    frontend.send(b"\x1dx");
    sandbox.track();
}

/// `atem cred request` from a terminal, over HTTP, in every build: its
/// request's id alone on stdout, the open one's when it is asked again, by
/// whichever word means that credential there; exit 2 for what the list
/// doesn't have, 1 for a `--why` no request can carry (nothing is read), 5 on
/// a host that isn't paired. A locked host asks for no unlock: the list as
/// last read says the names, and an App ID is asked for as itself, as none
/// can say whose it is. The answers, and an agent's session:
/// `tests/custody_unlock_binary.rs`.
#[test]
fn a_request_through_the_binary() {
    let sandbox = Sandbox::new();
    let request = ["cred", "request", "ELSEWHERE", "--why", "Run it"];
    let unpaired = run_http(&sandbox, &request, &sandbox.home, "http://127.0.0.1:1");
    assert_eq!(unpaired.code, 5, "{unpaired:?}");
    let (_host, mut books) = project_host(&sandbox, true);
    write_books(&mut books);
    let doc = books.doc();
    let ask = |word: &str, why: &str| {
        let args = ["cred", "request", word, "--why", why];
        run_over_http(&sandbox, &args, &sandbox.home, &doc)
    };
    let id = |ran: &Ran| {
        assert_eq!((ran.code, ran.stderr.as_str()), (0, ""), "{ran:?}");
        let id = ran.stdout.strip_suffix('\n').unwrap();
        assert_eq!(id.len(), 36, "{ran:?}");
        id.to_string()
    };
    let first = id(&ask("ELSEWHERE", "Run it").0);
    assert_eq!(id(&ask("elsewhere", "Run it again").0), first);
    let mut all = vec![first.clone()];
    for words in [
        &["Slack:bot", "slack"][..],
        // This host has the key of the project it is for.
        &[APP_ID, "Agora:dev"],
        // The default.
        &["Agora", "Agora:prod", OTHER_APP_ID],
    ] {
        let ids: Vec<String> = words.iter().map(|w| id(&ask(w, "Run it").0)).collect();
        assert!(ids.iter().all(|id| *id == ids[0]), "{words:?}: {ids:?}");
        assert!(!all.contains(&ids[0]), "{words:?}");
        all.push(ids[0].clone());
    }

    let nowhere = "atem cred: No such credential: NOWHERE\n";
    assert_eq!(said(&ask("NOWHERE", "Run it").0), (2, nowhere));
    let (blank, fetched) = ask("ELSEWHERE", " ");
    assert_eq!((blank.code, fetched.len()), (1, 0), "{blank:?}");
    assert!(
        blank.stderr.contains("--why is 1 to 256 bytes"),
        "{blank:?}"
    );

    let (_, _, locked) = sandbox.atem(&["cred", "lock"]);
    assert!(locked);
    let (ran, _) = ask("ELSEWHERE", "Run it");
    assert_eq!((ran.code, ran.stdout.trim()), (0, first.as_str()));
    let kept = "this host is locked; this is the list as this host last read it";
    assert!(ran.stderr.contains(kept), "{ran:?}");
    let (ran, _) = ask(APP_ID, "Run it");
    assert_eq!(ran.code, 0, "{ran:?}");
    assert!(!all.contains(&ran.stdout.trim().to_string()), "{ran:?}");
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
/// can't judge a signer is exit 5, before any runtime is asked or started; a
/// locked or absent cred agent exit 4, at once without a terminal; the
/// Station unreachable (the stand-in's, or no Station listening over
/// HTTP) exit 1.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "debug-only: the Station stand-in (ATEM_TEST_CRED_STATION)"
)]
fn the_steps_before_a_read_give_their_exit_codes() {
    let sandbox = Sandbox::new();
    let (doc, counter) = openai_doc();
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
    assert!(ran.stderr.contains("`atem pair` pins one"), "{ran:?}");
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
    assert_eq!(sandbox.runtime_pid(), None);
    // No cred agent running: exit 4, none started.
    let _runtime = start_runtime(&sandbox);
    let ran = get(&sandbox, Some(&doc));
    assert_eq!(ran.code, 4, "{ran:?}");
    assert!(ran.stderr.contains("atem cred unlock"), "{ran:?}");
    assert_eq!(sandbox.cred_agent_pid(), None);
    // Locked: exit 4.
    let _agent = start_agent(&sandbox);
    assert_eq!(cs::agent_status(&sandbox)["creds"], 4);
    let ran = get(&sandbox, Some(&doc));
    assert_eq!(ran.code, 4, "{ran:?}");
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
    // `atem unpair` keeps the floor (only a directory above it moves it),
    // and an unpaired host reads nothing (exit 5).
    let floor = kept_floor(&config);
    assert_eq!(floor["counter"], counter);
    let (ran, _) = run(&sandbox, &["unpair", "--yes"], &sandbox.home, None);
    assert_eq!(ran.code, 0, "{ran:?}");
    assert_eq!(kept_floor(&config), floor);
    assert_eq!(get(&sandbox, Some(&doc)).code, 5);
}

/// From a terminal, a locked agent makes `get` ask for an unlock (in `atem
/// runtime`, on its Astation link), before a folder whose project can't be
/// told is refused; one that doesn't complete (here: the device has no
/// sealed keys) is exit 4, with the unlock's reason.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "debug-only: the Station stand-in (ATEM_TEST_CRED_STATION)"
)]
fn a_terminal_asks_for_the_unlock() {
    let sandbox = Sandbox::new();
    let _host = project_host(&sandbox, false);
    let (_, why, locked) = sandbox.atem(&["cred", "lock"]);
    assert!(locked, "{why}");
    // A Station to fetch from: without one nothing is asked.
    let (doc, _) = openai_doc();
    let station = sandbox.config().join("station.json");
    std::fs::write(&station, doc.to_string()).unwrap();
    let mut frontend = sandbox.spawn(
        &["cred", "get", "OPENAI_API_KEY"],
        &sandbox.home.join(cs::CHECKOUT),
        &[("ATEM_TEST_CRED_STATION", station.to_str().unwrap())],
    );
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

/// A read that finds a newer lock statement of this host at the Station
/// hands it to the runtime, which keeps it and locks before the read goes
/// on: exit 4, and no value.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "debug-only: the Station stand-in (ATEM_TEST_CRED_STATION)"
)]
fn a_managers_lock_at_the_station_ends_the_read() {
    use support::r9log::{MAC, TestLog, secret};
    let sandbox = Sandbox::new();
    let (_host, mut books) = project_host(&sandbox, true);
    books.commit(vec![put_value(&Scope::Global, "KEY", "sk-global")]);
    let mut doc = books.doc();
    let get = |doc: &Value| {
        let args = ["cred", "get", "KEY", "--global"];
        run(&sandbox, &args, &sandbox.home, Some(doc)).0
    };
    assert_eq!(get(&doc).stdout, "sk-global");
    // The manager of `project_host`'s list.
    let manager = TestLog::genesis("acct-1", &secret("credentials astation"));
    let lock = manager.host_lock(MAC, "dev-1", 1, (true, true));
    let b64 = |bytes: &[u8]| {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(bytes)
    };
    for view in doc["device"].as_array_mut().unwrap() {
        view["lock"] = serde_json::json!({
            "statement": b64(&lock.statement),
            "signature": b64(&lock.signature),
        });
    }
    let ran = get(&doc);
    assert_eq!((ran.code, ran.stdout.as_str()), (4, ""), "{ran:?}");
    let socket = support::profile::agent_sock(&sandbox.run);
    support::within("the lock to stop the cred agent", || {
        std::os::unix::net::UnixStream::connect(&socket).is_err()
    });
    // Kept, so in force after a restart too.
    let kept = support::profile::CredPaths::in_dir(&sandbox.config()).host_lock;
    let kept = std::fs::read_to_string(kept).unwrap();
    assert!(kept.contains(&b64(&lock.signature)), "{kept}");
    assert_eq!(get(&doc).code, 4);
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
    let _host = ready_host(&sandbox);
    let pem = "-----BEGIN PRIVATE KEY-----\nMIIB\"q\"\n-----END PRIVATE KEY-----\n";
    let mut books = Books::new(scenario::Account::new());
    books.commit(vec![put_value(&Scope::Global, "PEM_KEY", pem)]);
    let doc = books.doc();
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

/// An unlocked cred agent of a build whose credential ops aren't this one's
/// (no `"creds": 4`) is exit 1 with what to do, never exit 4.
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
    let _runtime = start_runtime(&sandbox);
    let (doc, _) = openai_doc();
    let ran = get(&sandbox, Some(&doc));
    assert_eq!(ran.code, 1, "{ran:?}");
    assert!(ran.stderr.contains("atem cred lock"), "{ran:?}");
}

/// From a terminal with no Station to fetch from (none listening at the
/// relay URL), a locked agent asks for no unlock: `GET device` comes
/// first, so exit 1 at once.
#[test]
fn no_unlock_is_asked_when_nothing_can_be_fetched() {
    let sandbox = Sandbox::new();
    support::profile::write_pairing(&sandbox.config(), cs::ASTATION, 1);
    write_trust(&sandbox.config(), None);
    write_list(&sandbox.config());
    let _host = [start_agent(&sandbox), start_runtime(&sandbox)];
    let mut frontend = sandbox.spawn(&["cred", "get", "OPENAI_API_KEY"], &sandbox.home, &[]);
    assert!(!frontend.exits());
    let written = frontend.written();
    assert!(written.contains("/api/cred/v1"), "{written}");
    assert!(!written.contains("unlock"), "{written}");
}

/// Inside an agent session `get` asks for its session's unlock; one that
/// can't be made (here: the device has no sealed keys) is exit 4 with why,
/// nothing unlocked. That holds for an agent's very first command too, asked
/// before its worker said which process the agent is. What a grant and a
/// denial do: `tests/custody_unlock_binary.rs`.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "debug-only: the Station stand-in (ATEM_TEST_CRED_STATION)"
)]
fn an_agents_session_asks_for_its_own_unlock() {
    let sandbox = Sandbox::new();
    support::profile::write_pairing(&sandbox.config(), cs::ASTATION, 1);
    write_trust(&sandbox.config(), None);
    write_list(&sandbox.config());
    let out = sandbox.dir.path().join("out");
    std::fs::create_dir_all(&out).unwrap();
    let hold = out.join("hold_record");
    std::fs::write(&hold, "").unwrap();
    let _host = [
        start_agent(&sandbox),
        cs::start_runtime_with(&sandbox, &[("ATEM_TEST_PTY_FAULTS", &out)]),
    ];
    let (doc, _) = openai_doc();
    let station = sandbox.config().join("station.json");
    std::fs::write(&station, doc.to_string()).unwrap();
    // The agent: `atem cred get` on the session's terminal (stdin and
    // stdout), its stderr and exit code kept. Its worker says nothing of it
    // for the first second.
    let agent = sandbox.script(
        "agent",
        "(sleep 1; rm \"$CRED_OUT/hold_record\") &\n\"$CRED_ATEM\" cred get OPENAI_API_KEY 2> \"$CRED_OUT/stderr\"\necho $? > \"$CRED_OUT/code.partial\"\nmv \"$CRED_OUT/code.partial\" \"$CRED_OUT/code\"\necho AGENT_READY\nwhile IFS= read -r line; do :; done",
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
    assert!(stderr.contains("this session got no unlock: "), "{stderr}");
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
    let _host = ready_host(&sandbox);
    let (doc, _) = openai_doc();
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
/// fetch asks for no unlock; 0 the value alone on stdout; 2 not in the list,
/// or no directory yet (Astation's answer until a manager commits one); 3 a
/// scope whose key this host hasn't been given; 6 a directory below the
/// floor; 1 every refusal (403 "this session names no
/// host yet", 429, 503), its words plain.
#[test]
fn the_exit_codes_through_http() {
    let sandbox = Sandbox::new();
    let config = sandbox.config();
    let (doc, _) = openai_doc();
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
    assert_eq!(sandbox.runtime_pid(), None);
    write_trust(&config, None);
    write_list(&config);
    let _runtime = start_runtime(&sandbox);
    // 4: no agent, then a locked one; `GET device` asked first each time.
    let ran = get("OPENAI_API_KEY", &http.base);
    assert_eq!(ran.code, 4, "{ran:?}");
    assert_eq!(cs::lines(&http.asked()), ["device"]);
    let _agent = start_agent(&sandbox);
    let ran = get("OPENAI_API_KEY", &http.base);
    assert_eq!(ran.code, 4, "{ran:?}");
    assert!(ran.stderr.contains("atem cred unlock"), "{ran:?}");
    cs::unlock_agent(&sandbox);
    // 0: the value alone; the list's row and its own fetched.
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
    let kinds: Vec<&str> = fetched
        .iter()
        .map(|f| f.split(' ').next().unwrap())
        .collect();
    assert_eq!(kinds, ["device", "manifests", "row", "row"]);
    // 2: not in the list.
    let (ran, _) = run_over_http(
        &sandbox,
        &["cred", "get", "NOWHERE", "--global"],
        &sandbox.home,
        &doc,
    );
    assert_eq!(ran.code, 2, "{ran:?}");
    assert_eq!(ran.stderr, "atem cred: No such credential: NOWHERE\n");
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
    // 1: no directory, though this host's floor shows one existed (the read
    // before): withheld. 2: none on a fresh floor (nothing is written yet).
    let none = serde_json::json!({"device": [{"v": 1, "directory": null, "grants": []}]});
    let args = ["cred", "get", "OPENAI_API_KEY", "--global"];
    let (ran, _) = run_over_http(&sandbox, &args, &sandbox.home, &none);
    assert_eq!(ran.code, 1, "{ran:?}");
    write_trust(&config, None);
    let (ran, fetched) = run_over_http(&sandbox, &args, &sandbox.home, &none);
    assert_eq!(ran.code, 2, "{ran:?}");
    assert_eq!(fetched, ["device"]);
    // 3: a scope's key this host hasn't been given.
    let mut books = Books::new(scenario::Account::new());
    books.withhold(Scope::host("dev-1").unwrap());
    books.commit(vec![
        put_value(&Scope::host("dev-1").unwrap(), "HERE", "sk-here"),
        put_value(&Scope::Global, "OPENAI_API_KEY", "sk-o"),
    ]);
    let args = ["cred", "get", "OPENAI_API_KEY"];
    let (ran, _) = run_over_http(&sandbox, &args, &sandbox.home, &books.doc());
    assert_eq!(ran.code, 3, "{ran:?}");
    assert_eq!(
        ran.stderr,
        "atem cred: No access here: OPENAI_API_KEY is for every host; the lookup stops at this host, whose key this host hasn't been given\n"
    );
    // 6: a directory below this host's floor.
    let v = scenario::vectors();
    let case = v["reads"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["expect"]["exit"] == 6)
        .unwrap();
    write_trust(&config, Some(&case["floor"]));
    let (ran, _) = run_over_http(
        &sandbox,
        &["cred", "get", "ANTHROPIC_API_KEY", "--global"],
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
