//! `atem cred run`, the real binary end to end (designs/credentials.md
//! "`atem cred run`", "Connections on the host"): what a command gets of
//! each kind of credential, from its name and from an env file; its exit
//! code, and those of a lookup that fails, before anything starts; its
//! terminal and its signals; its output in an agent's session, with the
//! values hidden; and the local address of a connection. The Station is a
//! fake one over HTTP. The service behind a connection is a fake too, by a
//! debug hook (`ATEM_TEST_CRED_UPSTREAM`), so the one test that calls it is
//! ignored in a release build.
#![cfg(unix)]
mod support;

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use atem_client::credentials::Scope;
use support::cred_station::fake_http::{Answer, FakeHttp};
use support::cred_station::scenario::{entry, put_connection, put_names, put_value};
use support::cred_station::{self as cs, Ran, project_host, station_over_http};
use support::{Sandbox, within};

const APP_ID: &str = "0123456789abcdef0123456789abcdef";
const OTHER_APP_ID: &str = "fedcba9876543210fedcba9876543210";
const API_KEY: &str = "sk-or-1";
/// A value over two lines, as a key's file has.
const PEM: &str = "-----BEGIN-----\nAAAA\n";

/// A host in a project that holds the checkout's repo, and its Station:
/// `KEY` for the repo (`sk-repo`) and for every host (`sk-global`), `PEM`
/// and `fish-key` for every host, `ELSEWHERE` for another; `Agora:dev` for
/// the project, `Agora:prod` for every host and its default there;
/// `Open Router:team`, a service called from code; and `Slack:bot`, whose
/// connection has nothing for a command.
struct Host {
    station: FakeHttp,
    _host: [cs::Process; 2],
    sandbox: Sandbox,
}

impl Host {
    fn new() -> Self {
        let sandbox = Sandbox::new();
        let (host, mut books) = project_host(&sandbox, true);
        let global = Scope::Global;
        let repo = Scope::repo("github.com/agora-build/dialf").unwrap();
        let project = Scope::project(&support::r9log::project_id(cs::PROJECT)).unwrap();
        let other = Scope::host("dev-2").unwrap();
        let certificate = [("certificate", "00112233445566778899aabbccddeeff")];
        let service = [("base_url", "https://openrouter.ai/api/v1")];
        books.commit(vec![
            put_value(&repo, "KEY", "sk-repo"),
            put_value(&global, "KEY", "sk-global"),
            put_value(&global, "PEM", PEM),
            put_value(&global, "fish-key", "fish-1"),
            put_value(&other, "ELSEWHERE", "sk-elsewhere"),
            put_connection(&project, "Agora:dev", &[("app_id", APP_ID)], &certificate),
            put_connection(
                &global,
                "Agora:prod",
                &[("app_id", OTHER_APP_ID)],
                &certificate,
            ),
            put_connection(
                &global,
                "Open Router:team",
                &service,
                &[("api_key", API_KEY)],
            ),
            put_connection(&global, "Slack:bot", &[], &[("api_key", "xoxb-1")]),
            put_names(
                vec![
                    entry("KEY", None, "", &[&repo]),
                    entry("KEY", None, "", &[&global]),
                    entry("PEM", None, "", &[&global]),
                    entry("fish-key", Some("Fish Audio"), "", &[&global]),
                    entry("ELSEWHERE", None, "", &[&other]),
                    entry("Agora:dev", None, "", &[&project]),
                    entry("Agora:prod", None, "", &[&global]),
                    entry("Open Router:team", None, "", &[&global]),
                    entry("Slack:bot", None, "", &[&global]),
                ],
                &[("Agora", "Agora:prod", None)],
            ),
        ]);
        Self {
            station: station_over_http(books.doc()),
            _host: host,
            sandbox,
        }
    }

    fn checkout(&self) -> PathBuf {
        self.sandbox.home.join(cs::CHECKOUT)
    }

    /// `atem cred run <args>` in the checkout, no terminal.
    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(support::atem_bin());
        command
            .args(["cred", "run"])
            .args(args)
            .env_clear()
            .envs(self.sandbox.env())
            .env("ASTATION_RELAY_URL", &self.station.base)
            .current_dir(self.checkout())
            .stdin(Stdio::null());
        command
    }

    fn run(&self, args: &[&str]) -> Ran {
        ran(self.command(args))
    }

    /// `script` run with `sh` and `credentials`: its output.
    fn sh(&self, credentials: &[&str], script: &str) -> String {
        let ran = self.run(&[credentials, &["--", "sh", "-c", script]].concat());
        assert_eq!((ran.code, ran.stderr.as_str()), (0, ""), "{ran:?}");
        ran.stdout
    }

    /// Runs `script`, with `$ATEM` and `$OUT`, as an agent in a session in
    /// the checkout; `$OUT` once it is through.
    fn in_a_session(&self, script: &str) -> PathBuf {
        let out = self.sandbox.dir.path().join("out");
        std::fs::create_dir(&out).unwrap();
        let agent = format!("{script}\ntouch \"$OUT/done\"\nwhile IFS= read -r line; do :; done");
        let agent = self.sandbox.script("agent", &agent);
        let mut frontend = self.sandbox.spawn(
            &["agent", "launch", "claude"],
            &self.checkout(),
            &[
                ("CLAUDE_CLI_BIN", agent.to_str().unwrap()),
                ("ATEM", support::atem_bin().to_str().unwrap()),
                ("OUT", out.to_str().unwrap()),
                ("ASTATION_RELAY_URL", &self.station.base),
            ],
        );
        within("the agent's commands", || out.join("done").exists());
        self.sandbox.track();
        frontend.send(b"\x1dx");
        out
    }
}

fn ran(mut command: Command) -> Ran {
    let output = command.output().unwrap();
    Ran {
        code: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// What each kind of credential gives a command: a named value the variable
/// of its name, as `cred get` finds it from here and byte for byte; an
/// Agora connection its App ID, by which `atem token` in the command signs
/// for it, whatever project and certificate were set before; a connection
/// to a service its two variables. The key itself is in none.
#[test]
fn a_command_gets_its_credentials() {
    let host = Host::new();
    let both = host.sh(&["KEY", "PEM"], "printf '%s|%s' \"$KEY\" \"$PEM\"");
    assert_eq!(both, format!("sk-repo|{PEM}"));
    assert_eq!(host.sh(&["key"], "echo $key"), "sk-repo\n");

    let mut command = host.command(&["Agora:dev", "--", "sh", "-c"]);
    command
        .arg("echo $AGORA_APP_ID ${AGORA_APP_CERTIFICATE-none}; \"$ATEM\" token rtm create --rtm-user-id alice")
        .env("ATEM", support::atem_bin())
        .env("HTTPS_PROXY", "http://127.0.0.1:1")
        .env("AGORA_APP_ID", OTHER_APP_ID)
        .env("AGORA_APP_CERTIFICATE", "ffeeddccbbaa99887766554433221100");
    let token = ran(command);
    assert_eq!(token.code, 0, "{token:?}");
    let first = format!("{APP_ID} none\n");
    assert!(token.stdout.starts_with(&first), "{token:?}");
    let named = format!("Agora project: Agora:dev (App ID {APP_ID})\n");
    assert!(token.stderr.starts_with(&named), "{token:?}");

    let service = host.sh(&["Open Router:team"], "env");
    let var = |name: &str| {
        let line = service.lines().find_map(|line| line.strip_prefix(name));
        line.unwrap_or_else(|| panic!("no {name} in {service}"))
    };
    assert!(var("OPEN_ROUTER_BASE_URL=").starts_with("http://127.0.0.1:"));
    let token = var("OPEN_ROUTER_API_KEY=");
    assert!(token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit()));
    for name in ["NO_PROXY=", "no_proxy="] {
        assert_eq!(var(name), "127.0.0.1,localhost");
    }
    assert!(!service.contains(API_KEY));
}

/// An env file: each `VAR=credential:REF` filled in, also with spaces around
/// the reference, a service alone by its default, the other lines as they
/// are, a named credential beside them; the file isn't written.
#[test]
fn an_env_file_is_filled_in() {
    let host = Host::new();
    let file = host.checkout().join(".env");
    let text = "# keys\nFISH= credential:fish-key \nAPP=\"credential:Agora\"\nDEV=credential:Agora:dev\n\nPORT=3000\nNOTE= not credential:KEY\nAGORA_APP_ID=own\nAGORA_APP_CERTIFICATE=its\n";
    std::fs::write(&file, text).unwrap();
    let show =
        "echo \"$FISH $APP $DEV $PORT$NOTE $AGORA_APP_ID $AGORA_APP_CERTIFICATE ${KEY-none}\"";
    let all = format!("fish-1 {OTHER_APP_ID} {APP_ID} 3000 not credential:KEY own its");
    let filled = host.sh(&["--env-file", ".env"], show);
    assert_eq!(filled, format!("{all} none\n"));
    let filled = host.sh(&["KEY", "--env-file", ".env"], show);
    assert_eq!(filled, format!("{all} sk-repo\n"));
    assert_eq!(read(&file), text);
}

/// The exit code is the command's, a signal's as a shell reports it. A
/// credential that can't be used stops it before it starts, is named, and
/// gives `cred get`'s exit code; what can't be set is refused as well.
#[test]
fn the_exit_code_is_the_commands_or_the_lookups() {
    let host = Host::new();
    for (script, code) in [("exit 0", 0), ("exit 7", 7), ("kill -TERM $$", 143)] {
        let ran = host.run(&["KEY", "--", "sh", "-c", script]);
        assert_eq!((ran.code, ran.stderr.as_str()), (code, ""), "{script}");
    }
    let env = |name: &str, text: &str| {
        let path = host.checkout().join(name);
        std::fs::write(&path, text).unwrap();
    };
    env("unknown.env", "A=credential:KEY\nB=credential:NOWHERE\n");
    env("twice.env", "KEY=1\n");
    env("service.env", "X=credential:Open Router\n");
    env("broken.env", "A=1\nsk-secret\n");
    let certificate = "AGORA_APP_CERTIFICATE=ffeeddccbbaa99887766554433221100\n";
    env("certificate.env", certificate);
    let both = format!("AGORA_APP_ID=credential:Agora:dev\n{certificate}");
    env("both.env", &both);
    let started = host.checkout().join("started");
    let refused = |args: &[&str], code: i32, said: &str| {
        let ran = host.run(&[args, &["--", "touch", "started"]].concat());
        let said = format!("atem cred: {said}\n");
        let what = (ran.code, ran.stderr.as_str(), ran.stdout.as_str());
        assert_eq!(what, (code, said.as_str(), ""), "{args:?}");
        assert!(!started.exists(), "{args:?}");
    };
    let nowhere = "No such credential: NOWHERE";
    refused(&["KEY", "NOWHERE"], 2, nowhere);
    refused(&["--env-file", "unknown.env"], 2, nowhere);
    refused(
        &["KEY", "ELSEWHERE"],
        3,
        "No access here: ELSEWHERE is for host dev-2",
    );
    refused(
        &["Fish Audio"],
        1,
        "fish-key isn't a valid variable name; write VAR=credential:fish-key in a file and give it with --env-file",
    );
    refused(
        &["Slack:bot"],
        1,
        "Slack:bot has no base_url, so there is nothing a command can use",
    );
    refused(
        &["Agora:dev", "Agora:prod"],
        1,
        "AGORA_APP_ID would be set twice",
    );
    refused(
        &["KEY", "--env-file", "twice.env"],
        1,
        "KEY would be set twice",
    );
    // It would sign in place of the connection's.
    for args in [
        &["Agora:dev", "--env-file", "certificate.env"][..],
        &["--env-file", "both.env"],
    ] {
        refused(args, 1, "AGORA_APP_CERTIFICATE would be set twice");
    }
    refused(
        &["--env-file", "service.env"],
        1,
        "Open Router:team can't fill in X: it gives two variables, OPEN_ROUTER_BASE_URL and OPEN_ROUTER_API_KEY; name it on the command line",
    );
    refused(
        &["--env-file", "broken.env"],
        1,
        "broken.env line 2 is not NAME=value",
    );
    refused(
        &["--env-file", "none.env"],
        1,
        "none.env: No such file or directory (os error 2)",
    );
    let ran = host.run(&["KEY", "--", "no-such-command"]);
    let said = "atem cred: no-such-command: No such file or directory (os error 2)\n";
    assert_eq!((ran.code, ran.stderr.as_str()), (1, said));
    // clap's own: nothing to run, or nothing to run it with.
    for args in [&["KEY"][..], &["--", "true"]] {
        let ran = host.run(args);
        assert!(ran.code == 2 && ran.stderr.starts_with("error:"), "{ran:?}");
    }
    let (_, _, locked) = host.sandbox.atem(&["cred", "lock"]);
    assert!(locked);
    let ran = host.run(&["KEY", "--", "touch", "started"]);
    assert_eq!(ran.code, 4, "{ran:?}");
    assert!(ran.stderr.starts_with("atem cred: Locked: "), "{ran:?}");
    assert!(!started.exists());
}

/// Outside a session the command has the terminal itself, and Ctrl-C is the
/// command's to answer; a request to end that only `atem` gets reaches it;
/// and a signal ignored before, as `nohup` does, stays ignored.
#[test]
fn a_command_has_the_terminal_and_the_signals() {
    let host = Host::new();
    let on = |signal: &str, code: u8| {
        format!("trap 'echo CAUGHT; exit {code}' {signal}; echo READY; while :; do sleep 0.1; done")
    };
    let script = format!("test -t 0 && test -t 1 && test -t 2 && {}", on("INT", 3));
    let mut frontend = host.sandbox.spawn(
        &["cred", "run", "KEY", "--", "sh", "-c", &script],
        &host.checkout(),
        &[("ASTATION_RELAY_URL", &host.station.base)],
    );
    frontend.shows("READY");
    frontend.send(b"\x03");
    assert!(!frontend.exits());
    let status = frontend.child.wait().unwrap();
    assert_eq!(status.exit_code(), 3, "{}", frontend.written());
    assert!(frontend.written().contains("CAUGHT"));

    let mut command = host.command(&["KEY", "--", "sh", "-c", &on("TERM", 5)]);
    let mut child = command.stdout(Stdio::piped()).spawn().unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    out.read_line(&mut line).unwrap();
    assert_eq!(line, "READY\n");
    // SAFETY: this test's own child, not waited for yet.
    unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
    assert_eq!(child.wait().unwrap().code(), Some(5));
    out.read_to_string(&mut line).unwrap();
    assert_eq!(line, "READY\nCAUGHT\n");

    let atem = support::atem_bin();
    for signal in ["HUP", "INT", "QUIT"] {
        let command = format!("kill -{signal} $$; echo alive");
        let script = format!(
            "trap '' {signal}; exec \"{}\" cred run KEY -- sh -c '{command}'",
            atem.display()
        );
        assert_eq!(host.sh(&["PEM"], &script), "alive\n", "{signal}");
    }
}

/// In an agent's session the command's output and errors come through with
/// each value and temporary token hidden, wherever they were written in two;
/// an App ID, an address and a file's own lines are no secret. The exit code
/// is the command's, and what it leaves running isn't waited for. Output
/// that can't be written is said, a reader that left isn't.
#[test]
fn a_sessions_output_hides_the_values() {
    let host = Host::new();
    let env_file = host.checkout().join(".env");
    std::fs::write(&env_file, "VOICE=credential:fish-key\nPORT=3000\n").unwrap();
    // Longer than a read, and no text.
    let bytes: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(host.checkout().join("bytes"), &bytes).unwrap();
    let out = host.in_a_session(
        r#"
run() { n=$1; shift; "$ATEM" cred run "$@" > "$OUT/$n.out" 2> "$OUT/$n.err" < /dev/null; echo $? > "$OUT/$n.code"; }
run 1 KEY PEM --env-file .env -- sh -c 'printf "a%sb\n%s$VOICE $PORT\n" "$KEY" "$PEM"; echo "$KEY" >&2; printf "sk-" ; printf "repo sk-rep"; exit 9'
run 2 Agora:dev "Open Router" -- sh -c 'echo $AGORA_APP_ID ${OPEN_ROUTER_BASE_URL%:*} $OPEN_ROUTER_API_KEY'
run 3 KEY -- sh -c '(while [ ! -e "$OUT/done" ]; do sleep 0.1; done) & echo "$KEY"'
run 4 KEY -- cat bytes
run 5 PEM -- sh -c 'printf "%s and more" "$(printf %s "$PEM")"'
"$ATEM" cred run KEY -- seq 1 100000 2> "$OUT/left" | head -n 1 > "$OUT/head"
if [ -e /dev/full ]; then "$ATEM" cred run KEY -- echo hi > /dev/full 2> "$OUT/full"; fi
"$ATEM" cred get KEY > "$OUT/get"
"#,
    );
    let gave = |n: u32| {
        let of = |what: &str| read(&out.join(format!("{n}.{what}")));
        (of("code"), of("out"), of("err"))
    };
    let key = "[KEY hidden by Atem]";
    let shown =
        format!("a{key}b\n[PEM hidden by Atem]\n[fish-key hidden by Atem] 3000\n{key} sk-rep");
    assert_eq!(gave(1), ("9\n".into(), shown, format!("{key}\n")));
    let shown = format!("{APP_ID} http://127.0.0.1 [Open Router:team hidden by Atem]\n");
    assert_eq!(gave(2), ("0\n".into(), shown, String::new()));
    assert_eq!(gave(3), ("0\n".into(), format!("{key}\n"), String::new()));
    assert!(std::fs::read(out.join("4.out")).unwrap() == bytes);
    let shown = "[PEM hidden by Atem] and more".to_string();
    assert_eq!(gave(5), ("0\n".into(), shown, String::new()));
    assert_eq!(read(&out.join("head")), "1\n");
    assert_eq!(read(&out.join("left")), "");
    if Path::new("/dev/full").exists() {
        let said = "atem cred: the command's output can't be written: No space left on device (os error 28)\n";
        assert_eq!(read(&out.join("full")), said);
    }
    assert_eq!(read(&out.join("get")), "sk-repo");
}

/// A command's call to its local address, which takes the temporary token:
/// the status and the answer, then a second token's.
const CALL: &str = r#"
import os, sys, urllib.error, urllib.request
base, token = os.environ["OPEN_ROUTER_BASE_URL"], os.environ["OPEN_ROUTER_API_KEY"]
print(base)
for given in (token, "another"):
    r = urllib.request.Request(base + "/chat/completions?x=1", data=b"{}",
        headers={"Authorization": "Bearer " + given})
    try:
        with urllib.request.urlopen(r, timeout=30) as a:
            print(a.status, a.read().decode())
    except urllib.error.HTTPError as e:
        print(e.code)
sys.stdin.read()
"#;

/// The local address of a connection: a command's call goes to the service
/// with the connection's key in place of the temporary token, not through
/// the command's HTTP proxy; another token's nowhere; and the address is gone
/// when the command ends.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "debug-only: the fake service (ATEM_TEST_CRED_UPSTREAM)"
)]
fn a_command_calls_a_service_through_its_local_address() {
    support::python_ready();
    let service = FakeHttp::start(|_| Some(Answer::json(200, r#"{"ok":true}"#)));
    let host = Host::new();
    let proxy = host.checkout().join("proxy.env");
    std::fs::write(&proxy, "http_proxy=http://127.0.0.1:1\n").unwrap();
    let named = ["Open Router", "--env-file", "proxy.env", "--"];
    let mut command = host.command(&[&named[..], &["python3", "-Iu", "-c", CALL]].concat());
    command
        .env(
            "ATEM_TEST_CRED_UPSTREAM",
            format!("{}/api/v1", service.base),
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    let mut child = command.spawn().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let base = lines.next().unwrap().unwrap();
    assert_eq!(lines.next().unwrap().unwrap(), r#"200 {"ok":true}"#);
    assert_eq!(lines.next().unwrap().unwrap(), "401");
    let asked = service.asked();
    let [asked] = asked.as_slice() else {
        panic!("{asked:?}")
    };
    let call = (
        asked.method.as_str(),
        asked.path.as_str(),
        asked.query.as_str(),
    );
    assert_eq!(call, ("POST", "/api/v1/chat/completions", "x=1"));
    // What the hook sends for the key.
    use sha2::{Digest, Sha256};
    let hex: String = Sha256::digest(API_KEY)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let bearer = format!("Bearer atem-test-{hex}");
    assert_eq!(asked.header("authorization"), Some(bearer.as_str()));
    let address = base.strip_prefix("http://").unwrap();
    assert!(std::net::TcpStream::connect(address).is_ok());
    child.stdin.take().unwrap().write_all(b"done").unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(0));
    assert!(std::net::TcpStream::connect(address).is_err());
}
