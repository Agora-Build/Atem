//! The account's MCP servers in a session (designs/credentials.md "MCP
//! servers"), the real binary end to end with agents that record what they
//! got: how Claude Code and Codex are told of a server; the session's own
//! address of one that needs a secret, its token, and what reaches the server;
//! a server that is a program, its environment, exit code and end; the ones
//! left out, and why; a Station that doesn't answer; and that no secret is on
//! a command line, in the agent's environment, in a file of the profile or in
//! a log. The Station is a fake one over HTTP. The MCP server is a fake too,
//! by a debug hook (`ATEM_TEST_CRED_UPSTREAM`), so the tests that call it are
//! ignored in a release build.
mod support;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use atem_client::credentials::Scope;
use serde_json::{Value, json};
use support::cred_station::fake_http::{Answer, FakeHttp};
use support::cred_station::scenario::{entry, put_connection, put_names};
use support::cred_station::{self as cs, Ran, group_host, station_with_rows};
use support::{Frontend, Sandbox, within};

const HEADER: &str = "dummy-header-secret-1";
const QUERY: &str = "dummy-query-secret-2";
const ENV: &str = "dummy-env-secret-3";

/// The sandbox's runtime, its log where a detached one has it.
struct Runtime(Child);

impl Runtime {
    fn start(sandbox: &Sandbox, station: &str, server: &str) -> Self {
        let socket = sandbox.config().join("runtime.socket");
        let _ = std::fs::remove_file(&socket);
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(sandbox.config().join("runtime.log"))
            .unwrap();
        let child = Command::new(support::atem_bin())
            .arg("runtime")
            .env_clear()
            .envs(sandbox.env())
            .env("ASTATION_RELAY_URL", station)
            .env("ATEM_TEST_CRED_UPSTREAM", server)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap();
        within("the runtime to listen", || socket.exists());
        sandbox.track();
        Self(child)
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A host in a group that holds the checkout's repo, its Station and an MCP
/// server's stand-in. The account's servers:
///
/// - `GitHub Copilot`, for the group, needs a header and a query;
/// - `Docs`, for every host, needs nothing;
/// - `My Files`, for every host, is a program (`program`) with an argument
///   and an environment;
/// - `Gone` is a program this host hasn't, `Off` isn't ticked, `Elsewhere`
///   is for another host.
struct Host {
    station: FakeHttp,
    server: FakeHttp,
    runtime: Option<Runtime>,
    _agent: cs::Process,
    /// Where the agents and the program write, outside the profile.
    out: tempfile::TempDir,
    sandbox: Sandbox,
}

impl Host {
    fn new() -> Self {
        Self::with_rows(usize::MAX)
    }

    /// One whose Station answers only the first `rows` requests for a row.
    fn with_rows(rows: usize) -> Self {
        let sandbox = Sandbox::new();
        let program = sandbox.script(
            "my program",
            r#"printf '%s\n' "$TOKEN" "$#" "$1" "$$" > "$OUT/program.partial"
mv "$OUT/program.partial" "$OUT/program"
echo "from the program" >&2
while IFS= read -r line; do echo "answer: $line"; done
exit 7"#,
        );
        let ([agent, runtime], mut books) = group_host(&sandbox, true);
        drop(runtime);
        let global = Scope::Global;
        let group = Scope::group(&support::r9log::group_id(cs::GROUP)).unwrap();
        let other = Scope::host("dev-2").unwrap();
        let url = [("url", "https://mcp.example.com/v1/mcp")];
        let off = [url[0], ("off", "1")];
        let headers = format!(r#"{{"X-Key":"{HEADER}"}}"#);
        let env = format!(r#"{{"TOKEN":"{ENV}"}}"#);
        let program = [
            ("command", program.to_str().unwrap()),
            ("args", r#"["a b"]"#),
        ];
        books.commit(vec![
            put_connection(
                &group,
                "MCP:GitHub Copilot",
                &url,
                &[("headers", &headers), ("query", QUERY)],
            ),
            put_connection(
                &global,
                "MCP:Docs",
                &[("url", "https://docs.example.com/mcp")],
                &[],
            ),
            put_connection(&global, "MCP:My Files", &program, &[("env", &env)]),
            put_connection(&global, "MCP:Gone", &[("command", "not-here")], &[]),
            put_connection(&global, "MCP:Off", &off, &[]),
            put_connection(&other, "MCP:Elsewhere", &url, &[]),
            put_names(
                vec![
                    entry("MCP:GitHub Copilot", None, "", &[&group]),
                    entry("MCP:Docs", None, "How the product works", &[&global]),
                    entry("MCP:My Files", None, "", &[&global]),
                    entry("MCP:Gone", None, "", &[&global]),
                    entry("MCP:Off", None, "", &[&global]),
                    entry("MCP:Elsewhere", None, "", &[&other]),
                ],
                &[],
            ),
        ]);
        let station = station_with_rows(books.doc(), rows);
        let server = FakeHttp::start(|_| {
            let answer = Answer::json(200, r#"{"from":"the server"}"#);
            Some(answer.header("Mcp-Session-Id", "s-1"))
        });
        let runtime = Runtime::start(&sandbox, &station.base, &server.base);
        Self {
            station,
            server,
            runtime: Some(runtime),
            _agent: agent,
            out: tempfile::tempdir().unwrap(),
            sandbox,
        }
    }

    fn checkout(&self) -> PathBuf {
        self.sandbox.home.join(cs::CHECKOUT)
    }

    fn out(&self, name: &str) -> PathBuf {
        self.out.path().join(name)
    }

    /// `atem <args>` in the checkout, outside any session.
    fn atem(&self, args: &[&str]) -> Ran {
        cs::run_http(&self.sandbox, args, &self.checkout(), &self.station.base)
    }

    /// An agent's session in the checkout. The agent records its arguments
    /// and its environment, then runs each line it is typed.
    fn launch(&self, provider: &str) -> Session<'_> {
        let agent = self.sandbox.script(
            provider,
            &format!(
                r#"printf '%s\0' "$@" > "$OUT/{provider}.args"
env > "$OUT/{provider}.env.partial"
mv "$OUT/{provider}.env.partial" "$OUT/{provider}.env"
echo AGENT_READY
while IFS= read -r line; do eval "$line"; done"#
            ),
        );
        let bin = format!("{}_CLI_BIN", provider.to_uppercase());
        let mut frontend = self.sandbox.spawn(
            &["agent", "launch", provider],
            &self.checkout(),
            &[
                (&bin, agent.to_str().unwrap()),
                ("OUT", self.out.path().to_str().unwrap()),
                ("ASTATION_RELAY_URL", &self.station.base),
            ],
        );
        within("the agent to start", || {
            assert!(
                frontend.child.try_wait().unwrap().is_none(),
                "{}",
                frontend.written()
            );
            self.out(&format!("{provider}.env")).exists()
        });
        self.sandbox.track();
        Session {
            host: self,
            provider: provider.to_string(),
            frontend,
        }
    }

    /// No secret of a server's, nor what the debug hook sends in place of
    /// one, is in a file of the profile, a log or the sandbox at all, nor in
    /// the command line or the environment of a session's processes.
    fn keeps_the_secrets(&self) {
        let secrets = [HEADER, QUERY, ENV, "atem-test-"];
        let clean = |what: &str, bytes: &[u8]| {
            for secret in secrets {
                let found = bytes.windows(secret.len()).any(|w| w == secret.as_bytes());
                assert!(!found, "{secret} is in {what}");
            }
        };
        let mut files = 0;
        let mut folders = vec![self.sandbox.dir.path().to_path_buf()];
        while let Some(folder) = folders.pop() {
            for entry in std::fs::read_dir(folder).unwrap().flatten() {
                let (path, kind) = (entry.path(), entry.file_type().unwrap());
                if kind.is_dir() {
                    folders.push(path);
                } else if kind.is_file() {
                    // One that has gone since held nothing for long.
                    let Ok(bytes) = std::fs::read(&path) else {
                        continue;
                    };
                    clean(&path.display().to_string(), &bytes);
                    files += 1;
                }
            }
        }
        assert!(files > 10, "{files}");
        if !cfg!(target_os = "linux") {
            return;
        }
        let records = self.sandbox.records();
        assert!(!records.is_empty());
        let mut pids = vec![self.sandbox.runtime_pid().unwrap() as u64];
        for record in records {
            pids.extend(["worker_pid", "agent_pid"].map(|pid| record[pid].as_u64().unwrap()));
        }
        for pid in pids {
            let command = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap();
            assert!(!command.is_empty());
            clean(&format!("the command line of {pid}"), &command);
            // A process with a secret in its memory refuses.
            if let Ok(environment) = std::fs::read(format!("/proc/{pid}/environ")) {
                clean(&format!("the environment of {pid}"), &environment);
            }
        }
    }
}

struct Session<'a> {
    host: &'a Host,
    provider: String,
    frontend: Frontend,
}

impl Session<'_> {
    fn args(&self) -> Vec<String> {
        let args = read(&self.host.out(&format!("{}.args", self.provider)));
        let args = args.strip_suffix('\0').unwrap_or_default();
        args.split('\0').map(str::to_owned).collect()
    }

    /// The agent's environment variable `name`.
    fn var(&self, name: &str) -> Option<String> {
        let env = read(&self.host.out(&format!("{}.env", self.provider)));
        let var = |line: &str| Some(line.strip_prefix(name)?.strip_prefix('=')?.to_owned());
        env.lines().find_map(var)
    }

    /// What Claude Code reads of `--mcp-config`.
    fn claude_servers(&self) -> Value {
        let args = self.args();
        let file = args.iter().find_map(|a| a.strip_prefix("--mcp-config="));
        let settings: Value = serde_json::from_str(&read(Path::new(file.unwrap()))).unwrap();
        settings["mcpServers"].clone()
    }

    /// Codex's `mcp_servers`, each `-c` value read as TOML.
    fn codex_servers(&self) -> toml::Value {
        let args = self.args();
        let set = args.windows(2).filter(|w| w[0] == "-c");
        let set: String = set.map(|w| format!("{}\n", w[1])).collect();
        let read: toml::Value = toml::from_str(&set).unwrap();
        read["mcp_servers"].clone()
    }

    /// Runs `command` as the agent: its exit code, stdout and stderr.
    fn runs(&mut self, command: &str) -> Ran {
        let [code, out, err] = ["code", "stdout", "stderr"].map(|name| self.host.out(name));
        let _ = std::fs::remove_file(&code);
        let line = format!(
            "({command}) > \"$OUT/stdout\" 2> \"$OUT/stderr\"; echo $? > \"$OUT/c\"; mv \"$OUT/c\" \"$OUT/code\"\r"
        );
        self.frontend.send(line.as_bytes());
        within(command, || code.exists());
        Ran {
            code: read(&code).trim().parse().unwrap(),
            stdout: read(&out),
            stderr: read(&err),
        }
    }

    /// Ends the session, and returns once its worker is gone.
    fn stop(mut self) {
        let sid = self.frontend.detach();
        let (_, err, ok) = self.host.sandbox.atem(&["agent", "stop", &sid]);
        assert!(ok, "{err}");
        within("the worker to end", || {
            let mut records = self.host.sandbox.records().into_iter();
            !records.any(|record| record["session_id"] == *sid)
        });
    }
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// A call to `url` with `token`: its status and answer; none when nothing
/// listens there.
fn call(url: &str, token: &str) -> Option<(u16, String)> {
    let (address, path) = url
        .strip_prefix("http://")
        .unwrap()
        .split_once('/')
        .unwrap();
    let mut stream = TcpStream::connect(address).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let head = format!(
        "POST /{path} HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {token}\r\nMcp-Session-Id: s-1\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
    );
    stream.write_all(head.as_bytes()).unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    let status = answer.split(' ').nth(1).unwrap().parse().unwrap();
    let body = answer.split_once("\r\n\r\n").unwrap().1.to_string();
    Some((status, body))
}

/// The `atem` an agent starts a server's program with.
fn own_program() -> String {
    let atem = std::fs::canonicalize(support::atem_bin()).unwrap();
    atem.to_str().unwrap().to_owned()
}

/// What the debug hook sends for `value`.
fn dummy(value: &str) -> String {
    use sha2::{Digest, Sha256};
    let hex = Sha256::digest(value);
    let hex: String = hex.iter().map(|b| format!("{b:02x}")).collect();
    format!("atem-test-{hex}")
}

/// Claude Code and Codex each get the same three of the six, for that session
/// only: one by its own address, one by an address of the session's with a
/// token of its own, and one as a program that `atem` starts. The secret
/// goes to the server and stands nowhere else. The fourth in scope, whose
/// program isn't here, is left out, and the session says so.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "debug-only: the fake MCP server (ATEM_TEST_CRED_UPSTREAM)"
)]
fn an_agent_gets_the_servers_and_no_secret() {
    let host = Host::new();
    let claude = host.launch("claude");
    let gone = "MCP server Gone was left out: not-here isn't installed here";
    claude.frontend.shows(gone);
    let got = claude.claude_servers();
    let copilot = &got["atem_github_copilot"];
    let url = copilot["url"].as_str().unwrap().to_owned();
    assert!(
        url.starts_with("http://127.0.0.1:") && url.ends_with("/mcp"),
        "{url}"
    );
    let bearer = copilot["headers"]["Authorization"].as_str().unwrap();
    let token = bearer.strip_prefix("Bearer ").unwrap().to_owned();
    let program = json!({
        "type": "stdio", "command": own_program(), "args": ["mcp-server", "My Files"],
    });
    let expected = json!({
        "atem_github_copilot": {"type": "http", "url": url, "headers": {"Authorization": bearer}},
        "atem_docs": {"type": "http", "url": "https://docs.example.com/mcp"},
        "atem_my_files": program,
    });
    assert_eq!(got, expected);
    let args = claude.args().join(" ");
    assert!(!args.contains(&token) && !args.contains("strict"), "{args}");

    let codex = host.launch("codex");
    codex.frontend.shows(gone);
    let args = codex.args();
    assert!(!args.contains(&"--no-daemon".to_string()), "{args:?}");
    let got = codex.codex_servers();
    let of = |name: &str, key: &str| got[name][key].as_str().unwrap().to_owned();
    assert_eq!(got.as_table().unwrap().len(), 3, "{got}");
    assert_eq!(of("atem_docs", "url"), "https://docs.example.com/mcp");
    assert_eq!(of("atem_my_files", "command"), own_program());
    let run = got["atem_my_files"]["args"].as_array().unwrap();
    assert_eq!(run[..], ["mcp-server".into(), "My Files".into()]);
    let codex_url = of("atem_github_copilot", "url");
    let var = of("atem_github_copilot", "bearer_token_env_var");
    let codex_token = codex.var(&var).unwrap();
    assert!(!args.join(" ").contains(&codex_token));

    // Each session's token is good at its own address.
    let answer = Some((200, r#"{"from":"the server"}"#.to_string()));
    assert_eq!(call(&url, &token), answer);
    assert_eq!(call(&codex_url, &codex_token), answer);
    assert_eq!(call(&url, &codex_token).unwrap().0, 401);
    assert_eq!(call(&format!("{url}/more"), &token).unwrap().0, 404);
    let asked = host.server.asked();
    assert_eq!(asked.len(), 2);
    for asked in asked {
        assert_eq!((&*asked.method, &*asked.path), ("POST", "/v1/mcp"));
        assert_eq!(asked.query, dummy(QUERY));
        assert_eq!(asked.header("x-key"), Some(&*dummy(HEADER)));
        assert_eq!(asked.header("mcp-session-id"), Some("s-1"));
        assert_eq!(asked.header("authorization"), None);
    }
    for session in [&claude, &codex] {
        assert_eq!(session.var("TOKEN"), None);
    }
    host.keeps_the_secrets();

    // One session's end leaves the other's address.
    let file = claude
        .args()
        .iter()
        .find_map(|a| Some(a.strip_prefix("--mcp-config=")?.to_owned()));
    claude.stop();
    assert!(!Path::new(&file.unwrap()).exists());
    assert_eq!(call(&url, &token), None);
    assert_eq!(call(&codex_url, &codex_token), answer);
}

/// A server's program, started by the agent as its settings say: it has the
/// server's argument and environment, the agent's input and output and
/// nothing of Atem's between them, and its own exit code; its secret is
/// nowhere else. It ends with the session. One that isn't a program, isn't
/// ticked or isn't for this session is refused, and so is every caller outside
/// a session.
#[test]
fn a_program_runs_with_its_environment_alone() {
    let host = Host::new();
    let mut agent = host.launch("claude");
    let program = agent.claude_servers()["atem_my_files"].clone();
    assert_eq!(program["command"], *own_program());
    let start = format!("exec '{}' mcp-server", own_program());
    let ran = agent.runs(&format!("printf 'one\\ntwo\\n' | {start} 'My Files'"));
    let said = (ran.code, ran.stdout.as_str(), ran.stderr.as_str());
    assert_eq!(
        said,
        (7, "answer: one\nanswer: two\n", "from the program\n")
    );
    let had = read(&host.out("program"));
    assert!(had.starts_with(&format!("{ENV}\n1\na b\n")), "{had}");
    // Codex passes a program few variables but those its settings name (and
    // here where this test's program writes).
    let mut codex = host.launch("codex");
    let settings = codex.codex_servers()["atem_my_files"].clone();
    let named = settings["env_vars"].as_array().unwrap();
    let passed = ["HOME", "PATH", "OUT"].into_iter();
    let passed = passed.chain(named.iter().map(|name| name.as_str().unwrap()));
    let passed: String = passed.map(|name| format!("{name}=\"${name}\" ")).collect();
    let ran = codex.runs(&format!(
        "echo one | env -i {passed}'{}' mcp-server 'My Files'",
        settings["command"].as_str().unwrap()
    ));
    let said = (ran.code, ran.stdout.as_str(), ran.stderr.as_str());
    assert_eq!(said, (7, "answer: one\n", "from the program\n"));

    for (name, code, why) in [
        ("Docs", 1, "MCP:Docs has an address and no program"),
        ("Off", 1, "MCP:Off isn't ticked any more"),
        (
            "Gone",
            1,
            "not-here: No such file or directory (os error 2)",
        ),
        ("Nowhere", 2, "No such credential: MCP:Nowhere"),
        (
            "Elsewhere",
            3,
            "No access here: MCP:Elsewhere is for host dev-2",
        ),
    ] {
        let ran = agent.runs(&format!("{start} {name}"));
        let said = (ran.code, ran.stdout.as_str(), ran.stderr.as_str());
        assert_eq!(said, (code, "", &*format!("atem mcp-server: {why}\n")));
    }
    let ran = host.atem(&["mcp-server", "My Files"]);
    let why = "atem mcp-server: only an agent that Atem started gets an MCP server\n";
    let said = (ran.code, ran.stdout.as_str(), ran.stderr.as_str());
    assert_eq!(said, (1, "", why));

    // `atem` became the program: its process is the one the agent started.
    std::fs::remove_file(host.out("program")).unwrap();
    let line = format!(
        r#"sh -c "echo \$\$ > '$OUT/pid'; {start} 'My Files'" < /dev/tty > /dev/null 2>&1 &"#
    );
    agent.frontend.send(format!("{line}\r").as_bytes());
    within("the program to start", || host.out("program").exists());
    host.keeps_the_secrets();
    let pid = read(&host.out("pid")).trim().to_owned();
    assert_eq!(read(&host.out("program")).lines().nth(3), Some(&*pid));
    let pid = pid.parse().unwrap();
    // SAFETY: signal 0 only asks whether this test's own process is there.
    let runs = || unsafe { libc::kill(pid, 0) == 0 };
    assert!(runs());
    agent.stop();
    within("the program to end", || !runs());
}

/// A locked host gives none, and one whose Station doesn't answer none
/// either: the agent starts all the same, and soon, and each server for this
/// place is named with why. The next launch gets them again.
#[test]
fn a_host_that_cant_read_them_starts_the_agent_without() {
    let mut host = Host::new();
    let without = |host: &Host, why: &str| {
        let started = Instant::now();
        let agent = host.launch("claude");
        // The wait is 5 s (`creds::cmd::SERVERS_WAIT`).
        assert!(started.elapsed() < Duration::from_secs(10), "{why}");
        let args = agent.args().join(" ");
        assert!(!args.contains("mcp-config"), "{args}");
        agent.frontend.shows(" was left out: ");
        let log = host.sandbox.config().join("runtime.log");
        for name in ["GitHub Copilot", "Docs", "My Files", "Gone"] {
            let line = format!("MCP server {name} was left out: {why}");
            within(&line, || read(&log).contains(&line));
        }
        assert!(!read(&log).contains("Elsewhere"));
        agent.stop();
        std::fs::remove_file(host.out("claude.env")).unwrap();
    };
    assert_eq!(host.atem(&["cred", "list"]).code, 0);
    let ran = host.atem(&["cred", "lock"]);
    assert_eq!(ran.code, 0, "{ran:?}");
    without(&host, "this host is locked");
    host._agent = cs::start_agent(&host.sandbox);
    cs::unlock_agent(&host.sandbox);

    // It takes the call and says nothing.
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", silent.local_addr().unwrap());
    drop(host.runtime.take());
    let runtime = Runtime::start(&host.sandbox, &base, &host.server.base);
    without(&host, "the Station took too long");
    drop(runtime);

    host.runtime = Some(Runtime::start(
        &host.sandbox,
        &host.station.base,
        &host.server.base,
    ));
    let agent = host.launch("claude");
    assert_eq!(agent.claude_servers().as_object().unwrap().len(), 3);
}

/// A Station that stops answering in the middle: the servers it had given are
/// the agent's, and each of the others is named with why.
#[test]
fn a_slow_station_leaves_out_what_it_hasnt_given() {
    // The list of names, and the first server in it.
    let host = Host::with_rows(2);
    let started = Instant::now();
    let agent = host.launch("claude");
    assert!(started.elapsed() < Duration::from_secs(10));
    let got = agent.claude_servers();
    let names: Vec<_> = got.as_object().unwrap().keys().collect();
    assert_eq!(names, ["atem_github_copilot"]);
    let log = host.sandbox.config().join("runtime.log");
    for name in ["Docs", "My Files", "Gone", "Off"] {
        let line = format!("MCP server {name} was left out: the Station took too long");
        within(&line, || read(&log).contains(&line));
    }
    assert!(!read(&log).contains("GitHub Copilot"));
}

/// `atem cred` shows an MCP server as any connection, and its access is asked
/// for the same way. It has nothing for a command: `get` and `run` say who
/// gets it, whatever it is called by.
#[test]
fn the_credential_commands_know_an_mcp_server() {
    let host = Host::new();
    let ran = host.atem(&["cred", "list", "MCP:Docs"]);
    assert_eq!(ran.code, 0, "{ran:?}");
    let shown = ran.stdout.contains("MCP:Docs") && ran.stdout.contains("How the product works");
    assert!(shown, "{ran:?}");

    let env_file = host.checkout().join(".env");
    std::fs::write(&env_file, "X=credential:MCP:Docs\n").unwrap();
    let ran = host.atem(&["cred", "default", "MCP:Docs"]);
    assert_eq!(ran.code, 0, "{ran:?}");
    for args in [
        &["get", "MCP:Docs"][..],
        &["get", "mcp:Docs"],
        &["get", "MCP"],
        &["run", "MCP:Docs", "--", "true"],
        &["run", "MCP", "--", "true"],
        &["run", "--env-file", ".env", "--", "true"],
    ] {
        let ran = host.atem(&[&["cred"], args].concat());
        let who = "is an MCP server: agents started by Atem get it by themselves\n";
        assert!(ran.stderr.ends_with(who), "{args:?}: {ran:?}");
        assert_eq!((ran.code, ran.stdout.as_str()), (1, ""), "{args:?}");
    }
    let why = ["--why", "To read the files"];
    let ran = host.atem(&[&["cred", "request", "MCP:Elsewhere"][..], &why].concat());
    assert_eq!(ran.code, 0, "{ran:?}");
}
