//! What `atem token`, `atem serv rtc`, `atem serv convo`, `atem status` and
//! `atem config show` do with the account's credentials, the real binary end
//! to end (designs/credentials.md "Connections on the host", "Lookup"): which
//! Agora project signs a token and what each source says when it can't; the
//! servers' token endpoint, which asks the cred agent for every token; and
//! `convo.toml`'s `credential:` references, sent to a fake ConvoAI server and
//! shown nowhere, and the wizard that writes them. The Station is a fake one over HTTP, so all of it runs in
//! every build. No test calls Agora: its hosts are behind a proxy that isn't
//! there, and the App IDs and certificates are made up here.
#![cfg(unix)]
mod support;

use atem_client::credentials::Scope;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use support::cred_station::fake_http::{Answer, FakeHttp};
use support::cred_station::scenario::{Books, entry, put_connection, put_names, put_value};
use support::cred_station::{self as cs, Ran, project_host, station_over_http};
use support::{Sandbox, within};

/// Two Agora projects: the repo's project's own, and every host's.
const DEV: (&str, &str) = (
    "0123456789abcdef0123456789abcdef",
    "00112233445566778899aabbccddeeff",
);
const PROD: (&str, &str) = (
    "fedcba9876543210fedcba9876543210",
    "ffeeddccbbaa99887766554433221100",
);
/// A connection saved without its certificate.
const BARE_APP_ID: &str = "11111111111111111111111111111111";
const LLM_KEY: &str = "sk-llm-1";
const ASR_KEY: &str = "asr-key-1";

/// The credentials of these tests: `Agora:dev` for the repo's project,
/// `Agora:prod` for every host and its default there, `Agora:bare` with no
/// certificate, `OpenAI:main` with a key, `ASR_KEY`; and `ELSEWHERE` on
/// another host.
fn write_books(books: &mut Books) {
    let global = Scope::Global;
    let project = Scope::project(&support::r9log::project_id(cs::PROJECT)).unwrap();
    let other = Scope::host("dev-2").unwrap();
    let agora = |scope: &Scope, name: &str, (app_id, certificate): (&str, &str)| {
        let secret = [("certificate", certificate)];
        put_connection(scope, name, &[("app_id", app_id)], &secret)
    };
    books.commit(vec![
        agora(&project, "Agora:dev", DEV),
        agora(&global, "Agora:prod", PROD),
        put_connection(&global, "Agora:bare", &[("app_id", BARE_APP_ID)], &[]),
        put_connection(&global, "OpenAI:main", &[], &[("api_key", LLM_KEY)]),
        put_value(&global, "ASR_KEY", ASR_KEY),
        put_value(&other, "ELSEWHERE", "sk-elsewhere"),
        put_names(
            vec![
                entry("Agora:dev", None, "", &[&project]),
                entry("Agora:prod", None, "", &[&global]),
                entry("Agora:bare", None, "", &[&global]),
                entry("OpenAI:main", None, "", &[&global]),
                entry("ASR_KEY", None, "", &[&global]),
                entry("ELSEWHERE", None, "", &[&other]),
            ],
            &[("Agora", "Agora:prod", None)],
        ),
    ]);
}

/// A paired host whose Station serves [`write_books`]'s credentials.
struct Host {
    station: FakeHttp,
    _host: [cs::Process; 2],
    sandbox: Sandbox,
}

impl Host {
    fn new() -> Self {
        let sandbox = Sandbox::new();
        let (host, mut books) = project_host(&sandbox, true);
        write_books(&mut books);
        Self {
            station: station_over_http(books.doc()),
            _host: host,
            sandbox,
        }
    }

    fn command(&self, args: &[&str], cwd: &Path) -> Command {
        let mut command = atem(&self.sandbox, args, cwd);
        command.env("ASTATION_RELAY_URL", &self.station.base);
        command
    }

    fn checkout(&self) -> PathBuf {
        self.sandbox.home.join(cs::CHECKOUT)
    }
}

/// A `PATH` with no tunnel tool in it: a server started here has no public
/// address.
fn path(sandbox: &Sandbox) -> PathBuf {
    let bin = sandbox.dir.path().join("bin");
    if !bin.exists() {
        std::fs::create_dir(&bin).unwrap();
        std::os::unix::fs::symlink("/usr/bin/git", bin.join("git")).unwrap();
    }
    bin
}

/// `atem <args>` in `cwd`, with a proxy that isn't there before every
/// `https` address.
fn atem(sandbox: &Sandbox, args: &[&str], cwd: &Path) -> Command {
    let mut command = Command::new(support::atem_bin());
    command
        .args(args)
        .env_clear()
        .envs(sandbox.env())
        .env("PATH", path(sandbox))
        .env("HTTPS_PROXY", "http://127.0.0.1:1")
        .current_dir(cwd)
        .stdin(Stdio::null());
    command
}

fn ran(mut command: Command) -> Ran {
    let output = command.output().unwrap();
    Ran {
        code: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

/// The token `atem token … create` printed, checked to be signed with
/// `project`'s certificate, for its App ID.
fn check_signed(token: &str, (app_id, certificate): (&str, &str)) {
    let ok = atem_core::token::verify_token_signature(token, certificate);
    assert!(ok.unwrap(), "{token}");
    let info = atem_core::token::decode_token(token).unwrap();
    assert_eq!(info.app_id, app_id);
}

fn printed_token(ran: &Ran) -> &str {
    let token = ran.stdout.lines().find(|line| line.starts_with("007"));
    token.unwrap_or_else(|| panic!("no token: {ran:?}"))
}

const RTM: [&str; 5] = ["token", "rtm", "create", "--rtm-user-id", "alice"];

/// Each source of `atem token`'s project, in order, and the line on stderr
/// that says which it was: App ID and certificate from the environment, on
/// a host that is paired with nothing (no runtime started for it) as on one
/// that is; an App ID alone, the connection that has it; neither, the
/// default. A connection that can't sign, one that isn't usable here, a
/// locked host and an unpaired one are refused with `cred get`'s exits.
#[test]
fn the_project_a_token_is_for() {
    let unpaired = Sandbox::new();
    let env = |command: &mut Command, app_id: &str, certificate: &str| {
        command.env("AGORA_APP_ID", app_id);
        command.env("AGORA_APP_CERTIFICATE", certificate);
    };
    let mut command = atem(&unpaired, &RTM, &unpaired.home);
    env(&mut command, DEV.0, DEV.1);
    let given = ran(command);
    assert_eq!(given.code, 0, "{given:?}");
    check_signed(printed_token(&given), DEV);
    let line = format!(
        "Agora project: AGORA_APP_ID and AGORA_APP_CERTIFICATE (App ID {})\n",
        DEV.0
    );
    assert!(given.stderr.starts_with(&line), "{given:?}");
    for (app_id, certificate) in [("", ""), (DEV.0, ""), ("", DEV.1)] {
        let mut command = atem(&unpaired, &RTM, &unpaired.home);
        env(&mut command, app_id, certificate);
        let refused = ran(command);
        assert_eq!(refused.code, 5, "{refused:?}");
        let what = "atem token: Not paired: ";
        let instead = "; or set AGORA_APP_ID and AGORA_APP_CERTIFICATE\n";
        let said = &refused.stderr;
        assert!(said.starts_with(what) && said.ends_with(instead), "{said}");
    }
    assert_eq!(unpaired.runtime_pid(), None);

    let host = Host::new();
    let (home, checkout) = (host.sandbox.home.clone(), host.checkout());
    let token = |cwd: &Path, app_id: Option<&str>, certificate: Option<&str>| {
        let mut command = host.command(&RTM, cwd);
        env(
            &mut command,
            app_id.unwrap_or(""),
            certificate.unwrap_or(""),
        );
        ran(command)
    };
    let said = |name: &str, project: (&str, &str)| {
        format!("Agora project: {name} (App ID {})\n", project.0)
    };
    for (cwd, app_id, name, project) in [
        (&home, None, "Agora:prod", PROD),
        (&home, Some(PROD.0), "Agora:prod", PROD),
        (&checkout, Some(DEV.0), "Agora:dev", DEV),
    ] {
        let got = token(cwd, app_id, None);
        assert_eq!(got.code, 0, "{got:?}");
        check_signed(printed_token(&got), project);
        assert!(got.stderr.starts_with(&said(name, project)), "{got:?}");
        let shown = format!("{}{}", got.stdout, got.stderr);
        assert!(!shown.contains(project.1), "{shown}");
    }
    // Used as they are, here too.
    let got = token(&home, Some(DEV.0), Some(PROD.1));
    check_signed(printed_token(&got), (DEV.0, PROD.1));

    let refused = |cwd: &Path, app_id: Option<&str>| {
        let got = token(cwd, app_id, None);
        assert_eq!(got.stdout, "", "{got:?}");
        (got.code, got.stderr)
    };
    let (code, said) = refused(&home, Some(BARE_APP_ID));
    assert!(code == 1 && said.ends_with("Agora:bare has no certificate\n"));
    // The project's connection isn't usable outside its checkout, and no
    // connection has the other App ID.
    for app_id in [DEV.0, "22222222222222222222222222222222"] {
        let (code, said) = refused(&home, Some(app_id));
        assert!(matches!(code, 2 | 3) && said.contains(app_id), "{said}");
    }
    let (_, _, locked) = host.sandbox.atem(&["cred", "lock"]);
    assert!(locked);
    let (code, said) = refused(&home, None);
    assert!(
        code == 4 && said.starts_with("atem token: Locked: "),
        "{said}"
    );
    assert_eq!(token(&home, Some(DEV.0), Some(DEV.1)).code, 0);
}

/// `atem status` and `atem config show` name the default Agora connection,
/// from the list as this host last read it.
#[test]
fn status_and_config_show_name_the_default() {
    let host = Host::new();
    let home = host.sandbox.home.clone();
    let shown = |args: &[&str]| {
        let shown = ran(host.command(args, &home));
        assert_eq!(shown.code, 0, "{shown:?}");
        link(&shown.stdout, "Agora:").unwrap_or_else(|| panic!("{shown:?}"))
    };
    assert_eq!(ran(host.command(&["cred", "list"], &home)).code, 0);
    for command in [&["status"][..], &["config", "show"]] {
        let line = shown(command);
        assert!(line.starts_with("Agora:prod ("), "{command:?} {line}");
    }
    let default = ["cred", "default", "Agora:bare"];
    assert_eq!(ran(host.command(&default, &home)).code, 0);
    for command in [&["status"][..], &["config", "show"]] {
        assert_eq!(shown(command), "Agora:bare (set for this host)");
    }
    let alone = Sandbox::new();
    let (config, _, _) = alone.atem(&["config", "show"]);
    assert!(
        config.contains("none (not paired and verified)"),
        "{config}"
    );
}

/// A server this test started, its output in a file; killed when dropped.
struct Server {
    child: Child,
    output: PathBuf,
}

impl Server {
    fn start(host: &Host, mut command: Command) -> Self {
        let output = host.sandbox.dir.path().join("server.log");
        let file = std::fs::File::create(&output).unwrap();
        let child = command
            .stdout(file.try_clone().unwrap())
            .stderr(file)
            .spawn()
            .unwrap();
        Self { child, output }
    }

    fn text(&self) -> String {
        std::fs::read_to_string(&self.output).unwrap()
    }

    /// Its page, once it printed its address.
    fn page(&self) -> Page {
        let mut local = None;
        within("the server's address", || {
            local = link(&self.text(), "Local:");
            local.is_some()
        });
        Page::open(&local.unwrap())
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// What `label` names in what a command printed.
fn link(output: &str, label: &str) -> Option<String> {
    output
        .lines()
        .find_map(|line| line.trim().strip_prefix(label))
        .map(|value| value.trim().to_string())
}

/// A browser with the server's access cookie.
struct Page {
    runtime: tokio::runtime::Runtime,
    client: reqwest::Client,
    origin: String,
    cookie: String,
}

impl Page {
    fn open(link: &str) -> Self {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let url = reqwest::Url::parse(link).unwrap();
        let answer = runtime.block_on(client.get(url.clone()).send()).unwrap();
        let cookie = answer.headers()["set-cookie"].to_str().unwrap();
        Self {
            origin: format!("https://127.0.0.1:{}", url.port().unwrap()),
            cookie: cookie.split(';').next().unwrap().to_string(),
            client,
            runtime,
        }
    }

    fn send(&self, request: reqwest::RequestBuilder) -> (u16, String) {
        self.runtime.block_on(async {
            let answer = request.header("Cookie", &self.cookie).send().await.unwrap();
            (answer.status().as_u16(), answer.text().await.unwrap())
        })
    }

    fn get(&self, path: &str) -> String {
        let (status, text) = self.send(self.client.get(format!("{}{path}", self.origin)));
        assert_eq!(status, 200, "{path} {text}");
        text
    }

    fn post(&self, path: &str, body: Value) -> (u16, Value) {
        let request = self.client.post(format!("{}{path}", self.origin));
        let (status, text) = self.send(request.body(body.to_string()));
        (status, serde_json::from_str(&text).unwrap())
    }

    fn token(&self) -> (u16, Value) {
        self.post("/api/token", json!({"channel": "room", "uid": "7"}))
    }
}

/// `serv rtc`'s endpoint asks the cred agent for each token: a locked host
/// hands out none, and does again once it is unlocked. The page names the
/// connection; nothing shows the certificate.
#[test]
fn a_server_asks_for_every_token() {
    let host = Host::new();
    let args = ["serv", "rtc", "--port", "0", "--no-browser"];
    let server = Server::start(&host, host.command(&args, &host.sandbox.home));
    let page = server.page();
    let signs = || {
        let (status, body) = page.token();
        assert_eq!((status, &body["app_id"]), (200, &json!(PROD.0)), "{body}");
        check_signed(body["token"].as_str().unwrap(), PROD);
    };
    signs();
    let (_, _, locked) = host.sandbox.atem(&["cred", "lock"]);
    assert!(locked);
    let (status, body) = page.token();
    let error = body["error"].as_str().unwrap();
    assert!(status == 500 && error.contains("Locked: "), "{body}");
    assert!(body.get("token").is_none(), "{body}");
    let _agent = cs::start_agent(&host.sandbox);
    cs::unlock_agent(&host.sandbox);
    signs();
    let shown = format!("{}{}", server.text(), page.get("/"));
    assert!(shown.contains("Agora:prod") && !shown.contains(PROD.1));
}

/// A fake ConvoAI server; `refuse` answers a start with an error that
/// repeats the key it got.
fn convo_ai(refuse: bool) -> FakeHttp {
    FakeHttp::start(move |asked| {
        Some(match asked.path.rsplit('/').next() {
            Some("join") if refuse => Answer::json(400, format!("{{\"bad_key\":\"{LLM_KEY}\"}}")),
            Some("join") => Answer::json(200, r#"{"agent_id":"ag-1"}"#),
            _ => Answer::json(200, r#"{"status":"RUNNING"}"#),
        })
    })
}

/// The settings of these tests: the line `app_id` under `[atem]`, the
/// language model's key `key`, and references in a table, a list, a header
/// and the avatar's project.
fn convo_toml(host: &Host, convo_ai: &FakeHttp, app_id: &str, key: &str) -> String {
    let path = host.sandbox.dir.path().join("convo.toml");
    let text = format!(
        r#"
[atem]
{app_id}
channel = "room-1"
env = "fake"
enable_avatar = true
[[atem.environments]]
name = "fake"
host = "{}"
prefix = "api"
headers = {{ x-extra = "credential:ASR_KEY" }}
[agent]
user_id = "1001"
[agent.llm]
url = "https://llm.example/v1"
api_key = "{key}"
[agent.asr]
vendor = "soniox"
[agent.asr.params]
keys = ["credential:ASR_KEY"]
[agent.tts]
vendor = "minimax"
[agent.tts.params.voice]
project = "credential:Agora"
[agent.avatar]
vendor = "akool"
[agent.avatar.params]
agora_appid = "credential:Agora:prod"
"#,
        convo_ai.base
    );
    std::fs::write(&path, text).unwrap();
    path.to_str().unwrap().to_string()
}

const APP_ID: &str = r#"app_id = "credential:Agora:dev""#;
const KEY: &str = "credential:OpenAI:main";

/// `serv convo --background`: the start request has the values of the
/// references, its tokens are signed by the connections the file names, and
/// the log, the output and `serv list` show the references only, also when
/// the answer repeats a value. `serv kill` ends the agent with a new token.
#[test]
fn a_voice_agent_starts_with_the_files_credentials() {
    let host = Host::new();
    let checkout = host.checkout();
    let agora = convo_ai(false);
    let config = convo_toml(&host, &agora, APP_ID, KEY);
    let background = ["serv", "convo", "--background", "--config", &config];
    let started = ran(host.command(&background, &checkout));
    assert_eq!(started.code, 0, "{started:?}");
    let log = host.sandbox.config().join("servers").join("room-1.log");
    let log_text = || std::fs::read_to_string(&log).unwrap_or_default();
    within("the agent to start", || {
        log_text().contains("Agent running")
    });
    let joined = &agora.asked()[0];
    assert_eq!(
        joined.path,
        format!("/api/conversational-ai-agent/v2/projects/{}/join", DEV.0)
    );
    assert_eq!(joined.header("x-extra"), Some(ASR_KEY));
    let body: Value = serde_json::from_slice(&joined.body).unwrap();
    let sent = &body["properties"];
    assert_eq!(sent["llm"]["api_key"], LLM_KEY);
    assert_eq!(sent["asr"]["params"]["keys"], json!([ASR_KEY]));
    // The file's default connection, the caller's.
    assert_eq!(sent["tts"]["params"]["voice"]["project"], PROD.0);
    check_signed(sent["token"].as_str().unwrap(), DEV);
    let avatar = &sent["avatar"]["params"];
    assert_eq!(avatar["agora_appid"], PROD.0);
    check_signed(avatar["agora_token"].as_str().unwrap(), PROD);

    let listed = ran(host.command(&["serv", "list"], &checkout));
    assert!(listed.stdout.contains("room-1"), "{listed:?}");
    let shown = log_text() + &started.stdout + &started.stderr + &listed.stdout;
    for value in [LLM_KEY, ASR_KEY, DEV.1, PROD.1] {
        assert!(!shown.contains(value), "{value} in {shown}");
    }
    let killed = ran(host.command(&["serv", "kill", "room-1"], &checkout));
    assert_eq!(killed.code, 0, "{killed:?}");
    let left = || {
        let asked = agora.asked();
        asked.into_iter().find(|a| a.path.ends_with("/ag-1/leave"))
    };
    within("the agent to be told to leave", || left().is_some());
    let token = left().unwrap();
    let token = token.header("authorization").unwrap();
    check_signed(token.strip_prefix("agora token=").unwrap(), DEV);
    assert_eq!(left().unwrap().header("x-extra"), Some(ASR_KEY));

    let agora = convo_ai(true);
    convo_toml(&host, &agora, APP_ID, KEY);
    assert_eq!(ran(host.command(&background, &checkout)).code, 0);
    within("the refusal", || log_text().contains("/join failed"));
    let refused = log_text();
    assert!(refused.contains(&format!(r#"{{"bad_key":"{KEY}"}}"#)));
    assert!(!refused.contains(LLM_KEY), "{refused}");
}

/// What stops `serv convo`: no `[atem] app_id`, also with a project in the
/// environment; a reference that can't be used, named, with `cred get`'s
/// exit; a locked host. Nothing is sent and no server is left.
#[test]
fn a_voice_agent_that_cant_have_its_credentials_doesnt_start() {
    let host = Host::new();
    let checkout = host.checkout();
    let agora = convo_ai(false);
    let start = |app_id: &str, key: &str, env: &[(&str, &str)]| {
        let config = convo_toml(&host, &agora, app_id, key);
        let args = ["serv", "convo", "--background", "--config", &config];
        let mut command = host.command(&args, &checkout);
        command.envs(env.iter().copied());
        let ran = ran(command);
        assert_eq!(ran.stdout, "", "{ran:?}");
        (ran.code, ran.stderr)
    };
    let project = [("AGORA_APP_ID", DEV.0), ("AGORA_APP_CERTIFICATE", DEV.1)];
    for env in [&[][..], &project] {
        let (code, said) = start("", KEY, env);
        assert!(code == 1 && said.contains("set `app_id` under [atem]"));
    }
    for (key, code, said) in [
        ("credential:NOWHERE", 2, "No such credential: NOWHERE"),
        (
            "credential:ELSEWHERE",
            3,
            "No access here: ELSEWHERE is for host dev-2",
        ),
    ] {
        let (got, err) = start(APP_ID, key, &[]);
        assert_eq!(got, code, "{key} {err}");
        assert!(err.contains(said), "{key} {err}");
    }
    let bare = r#"app_id = "credential:Agora:bare""#;
    let (code, said) = start(bare, KEY, &[]);
    assert!(code == 1 && said.contains("Agora:bare has no certificate"));
    let (_, _, locked) = host.sandbox.atem(&["cred", "lock"]);
    assert!(locked);
    let (code, said) = start(APP_ID, KEY, &project);
    assert!(
        code == 4 && said.contains("atem serv convo: Locked: "),
        "{said}"
    );
    assert_eq!(agora.asked().len(), 0);
    let listed = ran(host.command(&["serv", "list"], &checkout));
    assert!(!listed.stdout.contains("room-1"), "{listed:?}");
}

/// The page: its start request has the values, its history the references;
/// a credential that can't be had is the page's message, and the server
/// goes on.
#[test]
fn the_page_shows_references_only() {
    let host = Host::new();
    let checkout = host.checkout();
    let agora = convo_ai(false);
    let config = convo_toml(&host, &agora, APP_ID, KEY);
    let args = [
        "serv",
        "convo",
        "--config",
        &config,
        "--port",
        "0",
        "--no-browser",
    ];
    let server = Server::start(&host, host.command(&args, &checkout));
    let page = server.page();
    let (status, started) = page.post("/api/convo/start", json!({}));
    assert_eq!((status, &started["agent_id"]), (200, &json!("ag-1")));
    let sent: Value = serde_json::from_slice(&agora.asked()[0].body).unwrap();
    assert_eq!(sent["properties"]["llm"]["api_key"], LLM_KEY);
    let history = page.get("/api/convo/history?full=1");
    assert!(history.contains(KEY), "{history}");
    let (status, stopped) = page.post("/api/convo/stop", json!({}));
    assert_eq!((status, &stopped["stopped"]), (200, &json!(true)));
    let shown = history + &page.get("/") + &server.text();
    for value in [LLM_KEY, ASR_KEY, DEV.1, PROD.1] {
        assert!(!shown.contains(value), "{value} is shown");
    }
    let (_, _, locked) = host.sandbox.atem(&["cred", "lock"]);
    assert!(locked);
    let (status, refused) = page.post("/api/convo/start", json!({}));
    let error = refused["error"].as_str().unwrap();
    assert!(status == 500 && error.starts_with("Locked: "), "{refused}");
    assert!(page.get("/api/convo/status").contains(r#""running":false"#));
}

/// Inside an agent session the project is the session's own: its default,
/// whatever folder the command runs in, and for a server it starts in the
/// background, which leaves the session's processes. A terminal beside it
/// has every host's.
#[test]
fn inside_a_session_the_default_is_the_sessions() {
    let host = Host::new();
    let out = host.sandbox.dir.path().join("out");
    std::fs::create_dir(&out).unwrap();
    let script = host.sandbox.script(
        "agent",
        "cd /
\"$C4_ATEM\" cred default Agora:dev > \"$C4_OUT/default\" 2>&1 < /dev/null
\"$C4_ATEM\" token rtm create > \"$C4_OUT/token\" 2>&1 < /dev/null
PATH=\"$C4_BIN\" \"$C4_ATEM\" serv rtc --channel room --port 0 --background --no-browser > \"$C4_OUT/server\" 2>&1 < /dev/null
touch \"$C4_OUT/done\"
while IFS= read -r line; do :; done",
    );
    let mut frontend = host.sandbox.spawn(
        &["agent", "launch", "claude"],
        &host.checkout(),
        &[
            ("CLAUDE_CLI_BIN", script.to_str().unwrap()),
            ("C4_ATEM", support::atem_bin().to_str().unwrap()),
            ("C4_OUT", out.to_str().unwrap()),
            ("C4_BIN", path(&host.sandbox).to_str().unwrap()),
            ("ASTATION_RELAY_URL", &host.station.base),
            ("HTTPS_PROXY", "http://127.0.0.1:1"),
        ],
    );
    within("the agent's commands", || out.join("done").exists());
    let read = |name: &str| std::fs::read_to_string(out.join(name)).unwrap();
    assert_eq!(
        read("default"),
        "Agora now means Agora:dev for this session\n"
    );
    let token = read("token");
    let signed = token.lines().find(|l| l.starts_with("007"));
    check_signed(signed.unwrap_or_else(|| panic!("{token}")), DEV);
    let server = read("server");
    let page = Page::open(&link(&server, "Local:").unwrap_or_else(|| panic!("{server}")));
    let (status, body) = page.token();
    assert_eq!((status, &body["app_id"]), (200, &json!(DEV.0)), "{body}");
    let beside = ran(host.command(&RTM, &host.checkout()));
    check_signed(printed_token(&beside), PROD);
    let id = link(&server, "ID:").unwrap();
    let killed = ran(host.command(&["serv", "kill", &id], &host.sandbox.home));
    assert_eq!(killed.code, 0, "{killed:?}");
    frontend.send(b"\x1dx");
    host.sandbox.track();
}

/// `serv convo --setup` offers the credentials of the service it asks
/// about, and writes the reference of the one picked; every other answer
/// is typed as before.
#[test]
fn the_setup_picks_from_the_list() {
    let host = Host::new();
    let config = host.sandbox.dir.path().join("made.toml");
    let mut wizard = host.sandbox.spawn(
        &[
            "serv",
            "convo",
            "--setup",
            "--config",
            config.to_str().unwrap(),
        ],
        &host.checkout(),
        &[("ASTATION_RELAY_URL", &host.station.base)],
    );
    let (down, enter) = ("\x1b[B", "\r");
    for (prompt, keys) in [
        ("> credential:Agora:dev", enter),
        ("Channel (empty", enter),
        ("RTC User", enter),
        ("Agent User", enter),
        ("Idle timeout", enter),
        ("Preset name(s)", enter),
        ("Configure Custom?", enter),
        ("> Cascaded", down),
        ("> Multimodal LLM", enter),
        ("> OpenAI Realtime API", enter),
        ("Endpoint URL", enter),
        ("> credential:OpenAI:main", enter),
        ("Model", enter),
        ("Voice", enter),
        ("Instructions", enter),
        ("Greeting message", enter),
        ("> Skip", enter),
        ("Enable RTM", enter),
        ("Enable SAL", enter),
        ("Data channel", enter),
        ("Enable word-level", enter),
        ("VAD silence", enter),
        ("Save to", enter),
    ] {
        wizard.shows(prompt);
        wizard.send(keys.as_bytes());
    }
    assert!(wizard.exits(), "{}", wizard.text());
    let made = std::fs::read_to_string(&config).unwrap();
    assert!(
        made.contains(r#"app_id = "credential:Agora:dev""#),
        "{made}"
    );
    assert!(
        made.contains(r#"api_key = "credential:OpenAI:main""#),
        "{made}"
    );
    let validate = [
        "serv",
        "convo",
        "--setup",
        "--validate",
        "--config",
        config.to_str().unwrap(),
    ];
    let checked = ran(host.command(&validate, &host.checkout()));
    assert_eq!(checked.code, 0, "{checked:?}");
}
