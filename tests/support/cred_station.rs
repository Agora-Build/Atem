//! Account Credentials for the binary tests: the Station's answers
//! (`scenario`, the crate's own `src/creds/scenario.rs`, made with the
//! shared core's builders), served to `atem cred`
//! through the debug builds' stand-in (`ATEM_TEST_CRED_STATION`, whose
//! requests are appended to `<file>.fetches`) or over HTTP by a fake
//! Station (`station_over_http`, on the crate's own fake HTTP server,
//! `src/creds/fake_http.rs`), and a host profile set up for them: paired,
//! verified as the vectors' device `dev-1`, the vectors' device list
//! pinned, a real `atem cred-agent` unlocked with `dev-1`'s keys, and a real
//! `atem runtime` listening (`atem cred` would start its own otherwise).
#![allow(dead_code)]

#[path = "../../src/creds/scenario.rs"]
pub mod scenario;

#[path = "../../src/creds/fake_http.rs"]
pub mod fake_http;

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};

use super::Sandbox;

/// The Astation the profile is paired and verified with.
pub const ASTATION: &str = super::astation::ASTATION;

fn private_file(path: &Path, text: &str) {
    let dir = path.parent().unwrap();
    std::fs::create_dir_all(dir).unwrap();
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// `cred/state.json`: verified with [`ASTATION`] as the vectors' `dev-1` of
/// `acct-1` (its device key pinned); and `cred/cred_floors.json` holding
/// the credentials floor `floor` (none: no file, the floor at (0, none)).
pub fn write_trust(config: &Path, floor: Option<&Value>) {
    let v = scenario::vectors();
    let device_pub = STANDARD.encode(scenario::unhex(
        v["derived"]["device_pub"].as_str().unwrap(),
    ));
    let entry = json!({
        "device_id": "dev-1", "data_account": "acct-1", "sign_gen": 1,
        "astation_sign_pub": "", "astation_enc_pub": "", "recovery_sign_pub": "",
        "device_pub": device_pub, "device_sign_pub": "", "unlock_auth_pub": "",
        "safety_code": "",
    });
    let state = json!({"version": 1, "home_astation": ASTATION, "astations": {ASTATION: entry}});
    let paths = super::profile::CredPaths::in_dir(config);
    private_file(&paths.trust, &state.to_string());
    match floor {
        Some(floor) => {
            let mut kept = json!({"counter": floor["counter"]});
            if let Some(hash) = floor["hash"].as_str() {
                kept["hash"] = json!(hash);
            }
            private_file(
                &paths.cred_floors,
                &json!({"version": 1, "floors": {"acct-1": kept}}).to_string(),
            );
        }
        None => {
            let _ = std::fs::remove_file(&paths.cred_floors);
        }
    }
}

/// The credentials floor `cred/cred_floors.json` keeps for `acct-1`, as
/// the vectors write one (`{"counter", "hash"}`; no file: `(0, null)`).
pub fn kept_floor(config: &Path) -> Value {
    let path = super::profile::CredPaths::in_dir(config).cred_floors;
    let file: Value = std::fs::read_to_string(path)
        .map(|t| serde_json::from_str(&t).unwrap())
        .unwrap_or(Value::Null);
    let floor = &file["floors"]["acct-1"];
    json!({"counter": floor["counter"].as_u64().unwrap_or(0), "hash": floor["hash"]})
}

/// The vectors' device list pinned for `dev-1` as the pin writes it:
/// `pairing/membership.json`, the host's `host_channel_key` (dev-1's
/// `host_key`, the Ed25519 key of 32 × 5c), the journal's applied head and
/// the revoked grants' files, so a runtime opens it too.
pub fn write_list(config: &Path) {
    pin_list(config, &scenario::device_list());
}

/// The same of `list`, whose host `dev-1` has [`HOST_SEED`]'s key.
fn pin_list(config: &Path, list: &atem_client::membership::Membership) {
    let pairing = super::profile::ProfilePaths::in_dir(config).pairing;
    let host_pub = ed25519_dalek::SigningKey::from_bytes(&HOST_SEED)
        .verifying_key()
        .to_bytes();
    private_file(
        &pairing.host_channel_key,
        &json!({"v": 1, "seed": atem_client::encoding::b64u(&HOST_SEED),
                "pub": atem_client::encoding::b64u(&host_pub)})
        .to_string(),
    );
    let journal = config.join("runtime").join("journal");
    let head = list.head();
    private_file(
        &journal.join("membership_applied"),
        &json!({"seq": head.seq, "hash": head.hash.to_hex()}).to_string(),
    );
    std::fs::set_permissions(
        config.join("runtime"),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    super::r9::seed_revoked(&journal);
    private_file(
        &pairing.membership,
        &scenario::membership_json(list).to_string(),
    );
}

/// The vectors' `dev-1`'s `host_key`.
const HOST_SEED: [u8; 32] = [0x5c; 32];

/// The project of [`project_host`], and the folder in the home that is a
/// checkout of its repo.
pub const PROJECT: &str = "dialf";
pub const CHECKOUT: &str = "dialf";

/// A host profile as [`ready_host`]'s whose device list has a project on it,
/// [`PROJECT`], that holds the repo of the home's [`CHECKOUT`], its repos
/// read by the host or not (`read`); and the books its manager writes
/// credentials in.
pub fn project_host(sandbox: &Sandbox, read: bool) -> ([Process; 2], scenario::Books) {
    use super::r9log::{MAC, TestLog, project_id, secret};
    let repo = super::project_repos::checkout(&sandbox.home.join(CHECKOUT), "dialf");
    let document =
        atem_client::project_repos::ReposDocument::build(&project_id(PROJECT), &[&repo]).unwrap();
    let mac = secret("credentials astation");
    let mut log = TestLog::genesis("acct-1", &mac);
    log.add_host("dev-1", 1, &HOST_SEED);
    log.set_project_repos(PROJECT, &["dev-1"], false, Some(document.repos_hash()));
    if read {
        super::project_repos::keep(&sandbox.config(), &document);
    }
    let host = host_with(sandbox, &log.log);
    let device = scenario::device();
    let account = scenario::Account::for_list(log.log.clone(), "acct-1", MAC, &mac, device);
    (host, scenario::Books::new(account))
}

/// The Station's answers for the global named value `OPENAI_API_KEY` =
/// `sk-o`, in the list of names, by the vectors' manager; and the
/// directory's counter.
pub fn openai_doc() -> (Value, u64) {
    let global = atem_client::credentials::Scope::Global;
    let mut books = scenario::Books::new(scenario::Account::new());
    books.commit(vec![scenario::put_value(&global, "OPENAI_API_KEY", "sk-o")]);
    (books.doc(), books.counter())
}

/// An `atem` process of the sandbox, killed when dropped.
pub struct Process(Child);

impl Process {
    fn start(sandbox: &Sandbox, command: &str) -> Self {
        Self::start_with(sandbox, command, &[])
    }

    fn start_with(sandbox: &Sandbox, command: &str, envs: &[(&str, &Path)]) -> Self {
        let child = Command::new(super::atem_bin())
            .arg(command)
            .env_clear()
            .envs(sandbox.env())
            .envs(envs.iter().copied())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        Self(child)
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn ask(socket: &Path, line: &str) -> Option<Value> {
    let mut stream = UnixStream::connect(socket).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .ok()?;
    stream.write_all(line.as_bytes()).ok()?;
    stream.write_all(b"\n").ok()?;
    let mut buf = vec![0u8; 64 << 10];
    let n = stream.read(&mut buf).ok()?;
    serde_json::from_slice(&buf[..n]).ok()
}

/// Starts the sandbox's cred agent (locked).
pub fn start_agent(sandbox: &Sandbox) -> Process {
    let agent = Process::start(sandbox, "cred-agent");
    let socket = super::profile::agent_sock(&sandbox.run);
    super::within("the cred agent to answer", || {
        ask(&socket, r#"{"op":"status","v":2}"#).is_some()
    });
    sandbox.track();
    agent
}

/// Starts the sandbox's runtime, once its profile is written: `atem cred`
/// finds it listening and starts none.
pub fn start_runtime(sandbox: &Sandbox) -> Process {
    start_runtime_with(sandbox, &[])
}

/// [`start_runtime`] with `envs` in its environment (debug hooks).
pub fn start_runtime_with(sandbox: &Sandbox, envs: &[(&str, &Path)]) -> Process {
    let runtime = Process::start_with(sandbox, "runtime", envs);
    let socket = sandbox.config().join("runtime.socket");
    super::within("the runtime to listen", || socket.exists());
    sandbox.track();
    runtime
}

/// Unlocks the sandbox's agent with the vectors' device key (`dev-1`), as
/// a pairing hands keys over: no earlier lock any more, then
/// `load_unlocked`.
pub fn unlock_agent(sandbox: &Sandbox) {
    unlock_agent_as(sandbox, "dev-1");
}

/// [`unlock_agent`] as the device `device_id` (the vectors' device key all
/// the same).
pub fn unlock_agent_as(sandbox: &Sandbox, device_id: &str) {
    let _ = std::fs::remove_file(sandbox.config().join("cred/host_lock.json"));
    let request = json!({
        "op": "load_unlocked", "v": 2, "device_id": device_id,
        "device": STANDARD.encode(scenario::device_secret()),
        "device_sign": STANDARD.encode([0x21u8; 32]),
        "unlock_auth": STANDARD.encode([0x22u8; 32]),
        "storage_kid": "0a1b2c3d",
        "storage_key": STANDARD.encode([0x23u8; 32]),
    });
    let reply = ask(
        &super::profile::agent_sock(&sandbox.run),
        &request.to_string(),
    )
    .unwrap();
    assert_eq!(reply["ok"], true, "{reply}");
}

/// The agent's `status` reply.
pub fn agent_status(sandbox: &Sandbox) -> Value {
    ask(
        &super::profile::agent_sock(&sandbox.run),
        r#"{"op":"status","v":2}"#,
    )
    .unwrap()["reply"]
        .clone()
}

/// A host profile ready to read: paired, verified, the list pinned, the
/// agent unlocked, the runtime listening.
pub fn ready_host(sandbox: &Sandbox) -> [Process; 2] {
    host_with(sandbox, &scenario::device_list())
}

fn host_with(sandbox: &Sandbox, list: &atem_client::membership::Membership) -> [Process; 2] {
    super::profile::write_pairing(&sandbox.config(), ASTATION, 1);
    write_trust(&sandbox.config(), None);
    pin_list(&sandbox.config(), list);
    let agent = start_agent(sandbox);
    unlock_agent(sandbox);
    [agent, start_runtime(sandbox)]
}

/// What one `atem cred …` gave: its exit code, stdout and stderr.
#[derive(Debug)]
pub struct Ran {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// `atem <args>` in `cwd` with the Station's answers `doc` (none: no
/// stand-in), no terminal; and the requests the Station got.
pub fn run(
    sandbox: &Sandbox,
    args: &[&str],
    cwd: &Path,
    doc: Option<&Value>,
) -> (Ran, Vec<String>) {
    let file = sandbox.config().join("station.json");
    let fetches = PathBuf::from(format!("{}.fetches", file.display()));
    let _ = std::fs::remove_file(&fetches);
    let mut command = Command::new(super::atem_bin());
    command
        .args(args)
        .env_clear()
        .envs(sandbox.env())
        .current_dir(cwd)
        .stdin(Stdio::null());
    if let Some(doc) = doc {
        std::fs::write(&file, doc.to_string()).unwrap();
        command.env("ATEM_TEST_CRED_STATION", &file);
    }
    let output = command.output().unwrap();
    sandbox.track();
    let fetched = std::fs::read_to_string(&fetches)
        .map(|t| t.lines().map(str::to_string).collect())
        .unwrap_or_default();
    (
        Ran {
            code: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        },
        fetched,
    )
}

/// The stand-in's document (`ATEM_TEST_CRED_STATION`'s: `device`,
/// `manifests`, `rows`, `refuse`) served over HTTP as the stand-in serves
/// it, in the agreed wire's bodies: the n-th `GET device` answers
/// `device[n]` (the last again past the end); a `POST read` its form's
/// manifests or rows held (a `names` read without values), what isn't held
/// left out; `refuse` answers every request with its status and error; a
/// `POST read` whose `Content-Type` isn't JSON is 400 `invalid_request`.
pub fn station_over_http(doc: Value) -> fake_http::FakeHttp {
    let devices = std::sync::atomic::AtomicUsize::new(0);
    fake_http::FakeHttp::start(move |asked| Some(serve_doc(&doc, &devices, asked)))
}

fn refusal(status: u16, code: &str, detail: Option<&str>) -> fake_http::Answer {
    let mut body = json!({"error": code});
    if let Some(detail) = detail {
        body["detail"] = json!(detail);
    }
    fake_http::Answer::json(status, body.to_string())
}

fn serve_doc(
    doc: &Value,
    devices: &std::sync::atomic::AtomicUsize,
    asked: &fake_http::Asked,
) -> fake_http::Answer {
    if let Some(refuse) = doc.get("refuse") {
        return refusal(
            refuse["status"].as_u64().unwrap_or(403) as u16,
            refuse["error"].as_str().unwrap_or("forbidden"),
            refuse["detail"].as_str(),
        );
    }
    match (asked.method.as_str(), asked.path.as_str()) {
        ("GET", "/api/cred/v1/device") => {
            let n = devices.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let answers = doc["device"].as_array().cloned().unwrap_or_default();
            match answers.get(n).or(answers.last()) {
                Some(answer) => fake_http::Answer::json(200, answer.to_string()),
                None => refusal(503, "unavailable", None),
            }
        }
        ("POST", "/api/cred/v1/read") => {
            let json_body = asked.header("content-type").is_some_and(|t| {
                t.split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .eq_ignore_ascii_case("application/json")
            });
            if !json_body {
                return refusal(400, "invalid_request", Some("not application/json"));
            }
            let Ok(request) = serde_json::from_slice::<Value>(&asked.body) else {
                return refusal(400, "invalid_request", Some("not JSON"));
            };
            let hex = |v: &Value| v.as_str().unwrap_or("").to_string();
            let mut answer = json!({"v": 1});
            let mut served = serde_json::Map::new();
            match request["form"].as_str() {
                Some("manifests") => {
                    for scope in request["scopes"].as_array().into_iter().flatten() {
                        if let Some(m) = doc["manifests"].get(hex(scope)) {
                            served.insert(hex(scope), m.clone());
                        }
                    }
                    if !served.is_empty() {
                        answer["manifests"] = Value::Object(served);
                    }
                }
                Some(form @ ("names" | "value")) => {
                    let scope = hex(&request["scope"]);
                    let names: Vec<Value> = match form {
                        "names" => request["names"].as_array().cloned().unwrap_or_default(),
                        _ => vec![request["name"].clone()],
                    };
                    for name in names {
                        if let Some(row) = doc["rows"].get(&scope).and_then(|r| r.get(hex(&name))) {
                            let mut row = row.clone();
                            if form == "names" {
                                row.as_object_mut().unwrap().remove("value");
                            }
                            served.insert(hex(&name), row);
                        }
                    }
                    if !served.is_empty() {
                        answer["rows"] = Value::Object(served);
                    }
                }
                _ => return refusal(400, "invalid_request", Some("an unknown form")),
            }
            fake_http::Answer::json(200, answer.to_string())
        }
        _ => refusal(404, "not_found", None),
    }
}

/// The requests a fake HTTP Station got, as the stand-in records them
/// (`device`, `manifests <hex>,…`, `row <scope> <name>`, `names <scope>
/// <n>`).
pub fn lines(asked: &[fake_http::Asked]) -> Vec<String> {
    asked
        .iter()
        .map(|a| {
            if a.method == "GET" {
                return "device".to_string();
            }
            let request: Value = serde_json::from_slice(&a.body).unwrap_or(Value::Null);
            let hex = |v: &Value| v.as_str().unwrap_or("").to_string();
            match request["form"].as_str() {
                Some("manifests") => format!(
                    "manifests {}",
                    request["scopes"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(hex)
                        .collect::<Vec<_>>()
                        .join(",")
                ),
                Some("value") => {
                    format!("row {} {}", hex(&request["scope"]), hex(&request["name"]))
                }
                Some("names") => format!(
                    "names {} {}",
                    hex(&request["scope"]),
                    request["names"].as_array().unwrap().len()
                ),
                _ => "refused".to_string(),
            }
        })
        .collect()
}

/// `atem <args>` in `cwd` asking the Station at `base` over HTTP (its
/// `astation_relay_url`; no stand-in), no terminal.
pub fn run_http(sandbox: &Sandbox, args: &[&str], cwd: &Path, base: &str) -> Ran {
    let output = Command::new(super::atem_bin())
        .args(args)
        .env_clear()
        .envs(sandbox.env())
        .env("ASTATION_RELAY_URL", base)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    sandbox.track();
    Ran {
        code: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

/// `atem <args>` in `cwd` with the Station's answers `doc` served over
/// HTTP (`station_over_http`); and the requests the Station got, as the
/// stand-in records them, each checked to carry the agreed wire's session
/// and `?id=`.
pub fn run_over_http(
    sandbox: &Sandbox,
    args: &[&str],
    cwd: &Path,
    doc: &Value,
) -> (Ran, Vec<String>) {
    let http = station_over_http(doc.clone());
    let ran = run_http(sandbox, args, cwd, &http.base);
    let asked = http.asked();
    for a in &asked {
        assert_eq!(a.query, "id=dev-1", "{a:?}");
        assert_eq!(
            a.header("authorization"),
            Some("session session-1"),
            "{a:?}"
        );
    }
    (ran, lines(&asked))
}
