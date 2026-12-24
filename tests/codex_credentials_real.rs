//! The `credentials` launch mode with the REAL Codex CLI
//! (designs/agent-auth.md §2; the review of #307, I-2), with no API call:
//! the account's key is a dummy, the debug build's upstream hook
//! (`ATEM_TEST_CRED_UPSTREAM`) sends the key proxy's requests to a fake
//! upstream on 127.0.0.1 (with its dummy, `atem-test-<SHA-256>`), and
//! Codex's ChatGPT-backend traffic goes to a closed loopback port
//! (`chatgpt_base_url`), its update check and analytics off.
//!
//! The real runtime, read path and cred agent, as `host_work_binary`'s
//! credentials tests have them (a verified host, the vectors' device key,
//! the account's key in the global scope of a fake Station over HTTP), and
//! two launches of the real Codex, each with a temp `CODEX_HOME` and its
//! workspace trusted, and one prompt in the profile's `args` (Codex
//! submits it at start): one `CODEX_HOME` holds a ChatGPT-shaped stored
//! login (`auth.json`, dummy tokens), the other none.
//!
//! Never run by a plain `cargo test` (nor by the CI's debug-hook shards,
//! scripts/ci-debug-hooks.sh, which fail on an ignored test):
//!
//! ```sh
//! ATEM_REAL_AGENTS=1 cargo test --test codex_credentials_real -- --ignored --nocapture --test-threads=1
//! ```
#![cfg(target_os = "linux")]
mod support;

use serde_json::{Value, json};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use support::astation::{ASTATION, FakeAstation, write_verified_pairing};
use support::delegated::{Dev, HostIds, private, uuid};
use support::r9::{Router, write_pin};
use support::r9log::{self, MAC, TestLog, secret};
use support::{Sandbox, home_workspace, launch_answer, within};

const HOST: &str = "host-codex-real";
const ACCOUNT: &str = "acct-codex-real";
const IDS: HostIds = HostIds {
    account: ACCOUNT,
    host: HOST,
};
/// A dummy OpenAI key: the account's credential here, never sent anywhere
/// (the upstream hook replaces it with its dummy).
const CRED_KEY: &str = "sk-openai-dummy-real-codex-0001";
/// A real Codex start and turn: generous.
const TURN: Duration = Duration::from_secs(180);

/// A minimal Responses stream: one message, then the response done.
const STREAM: &str = concat!(
    "event: response.created\n",
    "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_atem_1\"}}\n\n",
    "event: response.output_item.done\n",
    "data: {\"type\":\"response.output_item.done\",\"item\":{\"type\":\"message\",",
    "\"role\":\"assistant\",\"id\":\"msg_atem_1\",\"content\":[{\"type\":\"output_text\",",
    "\"text\":\"ok\"}]}}\n\n",
    "event: response.completed\n",
    "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_atem_1\",",
    "\"usage\":{\"input_tokens\":1,\"input_tokens_details\":null,\"output_tokens\":1,",
    "\"output_tokens_details\":null,\"total_tokens\":2}}}\n\n",
);

/// The runtime of the test's sandbox, killed when dropped.
struct Runtime {
    sandbox: Sandbox,
    child: Option<Child>,
}

impl Drop for Runtime {
    fn drop(&mut self) {
        self.sandbox.track();
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// The debug upstream hook's dummy for `value` (`cred_launch::test_dummy`:
/// `atem-test-` and its SHA-256 in hex).
fn test_dummy(value: &str) -> String {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(value.as_bytes());
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    format!("atem-test-{hex}")
}

/// Every file under `dir`, recursively.
fn walkdir(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return files;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            files.extend(walkdir(&path));
        } else {
            files.push(path);
        }
    }
    files
}

/// `name` on the test's `PATH`.
fn found(name: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|path| {
        std::env::split_paths(&path)
            .map(|dir| dir.join(name))
            .find(|p| p.is_file())
    })
}

/// A JWT of `claims`, unsigned (Codex reads its claims, never checks it).
fn jwt(claims: Value) -> String {
    use base64::Engine;
    let b64 = |v: &Value| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v.to_string());
    format!(
        "{}.{}.c2ln",
        b64(&json!({"alg":"none","typ":"JWT"})),
        b64(&claims)
    )
}

/// Codex's `config.toml` for a test home: no update check, no analytics,
/// the ChatGPT backend and the OpenAI API base on closed loopback ports,
/// metrics off, `workspace` trusted. Not redirectable, so only switched off:
/// the update check's hosts (`api.github.com`, `formulae.brew.sh`, gated by
/// `check_for_update_on_startup`) and the metrics host (`ab.chatgpt.com`).
/// Token refresh (`auth.openai.com`) isn't expected: the dummy `auth.json`
/// is far from expiry.
fn codex_config(workspace: &Path) -> String {
    let mut trusted = toml::Table::new();
    trusted.insert("trust_level".into(), "trusted".into());
    let mut projects = toml::Table::new();
    projects.insert(workspace.display().to_string(), trusted.into());
    let mut analytics = toml::Table::new();
    analytics.insert("enabled".into(), false.into());
    let mut config = toml::Table::new();
    config.insert("check_for_update_on_startup".into(), false.into());
    config.insert(
        "chatgpt_base_url".into(),
        "http://127.0.0.1:9/backend-api/".into(),
    );
    // The built-in OpenAI provider's base (its model catalog, voice and
    // decisions calls use it, not Atem's custom provider): a closed port.
    config.insert("openai_base_url".into(), "http://127.0.0.1:9/v1".into());
    config.insert("analytics".into(), analytics.into());
    // Metrics: the Statsig OTLP exporter (`https://ab.chatgpt.com/otlp/v1/metrics`)
    // is a fixed default, so it is switched off (`analytics.enabled = false`
    // above does it too; research.md "Other connections Codex makes"), as are
    // the other exporters, rather than redirected.
    let mut otel = toml::Table::new();
    otel.insert("metrics_exporter".into(), "none".into());
    otel.insert("exporter".into(), "none".into());
    otel.insert("trace_exporter".into(), "none".into());
    config.insert("otel".into(), otel.into());
    config.insert("projects".into(), projects.into());
    toml::to_string(&config).unwrap()
}

/// The real Codex in the `credentials` mode: for each launch (a stored
/// ChatGPT-shaped login, and none), the turn reaches the fake upstream as
/// `POST /v1/responses` with the dummy as a bearer token and nothing else,
/// so Codex took Atem's provider, never its stored login, and asked no
/// login of its own; Codex's environment and every file under its
/// `CODEX_HOME` hold neither the key nor the dummy; the stored `auth.json`
/// is byte for byte what it was, its mode too (no logout).
#[test]
#[ignore = "the real Codex CLI (no API call: a fake upstream); ATEM_REAL_AGENTS=1"]
fn codex_credentials_with_the_real_codex() {
    use base64::Engine;
    use support::cred_station::fake_http::{Answer, FakeHttp};
    use support::cred_station::{scenario, start_agent, station_over_http, unlock_agent_as};
    if std::env::var("ATEM_REAL_AGENTS").as_deref() != Ok("1") {
        eprintln!("skipped: set ATEM_REAL_AGENTS=1 (the real Codex CLI, a fake upstream)");
        return;
    }
    if !cfg!(debug_assertions) {
        eprintln!("skipped: a debug build (its upstream hook, ATEM_TEST_CRED_UPSTREAM)");
        return;
    }
    let codex = found("codex").expect("codex is not on PATH");
    // Codex's own directory (a standalone binary), and node's for an npm
    // install.
    let mut path = vec![codex.parent().unwrap().display().to_string()];
    path.extend(found("node").map(|n| n.parent().unwrap().display().to_string()));
    path.push("/usr/bin:/bin".into());
    let path = path.join(":");

    // The fake upstream (OpenAI's base URL has its `/v1`: the proxy's
    // `/v1/responses` goes to `<base>/responses`).
    let upstream = FakeHttp::start(|asked| {
        Some(if asked.path == "/v1/responses" {
            Answer::new(200, STREAM).header("Content-Type", "text/event-stream")
        } else {
            Answer::json(
                404,
                r#"{"error":{"message":"not here","type":"not_found","code":null}}"#,
            )
        })
    });
    let base_v1 = format!("{}/v1", upstream.base);

    // A verified host with its device list pinned, the vectors' device key.
    let sandbox = Sandbox::new();
    let config = sandbox.config();
    write_verified_pairing(&config, ACCOUNT, HOST, 1);
    let mut log = TestLog::genesis(ACCOUNT, &secret("codex real astation"));
    let host_seed = secret("codex real host");
    log.add_host(HOST, 1, &host_seed);
    write_pin(&config, &log, HOST, 1, &host_seed);
    let device_pub = scenario::device().device_pub;
    let trust = support::profile::CredPaths::in_dir(&config).trust;
    let mut state: Value = serde_json::from_slice(&std::fs::read(&trust).unwrap()).unwrap();
    state["astations"][ASTATION]["device_pub"] =
        json!(base64::engine::general_purpose::STANDARD.encode(device_pub));
    std::fs::write(&trust, state.to_string()).unwrap();
    // The account's key in the global scope, served over HTTP by a fake
    // Station Astation's port forwards to; the cred agent unlocked.
    let account = scenario::Account::for_list(
        log.log.clone(),
        ACCOUNT,
        MAC,
        &secret("codex real astation"),
        atem_client::credentials::verify::Device {
            device_id: HOST.into(),
            device_pub,
        },
    );
    let station = station_over_http(scenario::global_doc(
        &account,
        &[("OPENAI_API_KEY", CRED_KEY)],
    ));
    let astation = FakeAstation::start();
    astation.forward_api(&station.base);
    let _agent = start_agent(&sandbox);
    unlock_agent_as(&sandbox, HOST);

    // Two Codex homes: one with a stored ChatGPT-shaped login, one empty.
    let dir = sandbox.dir.path().to_path_buf();
    let home = sandbox.home.clone();
    let auth_json = json!({
        "OPENAI_API_KEY": null,
        "tokens": {
            "id_token": jwt(json!({"email":"atem-test@example.com","exp":4102444800u64,
                "https://api.openai.com/auth":{"chatgpt_plan_type":"plus",
                    "chatgpt_account_id":"acct-atem-test"}})),
            "access_token": jwt(json!({"exp":4102444800u64})),
            "refresh_token": "rt-atem-test-dummy",
            "account_id": "acct-atem-test"
        },
        "last_refresh": "2099-01-01T00:00:00Z"
    })
    .to_string();
    let homes = [
        ("login", dir.join("codex-home-login"), true),
        ("empty", dir.join("codex-home-empty"), false),
    ];
    let mut profiles = String::new();
    for (name, codex_home, login) in &homes {
        std::fs::create_dir_all(codex_home).unwrap();
        std::fs::write(codex_home.join("config.toml"), codex_config(&home)).unwrap();
        if *login {
            private(&codex_home.join("auth.json"), &auth_json);
        }
        let env_file = dir.join(format!("real-{name}.json"));
        private(
            &env_file,
            &json!({"CODEX_CLI_BIN": codex, "CODEX_HOME": codex_home, "PATH": path}).to_string(),
        );
        profiles.push_str(&format!(
            r#"
[[profiles]]
id = "{name}"
revision = 1
label = "Real {name}"
provider = "codex"
principals = ["member:{MAC}"]
args = ["Reply with the single word OK."]
env_names = ["CODEX_CLI_BIN", "CODEX_HOME", "PATH"]
env_file = {env_file:?}
auth = ["credentials"]
"#,
            env_file = env_file.to_str().unwrap()
        ));
    }
    let auth_path = homes[0].1.join("auth.json");
    let auth_before = std::fs::read(&auth_path).unwrap();
    let mode_before = std::fs::metadata(&auth_path).unwrap().permissions().mode();
    private(
        &config.join("runtime.toml"),
        &format!(
            "version = 2\nenabled = true\n{workspaces}\n{profiles}",
            workspaces = support::workspaces_toml(&home)
        ),
    );

    // The runtime, its upstream hook pointing at the fake.
    let output = std::fs::File::create(dir.join("runtime.log")).unwrap();
    let managed = dir.join("managed");
    std::fs::create_dir_all(&managed).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_atem"))
        .arg("runtime")
        .env_clear()
        .env("HOME", &sandbox.home)
        .env("ATEM_SERVICE", "off")
        .env("XDG_RUNTIME_DIR", &sandbox.run)
        .env("PATH", "/usr/bin:/bin")
        .env("ASTATION_WS", &astation.url)
        .env("ASTATION_RELAY_URL", astation.relay_base())
        .env("ATEM_TEST_NO_INIT_LIMIT", "1")
        .env("ATEM_TEST_MANAGED_SETTINGS", &managed)
        .env("ATEM_TEST_CRED_UPSTREAM", &base_v1)
        .stdin(Stdio::null())
        .stdout(output.try_clone().unwrap())
        .stderr(output)
        .spawn()
        .unwrap();
    let rt = Runtime {
        sandbox,
        child: Some(child),
    };
    within("runtime socket", || config.join("runtime.socket").exists());

    let mut r = Router::new(&astation);
    let mut dev = Dev::new(&mut r, IDS, &log, MAC, false);
    let dummy = test_dummy(CRED_KEY);
    for (name, codex_home, _) in &homes {
        let before = upstream.asked().len();
        let rid = uuid();
        let request = json!({"op":"host_launch","host":IDS.json(),"request_id":rid,
            "profile_id":name,"profile_revision":1,
            "expires_at":r9log::host_now().wall_ms+15*60_000,
            "workspace":home_workspace(&home),"auth":"credentials"});
        let answer = launch_answer(|| dev.request(&mut r, request.clone()));
        assert_eq!(answer["result"]["launch"]["state"], "starting", "{answer}");
        let deadline = Instant::now() + TURN;
        let launch = loop {
            let value = dev.request(
                &mut r,
                json!({"op":"host_launch_query","host":IDS.json(),"request_id":rid}),
            );
            if value["result"]["launch"]["state"] == "started" {
                break value["result"]["launch"].clone();
            }
            assert!(Instant::now() < deadline, "{name}: not started: {value}");
            std::thread::sleep(Duration::from_millis(100));
        };
        let sid = launch["session_id"].as_str().unwrap().to_string();
        let report = dev.request(
            &mut r,
            json!({"op":"host_launch_report","host":IDS.json(),"request_id":rid}),
        );
        assert_eq!(
            report["result"]["report"]["auth"],
            json!({"mode":"credentials","check":"key"}),
            "{name}"
        );
        let workers = config.join("runtime/workers");
        while !upstream.asked()[before..]
            .iter()
            .any(|a| a.path == "/v1/responses")
        {
            assert!(
                Instant::now() < deadline,
                "{name}: no turn reached the upstream; it saw {:?}; worker log:\n{}",
                upstream.asked()[before..]
                    .iter()
                    .map(|a| format!("{} {}", a.method, a.path))
                    .collect::<Vec<_>>(),
                std::fs::read_to_string(workers.join(format!("{sid}.log")))
                    .unwrap_or_default()
                    .replace(CRED_KEY, "<key>")
                    .replace(&dummy, "<dummy>")
            );
            std::thread::sleep(Duration::from_millis(500));
        }
        for asked in &upstream.asked()[before..] {
            assert_eq!(
                (asked.method.as_str(), asked.path.as_str()),
                ("POST", "/v1/responses"),
                "{name}: only the model's turns"
            );
            assert_eq!(
                asked.header("authorization"),
                Some(format!("Bearer {dummy}").as_str()),
                "{name}: the dummy for the account's key, never a stored login"
            );
            assert_eq!(asked.header("chatgpt-account-id"), None, "{name}");
        }
        // Codex never saw the key (nor its dummy): its environment, and
        // every file it wrote.
        let record: Value =
            serde_json::from_slice(&std::fs::read(workers.join(format!("{sid}.json"))).unwrap())
                .unwrap();
        let pid = record["agent_pid"].as_u64().unwrap();
        let environ = std::fs::read(format!("/proc/{pid}/environ")).unwrap();
        let environ = String::from_utf8_lossy(&environ);
        assert!(
            !environ.contains(CRED_KEY) && !environ.contains(&dummy),
            "{name}: the key in Codex's environment"
        );
        assert!(environ.contains("CODEX_ATEM_PROXY_TOKEN="), "{name}");
        for entry in walkdir(codex_home) {
            if let Ok(bytes) = std::fs::read(&entry) {
                let text = String::from_utf8_lossy(&bytes);
                assert!(
                    !text.contains(CRED_KEY) && !text.contains(&dummy),
                    "{name}: the key in {}",
                    entry.display()
                );
            }
        }
    }
    // The stored login, untouched: no logout, no rewrite.
    assert_eq!(
        std::fs::read(&auth_path).unwrap(),
        auth_before,
        "auth.json changed"
    );
    assert_eq!(
        std::fs::metadata(&auth_path).unwrap().permissions().mode(),
        mode_before
    );
    drop(dev);
    drop(rt);
}
