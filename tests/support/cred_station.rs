//! Account Credentials for the binary tests: the Station's answers for the
//! vectors' reads (`scenario`, the crate's own `src/creds/scenario.rs`,
//! made with the shared core's builders), served to `atem cred get|list`
//! through the debug builds' stand-in (`ATEM_TEST_CRED_STATION`, whose
//! requests are appended to `<file>.fetches`), and a host profile set up
//! for them: paired, verified as the vectors' device `dev-1`, the vectors'
//! device list pinned, and a real `atem cred-agent` unlocked with `dev-1`'s
//! keys.
#![allow(dead_code)]

#[path = "../../src/creds/scenario.rs"]
pub mod scenario;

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
/// `acct-1` (its device key pinned), the credentials floor `floor` when
/// given.
pub fn write_trust(config: &Path, floor: Option<&Value>) {
    let v = scenario::vectors();
    let device_pub = STANDARD.encode(scenario::unhex(
        v["derived"]["device_pub"].as_str().unwrap(),
    ));
    let entry = json!({
        "device_id": "dev-1", "data_account": "acct-1", "sign_gen": 1,
        "astation_sign_pub": "", "astation_enc_pub": "", "recovery_sign_pub": "",
        "device_pub": device_pub, "device_sign_pub": "", "unlock_auth_pub": "",
        "safety_code": "", "epoch_floor": 0, "account_state": null, "account_epoch": 0,
    });
    let mut state =
        json!({"version": 1, "home_astation": ASTATION, "astations": {ASTATION: entry}});
    if let Some(floor) = floor {
        let mut kept = json!({"counter": floor["counter"]});
        if let Some(hash) = floor["hash"].as_str() {
            kept["hash"] = json!(hash);
        }
        state["cred_floors"] = json!({"acct-1": kept});
    }
    private_file(
        &super::profile::CredPaths::in_dir(config).trust,
        &state.to_string(),
    );
}

/// The credentials floor `cred/state.json` keeps for `acct-1`, as the
/// vectors write one (`{"counter", "hash"}`).
pub fn kept_floor(config: &Path) -> Value {
    let text = std::fs::read_to_string(super::profile::CredPaths::in_dir(config).trust).unwrap();
    let state: Value = serde_json::from_str(&text).unwrap();
    let floor = &state["cred_floors"]["acct-1"];
    json!({"counter": floor["counter"].as_u64().unwrap_or(0), "hash": floor["hash"]})
}

/// `pairing/membership.json`: the vectors' device list pinned for `dev-1`.
pub fn write_list(config: &Path) {
    let list = scenario::device_list();
    private_file(
        &super::profile::ProfilePaths::in_dir(config)
            .pairing
            .membership,
        &scenario::membership_json(&list).to_string(),
    );
}

/// A real `atem cred-agent` of the sandbox, killed when dropped.
pub struct Agent(Child);

impl Drop for Agent {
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
pub fn start_agent(sandbox: &Sandbox) -> Agent {
    let child = Command::new(super::atem_bin())
        .arg("cred-agent")
        .env_clear()
        .envs(sandbox.env())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let agent = Agent(child);
    let socket = super::profile::agent_sock(&sandbox.run);
    super::within("the cred agent to answer", || {
        ask(&socket, r#"{"op":"status","v":2}"#).is_some()
    });
    sandbox.track();
    agent
}

/// Unlocks the sandbox's agent with the vectors' device key (`dev-1`), as
/// a verification hands keys over (`load_unlocked`).
pub fn unlock_agent(sandbox: &Sandbox) {
    let request = json!({
        "op": "load_unlocked", "v": 2, "device_id": "dev-1",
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
/// agent unlocked.
pub fn ready_host(sandbox: &Sandbox) -> Agent {
    super::profile::write_pairing(&sandbox.config(), ASTATION, 1);
    write_trust(&sandbox.config(), None);
    write_list(&sandbox.config());
    let agent = start_agent(sandbox);
    unlock_agent(sandbox);
    agent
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
