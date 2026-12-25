//! Runs the real `atem cred-agent` binary on a temp HOME and runtime dir and
//! talks to it over its socket.
#![cfg(unix)]
mod support;

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

struct Agent(Child);

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn the_real_agent_starts_locked_and_answers_on_its_socket() {
    let dir = tempfile::Builder::new()
        .prefix("atem-kb")
        .tempdir_in("/tmp")
        .unwrap();
    let (home, runtime) = (dir.path().join("home"), dir.path().join("run"));
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&runtime).unwrap();
    // The agent only uses a runtime dir that others can't write to.
    std::fs::set_permissions(
        &runtime,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let _agent = Agent(
        Command::new(env!("CARGO_BIN_EXE_atem"))
            .arg("cred-agent")
            .env("HOME", &home)
            .env("ATEM_SERVICE", "off")
            .env("XDG_RUNTIME_DIR", &runtime)
            .env_remove("XDG_CONFIG_HOME")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let socket = support::profile::agent_sock(&runtime);
    let mut stream = (0..50)
        .find_map(|_| {
            UnixStream::connect(&socket).ok().or_else(|| {
                std::thread::sleep(Duration::from_millis(100));
                None
            })
        })
        .expect("the agent did not start listening");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream.write_all(b"{\"op\":\"status\",\"v\":2}\n").unwrap();
    let mut buf = [0u8; 1024];
    let n = stream.read(&mut buf).unwrap();
    let reply: serde_json::Value = serde_json::from_slice(&buf[..n]).unwrap();
    assert_eq!(reply["ok"], true, "{reply}");
    assert_eq!(reply["reply"]["kind"], "status");
    assert_eq!(reply["reply"]["unlocked"], false);
}

/// `atem cred-agent` for `home` with its socket under `runtime`.
fn agent_process(home: &std::path::Path, runtime: &std::path::Path) -> Agent {
    Agent(
        Command::new(env!("CARGO_BIN_EXE_atem"))
            .arg("cred-agent")
            .env("HOME", home)
            .env("ATEM_SERVICE", "off")
            .env("XDG_RUNTIME_DIR", runtime)
            .env_remove("XDG_CONFIG_HOME")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    )
}

/// Asks the agent at `socket` for its status; `None` if nothing answers.
fn status_at(socket: &std::path::Path) -> Option<serde_json::Value> {
    let mut stream = UnixStream::connect(socket).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .ok()?;
    stream.write_all(b"{\"op\":\"status\",\"v\":2}\n").ok()?;
    let mut buf = [0u8; 1024];
    let n = stream.read(&mut buf).ok()?;
    serde_json::from_slice(&buf[..n]).ok()
}

/// Polls `done` every 100 ms for up to `secs` seconds.
fn within(secs: u64, mut done: impl FnMut() -> bool) -> bool {
    for _ in 0..secs * 10 {
        if done() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

#[test]
fn an_agent_whose_runtime_dir_was_removed_exits_and_a_new_one_starts() {
    let dir = tempfile::Builder::new()
        .prefix("atem-kb")
        .tempdir_in("/tmp")
        .unwrap();
    let home = dir.path().join("home");
    let (run_a, run_b) = (dir.path().join("ra"), dir.path().join("rb"));
    std::fs::create_dir_all(&home).unwrap();
    for run in [&run_a, &run_b] {
        std::fs::create_dir_all(run).unwrap();
        std::fs::set_permissions(run, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    }
    let mut first = agent_process(&home, &run_a);
    let socket_a = support::profile::agent_sock(&run_a);
    assert!(
        within(5, || status_at(&socket_a).is_some()),
        "the first agent didn't start"
    );
    // logind removes the runtime dir when the user's last session ends; an
    // agent that survives it can't be reached any more and must go.
    std::fs::remove_dir_all(&run_a).unwrap();
    assert!(
        within(10, || first.0.try_wait().unwrap().is_some()),
        "the orphaned agent kept running"
    );
    // A clean exit clears its pid from the lock file.
    let lock = support::profile::CredPaths::in_dir(&home.join(".config").join("atem")).agent_lock;
    assert_eq!(std::fs::read_to_string(&lock).unwrap().trim(), "");
    // The next session's agent takes over the key files.
    let mut second = agent_process(&home, &run_b);
    let socket_b = support::profile::agent_sock(&run_b);
    assert!(
        within(10, || status_at(&socket_b).is_some()),
        "the new agent didn't start"
    );
    assert_eq!(status_at(&socket_b).unwrap()["reply"]["unlocked"], false);
    assert!(second.0.try_wait().unwrap().is_none());
}

#[test]
fn the_real_agent_answers_several_requests_on_one_connection() {
    use std::io::BufRead;
    let dir = tempfile::Builder::new()
        .prefix("atem-kb")
        .tempdir_in("/tmp")
        .unwrap();
    let (home, runtime) = (dir.path().join("home"), dir.path().join("run"));
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&runtime).unwrap();
    std::fs::set_permissions(
        &runtime,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let _agent = agent_process(&home, &runtime);
    let socket = support::profile::agent_sock(&runtime);
    assert!(
        within(5, || status_at(&socket).is_some()),
        "the agent didn't start"
    );
    // Clients keep one connection for every request of a process.
    let stream = UnixStream::connect(&socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut replies = std::io::BufReader::new(&stream);
    for request in [
        "{\"op\":\"status\",\"v\":2}\n",
        "{\"op\":\"custody_status\",\"v\":2}\n",
        "{\"op\":\"status\",\"v\":2}\n",
    ] {
        (&stream).write_all(request.as_bytes()).unwrap();
        let mut line = String::new();
        replies.read_line(&mut line).unwrap();
        let reply: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(reply["ok"], true, "{reply}");
    }
}

/// A `Crypt` frame by hand (src/memory/agent_frame.rs): 0xFF, kind 1, the op
/// count and the body length (little-endian), then the body: the astation id
/// and one op (tag 7) that asks for the row scope of repo `repo` under the
/// current key (no kid: a list of none, its length 8 bytes), each text a
/// 4-byte length first.
fn repo_scope_frame(kind: u8, repo: &[u8]) -> Vec<u8> {
    let field = |bytes: &[u8]| [&(bytes.len() as u32).to_le_bytes()[..], bytes].concat();
    // 11 bytes: no length byte of the frames these tests send is a newline.
    let head = [field(b"astation-01"), vec![7]].concat();
    let body = [head, field(b"repo"), field(repo), vec![0; 8]].concat();
    let mut frame = vec![0xFF, kind];
    frame.extend_from_slice(&1u32.to_le_bytes());
    frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
    frame.extend_from_slice(&body);
    frame
}

#[test]
fn the_real_agent_reads_crypt_frames_on_a_connection_whose_status_offered_them() {
    use std::io::BufRead;
    let dir = tempfile::Builder::new()
        .prefix("atem-kb")
        .tempdir_in("/tmp")
        .unwrap();
    let (home, runtime) = (dir.path().join("home"), dir.path().join("run"));
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&runtime).unwrap();
    std::fs::set_permissions(
        &runtime,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let _agent = agent_process(&home, &runtime);
    let socket = support::profile::agent_sock(&runtime);
    assert!(
        within(5, || status_at(&socket).is_some()),
        "the agent didn't start"
    );
    let stream = UnixStream::connect(&socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut replies = std::io::BufReader::new(&stream);
    let mut line = String::new();
    // The build check's status offers frames on this connection.
    (&stream)
        .write_all(b"{\"op\":\"status\",\"v\":2}\n")
        .unwrap();
    replies.read_line(&mut line).unwrap();
    let status: serde_json::Value = serde_json::from_str(&line).unwrap();
    assert_eq!(status["reply"]["frames"], 2, "{status}");
    // A frame: the locked agent's refusal comes back as a JSON frame (kind
    // 2, no results) worded as on a line.
    (&stream)
        .write_all(&repo_scope_frame(1, b"SECRET"))
        .unwrap();
    let mut head = [0u8; 10];
    replies.read_exact(&mut head).unwrap();
    assert_eq!((head[0], head[1]), (0xFF, 2), "{head:?}");
    assert_eq!(u32::from_le_bytes(head[2..6].try_into().unwrap()), 0);
    let mut body = vec![0u8; u32::from_le_bytes(head[6..10].try_into().unwrap()) as usize];
    replies.read_exact(&mut body).unwrap();
    let refusal: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(refusal["ok"], false, "{refusal}");
    assert!(
        refusal["error"].as_str().unwrap().contains("locked"),
        "{refusal}"
    );
    // JSON lines still go on the same connection.
    line.clear();
    (&stream)
        .write_all(b"{\"op\":\"custody_status\",\"v\":2}\n")
        .unwrap();
    replies.read_line(&mut line).unwrap();
    assert!(line.contains("\"ok\":true"), "{line}");
    // A malformed frame (unknown kind) closes the connection unanswered.
    (&stream).write_all(&repo_scope_frame(9, b"x")).unwrap();
    let mut byte = [0u8; 1];
    assert!(matches!(replies.read(&mut byte), Ok(0) | Err(_)));
    // A connection that never agreed reads the same bytes as one line (the
    // frame holds no newline byte of its own): one refusal.
    let other = UnixStream::connect(&socket).unwrap();
    other
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut frame = repo_scope_frame(1, b"x");
    assert!(!frame.contains(&b'\n'), "{frame:?}");
    frame.push(b'\n');
    (&other).write_all(&frame).unwrap();
    let mut other_replies = std::io::BufReader::new(&other);
    line.clear();
    other_replies.read_line(&mut line).unwrap();
    let reply: serde_json::Value = serde_json::from_str(&line).unwrap();
    assert_eq!(reply["ok"], false, "{reply}");
    assert!(
        reply["error"].as_str().unwrap().contains("not JSON"),
        "{reply}"
    );
    // The next reply answers the next line: nothing else was queued.
    (&other)
        .write_all(b"{\"op\":\"status\",\"v\":2}\n")
        .unwrap();
    line.clear();
    other_replies.read_line(&mut line).unwrap();
    let status: serde_json::Value = serde_json::from_str(&line).unwrap();
    assert_eq!(status["ok"], true, "{status}");
    assert_eq!(status["reply"]["frames"], 2, "{status}");
    // The agent still serves.
    assert_eq!(status_at(&socket).unwrap()["ok"], true);
}

/// Unlock custody over the real socket: the status says `"custody": 1`; a
/// locked agent refuses a rotation with the locked code, and answers
/// `custody_status` (an unverified profile: no list to read).
#[test]
fn the_real_agent_serves_custody_and_refuses_it_while_locked() {
    use std::io::BufRead;
    let dir = tempfile::Builder::new()
        .prefix("atem-kb")
        .tempdir_in("/tmp")
        .unwrap();
    let (home, runtime) = (dir.path().join("home"), dir.path().join("run"));
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&runtime).unwrap();
    std::fs::set_permissions(
        &runtime,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let _agent = agent_process(&home, &runtime);
    let socket = support::profile::agent_sock(&runtime);
    assert!(
        within(5, || status_at(&socket).is_some()),
        "the agent didn't start"
    );
    assert_eq!(status_at(&socket).unwrap()["reply"]["custody"], 1);
    let stream = UnixStream::connect(&socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut replies = std::io::BufReader::new(&stream);
    let mut ask = |request: &str| -> serde_json::Value {
        (&stream).write_all(request.as_bytes()).unwrap();
        let mut line = String::new();
        replies.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    };
    let refused =
        ask("{\"op\":\"custody_begin\",\"v\":2,\"created_at\":1,\"reason\":\"unlock\"}\n");
    assert_eq!(refused["ok"], false, "{refused}");
    assert_eq!(refused["code"], "cred_locked", "{refused}");
    let refused = ask("{\"op\":\"custody_complete\",\"v\":2}\n");
    assert_eq!(refused["code"], "cred_locked", "{refused}");
    let status = ask("{\"op\":\"custody_status\",\"v\":2}\n");
    assert_eq!(status["ok"], true, "{status}");
    assert_eq!(status["reply"]["kind"], "custody_status");
    assert_eq!(status["reply"]["unlocked"], false);
    assert_eq!(status["reply"]["list"]["state"], "not_verified");
    assert!(status["reply"].get("rotation").is_none(), "{status}");
}

/// Writes `text` 0600 in a 0700 directory.
fn private(path: &std::path::Path, text: &str) {
    use std::os::unix::fs::PermissionsExt;
    let dir = path.parent().unwrap();
    std::fs::create_dir_all(dir).unwrap();
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// This device's keys on the kb host: device, signing and unlock-auth.
const KB_KEYS: ([u8; 32], [u8; 32], [u8; 32]) = ([0x61; 32], [0x62; 32], [0x63; 32]);

/// A host `host-kb` on a temp HOME: its committed list (a test account's)
/// holds one custodian, dev-mac (`secret("kb mac")`); its keys
/// ([`KB_KEYS`]) pinned by a verified Astation in cred/state.json, its
/// custody state started (as every pairing since the cutover leaves it;
/// [`KbHost::before_custody`]: none, as a pairing before it left it); its
/// current sealed file's header under `0a1b2c3d` (custody reads only its
/// kid).
struct KbHost {
    home: std::path::PathBuf,
    runtime: std::path::PathBuf,
    cred: support::profile::CredPaths,
}

impl KbHost {
    fn new(dir: &std::path::Path) -> KbHost {
        KbHost::with_custody(dir, true)
    }

    /// A host paired before unlock custody (the custody plan's row 13):
    /// the same, with no custody state.
    fn before_custody(dir: &std::path::Path) -> KbHost {
        KbHost::with_custody(dir, false)
    }

    fn with_custody(dir: &std::path::Path, custody: bool) -> KbHost {
        use base64::Engine;
        use base64::engine::general_purpose::STANDARD;
        let (home, runtime) = (dir.join("home"), dir.join("run"));
        std::fs::create_dir_all(&runtime).unwrap();
        std::fs::set_permissions(
            &runtime,
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .unwrap();
        let profile = home.join(".config").join("atem");
        let cred = support::profile::CredPaths::in_dir(&profile);
        let pairing = support::profile::ProfilePaths::in_dir(&profile).pairing;
        // The committed list: the custodian dev-mac and this host.
        let mut log =
            support::r9log::TestLog::genesis("acct-kb", &support::r9log::secret("kb mac"));
        log.add_host("host-kb", 1, &[9; 32]);
        let mut stored = log.log.to_stored();
        stored["v"] = serde_json::json!(1);
        stored["host"] = serde_json::json!({"host_id": "host-kb", "host_trust_gen": 1});
        private(&pairing.membership, &stored.to_string());
        // This device's keys, pinned by a verified Astation.
        let (device, sign, unlock) = KB_KEYS;
        let device_pub =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(device)).to_bytes();
        let ed = |seed: &[u8; 32]| {
            ed25519_dalek::SigningKey::from_bytes(seed)
                .verifying_key()
                .to_bytes()
        };
        let trust = serde_json::json!({
            "version": 1,
            "home_astation": "astation-kb",
            "astations": {"astation-kb": {
                "device_id": "host-kb", "data_account": "acct-kb", "sign_gen": 1,
                "astation_sign_pub": "", "astation_enc_pub": "", "recovery_sign_pub": "",
                "device_pub": STANDARD.encode(device_pub),
                "device_sign_pub": STANDARD.encode(ed(&sign)),
                "unlock_auth_pub": STANDARD.encode(ed(&unlock)),
                "safety_code": "AAAA-BBBB-CCCC", "transcript": ""
            }},
            "pending": {}
        });
        let mut trust = trust;
        if custody {
            trust["custody"] = serde_json::json!({"v": 1});
        }
        private(&cred.trust, &trust.to_string());
        // The current sealed file's header (custody reads only its kid).
        private(
            &cred.device_keys_sealed,
            &serde_json::json!({"version": 1, "device_id": "host-kb", "storage_kid": "0a1b2c3d",
                "nonce": "AAAA", "ciphertext": "AAAA"})
            .to_string(),
        );
        KbHost {
            home,
            runtime,
            cred,
        }
    }

    /// One connection to the started agent: each request a JSON line, its
    /// reply.
    fn asker(&self) -> impl FnMut(serde_json::Value) -> serde_json::Value {
        use std::io::BufRead;
        let socket = support::profile::agent_sock(&self.runtime);
        assert!(
            within(5, || status_at(&socket).is_some()),
            "the agent didn't start"
        );
        let stream = UnixStream::connect(&socket).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut replies = std::io::BufReader::new(stream.try_clone().unwrap());
        move |request: serde_json::Value| {
            let mut line = request.to_string();
            line.push('\n');
            (&stream).write_all(line.as_bytes()).unwrap();
            let mut reply = String::new();
            replies.read_line(&mut reply).unwrap();
            serde_json::from_str(&reply).unwrap()
        }
    }
}

/// An unlocked rotation over the real socket, end to end: a host `host-kb`
/// whose committed list (a test account's) holds one custodian, its keys
/// pinned in cred/state.json, unlocked with `load_unlocked`; then
/// `custody_begin`, `custody_status`, `custody_answer` and
/// `custody_complete` as the JSON lines the runtime will read.
#[test]
fn the_real_agent_begins_a_custody_rotation_over_its_socket() {
    use base64::Engine;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    let dir = tempfile::Builder::new()
        .prefix("atem-kb")
        .tempdir_in("/tmp")
        .unwrap();
    let kb = KbHost::new(dir.path());
    let cred = &kb.cred;
    let (device, sign, unlock) = KB_KEYS;
    let _agent = agent_process(&kb.home, &kb.runtime);
    let mut ask = kb.asker();
    let loaded = ask(serde_json::json!({
        "op": "load_unlocked", "v": 2, "device_id": "host-kb",
        "device": STANDARD.encode(device), "device_sign": STANDARD.encode(sign),
        "unlock_auth": STANDARD.encode(unlock), "storage_kid": "0a1b2c3d",
        "storage_key": STANDARD.encode([0x64u8; 32]),
    }));
    assert_eq!(loaded["ok"], true, "{loaded}");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let begun = ask(serde_json::json!({
        "op": "custody_begin", "v": 2, "created_at": now, "reason": "pairing"
    }));
    assert_eq!(begun["ok"], true, "{begun}");
    let reply = &begun["reply"];
    assert_eq!(reply["kind"], "custody_copies");
    assert_eq!(
        (reply["host_trust_gen"].as_u64(), reply["epoch"].as_u64()),
        (Some(1), Some(1))
    );
    assert_eq!(reply["created_at"].as_u64(), Some(now));
    let kid = reply["storage_kid"].as_str().unwrap().to_string();
    assert_eq!(kid.len(), 8);
    let copies = reply["copies"].as_array().unwrap();
    assert_eq!(copies.len(), 1);
    let copy = copies[0].as_object().unwrap();
    let mut keys: Vec<&str> = copy.keys().map(String::as_str).collect();
    keys.sort();
    assert_eq!(keys, ["body", "ct", "device_id", "enc"]);
    assert_eq!(copy["device_id"], "dev-mac");
    let body: serde_json::Value = serde_json::from_str(copy["body"].as_str().unwrap()).unwrap();
    assert_eq!(body["type"], "atem-custody");
    assert_eq!(body["host_id"], "host-kb");
    assert_eq!(body["account_id"], "acct-kb");
    assert_eq!(body["storage_kid"], kid.as_str());
    assert!(body.get("prev_storage_kid").is_none(), "{body}");
    assert_eq!(body["custodian"]["device_id"], "dev-mac");
    let decoded = |field: &str| {
        URL_SAFE_NO_PAD
            .decode(copy[field].as_str().unwrap())
            .unwrap()
    };
    assert_eq!((decoded("enc").len(), decoded("ct").len()), (32, 48));
    assert!(cred.device_keys_next.exists());
    let status = ask(serde_json::json!({"op": "custody_status", "v": 2}));
    let reply = &status["reply"];
    assert_eq!(reply["kind"], "custody_status", "{status}");
    assert_eq!(reply["unlocked"], true);
    assert_eq!(reply["list"]["state"], "open");
    assert_eq!(reply["list"]["custodians"], serde_json::json!(["dev-mac"]));
    assert_eq!(reply["rotation"]["live"], true);
    assert_eq!(reply["rotation"]["sealed"], serde_json::json!(["dev-mac"]));
    assert_eq!(reply["rotation"]["record"]["reason"], "pairing");
    // Custody pending until the first rotation completes.
    assert_eq!(reply["pending"], true);
    let answered = ask(serde_json::json!({
        "op": "custody_answer", "v": 2, "device_id": "dev-mac", "epoch": 1,
        "storage_kid": kid, "outcome": "head_unknown"
    }));
    assert_eq!(answered["reply"]["kind"], "custody_answered", "{answered}");
    assert_eq!(answered["reply"]["action"], "retry");
    assert_eq!(answered["reply"]["complete"], false);
    let refused = ask(serde_json::json!({"op": "custody_complete", "v": 2}));
    assert_eq!(refused["ok"], false, "{refused}");
    assert_eq!(refused["code"], "not_done");
}

/// Unlock custody's unlock over the real socket (plan row 10): a locked
/// agent begins one for its newest file's kid (`custody_unlock_begin`), a
/// grant that isn't a custodian's v2 is refused by its code and leaves the
/// unlock in flight (its `E` kept), a request not in flight is `no_unlock`,
/// and a retry needs a file carrying its kid.
#[test]
fn the_real_agent_begins_a_custody_unlock_over_its_socket() {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    let dir = tempfile::Builder::new()
        .prefix("atem-kb")
        .tempdir_in("/tmp")
        .unwrap();
    let kb = KbHost::new(dir.path());
    let _agent = agent_process(&kb.home, &kb.runtime);
    let mut ask = kb.asker();
    let begun = ask(serde_json::json!({"op": "custody_unlock_begin", "v": 2}));
    assert_eq!(begun["ok"], true, "{begun}");
    let reply = &begun["reply"];
    assert_eq!(reply["kind"], "custody_challenge");
    assert_eq!(reply["storage_kid"], "0a1b2c3d");
    assert_eq!(reply["account"], "acct-kb");
    assert_eq!(reply["device_id"], "host-kb");
    assert_eq!(reply["file_kids"], serde_json::json!(["0a1b2c3d"]));
    let field = |name: &str| -> [u8; 32] {
        STANDARD
            .decode(reply[name].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    };
    let request = |nonce: [u8; 32]| {
        STANDARD.encode(
            atem_client::custody::unlock::UnlockRequest {
                account: "acct-kb".into(),
                device_id: "host-kb".into(),
                boot_id: "boot-1".into(),
                ticket: String::new(),
                e_pub: field("e_pub"),
                nonce,
                time: 1,
                storage_kid: "0a1b2c3d".into(),
            }
            .encode(),
        )
    };
    let grant = serde_json::json!({
        "grant": {"statement": STANDARD.encode(b"not a v2 grant"), "signature": STANDARD.encode([1u8; 64])},
        "encapped_key": STANDARD.encode([2u8; 32]),
        "ciphertext": STANDARD.encode([3u8; 48]),
    });
    let finish = |ask: &mut dyn FnMut(serde_json::Value) -> serde_json::Value, request: String| {
        ask(serde_json::json!({
            "op": "custody_unlock_finish", "v": 2, "request": request, "grant": grant.clone()
        }))
    };
    let in_flight = request(field("nonce"));
    for _ in 0..2 {
        let refused = finish(&mut ask, in_flight.clone());
        assert_eq!(refused["ok"], false, "{refused}");
        assert_eq!(refused["code"], "malformed", "the unlock stays: {refused}");
    }
    let refused = finish(&mut ask, request([0xbb; 32]));
    assert_eq!(refused["code"], "no_unlock", "{refused}");
    let refused = ask(serde_json::json!({
        "op": "custody_unlock_begin", "v": 2, "retry_kid": "4e5f6a7b"
    }));
    assert_eq!(refused["code"], "no_file", "{refused}");
    // The unlock ends otherwise (the custody plan's row 13): its `E` goes,
    // and a grant for its request after that finds no unlock in flight.
    let ended = ask(serde_json::json!({
        "op": "custody_unlock_end", "v": 2, "requests": [in_flight.clone()]
    }));
    assert_eq!(ended["ok"], true, "{ended}");
    let refused = finish(&mut ask, in_flight.clone());
    assert_eq!(refused["code"], "no_unlock", "{refused}");
    // A dropped connection never resends it: each draws or spends an E.
    let status = ask(serde_json::json!({"op": "status", "v": 2}));
    assert_eq!(status["reply"]["unlocked"], false, "{status}");
}

/// A host paired before unlock custody (the custody plan's row 13: its
/// keys pinned, no custody state) over the real socket: the agent asks no
/// unlock for it and writes no copy (`before_custody`, with the text that
/// says to pair again), and its `custody_status` says so, locked or not.
#[test]
fn the_real_agent_refuses_custody_on_a_host_paired_before_it() {
    let dir = tempfile::Builder::new()
        .prefix("atem-kb")
        .tempdir_in("/tmp")
        .unwrap();
    let kb = KbHost::before_custody(dir.path());
    let _agent = agent_process(&kb.home, &kb.runtime);
    let mut ask = kb.asker();
    let refused = ask(serde_json::json!({"op": "custody_unlock_begin", "v": 2}));
    assert_eq!(refused["ok"], false, "{refused}");
    assert_eq!(refused["code"], "before_custody", "{refused}");
    let text = refused["error"].as_str().unwrap_or_default().to_string()
        + refused["text"].as_str().unwrap_or_default();
    assert!(
        text.contains("custody: not set up on this host (paired before custody): let running work finish, then `atem unpair`, then `atem pair`"),
        "{refused}"
    );
    let status = ask(serde_json::json!({"op": "custody_status", "v": 2}));
    assert_eq!(status["ok"], true, "{status}");
    assert_eq!(status["reply"]["before_custody"], true, "{status}");
    assert_eq!(status["reply"]["pending"], true, "{status}");
}
