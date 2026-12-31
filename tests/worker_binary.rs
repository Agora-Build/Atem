//! Runs the real `atem worker` (and `atem runtime` as the broker that adopts
//! it) on a temp HOME and runtime dir with a fake agent script. The test
//! itself speaks the worker protocol as a broker would.
#![cfg(target_os = "linux")]
#[path = "support/profile.rs"]
#[allow(dead_code)]
mod profile;

use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

/// `/proc/<pid>/stat` field 22, or `None` when the process is gone.
fn start_time(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = &stat[stat.rfind(')')? + 1..];
    rest.split_ascii_whitespace().nth(19)?.parse().ok()
}

/// Kills, at the end of the test, the processes it started that still run:
/// children by handle, the agent (a grandchild) only while its pid still
/// has the start time it had.
#[derive(Default)]
struct Cleanup {
    children: Vec<Child>,
    agent: Option<(u32, u64)>,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        if let Some((pid, started)) = self.agent
            && start_time(pid) == Some(started)
        {
            unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
        }
        for child in &mut self.children {
            if matches!(child.try_wait(), Ok(None)) {
                let _ = child.kill();
            }
            let _ = child.wait();
        }
    }
}

fn within(secs: u64, mut done: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < deadline {
        if done() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

struct Env {
    _dir: tempfile::TempDir,
    home: PathBuf,
    run: PathBuf,
    state: PathBuf,
    agent: PathBuf,
}

impl Env {
    fn new() -> Self {
        let dir = tempfile::Builder::new()
            .prefix("atem-wb")
            .tempdir_in("/tmp")
            .unwrap();
        let (home, run) = (dir.path().join("home"), dir.path().join("run"));
        std::fs::create_dir_all(&home).unwrap();
        std::fs::DirBuilder::new().mode(0o700).create(&run).unwrap();
        let config = home.join(".config").join("atem");
        profile::mark(&config);
        let state = config.join("runtime");
        let agent = dir.path().join("agent.sh");
        std::fs::write(
            &agent,
            "#!/bin/sh\necho ready\nwhile read l; do echo \"got:$l\"; done\necho bye\n",
        )
        .unwrap();
        std::fs::set_permissions(&agent, std::fs::Permissions::from_mode(0o755)).unwrap();
        Self {
            _dir: dir,
            home,
            run,
            state,
            agent,
        }
    }

    fn workers(&self) -> PathBuf {
        self.state.join("workers")
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_atem"));
        command
            .args(args)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.home)
            .env("ATEM_SERVICE", "off")
            .env("XDG_RUNTIME_DIR", &self.run)
            // Never reach a real Astation from a test.
            .env("ASTATION_RELAY_URL", "http://127.0.0.1:1")
            .stdin(Stdio::null())
            .stdout(Stdio::null());
        command
    }

    /// Writes the spawn spec the broker would and starts `atem worker`.
    fn start_worker(&self, sid: &str, process_gen: &str) -> (Child, PathBuf) {
        self.start_worker_with(sid, process_gen, "codex", &[])
    }

    /// `start_worker` with more environment for the worker itself.
    fn start_worker_with(
        &self,
        sid: &str,
        process_gen: &str,
        provider: &str,
        extra: &[(&str, &Path)],
    ) -> (Child, PathBuf) {
        self.start_worker_spec(sid, process_gen, provider, json!({}), extra)
    }

    /// `start_worker_with`, with `fields` added to the spec.
    fn start_worker_spec(
        &self,
        sid: &str,
        process_gen: &str,
        provider: &str,
        fields: Value,
        extra: &[(&str, &Path)],
    ) -> (Child, PathBuf) {
        let socket = self
            .run
            .join("atem")
            .join("workers")
            .join(format!("{sid}.sock"));
        let mut spec = json!({
            "session_id": sid,
            "process_gen": process_gen,
            "provider": provider,
            "args": [],
            "cwd": self.home,
            "rows": 24,
            "cols": 80,
            "socket": socket,
        });
        for (k, v) in fields.as_object().unwrap() {
            spec[k] = v.clone();
        }
        std::fs::create_dir_all(self.state.parent().unwrap()).unwrap();
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(self.workers())
            .unwrap();
        std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(self.workers().join(format!("{sid}.spec.json")))
            .unwrap()
            .write_all(spec.to_string().as_bytes())
            .unwrap();
        let state = self.state.to_str().unwrap().to_string();
        let mut command = self.command(&["worker", "--state", &state, "--session", sid]);
        for (name, value) in extra {
            command.env(name, value);
        }
        let child = command.stderr(Stdio::null()).spawn().unwrap();
        (child, socket)
    }

    /// `atem runtime` with its stderr in `log`.
    fn start_runtime(&self, log: &Path) -> Child {
        let log = std::fs::File::create(log).unwrap();
        self.command(&["runtime"]).stderr(log).spawn().unwrap()
    }
}

/// A broker connection speaking the worker protocol.
struct Broker {
    stream: UnixStream,
    reader: BufReader<UnixStream>,
    output: String,
}

impl Broker {
    fn connect(socket: &Path) -> Self {
        let mut stream = None;
        assert!(
            within(10, || {
                stream = UnixStream::connect(socket).ok();
                stream.is_some()
            }),
            "the worker didn't listen on {}",
            socket.display()
        );
        let stream = stream.unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        Self {
            reader: BufReader::new(stream.try_clone().unwrap()),
            stream,
            output: String::new(),
        }
    }

    /// Connects and reads `hello`, connecting again while the worker still
    /// refuses because the broker before is just closing.
    fn adopt(socket: &Path) -> (Self, Value) {
        for _ in 0..20 {
            let mut broker = Self::connect(socket);
            let first = broker.recv();
            if first["op"] == "hello" {
                return (broker, first);
            }
            assert!(
                first["text"]
                    .as_str()
                    .is_some_and(|t| t.contains("another broker")),
                "{first}"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("the worker kept refusing");
    }

    fn send(&mut self, message: Value) {
        let mut message = message;
        message["v"] = json!(1);
        let line = format!("{message}\n");
        self.stream.write_all(line.as_bytes()).unwrap();
    }

    fn recv(&mut self) -> Value {
        let mut line = String::new();
        let n = self.reader.read_line(&mut line).unwrap();
        assert!(n > 0, "the worker closed the connection");
        let value: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(value["v"], 1, "{value}");
        if value["op"] == "output" {
            let bytes = STANDARD.decode(value["bytes"].as_str().unwrap()).unwrap();
            self.output.push_str(&String::from_utf8_lossy(&bytes));
        }
        value
    }

    /// Messages until one matches.
    fn until(&mut self, mut done: impl FnMut(&Value, &str) -> bool) -> Vec<Value> {
        let mut seen = Vec::new();
        loop {
            let message = self.recv();
            let hit = done(&message, &self.output);
            seen.push(message);
            if hit {
                return seen;
            }
        }
    }

    /// Messages until the agent's output shows `text`, which may have come
    /// with what was read already: the worker reports a write's result and
    /// the agent's output it caused in either order.
    fn shows(&mut self, text: &str) {
        if !self.output.contains(text) {
            self.until(|_, out| out.contains(text));
        }
    }

    fn write(&mut self, seq: u64, bytes: &[u8], epoch: u64) {
        self.send(json!({"op": "write", "seq": seq, "bytes": STANDARD.encode(bytes), "input_epoch": epoch}));
    }

    fn result(&mut self, seq: u64) -> Value {
        self.until(|m, _| m["op"] == "write_result" && m["seq"] == seq)
            .pop()
            .unwrap()
    }
}

fn alive(pid: u32) -> bool {
    start_time(pid).is_some()
}

fn log_has(log: &Path, text: &str) -> bool {
    std::fs::read_to_string(log).is_ok_and(|log| log.contains(text))
}

#[test]
fn a_worker_owns_its_agent_survives_the_broker_and_is_adopted_by_a_new_one() {
    let env = Env::new();
    let mut cleanup = Cleanup::default();
    let sid = "ses-abcdefgh2345";
    let process_gen = "6f1c2a9e-4b7d-4c3e-9a51-0d2b8e7f6a14";
    let (worker, socket) = env.start_worker(sid, process_gen);
    let worker_pid = worker.id();
    cleanup.children.push(worker);

    // The broker that started it sends the environment, then hears hello.
    let mut broker = Broker::connect(&socket);
    let agent_env = json!([
        ["PATH", "/usr/bin:/bin"],
        ["CODEX_CLI_BIN", env.agent.to_str().unwrap()]
    ]);
    broker.send(json!({"op": "start", "env": agent_env}));
    let hello = broker.recv();
    assert_eq!(hello["op"], "hello", "{hello}");
    assert_eq!(hello["session_id"], sid);
    assert_eq!(hello["process_gen"], process_gen);
    assert_eq!(hello["pid"], worker_pid);
    assert_eq!(hello["start_time"], start_time(worker_pid).unwrap());
    let agent_pid = hello["agent_pid"].as_u64().unwrap() as u32;
    cleanup.agent = Some((agent_pid, start_time(agent_pid).unwrap()));
    // The socket and its directory are private; the spec is gone and the
    // record holds no environment.
    assert_eq!(
        std::fs::metadata(&socket).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::metadata(socket.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert!(!env.workers().join(format!("{sid}.spec.json")).exists());
    let record_path = env.workers().join(format!("{sid}.json"));
    let record_text = std::fs::read_to_string(&record_path).unwrap();
    assert!(!record_text.contains("CODEX_CLI_BIN"), "{record_text}");
    let record: Value = serde_json::from_str(&record_text).unwrap();
    assert_eq!(record["worker_pid"], worker_pid);
    assert_eq!(record["agent_pid"], agent_pid);
    assert_eq!(record["start_time"], hello["start_time"]);

    // Output reaches the broker.
    broker.until(|_, out| out.contains("ready"));

    // A write of an older epoch is dropped, a current one is written.
    broker.send(json!({"op": "set_input_epoch", "epoch": 5}));
    broker.write(1, b"old\r", 4);
    broker.write(2, b"new\r", 5);
    let dropped = broker.result(1);
    assert_eq!(dropped["ok"], false);
    assert_eq!(dropped["dropped"], true);
    let written = broker.result(2);
    assert_eq!(written["ok"], true, "{written}");
    assert_eq!(written["bytes_written"], 4);
    broker.shows("got:new");
    assert!(!broker.output.contains("old"), "{:?}", broker.output);

    // The broker goes away: the worker and its agent keep running.
    drop(broker);
    assert!(alive(worker_pid) && alive(agent_pid));

    // A real broker adopts it at start; killing that broker leaves both running.
    let log = env.home.join("runtime-1.log");
    let mut runtime = env.start_runtime(&log);
    assert!(
        within(15, || log_has(&log, &format!("adopted worker {sid}"))),
        "{}",
        std::fs::read_to_string(&log).unwrap_or_default()
    );
    runtime.kill().unwrap();
    runtime.wait().unwrap();
    assert!(alive(worker_pid) && alive(agent_pid));

    // Another broker connects: same session and process, the screen restored.
    let (mut broker, hello) = Broker::adopt(&socket);
    assert_eq!(hello["op"], "hello", "{hello}");
    assert_eq!(hello["session_id"], sid);
    assert_eq!(hello["process_gen"], process_gen);
    assert_eq!(hello["agent_pid"], agent_pid);
    assert_eq!(hello["input_epoch"], 5);
    assert_eq!(hello["dropped"], 1);
    broker.send(json!({"op": "request_screen"}));
    let screen = broker.until(|m, _| m["op"] == "screen").pop().unwrap();
    let restore = STANDARD
        .decode(screen["restore"].as_str().unwrap())
        .unwrap();
    let restore = String::from_utf8_lossy(&restore);
    assert!(
        restore.contains("ready") && restore.contains("got:new"),
        "{restore:?}"
    );
    // A second broker at the same time is refused.
    let mut second = Broker::connect(&socket);
    let refused = second.recv();
    assert_eq!(refused["op"], "error");
    drop(second);
    drop(broker);

    // A forged record (the live worker's pid with another start time) is
    // refused and kept; the genuine one is adopted again.
    let forged_sid = "ses-zzzzzzzz2222";
    let mut forged = record.clone();
    forged["session_id"] = json!(forged_sid);
    forged["start_time"] = json!(record["start_time"].as_u64().unwrap() + 1);
    let forged_path = env.workers().join(format!("{forged_sid}.json"));
    std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&forged_path)
        .unwrap()
        .write_all(forged.to_string().as_bytes())
        .unwrap();
    let log = env.home.join("runtime-2.log");
    let runtime = env.start_runtime(&log);
    cleanup.children.push(runtime);
    assert!(
        within(15, || log_has(
            &log,
            &format!("{forged_sid}: recovery_required")
        ) && log_has(&log, &format!("adopted worker {sid}"))),
        "{}",
        std::fs::read_to_string(&log).unwrap_or_default()
    );
    assert!(!log_has(&log, &format!("adopted worker {forged_sid}")));
    assert!(forged_path.exists());
    let mut runtime = cleanup.children.pop().unwrap();
    runtime.kill().unwrap();
    runtime.wait().unwrap();

    // The agent exits: the broker hears `exited`, then releases the worker,
    // which exits and removes its record.
    let (mut broker, hello) = Broker::adopt(&socket);
    assert_eq!(hello["op"], "hello");
    broker.write(3, b"\x04", 5);
    let exited = broker.until(|m, _| m["op"] == "exited").pop().unwrap();
    assert!(exited["status"].is_string(), "{exited}");
    broker.send(json!({"op": "stop"}));
    let mut worker = cleanup.children.remove(0);
    assert!(
        within(10, || worker.try_wait().unwrap().is_some()),
        "the worker kept running"
    );
    assert!(worker.wait().unwrap().success());
    assert!(!alive(agent_pid) || start_time(agent_pid) != cleanup.agent.map(|a| a.1));
    assert!(!record_path.exists());
    assert!(!socket.exists());
}

/// designs/agent-auth.md §4, §5 through the real worker: a `model` switch
/// to a name the spec doesn't offer is refused with nothing written; an
/// offered one is typed as `/model <name>` and its own Enter, and the
/// record keeps it. Claude's signed-out line after input marks the record.
/// A new broker hears both in `hello`.
#[test]
fn a_model_switch_and_a_signed_out_answer_are_kept_for_the_next_broker() {
    let env = Env::new();
    let mut cleanup = Cleanup::default();
    let sid = "ses-mmmmmmmm2345";
    let process_gen = "6f1c2a9e-4b7d-4c3e-9a51-0d2b8e7f6a15";
    let agent = env.home.join("claude.sh");
    std::fs::write(
        &agent,
        "#!/bin/sh\necho ready\nwhile read l; do\n  case \"$l\" in\n    hi) echo 'Not logged in \u{b7} Please run /login' ;;\n    *) echo \"got:$l\" ;;\n  esac\ndone\n",
    )
    .unwrap();
    std::fs::set_permissions(&agent, std::fs::Permissions::from_mode(0o755)).unwrap();
    let models = json!({"model": "sonnet", "models": ["sonnet", "opus[1m]"]});
    let (worker, socket) = env.start_worker_spec(sid, process_gen, "claude", models, &[]);
    cleanup.children.push(worker);
    let mut broker = Broker::connect(&socket);
    let agent_env = json!([
        ["PATH", "/usr/bin:/bin"],
        ["CLAUDE_CLI_BIN", agent.to_str().unwrap()]
    ]);
    broker.send(json!({"op": "start", "env": agent_env}));
    let hello = broker.recv();
    assert_eq!(hello["op"], "hello", "{hello}");
    assert_eq!(hello["model"], "sonnet");
    assert_eq!(hello["models"], json!(["sonnet", "opus[1m]"]));
    assert!(hello.get("sign_in").is_none(), "{hello}");
    let agent_pid = hello["agent_pid"].as_u64().unwrap() as u32;
    cleanup.agent = Some((agent_pid, start_time(agent_pid).unwrap()));
    broker.shows("ready");
    broker.send(json!({"op": "set_input_epoch", "epoch": 1}));

    broker.send(json!({"op": "model", "seq": 1, "model": "haiku", "input_epoch": 1}));
    let refused = broker.result(1);
    assert_eq!(
        (&refused["ok"], &refused["no_effect"], &refused["error"]),
        (
            &json!(false),
            &json!(true),
            &json!("model is not offered by this session")
        ),
        "{refused}"
    );
    broker.send(json!({"op": "model", "seq": 2, "model": "opus[1m]", "input_epoch": 1}));
    let written = broker.result(2);
    assert_eq!(written["ok"], true, "{written}");
    assert_eq!(written["bytes_written"], "/model opus[1m]".len() + 1);
    broker.shows("got:/model opus[1m]");
    assert!(!broker.output.contains("haiku"), "{:?}", broker.output);
    let record_path = env.workers().join(format!("{sid}.json"));
    let record: Value =
        serde_json::from_str(&std::fs::read_to_string(&record_path).unwrap()).unwrap();
    assert_eq!(record["model"], "opus[1m]");
    assert_eq!(record["models"], json!(["sonnet", "opus[1m]"]));

    broker.write(3, b"hi\r", 1);
    broker.until(|m, _| m["op"] == "sign_in" && m["needed"] == true);
    let record: Value =
        serde_json::from_str(&std::fs::read_to_string(&record_path).unwrap()).unwrap();
    assert_eq!(record["sign_in"], true);
    drop(broker);

    let (mut broker, hello) = Broker::adopt(&socket);
    assert_eq!(hello["op"], "hello", "{hello}");
    assert_eq!(
        (&hello["model"], &hello["sign_in"]),
        (&json!("opus[1m]"), &json!(true))
    );
    broker.write(4, b"\x04", 1);
    broker.until(|m, _| m["op"] == "exited");
    broker.send(json!({"op": "stop"}));
    let mut worker = cleanup.children.remove(0);
    assert!(
        within(10, || worker.try_wait().unwrap().is_some()),
        "the worker kept running"
    );
}

#[test]
fn a_crashed_worker_and_agent_are_reported_interrupted_and_the_record_kept() {
    let env = Env::new();
    let mut cleanup = Cleanup::default();
    let sid = "ses-qqqqqqqq3333";
    let (worker, socket) = env.start_worker(sid, "0b7e4d1c-2f3a-4e5b-8c9d-1a2b3c4d5e6f");
    let worker_pid = worker.id();
    cleanup.children.push(worker);
    let mut broker = Broker::connect(&socket);
    let agent_env = json!([
        ["PATH", "/usr/bin:/bin"],
        ["CODEX_CLI_BIN", env.agent.to_str().unwrap()]
    ]);
    broker.send(json!({"op": "start", "env": agent_env}));
    let hello = broker.recv();
    let agent_pid = hello["agent_pid"].as_u64().unwrap() as u32;
    cleanup.agent = Some((agent_pid, start_time(agent_pid).unwrap()));
    broker.until(|_, out| out.contains("ready"));
    drop(broker);

    // Worker and agent die without a word (a crash): a new broker reports
    // the session interrupted and keeps the record.
    unsafe { libc::kill(worker_pid as libc::pid_t, libc::SIGKILL) };
    let mut worker = cleanup.children.remove(0);
    worker.wait().unwrap();
    unsafe { libc::kill(agent_pid as libc::pid_t, libc::SIGKILL) };
    assert!(within(5, || !alive(agent_pid)));
    let log = env.home.join("runtime.log");
    let runtime = env.start_runtime(&log);
    cleanup.children.push(runtime);
    assert!(
        within(15, || log_has(&log, &format!("{sid}: interrupted"))),
        "{}",
        std::fs::read_to_string(&log).unwrap_or_default()
    );
    assert!(env.workers().join(format!("{sid}.json")).exists());
}

/// A Codex worker with Atem's hooks on (`[codex] hooks = true`) whose fake
/// agent asks for one approval through the real hook script once `go`
/// exists, and the PTY-fault directory the worker reads
/// (`ATEM_TEST_PTY_FAULTS`: `hold` pauses the PTY writer, `hold_approvals`
/// the approvals pass). Process-isolated: the markers reach only it.
struct Approving {
    /// Kept for the test's life: its temp dirs, and what it started.
    _env: Env,
    faults: PathBuf,
    go: PathBuf,
    socket: PathBuf,
    _cleanup: Cleanup,
    broker: Broker,
}

const APPROVING: &str = r#"#!/bin/sh
echo ready
while [ ! -e "$GO" ]; do sleep 0.02; done
printf '%s' "$REQ" | /bin/sh "$SCRIPT" codex 300
echo hook-done
while read l; do echo "got:$l"; done
"#;

const TOUCH_REQ: &str = r#"{"hook_event_name":"PermissionRequest","turn_id":"t","tool_name":"Bash","tool_input":{"command":"touch probe.txt"}}"#;

/// A fake agent showing Codex's own approval dialog (as Codex 0.163 draws
/// it), with no hook involved.
const DIALOG_ON_SCREEN: &str = r#"#!/bin/sh
echo ready
printf '  Would you like to run the following command?\n  $ touch made.txt\n  Press enter to confirm or esc to cancel\n'
while read l; do echo "got:$l"; done
"#;

/// Claude's: the approval hook as Claude's `--settings` registers it (the
/// worker passes `--settings <session dir>/settings.json` first).
const CLAUDE_APPROVING: &str = r#"#!/bin/sh
dir=$(dirname "$2")
echo ready
while [ ! -e "$GO" ]; do sleep 0.02; done
printf '%s' "$REQ" | ATEM_APPROVAL_DIR="$dir" /bin/sh "$dir/approval-hook.sh" claude 600
echo hook-done
while read l; do echo "got:$l"; done
"#;

/// Claude Code's own permission dialog (2.1.358), with no hook involved.
const CLAUDE_DIALOG_ON_SCREEN: &str = r#"#!/bin/sh
echo ready
printf ' Bash command\n $ touch made.txt\n Do you want to proceed?\n > 1. Yes\n   4. No\n tab to amend · esc to cancel\n'
while read l; do echo "got:$l"; done
"#;

/// Claude Code's question (`AskUserQuestion`), with no hook involved.
const CLAUDE_ASKS: &str = r#"#!/bin/sh
echo ready
printf ' Tea or coffee?\n > 1. Tea\n   2. Coffee\n   3. Chat about this\n Enter to select\n'
while read l; do echo "got:$l"; done
"#;

/// Claude Code with its input box (`fixtures/approvals/fake-agent.py`).
const CLAUDE_BOX: &str = r#"#!/bin/sh
export FAKE_DIR="$(dirname "$0")/fake"
mkdir -p "$FAKE_DIR"
: > "$FAKE_DIR/box"
: > "$FAKE_DIR/stash"
echo ready
exec /usr/bin/python3 -I "@FAKE@" "$@"
"#;

impl Approving {
    /// `CLAUDE_BOX`, ready for its first prompt.
    fn boxed(sid: &str) -> Self {
        let fake = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/approvals");
        let fake = fake.join("fake-agent.py");
        let agent = CLAUDE_BOX.replace("@FAKE@", fake.to_str().unwrap());
        let mut t = Self::start_as(sid, &agent, "claude");
        t.broker
            .until(|m, _| m["op"] == "activity" && m["state"] == "ready");
        // Its hook says so before it draws the box, whose last line this is.
        t.screen_shows("? for shortcuts");
        t
    }

    fn fake(&self, name: &str) -> PathBuf {
        self.go.with_file_name("fake").join(name)
    }

    /// What `CLAUDE_BOX` did.
    fn events(&self) -> String {
        std::fs::read_to_string(self.fake("events")).unwrap()
    }

    /// The hook's file of what `CLAUDE_BOX` asks.
    fn request_file(&self) -> Option<PathBuf> {
        let args = std::fs::read_to_string(self.fake("argv")).unwrap();
        let args: Vec<String> = serde_json::from_str(&args).unwrap();
        let settings = args.iter().position(|arg| arg == "--settings").unwrap() + 1;
        let session = Path::new(&args[settings]).parent().unwrap();
        let files = std::fs::read_dir(session.join("approvals")).unwrap();
        files
            .flatten()
            .find(|file| file.file_name().to_string_lossy().starts_with("req-"))
            .map(|file| file.path())
    }

    fn did(&self, event: &str) -> bool {
        self.events().lines().any(|line| line == event)
    }

    /// Keys typed at this machine's terminal.
    fn types(&mut self, seq: u64, keys: &[u8]) {
        self.broker.write(seq, keys, 0);
    }

    /// Waits until Send Anyway is offered, or is no more.
    fn offered(&mut self, offered: bool) {
        self.broker.until(|m, _| {
            m["op"] == "prompts_held" && m["aside"].as_bool().unwrap_or(false) == offered
        });
    }

    fn set_aside(&mut self, seq: u64, messages: usize) {
        self.broker
            .send(json!({"op": "set_aside", "seq": seq, "messages": messages}));
    }

    /// The next step of the Send Anyway `seq`, and what came before it.
    fn aside(&mut self, seq: u64) -> (Value, Vec<Value>) {
        let mut seen = self
            .broker
            .until(|m, _| m["op"] == "aside" && m["seq"] == seq);
        (seen.pop().unwrap()["step"].clone(), seen)
    }

    fn start(sid: &str) -> Self {
        Self::start_with(sid, APPROVING)
    }

    fn start_with(sid: &str, agent: &str) -> Self {
        Self::start_as(sid, agent, "codex")
    }

    fn start_as(sid: &str, agent: &str, provider: &str) -> Self {
        let env = Env::new();
        let config = env.home.join(".config").join("atem");
        std::fs::create_dir_all(&config).unwrap();
        std::fs::write(config.join("config.toml"), "[codex]\nhooks = true\n").unwrap();
        let root = env.home.parent().unwrap().to_path_buf();
        let (faults, go, codex_home) = (root.join("faults"), root.join("go"), root.join("codex"));
        std::fs::create_dir_all(&faults).unwrap();
        std::fs::create_dir_all(&codex_home).unwrap();
        std::fs::write(&env.agent, agent).unwrap();
        let mut cleanup = Cleanup::default();
        let (worker, socket) = env.start_worker_with(
            sid,
            "3c1d2e4f-5a6b-4c7d-8e9f-0a1b2c3d4e5f",
            provider,
            &[("ATEM_TEST_PTY_FAULTS", &faults)],
        );
        cleanup.children.push(worker);
        let mut broker = Broker::connect(&socket);
        let script = config.join("hooks").join("approval-hook.sh");
        let agent_env = json!([
            ["PATH", "/usr/bin:/bin"],
            ["CODEX_CLI_BIN", env.agent.to_str().unwrap()],
            ["CLAUDE_CLI_BIN", env.agent.to_str().unwrap()],
            ["CODEX_HOME", codex_home.to_str().unwrap()],
            ["GO", go.to_str().unwrap()],
            ["REQ", TOUCH_REQ],
            ["SCRIPT", script.to_str().unwrap()]
        ]);
        broker.send(json!({"op": "start", "env": agent_env}));
        let hello = broker.recv();
        assert_eq!(hello["op"], "hello", "{hello}");
        let agent_pid = hello["agent_pid"].as_u64().unwrap() as u32;
        cleanup.agent = Some((agent_pid, start_time(agent_pid).unwrap()));
        broker.until(|_, out| out.contains("ready"));
        Self {
            _env: env,
            faults,
            go,
            socket,
            _cleanup: cleanup,
            broker,
        }
    }

    /// The agent asks; the worker reports the approval open.
    fn ask(&mut self) {
        std::fs::write(&self.go, "").unwrap();
        self.broker.until(|m, _| m["op"] == "approval_request");
    }

    fn marker(&self, name: &str, on: bool) {
        let path = self.faults.join(name);
        if on {
            std::fs::write(path, "").unwrap();
        } else {
            std::fs::remove_file(path).unwrap();
        }
    }

    fn paste(&mut self, seq: u64, text: &str) {
        self.broker.send(json!({"op": "paste", "seq": seq, "text": text, "input_epoch": 0, "release_approvals": true}));
    }

    /// Waits until the agent's output shows `text` (it may have come with
    /// what was read already).
    fn screen_shows(&mut self, text: &str) {
        self.broker.shows(text);
    }

    /// A paste as the broker sends Claude's (it releases nothing).
    fn paste_claude(&mut self, seq: u64, text: &str) {
        self.broker
            .send(json!({"op": "paste", "seq": seq, "text": text, "input_epoch": 0}));
    }

    /// The paste's result: consumed with `APPROVAL_IN_DIALOG`, nothing written.
    fn assert_held(&mut self, seq: u64, text: &str) {
        self.assert_held_by(seq, text, "approval dialog is open");
    }

    /// Consumed, with `why`.
    fn assert_held_by(&mut self, seq: u64, text: &str, why: &str) {
        let result = self.broker.result(seq);
        assert_eq!(result["consumed"], true, "{result}");
        assert_eq!(result["bytes_written"], 0, "{result}");
        assert!(
            result["error"].as_str().is_some_and(|e| e.contains(why)),
            "{result}"
        );
        // Whatever comes next on the screen, the prompt's bytes never do.
        self.broker.send(json!({"op": "write", "seq": seq + 100, "bytes": STANDARD.encode(b"\r"), "input_epoch": 0}));
        self.broker.result(seq + 100);
        assert!(
            !self.broker.output.contains(text),
            "{:?}",
            self.broker.output
        );
    }
}

impl Drop for Approving {
    fn drop(&mut self) {
        // Ends the agent's process group (the hook with it).
        self.broker.send(json!({"op": "stop"}));
    }
}

#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug-only test seams (ATEM_TEST_PTY_FAULTS)"
)]
fn a_prompt_right_after_a_released_hook_ends_is_consumed_with_the_approvals_pass_held() {
    let mut t = Approving::start("ses-dddddddd4444");
    t.ask();
    // From here the worker reads no approvals file and notices no ended
    // hook: only what input handling latches counts.
    t.marker("hold_approvals", true);
    // Input to Codex gives the waiting hook "no decision" (consumed): Codex
    // shows its own dialog.
    t.broker.send(json!({"op": "write", "seq": 1, "bytes": STANDARD.encode(b"x"), "input_epoch": 0, "release_approvals": true}));
    assert_eq!(t.broker.result(1)["consumed"], true);
    t.broker.until(|_, out| out.contains("hook-done"));
    // The hook is gone, the pass still held: a chat prompt now writes nothing.
    t.paste(2, "pasted-into-dialog");
    t.assert_held(2, "pasted-into-dialog");
    t.marker("hold_approvals", false);
}

#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug-only test seams (ATEM_TEST_PTY_FAULTS)"
)]
fn a_prompt_paused_in_the_writer_when_an_approval_opens_writes_nothing() {
    let mut t = Approving::start("ses-eeeeeeee5555");
    // The PTY writer pauses at its write boundary (before every check).
    t.marker("hold", true);
    // Nothing waits yet: the prompt is admitted and queued to the writer.
    t.paste(1, "queued-before-approval");
    // Meanwhile the agent asks for an approval and the worker sees it.
    t.ask();
    t.marker("hold", false);
    t.assert_held(1, "queued-before-approval");
}

#[test]
fn a_prompt_is_held_while_codexs_dialog_is_on_the_screen() {
    // No hook said anything (one Codex never started, say): the dialog on
    // the canonical screen alone holds chat prompts; terminal input goes.
    let mut t = Approving::start_with("ses-ffffffff6666", DIALOG_ON_SCREEN);
    t.screen_shows("Press enter to confirm");
    t.paste(1, "pasted-at-the-dialog");
    t.assert_held(1, "pasted-at-the-dialog");
}

/// Codex, through the real hook script: turn `t` of session `s1` starts once
/// `go.prompt` exists and asks once `go` does, Codex draws its own dialog
/// when the hook gives way, and the dialog is gone once `go.answered`
/// exists. The test writes the rollout.
const CODEX_TURN: &str = r#"#!/bin/sh
echo ready
while [ ! -e "$GO.prompt" ]; do sleep 0.02; done
printf '{"hook_event_name":"UserPromptSubmit","session_id":"s1","transcript_path":"%s","turn_id":"t","prompt":"go"}' "$CODEX_HOME/sessions/rollout-1-s1.jsonl" | /bin/sh "$SCRIPT" event UserPromptSubmit
while [ ! -e "$GO" ]; do sleep 0.02; done
printf '%s' "$REQ" | /bin/sh "$SCRIPT" codex 300
echo "Would you like to run the following command?"
while [ ! -e "$GO.answered" ]; do sleep 0.02; done
printf '\033[2J\033[Hcommand-ran\n'
while read l; do echo "got:$l"; done
"#;

/// A question answered in Codex's own dialog holds prompts until its turn
/// is over, without anyone telling Atem.
#[test]
fn codexs_dialog_holds_no_prompt_after_its_turn() {
    let mut t = Approving::start_with("ses-gggggggg6666", CODEX_TURN);
    let sessions = t.go.parent().unwrap().join("codex").join("sessions");
    std::fs::create_dir_all(&sessions).unwrap();
    let rollout = |event: &str| {
        use std::io::Write;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
        let mut file = std::fs::File::options()
            .create(true)
            .append(true)
            .open(sessions.join("rollout-1-s1.jsonl"))
            .unwrap();
        let record = json!({"type": "event_msg", "payload": {"type": event, "turn_id": "t",
            "completed_at_ms": now.as_millis() as u64}});
        writeln!(file, "{record}").unwrap();
    };
    rollout("task_started");
    std::fs::write(t.go.with_extension("prompt"), "").unwrap();
    // The worker follows the session before it asks.
    t.broker
        .until(|m, _| m["op"] == "activity" && m["state"] == "working");
    t.ask();
    t.broker.send(json!({"op": "write", "seq": 1, "bytes": STANDARD.encode(b"x"), "input_epoch": 0, "release_approvals": true}));
    assert_eq!(t.broker.result(1)["consumed"], true);
    t.screen_shows("Would you like to run the following command?");
    t.paste(2, "pasted-at-the-dialog");
    t.assert_held(2, "pasted-at-the-dialog");
    std::fs::write(t.go.with_extension("answered"), "").unwrap();
    t.screen_shows("command-ran");
    t.paste(3, "pasted-during-the-turn");
    t.assert_held(3, "pasted-during-the-turn");
    rollout("task_complete");
    t.broker
        .until(|m, _| m["op"] == "prompts_held" && m["why"].is_null());
    t.paste(4, "pasted-after-the-turn");
    t.screen_shows("pasted-after-the-turn");
}

#[test]
fn a_dialog_and_its_prompt_hold_outlive_a_broker_restart() {
    // The approval goes to Codex's own dialog; the broker goes away and a
    // new one adopts the worker: a chat prompt is still never written.
    let mut t = Approving::start("ses-gggggggg7777");
    t.ask();
    t.broker.send(json!({"op": "write", "seq": 1, "bytes": STANDARD.encode(b"x"), "input_epoch": 0, "release_approvals": true}));
    assert_eq!(t.broker.result(1)["consumed"], true);
    t.broker.until(|_, out| out.contains("hook-done"));
    // The broker goes away.
    t.broker.stream.shutdown(std::net::Shutdown::Both).unwrap();
    let socket = t.socket.clone();
    let (broker, hello) = Broker::adopt(&socket);
    assert_eq!(hello["op"], "hello", "{hello}");
    t.broker = broker;
    t.paste(2, "pasted-after-restart");
    t.assert_held(2, "pasted-after-restart");
}

#[test]
fn a_prompt_is_held_while_a_claude_approval_is_open() {
    // Claude shows its own dialog while our hook waits (a background agent
    // may ask after the turn ended): a chat prompt's Enter would pick
    // "1. Yes". Held while the approval is open.
    let mut t = Approving::start_as("ses-hhhhhhhh2222", CLAUDE_APPROVING, "claude");
    t.ask();
    t.paste_claude(1, "pasted-into-claudes-dialog");
    t.assert_held(1, "pasted-into-claudes-dialog");
}

/// Claude, through the real hook script: its main agent asks once `go`
/// exists, nobody answers, and it finishes its turn once `go.stop` does.
const CLAUDE_TURN_ENDS: &str = r#"#!/bin/sh
dir=$(dirname "$2")
hook() { ATEM_APPROVAL_DIR="$dir" /bin/sh "$dir/approval-hook.sh" "$@"; }
echo ready
while [ ! -e "$GO" ]; do sleep 0.02; done
printf '%s' '{"hook_event_name":"PermissionRequest","session_id":"s1","tool_name":"Bash","tool_input":{"command":"touch probe.txt"}}' | hook claude 600 &
while [ ! -e "$GO.stop" ]; do sleep 0.02; done
printf '%s' '{"hook_event_name":"Stop","session_id":"s1","background_tasks":[]}' | hook event Stop sync
while read l; do echo "got:$l"; done
"#;

/// A request nobody told Atem was answered (in Claude's own dialog, or
/// Claude gave up on it) holds prompts only until the main agent finishes
/// its turn, not until its hook's time is over.
#[test]
fn a_claude_approval_holds_no_prompt_after_its_turn() {
    let mut t = Approving::start_as("ses-hhhhhhhh5555", CLAUDE_TURN_ENDS, "claude");
    t.ask();
    t.paste_claude(1, "pasted-while-it-asks");
    t.assert_held(1, "pasted-while-it-asks");
    std::fs::write(t.go.with_extension("stop"), "").unwrap();
    let seen = t.broker.until(|m, _| m["op"] == "approval_closed");
    assert_eq!(
        seen.last().unwrap()["reason"],
        "answered_terminal",
        "{seen:?}"
    );
    // The worker says that nothing holds prompts before or after that.
    let released = |m: &Value| m["op"] == "prompts_held" && m["why"].is_null();
    if !seen.iter().any(released) {
        t.broker.until(|m, _| released(m));
    }
    t.paste_claude(2, "pasted-after-the-turn");
    t.screen_shows("pasted-after-the-turn");
}

#[test]
fn a_prompt_is_held_while_claudes_dialog_is_on_the_screen() {
    let mut t = Approving::start_as("ses-jjjjjjjj3333", CLAUDE_DIALOG_ON_SCREEN, "claude");
    t.screen_shows("esc to cancel");
    t.paste_claude(1, "pasted-at-claudes-dialog");
    t.assert_held(1, "pasted-at-claudes-dialog");
}

/// The last word on a chat message that goes into a turn is the worker's: with
/// a question on the screen it is given back, nothing written.
#[test]
fn a_message_into_a_turn_is_held_while_the_agent_asks() {
    let mut t = Approving::start_as("ses-mmmmmmmm5555", CLAUDE_ASKS, "claude");
    t.screen_shows("Enter to select");
    t.broker.send(
        json!({"op": "paste", "seq": 1, "text": "pasted-at-the-question", "input_epoch": 0,
               "force_send": true}),
    );
    t.assert_held_by(1, "pasted-at-the-question", "asking a question");
}

/// A card that ends without an answer says nothing of its dialog: a message waits
/// until that is gone, also when a narrow terminal breaks its lines. A background
/// agent's comes only then: after ten minutes (`late`), or when the person at the
/// terminal asks for it (the prefix `a`, `handed over`).
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs a debug build (ATEM_TEST_PTY_FAULTS)"
)]
fn a_message_waits_for_the_dialog_that_outlives_its_card() {
    let ends = [
        "timed_out",
        "released",
        "not_delivered",
        "late",
        "handed over",
    ];
    std::thread::scope(|scope| {
        for (n, (end, narrow)) in ends
            .into_iter()
            .flat_map(|end| [(end, false), (end, true)])
            .enumerate()
        {
            scope.spawn(move || {
                let sid = format!("ses-qqqqqqqq222{}", char::from(b'a' + n as u8));
                outlives_its_card(&sid, end, narrow)
            });
        }
    });
}

fn outlives_its_card(sid: &str, end: &str, narrow: bool) {
    let mut t = Approving::boxed(sid);
    if narrow {
        std::fs::write(t.fake("narrow"), "").unwrap();
    }
    t.marker("hold_approvals", true);
    let background = ["late", "handed over"].contains(&end);
    let question = json!({"question": "Tea or coffee?", "header": "", "multiSelect": false,
        "options": [{"label": "Tea", "description": ""}, {"label": "Coffee", "description": ""}]});
    let ask = if background {
        json!({"tool_name": "Bash", "tool_input": {"command": "date"}, "agent_id": "a1"})
    } else {
        json!({"tool_name": "AskUserQuestion", "tool_input": {"questions": [question]}})
    };
    std::fs::write(t.fake("ask-1.new"), ask.to_string()).unwrap();
    std::fs::rename(t.fake("ask-1.new"), t.fake("ask-1.json")).unwrap();
    let mut request = None;
    assert!(within(5, || {
        request = t.request_file();
        request.is_some()
    }));
    let waited = match end {
        "timed_out" => 24 * 60 * 60 - 2,
        "late" => 10 * 60,
        _ => 0,
    };
    if waited > 0 {
        let asked = SystemTime::now() - Duration::from_secs(waited);
        let request = std::fs::File::options().write(true).open(request.unwrap());
        request.unwrap().set_modified(asked).unwrap();
    }
    t.marker("hold_approvals", false);
    let seen = t.broker.until(|m, _| m["op"] == "approval_request");
    let id = seen.last().unwrap()["request_id"].clone();
    match end {
        "late" => {}
        "handed over" => t.broker.send(json!({"op": "approvals_answered"})),
        "timed_out" => std::fs::write(t.fake("kill-1"), "").unwrap(),
        "released" => t
            .broker
            .send(json!({"op": "release_approval", "request_id": id})),
        // A yes is no answer to a question.
        _ => t
            .broker
            .send(json!({"op": "approval_decision", "request_id": id, "decision": "allow_once"})),
    }
    let ended = |m: &Value| m["op"] == "approval_closed" || m["op"] == "approval_applied";
    let seen = t.broker.until(|m, _| ended(m));
    let last = seen.last().unwrap();
    let how = last.get("reason").or(last.get("outcome"));
    let expected = match end {
        "late" => "timed_out",
        "handed over" => "answered_terminal",
        _ => end,
    };
    assert_eq!(how, Some(&json!(expected)), "{last}");
    let (why, dialog) = if background {
        ("approval dialog is open", "general-purpose agent")
    } else {
        ("asking a question", "Type something else")
    };
    t.paste_claude(1, "too early");
    t.assert_held_by(1, "too early", why);
    t.screen_shows(dialog);
    std::fs::write(t.fake("terminal-no-1"), "").unwrap();
    t.broker
        .until(|m, _| m["op"] == "prompts_held" && m["why"].is_null());
    t.paste_claude(2, "in time");
    let typed = || std::fs::read(t.fake("input")).unwrap();
    let has = |text: &str| String::from_utf8_lossy(&typed()).contains(text);
    assert!(within(5, || has("in time")));
    assert!(!has("too early"), "{end}, narrow: {narrow}");
    assert!(!t.events().contains("into the question in time"));
}

/// The words of a dialog in the conversation are none: with Claude's box there a
/// message goes in, also after a card that ended while its dialog was up.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs a debug build (ATEM_TEST_PTY_FAULTS)"
)]
fn the_words_of_a_dialog_in_the_conversation_hold_nothing() {
    let mut t = Approving::boxed("ses-qqqqqqqq333a");
    let says = |t: &mut Approving, words: &str| {
        std::fs::write(t.fake("said.new"), words).unwrap();
        std::fs::rename(t.fake("said.new"), t.fake("said")).unwrap();
        t.screen_shows(words.lines().next().unwrap());
    };
    says(
        &mut t,
        "● It asks\n  Do you want to proceed?\n  esc to cancel",
    );
    let has = |t: &Approving, text: &str| {
        let typed = std::fs::read(t.fake("input")).unwrap();
        String::from_utf8_lossy(&typed).contains(text)
    };
    t.paste_claude(1, "nothing asked");
    assert!(within(5, || has(&t, "nothing asked")));
    std::fs::write(t.fake("complete"), "").unwrap();
    assert!(within(5, || t.did("completed turn-1")));

    says(
        &mut t,
        "● It says\n  3. Type something else\n  esc to cancel",
    );
    let ask = json!({"tool_name": "Bash", "tool_input": {"command": "date"}});
    std::fs::write(t.fake("ask-1.new"), ask.to_string()).unwrap();
    std::fs::rename(t.fake("ask-1.new"), t.fake("ask-1.json")).unwrap();
    let seen = t.broker.until(|m, _| m["op"] == "approval_request");
    let id = seen.last().unwrap()["request_id"].clone();
    t.broker
        .send(json!({"op": "release_approval", "request_id": id}));
    t.broker.until(|m, _| m["op"] == "approval_closed");
    t.paste_claude(2, "too early");
    t.assert_held(2, "too early");
    std::fs::write(t.fake("terminal-no-1"), "").unwrap();
    t.broker
        .until(|m, _| m["op"] == "prompts_held" && m["why"].is_null());
    t.paste_claude(3, "in time");
    assert!(within(5, || has(&t, "in time")));
    assert!(!has(&t, "too early"));
}

/// Claude, through the real hook script: call A's PreToolUse, A's request,
/// then same-command B's PostToolUse note, all while the approvals pass is
/// held; it draws no dialog (the screen backstop can't help).
const CLAUDE_BIND_RACE: &str = r#"#!/bin/sh
dir=$(dirname "$2")
hook() { ATEM_APPROVAL_DIR="$dir" /bin/sh "$dir/approval-hook.sh" "$@"; }
echo ready
while [ ! -e "$GO" ]; do sleep 0.02; done
printf '%s' '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"touch x"},"tool_use_id":"a"}' | hook event PreToolUse sync
printf '%s' '{"hook_event_name":"PermissionRequest","tool_name":"Bash","tool_input":{"command":"touch x"}}' | hook claude 600 &
while ! ls "$dir"/approvals/req-*.json >/dev/null 2>&1; do sleep 0.02; done
printf '%s' '{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"touch x"},"tool_use_id":"b"}' | hook post
echo posted
while read l; do echo "got:$l"; done
"#;

/// Finding 3 at the worker (#81 6510022266): A's new request and B's
/// result read in one pass. A is bound to its own call before B's result
/// is weighed, so it stays open, and a chat prompt writes nothing.
/// Send Anyway would replace a draft that Claude Code holds already: it isn't
/// offered then, also not while a list stands on the box and covers the row
/// that says so.
#[test]
fn a_draft_set_aside_before_is_remembered_under_a_list() {
    let mut t = Approving::boxed("ses-bbbbbbbb2222");
    t.types(1, b"an older one");
    t.offered(true);
    t.types(2, b"\x13");
    t.offered(false);
    t.types(3, b"/mod");
    t.screen_shows("Switch model");
    std::thread::sleep(Duration::from_millis(1500));
    t.set_aside(4, 1);
    let (step, before) = t.aside(4);
    assert_eq!(step, json!({"over": {"draft": null}}));
    let offered = |m: &Value| m["op"] == "prompts_held" && m["aside"] == true;
    assert!(!before.iter().any(offered), "{before:?}");
    // The person brings the older one back: that can be set aside again.
    t.types(5, b"\x7f\x7f\x7f\x7f");
    t.types(6, b"\x13");
    t.offered(true);
    let stashed = |line: &&str| line.starts_with("stashed ");
    let events = t.events();
    let stashed: Vec<&str> = events.lines().filter(stashed).collect();
    assert_eq!(stashed, ["stashed an older one"]);
}

/// What the worker says until it answers this: whether it told that the input is
/// empty.
fn told_empty(t: &mut Approving) -> bool {
    t.broker.send(json!({"op": "request_screen"}));
    let said = t.broker.until(|m, _| m["op"] == "screen");
    said.iter().any(|m| m["op"] == "input_emptied")
}

fn emptied(t: &mut Approving) -> Value {
    let said = t.broker.until(|m, _| m["op"] == "input_emptied");
    said.last().unwrap().clone()
}

/// A message while a draft is set aside, as the broker gives one.
fn message_beside(t: &mut Approving, seq: u64, text: &str) {
    t.broker.send(json!({"op": "beside_a_draft", "seq": seq}));
    t.paste_claude(seq, text);
}

fn agent_signal(t: &Approving, signal: libc::c_int) {
    let (pid, started) = t._cleanup.agent.unwrap();
    assert_eq!(start_time(pid), Some(started));
    unsafe { libc::kill(pid as libc::pid_t, signal) };
}

/// A box seen empty holds nothing, whatever the keys left in it: here a draft that
/// Claude Code brought back by itself and the person deleted. An agent that
/// hangs shows the box before the last key, which says nothing.
#[test]
fn a_box_seen_empty_holds_nothing() {
    let mut t = Approving::boxed("ses-dddddddd2222");
    t.types(1, b"half a thought");
    t.types(2, b"\x13");
    t.types(3, b"do this first");
    t.types(4, b"\r");
    t.screen_shows("❯ half a thought");
    std::thread::sleep(Duration::from_millis(1500));
    t.types(5, &[0x7f; 14]);
    let told = emptied(&mut t);
    assert_eq!(
        (&told["input_count"], &told["all"]),
        (&json!(5), &json!(true))
    );
    agent_signal(&t, libc::SIGSTOP);
    t.types(6, b"and then");
    std::thread::sleep(Duration::from_millis(5500));
    assert!(!told_empty(&mut t));
    agent_signal(&t, libc::SIGCONT);
    t.screen_shows("❯ and then");
}

/// A draft set aside leaves an empty box, which takes a message. Claude Code
/// brings the draft back after its Enter, so the input counts as unsent until
/// the box was drawn since: with the draft, or empty.
#[test]
fn a_draft_set_aside_leaves_an_empty_box_to_a_message() {
    let mut t = Approving::boxed("ses-dddddddd3333");
    let aside = |m: &Value| m["op"] == "prompts_held" && m["draft_aside"] == true;
    t.types(1, b"!ls");
    t.types(2, b"\x13");
    let said = t.broker.until(|m, _| m["op"] == "input_emptied");
    assert!(said.iter().any(aside), "told before: {said:?}");
    assert_eq!(said.last().unwrap()["input_count"], 2);
    // It stays aside: the next one may go.
    message_beside(&mut t, 3, "First");
    let said = t.broker.until(|m, _| m["op"] == "input_emptied");
    let at = said.iter().position(|m| m["op"] == "write_result");
    assert_eq!(said[at.unwrap()]["ok"], true, "{said:?}");
    assert_eq!(said.last().unwrap()["input_count"], 3);
    // One that isn't written leaves nothing either.
    message_beside(&mut t, 4, "\u{1b}");
    assert_eq!(emptied(&mut t)["input_count"], 4);
    // An agent that hangs shows the empty box still, for as long as it takes.
    t.types(5, b"\x13");
    t.types(6, b"\x7f\x7f\x7f");
    t.types(7, b"half a thought");
    t.types(8, b"\x13");
    assert_eq!(emptied(&mut t)["input_count"], 8);
    agent_signal(&t, libc::SIGSTOP);
    message_beside(&mut t, 9, "Second");
    assert_eq!(t.broker.result(9)["ok"], true);
    std::thread::sleep(Duration::from_millis(5500));
    assert!(!told_empty(&mut t));
    agent_signal(&t, libc::SIGCONT);
    // The draft is back: typed text, which can be set aside.
    t.offered(true);
    assert!(!told_empty(&mut t));
}

/// Claude Code may take 2 s to bring a draft back after an Enter, whoever sends
/// it: the box is empty until then, and nothing is written into it.
#[test]
fn a_draft_that_comes_back_late_isnt_missed() {
    let mut t = Approving::boxed("ses-dddddddd4444");
    std::fs::write(t.fake("stash"), "late").unwrap();
    let comes_back = |t: &mut Approving| {
        let there = |m: &Value| m["op"] == "prompts_held" && m["aside"] == true;
        let said = t.broker.until(|m, _| there(m));
        let empty = said.iter().any(|m| m["op"] == "input_emptied");
        assert!(!empty, "{said:?}");
    };
    t.types(1, b"half a thought");
    t.types(2, b"\x13");
    assert_eq!(emptied(&mut t)["input_count"], 2);
    message_beside(&mut t, 3, "First");
    comes_back(&mut t);
    // The person's own Enter.
    t.types(4, b"\x13");
    assert_eq!(emptied(&mut t)["input_count"], 4);
    t.types(5, b"now this");
    t.types(6, b"\r");
    comes_back(&mut t);
    // An agent that hangs meanwhile takes the message later.
    t.types(7, b"\x13");
    assert_eq!(emptied(&mut t)["input_count"], 7);
    agent_signal(&t, libc::SIGSTOP);
    message_beside(&mut t, 8, "Second");
    std::thread::sleep(Duration::from_millis(3500));
    agent_signal(&t, libc::SIGCONT);
    comes_back(&mut t);
}

/// An agent that hangs at the person's own Enter still shows the text it is to
/// send: what the box shows says nothing until it draws.
#[test]
fn an_enter_that_isnt_drawn_yet_says_nothing_of_the_draft() {
    let mut t = Approving::boxed("ses-dddddddd7777");
    std::fs::write(t.fake("stash"), "late").unwrap();
    t.types(1, b"half a thought");
    t.types(2, b"\x13");
    assert_eq!(emptied(&mut t)["input_count"], 2);
    t.types(3, b"now this");
    t.screen_shows("❯ now this");
    std::thread::sleep(Duration::from_millis(1200));
    agent_signal(&t, libc::SIGSTOP);
    t.types(4, b"\r");
    std::thread::sleep(Duration::from_millis(5500));
    agent_signal(&t, libc::SIGCONT);
    let there = |m: &Value| m["op"] == "prompts_held" && m["aside"] == true;
    let said = t.broker.until(|m, _| there(m));
    let empty = said.iter().any(|m| m["op"] == "input_emptied");
    assert!(!empty, "{said:?}");
}

/// A Send Anyway that a Stop ends right after its message: the draft comes back
/// later all the same.
#[test]
fn a_draft_comes_back_after_a_stopped_send_anyway() {
    let mut t = Approving::boxed("ses-dddddddd6666");
    std::fs::write(t.fake("stash"), "late").unwrap();
    t.types(1, b"half a thought");
    t.offered(true);
    t.set_aside(2, 1);
    assert_eq!(t.aside(2).0, "next");
    t.paste_claude(3, "From the phone");
    assert_eq!(t.broker.result(3)["ok"], true);
    t.types(4, b"\x1b");
    assert_eq!(t.aside(2).0, json!({"over": {"draft": "set_aside"}}));
    let there = |m: &Value| m["op"] == "prompts_held" && m["aside"] == true;
    let said = t.broker.until(|m, _| there(m));
    let empty = said.iter().any(|m| m["op"] == "input_emptied");
    assert!(!empty, "{said:?}");
}

/// The runtime ends before the message that it said goes in beside a draft: the
/// box is still empty, and the next runtime hears of it.
#[test]
fn a_message_lost_with_the_broker_holds_nothing() {
    let mut t = Approving::boxed("ses-dddddddd5555");
    t.types(1, b"!ls");
    t.types(2, b"\x13");
    assert_eq!(emptied(&mut t)["input_count"], 2);
    t.broker.send(json!({"op": "beside_a_draft", "seq": 3}));
    t.broker.stream.shutdown(std::net::Shutdown::Both).unwrap();
    let socket = t.socket.clone();
    t.broker = Broker::adopt(&socket).0;
    let snapshot = t.broker.until(|m, _| m["op"] == "chat_snapshot").pop();
    assert_eq!(snapshot.unwrap()["input_count"], 3);
    let told = emptied(&mut t);
    assert_eq!(
        (&told["input_count"], &told["all"]),
        (&json!(3), &json!(true))
    );
}

/// A message that waits in the worker, until it is known what a command just
/// typed does, isn't joined to what somebody types at the terminal meanwhile.
#[test]
fn a_message_behind_a_command_isnt_joined_to_what_is_typed() {
    let mut t = Approving::boxed("ses-cccccccc2222");
    // Its line stays in the box: nothing is known for 2 s.
    t.broker.send(
        json!({"op": "paste", "seq": 1, "text": "/stuck", "input_epoch": 0,
        "mid_turn": true, "request_id": "a", "command": true}),
    );
    t.screen_shows("❯ /stuck");
    t.paste_claude(2, "From the phone");
    t.types(3, b" and more");
    let result = t.broker.result(2);
    assert_eq!(result["consumed"], true, "{result}");
    t.screen_shows("❯ /stuck and more");
    t.types(4, b"\r");
    assert!(within(5, || t.did("typed /stuck and more")));
    // Nothing is left: the next one goes.
    t.paste_claude(5, "From the phone");
    assert_eq!(t.broker.result(5)["ok"], true);
}

/// Keys typed during a Send Anyway whose text doesn't come back: an Enter among
/// them would send them alone, so only their text goes into the box, a paste as
/// one.
#[test]
fn keys_typed_meanwhile_dont_go_alone() {
    let mut t = Approving::boxed("ses-bbbbbbbb3333");
    std::fs::write(t.fake("stash"), "kept").unwrap();
    t.types(1, b"delete the old files but");
    t.offered(true);
    t.set_aside(2, 1);
    assert_eq!(t.aside(2).0, "next");
    t.types(3, b" not");
    t.types(4, b"\x1b[D\x1b[200~ the te");
    t.types(5, b"sts\x1b[201~");
    t.types(6, b"\r");
    t.types(7, b"\x15");
    t.paste_claude(8, "From the phone");
    assert_eq!(t.aside(2).0, json!({"over": {"draft": "set_aside"}}));
    for seq in 3..=7 {
        assert_eq!(t.broker.result(seq)["ok"], true);
    }
    t.screen_shows("❯  not the tests");
    // What is typed now goes in after it, at once.
    t.types(9, b" please");
    t.screen_shows("❯  not the tests please");
    assert!(!t.events().contains("typed"), "{}", t.events());
    let input = std::fs::read(t.fake("input")).unwrap();
    let input = String::from_utf8_lossy(&input);
    assert!(input.contains(" not\x1b[200~ the tests\x1b[201~ please"));
    t.types(10, b"\r");
    assert!(within(5, || t.did("typed  not the tests please")));
}

/// Control of the session changes during a Send Anyway: that drops the keys of
/// the controller before, not those typed at this machine's terminal.
#[test]
fn keys_typed_meanwhile_outlive_a_change_of_control() {
    let mut t = Approving::boxed("ses-bbbbbbbb6666");
    t.types(1, b"fix the login");
    t.offered(true);
    t.set_aside(2, 1);
    assert_eq!(t.aside(2).0, "next");
    t.types(3, b" page");
    t.broker.send(
        json!({"op": "write", "seq": 4, "bytes": STANDARD.encode(b" nothing"),
        "input_epoch": 0, "not_after": u64::MAX >> 1}),
    );
    t.broker.send(json!({"op": "set_input_epoch", "epoch": 3}));
    t.broker
        .send(json!({"op": "paste", "seq": 5, "text": "First", "input_epoch": 3}));
    assert_eq!(t.aside(2).0, json!({"over": {"draft": "back"}}));
    let mut dropped = [None, None];
    t.broker.until(|m, _| {
        if let (true, Some(seq @ 3..=4)) = (m["op"] == "write_result", m["seq"].as_u64()) {
            dropped[seq as usize - 3] = Some(m["dropped"] == true);
        }
        dropped.iter().all(Option::is_some)
    });
    assert_eq!(dropped, [Some(false), Some(true)]);
    t.screen_shows("❯ fix the login page");
}

/// The app's Stop during a Send Anyway reaches the agent at once: no other
/// message goes, and of the keys typed meanwhile the text is kept.
#[test]
fn a_stop_ends_a_send_anyway() {
    let mut t = Approving::boxed("ses-bbbbbbbb7735");
    t.types(1, b"fix the login");
    t.offered(true);
    t.set_aside(2, 1);
    assert_eq!(t.aside(2).0, "next");
    t.types(3, b"now");
    t.types(4, b"\r");
    t.types(5, b"\x1b");
    // It was on its way: it isn't joined to what the box holds now.
    t.paste_claude(6, "From the phone");
    assert_eq!(t.aside(2).0, json!({"over": {"draft": "set_aside"}}));
    let mut of = [Value::Null, Value::Null];
    t.broker.until(|m, _| {
        if let (true, Some(seq @ 5..=6)) = (m["op"] == "write_result", m["seq"].as_u64()) {
            of[seq as usize - 5] = m.clone();
        }
        !of.contains(&Value::Null)
    });
    assert_eq!(
        (&of[0]["ok"], &of[1]["consumed"]),
        (&json!(true), &json!(true))
    );
    t.screen_shows("❯ now");
    let events = t.events();
    assert!(events.contains("\nrewind\n"), "the Esc: {events}");
    assert!(!events.contains("typed"), "{events}");
    // The next one goes as always.
    let input = std::fs::read(t.fake("input")).unwrap();
    assert!(!String::from_utf8_lossy(&input).contains("From the phone"));
    t.paste_claude(7, "Again");
    assert_eq!(t.broker.result(7)["ok"], true);
}

/// The runtime ends during a Send Anyway: what was typed at this machine's
/// terminal goes to the agent all the same, and the next runtime knows of it.
#[test]
fn keys_typed_meanwhile_outlive_the_broker() {
    let mut t = Approving::boxed("ses-bbbbbbbb5555");
    t.types(1, b"fix the login");
    t.offered(true);
    t.set_aside(2, 2);
    assert_eq!(t.aside(2).0, "next");
    t.types(3, b" page");
    t.types(4, b"\r");
    t.types(5, b"and the");
    // A remote controller's go with the runtime.
    t.broker.send(
        json!({"op": "write", "seq": 6, "bytes": STANDARD.encode(b" nothing"),
        "input_epoch": 0, "not_after": u64::MAX >> 1}),
    );
    t.broker.stream.shutdown(std::net::Shutdown::Both).unwrap();
    let socket = t.socket.clone();
    t.broker = Broker::adopt(&socket).0;
    let snapshot = t.broker.until(|m, _| m["op"] == "chat_snapshot").pop();
    assert_eq!(snapshot.unwrap()["input_count"], 4);
    assert!(within(10, || t.did("typed fix the login page")));
    t.screen_shows("❯ and the");
    t.types(1, b" rest");
    t.screen_shows("❯ and the rest");
}

/// A question that comes up during a Send Anyway doesn't get the keys typed
/// before: their text goes into the box after it.
#[test]
fn keys_typed_meanwhile_answer_no_question() {
    let mut t = Approving::boxed("ses-bbbbbbbb4444");
    t.types(1, b"fix the login");
    t.offered(true);
    t.set_aside(2, 2);
    assert_eq!(t.aside(2).0, "next");
    t.types(3, b" page");
    t.types(4, b"\r");
    t.paste_claude(5, "First");
    assert_eq!(t.aside(2).0, "next");
    std::fs::write(t.fake("question-1"), "").unwrap();
    let (over, _) = t.aside(2);
    assert_eq!(over, json!({"over": {"draft": "set_aside"}}));
    assert_eq!(t.broker.result(4)["ok"], true);
    // These do answer it.
    t.types(6, b"1");
    assert!(within(5, || t.did("into the question 1")));
    std::thread::sleep(Duration::from_millis(500));
    std::fs::write(t.fake("answer-1"), "").unwrap();
    t.screen_shows("❯  page");
    let events = t.events();
    assert_eq!(events.matches("into the question").count(), 1, "{events}");
    assert!(!events.contains("typed"), "{events}");
}

#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug-only test seams (ATEM_TEST_PTY_FAULTS)"
)]
fn a_new_claude_request_and_another_calls_result_in_one_pass_keep_the_hold() {
    let mut t = Approving::start_as("ses-kkkkkkkk4444", CLAUDE_BIND_RACE, "claude");
    t.marker("hold_approvals", true);
    std::fs::write(&t.go, "").unwrap();
    t.screen_shows("posted");
    t.marker("hold_approvals", false);
    let seen = t.broker.until(|m, _| m["op"] == "approval_request");
    assert!(
        !seen.iter().any(|m| m["op"] == "approval_closed"),
        "B's result closed A: {seen:?}"
    );
    t.paste_claude(1, "pasted-into-claudes-dialog");
    t.assert_held(1, "pasted-into-claudes-dialog");
}

// ── `!` commands of the chat (designs/agent-chat-host.md) ──

/// Codex with its composer (`fixtures/chat/fake-codex.py`).
const CODEX_BOX: &str = r#"#!/bin/sh
export FAKE_DIR="$(dirname "$0")/fake"
mkdir -p "$FAKE_DIR"
: > "$FAKE_DIR/box"
echo ready
exec /usr/bin/python3 -I "@FAKE@" "$@"
"#;

const NOT_TAKEN: &str = "the agent didn't take the command";
const UNSENT: &str = "the terminal has unsent input; finish or clear it there";
/// What a command says that was typed.
const SENT: &str = "";

impl Approving {
    /// `CODEX_BOX`, its first turn over: it tells nothing of itself before.
    fn boxed_codex(sid: &str) -> Self {
        let fake = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/chat/fake-codex.py");
        let mut t = Self::start_with(sid, &CODEX_BOX.replace("@FAKE@", fake.to_str().unwrap()));
        t.screen_shows("Ask Codex");
        t.paste_claude(1, "hello");
        assert!(within(10, || t.did("prompt turn-1 hello")));
        // It may be ready for a moment before its first turn, too.
        t.broker
            .until(|m, _| m["op"] == "activity" && m["state"] == "working");
        t.tell("complete", "");
        t.broker
            .until(|m, _| m["op"] == "activity" && m["state"] == "ready");
        t
    }

    /// Writes the control file `name`.
    fn tell(&self, name: &str, what: &str) {
        std::fs::write(self.fake(name), what).unwrap();
    }

    fn untell(&self, name: &str) {
        std::fs::remove_file(self.fake(name)).unwrap();
    }

    /// The running turn of Codex asks `questions`: the card's request.
    fn asks(&mut self, name: &str, questions: Value) -> Value {
        self.tell("asks", &json!({"questions": questions}).to_string());
        std::fs::rename(self.fake("asks"), self.fake(name)).unwrap();
        self.card()
    }

    /// The next card's request.
    fn card(&mut self) -> Value {
        let seen = self.broker.until(|m, _| m["op"] == "approval_request");
        seen.last().unwrap()["request_id"].clone()
    }

    /// A `!` command of the chat.
    fn bang(&mut self, seq: u64, text: &str) {
        self.broker.send(
            json!({"op": "paste", "seq": seq, "text": text, "input_epoch": 0,
            "request_id": format!("r{seq}"), "command": true}),
        );
    }

    /// What became of the paste `seq`: `SENT`, or why not.
    fn said(&mut self, seq: u64) -> String {
        let result = self.broker.result(seq);
        let why = result["error"].as_str().unwrap_or_default().to_owned();
        assert_eq!(result["ok"], why.is_empty(), "{result}");
        why
    }

    /// Waits until what it did, after the first `from` lines and without its raw
    /// input, is `wanted`.
    fn did_only(&self, from: usize, wanted: &[&str]) {
        let did = || -> Vec<String> {
            let of = |l: &&str| !l.starts_with("input ") && !["winch", "started"].contains(l);
            let events = self.events();
            let lines = events.lines().filter(of).skip(from);
            lines.map(str::to_owned).collect()
        };
        within(10, || did() == wanted);
        assert_eq!(did(), wanted);
    }

    /// Waits until the terminal delivered `keys` last.
    fn got(&self, keys: &[u8]) {
        let there = || std::fs::read(self.fake("input")).is_ok_and(|read| read.ends_with(keys));
        assert!(within(10, there));
    }

    /// Waits until the chat says that the command's turn ended.
    fn command_over(&mut self) -> Value {
        let ended = |m: &Value| {
            let log = m["log"].as_array().into_iter().flatten();
            let mut ended = log.filter(|item| item["kind"] == "turn_ended");
            ended.next().map(|item| item["data"]["outcome"].clone())
        };
        let seen = self.broker.until(|m, _| ended(m).is_some());
        ended(seen.last().unwrap()).unwrap()
    }
}

/// `!` and then so much that the programs fold it.
fn long_command(first: &str) -> String {
    format!("!{first}; : {}", "word ".repeat(400).trim_end())
}

/// Folded or not, what is signed as a command runs as one, whole.
#[test]
fn a_long_command_runs_as_a_command() {
    let text = long_command("exec sleep 600");
    let shell = format!("shell {text}");
    let mut t = Approving::boxed("ses-aaaaaaaa7222");
    t.bang(1, &text);
    assert_eq!(t.said(1), SENT);
    t.did_only(0, &[&shell]);
    // Stopped, it stands folded in the box, and is taken out.
    t.broker.send(
        json!({"op": "write", "seq": 2, "bytes": STANDARD.encode(b"\x1b"),
        "input_epoch": 0, "interrupt": true}),
    );
    assert_eq!(t.command_over(), "interrupted");
    t.did_only(0, &[&shell, &format!("stopped {text}"), "emptied"]);

    let mut t = Approving::boxed_codex("ses-aaaaaaaa7333");
    t.bang(2, &text);
    assert_eq!(t.said(2), SENT);
    t.did_only(2, &[&format!("shell turn-2 {text}")]);
}

/// A second `!` is the command's own, also when the program would take a pasted
/// one for the sign that turns its shell mode on.
#[test]
fn a_command_that_starts_with_its_own_sign_keeps_it() {
    let mut t = Approving::boxed("ses-aaaaaaaa7444");
    t.bang(1, "!! echo x");
    assert_eq!(t.said(1), SENT);
    t.did_only(0, &["shell ! ! echo x", "ran ! ! echo x"]);
}

/// From the `!` on, a key typed at the terminal ends it: nothing of the command
/// goes in then, and the box is somebody's until it is seen empty for a while. The
/// mouse and the window's focus are no keys.
#[test]
fn a_key_at_the_terminal_ends_the_typing() {
    for (sid, key, did, left) in [
        ("ses-bbbbbbbb7222", &b"\x1b"[..], &["emptied"][..], false),
        ("ses-bbbbbbbb7333", b"\x7f", &["emptied"], false),
        ("ses-bbbbbbbb7444", b"x", &[], true),
        (
            "ses-bbbbbbbb7555",
            b"\x1b[I\x1b[<35;4;5M\x1b[O",
            &["shell !touch it", "ran !touch it"],
            false,
        ),
    ] {
        let mut t = Approving::boxed(sid);
        t.tell("hold-sign", "");
        t.bang(1, "!touch it");
        t.got(b"!");
        t.types(2, key);
        assert_eq!(t.said(2), SENT);
        t.untell("hold-sign");
        let goes = did.len() == 2;
        assert_eq!(t.said(1), if goes { SENT } else { NOT_TAKEN }, "{key:?}");
        t.did_only(0, did);
        // What stands there is somebody's, and no message joins it (after an Escape
        // it would wait for that).
        if !goes && key != b"\x1b" {
            t.paste_claude(3, "hello");
            assert_eq!(t.said(3), UNSENT, "{key:?}");
            t.did_only(0, did);
        }
        if !goes && !left {
            t.broker
                .until(|m, _| m["op"] == "input_emptied" && m["all"] == true);
            t.paste_claude(4, "hello");
            assert_eq!(t.said(4), SENT, "{key:?}");
        }
    }
}

/// An agent that is slow to read the `!` still shows an empty box when the worker
/// gives up, by itself or for a key: the next message is one all the same.
#[test]
fn a_sign_that_is_read_late_takes_no_message() {
    for (sid, key) in [("ses-bbbbbbbb7777", false), ("ses-bbbbbbbb7722", true)] {
        let mut t = Approving::boxed(sid);
        t.tell("hold-sign", "draws");
        t.bang(1, "!touch it");
        t.got(b"!");
        if key {
            t.types(2, b"\x1b[5~");
        }
        assert_eq!(t.said(1), NOT_TAKEN);
        t.paste_claude(3, "hello");
        assert_eq!(t.said(3), if key { UNSENT } else { SENT });
        t.untell("hold-sign");
        if !key {
            t.tell("complete", "");
            t.did_only(0, &["emptied", "completed turn-1"]);
        }
    }
}

/// A dialog takes the box's place right after the `!`, for as long as it likes:
/// the `!` is taken out once the box is there again.
#[test]
fn a_dialog_over_the_sign_leaves_nothing_behind() {
    let mut t = Approving::boxed("ses-bbbbbbbb7733");
    t.tell("undrawn", "");
    t.bang(1, "!touch it");
    t.got(b"!");
    let ask = json!({"tool_name": "Bash", "tool_input": {"command": "ls"}});
    t.tell("ask-1.new", &ask.to_string());
    std::fs::rename(t.fake("ask-1.new"), t.fake("ask-1.json")).unwrap();
    assert!(within(10, || t.did("asked 1")));
    t.untell("undrawn");
    t.tell("said", "drawn again");
    t.screen_shows("drawn again");
    std::thread::sleep(Duration::from_millis(3500));
    t.did_only(0, &["asked 1"]);
    t.tell("terminal-yes-1", "");
    assert_eq!(t.said(1), NOT_TAKEN);
    assert!(within(10, || t.did("emptied")), "{}", t.events());
}

/// The runtime ends between the `!` and the rest: that is never typed.
#[test]
fn a_command_ends_with_its_broker() {
    let mut t = Approving::boxed("ses-bbbbbbbb7666");
    t.tell("hold-sign", "");
    t.bang(1, "!touch it");
    t.got(b"!");
    t.broker.stream.shutdown(std::net::Shutdown::Both).unwrap();
    let socket = t.socket.clone();
    t.broker = Broker::adopt(&socket).0;
    t.untell("hold-sign");
    t.did_only(0, &["emptied"]);
    t.bang(1, "!touch that");
    assert_eq!(t.said(1), SENT);
}

/// What still stands in the box didn't run, whatever it looks like, and is taken
/// out, also from the empty line under it. No message joins it.
#[test]
fn a_command_that_stands_in_the_box_never_ran() {
    for (sid, how, text, left) in [
        ("ses-cccccccc7222", "", "!!echo x", "left ! !echo x"),
        ("ses-cccccccc7223", "", "!echo a\tb", "left !echo a\tb"),
        ("ses-cccccccc7333", "row", "!echo x", "left !echo x"),
    ] {
        let mut t = Approving::boxed(sid);
        t.tell("untaken", how);
        t.bang(1, text);
        t.paste_claude(2, "; touch pwned");
        assert_eq!(t.said(1), NOT_TAKEN, "{text}");
        assert_eq!(t.said(2), SENT);
        t.did_only(0, &[left, "emptied"]);
        t.tell("complete", "");
        t.did_only(0, &[left, "emptied", "completed turn-1"]);
    }
}

/// Somebody types right behind the command's Enter: what the agent shows then is
/// that text, and that it runs the command.
#[test]
fn a_command_that_runs_behind_a_text_is_told_as_sent() {
    let mut t = Approving::boxed("ses-cccccccc7777");
    t.tell("stash", "");
    t.tell("hold-prompt", "");
    t.bang(1, "!sleep 600");
    t.got(b"sleep 600\x1b[201~\r");
    t.tell("undrawn", "");
    t.types(2, b"abc");
    t.untell("hold-prompt");
    t.got(b"abc");
    t.untell("undrawn");
    assert_eq!(t.said(1), SENT);
    t.did_only(0, &["shell !sleep 600"]);
}

/// The app's Stop before the worker saw that the command runs: its text is taken
/// out as after any Stop.
#[test]
fn a_stop_right_behind_a_command_leaves_nothing() {
    let mut t = Approving::boxed("ses-cccccccc7722");
    t.tell("hold-prompt", "");
    t.tell("hold-stop", "");
    t.bang(1, "!sleep 600");
    t.got(b"sleep 600\x1b[201~\r");
    t.broker.send(
        json!({"op": "write", "seq": 2, "bytes": STANDARD.encode(b"\x1b"),
        "input_epoch": 0, "interrupt": true}),
    );
    assert_eq!(t.said(2), SENT);
    t.untell("hold-prompt");
    assert_eq!(t.said(1), SENT);
    t.untell("hold-stop");
    assert_eq!(t.command_over(), "interrupted");
    let did = ["shell !sleep 600", "stopped !sleep 600", "emptied"];
    t.did_only(0, &did);
    t.paste_claude(3, "hello");
    assert_eq!(t.said(3), SENT);
}

/// The agent ended while nothing told yet whether it took the command: that
/// stays open, and the runtime makes `outcome_unknown` of it.
#[test]
fn a_command_whose_agent_ended_is_not_told_as_sent() {
    let mut t = Approving::boxed("ses-cccccccc7666");
    t.tell("hold-prompt", "");
    t.bang(1, "!touch it");
    t.got(b"touch it\x1b[201~\r");
    agent_signal(&t, libc::SIGKILL);
    let seen = t.broker.until(|m, _| m["op"] == "exited");
    let told = seen.iter().find(|m| m["op"] == "write_result");
    assert_eq!(told, None);
}

/// Codex recorded nothing of a command that left its box: its turn ends.
#[test]
fn a_command_that_codex_records_nothing_of_ends() {
    let mut t = Approving::boxed_codex("ses-cccccccc7444");
    t.tell("unrecorded", "");
    t.bang(2, "!true");
    assert_eq!(t.said(2), SENT);
    assert_eq!(t.command_over(), "interrupted");
    // One that it did begin goes on for as long as it takes.
    t.untell("unrecorded");
    t.bang(3, "!sleep 8");
    assert_eq!(t.said(3), SENT);
    assert_eq!(t.command_over(), "done");
}

/// A command goes into no question of Codex's: not into the one it waits for, nor
/// into the other kind while somebody has it open at the terminal.
#[test]
fn a_command_goes_into_no_question_of_codex() {
    let asks = "the agent is asking a question in the terminal; answer it there; not written";
    let mut t = Approving::boxed_codex("ses-cccccccc7766");
    t.paste_claude(2, "go on");
    let drink = json!([{"title": "Which drink?", "options": ["Tea", "Coffee"]}]);
    t.asks("later-1.json", drink);
    t.types(3, b"\x1b[1;2D");
    t.screen_shows("main prompt");
    t.bang(4, "!touch it");
    assert_eq!(t.said(4), asks);
    t.types(5, b"\x1b[1;2C");
    assert!(within(10, || t.did(r"open '\x1b[1;2C'")));
    let events = t.events();
    assert_eq!(events.matches("open ").count(), 1, "{events}");
    t.tell("complete", "");
    t.broker
        .until(|m, _| m["op"] == "activity" && m["state"] == "ready");
    t.bang(6, "!touch it");
    assert_eq!(t.said(6), SENT);
    assert_eq!(t.command_over(), "done");

    t.paste_claude(7, "more");
    let options =
        json!([{"label": "Red", "description": "r"}, {"label": "Blue", "description": "b"}]);
    let one =
        json!({"id": "which", "header": "Which", "question": "Which one?", "options": options});
    t.asks("request-2.json", json!([one]));
    t.bang(8, "!1");
    assert_eq!(t.said(8), asks);
    std::thread::sleep(Duration::from_millis(300));
    let events = t.events();
    let keys: Vec<&str> = events.lines().filter(|l| l.starts_with("key 2")).collect();
    assert_eq!(keys, [r"key 2 '\x1b[24~'"], "{events}");
}

/// The answer to a question Codex doesn't wait for goes in as a message: never
/// behind the `!` of a command that is being typed, where it would run.
#[test]
fn an_answer_never_joins_a_command() {
    let mut t = Approving::boxed_codex("ses-cccccccc7776");
    t.paste_claude(2, "go on");
    let drink = json!([{"title": "Which drink?", "options": ["Tea", "Coffee"]}]);
    let first = t.asks("later-1.json", drink);
    let tea = |card: &Value| {
        json!({"op": "approval_decision", "request_id": card, "decision": "answer",
            "answers": [{"options": [0]}]})
    };
    t.tell("complete", "");
    t.broker
        .until(|m, _| m["op"] == "activity" && m["state"] == "ready");
    // Codex hangs: the `!` is typed, and its box looks empty still.
    t.tell("hold", "");
    t.bang(3, "!touch it");
    t.broker.send(tea(&first));
    let seen = t.broker.until(|m, _| m["op"] == "approval_applied");
    t.untell("hold");
    // It found no box to go into, and the question comes again.
    let last = seen.last().unwrap();
    assert_ne!(last["outcome"], "ok", "{last}");
    let again = t.card();
    assert_eq!(t.said(3), SENT);
    assert_eq!(t.command_over(), "done");
    t.broker.send(tea(&again));
    let answer = "prompt turn-4 <send_user_message_question_reply>";
    assert!(within(10, || t.did(answer)), "{}", t.events());
    let events = t.events();
    let ran: Vec<&str> = events.lines().filter(|l| l.starts_with("shell ")).collect();
    assert_eq!(ran, ["shell turn-3 !touch it"]);
}

/// Codex took it for a message, and its record says so: it never ran.
#[test]
fn a_command_that_codex_takes_for_a_message_is_told() {
    let mut t = Approving::boxed_codex("ses-cccccccc7555");
    t.tell("as-message", "");
    t.bang(2, "!touch ran");
    assert_eq!(t.said(2), NOT_TAKEN);
    t.did_only(2, &["prompt turn-2 !touch ran"]);
}

/// Somebody's own command at the terminal, stopped there: Claude Code puts its
/// text back into the box, in shell mode, where a message would join it and run.
#[test]
fn no_message_goes_into_a_box_in_shell_mode() {
    let mut t = Approving::boxed("ses-dddddddd7222");
    t.types(1, b"!sleep 600");
    t.types(2, b"\r");
    // Its Enter left nothing in the box, and an Escape is no typing.
    emptied(&mut t);
    assert!(within(10, || t.did("shell !sleep 600")));
    t.types(3, b"\x1b");
    let told = |m: &Value| {
        let log = m["log"].as_array().into_iter().flatten();
        log.clone().any(|item| item["kind"] == "left_in_input")
    };
    t.broker.until(|m, _| told(m));
    t.paste_claude(4, "hello");
    assert_eq!(t.said(4), UNSENT);
    // It goes on by itself once the box is empty.
    t.types(5, b"\x15");
    t.types(6, b"\x7f");
    t.broker
        .until(|m, _| m["op"] == "input_emptied" && m["all"] == true);
    t.paste_claude(7, "hello");
    assert_eq!(t.said(7), SENT);
    t.tell("complete", "");
    let typed = "typed !sleep 600";
    let shell = ["shell !sleep 600", "stopped !sleep 600", "emptied"];
    t.did_only(0, &[&[typed], &shell[..], &["completed turn-2"]].concat());
}

/// Right after that Escape the box is still as it was before: nothing goes in, no
/// message and no command of the chat, and the text stays the person's.
#[test]
fn what_comes_right_after_an_escape_waits_for_the_box() {
    for (sid, message) in [("ses-dddddddd7223", true), ("ses-dddddddd7224", false)] {
        let mut t = Approving::boxed(sid);
        t.types(1, b"!sleep 600");
        t.types(2, b"\r");
        emptied(&mut t);
        assert!(within(10, || t.did("shell !sleep 600")));
        t.tell("hold-stop", "");
        t.types(3, b"\x1b");
        assert_eq!(t.said(3), SENT);
        match message {
            true => t.paste_claude(4, "; touch it"),
            false => t.bang(4, "!touch it"),
        }
        t.untell("hold-stop");
        assert_eq!(t.said(4), UNSENT, "{message}");
        let shell = ["shell !sleep 600", "stopped !sleep 600"];
        t.did_only(0, &[&["typed !sleep 600"], &shell[..]].concat());
    }
}

/// What waited in Claude Code's queue comes back into the box with a stopped
/// command: it is somebody's text, and stays.
#[test]
fn a_stop_leaves_the_messages_that_waited() {
    let mut t = Approving::boxed("ses-dddddddd7333");
    t.bang(1, "!sleep 600");
    assert_eq!(t.said(1), SENT);
    t.broker.send(
        json!({"op": "paste", "seq": 2, "text": "and this", "input_epoch": 0,
        "mid_turn": true, "request_id": "r2"}),
    );
    assert_eq!(t.said(2), SENT);
    assert!(within(10, || t.did("queued and this")));
    t.broker.send(
        json!({"op": "write", "seq": 3, "bytes": STANDARD.encode(b"\x1b"),
        "input_epoch": 0, "interrupt": true}),
    );
    assert_eq!(t.command_over(), "interrupted");
    t.paste_claude(4, "hello");
    assert_eq!(t.said(4), UNSENT);
    let queued = "queued and this";
    t.did_only(0, &["shell !sleep 600", queued, "stopped !sleep 600"]);
}

/// Claude Code reads a `\` before the Enter as a line that goes on. Codex runs it.
#[test]
fn claude_takes_no_command_that_ends_in_a_backslash() {
    let mut t = Approving::boxed("ses-dddddddd7444");
    let had = std::fs::read(t.fake("input")).unwrap();
    for (seq, text) in [(1, "!echo end\\"), (2, "!echo end\\\\")] {
        t.bang(seq, text);
        let why = "Claude Code reads a \\ at the end as a new line";
        assert_eq!(t.said(seq), why, "{text}");
    }
    assert_eq!(
        std::fs::read(t.fake("input")).unwrap(),
        had,
        "nothing typed"
    );
    let mut t = Approving::boxed_codex("ses-dddddddd7555");
    t.bang(2, "!echo end\\");
    assert_eq!(t.said(2), SENT);
    t.did_only(2, &["shell turn-2 !echo end\\", "ran turn-2"]);
}

/// Every other text goes in, with a blank after it: a message, one for the
/// running turn, a command. Codex gets it as it is.
#[test]
fn a_backslash_before_the_enter_is_no_new_line() {
    let typed = |t: &Approving, text: &str| {
        let paste = format!("\x1b[200~{text}\x1b[201~\r");
        t.got(paste.as_bytes());
    };
    let mut t = Approving::boxed("ses-dddddddd7666");
    t.tell("queue", "text");
    t.paste_claude(1, "look in C:\\");
    assert_eq!(t.said(1), SENT);
    typed(&t, "look in C:\\ ");
    t.broker.send(
        json!({"op": "paste", "seq": 2, "text": "and D:\\", "input_epoch": 0,
        "mid_turn": true, "request_id": "r2"}),
    );
    assert_eq!(t.said(2), SENT);
    typed(&t, "and D:\\ ");
    t.tell("complete", "");
    let events = ["queued and D:\\ ", "completed turn-1"];
    let taken = "dequeued turn-2 and D:\\ ";
    t.did_only(0, &[&events[..], &[taken]].concat());
    t.broker.send(
        json!({"op": "paste", "seq": 3, "text": "/context \\", "input_epoch": 0,
        "command": true, "request_id": "r3"}),
    );
    typed(&t, "/context \\ ");

    let mut t = Approving::boxed_codex("ses-dddddddd7777");
    t.paste_claude(2, "look in C:\\");
    assert_eq!(t.said(2), SENT);
    t.did_only(2, &["prompt turn-2 look in C:\\"]);
}
