//! Two real Atem hosts talking as host senders (the delegated host-work
//! design Part II; host-work-v1 §11.5), end to end, behind the debug-only
//! hook (`host.delegated,host.senders`): host A and host B, each a real
//! runtime on its own temp profile whose pinned device list gives each an
//! encryption key and a shared project (`pair`, every op), each with a fake
//! agent on its route and its relay link (Astation in the room: a paired
//! host connects only through the relay since the owner's decision of
//! 2026-12-20) to a fake Station of its own; the two fake Stations are one
//! Station (the same account; each reached at its own fake's address),
//! what one host puts for the other moved between them ([`Courier`]). Both
//! Stations are online ([`Pump`]) and require each host's relay route
//! proof at connect: a host announces
//! `host.senders` after it (`host_features`, #120 7428460136), and only
//! then do its Station's `heads` carry its mailbox. The hosts' clocks
//! are the real ones, moved only where a test says (its 35 s retries).
#![cfg(target_os = "linux")]
mod support;

use atem_client::membership::{ProjectOp, host_sender_revoke, project_set};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use support::astation::{ASTATION, Event, FakeAstation, write_verified_pairing};
use support::delegated::{HostRig, WAIT, private};
use support::host_clock::HostClock;
use support::r9::write_pin;
use support::r9log::{MAC, TestLog, secret};
use support::sender::SenderHost;
use support::station::{Courier, FakeStation, Pump};
use support::{Sandbox, within};

const ACCOUNT: &str = "acct-host-senders";
const A: &str = "host-a";
const B: &str = "host-b";
/// The project both hosts share, granting every op (a launch included).
const PROJECT: &str = "pair";
/// A call's deadline on a host's monotonic clock (§11.5 rule 8), and a
/// little more.
const RETRY_MS: u64 = 36_000;

/// How the test enables host messaging.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Hook {
    On,
    Off,
    Config,
}

/// One of the two hosts: its profile, its runtime, its fake Astation and
/// fake Station, and its clock.
struct Host {
    id: &'static str,
    sandbox: Sandbox,
    astation: FakeAstation,
    station: Arc<Mutex<FakeStation>>,
    pump: Option<Pump>,
    clock: HostClock,
    runtime: Option<Child>,
    link: u64,
    hook: Hook,
}

impl HostRig for Host {
    fn config_dir(&self) -> PathBuf {
        self.sandbox.config()
    }

    fn fake_dir(&self) -> PathBuf {
        self.sandbox.dir.path().join("fake")
    }
}

/// The agent a launch on message started on a host (its own fake
/// directory, `launched`).
struct Launched<'a>(&'a Host);

impl HostRig for Launched<'_> {
    fn config_dir(&self) -> PathBuf {
        self.0.sandbox.config()
    }

    fn fake_dir(&self) -> PathBuf {
        self.0.sandbox.dir.path().join("launched-fake")
    }
}

impl Host {
    /// Host `id` (its `host_key` from `seed`, its encryption key from
    /// `enc`) on `log`'s account: its pairing verified, the list pinned,
    /// its encryption key made (the one `log` signs), agent hosting on with
    /// a route `backend` for the owner, `project:pair` and `local` that
    /// takes results, a route `launcher` that launches on message for
    /// `project:pair`, and `[collab]`'s `send = true` and `collab`.
    fn new(
        id: &'static str,
        seed: &str,
        enc: &str,
        log: &TestLog,
        hook: Hook,
        collab: &str,
    ) -> Host {
        let sandbox = Sandbox::new();
        let config = sandbox.config();
        write_verified_pairing(&config, ACCOUNT, id, 1);
        write_pin(&config, log, id, 1, &secret(seed));
        SenderHost::write_enc_key(&config, 1, &secret(enc));
        let fake = sandbox.dir.path().join("fake");
        let launched_fake = sandbox.dir.path().join("launched-fake");
        // Beside `home`, under the same workspace root: route `launcher`
        // launches there (its one `paths` entry), route `backend` reaches
        // `home` only.
        let launched_cwd = sandbox.dir.path().join("launched");
        for dir in [&fake, &launched_fake, &launched_cwd] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let bin = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/approvals/fake-agent.py");
        let env_file = sandbox.dir.path().join("provider.json");
        private(
            &env_file,
            &json!({"CLAUDE_CLI_BIN": bin, "FAKE_DIR": fake}).to_string(),
        );
        let launched_env = sandbox.dir.path().join("launched.json");
        private(
            &launched_env,
            &json!({"CLAUDE_CLI_BIN": bin, "FAKE_DIR": launched_fake}).to_string(),
        );
        let mac = format!("member:{MAC}");
        let (pair, launcher) = match hook {
            Hook::On | Hook::Config => (
                format!(r#", "project:{PROJECT}""#),
                format!(
                    r#"
[[routes]]
id = "launcher"
revision = 1
profile_id = "launched"
principals = ["project:{PROJECT}"]
paths = ["launched"]
launch = "on_message"
"#
                ),
            ),
            Hook::Off => (String::new(), String::new()),
        };
        let toml = format!(
            r#"
version = 2
enabled = true
{workspaces}
[collab]
send = true
{collab}
[[profiles]]
id = "backend"
revision = 1
label = "Backend"
provider = "claude"
principals = [{mac:?}]
env_names = ["CLAUDE_CLI_BIN", "FAKE_DIR"]
env_file = {env:?}
[[profiles]]
id = "launched"
revision = 1
label = "Launched"
provider = "claude"
principals = [{mac:?}]
env_names = ["CLAUDE_CLI_BIN", "FAKE_DIR"]
env_file = {launched_env:?}
[[routes]]
id = "backend"
revision = 1
profile_id = "backend"
principals = [{mac:?}{pair}, "local"]
paths = ["home"]
results = true
{launcher}
{host_senders}"#,
            workspaces = support::workspaces_toml(&sandbox.home),
            env = env_file.to_str().unwrap(),
            launched_env = launched_env.to_str().unwrap(),
            host_senders = if hook == Hook::Config {
                "[host_senders]\nenabled = true"
            } else {
                ""
            },
        );
        private(&config.join("runtime.toml"), &toml);
        std::fs::create_dir_all(sandbox.dir.path().join("faults")).unwrap();
        let astation = FakeAstation::start_with_relay();
        let station = FakeStation::new(&astation, &astation.relay_base(), log, id, 1);
        let clock = HostClock::start(sandbox.dir.path(), "host-clock");
        let mut host = Host {
            id,
            sandbox,
            astation,
            station: Arc::new(Mutex::new(station)),
            pump: None,
            clock,
            runtime: None,
            link: 0,
            hook,
        };
        host.runtime = Some(host.spawn());
        host.link = host.next_link(0);
        // The Station's challenge at each relay link's connect, for this
        // host's relay room and `atem_id`.
        let atem_id = support::station::atem_id(&host.sandbox.config());
        host.station().require_relay_proof(ASTATION, &atem_id);
        host.pump = Some(Pump::every(host.station.clone(), Duration::from_millis(10)));
        host.prove();
        host
    }

    /// With the hook on: the host proved itself on its link and announced
    /// `host.senders` there (its Station serves it, [`Pump`]). With it off
    /// it announces nothing (nothing to wait for).
    fn prove(&self) {
        if self.hook != Hook::Off {
            support::station::serve_until_verified(
                &self.station,
                self.link,
                &[support::station::HOST_SENDERS],
            );
        }
    }

    /// `atem runtime` with the hook as the host has it, its output in
    /// `runtime.log`.
    fn spawn(&self) -> Child {
        let output = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.sandbox.dir.path().join("runtime.log"))
            .unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_atem"));
        command.env_clear();
        // A release build compiles the hook out: it runs with it set, and
        // nothing may change.
        if self.hook == Hook::On || self.hook == Hook::Off && !cfg!(debug_assertions) {
            command.env("ATEM_TEST_HOST_FEATURES", "host.delegated,host.senders");
        }
        let _ = std::fs::remove_file(self.sandbox.config().join("runtime.socket"));
        command
            .arg("runtime")
            .env("ATEM_TEST_PTY_FAULTS", self.faults())
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.sandbox.home)
            .env("ATEM_SERVICE", "off")
            .env("XDG_RUNTIME_DIR", &self.sandbox.run)
            .env("ASTATION_WS", &self.astation.url)
            .env("ASTATION_RELAY_URL", self.astation.relay_base())
            .env(
                "ATEM_TEST_STATE_DUMP",
                self.sandbox.dir.path().join("state.json"),
            )
            .env("ATEM_TEST_HOST_CLOCK", &self.clock.path)
            .env("ATEM_TEST_NO_INIT_LIMIT", "1")
            .stdin(Stdio::null())
            .stdout(output.try_clone().unwrap())
            .stderr(output)
            .spawn()
            .unwrap()
    }

    /// The runtime's next link Astation authenticated after `after`.
    fn next_link(&self, after: u64) -> u64 {
        loop {
            match self.astation.events.recv_timeout(WAIT) {
                Ok(Event::Authenticated(link)) if link > after => break link,
                Ok(_) => {}
                Err(_) => panic!("{}: the runtime's link never authenticated", self.id),
            }
        }
    }

    fn faults(&self) -> PathBuf {
        self.sandbox.dir.path().join("faults")
    }

    fn station(&self) -> MutexGuard<'_, FakeStation> {
        self.station.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn runtime_log(&self) -> String {
        std::fs::read_to_string(self.sandbox.dir.path().join("runtime.log")).unwrap_or_default()
    }

    /// Waits up to a minute for `done`; a timeout shows the end of the
    /// host's log.
    #[track_caller]
    fn within(&self, what: &str, mut done: impl FnMut() -> bool) {
        let deadline = std::time::Instant::now() + WAIT;
        while !done() {
            if std::time::Instant::now() >= deadline {
                let log = self.runtime_log();
                let tail: Vec<_> = log.lines().rev().take(30).collect();
                panic!(
                    "{}: timed out waiting for {what}\nlog (newest first):\n{}",
                    self.id,
                    tail.join("\n")
                );
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// The owner launches the fake agent on the `backend` profile's
    /// directory over the runtime's local socket: its session id, once the
    /// agent runs.
    fn launch_agent(&self) -> String {
        use std::io::{BufRead, BufReader, Write};
        let path = std::fs::read_to_string(self.sandbox.config().join("runtime.socket")).unwrap();
        let socket = std::os::unix::net::UnixStream::connect(path.trim()).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(15)))
            .unwrap();
        let mut write = socket.try_clone().unwrap();
        let fake = self.fake_dir();
        let mut env = self.sandbox.env();
        env.push((
            "CLAUDE_CLI_BIN".into(),
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/approvals/fake-agent.py")
                .display()
                .to_string(),
        ));
        env.push(("FAKE_DIR".into(), fake.display().to_string()));
        writeln!(
            write,
            "{}",
            json!({"v":1,"op":"hello","protocol":1,"build":"test"})
        )
        .unwrap();
        let launch = json!({"v":1,"op":"launch","provider":"claude","cwd":self.sandbox.home,
            "env":env,"rows":24,"cols":80});
        writeln!(write, "{launch}").unwrap();
        let mut session = None;
        for line in BufReader::new(socket).lines() {
            let message: Value = serde_json::from_str(&line.unwrap()).unwrap();
            assert_ne!(message["op"], "error", "{message}");
            if message["op"] == "launched" {
                session = message["session"]["id"].as_str().map(str::to_owned);
                break;
            }
        }
        within("fake agent ready", || fake.join("events").exists());
        session.expect("launched")
    }

    /// `args` run by the fake agent's own child (`run-<number>.json`), as
    /// an agent runs a command: what it printed (`code`, `stdout`,
    /// `stderr`).
    fn agent(&self, number: u32, args: &[&str]) -> Value {
        let fake = self.fake_dir();
        let argv: Vec<_> = std::iter::once(env!("CARGO_BIN_EXE_atem"))
            .chain(args.iter().copied())
            .collect();
        private(
            &fake.join(format!("run-{number}.tmp")),
            &json!({ "argv": argv }).to_string(),
        );
        std::fs::rename(
            fake.join(format!("run-{number}.tmp")),
            fake.join(format!("run-{number}.json")),
        )
        .unwrap();
        let out = fake.join(format!("run-{number}.out"));
        within("the agent's command", || out.exists());
        serde_json::from_slice(&std::fs::read(out).unwrap()).unwrap()
    }

    /// `atem message status MESSAGE` from the owner's terminal, until its
    /// output contains every line of `expected` (one ending in `*`: a line
    /// starting with the rest).
    #[track_caller]
    fn message_status(&self, message: &str, expected: &[String]) -> String {
        let deadline = std::time::Instant::now() + WAIT;
        loop {
            let (out, err, _) = self.sandbox.atem(&["message", "status", message]);
            // A line ending in `*` is a prefix (a status carries the
            // detail its task had when its state last changed).
            let shown = |line: &String| match line.strip_suffix('*') {
                Some(prefix) => out.lines().any(|l| l.starts_with(prefix)),
                None => out.lines().any(|l| l == line),
            };
            if expected.iter().all(shown) {
                return out;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "{}: atem message status never showed {expected:#?}; it shows:\n{out}{err}",
                self.id
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Waits for two passes of the broker begun after now (its state
    /// dump's `pass`).
    fn two_passes(&self) {
        let pass = |host: &Host| {
            std::fs::read(host.sandbox.dir.path().join("state.json"))
                .ok()
                .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
                .and_then(|v| v["pass"].as_u64())
                .unwrap_or(0)
        };
        let now = pass(self);
        self.within("two passes", || pass(self) >= now + 2);
    }

    /// The host-work store.
    fn db(&self) -> rusqlite::Connection {
        support::delegated::host_db(self)
    }

    /// The task ids of message `message_id`'s tasks here, in order.
    fn tasks_of(&self, message_id: &str) -> Vec<Value> {
        let Ok(db) = rusqlite::Connection::open(self.config_dir().join("runtime/host-work.sqlite"))
        else {
            return Vec::new();
        };
        let Ok(mut q) = db.prepare(
            "SELECT id FROM work WHERE json_extract(record,'$.message.message_id')=?1
            ORDER BY rowid",
        ) else {
            return Vec::new();
        };
        q.query_map([message_id], |r| r.get::<_, String>(0))
            .unwrap()
            .map(|id| json!(id.unwrap()))
            .collect()
    }

    /// Message `message_id`'s one task here, once admitted.
    #[track_caller]
    fn task_of(&self, message_id: &str) -> Value {
        let mut found = Vec::new();
        self.within("the message's task", || {
            found = self.tasks_of(message_id);
            !found.is_empty()
        });
        assert_eq!(found.len(), 1, "{found:?}");
        found.remove(0)
    }

    /// How many rows `table` holds where `filter`.
    fn count(&self, table: &str, filter: &str) -> i64 {
        self.db()
            .query_row(
                &format!("SELECT count(*) FROM {table} WHERE {filter}"),
                [],
                |r| r.get(0),
            )
            .unwrap_or(0)
    }

    /// The ids of the objects this host put, in the order it put them
    /// (each try).
    fn put_ids(&self) -> Vec<String> {
        use atem_client::host_mail::mailbox::MailboxToStation;
        self.station()
            .mailbox_calls()
            .into_iter()
            .filter_map(|(_, call)| match call {
                MailboxToStation::Put(put) => Some(put.mail().unwrap().1.id),
                _ => None,
            })
            .collect()
    }

    /// The runtime killed (SIGKILL) or ended: gone.
    fn gone(&mut self) {
        if let Some(mut child) = self.runtime.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.sandbox.track();
    }

    /// A runtime again, on a new link, proved there.
    fn start_again(&mut self) {
        self.runtime = Some(self.spawn());
        self.link = self.next_link(self.link);
        self.prove();
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        drop(self.pump.take());
        self.gone();
    }
}

/// The two hosts, their shared device list, and the courier between their
/// Stations.
struct Pair {
    log: TestLog,
    a: Host,
    b: Host,
    _courier: Courier,
}

impl Pair {
    /// A and B with the hook as `hook`, each with its fake agent running;
    /// `b_collab` is B's extra `[collab]` lines.
    fn start(hook: Hook, b_collab: &str) -> Pair {
        let mut log = TestLog::genesis(ACCOUNT, &secret("host senders astation"));
        log.add_host(A, 1, &secret("host senders a"));
        log.add_host(B, 1, &secret("host senders b"));
        for (id, seed, enc) in [
            (A, "host senders a", "host senders a enc"),
            (B, "host senders b", "host senders b enc"),
        ] {
            let host = SenderHost::new(&log, id, 1, &secret(seed)).with_enc(&secret(enc));
            log.append(MAC, host.enc_key_action());
        }
        log.append(
            MAC,
            project_set(
                PROJECT,
                [A, B],
                [
                    ProjectOp::Launch,
                    ProjectOp::Message,
                    ProjectOp::Notify,
                    ProjectOp::Prompt,
                ],
                0,
            )
            .unwrap(),
        );
        let a = Host::new(A, "host senders a", "host senders a enc", &log, hook, "");
        let b = Host::new(
            B,
            "host senders b",
            "host senders b enc",
            &log,
            hook,
            b_collab,
        );
        let courier = Courier::start(a.station.clone(), b.station.clone());
        a.launch_agent();
        b.launch_agent();
        Pair {
            log,
            a,
            b,
            _courier: courier,
        }
    }

    /// A's agent sends `text` to `to` (with `--launch` when `launch`): the
    /// message id.
    #[track_caller]
    fn send(&self, number: u32, to: &str, text: &str, launch: bool) -> String {
        let mut args = vec!["message", "send", "--to", to];
        if launch {
            args.push("--launch");
        }
        args.push(text);
        let out = self.a.agent(number, &args);
        assert_eq!(out["code"], 0, "{out}");
        out["stdout"].as_str().unwrap().trim().to_owned()
    }
}

/// A's agent sends to B's agents; B admits it into a task its agent runs,
/// whose reply goes back; A's agent gets it as data (framed as B's result),
/// and A's `atem message status` shows each step. The result's last line,
/// `atem message complete <task>`, run by A's agent, completes the task on
/// B, and A's status shows the complete accepted.
#[test]
fn a_message_to_another_host_runs_there_and_its_reply_comes_back() {
    let mut pair = Pair::start(Hook::Config, "");
    let id = pair.send(1, &format!("atem:{B}"), "HS_HELLO", false);
    let task = pair.b.task_of(&id);
    let tid = task.as_str().unwrap().to_owned();
    support::delegated::in_turn(&pair.b, &task, "HS_HELLO");
    pair.a.message_status(
        &id,
        &[
            format!("  host {B}  accepted  accepted by the host"),
            format!("    {tid}  submitted  *"),
        ],
    );
    let out = pair
        .b
        .agent(1, &["message", "reply", "--task", &tid, "HS_REPLY"]);
    assert_eq!(out["code"], 0, "{out}");
    let queued = pair.send(3, &format!("atem:{B}"), "HS_WAITING", false);
    let queued_task = pair.b.task_of(&queued);
    support::delegated::wait_stored(
        &pair.b,
        &queued_task,
        "blocked",
        "waiting for an earlier task on this session",
    );
    let path = pair.b.sandbox.config().join("runtime.toml");
    let on = std::fs::read_to_string(&path).unwrap();
    let off = on.replace(
        "[host_senders]\nenabled = true",
        "[host_senders]\nenabled = false",
    );
    assert_ne!(on, off);
    let worker = pair.b.sandbox.records()[0]["worker_pid"].clone();
    let restart = |host: &mut Host, config: &str, enabled: bool| {
        support::delegated::replace(&path, config);
        let output = Command::new(env!("CARGO_BIN_EXE_atem"))
            .args(["runtime", "restart"])
            .env_clear()
            .envs(host.sandbox.env())
            .env("ASTATION_WS", &host.astation.url)
            .env("ASTATION_RELAY_URL", host.astation.relay_base())
            .output()
            .unwrap();
        host.sandbox.track();
        assert!(output.status.success(), "{output:?}");
        if let Some(mut old) = host.runtime.take() {
            assert!(old.wait().unwrap().success());
        }
        host.link = host.next_link(host.link);
        // Opted out, nothing announced; in, both names (`host.native_mail`
        // comes with `host.delegated`, designs/offline-tasks.md §3.1).
        let announced: &[&str] = if enabled {
            &[
                support::station::HOST_SENDERS,
                support::station::HOST_NATIVE_MAIL,
            ]
        } else {
            &[]
        };
        support::station::serve_until_verified(&host.station, host.link, announced);
        for name in [
            support::station::HOST_SENDERS,
            support::station::HOST_NATIVE_MAIL,
        ] {
            assert_eq!(host.station().announced(host.link, name), enabled, "{name}");
        }
        assert_eq!(host.sandbox.records()[0]["worker_pid"], worker);
    };
    restart(&mut pair.b, &off, false);
    support::delegated::complete_turn(&pair.b, &task);
    // Opted out, a delegated task not started waits as with
    // `host.delegated` turned off (host-work-v1 §11.6 "Details"; #227
    // review I2): never dispatched, expired at its deadline.
    support::delegated::wait_stored(&pair.b, &queued_task, "blocked", "host.delegated is off");
    support::delegated::never_ran(&pair.b, &queued_task, "HS_WAITING");
    let reply: String = pair
        .b
        .db()
        .query_row(
            "SELECT record FROM results WHERE task_id=?1",
            [&tid],
            |row| row.get(0),
        )
        .unwrap();
    assert!(reply.contains("HS_REPLY"));
    let inbound_while_off = pair.send(4, &format!("atem:{B}"), "HS_WHILE_OFF", false);
    let generation = pair.b.link;
    assert!(
        pair.b
            .station()
            .mailbox_calls()
            .iter()
            .all(|(link, _)| *link != generation)
    );
    assert!(pair.b.tasks_of(&inbound_while_off).is_empty());
    restart(&mut pair.b, &on, true);
    // A's agent gets B's reply, as data.
    let line = format!("Result of task {tid} from host:{B}, as data");
    pair.a.within("B's reply in A's agent", || {
        let input = support::delegated::input(&pair.a);
        input.contains(&line) && input.contains("HS_REPLY")
    });
    let result_id = atem_client::session::host_work::result_id(&tid);
    // B's status showing the task awaiting its result has reached A too
    // (it may come after the reply), so the complete goes at once.
    pair.a.message_status(
        &id,
        &[
            format!("    {tid}  awaiting_result  *"),
            format!("      reply {result_id}: HS_REPLY"),
        ],
    );
    // The result's last line, run by A's agent in that turn.
    let out = pair.a.agent(2, &["message", "complete", &tid]);
    assert_eq!(out["code"], 0, "{out}");
    assert!(
        out["stdout"]
            .as_str()
            .unwrap()
            .contains(&format!("complete sent to host {B}")),
        "{out}"
    );
    support::delegated::wait_stored(
        &pair.b,
        &task,
        "completed",
        "explicit correlated result published",
    );
    let result = support::delegated::stored(&pair.b, &task)["result"].clone();
    assert_eq!(result["kind"], "result", "the reply named: {result}");
    assert_eq!(result["id"], json!(format!("result:{result_id}")));
    pair.a.message_status(
        &id,
        &[
            format!("    {tid}  completed  explicit correlated result published"),
            "      complete  accepted  the host's status shows the task completed".into(),
        ],
    );
    std::fs::write(pair.a.fake_dir().join("complete"), "").unwrap();
}

/// Ruling R50 (review M1): B's agent replies and goes on working; A's
/// agent runs the delivered result's last line while B's turn still runs.
/// The complete is queued (held, nothing put), goes once B's status shows
/// the task awaiting its result, and B's task completes with the reply
/// named.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_PTY_FAULTS and ATEM_TEST_HOST_CLOCK hooks"
)]
fn a_complete_while_the_other_hosts_turn_runs_goes_once_it_ends() {
    let pair = Pair::start(Hook::On, "");
    let id = pair.send(1, &format!("atem:{B}"), "HS_LONG_TURN", false);
    let task = pair.b.task_of(&id);
    let tid = task.as_str().unwrap().to_owned();
    support::delegated::in_turn(&pair.b, &task, "HS_LONG_TURN");
    let out = pair
        .b
        .agent(1, &["message", "reply", "--task", &tid, "HS_MID_TURN"]);
    assert_eq!(out["code"], 0, "{out}");
    let line = format!("Result of task {tid} from host:{B}, as data");
    pair.a.within("B's reply in A's agent", || {
        let input = support::delegated::input(&pair.a);
        input.contains(&line) && input.contains("HS_MID_TURN")
    });
    let out = pair.a.agent(2, &["message", "complete", &tid]);
    assert_eq!(out["code"], 0, "{out}");
    assert!(
        out["stdout"].as_str().unwrap().contains(&format!(
            "complete queued: it goes to host {B} once the task awaits its result there"
        )),
        "{out}"
    );
    pair.a.message_status(
        &id,
        &[
            "      complete  held  held until the host's status shows the task awaiting its result"
                .into(),
        ],
    );
    assert_eq!(
        support::delegated::stored(&pair.b, &task)["state"],
        "submitted",
        "B's turn still runs"
    );
    support::delegated::complete_turn(&pair.b, &task);
    support::delegated::wait_stored(
        &pair.b,
        &task,
        "completed",
        "explicit correlated result published",
    );
    pair.a.message_status(
        &id,
        &["      complete  accepted  the host's status shows the task completed".into()],
    );
    std::fs::write(pair.a.fake_dir().join("complete"), "").unwrap();
}

/// A cancels a task queued on B (behind another task in B's agent's turn):
/// B's task is cancelled, never runs, and A's status shows the cancel
/// accepted. The task in its turn goes on.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_PTY_FAULTS and ATEM_TEST_HOST_CLOCK hooks"
)]
fn a_queued_task_on_another_host_is_cancelled() {
    let pair = Pair::start(Hook::On, "");
    let first = pair.send(1, &format!("atem:{B}"), "HS_FIRST", false);
    let t1 = pair.b.task_of(&first);
    support::delegated::in_turn(&pair.b, &t1, "HS_FIRST");
    let second = pair.send(2, &format!("atem:{B}"), "HS_SECOND", false);
    let t2 = pair.b.task_of(&second);
    let tid = t2.as_str().unwrap().to_owned();
    pair.a.message_status(
        &second,
        &[format!(
            "    {tid}  blocked  waiting for an earlier task on this session"
        )],
    );
    let (out, err, ok) = pair.a.sandbox.atem(&["message", "cancel", &tid]);
    assert!(ok, "{out}{err}");
    assert!(out.contains(&format!("cancel sent to host {B}")), "{out}");
    support::delegated::wait_stored(&pair.b, &t2, "cancelled", "cancelled before submission");
    pair.a.message_status(
        &second,
        &[
            format!("    {tid}  cancelled  cancelled before submission"),
            "      cancel  accepted  the host's status shows the task cancelled".into(),
        ],
    );
    support::delegated::complete_turn(&pair.b, &t1);
    // A later task of A's runs on that session: the cancelled one, ahead
    // of it in the queue, never did (review L7: an anchor, no fixed wait).
    let third = pair.send(3, &format!("atem:{B}"), "HS_THIRD", false);
    let t3 = pair.b.task_of(&third);
    support::delegated::in_turn(&pair.b, &t3, "HS_THIRD");
    support::delegated::never_ran(&pair.b, &t2, "HS_SECOND");
}

/// A's `--launch` on `atem:<B>/launcher` starts an agent on B: B reserves
/// the launch with the task, starts the route's agent, and the task runs
/// in it once it is ready.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_PTY_FAULTS and ATEM_TEST_HOST_CLOCK hooks"
)]
fn a_launch_on_message_starts_an_agent_on_the_other_host() {
    let pair = Pair::start(Hook::On, "");
    let id = pair.send(1, &format!("atem:{B}/launcher"), "HS_LAUNCHED", true);
    let task = pair.b.task_of(&id);
    let launched = Launched(&pair.b);
    pair.b.within("the launched agent", || {
        launched.fake_dir().join("events").exists()
    });
    support::delegated::in_turn(&launched, &task, "HS_LAUNCHED");
    assert!(
        !support::delegated::input(&pair.b).contains("HS_LAUNCHED"),
        "not the route's other agent"
    );
    let record = support::delegated::record(&pair.b, &task);
    assert_eq!(record["route_id"], "launcher");
    let launches = pair.b.count(
        "launches",
        &format!("json_extract(record,'$.principal')='host:{A}'"),
    );
    assert_eq!(launches, 1);
    support::delegated::complete_turn(&launched, &task);
}

/// A lost `mailbox_stored` on either side: A's envelope and B's status
/// are each put again 35 s later (the same object, a fresh call), B admits
/// the message once and A records its status once.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_PTY_FAULTS and ATEM_TEST_HOST_CLOCK hooks"
)]
fn a_lost_stored_on_either_side_is_put_again_and_applied_once() {
    let pair = Pair::start(Hook::On, "");
    let twice = |host: &Host, id: &str| host.put_ids().iter().filter(|p| *p == id).count() == 2;
    // A's side: B admits nothing meanwhile, so A's row waits for its own
    // retry (review L7: no race with B's status accepting the row).
    private(&pair.b.faults().join("hold_admission"), "");
    pair.a.station().drop_stored(1);
    pair.b.station().drop_stored(1);
    let id = pair.send(1, "atem:host-b/nowhere", "HS_LOST", false);
    pair.a.within("A's put", || pair.a.put_ids().contains(&id));
    pair.a.clock.add_mono(RETRY_MS);
    pair.a
        .within("A's envelope put again", || twice(&pair.a, &id));
    // B's side: admitted once, its status's answer lost, put again 35 s
    // later on B's clock.
    std::fs::remove_file(pair.b.faults().join("hold_admission")).unwrap();
    pair.b
        .within("B's status put", || !pair.b.put_ids().is_empty());
    assert_eq!(pair.b.count("messages", &format!("id='{id}'")), 1);
    let status = pair.b.put_ids()[0].clone();
    pair.b.clock.add_mono(RETRY_MS);
    pair.b
        .within("B's status put again", || twice(&pair.b, &status));
    pair.a.message_status(
        &id,
        &[format!("  host {B}  accepted  accepted by the host")],
    );
    assert_eq!(
        pair.b.count("messages", &format!("id='{id}'")),
        1,
        "admitted once"
    );
    assert_eq!(
        pair.a.count("remote_tasks", &format!("message_id='{id}'")),
        1,
        "its resolution recorded once"
    );
}

/// SIGKILL of B after a request's admission committed (its task and status
/// with it) while the mailbox's done for it is still owed (its answer
/// lost): after B's restart the done goes again, the status is put once,
/// and B holds the message and its task once.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_PTY_FAULTS and ATEM_TEST_HOST_CLOCK hooks"
)]
fn a_kill_of_the_receiving_host_after_admission_applies_once() {
    use std::os::unix::process::ExitStatusExt;
    let mut pair = Pair::start(Hook::On, "");
    private(&pair.b.faults().join("crash_after_admission_commit"), "");
    pair.b.station().drop_done_results(1);
    let id = pair.send(1, &format!("atem:{B}"), "HS_ONCE", false);
    let deadline = std::time::Instant::now() + WAIT;
    let status = loop {
        if let Some(status) = pair.b.runtime.as_mut().unwrap().try_wait().unwrap() {
            break status;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "no crash\n{}",
            pair.b.runtime_log()
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    pair.b.runtime = None;
    pair.b.sandbox.track();
    assert_eq!(status.signal(), Some(libc::SIGKILL));
    assert!(
        pair.b
            .runtime_log()
            .contains("killed after a host sender's request was admitted")
    );
    assert_eq!(pair.b.count("messages", &format!("id='{id}'")), 1);
    assert!(pair.b.put_ids().is_empty(), "nothing put before the kill");
    // The status committed with the admission, by its object (review L8).
    let committed: String = pair
        .b
        .db()
        .query_row(
            "SELECT o.object_id FROM mail_status_sent s JOIN mail_outbox o ON o.n=s.outbox_n
            WHERE s.message_id=?1",
            [&id],
            |r| r.get(0),
        )
        .unwrap();
    pair.b.start_again();
    pair.b.within("the owed done answered", || {
        pair.b.count("mailbox_dones", "1") == 0
    });
    let task = pair.b.task_of(&id);
    let tid = task.as_str().unwrap().to_owned();
    support::delegated::in_turn(&pair.b, &task, "HS_ONCE");
    pair.a
        .message_status(&id, &[format!("    {tid}  submitted  *")]);
    assert_eq!(pair.b.count("messages", &format!("id='{id}'")), 1);
    assert_eq!(pair.b.tasks_of(&id).len(), 1);
    // Put once, or superseded by a newer status before it was put (never
    // put twice).
    let puts = pair.b.put_ids().iter().filter(|p| **p == committed).count();
    let (state, tries): (String, i64) = pair
        .b
        .db()
        .query_row(
            "SELECT state, puts FROM mail_outbox WHERE object_id=?1",
            [&committed],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert!(
        puts == 1 || (puts == 0 && state == "done" && tries == 0),
        "the committed status: {puts} puts, {state}"
    );
    support::delegated::complete_turn(&pair.b, &task);
}

/// B's device list revokes A as a sender (A's own list doesn't have the
/// revoke yet): A's unstarted task on B is cancelled (`sender revoked`),
/// the one in its turn goes on, and A's later envelope is refused on B
/// (`revoked_sender`), never admitted, so A's row for it waits unanswered.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_PTY_FAULTS and ATEM_TEST_HOST_CLOCK hooks"
)]
fn a_revoked_sender_is_refused_and_its_unstarted_tasks_cancelled() {
    let mut pair = Pair::start(Hook::On, "");
    let first = pair.send(1, &format!("atem:{B}"), "HS_RUNNING", false);
    let t1 = pair.b.task_of(&first);
    support::delegated::in_turn(&pair.b, &t1, "HS_RUNNING");
    let second = pair.send(2, &format!("atem:{B}"), "HS_UNSTARTED", false);
    let t2 = pair.b.task_of(&second);
    pair.log
        .append(MAC, host_sender_revoke(A, false, 0).unwrap());
    pair.b.station().set_log(&pair.log);
    support::delegated::wait_stored(&pair.b, &t2, "cancelled", "sender revoked");
    assert_eq!(
        support::delegated::stored(&pair.b, &t1)["state"],
        "submitted"
    );
    let third = pair.send(3, &format!("atem:{B}"), "HS_REFUSED", false);
    pair.b.within("A's envelope refused", || {
        pair.b.count("mailbox_refused", "reason='revoked_sender'") == 1
    });
    assert_eq!(pair.b.count("messages", &format!("id='{third}'")), 0);
    pair.a.message_status(
        &third,
        &[
            format!("  host {B}  sent  stored in the host's mailbox; put again every 10 minutes until accepted"),
            "    status pending".into(),
        ],
    );
    support::delegated::never_ran(&pair.b, &t2, "HS_UNSTARTED");
    support::delegated::complete_turn(&pair.b, &t1);
    // Its reply (none here) and the task in its turn go on.
    pair.b.gone();
}

/// B's `per_workflow` bounds a chain across hosts: B's agent, in the turn
/// of A's task, sends back to A in that task's workflow; the second send
/// is refused at send, as stage 1 refuses a local one.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_PTY_FAULTS and ATEM_TEST_HOST_CLOCK hooks"
)]
fn per_workflow_bounds_a_chain_across_hosts() {
    let pair = Pair::start(Hook::On, "per_workflow = 1");
    let id = pair.send(1, &format!("atem:{B}"), "HS_CHAIN", false);
    let task = pair.b.task_of(&id);
    support::delegated::in_turn(&pair.b, &task, "HS_CHAIN");
    let back = pair.b.agent(
        1,
        &["message", "send", "--to", &format!("atem:{A}"), "HS_BACK"],
    );
    assert_eq!(back["code"], 0, "{back}");
    let again = pair.b.agent(
        2,
        &["message", "send", "--to", &format!("atem:{A}"), "HS_AGAIN"],
    );
    assert_ne!(again["code"], 0, "{again}");
    assert!(
        again["stderr"]
            .as_str()
            .unwrap()
            .contains("limit: 1 messages per workflow"),
        "{again}"
    );
    let workflow: String = pair
        .b
        .db()
        .query_row(
            "SELECT json_extract(record,'$.task.workflow_id') FROM work WHERE id=?1",
            [task.as_str().unwrap()],
            |r| r.get(0),
        )
        .unwrap();
    let sent: String = pair
        .b
        .db()
        .query_row(
            "SELECT json_extract(envelope,'$.workflow_id') FROM outbox WHERE message_id=?1",
            [back["stdout"].as_str().unwrap().trim()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(sent, workflow, "the task's workflow");
    support::delegated::complete_turn(&pair.b, &task);
}

/// With the hook off on both hosts, `atem message send` to B's selector
/// reaches nothing remote: no envelope is put, B has nothing, and neither
/// host makes host senders' tables.
#[test]
fn with_the_hook_off_a_send_reaches_no_other_host() {
    let pair = Pair::start(Hook::Off, "");
    let out = pair.a.agent(
        1,
        &["message", "send", "--to", &format!("atem:{B}"), "HS_OFF"],
    );
    // Stage 1's send: accepted, its selector matching no agent here.
    assert_eq!(out["code"], 0, "{out}");
    let id = out["stdout"].as_str().unwrap().trim().to_owned();
    assert!(
        pair.a
            .message_status(&id, &[format!("{id}  accepted  *")])
            .lines()
            .count()
            == 1,
        "no task, no row to another host"
    );
    // Two passes of each host after it (review L7: an anchor, no fixed
    // wait; the pass count is the debug state dump's, and a release build,
    // which compiles host senders out, has none): nothing was put.
    if cfg!(debug_assertions) {
        pair.a.two_passes();
        pair.b.two_passes();
    }
    assert!(pair.a.put_ids().is_empty(), "{out}");
    assert!(pair.b.put_ids().is_empty());
    assert!(!support::delegated::input(&pair.b).contains("HS_OFF"));
    for host in [&pair.a, &pair.b] {
        assert_eq!(
            host.count(
                "sqlite_master",
                "name IN ('remote_deliveries', 'mail_outbox', 'mailbox_inbox')"
            ),
            0,
            "{}",
            host.id
        );
    }
}

/// The device list's head a host's runtime holds (its state dump).
fn list_head(host: &Host) -> u64 {
    std::fs::read(host.sandbox.dir.path().join("state.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .and_then(|v| v["membership"]["head"]["seq"].as_u64())
        .unwrap_or(0)
}

/// A host's encryption key file (`pairing/host_enc_key`).
fn key_file(host: &Host) -> Value {
    std::fs::read(host.sandbox.config().join("pairing/host_enc_key"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(Value::Null)
}

/// The `enc_kid` (hex) of a key file slot's public half.
fn kid_of_slot(slot: &Value) -> String {
    let public = atem_client::encoding::b64u_decode(slot["pub"].as_str().unwrap()).unwrap();
    atem_client::keys::enc_kid(
        &atem_client::PublicKey::new(atem_client::Alg::X25519, &public).unwrap(),
    )
    .unwrap()
}

/// The `enc_kid`s of the envelopes A put for message `id`.
fn put_kids(pair: &Pair, id: &str) -> Vec<String> {
    use atem_client::host_mail::mailbox::MailboxToStation;
    pair.a
        .station()
        .mailbox_calls()
        .into_iter()
        .filter_map(|(_, call)| match call {
            MailboxToStation::Put(put) => put
                .mail()
                .ok()
                .filter(|(_, body)| body.id == id)
                .map(|(_, body)| body.enc_kid),
            _ => None,
        })
        .collect()
}

/// B's manager (the Mac, on a channel to B) asks B for a new key
/// (`host_enc_key_new`), twice under one `request_id` (the second a retry
/// after a lost answer): both answers name B's one pending key, each
/// echoing its own request. Its `host_enc_key` entry drafted from the
/// answer, `retire_previous` as given, is signed into the test's list and
/// given to B's Station only: B applies it, A's list stays behind (A still
/// seals to B's old key, as a sender whose list is behind does).
fn rotate_b(pair: &mut Pair, retire_previous: bool) -> String {
    let answer = new_key_of_b(pair);
    let new = publish_to_b(pair, &answer, retire_previous);
    let head = pair.log.log.head().seq;
    pair.b.within("B's list applies the rotation", || {
        list_head(&pair.b) == head
            && key_file(&pair.b)["current"]["pub"].is_string()
            && kid_of_slot(&key_file(&pair.b)["current"]) == new
    });
    assert!(list_head(&pair.a) < head, "A's list is behind");
    new
}

/// B's manager's `host_enc_key_new`, asked twice under one `request_id`
/// (the second a retry after a lost answer): both answers name the one
/// pending key B wrote, each echoing its own request.
fn new_key_of_b(pair: &mut Pair) -> atem_client::session::r9::HostEncKey {
    use support::delegated::{Dev, HostIds};
    use support::r9::Router;
    let old = kid_of_slot(&key_file(&pair.b)["current"]);
    let request_id = support::delegated::uuid();
    let ids = HostIds {
        account: ACCOUNT,
        host: B,
    };
    let mut r = Router::on(&pair.b.astation, pair.b.link);
    let mut mac = Dev::new(&mut r, ids, &pair.log, MAC, false);
    let mut answers = Vec::new();
    for _ in 0..2 {
        let answer = mac.request(
            &mut r,
            json!({"op": "host_enc_key_new", "request_id": request_id}),
        );
        assert_eq!(answer["op"], "host_enc_key", "{answer}");
        assert_eq!(answer["state"], "pending", "{answer}");
        assert_eq!(answer["request_id"], json!(request_id), "{answer}");
        answers.push(atem_client::session::r9::HostEncKey::from_data(&answer).unwrap());
    }
    assert_eq!(answers[0].enc_key, answers[1].enc_key, "one pending key");
    let new = atem_client::keys::enc_kid(&answers[0].enc_key).unwrap();
    assert_ne!(new, old);
    assert_eq!(kid_of_slot(&key_file(&pair.b)["pending"]), new);
    answers.remove(0)
}

/// The manager drafts and signs the rotation to `answer`'s key; only B's
/// Station has it: the new key's id.
fn publish_to_b(
    pair: &mut Pair,
    answer: &atem_client::session::r9::HostEncKey,
    retire_previous: bool,
) -> String {
    let action = answer.action(retire_previous, 0).unwrap();
    pair.log.append(MAC, action);
    pair.b.station().set_log(&pair.log);
    atem_client::keys::enc_kid(&answer.enc_key).unwrap()
}

/// A real crash point (review L7): B's runtime is SIGKILLed after its
/// device list committed the rotation's entry and before its key file
/// followed it (`crash_before_enc_key_promotion`). The key file then holds
/// the new key still pending and the entry's stamp. Restarted on the same
/// boot, B promotes it with the old key's window from that stamp (never
/// restarted at the restart), and A's mail in flight to the old key opens.
/// The window's elapsed ceiling (#120 comment 7208696433) runs from the
/// stamp too: B's boot-time counter moved on alone (its wall clock not, so
/// `D` follows the counter at most 500 ppm short), the old key is kept 24 h
/// less a minute after the stamp and retired at 24 h, on the counter.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_PTY_FAULTS and ATEM_TEST_HOST_CLOCK hooks"
)]
fn a_kill_after_the_list_commit_keeps_the_stamps_window() {
    let mut pair = Pair::start(Hook::On, "");
    let old = kid_of_slot(&key_file(&pair.b)["current"]);
    let answer = new_key_of_b(&mut pair);
    std::fs::write(pair.b.faults().join("crash_before_enc_key_promotion"), "").unwrap();
    let new = publish_to_b(&mut pair, &answer, false);
    let deadline = std::time::Instant::now() + WAIT;
    let child = pair.b.runtime.as_mut().unwrap();
    while child.try_wait().unwrap().is_none() {
        assert!(
            std::time::Instant::now() < deadline,
            "B never reached the crash point"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        pair.b
            .runtime_log()
            .contains("killed after the device list committed a host_enc_key entry"),
    );
    let file = key_file(&pair.b);
    assert_eq!(kid_of_slot(&file["current"]), old, "{file}");
    assert_eq!(kid_of_slot(&file["pending"]), new, "{file}");
    let stamp = file["applied"]["d_ms"]
        .as_u64()
        .expect("stamped before the commit");
    let boot = file["applied"]["boot"].as_u64().expect("the stamp's boot");
    let boot_ms = file["applied"]["boot_ms"]
        .as_u64()
        .expect("the stamp's boot-time counter");
    pair.b.gone();
    pair.b.start_again();
    pair.b.within("B follows its list after the restart", || {
        let file = key_file(&pair.b);
        file["current"]["pub"].is_string() && kid_of_slot(&file["current"]) == new
    });
    let file = key_file(&pair.b);
    assert_eq!(kid_of_slot(&file["previous"]), old, "{file}");
    assert_eq!(
        file["previous"]["applied_d_ms"], stamp,
        "the stamp's window"
    );
    assert_eq!(
        (
            &file["previous"]["boot"],
            &file["previous"]["applied_boot_ms"]
        ),
        (&json!(boot), &json!(boot_ms)),
        "the stamp's boot and counter"
    );
    let id = pair.send(1, &format!("atem:{B}"), "HS_AFTER_THE_KILL", false);
    let task = pair.b.task_of(&id);
    support::delegated::in_turn(&pair.b, &task, "HS_AFTER_THE_KILL");
    assert_eq!(put_kids(&pair, &id).first(), Some(&old));
    support::delegated::complete_turn(&pair.b, &task);
    const DAY: u64 = 24 * 3_600_000;
    pair.b.clock.set_boot_ms(boot_ms + DAY - 60_000);
    std::thread::sleep(Duration::from_secs(1));
    let file = key_file(&pair.b);
    assert_eq!(kid_of_slot(&file["previous"]), old, "in its window: {file}");
    pair.b.clock.set_boot_ms(boot_ms + DAY);
    // On the counter, not on `D`: the line is written after the key file.
    pair.b.within("B retires the old key at 24 h elapsed", || {
        pair.b
            .runtime_log()
            .contains("retired: 24 h elapsed since its application")
    });
    assert!(key_file(&pair.b).get("previous").is_none());
}

/// The routine rotation of the receiving host's key (agreed with Astation
/// on 2026-11-23, #120 comment 7089435308), between two real hosts: B's
/// manager gets a pending key over its channel, the entry lands in B's
/// list, B promotes it at once and keeps the old key as its previous one
/// (stamped at the commit). A, its list behind, seals to B's old key: B
/// still opens that mail, and its agent runs the task. Once A's list has
/// the entry, A's next message is sealed to the new key and opens too.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_PTY_FAULTS and ATEM_TEST_HOST_CLOCK hooks"
)]
fn a_routine_rotation_still_opens_mail_in_flight_to_the_old_key() {
    let mut pair = Pair::start(Hook::On, "");
    let old = kid_of_slot(&key_file(&pair.b)["current"]);
    let new = rotate_b(&mut pair, false);
    let file = key_file(&pair.b);
    assert_eq!(kid_of_slot(&file["previous"]), old, "{file}");
    assert!(file["previous"]["applied_d_ms"].is_u64(), "{file}");
    // In flight: A's list still names the old key.
    let id = pair.send(1, &format!("atem:{B}"), "HS_OLD_KEY", false);
    let task = pair.b.task_of(&id);
    support::delegated::in_turn(&pair.b, &task, "HS_OLD_KEY");
    assert_eq!(put_kids(&pair, &id).first(), Some(&old));
    support::delegated::complete_turn(&pair.b, &task);
    // A's list catches up: new mail uses the new key.
    pair.a.station().set_log(&pair.log);
    let head = pair.log.log.head().seq;
    pair.a.within("A's list applies the rotation", || {
        list_head(&pair.a) == head
    });
    let id = pair.send(2, &format!("atem:{B}"), "HS_NEW_KEY", false);
    let task = pair.b.task_of(&id);
    support::delegated::in_turn(&pair.b, &task, "HS_NEW_KEY");
    assert_eq!(put_kids(&pair, &id).first(), Some(&new));
    support::delegated::complete_turn(&pair.b, &task);
}

/// A compromise rotation (`retire_previous`): B erases its old key when it
/// applies the entry. A, its list behind, seals to the old key: B refuses
/// that mail (`enc_key_not_accepted`, no task), and A never re-seals it
/// (each put of it names the old key). Once A's list has the entry, new
/// mail is sealed to the new key and opens.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_PTY_FAULTS and ATEM_TEST_HOST_CLOCK hooks"
)]
fn a_retire_previous_rotation_refuses_mail_in_flight_to_the_old_key() {
    let mut pair = Pair::start(Hook::On, "");
    let old = kid_of_slot(&key_file(&pair.b)["current"]);
    let new = rotate_b(&mut pair, true);
    let file = key_file(&pair.b);
    assert!(file.get("previous").is_none(), "{file}");
    let record: Value = serde_json::from_slice(
        &std::fs::read(pair.b.sandbox.config().join("pairing/host_enc_generated")).unwrap(),
    )
    .unwrap();
    assert_eq!(record["retired"], json!([old]), "{record}");
    let id = pair.send(1, &format!("atem:{B}"), "HS_REFUSED_OLD_KEY", false);
    pair.b.within("A's envelope refused", || {
        pair.b
            .count("mailbox_refused", "reason='enc_key_not_accepted'")
            == 1
    });
    assert!(pair.b.tasks_of(&id).is_empty(), "no task");
    let kids = put_kids(&pair, &id);
    assert!(!kids.is_empty());
    assert!(kids.iter().all(|k| *k == old), "never re-sealed: {kids:?}");
    pair.a.station().set_log(&pair.log);
    let head = pair.log.log.head().seq;
    pair.a.within("A's list applies the rotation", || {
        list_head(&pair.a) == head
    });
    let id = pair.send(2, &format!("atem:{B}"), "HS_NEW_KEY_AFTER", false);
    let task = pair.b.task_of(&id);
    support::delegated::in_turn(&pair.b, &task, "HS_NEW_KEY_AFTER");
    assert_eq!(put_kids(&pair, &id).first(), Some(&new));
    support::delegated::complete_turn(&pair.b, &task);
}
