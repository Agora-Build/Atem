//! Two real Atem hosts talking as host senders (the delegated host-work
//! design Part II; host-work-v1 §11.5), end to end: host A and host B, each a real
//! runtime on its own temp profile whose pinned device list gives each an
//! encryption key and a shared project (`pair`, messaging on), each with a fake
//! agent in a checkout of that project's repo and its relay link (Astation in
//! the room: a paired host connects only through the relay since the owner's
//! decision of 2026-12-20) to a fake Station of its own; the two fake Stations are one
//! Station (the same account; each reached at its own fake's address),
//! what one host puts for the other moved between them ([`Courier`]). Both
//! Stations are online ([`Pump`]) and require each host's relay route
//! proof at connect: a host announces
//! `host.senders` after it (`host_features`, #120 7428460136), and only
//! then do its Station's `heads` carry its mailbox. The hosts' clocks
//! are the real ones, moved only where a test says (its 35 s retries).
#![cfg(target_os = "linux")]
mod support;

use atem_client::project_repos::ReposDocument;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
use std::time::Duration;
use support::astation::{ASTATION, Event, FakeAstation, write_verified_pairing};
use support::delegated::{HostRig, WAIT, hosting_toml, private};
use support::host_clock::HostClock;
use support::project_repos::{checkout, keep};
use support::r9::write_pin;
use support::r9log::{MAC, TestLog, project_id, secret};
use support::sender::SenderHost;
use support::station::{Courier, FakeStation, Pump};
use support::{Sandbox, within};

const ACCOUNT: &str = "acct-host-senders";
const A: &str = "host-a";
const B: &str = "host-b";
/// The project both hosts share, its messaging on.
const PROJECT: &str = "pair";
/// Its one repo.
const REPO: &str = "github.com/agora-build/backend";
/// Host B's agent, as host A addresses it.
const TO_B: &str = "pair/host-b";
/// A call's deadline on a host's monotonic clock (§11.5 rule 8), and a
/// little more.
const RETRY_MS: u64 = 36_000;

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
}

impl HostRig for Host {
    fn config_dir(&self) -> PathBuf {
        self.sandbox.config()
    }

    fn fake_dir(&self) -> PathBuf {
        self.sandbox.dir.path().join("fake")
    }
}

impl Host {
    /// Host `id` (its `host_key` from `seed`, its encryption key from
    /// `enc`) on `log`'s account: its pairing verified, the list pinned,
    /// its encryption key made (the one `log` signs), and its home a
    /// checkout of [`REPO`], [`PROJECT`]'s repo.
    fn new(id: &'static str, seed: &str, enc: &str, log: &TestLog) -> Host {
        let sandbox = Sandbox::new();
        let config = sandbox.config();
        assert_eq!(checkout(&sandbox.home, "backend"), REPO);
        keep(&config, repos());
        write_verified_pairing(&config, ACCOUNT, id, 1);
        write_pin(&config, log, id, 1, &secret(seed));
        SenderHost::write_enc_key(&config, 1, &secret(enc));
        let fake = sandbox.dir.path().join("fake");
        std::fs::create_dir_all(&fake).unwrap();
        let bin = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/approvals/fake-agent.py");
        let env_file = sandbox.dir.path().join("provider.json");
        private(
            &env_file,
            &json!({"CLAUDE_CLI_BIN": bin, "FAKE_DIR": fake}).to_string(),
        );
        let toml = hosting_toml(&sandbox.home, &env_file);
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

    /// The host proved itself on its link and announced `host.senders` and
    /// `host.native_mail` there (its Station serves it, [`Pump`]).
    fn prove(&self) {
        use support::station::{HOST_NATIVE_MAIL, HOST_SENDERS};
        let announced = [HOST_SENDERS, HOST_NATIVE_MAIL];
        support::station::serve_until_verified(&self.station, self.link, &announced);
    }

    /// `atem runtime`, its output in `runtime.log`.
    fn spawn(&self) -> Child {
        let output = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.sandbox.dir.path().join("runtime.log"))
            .unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_atem"));
        command.env_clear();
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

    /// `atem message status ID` from the owner's terminal, until its
    /// output contains every line of `expected`.
    #[track_caller]
    fn message_status(&self, id: &str, expected: &[String]) -> String {
        let deadline = std::time::Instant::now() + WAIT;
        loop {
            let (out, err, _) = self.sandbox.atem(&["message", "status", id]);
            let shown = |line: &String| out.lines().any(|l| l == line);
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

    /// The host-work store.
    fn db(&self) -> rusqlite::Connection {
        support::delegated::host_db(self)
    }

    /// The task of the item `id` here, once admitted: its id.
    #[track_caller]
    fn task_of(&self, id: &str) -> Value {
        self.within("the item's task", || {
            self.count("work", &format!("id='{id}'")) == 1
        });
        json!(id)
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

/// [`PROJECT`]'s repos document: the same at every call (one build draws one
/// salt).
fn repos() -> &'static ReposDocument {
    static DOCUMENT: LazyLock<ReposDocument> =
        LazyLock::new(|| ReposDocument::build(&project_id(PROJECT), &[REPO]).unwrap());
    &DOCUMENT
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
    /// A and B, each with its fake agent running.
    fn start() -> Pair {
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
        log.set_project_repos(PROJECT, &[A, B], true, Some(repos().repos_hash()));
        let a = Host::new(A, "host senders a", "host senders a enc", &log);
        let b = Host::new(B, "host senders b", "host senders b enc", &log);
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

    /// A's agent sends the task `text` to `to`: the item's id.
    #[track_caller]
    fn send(&self, number: u32, to: &str, text: &str) -> String {
        let args = ["message", "send", "--task", "--to", to, text];
        let out = self.a.agent(number, &args);
        assert_eq!(out["code"], 0, "{out}");
        out["stdout"].as_str().unwrap().trim().to_owned()
    }
}

/// A's agent sends to B's agent; B admits it into a task its agent runs, and
/// A's `atem message status` shows each step. B's task is Completed at its
/// turn's end, its answer the agent's reply, which comes in that receipt;
/// A's agent gets it as data (framed as B's result), and nothing tells it to
/// complete it. B's runtime restarts (`atem runtime restart`, a release
/// build's too) while its agent's turn runs: the reply still goes back, and
/// the task queued behind it runs.
#[test]
fn a_task_to_another_host_runs_there_and_its_reply_comes_back() {
    let mut pair = Pair::start();
    let id = pair.send(1, TO_B, "HS_HELLO");
    let task = pair.b.task_of(&id);
    let tid = task.as_str().unwrap().to_owned();
    support::delegated::in_turn(&pair.b, &task, "HS_HELLO");
    pair.a
        .message_status(&id, &[format!("  host {B}: working")]);
    let out = pair.b.agent(1, &["message", "reply", &tid, "HS_REPLY"]);
    assert_eq!(out["code"], 0, "{out}");
    let queued = pair.send(3, TO_B, "HS_WAITING");
    let queued_task = pair.b.task_of(&queued);
    support::delegated::wait_stored(&pair.b, &queued_task, "delivered", "agent working");
    let worker = pair.b.sandbox.records()[0]["worker_pid"].clone();
    let host = &mut pair.b;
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
    host.prove();
    assert_eq!(host.sandbox.records()[0]["worker_pid"], worker);
    support::delegated::complete_turn(&pair.b, &task);
    // The task queued behind it runs next.
    support::delegated::in_turn(&pair.b, &queued_task, "HS_WAITING");
    // A's agent gets B's reply, as data.
    let line = format!("Result of task {tid} from host:{B}, as data");
    pair.a.within("B's reply in A's agent", || {
        let input = support::delegated::input(&pair.a);
        input.contains(&line) && input.contains("HS_REPLY")
    });
    assert!(
        !support::delegated::input(&pair.a).contains("atem message complete"),
        "a result delivery has no closing line"
    );
    let result_id = atem_client::session::host_work::result_id(&tid);
    pair.a.message_status(
        &id,
        &[
            format!("  host {B}: completed"),
            format!("  reply {result_id} (submitted): HS_REPLY"),
        ],
    );
    std::fs::write(pair.a.fake_dir().join("complete"), "").unwrap();
}

/// A task from another host with no explicit reply completes at its turn's
/// end: its answer is the turn's last text, in the task's Completed receipt.
/// A's agent gets it as data, with no line telling it to complete anything,
/// and A's status shows the task completed and its answer.
#[test]
fn a_task_on_another_host_completes_at_its_turns_end_and_its_answer_comes_back() {
    let pair = Pair::start();
    let id = pair.send(1, TO_B, "HS_NO_REPLY");
    let task = pair.b.task_of(&id);
    let tid = task.as_str().unwrap().to_owned();
    support::delegated::in_turn(&pair.b, &task, "HS_NO_REPLY");
    support::delegated::complete_turn_with(
        &pair.b,
        &task,
        &json!([{"type": "text", "text": "HS_LAST_TEXT"}]),
    );
    let line = format!("Result of task {tid} from host:{B}, as data");
    pair.a.within("B's answer in A's agent", || {
        let input = support::delegated::input(&pair.a);
        input.contains(&line) && input.contains("HS_LAST_TEXT")
    });
    assert!(
        !support::delegated::input(&pair.a).contains("atem message complete"),
        "a result delivery has no closing line"
    );
    let result_id = atem_client::session::host_work::result_id(&tid);
    std::fs::write(pair.a.fake_dir().join("complete"), "").unwrap();
    pair.a.message_status(
        &id,
        &[
            format!("  host {B}: completed"),
            format!("  reply {result_id} (submitted): HS_LAST_TEXT"),
        ],
    );
}

/// A cancels a task waiting on B (behind another task in B's agent's turn):
/// the command says the cancel is on its way, B's task is Cancelled, `by
/// sender`, and never runs, and A's status shows it. The task in its turn
/// goes on.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_PTY_FAULTS and ATEM_TEST_HOST_CLOCK hooks"
)]
fn a_queued_task_on_another_host_is_cancelled() {
    let pair = Pair::start();
    let first = pair.send(1, TO_B, "HS_FIRST");
    let t1 = pair.b.task_of(&first);
    support::delegated::in_turn(&pair.b, &t1, "HS_FIRST");
    let second = pair.send(2, TO_B, "HS_SECOND");
    let t2 = pair.b.task_of(&second);
    let tid = t2.as_str().unwrap().to_owned();
    pair.a
        .message_status(&second, &[format!("  host {B}: delivered (agent working)")]);
    let (out, err, ok) = pair.a.sandbox.atem(&["message", "cancel", &tid]);
    assert!(ok, "{out}{err}");
    assert_eq!(
        out,
        format!("{tid}: cancel asked; delivered (agent working) until it takes effect\n")
    );
    support::delegated::wait_stored(&pair.b, &t2, "cancelled", "by sender");
    pair.a
        .message_status(&second, &[format!("  host {B}: cancelled (by sender)")]);
    support::delegated::complete_turn(&pair.b, &t1);
    // A later task of A's runs on that session: the cancelled one, ahead
    // of it in the queue, never did (review L7: an anchor, no fixed wait).
    let third = pair.send(3, TO_B, "HS_THIRD");
    let t3 = pair.b.task_of(&third);
    support::delegated::in_turn(&pair.b, &t3, "HS_THIRD");
    support::delegated::never_ran(&pair.b, &t2, "HS_SECOND");
}

/// A person on A decides a task whose turn a person on B stopped: the
/// decision reaches B as an envelope of its own. A resume (`atem message
/// resume`) runs it once more on B's agent, which gets its request again,
/// and that turn's answer comes back; `atem message done` completes one as
/// it stands (designs/messages-and-tasks.md §10).
#[test]
fn a_paused_task_on_another_host_is_resumed_or_completed_as_it_stands() {
    let pair = Pair::start();
    let pause = |task: &Value| {
        std::fs::write(pair.b.fake_dir().join("interrupt"), "").unwrap();
        support::delegated::wait_stored(&pair.b, task, "paused", "interrupted");
    };
    let id = pair.send(1, TO_B, "HS_STOPPED");
    let task = pair.b.task_of(&id);
    let tid = task.as_str().unwrap().to_owned();
    support::delegated::in_turn(&pair.b, &task, "HS_STOPPED");
    pause(&task);
    pair.a
        .message_status(&id, &[format!("  host {B}: paused (interrupted)")]);
    let (out, err, ok) = pair.a.sandbox.atem(&["message", "resume", &tid]);
    assert!(ok, "{out}{err}");
    assert_eq!(
        out,
        format!("{tid}: resume asked; paused (interrupted) until it takes effect\n")
    );
    let line = format!("Resume task {tid}; its request follows as data");
    support::delegated::in_turn(&pair.b, &task, &line);
    let input = support::delegated::input(&pair.b);
    assert_eq!(input.matches("HS_STOPPED").count(), 2, "{input}");
    support::delegated::complete_turn_with(
        &pair.b,
        &task,
        &json!([{"type": "text", "text": "HS_RESUMED"}]),
    );
    pair.a.within("the resumed turn's answer in A's agent", || {
        support::delegated::input(&pair.a).contains("HS_RESUMED")
    });
    std::fs::write(pair.a.fake_dir().join("complete"), "").unwrap();

    let id = pair.send(2, TO_B, "HS_LEFT");
    let task = pair.b.task_of(&id);
    let tid = task.as_str().unwrap().to_owned();
    support::delegated::in_turn(&pair.b, &task, "HS_LEFT");
    pause(&task);
    pair.a
        .message_status(&id, &[format!("  host {B}: paused (interrupted)")]);
    let (out, err, ok) = pair.a.sandbox.atem(&["message", "done", &tid]);
    assert!(ok, "{out}{err}");
    support::delegated::wait_stored(&pair.b, &task, "completed", "");
    pair.a
        .message_status(&id, &[format!("  host {B}: completed")]);
}

/// A lost `mailbox_stored` on either side: A's envelope and B's receipt are
/// each put again 35 s later (the same object, a fresh call), and B admits
/// the item once. No agent matches its address: the one receipt it has says
/// so (designs/messages-and-tasks.md §4.1).
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_PTY_FAULTS and ATEM_TEST_HOST_CLOCK hooks"
)]
fn a_lost_stored_on_either_side_is_put_again_and_applied_once() {
    let pair = Pair::start();
    let twice = |host: &Host, id: &str| host.put_ids().iter().filter(|p| *p == id).count() == 2;
    // A's side: B admits nothing meanwhile, so A's row waits for its own
    // retry (review L7: no race with B's receipt settling the row).
    private(&pair.b.faults().join("hold_admission"), "");
    pair.a.station().drop_stored(1);
    pair.b.station().drop_stored(1);
    let id = pair.send(1, "pair/host-b/ses-ab23cd45ef67", "HS_LOST");
    pair.a.within("A's put", || pair.a.put_ids().contains(&id));
    pair.a.clock.add_mono(RETRY_MS);
    pair.a
        .within("A's envelope put again", || twice(&pair.a, &id));
    // B's side: admitted once, its receipt's answer lost, put again 35 s
    // later on B's clock.
    std::fs::remove_file(pair.b.faults().join("hold_admission")).unwrap();
    pair.b
        .within("B's receipt put", || !pair.b.put_ids().is_empty());
    assert_eq!(pair.b.count("work", &format!("id='{id}'")), 1);
    let receipt = pair.b.put_ids()[0].clone();
    pair.b.clock.add_mono(RETRY_MS);
    pair.b
        .within("B's receipt put again", || twice(&pair.b, &receipt));
    pair.a
        .message_status(&id, &[format!("  host {B}: delivered (no agent running)")]);
    assert_eq!(
        pair.b.count("work", &format!("id='{id}'")),
        1,
        "admitted once"
    );
    assert!(
        pair.b.put_ids().iter().all(|put| *put == receipt),
        "one receipt: {:?}",
        pair.b.put_ids()
    );
}

/// SIGKILL of B after a request's admission committed (its task and the
/// receipt it owes with it) while the mailbox's done for it is still owed
/// (its answer lost): after B's restart the done goes again, A hears of the
/// task's status, no receipt is put twice, and B holds its task once.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_PTY_FAULTS and ATEM_TEST_HOST_CLOCK hooks"
)]
fn a_kill_of_the_receiving_host_after_admission_applies_once() {
    use std::os::unix::process::ExitStatusExt;
    let mut pair = Pair::start();
    private(&pair.b.faults().join("crash_after_admission_commit"), "");
    pair.b.station().drop_done_results(1);
    let id = pair.send(1, TO_B, "HS_ONCE");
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
    assert_eq!(pair.b.count("work", &format!("id='{id}'")), 1);
    assert!(pair.b.put_ids().is_empty(), "nothing put before the kill");
    assert_eq!(
        pair.b.count("receipts_owed", &format!("task_id='{id}'")),
        1,
        "its receipt, committed with the admission"
    );
    pair.b.start_again();
    pair.b.within("the owed done answered", || {
        pair.b.count("mailbox_dones", "1") == 0
    });
    let task = pair.b.task_of(&id);
    support::delegated::in_turn(&pair.b, &task, "HS_ONCE");
    pair.a
        .message_status(&id, &[format!("  host {B}: working")]);
    assert_eq!(pair.b.count("work", &format!("id='{id}'")), 1);
    let mut puts = pair.b.put_ids();
    let all = puts.len();
    puts.sort();
    puts.dedup();
    assert_eq!(puts.len(), all, "no receipt put twice");
    support::delegated::complete_turn(&pair.b, &task);
}

/// B's device list turns the shared project's `messaging` off (A's own
/// list doesn't have the entry yet; designs/projects.md §6): A's unstarted
/// task on B is Cancelled, `messaging off`, the one in its turn once its
/// turn is interrupted, and so is A's later envelope, never admitted
/// (`messaging_off`). The receipts are signed at a head A doesn't have: A
/// shows each once its own list has the entry.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_PTY_FAULTS and ATEM_TEST_HOST_CLOCK hooks"
)]
fn a_sender_whose_project_stops_messaging_is_refused_and_its_tasks_stopped() {
    let mut pair = Pair::start();
    let first = pair.send(1, TO_B, "HS_RUNNING");
    let t1 = pair.b.task_of(&first);
    support::delegated::in_turn(&pair.b, &t1, "HS_RUNNING");
    let second = pair.send(2, TO_B, "HS_UNSTARTED");
    let t2 = pair.b.task_of(&second);
    assert_eq!(support::delegated::escs(&pair.b), 0);
    pair.log
        .set_project_repos(PROJECT, &[A, B], false, Some(repos().repos_hash()));
    pair.b.station().set_log(&pair.log);
    support::delegated::wait_stored(&pair.b, &t2, "cancelled", "messaging off");
    pair.b.within("the running turn's Esc", || {
        support::delegated::escs(&pair.b) == 1
    });
    std::fs::write(pair.b.fake_dir().join("interrupt"), "").unwrap();
    support::delegated::wait_stored(&pair.b, &t1, "cancelled", "messaging off");
    let third = pair.send(3, TO_B, "HS_REFUSED");
    pair.b.within("A's envelope refused", || {
        pair.b.count("mailbox_refused", "reason='messaging_off'") == 1
    });
    assert_eq!(pair.b.count("work", &format!("id='{third}'")), 0);
    pair.a
        .message_status(&first, &[format!("  host {B}: working")]);
    pair.a.station().set_log(&pair.log);
    for id in [&first, &second, &third] {
        pair.a
            .message_status(id, &[format!("  host {B}: cancelled (messaging off)")]);
    }
    support::delegated::never_ran(&pair.b, &t2, "HS_UNSTARTED");
    assert_eq!(support::delegated::escs(&pair.b), 1, "one Esc");
    pair.b.gone();
}

/// A message with no host part goes to the project's other hosts
/// (designs/messages-and-tasks.md §3): B's agent takes it, which A's status
/// shows, never A's own. Its reply comes back as B's message to the session
/// that sent the first (§8).
#[test]
fn a_message_reaches_the_other_host_and_its_reply_comes_back() {
    let pair = Pair::start();
    let send = ["message", "send", "--to", PROJECT, "HS_NOTE"];
    let out = pair.a.agent(1, &send);
    assert_eq!(out["code"], 0, "{out}");
    let id = out["stdout"].as_str().unwrap().trim();
    let input = support::delegated::input;
    pair.b.within("A's message in B's agent", || {
        input(&pair.b).contains("HS_NOTE")
    });
    assert!(input(&pair.b).contains(&format!("Atem message {id} / workflow ")));
    pair.a.message_status(
        id,
        &[
            format!("{id}  message sent"),
            format!("  host {B}: consumed"),
        ],
    );
    let reply = pair.b.agent(1, &["message", "reply", id, "HS_ANSWERED"]);
    assert_eq!(reply["code"], 0, "{reply}");
    pair.a.within("B's reply in A's agent", || {
        input(&pair.a).contains("HS_ANSWERED")
    });
    assert!(!input(&pair.a).contains("HS_NOTE"), "its own message");
    let list = pair.a.agent(2, &["message", "list"]);
    let shown = list["stdout"].as_str().unwrap();
    let received = shown
        .lines()
        .find_map(|l| l.strip_suffix("  message received"));
    let status = pair
        .a
        .agent(3, &["message", "status", received.expect("the reply")]);
    let shown = status["stdout"].as_str().unwrap();
    assert!(shown.contains(&format!("\n  reply to {id}\n")), "{status}");
    for host in [&pair.a, &pair.b] {
        std::fs::write(host.fake_dir().join("complete"), "").unwrap();
    }
}

/// The built-in limit of 8 items per workflow bounds a chain across
/// hosts: B's agent, in the turn of A's task, sends back to A in that
/// task's workflow; the ninth send is refused at send, as stage 1 refuses
/// a local one.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_PTY_FAULTS and ATEM_TEST_HOST_CLOCK hooks"
)]
fn per_workflow_bounds_a_chain_across_hosts() {
    let pair = Pair::start();
    let id = pair.send(1, TO_B, "HS_CHAIN");
    let task = pair.b.task_of(&id);
    support::delegated::in_turn(&pair.b, &task, "HS_CHAIN");
    let send = |n: u32, text: &str| {
        pair.b.agent(
            n,
            &["message", "send", "--task", "--to", "pair/host-a", text],
        )
    };
    let back = send(1, "HS_BACK");
    assert_eq!(back["code"], 0, "{back}");
    for n in 2..=8 {
        let more = send(n, "HS_MORE");
        assert_eq!(more["code"], 0, "{more}");
    }
    let again = send(9, "HS_AGAIN");
    assert_ne!(again["code"], 0, "{again}");
    assert!(
        again["stderr"]
            .as_str()
            .unwrap()
            .contains("limit: 8 items per workflow"),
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
            "SELECT json_extract(record,'$.workflow_id') FROM outbox WHERE id=?1",
            [back["stdout"].as_str().unwrap().trim()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(sent, workflow, "the task's workflow");
    support::delegated::complete_turn(&pair.b, &task);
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
    ignore = "needs the debug ATEM_TEST_PTY_FAULTS and ATEM_TEST_HOST_CLOCK hooks"
)]
fn a_kill_after_the_list_commit_keeps_the_stamps_window() {
    let mut pair = Pair::start();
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
    let id = pair.send(1, TO_B, "HS_AFTER_THE_KILL");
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
    ignore = "needs the debug ATEM_TEST_PTY_FAULTS and ATEM_TEST_HOST_CLOCK hooks"
)]
fn a_routine_rotation_still_opens_mail_in_flight_to_the_old_key() {
    let mut pair = Pair::start();
    let old = kid_of_slot(&key_file(&pair.b)["current"]);
    let new = rotate_b(&mut pair, false);
    let file = key_file(&pair.b);
    assert_eq!(kid_of_slot(&file["previous"]), old, "{file}");
    assert!(file["previous"]["applied_d_ms"].is_u64(), "{file}");
    // In flight: A's list still names the old key.
    let id = pair.send(1, TO_B, "HS_OLD_KEY");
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
    let id = pair.send(2, TO_B, "HS_NEW_KEY");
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
    ignore = "needs the debug ATEM_TEST_PTY_FAULTS and ATEM_TEST_HOST_CLOCK hooks"
)]
fn a_retire_previous_rotation_refuses_mail_in_flight_to_the_old_key() {
    let mut pair = Pair::start();
    let old = kid_of_slot(&key_file(&pair.b)["current"]);
    let new = rotate_b(&mut pair, true);
    let file = key_file(&pair.b);
    assert!(file.get("previous").is_none(), "{file}");
    let record: Value = serde_json::from_slice(
        &std::fs::read(pair.b.sandbox.config().join("pairing/host_enc_generated")).unwrap(),
    )
    .unwrap();
    assert_eq!(record["retired"], json!([old]), "{record}");
    let id = pair.send(1, TO_B, "HS_REFUSED_OLD_KEY");
    pair.b.within("A's envelope refused", || {
        pair.b
            .count("mailbox_refused", "reason='enc_key_not_accepted'")
            == 1
    });
    assert_eq!(pair.b.count("work", &format!("id='{id}'")), 0, "no task");
    let kids = put_kids(&pair, &id);
    assert!(!kids.is_empty());
    assert!(kids.iter().all(|k| *k == old), "never re-sealed: {kids:?}");
    pair.a.station().set_log(&pair.log);
    let head = pair.log.log.head().seq;
    pair.a.within("A's list applies the rotation", || {
        list_head(&pair.a) == head
    });
    let id = pair.send(2, TO_B, "HS_NEW_KEY_AFTER");
    let task = pair.b.task_of(&id);
    support::delegated::in_turn(&pair.b, &task, "HS_NEW_KEY_AFTER");
    assert_eq!(put_kids(&pair, &id).first(), Some(&new));
    support::delegated::complete_turn(&pair.b, &task);
}
