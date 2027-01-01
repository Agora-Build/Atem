//! The owner's commands (atem-session-v1.md §R9.19) in the real `atem
//! runtime` process: a temp profile with a pinned device list, the runtime's
//! link to a fake Astation, a session with a fake agent, and a manager and a
//! phone that are the shared core in the channel envelope on that link. A
//! command runs in the user's login shell with the temp HOME: it is read while
//! it runs, outlives its connection, is stopped, ends with the runtime and
//! with `atem config set commands off`, and leaves nothing of itself in the
//! log. One that restarts the runtime goes on, and what a killed runtime left
//! ends with the next one's start. The rules one by one are in
//! `src/runtime/command_pass_tests.rs`.
//!
//! And a `!` command of the chat, which the agent runs, with a fake Claude and a
//! fake Codex that do what the real ones were seen to do: from its message to
//! its output and the answer, over a restart of the runtime, stopped, and beside a
//! question that Codex doesn't wait for. The rules are in
//! `src/runtime/chat_command_tests.rs`.
#![cfg(target_os = "linux")]

mod support;

use atem_client::KeyProvider;
use atem_client::connect::{Attached, Event, Identity};
use atem_client::session::wire;
use serde_json::{Value, json};
use std::fs::File;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use support::astation::{FakeAstation, write_verified_pairing};
use support::r9::{Out, Router, client_ms, write_pin};
use support::r9log::{MAC, TestLog, auth, secret};
use support::{Sandbox, python_ready, start_time, within};

const HOST: &str = "host-commands";
const WAIT: Duration = Duration::from_secs(60);

/// The runtime of the sandbox; killed when the test ends.
struct Runtime(Child);

impl Runtime {
    fn start(sandbox: &Sandbox, astation: &FakeAstation) -> Self {
        let log = sandbox.dir.path().join("runtime.log");
        let log = File::options().create(true).append(true).open(log).unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_atem"))
            .arg("runtime")
            .env_clear()
            .envs(sandbox.env())
            .env("ASTATION_RELAY_URL", &astation.url)
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap();
        within("the runtime to listen", || {
            sandbox.config().join("runtime.socket").exists()
        });
        Self(child)
    }

    /// An orderly stop.
    fn stop(mut self) {
        unsafe { libc::kill(self.0.id() as libc::pid_t, libc::SIGTERM) };
        assert!(self.0.wait().unwrap().success());
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// One device's channel, and what came on it that no step took yet.
struct Dev {
    handle: &'static str,
    device: &'static str,
    a: Attached,
    inbox: Vec<Value>,
}

impl Dev {
    fn connect(
        router: &mut Router,
        log: &TestLog,
        handle: &'static str,
        device: &'static str,
    ) -> Self {
        // Inits are answered one a second per link (§R9.7a).
        std::thread::sleep(Duration::from_millis(1_100));
        let identity = Identity::native(device, auth(device));
        let mut a = router.connect(handle, log, HOST, &identity).unwrap();
        router.list(handle, &mut a);
        Self {
            handle,
            device,
            a,
            inbox: Vec::new(),
        }
    }

    /// The next message `wanted` accepts.
    fn wait(&mut self, router: &mut Router, wanted: impl Fn(&Value) -> bool) -> Value {
        let start = Instant::now();
        loop {
            if let Some(at) = self.inbox.iter().position(&wanted) {
                return self.inbox.remove(at);
            }
            assert!(start.elapsed() < WAIT, "{}: {:?}", self.handle, self.inbox);
            let Out::Frame(frame) = router.next(self.handle) else {
                panic!("{} was closed", self.handle);
            };
            for event in self.a.on_frame(&frame, client_ms()).unwrap() {
                self.inbox.extend(match event {
                    Event::Family(family) => family.data,
                    Event::Error(e) => {
                        Some(json!({"re": e.re, "code": e.code, "detail": e.detail}))
                    }
                    Event::Session(message) => {
                        let message = wire::to_value(&wire::Envelope::Session(message));
                        Some(message["data"].clone())
                    }
                    _ => None,
                });
            }
        }
    }

    fn answer(&mut self, router: &mut Router, (id, frame): (String, Vec<u8>)) -> Value {
        router.frame(self.handle, &frame);
        self.wait(router, |data| data["re"] == *id)
    }

    /// What the host says of its switch, unasked.
    fn told(&mut self, router: &mut Router) -> bool {
        let told = |data: &Value| data["op"] == "commands" && data.get("re").is_none();
        self.wait(router, told)["on"].as_bool().unwrap()
    }

    fn turn_on(&mut self, router: &mut Router, log: &TestLog) {
        let request = self.a.commands_on_request(&log.log, client_ms()).unwrap();
        let signature = log.keys.sign(&auth(self.device), request.signing_input());
        let signed = request.finish(&signature.unwrap()).unwrap();
        let sent = self.a.send_commands_set(Some(&signed), client_ms());
        assert_eq!(self.answer(router, sent.unwrap())["on"], true);
    }

    /// Signs and sends `text`: the answer.
    fn run(&mut self, router: &mut Router, log: &TestLog, sid: &str, text: &str) -> Value {
        let request = (self.a.command_run_request(&log.log, sid, text, client_ms())).unwrap();
        let signature = log.keys.sign(&auth(self.device), request.signing_input());
        let signed = request.finish(&signature.unwrap()).unwrap();
        let sent = self.a.send_command_run(&signed, client_ms());
        self.answer(router, sent.unwrap())
    }

    fn open(&mut self, router: &mut Router, sid: &str) -> Vec<Value> {
        let sent = self.a.send_command_open(Some(sid), client_ms()).unwrap();
        let answer = self.answer(router, sent);
        answer["runs"].as_array().expect("runs").clone()
    }

    fn read(&mut self, router: &mut Router, sid: &str, run: &Value) -> String {
        let run_id = run["run_id"].as_str().unwrap();
        let sent = self.a.send_command_read(sid, run_id, 0, client_ms());
        let answer = self.answer(router, sent.unwrap());
        answer["text"].as_str().expect("text").to_owned()
    }

    /// Waits for the event that says how `run` ended.
    fn ends(&mut self, router: &mut Router, run: &Value) -> Value {
        let ended = |data: &Value| {
            data["op"] == "command"
                && data["run"]["run_id"] == run["run_id"]
                && data["run"]["state"] != "running"
        };
        self.wait(router, ended)["run"].clone()
    }

    /// Opens a chat on `sid`: the state it says, and its messages.
    fn open_chat(&mut self, router: &mut Router, sid: &str) -> (Value, Vec<Value>) {
        let binding = self.a.binding(sid, client_ms()).unwrap();
        let open = json!({"type": "agentChat", "data": {"v": 1, "op": "open",
            "conversationId": format!("c-{}", self.handle), "agentId": sid, "binding": binding}});
        let frame = self.a.send(&open, client_ms()).unwrap();
        router.frame(self.handle, &frame);
        let opened = self.wait(router, |data| data["op"] == "opened");
        self.wait(router, |data| data["op"] == "history_end");
        let (page, rest) = (self.inbox.drain(..)).partition(|data| data["history"] == true);
        self.inbox = rest;
        (opened["status"]["state"].clone(), page)
    }

    /// `text` confirmed and sent as a message: the request's id and the answer.
    fn bang(
        &mut self,
        router: &mut Router,
        log: &TestLog,
        sid: &str,
        text: &str,
    ) -> (String, Value) {
        let request = (self
            .a
            .chat_command_request(&log.log, sid, text, client_ms()))
        .unwrap();
        let signature = log.keys.sign(&auth(self.device), request.signing_input());
        let id = request.statement().run_id.clone();
        let signed = request.finish(&signature.unwrap()).unwrap();
        let sent = self.a.submit_chat_command(&signed, client_ms()).unwrap();
        (id, self.answer(router, sent))
    }

    /// The final receipt of `request_id`: its state and its detail.
    fn settled(&mut self, router: &mut Router, request_id: &str) -> [Value; 2] {
        let settled = |data: &Value| {
            let state = data["state"].as_str().unwrap_or_default();
            data["op"] == "receipt"
                && data["request_id"] == request_id
                && !["accepted", "executing"].contains(&state)
        };
        let receipt = self.wait(router, settled);
        [receipt["state"].clone(), receipt["detail"].clone()]
    }

    /// The next version of the message of `request_id` that `is` accepts.
    fn message(
        &mut self,
        router: &mut Router,
        request_id: &str,
        is: impl Fn(&Value) -> bool,
    ) -> Value {
        self.wait(router, |data| {
            data["op"] == "message" && data["requestId"] == request_id && is(data)
        })
    }

    fn is(&mut self, router: &mut Router, state: &str) {
        self.wait(router, |data| {
            data["op"] == "status" && data["state"] == state
        });
    }

    /// How the turn of `request_id` ended.
    fn over(&mut self, router: &mut Router, request_id: &str) -> Value {
        let over = |data: &Value| data["op"] == "complete" && data["requestId"] == request_id;
        self.wait(router, over)["outcome"].clone()
    }
}

/// The switch, as `atem config show` has it.
fn shown(sandbox: &Sandbox) -> String {
    let (out, err, ok) = sandbox.atem(&["config", "show"]);
    assert!(ok, "{out}{err}");
    let mut lines = out.lines();
    let line = lines.find_map(|line| line.trim().strip_prefix("commands from Astation: "));
    line.expect("the switch").to_owned()
}

/// A paired host with its device list: the Mac and a phone.
fn paired() -> (Sandbox, TestLog, FakeAstation) {
    let sandbox = Sandbox::new();
    write_verified_pairing(&sandbox.config(), "acct", HOST, 1);
    let host_seed = secret("commands host seed");
    let mut log = TestLog::genesis("acct", &secret("commands astation"));
    log.add_host(HOST, 1, &host_seed);
    log.add_native("dev-phone", &["control", "view"]);
    write_pin(&sandbox.config(), &log, HOST, 1, &host_seed);
    (sandbox, log, FakeAstation::start())
}

/// A session with a fake agent.
fn session(sandbox: &Sandbox) -> String {
    let agent = sandbox.script("claude", "echo READY; exec cat");
    let agent = agent.to_str().unwrap();
    let launch = ["agent", "launch", "claude"];
    let mut frontend = sandbox.spawn(&launch, &sandbox.home, &[("CLAUDE_CLI_BIN", agent)]);
    frontend.shows("READY");
    let sid = frontend.detach();
    sandbox.track();
    sid
}

/// A session of the fake Claude or the fake Codex, each with its input box, ready
/// for a message, and the directory that its test speaks to it with.
fn boxed_agent(sandbox: &Sandbox, program: &str) -> (String, PathBuf) {
    let (fake, bin) = match program {
        "claude" => ("approvals/fake-agent.py", "CLAUDE_CLI_BIN"),
        _ => ("chat/fake-codex.py", "CODEX_CLI_BIN"),
    };
    let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let (fake, ctl) = (fixtures.join(fake), sandbox.dir.path().join("agent"));
    let codex_home = sandbox.dir.path().join("codex-home");
    std::fs::create_dir(&ctl).unwrap();
    File::create(ctl.join("box")).unwrap();
    let env = [
        (bin, fake.to_str().unwrap()),
        ("FAKE_DIR", ctl.to_str().unwrap()),
        ("CODEX_HOME", codex_home.to_str().unwrap()),
    ];
    let launch = ["agent", "launch", program];
    let mut frontend = sandbox.spawn(&launch, &sandbox.home, &env);
    // Claude's box is there once its last line is.
    let shows = match program {
        "claude" => "? for shortcuts",
        _ => "Ask Codex",
    };
    within("its box", || frontend.text().contains(shows));
    if program == "codex" {
        // It says nothing of itself before its first prompt.
        frontend.send(b"hello\r");
        within("its first turn", || {
            did(&ctl).contains("prompt turn-1 hello")
        });
        File::create(ctl.join("complete")).unwrap();
        within("its end", || did(&ctl).contains("completed turn-1"));
    }
    let sid = frontend.detach();
    sandbox.track();
    (sid, ctl)
}

/// What the fake agent did, a line each.
fn did(ctl: &std::path::Path) -> String {
    std::fs::read_to_string(ctl.join("events")).unwrap_or_default()
}

/// The marks of the commands that run.
fn marks(sandbox: &Sandbox) -> usize {
    let marks = std::fs::read_dir(sandbox.config().join("runtime/commands"));
    marks.map_or(0, |marks| marks.count())
}

#[test]
fn the_owner_runs_commands_in_a_sessions_folder() {
    let (sandbox, log, astation) = paired();
    let _station = support::station::Online::unproved(&astation, &log, HOST, 1);
    let runtime = Runtime::start(&sandbox, &astation);
    let sid = session(&sandbox);
    let mut router = Router::new(&astation);
    let router = &mut router;
    let mut mac = Dev::connect(router, &log, "mac", MAC);
    let mut phone = Dev::connect(router, &log, "phone", "dev-phone");

    // Off until a manager turns it on.
    assert_eq!(shown(&sandbox), "off");
    assert!(!phone.told(router));
    let refused = phone.run(router, &log, &sid, "echo x");
    assert_eq!(refused["detail"], "commands are off on this host");
    let (_, err, ok) = sandbox.atem(&["config", "set", "commands", "on"]);
    assert!(!ok && err.contains("Astation"), "{err}");
    mac.turn_on(router, &log);
    assert!(phone.told(router));
    assert_eq!(shown(&sandbox), "on");

    // Read while it runs, in the session's folder; then the connection goes.
    let go = sandbox.home.join("go");
    let text = "echo out-$((6 * 7)); echo $PWD >&2; until [ -e go ]; do sleep 0.05; done; echo end";
    assert!(phone.open(router, &sid).is_empty());
    let run = phone.run(router, &log, &sid, text)["run"].clone();
    assert_eq!(run["state"], "running");
    let printed = |data: &Value| data["run"]["size"].as_u64().is_some_and(|size| size > 7);
    phone.wait(router, printed);
    let home = sandbox.home.canonicalize().unwrap();
    let first = format!("out-42\n{}\n", home.display());
    assert_eq!(phone.read(router, &sid, &run), first);
    router.close("phone");
    let mut phone = Dev::connect(router, &log, "phone-2", "dev-phone");
    let runs = phone.open(router, &sid);
    assert_eq!((runs.len(), &runs[0]["run_id"]), (1, &run["run_id"]));
    assert_eq!(runs[0]["state"], "running");
    File::create(&go).unwrap();
    let ended = phone.ends(router, &run);
    assert_eq!(
        (&ended["state"], &ended["exit_code"]),
        (&json!("exited"), &json!(0))
    );
    assert_eq!(phone.read(router, &sid, &run), first + "end\n");

    // One of Atem's own commands that need to know who calls says where it runs.
    let atem = env!("CARGO_BIN_EXE_atem");
    let text = format!("export ATEM_SERVICE=off; {atem} message directory");
    let run = phone.run(router, &log, &sid, &text)["run"].clone();
    assert_ne!(phone.ends(router, &run)["exit_code"], 0);
    let said = phone.read(router, &sid, &run);
    assert!(said.contains("CMD tab; run it in a terminal"), "{said}");

    // Each way a command is ended, its processes with it.
    let pid_file = sandbox.home.join("pid");
    let long = |phone: &mut Dev, router: &mut Router| {
        let _ = std::fs::remove_file(&pid_file);
        let text = "sleep 600 & echo $! > pid; wait";
        let run = phone.run(router, &log, &sid, text)["run"].clone();
        let pid = || std::fs::read_to_string(&pid_file).ok()?.trim().parse().ok();
        within("the command's own process", || pid().is_some());
        let pid: u32 = pid().unwrap();
        assert!(start_time(pid).is_some());
        (run, pid)
    };
    let (run, pid) = long(&mut phone, router);
    let run_id = run["run_id"].as_str().unwrap();
    let sent = phone.a.send_command_stop(&sid, run_id, client_ms());
    phone.answer(router, sent.unwrap());
    assert_eq!(phone.ends(router, &run)["state"], "stopped");
    within("its process to end", || start_time(pid).is_none());

    let (run, pid) = long(&mut phone, router);
    let (out, err, ok) = sandbox.atem(&["config", "set", "commands", "off"]);
    assert!(ok, "{out}{err}");
    assert_eq!(phone.ends(router, &run)["state"], "stopped");
    within("its process to end", || start_time(pid).is_none());
    // On, as it was told when it came, and off now.
    assert!(phone.told(router) && !phone.told(router));
    assert_eq!(shown(&sandbox), "off");
    let refused = phone.run(router, &log, &sid, "echo x");
    assert_eq!(refused["detail"], "commands are off on this host");

    mac.turn_on(router, &log);
    let (run, pid) = long(&mut phone, router);
    runtime.stop();
    assert!(start_time(pid).is_none(), "it ends with the runtime");
    let _runtime = Runtime::start(&sandbox, &astation);
    let router = &mut Router::new(&astation);
    let mut phone = Dev::connect(router, &log, "phone-3", "dev-phone");
    assert!(phone.told(router), "the switch is kept");
    assert!(phone.open(router, &sid).is_empty(), "the runs aren't");
    let again = phone.run(router, &log, &sid, "echo again")["run"].clone();
    assert_eq!(phone.ends(router, &again)["state"], "exited");

    let written = std::fs::read_to_string(sandbox.dir.path().join("runtime.log")).unwrap();
    let id = run["run_id"].as_str().unwrap();
    assert!(written.contains(&format!("command {id} of dev-phone: stopped")));
    for private in ["out-42", "sleep 600", "echo again", home.to_str().unwrap()] {
        assert!(
            !written.contains(private),
            "{private} in the log:\n{written}"
        );
    }
}

/// `atem runtime restart` as a command ends every other command but not its
/// own, which starts the next runtime and goes on to its end.
#[test]
fn a_command_restarts_the_runtime_and_goes_on() {
    let (sandbox, log, astation) = paired();
    let _station = support::station::Online::unproved(&astation, &log, HOST, 1);
    let mut runtime = Runtime::start(&sandbox, &astation);
    let (sid, other) = (session(&sandbox), session(&sandbox));
    let mut router = Router::new(&astation);
    let router = &mut router;
    let mut mac = Dev::connect(router, &log, "mac", MAC);
    mac.turn_on(router, &log);
    let file = |name: &str| sandbox.home.join(name);
    let read = |name: &str| {
        std::fs::read_to_string(file(name))
            .ok()?
            .trim()
            .parse()
            .ok()
    };
    let long = "sleep 600 & echo $! > pid; wait";
    mac.run(router, &log, &other, long);
    within("the other command", || read("pid").is_some());
    let other: u32 = read("pid").unwrap();

    // It goes on well after the next runtime started.
    let atem = env!("CARGO_BIN_EXE_atem");
    let text = format!(
        "export ATEM_SERVICE=off ASTATION_RELAY_URL={}; \
         {atem} runtime restart && echo 1 > restarted; sleep 1; echo 1 > after",
        astation.url
    );
    let run = mac.run(router, &log, &sid, &text)["run"].clone();
    assert_eq!(run["state"], "running");
    within("the restart", || file("restarted").exists());
    let old = runtime.0.id();
    assert!(runtime.0.wait().unwrap().success());
    let new = sandbox.runtime_pid().expect("the next runtime");
    sandbox.track();
    assert_ne!(new, old);
    assert!(start_time(other).is_none(), "the other one ends");
    let sessions = sandbox.list();
    assert!(
        sessions.iter().any(|row| row.contains(&sid)),
        "{sessions:?}"
    );
    within("the command's end", || file("after").exists());
    assert_eq!(marks(&sandbox), 0);
    assert_eq!(sandbox.runtime_pid(), Some(new));
}

/// A runtime that was killed ends nothing. The next one does.
#[test]
fn what_a_killed_runtime_left_ends_with_the_next_start() {
    let (sandbox, log, astation) = paired();
    let _station = support::station::Online::unproved(&astation, &log, HOST, 1);
    let mut runtime = Runtime::start(&sandbox, &astation);
    let sid = session(&sandbox);
    let mut router = Router::new(&astation);
    let router = &mut router;
    let mut mac = Dev::connect(router, &log, "mac", MAC);
    mac.turn_on(router, &log);
    let pids = sandbox.home.join("pids");
    // The second one in a process group of its own.
    let text = "sleep 600 & echo $$ $! > pids; timeout 1h sleep 600 & echo $! >> pids; wait";
    mac.run(router, &log, &sid, text);
    let read = || -> Vec<u32> {
        let text = std::fs::read_to_string(&pids).unwrap_or_default();
        let pids = text.split_whitespace();
        pids.map(|pid| pid.parse().unwrap()).collect()
    };
    within("the command's processes", || read().len() == 3);
    assert_eq!(marks(&sandbox), 1);
    runtime.0.kill().unwrap();
    runtime.0.wait().unwrap();
    std::thread::sleep(Duration::from_millis(200));
    assert!(read().iter().all(|pid| start_time(*pid).is_some()));

    let _runtime = Runtime::start(&sandbox, &astation);
    within("their end", || {
        read().iter().all(|pid| start_time(*pid).is_none())
    });
    within("no mark", || marks(&sandbox) == 0);
}

/// Claude answers in the command's turn and tells no exit code.
#[test]
fn claude_runs_a_command_of_the_chat() {
    a_command_of_the_chat("claude");
}

/// Codex tells the exit code and doesn't answer.
#[test]
fn codex_runs_a_command_of_the_chat() {
    a_command_of_the_chat("codex");
}

fn a_command_of_the_chat(program: &str) {
    python_ready();
    let (sandbox, log, astation) = paired();
    let settings = sandbox.config().join("config.toml");
    std::fs::write(settings, "[codex]\nhooks = true\n").unwrap();
    let _station = support::station::Online::unproved(&astation, &log, HOST, 1);
    let runtime = Runtime::start(&sandbox, &astation);
    let (sid, ctl) = boxed_agent(&sandbox, program);
    let router = &mut Router::new(&astation);
    let mut mac = Dev::connect(router, &log, "mac", MAC);
    let mut phone = Dev::connect(router, &log, "phone", "dev-phone");
    phone.open_chat(router, &sid);
    let (_, refused) = phone.bang(router, &log, &sid, "!echo x");
    assert_eq!(refused["detail"], "commands are off on this host");
    mac.turn_on(router, &log);

    // Its message and the state are there while it runs, and after a restart.
    let text = "!echo out-$((6 * 7)); until [ -e go ]; do sleep 0.05; done; echo end";
    let (id, answer) = phone.bang(router, &log, &sid, text);
    assert_eq!(answer["state"], "accepted", "{answer}");
    let typed = [json!("completed"), json!("sent as a command")];
    assert_eq!(phone.settled(router, &id), typed);
    let message = phone.message(router, &id, |_| true);
    let (command, shown) = (&message["command"], &message["parts"][0]["markdown"]);
    assert_eq!((command, shown), (&json!(true), &json!(text)));
    phone.is(router, "working");
    within("the command", || did(&ctl).contains(text));
    let (_, busy) = phone.bang(router, &log, &sid, "!echo x");
    let why = "the agent is busy; wait for the current turn to finish";
    assert_eq!(
        (&busy["code"], &busy["detail"]),
        (&json!("busy"), &json!(why))
    );

    runtime.stop();
    let _runtime = Runtime::start(&sandbox, &astation);
    let router = &mut Router::new(&astation);
    let mut phone = Dev::connect(router, &log, "phone-2", "dev-phone");
    let (state, page) = phone.open_chat(router, &sid);
    let of_id = page.iter().filter(|data| data["requestId"] == *id);
    let [again] = of_id.collect::<Vec<_>>()[..] else {
        panic!("{page:?}")
    };
    assert_eq!(
        (&state, &again["messageId"]),
        (&json!("working"), &message["messageId"])
    );
    assert_eq!(again["parts"].as_array().unwrap().len(), 1, "{again}");
    assert_eq!(queried(&mut phone, router, &sid, &id), typed);

    File::create(sandbox.home.join("go")).unwrap();
    let whole = phone.message(router, &id, |data| data["parts"][1]["kind"] == "output");
    assert_eq!(whole["messageId"], message["messageId"]);
    let output = &whole["parts"][1];
    let printed = output["text"].as_str().unwrap();
    assert_eq!(printed.trim_end(), "out-42\nend");
    match program {
        "claude" => {
            assert!(output["exit_code"].is_null(), "{output}");
            File::create(ctl.join("complete")).unwrap();
        }
        _ => assert_eq!(output["exit_code"], 0),
    }
    assert_eq!(phone.over(router, &id), "done");
    phone.is(router, "ready");

    // Stopped, it leaves nothing in the agent's input.
    let text = "!exec sleep 600";
    let (id, answer) = phone.bang(router, &log, &sid, text);
    assert_eq!(answer["state"], "accepted", "{answer}");
    assert_eq!(phone.settled(router, &id), typed);
    phone.is(router, "working");
    // A message waits on the host: a Stop would leave it in the agent's box. A
    // `/` command never waits, so it is refused.
    let mut sends = |phone: &mut Dev, text: &str| {
        let (id, deliver) = (uuid::Uuid::new_v4().to_string(), Some(wire::Deliver::Queue));
        let sent = (phone.a).submit_prompt(&sid, &id, text, &[], deliver, client_ms());
        let answer = phone.answer(router, sent.unwrap());
        assert_eq!(answer["state"], "accepted", "{answer}");
        id
    };
    let slash = sends(&mut phone, "/status");
    let said = sends(&mut phone, "hello");
    assert_eq!(
        phone.settled(router, &slash),
        [json!("rejected"), json!(why)]
    );
    phone.wait(router, |data| {
        data["op"] == "waiting" && data["requestId"] == *said
    });
    let stop = uuid::Uuid::new_v4().to_string();
    let binding = phone.a.binding(&sid, client_ms()).unwrap();
    let interrupt = json!({"type": "session", "data": {"v": 1, "op": "submit",
        "id": uuid::Uuid::new_v4().to_string(), "binding": binding, "request_id": stop,
        "kind": "interrupt", "payload": {}}});
    let frame = phone.a.send(&interrupt, client_ms()).unwrap();
    router.frame(phone.handle, &frame);
    assert_eq!(phone.settled(router, &stop)[0], "completed");
    assert_eq!(phone.over(router, &id), "interrupted");
    phone.is(router, "ready");
    // It goes by itself, and alone.
    let hello = phone.message(router, &said, |_| true);
    assert_eq!(hello["parts"][0]["markdown"], "hello", "{hello}");
    let ended = if program == "claude" {
        "emptied"
    } else {
        "interrupted "
    };
    let before = did(&ctl);
    let mut before = before.lines().filter(|line| !line.starts_with("input "));
    assert!(before.any(|line| line.starts_with(ended)), "{}", did(&ctl));
    if program == "codex" {
        let aborted = |data: &Value| data["parts"][1]["text"] == "command aborted by user";
        let message = phone.message(router, &id, aborted);
        assert!(message["parts"][1]["exit_code"].is_null(), "{message}");
    }
    File::create(ctl.join("complete")).unwrap();
    let done = [json!("completed"), json!("done")];
    assert_eq!(phone.settled(router, &said), done);

    let written = std::fs::read_to_string(sandbox.dir.path().join("runtime.log")).unwrap();
    for private in ["out-42", "until [", "sleep 600", "aborted by user"] {
        assert!(
            !written.contains(private),
            "{private} in the log:\n{written}"
        );
    }
}

/// A question Codex doesn't wait for has a card for up to a day, and is in no
/// command's way.
#[test]
fn a_command_runs_beside_a_question_codex_doesnt_wait_for() {
    python_ready();
    let (sandbox, log, astation) = paired();
    let settings = sandbox.config().join("config.toml");
    std::fs::write(settings, "[codex]\nhooks = true\n").unwrap();
    let _station = support::station::Online::unproved(&astation, &log, HOST, 1);
    let _runtime = Runtime::start(&sandbox, &astation);
    let (sid, ctl) = boxed_agent(&sandbox, "codex");
    let router = &mut Router::new(&astation);
    let mut mac = Dev::connect(router, &log, "mac", MAC);
    let mut phone = Dev::connect(router, &log, "phone", "dev-phone");
    phone.open_chat(router, &sid);
    mac.turn_on(router, &log);

    let id = uuid::Uuid::new_v4().to_string();
    let sent = (phone.a).submit_prompt(&sid, &id, "go on", &[], None, client_ms());
    let answer = phone.answer(router, sent.unwrap());
    assert_eq!(answer["state"], "accepted", "{answer}");
    within("its turn", || did(&ctl).contains("prompt turn-2 go on"));
    let asks = json!({"questions": [{"title": "Which drink?", "options": ["Tea", "Coffee"]}]});
    std::fs::write(ctl.join("asks"), asks.to_string()).unwrap();
    std::fs::rename(ctl.join("asks"), ctl.join("later-1.json")).unwrap();
    let card = phone.wait(router, |data| data["op"] == "approval_request");
    assert_eq!(card["tool"], "request_user_input_async", "{card}");
    let why = "the agent is busy; wait for the current turn to finish";
    let (_, busy) = phone.bang(router, &log, &sid, "!echo x");
    assert_eq!(busy["detail"], why, "{busy}");
    File::create(ctl.join("complete")).unwrap();
    assert_eq!(phone.over(router, &id), "done");

    let (id, answer) = phone.bang(router, &log, &sid, "!echo x");
    assert_eq!(answer["state"], "accepted", "{answer}");
    assert_eq!(phone.over(router, &id), "done");
    let closed = |data: &Value| data["op"] == "approval_closed";
    assert!(!phone.inbox.iter().any(closed), "{:?}", phone.inbox);
}

/// What `receipt_query` says of `request_id`: its state and its detail.
fn queried(phone: &mut Dev, router: &mut Router, sid: &str, request_id: &str) -> [Value; 2] {
    let ids = [request_id.to_owned()];
    let sent = phone.a.receipt_query(sid, &ids, client_ms(), None).unwrap();
    let answer = phone.answer(router, sent);
    let receipt = &answer["receipts"][0];
    [receipt["state"].clone(), receipt["detail"].clone()]
}
