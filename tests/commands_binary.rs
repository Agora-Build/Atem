//! The owner's commands (atem-session-v1.md §R9.19) in the real `atem
//! runtime` process: a temp profile with a pinned device list, the runtime's
//! link to a fake Astation, a session with a fake agent, and a manager and a
//! phone that are the shared core in the channel envelope on that link. A
//! command runs in the user's login shell with the temp HOME: it is read while
//! it runs, outlives its connection, is stopped, ends with the runtime and
//! with `atem config set commands off`, and leaves nothing of itself in the
//! log. The rules one by one are in `src/runtime/command_pass_tests.rs`.
#![cfg(target_os = "linux")]

mod support;

use atem_client::KeyProvider;
use atem_client::connect::{Attached, Event, Identity};
use serde_json::{Value, json};
use std::fs::File;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use support::astation::{FakeAstation, write_verified_pairing};
use support::r9::{Out, Router, client_ms, write_pin};
use support::r9log::{MAC, TestLog, auth, secret};
use support::{Sandbox, start_time, within};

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

    /// The next message of the owner's commands (or error) `wanted` accepts.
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
}

/// The switch, as `atem config show` has it.
fn shown(sandbox: &Sandbox) -> String {
    let (out, err, ok) = sandbox.atem(&["config", "show"]);
    assert!(ok, "{out}{err}");
    let mut lines = out.lines();
    let line = lines.find_map(|line| line.trim().strip_prefix("commands from Astation: "));
    line.expect("the switch").to_owned()
}

#[test]
fn the_owner_runs_commands_in_a_sessions_folder() {
    let sandbox = Sandbox::new();
    write_verified_pairing(&sandbox.config(), "acct", HOST, 1);
    let host_seed = secret("commands host seed");
    let mut log = TestLog::genesis("acct", &secret("commands astation"));
    log.add_host(HOST, 1, &host_seed);
    log.add_native("dev-phone", &["control", "view"]);
    write_pin(&sandbox.config(), &log, HOST, 1, &host_seed);
    let astation = FakeAstation::start();
    let _station = support::station::Online::unproved(&astation, &log, HOST, 1);
    let runtime = Runtime::start(&sandbox, &astation);
    let agent = sandbox.script("claude", "echo READY; exec cat");
    let agent = agent.to_str().unwrap();
    let launch = ["agent", "launch", "claude"];
    let mut frontend = sandbox.spawn(&launch, &sandbox.home, &[("CLAUDE_CLI_BIN", agent)]);
    frontend.shows("READY");
    let sid = frontend.detach();
    sandbox.track();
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
