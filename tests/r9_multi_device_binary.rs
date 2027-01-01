//! Several devices at once (atem-session-v1.md §R9.10) in the real
//! `atem runtime` process: a temp profile with a pinned device list, the
//! runtime's link to a fake Astation, a fake Claude Code
//! (`tests/fixtures/approvals/fake-agent.py`: chat hooks, a transcript and
//! the real PermissionRequest hook), and clients that are the shared core
//! (`atem_client::connect`) in the channel envelope on that link: the Mac
//! (the genesis member, labelled `direct`), a phone
//! (native, through the relay), a bot (a service with `prompt` and `view`
//! only) and a browser (a phone-issued `view` grant). Also a device's
//! commands of the agent's own and the menu one opens, and Claude's questions
//! and plans: answered from an app and in the terminal, and over a restart of
//! the runtime.
#![cfg(target_os = "linux")]

mod support;

use atem_client::connect::{Attached, Event as CEvent, Identity};
use serde_json::{Value, json};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use support::astation::{
    ASTATION, AuthReply, Ceremony, Event, FakeAstation, authenticated, write_unverified_trust,
    write_verified_pairing, write_verified_trust,
};
use support::r9::{Out, Router, client_ms, write_pin};
use support::r9log::{self, MAC, TestLog, auth, secret};
use support::{Sandbox, within};

const ACCOUNT: &str = "acct-md";
const HOST: &str = "host-md";
/// The longest a "wait until" helper waits. A passing run never gets near it;
/// a slow runner (the Intel macOS CI one takes ~340 s for ~45 s of tests) needs
/// the slack, and a hung test still ends.
const WAIT: Duration = Duration::from_secs(60);

struct Rig {
    sandbox: Sandbox,
    astation: FakeAstation,
    /// The host's own Station, online: a paired host reads its control
    /// feed, and admits a service only once it has.
    _station: support::station::Online,
    runtime: Option<Child>,
    log: TestLog,
    /// The workers' PTY write faults (`ATEM_TEST_PTY_FAULTS`): `hold`.
    faults: PathBuf,
}

impl Rig {
    /// A verified pairing as `HOST` and its device list: the Mac (genesis),
    /// this host, a phone (control) and a bot (prompt and view, an hour).
    fn new() -> Rig {
        Self::with(|_| {})
    }

    /// [`Rig::new`] with more entries in the device list.
    fn with(more: impl FnOnce(&mut TestLog)) -> Rig {
        let sandbox = Sandbox::new();
        write_verified_pairing(&sandbox.config(), ACCOUNT, HOST, 1);
        let host_seed = secret("multi-device host seed");
        let mut log = TestLog::genesis(ACCOUNT, &secret("multi-device astation"));
        log.add_host(HOST, 1, &host_seed);
        log.add_native("dev-phone", &["control", "view"]);
        log.add_service(
            "svc-bot",
            &[HOST],
            None,
            &["prompt", "view"],
            r9log::host_now().wall_ms + 3_600_000,
        );
        more(&mut log);
        write_pin(&sandbox.config(), &log, HOST, 1, &host_seed);
        let faults = sandbox.dir.path().join("pty-faults");
        std::fs::create_dir_all(&faults).unwrap();
        let astation = FakeAstation::start();
        let station = support::station::Online::unproved(&astation, &log, HOST, 1);
        let mut rig = Rig {
            sandbox,
            astation,
            _station: station,
            runtime: None,
            log,
            faults,
        };
        rig.start();
        support::station::Online::checked(&rig.sandbox);
        rig
    }

    fn start(&mut self) {
        let log = std::fs::File::create(self.sandbox.dir.path().join("runtime.log")).unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_atem"))
            .arg("runtime")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.sandbox.home)
            .env("ATEM_SERVICE", "off")
            .env("XDG_RUNTIME_DIR", &self.sandbox.run)
            .env("ASTATION_RELAY_URL", &self.astation.url)
            .env("ATEM_TEST_PTY_FAULTS", &self.faults)
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap();
        self.runtime = Some(child);
        let config = self.sandbox.config();
        within("the runtime to listen", || {
            config.join("runtime.socket").exists()
        });
    }

    /// Ends the runtime. Its workers go on.
    fn stop(&mut self) {
        let mut child = self.runtime.take().unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
    }

    fn runtime_log(&self) -> String {
        std::fs::read_to_string(self.sandbox.dir.path().join("runtime.log")).unwrap_or_default()
    }

    /// A Claude session running the fake agent, detached: its id and the
    /// fake's control directory.
    fn agent(&self) -> (String, PathBuf) {
        let fake = self.sandbox.dir.path().join("fake");
        std::fs::create_dir_all(&fake).unwrap();
        let script = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/approvals/fake-agent.py");
        let mut perms = std::fs::metadata(&script).unwrap().permissions();
        if perms.mode() & 0o111 != 0o111 {
            perms.set_mode(0o755);
            std::fs::set_permissions(&script, perms).unwrap();
        }
        let mut frontend = self.sandbox.spawn(
            &["agent", "launch", "claude"],
            &self.sandbox.home,
            &[
                ("CLAUDE_CLI_BIN", script.to_str().unwrap()),
                ("FAKE_DIR", fake.to_str().unwrap()),
            ],
        );
        agent_event(&fake, "started");
        let sid = frontend.detach();
        self.sandbox.track();
        (sid, fake)
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.faults.join("hold"));
        if let Some(mut child) = self.runtime.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Waits until the fake agent's events show `line`.
fn agent_event(fake: &Path, line: &str) {
    let events = fake.join("events");
    within(&format!("the agent's {line:?}"), || {
        std::fs::read_to_string(&events)
            .unwrap_or_default()
            .lines()
            .any(|l| l.trim_end() == line)
    });
}

/// Waits until the fake agent's terminal delivered `text`.
fn agent_input(fake: &Path, text: &str) {
    let input = fake.join("input");
    within(&format!("the agent to read {text:?}"), || {
        String::from_utf8_lossy(&std::fs::read(&input).unwrap_or_default()).contains(text)
    });
}

/// The fake agent's next tool call `n` needing permission.
fn ask(fake: &Path, n: u32) {
    let input = json!({"command": "npm test", "description": "run the tests"});
    ask_for(fake, n, "Bash", input);
}

/// The fake agent's next call `n`, of `tool`.
fn ask_for(fake: &Path, n: u32, tool: &str, input: Value) {
    let request = json!({"tool_name": tool, "tool_input": input});
    let tmp = fake.join(format!("tmp-ask-{n}"));
    std::fs::write(&tmp, request.to_string()).unwrap();
    std::fs::rename(&tmp, fake.join(format!("ask-{n}.json"))).unwrap();
}

/// Claude's question `n`: one drink, and what goes in it.
fn ask_tea(fake: &Path, n: u32) {
    let options = |labels: &[&str]| -> Vec<Value> {
        let option = |l: &&str| json!({"label": l, "description": format!("Pick {l}")});
        labels.iter().map(option).collect()
    };
    let questions = json!([
        {"header": "Drink", "question": "Tea or coffee?", "multiSelect": false,
         "options": options(&["Tea", "Coffee"])},
        {"header": "Add-ins", "question": "What goes in it?", "multiSelect": true,
         "options": options(&["Milk", "Sugar", "Lemon"])}]);
    ask_for(fake, n, "AskUserQuestion", json!({"questions": questions}));
}

/// The decision that the fake agent's hook `n` printed.
fn decided(fake: &Path, n: u32) -> Value {
    let path = fake.join(format!("answer-{n}.json"));
    let read = || std::fs::read(&path).ok().filter(|b| !b.is_empty());
    within("the hook's answer", || read().is_some());
    let printed: Value = serde_json::from_slice(&read().unwrap()).unwrap();
    printed["hookSpecificOutput"]["decision"].clone()
}

fn mac() -> Identity {
    Identity::native(MAC, auth(MAC))
}

fn phone() -> Identity {
    Identity::native("dev-phone", auth("dev-phone"))
}

fn bot() -> Identity {
    Identity::service("svc-bot", auth("svc-bot"))
}

/// Inits are answered one a second per link (§R9.7a).
fn next_init() {
    std::thread::sleep(Duration::from_millis(1_100));
}

fn uuid() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// One device's channel: its handle, the shared core's attachment, and
/// what it received but no step took yet.
struct Dev {
    h: String,
    a: Attached,
    backlog: Vec<Value>,
}

/// An event as wire JSON (`data`, with its envelope type under `__type`).
fn data_of(e: &CEvent) -> Option<Value> {
    let mut v = match e {
        CEvent::Session(m) => atem_client::session::wire::to_value(
            &atem_client::session::wire::Envelope::Session(m.clone()),
        )["data"]
            .clone(),
        CEvent::Family(f) => {
            let mut d = f.data.clone()?;
            d["__type"] = json!(f.family);
            return Some(d);
        }
        CEvent::Error(e) | CEvent::Fenced(e) => {
            serde_json::from_slice::<Value>(&e.to_bytes()).ok()?["data"].clone()
        }
        CEvent::MembershipHead { re, head, .. } => {
            json!({"op": "membership_head", "re": re, "head": {"seq": head.seq}})
        }
        _ => return None,
    };
    v["__type"] = json!("session");
    Some(v)
}

impl Dev {
    fn connect(
        router: &mut Router,
        h: &str,
        transport: &str,
        log: &TestLog,
        who: &Identity,
    ) -> Dev {
        let a = router
            .connect_via(h, transport, log, HOST, who)
            .unwrap_or_else(|e| panic!("{h} refused: {e:?}"));
        Dev {
            h: h.into(),
            a,
            backlog: Vec::new(),
        }
    }

    fn send(&mut self, router: &mut Router, msg: Value) {
        let frame = self.a.send(&msg, client_ms()).unwrap();
        router.frame(&self.h, &frame);
    }

    /// The next message (from the backlog first) `pred` accepts; others
    /// stay in the backlog. Panics on the channel's close.
    fn wait(&mut self, router: &mut Router, pred: impl Fn(&Value) -> bool) -> Value {
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(at) = self.backlog.iter().position(&pred) {
                return self.backlog.remove(at);
            }
            assert!(Instant::now() < deadline, "{}: {:?}", self.h, self.backlog);
            match router.next(&self.h) {
                Out::Frame(f) => {
                    let events = self.a.on_frame(&f, client_ms()).unwrap();
                    self.backlog.extend(events.iter().filter_map(data_of));
                }
                Out::Close(r) => panic!("{} closed ({r:?}): {:?}", self.h, self.backlog),
            }
        }
    }

    /// Everything that arrives within `wait` (the backlog included).
    fn gather(&mut self, router: &mut Router, wait: Duration) -> Vec<Value> {
        let deadline = Instant::now() + wait;
        while Instant::now() < deadline {
            if router.quiet(&self.h, Duration::from_millis(100)) {
                continue;
            }
            match router.next(&self.h) {
                Out::Frame(f) => {
                    let events = self.a.on_frame(&f, client_ms()).unwrap();
                    self.backlog.extend(events.iter().filter_map(data_of));
                }
                Out::Close(_) => break,
            }
        }
        std::mem::take(&mut self.backlog)
    }

    /// The read binding of `sid` (the registry named its target).
    fn read(&self, sid: &str) -> Value {
        json!({"target": self.a.target(sid).expect("listed"),
               "attachment_gen": self.a.welcome().attachment_gen})
    }

    fn lease(&self, sid: &str, epoch: u64) -> Value {
        let mut b = self.read(sid);
        b["lease_epoch"] = json!(epoch);
        b
    }

    fn list(&mut self, router: &mut Router, sid: &str) {
        self.send(
            router,
            json!({"type": "session", "data": {"v": 1, "op": "list", "id": uuid()}}),
        );
        let sessions = self.wait(router, |v| v["op"] == "sessions");
        assert!(
            sessions["sessions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|d| d["session_id"] == sid),
            "{}: {sessions}",
            self.h
        );
    }

    fn acquire(&mut self, router: &mut Router, sid: &str, takeover: Option<&Value>) -> Value {
        let mut data = json!({"v": 1, "op": "acquire", "id": uuid(), "binding": self.read(sid),
            "takeover": takeover.is_some()});
        if let Some(c) = takeover {
            data["expected_controller"] = c.clone();
        }
        self.send(router, json!({"type": "session", "data": data}));
        self.wait(router, |v| v["op"] == "lease" || v["op"] == "error")
    }

    /// Answers the approval `ap` with `answer`: the submission's request id.
    fn answer(&mut self, router: &mut Router, sid: &str, ap: &str, mut answer: Value) -> String {
        answer["approval_id"] = json!(ap);
        let request_id = uuid();
        self.send(
            router,
            json!({"type": "session", "data": {"v": 1, "op": "submit", "id": uuid(),
                "binding": self.read(sid), "kind": "approval", "request_id": request_id,
                "payload": answer}}),
        );
        request_id
    }

    /// The approval of the agent's next request.
    fn asked(&mut self, router: &mut Router) -> Value {
        self.wait(router, |v| v["op"] == "approval_request")
    }

    /// The chat's card of the approval `ap`, once its state is `state`.
    fn card(&mut self, router: &mut Router, ap: &str, state: &str) -> Value {
        let card = self.wait(router, |v| {
            v["op"] == "message"
                && v["parts"][0]["approval_id"] == ap
                && v["parts"][0]["state"] == state
        });
        card["parts"][0].clone()
    }

    /// Why the approval `ap` closed.
    fn closed(&mut self, router: &mut Router, ap: &str) -> String {
        let closed = self.wait(router, |v| {
            v["op"] == "approval_closed" && v["approval_id"] == ap
        });
        closed["reason"].as_str().unwrap().to_string()
    }

    /// Subscribes to `sid`'s terminal: the stream id.
    fn subscribe(&mut self, router: &mut Router, sid: &str, pg: &str) -> Value {
        self.send(
            router,
            json!({"type": "terminal", "data": {"v": 1, "op": "subscribe", "terminal_id": sid,
                "generation": pg, "binding": self.read(sid)}}),
        );
        self.wait(router, |v| {
            v["__type"] == "terminal" && v["op"] == "attached"
        })["stream_id"]
            .clone()
    }

    /// Terminal input under the lease `epoch` (each stream's first chunk).
    fn input(
        &mut self,
        router: &mut Router,
        sid: &str,
        pg: &str,
        stream: &Value,
        epoch: u64,
        bytes: &[u8],
    ) {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
        self.send(
            router,
            json!({"type": "terminal", "data": {"v": 1, "op": "input", "terminal_id": sid,
                "generation": pg, "stream_id": stream, "sequence": 0, "bytes": b64,
                "binding": self.lease(sid, epoch)}}),
        );
    }

    /// Opens a chat-v1 conversation on `sid` and waits until its agent is
    /// ready (the fake's SessionStart was seen), or works on a question.
    fn open_chat(&mut self, router: &mut Router, sid: &str) -> String {
        let deadline = Instant::now() + WAIT;
        loop {
            let conversation = uuid();
            self.send(
                router,
                json!({"type": "agentChat", "data": {"v": 1, "op": "open",
                    "conversationId": conversation, "agentId": sid, "binding": self.read(sid)}}),
            );
            let c = conversation.clone();
            let reply = self.wait(router, move |v| {
                v["__type"] == "agentChat"
                    && v["conversationId"] == c.as_str()
                    && (v["op"] == "opened" || v["op"] == "error")
            });
            let state = reply["status"]["state"].as_str();
            if reply["op"] == "opened" && matches!(state, Some("ready" | "working" | "waiting")) {
                return conversation;
            }
            assert!(
                Instant::now() < deadline,
                "chat never became ready: {reply}"
            );
            std::thread::sleep(Duration::from_millis(300));
        }
    }
}

fn pg_of(dev: &Dev, sid: &str) -> String {
    dev.a.target(sid).unwrap().process_gen.clone()
}

/// R9.10: the Mac and a phone online at once. One lease for the session:
/// the Mac's Send acquires it (the acceptance and the grant in one step),
/// the phone hears it granted and its own Send is `lease_held`, naming the
/// Mac as controller; the Mac's prompt completes at the turn's end, and
/// receipts stay r8's (the phone reads the Mac's by id). A browser with a
/// view grant sees the session but can't take the lease.
#[test]
fn the_mac_and_a_phone_online_share_one_lease_and_see_the_receipts() {
    let mut rig = Rig::new();
    let (sid, fake) = rig.agent();
    let mut router = Router::new(&rig.astation);
    let log = &rig.log;
    let mut m = Dev::connect(&mut router, "mac", "direct", log, &mac());
    assert_eq!(m.a.welcome().principal, format!("member:{MAC}"));
    next_init();
    let mut p = Dev::connect(&mut router, "phone", "relay", log, &phone());
    m.list(&mut router, &sid);
    p.list(&mut router, &sid);
    m.open_chat(&mut router, &sid);

    let rid = uuid();
    m.send(
        &mut router,
        json!({"type": "session", "data": {"v": 1, "op": "submit", "id": uuid(),
            "binding": m.read(&sid), "kind": "prompt", "request_id": rid, "acquire": true,
            "payload": {"text": "run the tests"}}}),
    );
    let accepted = m.wait(&mut router, |v| {
        v["op"] == "receipt" && v["state"] == "accepted"
    });
    assert_eq!(accepted["lease"]["lease_epoch"], 1, "{accepted}");
    let granted = p.wait(&mut router, |v| v["op"] == "lease_changed");
    assert_eq!(granted["reason"], "granted", "{granted}");
    assert_eq!(granted["controller"]["lease_epoch"], 1);

    p.send(
        &mut router,
        json!({"type": "session", "data": {"v": 1, "op": "submit", "id": uuid(),
            "binding": p.read(&sid), "kind": "prompt", "request_id": uuid(), "acquire": true,
            "payload": {"text": "also lint"}}}),
    );
    let held = p.wait(&mut router, |v| v["op"] == "error");
    assert_eq!(held["code"], "lease_held", "{held}");
    assert_eq!(held["controller"]["lease_epoch"], 1, "{held}");

    // The turn ends: the Mac's receipt completes.
    let r = rid.clone();
    m.wait(&mut router, move |v| {
        v["op"] == "receipt" && v["request_id"] == r.as_str() && v["state"] == "executing"
    });
    std::fs::write(fake.join("complete"), "").unwrap();
    let r = rid.clone();
    let done = m.wait(&mut router, move |v| {
        v["op"] == "receipt" && v["request_id"] == r.as_str() && v["state"] == "completed"
    });
    assert_eq!(done["detail"], "done", "{done}");
    // The phone reads it by id (receipts are r8's: no per-principal view).
    p.send(
        &mut router,
        json!({"type": "session", "data": {"v": 1, "op": "receipt_query", "id": uuid(),
            "binding": p.read(&sid), "request_ids": [rid]}}),
    );
    let receipts = p.wait(&mut router, |v| v["op"] == "receipts");
    assert_eq!(receipts["receipts"][0]["state"], "completed", "{receipts}");

    // A browser with a view grant sees the session, never the lease.
    next_init();
    let wall = r9log::host_now().wall_ms;
    let (grant, key) = rig.log.grant(
        "dev-phone",
        "aaaaaaaa-2222-4222-8222-000000000001",
        HOST,
        1,
        None,
        &["view"],
        wall,
        wall + 600_000,
    );
    let mut b = Dev::connect(
        &mut router,
        "browser",
        "relay",
        &rig.log,
        &Identity::browser(grant, key).unwrap(),
    );
    b.list(&mut router, &sid);
    let refused = b.acquire(&mut router, &sid, None);
    assert_eq!(refused["code"], "forbidden", "{refused}");
    let rt = rig.runtime_log();
    assert!(
        rt.contains("welcomed member:dev-mac (native, direct)"),
        "{rt}"
    );
    assert!(
        rt.contains("welcomed member:dev-phone (native, relay)"),
        "{rt}"
    );
}

/// Commands of the agent's own (designs/agent-chat-api.md §3.7): the phone's
/// `/context` runs, and its message is on the Mac, live and in the history; a
/// bot that may only prompt can't send one, and takes no lease with it, while
/// one with all of `prompt`, `interrupt`, `stop`, `launch` and `approval` can. The
/// menu a command opens during a turn is told on both, a message is refused
/// for it, and an `interrupt` closes the menu while the turn goes on. A
/// command the agent doesn't take leaves nothing in its input.
#[test]
fn a_phones_commands_run_and_their_menu_is_closed_while_the_turn_goes_on() {
    let rig = Rig::with(|log| {
        log.add_service(
            "svc-runner",
            &[HOST],
            None,
            &["approval", "interrupt", "launch", "prompt", "stop", "view"],
            r9log::host_now().wall_ms + 3_600_000,
        );
    });
    let control = rig.sandbox.dir.path().join("fake");
    std::fs::create_dir_all(&control).unwrap();
    std::fs::write(control.join("box"), "").unwrap();
    let (sid, fake) = rig.agent();
    let mut router = Router::new(&rig.astation);
    let log = &rig.log;
    let mut m = Dev::connect(&mut router, "mac", "direct", log, &mac());
    next_init();
    let mut p = Dev::connect(&mut router, "phone", "relay", log, &phone());
    next_init();
    let mut bt = Dev::connect(&mut router, "bot", "relay", log, &bot());
    next_init();
    let runner = Identity::service("svc-runner", auth("svc-runner"));
    let mut rn = Dev::connect(&mut router, "runner", "relay", log, &runner);
    for d in [&mut m, &mut p, &mut bt, &mut rn] {
        d.list(&mut router, &sid);
        d.open_chat(&mut router, &sid);
    }
    // A prompt that takes the lease: its request id.
    let send = |d: &mut Dev, router: &mut Router, text: &str| {
        let request_id = uuid();
        d.send(
            router,
            json!({"type": "session", "data": {"v": 1, "op": "submit", "id": uuid(),
                "binding": d.read(&sid), "kind": "prompt", "request_id": request_id,
                "acquire": true, "payload": {"text": text}}}),
        );
        request_id
    };
    let settled = |d: &mut Dev, router: &mut Router, request_id: &str, state: &str| {
        let receipt = d.wait(router, |v| {
            v["op"] == "receipt"
                && v["request_id"] == request_id
                && (v["state"] == "completed" || v["state"] == "rejected")
        });
        assert_eq!(receipt["state"], state, "{receipt}");
        receipt["detail"].clone()
    };
    let is_message = |v: &Value, request_id: &str| {
        v["__type"] == "agentChat" && v["op"] == "message" && v["requestId"] == request_id
    };
    let events = || std::fs::read_to_string(fake.join("events")).unwrap_or_default();

    send(&mut bt, &mut router, "/context");
    let refused = bt.wait(&mut router, |v| v["op"] == "error");
    assert_eq!(refused["code"], "forbidden", "{refused}");

    let context = send(&mut p, &mut router, "/context");
    let detail = settled(&mut p, &mut router, &context, "completed");
    assert_eq!(detail, "sent as a command");
    let live = m.wait(&mut router, |v| is_message(v, &context));
    assert_eq!(live["command"], true, "{live}");
    assert_eq!(live["origin"], "remote");
    assert_eq!(live["turnId"], json!(format!("command-{context}")));
    agent_event(&fake, "printed /context");

    // A turn, and a menu opened while it runs.
    let go = send(&mut p, &mut router, "go");
    m.wait(&mut router, |v| is_message(v, &go));
    let config = send(&mut p, &mut router, "/config");
    let detail = settled(&mut p, &mut router, &config, "completed");
    assert_eq!(detail, "sent as a command");
    for d in [&mut m, &mut p] {
        let open = d.wait(&mut router, |v| v["op"] == "status" && v["menu"] == true);
        assert_eq!(open["state"], "working", "{open}");
    }
    send(&mut p, &mut router, "also this");
    let refused = p.wait(&mut router, |v| v["op"] == "error");
    assert_eq!(refused["code"], "busy", "{refused}");
    assert_eq!(
        refused["detail"],
        "a menu is open in the agent; close it, then send"
    );
    m.gather(&mut router, Duration::from_millis(100));
    let lease = p.acquire(&mut router, &sid, None);
    let epoch = lease["binding"]["lease_epoch"].as_u64().unwrap();
    let interrupt = uuid();
    p.send(
        &mut router,
        json!({"type": "session", "data": {"v": 1, "op": "submit", "id": uuid(),
            "binding": p.lease(&sid, epoch), "kind": "interrupt", "request_id": interrupt,
            "payload": {}}}),
    );
    let detail = settled(&mut p, &mut router, &interrupt, "completed");
    assert_eq!(detail, "the menu is closed");
    let closed = m.wait(&mut router, |v| v["op"] == "status" && v["menu"].is_null());
    assert_eq!(closed["state"], "working", "{closed}");
    let said = events();
    assert!(said.contains("menu 2") && said.contains("menu 0"), "{said}");
    assert!(!said.contains("interrupted"), "the turn goes on: {said}");
    assert!(!said.contains("into the menu"), "{said}");
    std::fs::write(fake.join("complete"), "").unwrap();
    let detail = settled(&mut p, &mut router, &go, "completed");
    assert_eq!(detail, "done");

    // One the agent leaves in its input: emptied before the next message.
    let stuck = send(&mut p, &mut router, "/stuck");
    let next = send(&mut p, &mut router, "next");
    let detail = settled(&mut p, &mut router, &stuck, "rejected");
    assert_eq!(detail, "the agent doesn't know this command");
    m.wait(&mut router, |v| is_message(v, &next));
    assert!(events().contains("emptied"));
    std::fs::write(fake.join("complete"), "").unwrap();
    settled(&mut p, &mut router, &next, "completed");

    // A service with the five rights, once the phone let the lease go.
    let lease = p.acquire(&mut router, &sid, None);
    p.send(
        &mut router,
        json!({"type": "session", "data": {"v": 1, "op": "release", "id": uuid(),
            "binding": lease["binding"]}}),
    );
    m.wait(&mut router, |v| {
        v["op"] == "lease_changed" && v["reason"] == "released"
    });
    let hello = send(&mut rn, &mut router, "/context all");
    let detail = settled(&mut rn, &mut router, &hello, "completed");
    assert_eq!(detail, "sent as a command");

    // The Mac's history: the commands beside the two prompts.
    m.gather(&mut router, Duration::from_millis(300));
    m.open_chat(&mut router, &sid);
    let mut said = Vec::new();
    loop {
        let v = m.wait(&mut router, |v| {
            v["op"] == "history_end" || (v["op"] == "message" && v["role"] == "user")
        });
        if v["op"] == "history_end" {
            break;
        }
        let text = v["parts"][0]["markdown"].as_str().unwrap().to_string();
        said.push((text, v["command"] == true));
    }
    let said: Vec<_> = said.iter().map(|(t, c)| (t.as_str(), *c)).collect();
    assert_eq!(
        said,
        [
            ("/context", true),
            ("go", false),
            ("/config", true),
            ("next", false),
            ("/context all", true)
        ]
    );
}

/// A rig whose fake agent draws its input box, with the service `svc-picks`,
/// which may answer approvals and send no prompt.
fn asking_rig() -> (Rig, String, PathBuf) {
    let rig = Rig::with(|log| {
        let until = r9log::host_now().wall_ms + 3_600_000;
        log.add_service("svc-picks", &[HOST], None, &["approval", "view"], until);
    });
    let control = rig.sandbox.dir.path().join("fake");
    std::fs::create_dir_all(&control).unwrap();
    for name in ["box", "queue"] {
        std::fs::write(control.join(name), "").unwrap();
    }
    let (sid, fake) = rig.agent();
    (rig, sid, fake)
}

/// A device on `sid`, with a chat.
fn on(router: &mut Router, log: &TestLog, name: &str, who: &Identity, sid: &str) -> Dev {
    next_init();
    let mut d = Dev::connect(router, name, "relay", log, who);
    d.list(router, sid);
    d.open_chat(router, sid);
    d
}

/// Claude's question (session-v1 §6a "Questions and plans"): every device that
/// may answer has it, in the chat too; a message waits for it; the first answer
/// wins and reaches Claude in its own words; own words need `prompt`.
#[test]
fn a_question_is_answered_from_an_app() {
    let (rig, sid, fake) = asking_rig();
    let mut router = Router::new(&rig.astation);
    let log = &rig.log;
    let picks = Identity::service("svc-picks", auth("svc-picks"));
    let mut m = on(&mut router, log, "mac", &mac(), &sid);
    let mut p = on(&mut router, log, "phone", &phone(), &sid);
    let mut s = on(&mut router, log, "picks", &picks, &sid);
    let prompt = |d: &mut Dev, router: &mut Router, text: &str| {
        let request_id = uuid();
        d.send(
            router,
            json!({"type": "session", "data": {"v": 1, "op": "submit", "id": uuid(),
                "binding": d.read(&sid), "kind": "prompt", "request_id": request_id,
                "acquire": true, "deliver": "queue", "payload": {"text": text}}}),
        );
        request_id
    };
    prompt(&mut p, &mut router, "go");
    p.wait(&mut router, |v| v["op"] == "message" && v["role"] == "user");

    ask_tea(&fake, 1);
    let request = m.asked(&mut router);
    let ap = request["approval_id"].as_str().unwrap().to_string();
    assert_eq!(request["tool"], "AskUserQuestion");
    assert_eq!(request["summary"], "Tea or coffee?");
    assert_eq!(request["always_rules"], json!([]));
    let questions = &request["questions"];
    assert_eq!(questions[0]["header"], "Drink");
    assert_eq!(questions[0]["options"][1]["label"], "Coffee");
    assert_eq!(questions[1]["multi_select"], true);
    for d in [&mut p, &mut s] {
        assert_eq!(d.asked(&mut router)["questions"], *questions);
        assert_eq!(d.card(&mut router, &ap, "pending")["questions"], *questions);
    }

    // It takes no chat message as its answer.
    let waits = prompt(&mut p, &mut router, "Hurry");
    let why = json!({"n": 1, "reason": "question"});
    p.wait(&mut router, |v| v["op"] == "status" && v["waiting"] == why);

    let answers = |text: &str| {
        json!({"decision": "answer",
            "answers": [{"options": [1]}, {"options": [0, 2], "text": text}]})
    };
    s.answer(&mut router, &sid, &ap, answers("and honey"));
    let refused = s.wait(&mut router, |v| v["op"] == "error");
    assert_eq!(refused["code"], "invalid_request", "{refused}");
    assert_eq!(refused["detail"], "own words need the prompt permission");
    m.answer(&mut router, &sid, &ap, json!({"decision": "allow_once"}));
    let refused = m.wait(&mut router, |v| v["op"] == "error");
    assert_eq!(refused["code"], "invalid_request", "{refused}");

    // Two at once: one of them.
    let given = p.answer(&mut router, &sid, &ap, answers("and honey"));
    m.answer(&mut router, &sid, &ap, answers("and salt"));
    let late = m.wait(&mut router, |v| v["op"] == "error");
    assert_eq!(late["code"], "stale_target", "{late}");
    let told = decided(&fake, 1);
    assert_eq!(told["behavior"], "allow");
    assert_eq!(
        told["updatedInput"]["answers"],
        json!({"Tea or coffee?": "Coffee", "What goes in it?": "Milk, Lemon, and honey"})
    );
    p.wait(&mut router, |v| {
        v["op"] == "receipt" && v["request_id"] == given.as_str() && v["state"] == "completed"
    });
    let shown = json!([{"options": [1]}, {"options": [0, 2], "text": "and honey"}]);
    for d in [&mut m, &mut p, &mut s] {
        assert_eq!(d.closed(&mut router, &ap), "answered_remote");
        let card = d.card(&mut router, &ap, "answered");
        assert_eq!(card["answers"], shown, "{card}");
    }
    // Then the message goes, and Claude works on.
    p.wait(&mut router, |v| {
        v["op"] == "receipt" && v["request_id"] == waits.as_str() && v["state"] == "completed"
    });
    agent_input(&fake, "Hurry");
    let events = std::fs::read_to_string(fake.join("events")).unwrap();
    assert!(!events.contains("into the question"), "{events}");

    // One without own words, from the service; and one nobody wants to answer.
    ask_tea(&fake, 2);
    let ap = s.asked(&mut router)["approval_id"]
        .as_str()
        .unwrap()
        .to_string();
    let plain = json!({"decision": "answer", "answers": [{"options": [0]}, {"options": [1]}]});
    s.answer(&mut router, &sid, &ap, plain);
    let told = decided(&fake, 2);
    assert_eq!(
        told["updatedInput"]["answers"],
        json!({"Tea or coffee?": "Tea", "What goes in it?": "Sugar"})
    );
    ask_tea(&fake, 3);
    let ap = s.asked(&mut router)["approval_id"]
        .as_str()
        .unwrap()
        .to_string();
    s.answer(&mut router, &sid, &ap, json!({"decision": "deny"}));
    assert_eq!(decided(&fake, 3)["behavior"], "deny");
    s.card(&mut router, &ap, "denied");
}

/// Claude's plan: refused with what to change, then the next one gets a yes,
/// with the plan as Claude wrote it.
#[test]
fn a_plan_is_changed_and_then_approved_from_an_app() {
    let (rig, sid, fake) = asking_rig();
    let mut router = Router::new(&rig.astation);
    let mut p = on(&mut router, &rig.log, "phone", &phone(), &sid);
    let plan = |file: &str| json!({"plan": format!("# Make {file}\n\n1. Write it."), "planFilePath": "/tmp/plan.md"});
    ask_for(&fake, 1, "ExitPlanMode", plan("tea.txt"));
    let request = p.asked(&mut router);
    let ap = request["approval_id"].as_str().unwrap();
    assert_eq!(request["plan"], plan("tea.txt")["plan"]);
    assert_eq!(request["summary"], "# Make tea.txt");
    let wish = json!({"decision": "deny", "message": "Name it water.txt"});
    p.answer(&mut router, &sid, ap, wish);
    agent_event(&fake, "answer 1 deny Name it water.txt");
    p.card(&mut router, ap, "denied");

    ask_for(&fake, 2, "ExitPlanMode", plan("water.txt"));
    let request = p.asked(&mut router);
    let ap = request["approval_id"].as_str().unwrap();
    p.answer(&mut router, &sid, ap, json!({"decision": "allow_once"}));
    let mode = json!({"type": "setMode", "mode": "default", "destination": "session"});
    let yes = json!({"behavior": "allow", "updatedInput": plan("water.txt"),
        "updatedPermissions": [mode]});
    assert_eq!(decided(&fake, 2), yes);
    assert_eq!(p.card(&mut router, ap, "allowed")["plan"], request["plan"]);
    let events = std::fs::read_to_string(fake.join("events")).unwrap();
    assert!(!events.contains("bare"), "{events}");
}

/// However a dialog of Claude's ends in the terminal, its card goes within
/// seconds, and an answer after it is late.
#[test]
fn a_card_closes_with_its_dialog_in_the_terminal() {
    let (rig, sid, fake) = asking_rig();
    let mut router = Router::new(&rig.astation);
    let mut p = on(&mut router, &rig.log, "phone", &phone(), &sid);
    let ends = [
        ("AskUserQuestion", "terminal-yes", "answered_terminal"),
        ("ExitPlanMode", "terminal-yes", "answered_terminal"),
        ("ExitPlanMode", "terminal-no", "answered_terminal"),
        ("AskUserQuestion", "terminal-esc", "interrupted"),
        ("Bash", "terminal-no", "answered_terminal"),
        ("Bash", "terminal-esc", "interrupted"),
    ];
    for (i, (tool, end, reason)) in ends.into_iter().enumerate() {
        let n = i as u32 + 1;
        match tool {
            "AskUserQuestion" => ask_tea(&fake, n),
            "ExitPlanMode" => ask_for(&fake, n, tool, json!({"plan": "Make tea."})),
            _ => ask(&fake, n),
        }
        let request = p.asked(&mut router);
        let ap = request["approval_id"].as_str().unwrap();
        // The dialog is on the screen for longer than the worker's pass.
        std::thread::sleep(Duration::from_millis(500));
        let ended = Instant::now();
        std::fs::write(fake.join(format!("{end}-{n}")), "").unwrap();
        assert_eq!(p.closed(&mut router, ap), reason, "{tool} {end}");
        assert!(ended.elapsed() < Duration::from_secs(8), "{tool} {end}");
        p.answer(&mut router, &sid, ap, json!({"decision": "deny"}));
        let late = p.wait(&mut router, |v| v["op"] == "error");
        assert_eq!(late["code"], "stale_target", "{late}");
    }
}

/// Claude waits a day for an answer, whatever the runtime does: after a restart
/// it is the same approval with the same card, and an answer reaches Claude. One
/// that ended meanwhile is closed, and the chat still has the answers given.
#[test]
fn a_question_outlives_a_restart_of_the_runtime() {
    let (mut rig, sid, fake) = asking_rig();
    let ask = |router: &mut Router, p: &mut Dev, n: u32| {
        ask_tea(&fake, n);
        p.asked(router)
    };
    let id = |request: &Value| request["approval_id"].as_str().unwrap().to_string();
    let answer = json!({"decision": "answer", "answers": [{"options": [0]}, {"options": [1]}]});
    let mut router = Router::new(&rig.astation);
    let mut p = on(&mut router, &rig.log, "phone", &phone(), &sid);
    let first = id(&ask(&mut router, &mut p, 1));
    p.answer(&mut router, &sid, &first, answer.clone());
    decided(&fake, 1);
    p.card(&mut router, &first, "answered");
    let second = ask(&mut router, &mut p, 2);
    let asked = Instant::now();
    let third = id(&ask(&mut router, &mut p, 3));

    drop(router);
    rig.stop();
    std::fs::write(fake.join("kill-3"), "").unwrap();
    agent_event(&fake, "answer 3 none");
    rig.start();
    let mut router = Router::new(&rig.astation);
    let mut p = on(&mut router, &rig.log, "phone", &phone(), &sid);
    let again = p.asked(&mut router);
    let age = asked.elapsed().as_millis() as u64;
    assert_eq!(again["approval_id"], second["approval_id"]);
    assert_eq!(again["questions"], second["questions"]);
    let at = |request: &Value| request["created_at"].as_u64().unwrap();
    // It is as old as it was: the new runtime reckons that when it reads the
    // worker's word, later on a slow machine, but not from the restart.
    let most = (age / 2).max(1_000);
    assert!(at(&again).abs_diff(at(&second)) < most, "{again} {second}");
    let card = p.card(&mut router, &first, "answered");
    assert_eq!(card["answers"], answer["answers"]);
    p.card(&mut router, &third, "closed");
    let second = id(&second);
    p.card(&mut router, &second, "pending");
    p.answer(&mut router, &sid, &second, answer.clone());
    assert_eq!(decided(&fake, 2)["behavior"], "allow");
    p.card(&mut router, &second, "answered");
}

// ── Codex's questions ──

/// A session of the stand-in for Codex (`fixtures/chat/fake-codex.py`) with its
/// hooks on, in its first turn: the rig, the session, the stand-in's directory
/// and the terminal, `cols` wide.
fn codex_rig(cols: u16) -> (Rig, String, PathBuf, support::Frontend) {
    let rig = Rig::with(|log| {
        let until = r9log::host_now().wall_ms + 3_600_000;
        log.add_service("svc-picks", &[HOST], None, &["approval", "view"], until);
    });
    let config = rig.sandbox.config().join("config.toml");
    let settings = std::fs::read_to_string(&config).unwrap();
    assert!(settings.contains("hooks = false"), "{settings}");
    std::fs::write(&config, settings.replace("hooks = false", "hooks = true")).unwrap();
    let fake = rig.sandbox.dir.path().join("fake");
    std::fs::create_dir_all(&fake).unwrap();
    for name in ["box", "steer"] {
        std::fs::write(fake.join(name), "").unwrap();
    }
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/chat/fake-codex.py");
    let mut terminal = rig.sandbox.spawn(
        &["agent", "launch", "codex"],
        &rig.sandbox.home,
        &[
            ("CODEX_CLI_BIN", script.to_str().unwrap()),
            (
                "CODEX_HOME",
                rig.sandbox.dir.path().join("codex").to_str().unwrap(),
            ),
            ("FAKE_DIR", fake.to_str().unwrap()),
        ],
    );
    agent_event(&fake, "started");
    terminal.resize(40, cols);
    terminal.shows("Ask Codex to do anything");
    terminal.send(b"go\r");
    agent_event(&fake, "prompt turn-1 go");
    rig.sandbox.track();
    let sid = rig.sandbox.list()[0][0].clone();
    (rig, sid, fake, terminal)
}

/// Codex's question `n`: a drink, and how large. A description that wraps.
fn codex_asks(fake: &Path, n: u32) {
    let option = |label: &str, about: &str| json!({"label": label, "description": about});
    let questions = json!([
        {"id": "drink", "header": "Drink", "question": "Which drink should the example use?",
         "options": [option("Tea (Recommended)", "Warm, and quick to make."),
            option("Coffee", "Stronger, takes longer."),
            option("Water", "Nothing to prepare at all, only a clean glass and a tap that works.")]},
        {"id": "size", "header": "Size", "question": "How large should the cup be?",
         "options": [option("Small", "One sip."), option("Large", "A whole pot.")]}]);
    codex_calls(fake, n, json!({"questions": questions}));
}

fn codex_calls(fake: &Path, n: u32, call: Value) {
    codex_gets(fake, &format!("request-{n}.json"), &call.to_string());
}

/// Codex ends its turn with a plan, and asks what to do with it.
fn codex_plans(fake: &Path, n: u32) {
    codex_gets(fake, &format!("plan-{n}"), "# Write drink.txt\n\n1. Now.\n");
}

/// Codex asks and works on: a drink, the cup's name (without choices), a size.
fn codex_asks_beside(fake: &Path, n: u32) {
    let questions = json!([
        {"title": "Which drink should the example use?", "options": ["Tea", "Coffee", "Water"]},
        {"title": "What is the cup's name?", "options": null},
        {"title": "How large is it?", "options": ["Small", "Large"]}]);
    let name = format!("later-{n}.json");
    codex_gets(fake, &name, &json!({"questions": questions}).to_string());
    agent_event(fake, &format!("later {n}"));
}

/// The `count` answers Codex got as messages: which question of which call, and
/// what.
fn replies_of(fake: &Path, count: usize) -> Vec<(String, String)> {
    let deadline = Instant::now() + WAIT;
    while after(fake, "[").len() < count {
        assert!(Instant::now() < deadline, "{}", events_of(fake));
        std::thread::sleep(Duration::from_millis(20));
    }
    let reply = |rest: String| {
        let read: Value = serde_json::from_str(&format!("[{rest}")).unwrap();
        let id: Value = serde_json::from_str(read[0]["questionItemId"].as_str().unwrap()).unwrap();
        assert_eq!(id[0], "request_user_input_async");
        let which = format!("{} {}", id[1].as_str().unwrap(), id[2]);
        (which, read[0]["answer"].as_str().unwrap().to_string())
    };
    after(fake, "[").into_iter().map(reply).collect()
}

fn codex_gets(fake: &Path, name: &str, content: &str) {
    let tmp = fake.join(format!("tmp-{name}"));
    std::fs::write(&tmp, content).unwrap();
    std::fs::rename(&tmp, fake.join(name)).unwrap();
}

fn events_of(fake: &Path) -> String {
    std::fs::read_to_string(fake.join("events")).unwrap()
}

/// What keeps Codex waiting for the answer: F12, once.
const STAYS: &str = r"'\x1b[24~'";

/// The keys the question `n` got, in Python's words.
fn keys_of(fake: &Path, n: u32) -> Vec<String> {
    after(fake, &format!("key {n} "))
}

/// The events that begin with `start`: their rest.
fn after(fake: &Path, start: &str) -> Vec<String> {
    let events = events_of(fake);
    let rests = events.lines().filter_map(|l| l.strip_prefix(start));
    rests.map(str::to_string).collect()
}

impl Dev {
    fn prompt(&mut self, router: &mut Router, sid: &str, text: &str) -> String {
        let request_id = uuid();
        self.send(
            router,
            json!({"type": "session", "data": {"v": 1, "op": "submit", "id": uuid(),
                "binding": self.read(sid), "kind": "prompt", "request_id": request_id,
                "acquire": true, "deliver": "queue", "payload": {"text": text}}}),
        );
        request_id
    }

    fn receipt(&mut self, router: &mut Router, request_id: &str, state: &str) -> Value {
        self.wait(router, |v| {
            v["op"] == "receipt" && v["request_id"] == request_id && v["state"] == state
        })
    }

    fn refused(&mut self, router: &mut Router) -> Value {
        self.wait(router, |v| v["op"] == "error")
    }
}

fn approval_id(request: &Value) -> String {
    request["approval_id"].as_str().unwrap().to_string()
}

/// Codex's question that stops it: every device that may answer has it, a message
/// waits for it, the first answer wins and is typed into Codex's own view, also in
/// a narrow terminal; the card has what Codex got.
#[test]
fn codexs_question_is_answered_from_an_app() {
    for cols in [110, 44] {
        let (rig, sid, fake, _terminal) = codex_rig(cols);
        let args: Vec<String> =
            serde_json::from_slice(&std::fs::read(fake.join("argv")).unwrap()).unwrap();
        let may_ask = "features.default_mode_request_user_input=true";
        assert_eq!(args[..2], ["-c", may_ask], "{args:?}");
        let mut router = Router::new(&rig.astation);
        let picks = Identity::service("svc-picks", auth("svc-picks"));
        let mut m = on(&mut router, &rig.log, "mac", &mac(), &sid);
        let mut p = on(&mut router, &rig.log, "phone", &phone(), &sid);
        let mut s = on(&mut router, &rig.log, "picks", &picks, &sid);
        codex_asks(&fake, 1);
        let request = m.asked(&mut router);
        let ap = approval_id(&request);
        assert_eq!(request["tool"], "request_user_input");
        assert_eq!(request["summary"], "Which drink should the example use?");
        assert_eq!(request["questions"][0]["options"][1]["label"], "Coffee");
        assert_eq!(request["questions"][1]["multi_select"], false);
        for d in [&mut p, &mut s] {
            assert_eq!(d.asked(&mut router)["questions"], request["questions"]);
            d.card(&mut router, &ap, "pending");
        }
        let waits = p.prompt(&mut router, &sid, "Hurry");
        let why = json!({"n": 1, "reason": "question"});
        p.wait(&mut router, |v| {
            v["op"] == "status" && v["waiting"] == why && v["state"] == "waiting"
        });

        let words = "As large as a bucket,\nor larger";
        let answers = json!({"decision": "answer",
            "answers": [{"options": [1]}, {"options": [], "text": words}]});
        s.answer(&mut router, &sid, &ap, answers.clone());
        let refused = s.refused(&mut router);
        assert_eq!(refused["detail"], "own words need the prompt permission");
        // Two at once: one of them.
        let given = p.answer(&mut router, &sid, &ap, answers.clone());
        m.answer(&mut router, &sid, &ap, answers.clone());
        assert_eq!(m.refused(&mut router)["code"], "stale_target");
        p.receipt(&mut router, &given, "completed");
        let got = json!({"drink": {"answers": ["Coffee"]},
            "size": {"answers": ["None of the above", format!("user_note: {words}")]}});
        let told = events_of(&fake);
        let told = told
            .lines()
            .find_map(|l| l.strip_prefix("told 1 "))
            .unwrap();
        assert_eq!(serde_json::from_str::<Value>(told).unwrap(), got);
        let paste = format!("paste {}", json!(words));
        let keys = [STAYS, "'2'", r"'\x1b[A'", &paste, r"'\r'"];
        assert_eq!(keys_of(&fake, 1), keys, "{cols}");
        for d in [&mut m, &mut p, &mut s] {
            assert_eq!(d.closed(&mut router, &ap), "answered_remote");
            let card = d.card(&mut router, &ap, "answered");
            assert_eq!(card["answers"], answers["answers"], "{card}");
        }
        // Then the message goes, to Codex's running turn.
        p.receipt(&mut router, &waits, "completed");
        agent_event(&fake, "steered turn-1 Hurry");
    }
}

/// Don't Answer is an Escape; with words, they are the answer and Codex works on.
#[test]
fn codexs_question_is_refused_from_an_app() {
    let (rig, sid, fake, _terminal) = codex_rig(110);
    let mut router = Router::new(&rig.astation);
    let mut p = on(&mut router, &rig.log, "phone", &phone(), &sid);
    codex_asks(&fake, 1);
    let ap = approval_id(&p.asked(&mut router));
    let wish = json!({"decision": "deny", "message": "Ask me later"});
    let given = p.answer(&mut router, &sid, &ap, wish);
    p.receipt(&mut router, &given, "completed");
    p.card(&mut router, &ap, "denied");
    let told = events_of(&fake);
    let told = told
        .lines()
        .find_map(|l| l.strip_prefix("told 1 "))
        .unwrap();
    assert_eq!(told.matches("user_note: Ask me later").count(), 2, "{told}");

    codex_asks(&fake, 2);
    let ap = approval_id(&p.asked(&mut router));
    let given = p.answer(&mut router, &sid, &ap, json!({"decision": "deny"}));
    p.receipt(&mut router, &given, "completed");
    p.card(&mut router, &ap, "denied");
    agent_event(&fake, "interrupted turn-1");
    assert_eq!(keys_of(&fake, 2), [STAYS, r"'\x1b'"]);
    p.wait(&mut router, |v| {
        v["op"] == "complete" && v["outcome"] == "interrupted"
    });

    // In Plan mode Codex waits by itself.
    std::fs::write(fake.join("planning"), "").unwrap();
    p.prompt(&mut router, &sid, "Plan it");
    agent_event(&fake, "prompt turn-2 Plan it");
    codex_asks(&fake, 3);
    let ap = approval_id(&p.asked(&mut router));
    let answer = json!({"decision": "answer", "answers": [{"options": [1]}, {"options": [0]}]});
    let given = p.answer(&mut router, &sid, &ap, answer);
    p.receipt(&mut router, &given, "completed");
    assert_eq!(keys_of(&fake, 3), ["'2'", "'1'"]);
}

/// Somebody at the terminal moved to another option: an app's answer is `busy`,
/// the card stays and nothing is typed. The terminal's answer is on the card.
#[test]
fn codexs_question_is_answered_in_the_terminal() {
    let (rig, sid, fake, mut terminal) = codex_rig(110);
    let mut router = Router::new(&rig.astation);
    let mut p = on(&mut router, &rig.log, "phone", &phone(), &sid);
    let answer = json!({"decision": "answer", "answers": [{"options": [0]}, {"options": [0]}]});
    codex_asks(&fake, 1);
    let ap = approval_id(&p.asked(&mut router));
    terminal.send(b"\x1b[B");
    terminal.shows("› 2. Coffee");
    // The apps' side hears of it a moment later.
    std::thread::sleep(Duration::from_millis(500));
    p.answer(&mut router, &sid, &ap, answer.clone());
    let busy = p.refused(&mut router);
    assert_eq!(busy["code"], "busy", "{busy}");
    assert_eq!(busy["detail"], "somebody is answering in the terminal");
    assert_eq!(keys_of(&fake, 1), [STAYS, r"'\x1b[B'"]);
    terminal.send(b"\t");
    terminal.shows("clear notes");
    terminal.send(b"iced\r");
    terminal.shows("Question 2/2");
    terminal.send(b"2");
    assert_eq!(p.closed(&mut router, &ap), "answered_terminal");
    let card = p.card(&mut router, &ap, "answered_terminal");
    let shown = json!([{"options": [1], "text": "iced"}, {"options": [1]}]);
    assert_eq!(card["answers"], shown, "{card}");
    p.answer(&mut router, &sid, &ap, answer.clone());
    assert_eq!(p.refused(&mut router)["code"], "stale_target");

    // Moved and back again: the next one is answered from the app.
    codex_asks(&fake, 2);
    let ap = approval_id(&p.asked(&mut router));
    std::fs::write(fake.join("mark"), "2").unwrap();
    terminal.shows("› 2. Coffee");
    std::thread::sleep(Duration::from_millis(500));
    p.answer(&mut router, &sid, &ap, answer.clone());
    assert_eq!(p.refused(&mut router)["code"], "busy");
    std::fs::write(fake.join("mark"), "1").unwrap();
    terminal.shows("› 1. Tea");
    std::thread::sleep(Duration::from_millis(500));
    let given = p.answer(&mut router, &sid, &ap, answer);
    p.receipt(&mut router, &given, "completed");
    assert_eq!(keys_of(&fake, 2), [STAYS, "'1'", "'1'"]);

    // An Escape there ends the turn.
    codex_asks(&fake, 3);
    let ap = approval_id(&p.asked(&mut router));
    terminal.send(b"\x1b");
    assert_eq!(p.closed(&mut router, &ap), "interrupted");
    p.card(&mut router, &ap, "closed");
}

/// Codex goes on by itself, or refuses its own call: the card goes, or none
/// comes, and messages go in. One that is asked again has one card.
#[test]
fn codexs_question_may_end_without_an_answer() {
    let (rig, sid, fake, _terminal) = codex_rig(110);
    let mut router = Router::new(&rig.astation);
    let mut p = on(&mut router, &rig.log, "phone", &phone(), &sid);
    codex_asks(&fake, 1);
    let ap = approval_id(&p.asked(&mut router));
    std::fs::write(fake.join("resolve"), "").unwrap();
    assert_eq!(p.closed(&mut router, &ap), "timed_out");
    p.card(&mut router, &ap, "expired");

    let question = json!({"id": "q", "header": "", "question": "Which one?",
        "options": [{"label": "This", "description": ""}]});
    codex_calls(
        &fake,
        2,
        json!({"questions": [question.clone()], "refused": true}),
    );
    agent_event(&fake, "refused 2");
    let sent = p.prompt(&mut router, &sid, "Go on");
    p.receipt(&mut router, &sent, "completed");
    agent_event(&fake, "steered turn-1 Go on");
    let seen = p.gather(&mut router, Duration::from_millis(300));
    assert!(
        seen.iter().all(|v| v["op"] != "approval_request"),
        "{seen:?}"
    );

    // Refused, and asked again: one card.
    codex_calls(
        &fake,
        3,
        json!({"questions": [question.clone()], "refused": true}),
    );
    agent_event(&fake, "refused 3");
    codex_calls(&fake, 4, json!({"questions": [question]}));
    let ap = approval_id(&p.asked(&mut router));
    let lines = "1\n2\n3\n4\n5\n6\n7\n8";
    let words = json!({"decision": "answer", "answers": [{"options": [], "text": lines}]});
    let given = p.answer(&mut router, &sid, &ap, words);
    p.receipt(&mut router, &given, "completed");
    let seen = p.gather(&mut router, Duration::from_millis(300));
    assert!(
        seen.iter().all(|v| v["op"] != "approval_request"),
        "{seen:?}"
    );
}

/// Codex's question doesn't depend on the runtime: after a restart it is the same
/// approval, long after Codex would have gone on by itself, and an answer is typed.
/// One that ended meanwhile is closed.
#[test]
fn codexs_question_outlives_a_restart_of_the_runtime() {
    let (mut rig, sid, fake, mut terminal) = codex_rig(110);
    terminal.detach();
    let mut router = Router::new(&rig.astation);
    let mut p = on(&mut router, &rig.log, "phone", &phone(), &sid);
    let answer = json!({"decision": "answer", "answers": [{"options": [2]}, {"options": [1]}]});
    std::fs::write(fake.join("countdown"), "1").unwrap();
    codex_asks(&fake, 1);
    let first = p.asked(&mut router);
    std::thread::sleep(Duration::from_millis(1_200));
    for n in [1, 2] {
        drop(router);
        rig.stop();
        if n == 2 {
            std::fs::write(fake.join("resolve"), "").unwrap();
            agent_event(&fake, "told 2 {}");
        }
        rig.start();
        router = Router::new(&rig.astation);
        p = on(&mut router, &rig.log, "phone", &phone(), &sid);
        if n == 1 {
            let again = p.asked(&mut router);
            assert_eq!(again["approval_id"], first["approval_id"]);
            assert_eq!(again["questions"], first["questions"]);
            let ap = approval_id(&again);
            let given = p.answer(&mut router, &sid, &ap, answer.clone());
            p.receipt(&mut router, &given, "completed");
            assert_eq!(keys_of(&fake, 1), [STAYS, "'3'", "'2'"]);
            codex_asks(&fake, 2);
            let ap = approval_id(&p.asked(&mut router));
            p.card(&mut router, &ap, "pending");
        }
    }
    let seen = p.gather(&mut router, Duration::from_millis(500));
    assert!(
        seen.iter().all(|v| v["op"] != "approval_request"),
        "{seen:?}"
    );
}

/// An answer that is a message, and at that moment Codex asks something that stops
/// it: its hook tells before its view stands there, and the message keeps out.
#[test]
fn an_answer_that_is_a_message_never_goes_into_another_question() {
    let (rig, sid, fake, _terminal) = codex_rig(110);
    let mut router = Router::new(&rig.astation);
    let mut p = on(&mut router, &rig.log, "phone", &phone(), &sid);
    let option = |at: u32| json!({"decision": "answer", "answers": [{"options": [at]}]});
    codex_asks_beside(&fake, 1);
    let drink = approval_id(&p.asked(&mut router));
    p.asked(&mut router);
    std::fs::write(fake.join("hold"), "").unwrap();
    codex_asks(&fake, 2);
    agent_event(&fake, "asks 2");
    let given = p.answer(&mut router, &sid, &drink, option(1));
    std::thread::sleep(Duration::from_millis(300));
    std::fs::remove_file(fake.join("hold")).unwrap();
    let stops = p.asked(&mut router);
    assert_eq!(stops["tool"], "request_user_input", "{}", events_of(&fake));
    p.receipt(&mut router, &given, "rejected");
    let drink = approval_id(&p.asked(&mut router));
    assert_eq!(keys_of(&fake, 2), [STAYS]);
    let answers = json!({"decision": "answer", "answers": [{"options": [0]}, {"options": [1]}]});
    let given = p.answer(&mut router, &sid, &approval_id(&stops), answers);
    p.receipt(&mut router, &given, "completed");
    // The box is back.
    std::thread::sleep(Duration::from_millis(500));
    let given = p.answer(&mut router, &sid, &drink, option(1));
    p.receipt(&mut router, &given, "completed");
    let coffee = ("call-1 0".to_string(), "Coffee".to_string());
    assert_eq!(replies_of(&fake, 1), [coffee]);
}

/// A key at the terminal that Codex hasn't drawn yet, one that types no text: the
/// app's answer isn't typed behind it.
#[test]
fn every_key_at_the_terminal_keeps_an_answer_out() {
    let (rig, sid, fake, mut terminal) = codex_rig(110);
    let mut router = Router::new(&rig.astation);
    let mut p = on(&mut router, &rig.log, "phone", &phone(), &sid);
    let answer = json!({"decision": "answer", "answers": [{"options": [1]}, {"options": [1]}]});
    for (n, key) in [(1, &b"\x1b[6~"[..]), (2, b"\x03")] {
        codex_asks(&fake, n);
        let ap = approval_id(&p.asked(&mut router));
        std::fs::write(fake.join("hold"), "").unwrap();
        terminal.send(key);
        std::thread::sleep(Duration::from_millis(100));
        let given = p.answer(&mut router, &sid, &ap, answer.clone());
        // However long the answer takes, a key was pressed just before.
        for _ in 0..10 {
            terminal.send(b"\x1b[5;2~");
            std::thread::sleep(Duration::from_millis(100));
        }
        let refused = p.receipt(&mut router, &given, "rejected");
        assert_eq!(refused["detail"], "somebody is answering in the terminal");
        std::fs::remove_file(fake.join("hold")).unwrap();
        let ap = approval_id(&p.asked(&mut router));
        if n == 1 {
            terminal.shows("Question 2/2");
            assert!(!keys_of(&fake, 1).contains(&"'2'".into()));
            terminal.send(b"\x1b[5~");
            terminal.shows("Question 1/2");
            // The mouse and the window's focus are no keys.
            std::thread::sleep(Duration::from_millis(800));
            terminal.send(b"\x1b[<35;4;4M\x1b[O");
            let given = p.answer(&mut router, &sid, &ap, answer.clone());
            p.receipt(&mut router, &given, "completed");
        } else {
            assert_eq!(p.closed(&mut router, &ap), "interrupted");
        }
    }
    agent_event(&fake, "interrupted turn-1");
    p.prompt(&mut router, &sid, "Hurry");
    agent_event(&fake, "prompt turn-2 Hurry");
}

/// Codex takes the key of an answer late: the answer is refused, and no other is
/// typed on top of it, also when the key was taken. The terminal ends it.
#[test]
fn no_answer_goes_behind_a_key_codex_hasnt_taken() {
    let (rig, sid, fake, mut terminal) = codex_rig(110);
    let mut router = Router::new(&rig.astation);
    let mut p = on(&mut router, &rig.log, "phone", &phone(), &sid);
    let answer = json!({"decision": "answer", "answers": [{"options": [1]}, {"options": [0]}]});
    let stuck = "an answer is stuck in the terminal; finish it there";
    codex_asks(&fake, 1);
    let ap = approval_id(&p.asked(&mut router));
    std::fs::write(fake.join("hold"), "").unwrap();
    let given = p.answer(&mut router, &sid, &ap, answer.clone());
    let refused = p.receipt(&mut router, &given, "rejected");
    let ap = approval_id(&p.asked(&mut router));
    for hold in [true, false] {
        p.answer(&mut router, &sid, &ap, answer.clone());
        let busy = p.refused(&mut router);
        assert_eq!(busy["code"], "busy", "{busy}");
        assert_eq!(busy["detail"], stuck);
        if hold {
            std::fs::remove_file(fake.join("hold")).unwrap();
            terminal.shows("Question 2/2");
            std::thread::sleep(Duration::from_millis(500));
        }
    }
    assert_eq!(refused["detail"], stuck);
    assert_eq!(keys_of(&fake, 1), [STAYS, "'2'"]);
    terminal.send(b"1");
    assert_eq!(p.closed(&mut router, &ap), "answered_terminal");
    let card = p.card(&mut router, &ap, "answered_terminal");
    assert_eq!(card["answers"], answer["answers"]);
}

/// An answer is stuck and nobody is at the terminal: Don't Answer from an app ends
/// the question, once Codex took every key.
#[test]
fn a_question_with_a_stuck_answer_can_be_left_from_an_app() {
    let (rig, sid, fake, terminal) = codex_rig(110);
    let mut router = Router::new(&rig.astation);
    let mut p = on(&mut router, &rig.log, "phone", &phone(), &sid);
    let no = json!({"decision": "deny"});
    let stuck = "an answer is stuck in the terminal; finish it there";
    // Codex hangs, and takes the first key late.
    codex_asks(&fake, 1);
    let ap = approval_id(&p.asked(&mut router));
    std::fs::write(fake.join("hold"), "").unwrap();
    let both = json!({"decision": "answer", "answers": [{"options": [1]}, {"options": [0]}]});
    let given = p.answer(&mut router, &sid, &ap, both.clone());
    p.receipt(&mut router, &given, "rejected");
    let ap = approval_id(&p.asked(&mut router));
    let given = p.answer(&mut router, &sid, &ap, no.clone());
    let refused = p.receipt(&mut router, &given, "rejected");
    assert_eq!(refused["detail"], stuck);
    let late = approval_id(&p.asked(&mut router));
    std::fs::remove_file(fake.join("hold")).unwrap();
    terminal.shows("Question 2/2");
    std::thread::sleep(Duration::from_millis(500));
    let given = p.answer(&mut router, &sid, &late, no.clone());
    p.receipt(&mut router, &given, "completed");
    p.card(&mut router, &late, "denied");
    agent_event(&fake, "interrupted turn-1");

    // Words for the second question of which the notes show too little.
    p.prompt(&mut router, &sid, "Again");
    agent_event(&fake, "prompt turn-2 Again");
    codex_asks(&fake, 2);
    let ap = approval_id(&p.asked(&mut router));
    let words = format!("{} also\nyes\nno\nyes\nno\nyes", "a".repeat(100));
    let own = json!({"decision": "answer",
        "answers": [{"options": [1]}, {"options": [], "text": words}]});
    let given = p.answer(&mut router, &sid, &ap, own);
    p.receipt(&mut router, &given, "rejected");
    let ap = approval_id(&p.asked(&mut router));
    within("the words to be taken out", || {
        keys_of(&fake, 2).ends_with(&[r"'\t'".into(), r"'\x1b[B'".into()])
    });
    std::thread::sleep(Duration::from_millis(500));
    p.answer(&mut router, &sid, &ap, both);
    assert_eq!(p.refused(&mut router)["detail"], stuck);
    let given = p.answer(&mut router, &sid, &ap, no);
    p.receipt(&mut router, &given, "completed");
    agent_event(&fake, "interrupted turn-2");
}

/// "Implement this plan?": its card comes after the turn's end, the status is
/// `waiting` and a message waits. A yes is Codex's first entry. A no with words
/// sends them ahead of what waits.
#[test]
fn codexs_plan_is_answered_from_an_app() {
    let (rig, sid, fake, _terminal) = codex_rig(110);
    let mut router = Router::new(&rig.astation);
    let mut m = on(&mut router, &rig.log, "mac", &mac(), &sid);
    let mut p = on(&mut router, &rig.log, "phone", &phone(), &sid);
    codex_plans(&fake, 1);
    let request = p.asked(&mut router);
    let ap = approval_id(&request);
    let ended = p.backlog.iter().any(|v| v["op"] == "complete");
    assert!(ended, "the card comes after the turn's end");
    assert_eq!(request["tool"], "plan");
    assert_eq!(request["summary"], "# Write drink.txt");
    assert_eq!(request["plan"], "# Write drink.txt\n\n1. Now.");
    p.card(&mut router, &ap, "pending");
    p.wait(&mut router, |v| {
        v["op"] == "status" && v["state"] == "waiting"
    });
    let waits = p.prompt(&mut router, &sid, "Hurry");
    p.wait(&mut router, |v| {
        v["op"] == "status" && v["waiting"]["reason"] == "question"
    });
    m.asked(&mut router);
    // Two at once: one of them.
    let yes = json!({"decision": "allow_once"});
    let given = p.answer(&mut router, &sid, &ap, yes.clone());
    m.answer(&mut router, &sid, &ap, yes);
    assert_eq!(m.refused(&mut router)["code"], "stale_target");
    p.receipt(&mut router, &given, "completed");
    assert_eq!(m.closed(&mut router, &ap), "answered_remote");
    p.card(&mut router, &ap, "allowed");
    p.receipt(&mut router, &waits, "completed");
    agent_event(&fake, "steered turn-2 Hurry");
    assert_eq!(after(&fake, "menu 1 "), ["'1'"]);
    assert_eq!(
        after(&fake, "prompt "),
        ["turn-1 go", "turn-2 Implement the plan."]
    );

    codex_plans(&fake, 2);
    let ap = approval_id(&p.asked(&mut router));
    let waits = p.prompt(&mut router, &sid, "And hurry");
    p.wait(&mut router, |v| {
        v["op"] == "status" && v["waiting"]["reason"] == "question"
    });
    // It goes in as a prompt: none that runs something.
    let no = |message: &str| json!({"decision": "deny", "message": message});
    for command in ["/clear", " !rm -r x"] {
        p.answer(&mut router, &sid, &ap, no(command));
        assert_eq!(p.refused(&mut router)["code"], "invalid_request");
    }
    let given = p.answer(&mut router, &sid, &ap, no("Name it\nwater.txt"));
    p.receipt(&mut router, &given, "completed");
    p.card(&mut router, &ap, "denied");
    let said = p.wait(&mut router, |v| {
        v["op"] == "message" && v["role"] == "user" && v["turnId"] == "turn-3"
    });
    assert_eq!(said["parts"][0]["markdown"], "Name it\nwater.txt");
    assert_eq!(said["origin"], "remote", "{said}");
    p.receipt(&mut router, &waits, "completed");
    agent_event(&fake, "steered turn-3 And hurry");
    assert_eq!(after(&fake, "menu 2 "), [r"'\x1b'"]);

    // A no alone: Codex is ready, and a runtime that starts meanwhile knows it.
    codex_plans(&fake, 3);
    let ap = approval_id(&p.asked(&mut router));
    let given = p.answer(&mut router, &sid, &ap, json!({"decision": "deny"}));
    p.receipt(&mut router, &given, "completed");
    p.wait(&mut router, |v| {
        v["op"] == "status" && v["state"] == "ready"
    });
    p.prompt(&mut router, &sid, "Go on");
    agent_event(&fake, "prompt turn-4 Go on");
}

/// The plan answered in the terminal, and one whose card a new runtime opens
/// again.
#[test]
fn codexs_plan_is_answered_in_the_terminal_or_after_a_restart() {
    let (mut rig, sid, fake, mut terminal) = codex_rig(110);
    let mut router = Router::new(&rig.astation);
    let mut p = on(&mut router, &rig.log, "phone", &phone(), &sid);
    codex_plans(&fake, 1);
    let ap = approval_id(&p.asked(&mut router));
    terminal.send(b"\x1b[B");
    terminal.shows("› 2. Yes, clear");
    std::thread::sleep(Duration::from_millis(500));
    p.answer(&mut router, &sid, &ap, json!({"decision": "allow_once"}));
    assert_eq!(p.refused(&mut router)["code"], "busy");
    terminal.send(b"1");
    assert_eq!(p.closed(&mut router, &ap), "answered_terminal");
    p.card(&mut router, &ap, "answered_terminal");
    agent_event(&fake, "prompt turn-2 Implement the plan.");

    codex_plans(&fake, 2);
    let ap = approval_id(&p.asked(&mut router));
    terminal.send(b"\x1b");
    assert_eq!(p.closed(&mut router, &ap), "interrupted");
    p.wait(&mut router, |v| {
        v["op"] == "status" && v["state"] == "ready"
    });

    p.prompt(&mut router, &sid, "Again");
    agent_event(&fake, "prompt turn-3 Again");
    codex_plans(&fake, 3);
    let first = p.asked(&mut router);
    terminal.detach();
    drop(router);
    rig.stop();
    rig.start();
    let mut router = Router::new(&rig.astation);
    let mut p = on(&mut router, &rig.log, "phone", &phone(), &sid);
    let again = p.asked(&mut router);
    assert_eq!(again["approval_id"], first["approval_id"]);
    assert_eq!(again["plan"], first["plan"]);
    let ap = approval_id(&again);
    let given = p.answer(&mut router, &sid, &ap, json!({"decision": "allow_once"}));
    p.receipt(&mut router, &given, "completed");
    agent_event(&fake, "prompt turn-4 Implement the plan.");
    assert_eq!(after(&fake, "menu 3 "), ["'1'"]);
}

/// The question Codex doesn't wait for: a card for each with choices, while the
/// status stays what it is and messages go in. Each is answered by itself, with a
/// message in Codex's form, which the chat shows as the answer.
#[test]
fn a_question_codex_doesnt_wait_for_is_answered_from_the_apps() {
    let (rig, sid, fake, _terminal) = codex_rig(110);
    let mut router = Router::new(&rig.astation);
    let picks = Identity::service("svc-picks", auth("svc-picks"));
    let mut m = on(&mut router, &rig.log, "mac", &mac(), &sid);
    let mut p = on(&mut router, &rig.log, "phone", &phone(), &sid);
    let mut s = on(&mut router, &rig.log, "picks", &picks, &sid);
    let two = |d: &mut Dev, router: &mut Router| {
        let requests = [d.asked(router), d.asked(router)];
        for request in &requests {
            assert_eq!(request["tool"], "request_user_input_async");
            assert_eq!(request["questions"].as_array().unwrap().len(), 1);
        }
        requests
    };
    let option = |at: u32| json!({"decision": "answer", "answers": [{"options": [at]}]});

    codex_asks_beside(&fake, 1);
    let asked = two(&mut p, &mut router);
    assert_eq!(asked[0]["summary"], "Which drink should the example use?");
    assert_eq!(asked[1]["questions"][0]["question"], "How large is it?");
    let same = two(&mut m, &mut router).each_ref().map(approval_id);
    assert_eq!(same, asked.each_ref().map(approval_id));
    two(&mut s, &mut router);
    let [drink, size] = asked.each_ref().map(approval_id);
    for ap in [&drink, &size] {
        let shown = p.wait(&mut router, |v| {
            v["op"] == "message" && v["parts"][0]["approval_id"] == ap.as_str()
        });
        assert_eq!(shown["turnId"], "turn-1", "{shown}");
    }
    // It holds nothing.
    let sent = p.prompt(&mut router, &sid, "Hurry");
    p.receipt(&mut router, &sent, "completed");
    agent_event(&fake, "steered turn-1 Hurry");

    // The second one first, from the service; own words are not its to send.
    let own = json!({"decision": "answer", "answers": [{"options": [], "text": "Huge"}]});
    s.answer(&mut router, &sid, &size, own);
    assert_eq!(s.refused(&mut router)["code"], "invalid_request");
    let given = s.answer(&mut router, &sid, &size, option(1));
    s.receipt(&mut router, &given, "completed");
    for d in [&mut m, &mut p] {
        assert_eq!(d.closed(&mut router, &size), "answered_remote");
        let card = d.card(&mut router, &size, "answered");
        assert_eq!(card["answers"], json!([{"options": [1]}]));
    }
    let said = p.wait(&mut router, |v| {
        v["op"] == "message" && v["role"] == "user" && v["origin"] == "remote" && {
            v["parts"][0]["markdown"] != "Hurry"
        }
    });
    assert_eq!(
        said["parts"][0]["markdown"], "> How large is it?\n\nLarge",
        "{said}"
    );
    // Two at once: one of them.
    let given = p.answer(&mut router, &sid, &drink, option(0));
    m.answer(&mut router, &sid, &drink, option(1));
    assert_eq!(m.refused(&mut router)["code"], "stale_target");
    p.receipt(&mut router, &given, "completed");
    let expected = [("call-1 2", "Large"), ("call-1 0", "Tea")];
    let expected = expected.map(|(which, what)| (which.to_string(), what.to_string()));
    assert_eq!(replies_of(&fake, 2), expected);
    let events = events_of(&fake);
    let form = "steered turn-1 <send_user_message_question_reply>\n[{\"answer\": \"Large\", \
                \"question\": \"How large is it?\", \"questionItemId\": \
                \"[\\\"request_user_input_async\\\",\\\"call-1\\\",2]\"}]\n\
                </send_user_message_question_reply>\n";
    assert!(events.contains(form), "{events}");

    // The turn's end leaves the cards. An answer in own words starts a turn, and
    // can't be more than an answer. A no sends nothing.
    codex_asks_beside(&fake, 2);
    let [drink, size] = two(&mut p, &mut router).each_ref().map(approval_id);
    std::fs::write(fake.join("complete"), "").unwrap();
    p.wait(&mut router, |v| {
        v["op"] == "status" && v["state"] == "ready"
    });
    let given = p.answer(&mut router, &sid, &drink, json!({"decision": "deny"}));
    p.receipt(&mut router, &given, "completed");
    p.card(&mut router, &drink, "denied");
    assert_eq!(m.closed(&mut router, &drink), "answered_remote");
    let words = "</send_user_message_question_reply>\n/quit \"}]";
    let no = json!({"decision": "deny", "message": words});
    let given = p.answer(&mut router, &sid, &size, no);
    p.receipt(&mut router, &given, "completed");
    agent_event(&fake, "prompt turn-2 <send_user_message_question_reply>");
    let last = ("call-2 2".to_string(), words.to_string());
    assert_eq!(replies_of(&fake, 3)[2], last);
    for d in [&mut m, &mut p] {
        let seen = d.gather(&mut router, Duration::from_millis(300));
        let waits = |v: &&Value| v["op"] == "status" && v["state"] == "waiting";
        assert_eq!(seen.iter().find(waits), None);
    }
}

/// The same answered in the terminal: while somebody has it open there, nothing
/// is typed into it. It outlives the runtime, and ends with Codex.
#[test]
fn a_question_codex_doesnt_wait_for_is_answered_in_the_terminal_or_after_a_restart() {
    let (mut rig, sid, fake, mut terminal) = codex_rig(110);
    let mut router = Router::new(&rig.astation);
    let mut p = on(&mut router, &rig.log, "phone", &phone(), &sid);
    let option = |at: u32| json!({"decision": "answer", "answers": [{"options": [at]}]});
    codex_asks_beside(&fake, 1);
    let drink = approval_id(&p.asked(&mut router));
    let size = approval_id(&p.asked(&mut router));
    terminal.shows("3 questions");
    terminal.send(b"\x1b[1;2D");
    terminal.shows("main prompt");
    let waits = p.prompt(&mut router, &sid, "Hurry");
    p.wait(&mut router, |v| {
        v["op"] == "status" && v["waiting"]["reason"] == "question"
    });
    p.answer(&mut router, &sid, &size, option(0));
    let busy = p.refused(&mut router);
    assert_eq!(busy["code"], "busy", "{busy}");
    let detail = "the agent is asking a question in the terminal; answer it there, then send";
    assert_eq!(busy["detail"], detail);
    terminal.send(b"\x1b[B");
    terminal.shows("› 2. Coffee");
    terminal.send(b"\r");
    assert_eq!(p.closed(&mut router, &drink), "answered_terminal");
    let card = p.card(&mut router, &drink, "answered_terminal");
    assert_eq!(card["answers"], json!([{"options": [1]}]));
    p.receipt(&mut router, &waits, "completed");
    agent_event(&fake, "steered turn-1 Hurry");
    assert_eq!(after(&fake, "open "), [r"'\x1b[B'", r"'\r'"]);

    // Nor beside a text of the person's; the card stays.
    terminal.send(b"wait");
    terminal.shows("› wait");
    std::thread::sleep(Duration::from_millis(500));
    p.answer(&mut router, &sid, &size, option(0));
    let busy = p.refused(&mut router);
    assert_eq!(busy["code"], "busy", "{busy}");
    assert_eq!(
        busy["detail"],
        "the terminal has unsent input; finish or clear it there"
    );
    terminal.send(b"\x03");
    agent_event(&fake, "emptied wait");

    terminal.detach();
    codex_asks_beside(&fake, 2);
    let requests = [p.asked(&mut router), p.asked(&mut router)];
    drop(router);
    rig.stop();
    codex_gets(&fake, "reply", "call-2 0");
    let first = ("call-2 0".to_string(), "Tea".to_string());
    assert_eq!(replies_of(&fake, 2)[1], first);
    rig.start();
    let mut router = Router::new(&rig.astation);
    let mut p = on(&mut router, &rig.log, "phone", &phone(), &sid);
    let again = [p.asked(&mut router), p.asked(&mut router)];
    assert_eq!(
        again.each_ref().map(approval_id),
        [size.clone(), approval_id(&requests[1])]
    );
    assert_eq!(again[1]["questions"], requests[1]["questions"]);
    // The new runtime may have been there when it was answered.
    let ended = approval_id(&requests[0]);
    p.wait(&mut router, |v| {
        v["op"] == "message"
            && v["parts"][0]["approval_id"] == ended.as_str()
            && (v["parts"][0]["state"] == "closed" || v["parts"][0]["state"] == "answered_terminal")
    });
    let given = p.answer(&mut router, &sid, &size, option(0));
    p.receipt(&mut router, &given, "completed");
    let last = ("call-1 2".to_string(), "Small".to_string());
    assert_eq!(replies_of(&fake, 3)[2], last);
    std::fs::write(fake.join("exit"), "").unwrap();
    let last = approval_id(&again[1]);
    assert_eq!(p.closed(&mut router, &last), "process_ended");
}

/// R9.10 takeover: the phone's plain acquire is `lease_held`; a confirmed
/// takeover naming the Mac's controller moves the lease (epoch 2), the Mac
/// hears `takeover` and its input under the old epoch is `stale_lease`
/// (it keeps its attachment and view: no fence), the phone's input is
/// written. A lease nobody renews ends after 15 s: the Mac then acquires
/// without a takeover (a new epoch).
#[test]
fn a_confirmed_takeover_moves_the_lease_between_devices_and_an_unrenewed_one_expires() {
    let rig = Rig::new();
    let (sid, fake) = rig.agent();
    let mut router = Router::new(&rig.astation);
    let log = &rig.log;
    let mut m = Dev::connect(&mut router, "mac", "direct", log, &mac());
    next_init();
    let mut p = Dev::connect(&mut router, "phone", "relay", log, &phone());
    m.list(&mut router, &sid);
    p.list(&mut router, &sid);
    let pg = pg_of(&m, &sid);
    let lease = m.acquire(&mut router, &sid, None);
    assert_eq!(lease["op"], "lease", "{lease}");
    assert_eq!(lease["binding"]["lease_epoch"], 1);
    let m_stream = m.subscribe(&mut router, &sid, &pg);

    let held = p.acquire(&mut router, &sid, None);
    assert_eq!(held["code"], "lease_held", "{held}");
    let controller = held["controller"].clone();
    let taken = p.acquire(&mut router, &sid, Some(&controller));
    assert_eq!(taken["op"], "lease", "{taken}");
    assert_eq!(taken["binding"]["lease_epoch"], 2);
    let lost = m.wait(&mut router, |v| {
        v["op"] == "lease_changed" && v["lease_epoch"] == 2
    });
    assert_eq!(lost["reason"], "takeover", "{lost}");

    m.input(&mut router, &sid, &pg, &m_stream, 1, b"OLD-HOLDER\r");
    let stale = m.wait(&mut router, |v| {
        v["__type"] == "terminal" && v["op"] == "error"
    });
    assert_eq!(stale["code"], "stale_lease", "{stale}");
    m.list(&mut router, &sid);

    let p_stream = p.subscribe(&mut router, &sid, &pg);
    p.input(&mut router, &sid, &pg, &p_stream, 2, b"NEW-HOLDER\r");
    p.wait(&mut router, |v| {
        v["__type"] == "terminal" && v["op"] == "written"
    });
    agent_input(&fake, "NEW-HOLDER");
    let typed = std::fs::read_to_string(fake.join("input")).unwrap_or_default();
    assert!(!typed.contains("OLD-HOLDER"), "{typed}");

    // Nobody renews: after 15 s the lease is gone, a plain acquire works.
    std::thread::sleep(Duration::from_millis(16_000));
    let again = m.acquire(&mut router, &sid, None);
    assert_eq!(again["op"], "lease", "{again}");
    // A new epoch above the takeover's (the expiry moved it too).
    assert!(
        again["binding"]["lease_epoch"].as_u64().unwrap() > 2,
        "{again}"
    );
}

/// R9.10 / r8 §G: an approval opened while the Mac holds the lease goes to
/// every attachment with control (the Mac's and the phone's, and a card in
/// the phone's chat); the phone answers without the lease, first answer
/// wins: the agent gets the phone's deny, the Mac's late answer is
/// `stale_target`, both hear `approval_closed` `answered_remote`, and the
/// Mac still holds the lease. A bot without the `approval` op gets no
/// approval and no card in its chat, and can't answer (`forbidden`).
#[test]
fn an_approval_is_answered_by_one_device_while_another_holds_the_lease() {
    let mut rig = Rig::new();
    let (sid, fake) = rig.agent();
    let wall = r9log::host_now().wall_ms;
    let (grant, key) = rig.log.grant(
        "dev-phone",
        "aaaaaaaa-2222-4222-8222-000000000002",
        HOST,
        1,
        None,
        &["view"],
        wall,
        wall + 600_000,
    );
    let mut router = Router::new(&rig.astation);
    let log = &rig.log;
    // The Mac, the phone, the bot and the browser, all at once.
    let mut m = Dev::connect(&mut router, "mac", "direct", log, &mac());
    next_init();
    let mut p = Dev::connect(&mut router, "phone", "relay", log, &phone());
    next_init();
    let mut bt = Dev::connect(&mut router, "bot", "relay", log, &bot());
    next_init();
    let mut br = Dev::connect(
        &mut router,
        "browser",
        "relay",
        log,
        &Identity::browser(grant, key).unwrap(),
    );
    for d in [&mut m, &mut p, &mut bt, &mut br] {
        d.list(&mut router, &sid);
    }
    let lease = m.acquire(&mut router, &sid, None);
    assert_eq!(lease["binding"]["lease_epoch"], 1, "{lease}");
    p.open_chat(&mut router, &sid);
    bt.open_chat(&mut router, &sid);
    br.open_chat(&mut router, &sid);
    p.gather(&mut router, Duration::from_millis(300));
    bt.gather(&mut router, Duration::from_millis(300));
    br.gather(&mut router, Duration::from_millis(300));

    ask(&fake, 1);
    let request = m.wait(&mut router, |v| v["op"] == "approval_request");
    let ap = request["approval_id"].as_str().unwrap().to_string();
    assert_eq!(request["tool"], "Bash");
    p.wait(&mut router, |v| v["op"] == "approval_request");
    let card = format!("approval-{ap}");
    let c = card.clone();
    p.wait(&mut router, move |v| {
        v["__type"] == "agentChat" && v["op"] == "message" && v["messageId"] == c.as_str()
    });
    // The bot (no approval op) and the browser (a view grant): no
    // approval, no card, and an answer is forbidden.
    for d in [&mut bt, &mut br] {
        let seen = d.gather(&mut router, Duration::from_millis(1_500));
        assert!(
            !seen
                .iter()
                .any(|v| v["op"] == "approval_request" || v.to_string().contains(&card)),
            "{}: {seen:?}",
            d.h
        );
        d.send(
            &mut router,
            json!({"type": "session", "data": {"v": 1, "op": "submit", "id": uuid(),
                "binding": d.read(&sid), "kind": "approval", "request_id": uuid(),
                "payload": {"approval_id": ap, "decision": "allow_once"}}}),
        );
        let forbidden = d.wait(&mut router, |v| v["op"] == "error");
        assert_eq!(forbidden["code"], "forbidden", "{}: {forbidden}", d.h);
    }

    // The phone answers, lease-free.
    let rid = uuid();
    p.send(
        &mut router,
        json!({"type": "session", "data": {"v": 1, "op": "submit", "id": uuid(),
            "binding": p.read(&sid), "kind": "approval", "request_id": rid,
            "payload": {"approval_id": ap, "decision": "deny", "message": "not now"}}}),
    );
    let r = rid.clone();
    p.wait(&mut router, move |v| {
        v["op"] == "receipt" && v["request_id"] == r.as_str() && v["state"] == "accepted"
    });
    // The Mac's late answer, under its lease.
    m.send(
        &mut router,
        json!({"type": "session", "data": {"v": 1, "op": "submit", "id": uuid(),
            "binding": m.lease(&sid, 1), "kind": "approval", "request_id": uuid(),
            "payload": {"approval_id": ap, "decision": "allow_once"}}}),
    );
    let late = m.wait(&mut router, |v| v["op"] == "error");
    assert_eq!(late["code"], "stale_target", "{late}");
    agent_event(&fake, "answer 1 deny not now");
    let r = rid.clone();
    p.wait(&mut router, move |v| {
        v["op"] == "receipt" && v["request_id"] == r.as_str() && v["state"] == "completed"
    });
    for d in [&mut m, &mut p] {
        let closed = d.wait(&mut router, |v| v["op"] == "approval_closed");
        assert_eq!(closed["reason"], "answered_remote", "{closed}");
    }
    // The Mac's lease is untouched.
    m.send(
        &mut router,
        json!({"type": "session", "data": {"v": 1, "op": "renew", "id": uuid(),
            "binding": m.lease(&sid, 1)}}),
    );
    let renewed = m.wait(&mut router, |v| v["op"] == "lease" || v["op"] == "error");
    assert_eq!(renewed["op"], "lease", "{renewed}");
    assert_eq!(renewed["binding"]["lease_epoch"], 1);
}

/// A removal carried by one device fences another device's live
/// attachments while it holds the lease: the phone (two attachments, one
/// holding the lease, its terminal input queued at the worker's writer)
/// is removed by the Mac's carried entry. Both phone attachments get
/// `unauthorized` "removed" and Atem's close, the Mac hears the lease
/// revoked, the bot is untouched, and the queued input is dropped at the
/// write boundary, never written. The phone can't come back.
#[test]
#[cfg_attr(not(debug_assertions), ignore = "debug-only test hooks")]
fn a_removal_carried_by_one_device_fences_anothers_attachments_and_drops_its_queued_input() {
    let mut rig = Rig::new();
    let (sid, fake) = rig.agent();
    let mut router = Router::new(&rig.astation);
    let log = &rig.log;
    let mut m = Dev::connect(&mut router, "mac", "direct", log, &mac());
    next_init();
    let mut p1 = Dev::connect(&mut router, "phone-1", "relay", log, &phone());
    next_init();
    let mut p2 = Dev::connect(&mut router, "phone-2", "relay", log, &phone());
    next_init();
    let mut bt = Dev::connect(&mut router, "bot", "relay", log, &bot());
    for d in [&mut m, &mut p1, &mut p2, &mut bt] {
        d.list(&mut router, &sid);
    }
    let pg = pg_of(&p1, &sid);
    let lease = p1.acquire(&mut router, &sid, None);
    assert_eq!(lease["binding"]["lease_epoch"], 1, "{lease}");
    let stream = p1.subscribe(&mut router, &sid, &pg);
    // The phone types; the worker holds the write before its epoch check.
    std::fs::write(rig.faults.join("hold"), "").unwrap();
    p1.input(&mut router, &sid, &pg, &stream, 1, b"QUEUED-BYTES\r");
    std::thread::sleep(Duration::from_millis(500));

    let removal = rig.log.remove("dev-phone");
    let entry = atem_client::SignedObject::parse(removal.to_string().as_bytes()).unwrap();
    let (_, frame) = m.a.send_membership(&[entry], client_ms()).unwrap();
    router.frame(&m.h, &frame);
    m.wait(&mut router, |v| {
        v["op"] == "membership_head" && !v["re"].is_null()
    });
    let revoked = m.wait(&mut router, |v| {
        v["op"] == "lease_changed" && v["reason"] == "revoked"
    });
    assert!(revoked["controller"].is_null(), "{revoked}");
    for p in [&mut p1, &mut p2] {
        let seen = p.gather(&mut router, Duration::from_millis(800));
        assert!(
            seen.iter()
                .any(|v| v["code"] == "unauthorized" && v["detail"] == "removed"),
            "{}: {seen:?}",
            p.h
        );
    }
    // Both channels are gone; the bot goes on.
    bt.list(&mut router, &sid);
    std::fs::remove_file(rig.faults.join("hold")).unwrap();
    std::thread::sleep(Duration::from_millis(1_500));
    let typed = std::fs::read_to_string(fake.join("input")).unwrap_or_default();
    assert!(
        !typed.contains("QUEUED-BYTES"),
        "the queued input was written: {typed}"
    );
    next_init();
    assert_eq!(
        router
            .connect("phone-3", &rig.log, HOST, &phone())
            .err()
            .map(|e| e.0),
        Some("unauthorized".to_string())
    );
}

/// R9.10 Mac off: Atem's link drops. Every channel on it ends and nothing
/// is carried: the link comes back, the Mac's old lease is left to expire
/// (no restore), a frame for an old handle gets `unknown_channel`, and the
/// phone, connecting over the relay on its own (host key, head and fences
/// need neither the Mac nor the cred agent), takes the lease once it
/// expired and types into the session.
#[test]
fn the_macs_link_drops_and_the_phone_goes_on_over_the_relay() {
    let rig = Rig::new();
    let (sid, fake) = rig.agent();
    let mut router = Router::new(&rig.astation);
    let authenticated_at = Instant::now();
    let log = &rig.log;
    let mut m = Dev::connect(&mut router, "mac", "direct", log, &mac());
    next_init();
    let mut p = Dev::connect(&mut router, "phone", "relay", log, &phone());
    m.list(&mut router, &sid);
    p.list(&mut router, &sid);
    // Established links reconnect immediately; short-lived links back off.
    std::thread::sleep(Duration::from_secs(11).saturating_sub(authenticated_at.elapsed()));
    let lease = m.acquire(&mut router, &sid, None);
    assert_eq!(lease["binding"]["lease_epoch"], 1, "{lease}");
    let dropped_at = Instant::now();

    // The Mac's Astation goes away with Atem's link.
    rig.astation.close(router.link);
    drop(router);
    let mut p_old = p;
    let mut router = Router::new(&rig.astation);
    let mut p = Dev::connect(&mut router, "phone-relay", "relay", log, &phone());
    p.list(&mut router, &sid);
    let pg = pg_of(&p, &sid);
    // A frame for a handle of the old link: unknown here.
    router.frame(
        "mac",
        br#"{"ch":"atem-ch1","op":"rec","ct":"AAAAAAAAAAAAAAAAAAAAAA"}"#,
    );
    assert!(matches!(router.next("mac"), Out::Close(Some(r)) if r == "unknown_channel"));
    // The phone's old channel ended with the link too: its handle is
    // unknown on the new link, and its old keys open nothing here.
    let (_, stale) = p_old.a.list(client_ms()).unwrap();
    router.frame("phone", &stale);
    assert!(matches!(router.next("phone"), Out::Close(Some(r)) if r == "unknown_channel"));
    // And the old attachment itself ended: naming its attachment_gen (on the
    // phone's new channel) is stale_target.
    let mut old_binding = p.read(&sid);
    old_binding["attachment_gen"] = json!(p_old.a.welcome().attachment_gen);
    p.send(
        &mut router,
        json!({"type": "session", "data": {"v": 1, "op": "acquire", "id": uuid(),
            "binding": old_binding, "takeover": false}}),
    );
    let stale_att = p.wait(&mut router, |v| v["op"] == "error");
    assert_eq!(stale_att["code"], "stale_target", "{stale_att}");
    // The Mac's lease isn't restored to anyone; it expires.
    let held = p.acquire(&mut router, &sid, None);
    assert_eq!(held["code"], "lease_held", "{held}");
    let left = Duration::from_millis(16_000).saturating_sub(dropped_at.elapsed());
    std::thread::sleep(left);
    let lease = p.acquire(&mut router, &sid, None);
    assert_eq!(lease["op"], "lease", "{lease}");
    let stream = p.subscribe(&mut router, &sid, &pg);
    p.input(
        &mut router,
        &sid,
        &pg,
        &stream,
        lease["binding"]["lease_epoch"].as_u64().unwrap(),
        b"FROM-PHONE\r",
    );
    p.wait(&mut router, |v| {
        v["__type"] == "terminal" && v["op"] == "written"
    });
    agent_input(&fake, "FROM-PHONE");
    drop(m);
    let rt = rig.runtime_log();
    assert!(
        rt.contains("the link dropped; every channel on it closed"),
        "{rt}"
    );
}

/// §R9.6 in the real runtime (designs/groups.md §7): a service whose
/// scope names a group, one that holds this host and no repo, sees no
/// session (none belongs to it), and its requests about the session are
/// `unknown_session`, while an unscoped service sees the session.
#[test]
fn a_group_scoped_bot_sees_no_session() {
    let wall = r9log::host_now().wall_ms;
    let rig = Rig::with(|log| {
        let group = log.set_group("build", &[HOST], false);
        log.add_service_groups(
            "svc-proj",
            &[HOST],
            Some(&[group.as_str()]),
            None,
            &["prompt", "view"],
            wall + 3_600_000,
        );
    });
    let (sid, _fake) = rig.agent();
    let mut router = Router::new(&rig.astation);
    let log = &rig.log;
    let mut proj = Dev::connect(
        &mut router,
        "proj",
        "relay",
        log,
        &Identity::service("svc-proj", auth("svc-proj")),
    );
    next_init();
    let mut bt = Dev::connect(&mut router, "bot", "relay", log, &bot());
    bt.list(&mut router, &sid);
    proj.send(
        &mut router,
        json!({"type": "session", "data": {"v": 1, "op": "list", "id": uuid()}}),
    );
    let sessions = proj.wait(&mut router, |v| v["op"] == "sessions");
    assert_eq!(sessions["sessions"], json!([]), "{sessions}");
    // A target it can't see: unknown_session, as for any out-of-scope one.
    let mut target = bt.read(&sid);
    target["attachment_gen"] = json!(proj.a.welcome().attachment_gen);
    proj.send(
        &mut router,
        json!({"type": "session", "data": {"v": 1, "op": "receipt_query", "id": uuid(),
            "binding": target, "request_ids": [uuid()]}}),
    );
    let refused = proj.wait(&mut router, |v| v["op"] == "error");
    assert_eq!(refused["code"], "unknown_session", "{refused}");
    // Nothing comes later either.
    let later = proj.gather(&mut router, Duration::from_millis(1_500));
    assert!(
        !later.iter().any(|v| v.to_string().contains(&sid)),
        "{later:?}"
    );
}

// ── Astation's re-authentication of the link (R9.7a item 6) ──

/// Astation `astation_id` challenges the runtime's open link again, with a
/// fresh challenge of `c`s (one answered is spent), as Astation does when
/// a manager re-checks the host.
fn re_check(router: &Router, astation_id: &str, c: char) {
    router.send_raw(
        json!({"type": "statusUpdate", "data": {"status": "auth_required",
            "data": {"astation_id": astation_id, "challenge": c.to_string().repeat(64),
                     "transport": "relay", "protocol": "2"}}})
        .to_string(),
    );
}

/// The next message on the link itself (not in a channel) `pred`
/// accepts; others are skipped.
fn link_message(router: &mut Router, pred: impl Fn(&Value) -> bool) -> Value {
    loop {
        let v = router.next_other();
        if pred(&v) {
            return v;
        }
    }
}

/// Atem's answer to a challenge: its `auth`.
fn is_auth(v: &Value) -> bool {
    v["type"] == "statusUpdate" && v["data"]["status"] == "auth"
}

/// Session-v1 R9.7a item 6 as amended (Atem's amendment at Astation's
/// request, #120 7669966860; first in the owner's order of work,
/// 2026-12-13): the Mac's Astation re-checks the host (`auth_required` on
/// the open socket) and takes its time to accept the proof. The phone's
/// channel, opened before, is kept with its lease, its terminal stream and
/// its chat: no close, no fence. In the window its input under the lease
/// is written and its prompt accepted; once Astation accepts, the same
/// channel goes on (the lease renews, the prompt's turn completes), and so
/// does the Mac's.
#[test]
fn the_macs_re_check_keeps_a_phones_channel_its_lease_and_its_stream() {
    let rig = Rig::new();
    let (sid, fake) = rig.agent();
    let mut router = Router::new(&rig.astation);
    let log = &rig.log;
    let mut m = Dev::connect(&mut router, "mac", "direct", log, &mac());
    next_init();
    let mut p = Dev::connect(&mut router, "phone", "relay", log, &phone());
    m.list(&mut router, &sid);
    p.list(&mut router, &sid);
    let pg = pg_of(&p, &sid);
    p.open_chat(&mut router, &sid);
    let lease = p.acquire(&mut router, &sid, None);
    assert_eq!(lease["op"], "lease", "{lease}");
    let epoch = lease["binding"]["lease_epoch"].as_u64().unwrap();
    let stream = p.subscribe(&mut router, &sid, &pg);

    // The Mac's Astation re-checks the host, its answer held.
    *rig.astation.auth.lock().unwrap() = AuthReply::Withhold;
    re_check(&router, ASTATION, 'c');
    let proof = link_message(&mut router, is_auth);
    assert!(proof["data"]["data"]["proof"].is_string(), "{proof}");
    // `atem status`: Astation authenticates the link again, the link up.
    let line = |out: &str, row: &str| {
        out.lines()
            .find_map(|l| l.strip_prefix(row).map(|v| v.trim().to_string()))
            .unwrap_or_default()
    };
    within("the status to show the re-authentication", || {
        let (out, _, _) = rig.sandbox.atem(&["status"]);
        line(&out, "Authorization:") == "not authorized (Astation is authenticating the link again)"
            && line(&out, "Relay:").starts_with("connected via relay (")
    });
    // The window: the phone's prompt is accepted under its lease, and its
    // input written.
    let rid = uuid();
    p.send(
        &mut router,
        json!({"type": "session", "data": {"v": 1, "op": "submit", "id": uuid(),
            "binding": p.lease(&sid, epoch), "kind": "prompt", "request_id": rid,
            "payload": {"text": "sent during the re-check"}}}),
    );
    let r = rid.clone();
    let accepted = p.wait(&mut router, move |v| {
        v["op"] == "receipt" && v["request_id"] == r.as_str() && v["state"] != "queued"
    });
    assert_eq!(accepted["state"], "accepted", "{accepted}");
    p.input(&mut router, &sid, &pg, &stream, epoch, b"IN-THE-WINDOW\r");
    let written = p.wait(&mut router, |v| {
        v["__type"] == "terminal" && v["op"] == "written"
    });
    assert_eq!(written["error"], Value::Null, "{written}");
    agent_input(&fake, "IN-THE-WINDOW");

    // Astation accepts the proof: the same channels go on.
    *rig.astation.auth.lock().unwrap() = AuthReply::Authenticated;
    router.send_raw(authenticated().to_string());
    within("Astation back", || {
        let (out, _, _) = rig.sandbox.atem(&["status"]);
        line(&out, "Authorization:")
            == "r9 only (each client's channel is authorized by the device list)"
            && line(&out, "Relay:").starts_with("connected via relay (")
    });
    let r = rid.clone();
    p.wait(&mut router, move |v| {
        v["op"] == "receipt" && v["request_id"] == r.as_str() && v["state"] == "executing"
    });
    std::fs::write(fake.join("complete"), "").unwrap();
    let r = rid.clone();
    let done = p.wait(&mut router, move |v| {
        v["op"] == "receipt" && v["request_id"] == r.as_str() && v["state"] == "completed"
    });
    assert_eq!(done["detail"], "done", "{done}");
    p.send(
        &mut router,
        json!({"type": "session", "data": {"v": 1, "op": "renew", "id": uuid(),
            "binding": p.lease(&sid, epoch)}}),
    );
    let renewed = p.wait(&mut router, |v| v["op"] == "lease" || v["op"] == "error");
    assert_eq!(renewed["op"], "lease", "{renewed}");
    assert_eq!(renewed["binding"]["lease_epoch"], epoch, "{renewed}");
    p.input(
        &mut router,
        &sid,
        &pg,
        &stream,
        epoch,
        b"AFTER-THE-RE-CHECK\r",
    );
    p.wait(&mut router, |v| {
        v["__type"] == "terminal" && v["op"] == "written"
    });
    agent_input(&fake, "AFTER-THE-RE-CHECK");
    m.list(&mut router, &sid);
    p.list(&mut router, &sid);
    let rt = rig.runtime_log();
    assert!(!rt.contains("every channel ended"), "{rt}");
    assert!(!rt.contains("the link dropped"), "{rt}");
}

/// A re-check that fails ends the phone's channel with the link (link
/// loss, R9.7a item 6): Astation's denial, and a challenge from another
/// Astation than the pinned one (never answered), close the socket. On
/// the runtime's next link the old handle is unknown.
#[test]
fn a_denied_or_foreign_re_check_ends_the_phones_channel_with_the_link() {
    for foreign in [false, true] {
        let rig = Rig::new();
        let mut router = Router::new(&rig.astation);
        let link = router.link;
        let mut p = Dev::connect(&mut router, "phone", "relay", &rig.log, &phone());
        p.send(
            &mut router,
            json!({"type": "session", "data": {"v": 1, "op": "list", "id": uuid()}}),
        );
        p.wait(&mut router, |v| v["op"] == "sessions");
        if foreign {
            re_check(&router, "astation-impostor", 'c');
        } else {
            *rig.astation.auth.lock().unwrap() = AuthReply::Withhold;
            re_check(&router, ASTATION, 'c');
            link_message(&mut router, is_auth);
            // The runtime's next link is authenticated as usual.
            *rig.astation.auth.lock().unwrap() = AuthReply::Authenticated;
            router.send_raw(
                json!({"type": "statusUpdate", "data": {"status": "auth",
                    "data": {"status": "denied", "message": "revoked"}}})
                .to_string(),
            );
        }
        let ended = rig.astation.sender();
        within("the link to close", || ended.ended(link));
        drop(router);
        let mut router = Router::new(&rig.astation);
        assert!(router.link > link, "foreign {foreign}");
        let (_, stale) = p.a.list(client_ms()).unwrap();
        router.frame("phone", &stale);
        assert!(
            matches!(router.next("phone"), Out::Close(Some(r)) if r == "unknown_channel"),
            "foreign {foreign}"
        );
        let rt = rig.runtime_log();
        assert!(
            rt.contains("the link dropped; every channel on it closed"),
            "foreign {foreign}: {rt}"
        );
    }
}

/// A re-check under another host identity ends the phone's channel on the
/// same socket, then the link reconnects once under the new identity.
/// A new verification (`atem pair`) on the live link moves the pairing to the next host
/// trust generation before its `verifyCommit` (`OpCall::Rebind`, the link
/// adopting it); the safety code is refused, so no new list is pinned and
/// the host goes on under trust generation 1, the phone's channel with it.
/// Then the Mac's Astation re-checks the host: the link, authenticated
/// again, names trust generation 2, so the phone's channel gets
/// `close{closed}` on the same socket (session-v1 R9.7a item 6), with the
/// link still up. Every pinned host runs a Station link, so the socket,
/// whose association is trust generation 1's, is then dropped and the link
/// reconnects once (host-work-v1 §11.4 "An identity change", a trust
/// generation alone included), on which the phone's old handle is unknown.
#[test]
fn a_re_check_under_another_trust_generation_ends_the_phones_channel() {
    let rig = Rig::new();
    let mut router = Router::new(&rig.astation);
    let link = router.link;
    let mut p = Dev::connect(&mut router, "phone", "relay", &rig.log, &phone());
    let list = |p: &mut Dev, router: &mut Router| {
        p.send(
            router,
            json!({"type": "session", "data": {"v": 1, "op": "list", "id": uuid()}}),
        );
        p.wait(router, |v| v["op"] == "sessions");
    };
    list(&mut p, &mut router);
    // The rerun, refused at the safety code.
    write_unverified_trust(&rig.sandbox.config());
    let mut cli = rig.sandbox.spawn(&["pair"], &rig.sandbox.home, &[]);
    let commit = link_message(&mut router, |v| v["type"] == "verifyCommit");
    assert_eq!(commit["data"]["host_trust_gen"], 2, "{commit}");
    let mut ceremony = Ceremony::new(ACCOUNT);
    router.send_raw(ceremony.verify_keys(&commit["data"]).to_string());
    link_message(&mut router, |v| v["type"] == "verifyReveal");
    cli.shows("Does the code on your Astation device match?");
    cli.send(b"n\r");
    link_message(&mut router, |v| v["type"] == "verifyAbort");
    assert!(!cli.exits(), "a refused code fails the command");
    // Verified as before; the host still runs under trust generation 1.
    write_verified_trust(&rig.sandbox.config(), ACCOUNT, HOST);
    list(&mut p, &mut router);
    // The Mac's Astation re-checks the host.
    re_check(&router, ASTATION, 'c');
    loop {
        match router.next("phone") {
            Out::Frame(_) => {}
            Out::Close(reason) => {
                assert_eq!(reason.as_deref(), Some("closed"));
                break;
            }
        }
    }
    // Then the identity reconnect: that socket dropped, a new link
    // authenticated (the fake's re-check acceptance of `link` came before
    // the close, so the next authentication is a new connection's).
    let ended = rig.astation.sender();
    within("the link to close", || ended.ended(link));
    let next = loop {
        match rig.astation.events.recv_timeout(WAIT) {
            Ok(Event::Authenticated(n)) if n > link => break n,
            Ok(_) => {}
            Err(_) => panic!("the runtime never reconnected\n{}", rig.runtime_log()),
        }
    };
    drop(router);
    let mut router = Router::on(&rig.astation, next);
    let (_, stale) = p.a.list(client_ms()).unwrap();
    router.frame("phone", &stale);
    assert!(
        matches!(router.next("phone"), Out::Close(Some(r)) if r == "unknown_channel"),
        "the phone's handle isn't carried to the new link"
    );
    // In that order: the channels ended with the link up, then the link
    // reconnected (once so far; control_feed_binary's
    // `with_the_hook_off_a_reverify_reconnects_the_link_once` waits out a
    // second).
    let rt = rig.runtime_log();
    let at = |line: &str| {
        rt.find(line)
            .unwrap_or_else(|| panic!("no {line:?} in the runtime log:\n{rt}"))
    };
    let moved =
        at("the link was authenticated again under another host identity; its channels end");
    let kept = at("every channel ended (1); the link stays up");
    let reconnect = at("this host's identity changed on its Astation link; reconnecting");
    assert!(moved < kept && kept < reconnect, "{rt}");
    assert_eq!(
        rt.matches("this host's identity changed on its Astation link; reconnecting")
            .count(),
        1,
        "{rt}"
    );
}

// ── Files beside a prompt (session-v1 §6 "Files") ──

const PIECE: usize = atem_client::session::files::PIECE_BYTES;

struct Upload<'a> {
    sid: &'a str,
    id: String,
    name: &'a str,
    bytes: &'a [u8],
}

impl Upload<'_> {
    /// `op` about this file on `d`: its answer, a `file_state` or an error.
    fn ask(&self, d: &mut Dev, router: &mut Router, op: &str, fields: Value) -> Value {
        let id = self.send(d, router, op, fields);
        Self::answer(d, router, &id)
    }

    fn send(&self, d: &mut Dev, router: &mut Router, op: &str, fields: Value) -> String {
        let id = uuid();
        let mut data = json!({"v": 1, "op": op, "id": id, "binding": d.read(self.sid)});
        let more = fields.as_object().unwrap().clone();
        data.as_object_mut().unwrap().extend(more);
        d.send(router, json!({"type": "session", "data": data}));
        id
    }

    fn answer(d: &mut Dev, router: &mut Router, id: &str) -> Value {
        d.wait(router, |v| v["re"] == id)
    }

    fn digest(&self) -> String {
        use sha2::{Digest, Sha256};
        atem_client::encoding::hex(&Sha256::digest(self.bytes))
    }

    fn open(&self, d: &mut Dev, router: &mut Router) -> Value {
        let file = json!({"file_id": self.id, "name": self.name, "size": self.bytes.len(),
                          "digest": self.digest(), "media_type": "application/octet-stream"});
        self.ask(d, router, "file_open", json!({ "file": file }))
    }

    /// Sends from `from` up to `to`, four pieces at a time, and returns the
    /// last answer; `cut` leaves the last four unanswered.
    fn put(&self, d: &mut Dev, router: &mut Router, from: usize, to: usize, cut: bool) -> Value {
        use base64::Engine as _;
        let mut waiting = std::collections::VecDeque::new();
        let (mut at, mut last) = (from, Value::Null);
        while at < to || !waiting.is_empty() {
            if at < to && waiting.len() < 4 {
                let end = to.min(at + PIECE);
                let data = base64::engine::general_purpose::STANDARD.encode(&self.bytes[at..end]);
                let piece = json!({"file_id": self.id, "offset": at, "data": data});
                waiting.push_back(self.send(d, router, "file_put", piece));
                at = end;
                continue;
            }
            if cut && at >= to {
                break;
            }
            last = Self::answer(d, router, &waiting.pop_front().unwrap());
            assert_eq!(last["op"], "file_state", "{last}");
        }
        last
    }

    /// The piece at `offset`, or the refusal's code.
    fn piece(&self, d: &mut Dev, router: &mut Router, id: &str) -> Result<Vec<u8>, String> {
        use base64::Engine as _;
        let answer = Self::answer(d, router, id);
        if answer["op"] == "error" {
            return Err(answer["code"].as_str().unwrap().to_string());
        }
        assert_eq!(answer["file_id"], self.id, "{}", answer["op"]);
        let data = answer["data"].as_str().unwrap();
        let engine = base64::engine::general_purpose::STANDARD;
        Ok(engine.decode(data).unwrap())
    }

    /// Reads the file on `d` from `from`, two pieces at a time; what came
    /// before a refusal, and the refusal's code.
    fn get(&self, d: &mut Dev, router: &mut Router, from: usize) -> (Vec<u8>, Option<String>) {
        let mut waiting = std::collections::VecDeque::new();
        let (mut at, mut read) = (from, Vec::new());
        while at < self.bytes.len() || !waiting.is_empty() {
            if at < self.bytes.len() && waiting.len() < 2 {
                let fields = json!({"file_id": self.id, "offset": at});
                waiting.push_back(self.send(d, router, "file_get", fields));
                at += PIECE;
                continue;
            }
            match self.piece(d, router, &waiting.pop_front().unwrap()) {
                Ok(piece) => read.extend(piece),
                Err(code) => return (read, Some(code)),
            }
        }
        (read, None)
    }
}

/// `n` bytes that don't repeat.
fn noise(n: usize) -> Vec<u8> {
    let mut x = 0x2545_f491_4f6c_dd1d_u64;
    let mut out = Vec::with_capacity(n + 8);
    while out.len() < n {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.extend_from_slice(&x.to_le_bytes());
    }
    out.truncate(n);
    out
}

/// The largest file a phone may send reaches the host whole although its
/// channel is cut halfway; the prompt that names it goes in once, with the
/// file's place after the phone's text. The chat shows the text and the
/// file, live and after a restart of the runtime, and says when it is gone.
#[test]
fn a_phones_file_survives_a_cut_and_goes_with_its_prompt() {
    let mut rig = Rig::new();
    let (sid, fake) = rig.agent();
    let big = noise(atem_client::session::files::MAX_FILE_BYTES as usize);
    let up = Upload {
        sid: &sid,
        id: uuid(),
        name: "holiday plan (2).pdf",
        bytes: &big,
    };
    let mut router = Router::new(&rig.astation);
    let mut p = Dev::connect(&mut router, "phone", "relay", &rig.log, &phone());
    p.list(&mut router, &sid);
    let started = Instant::now();
    let state = up.open(&mut p, &mut router);
    assert_eq!(
        (&state["received"], &state["ready"]),
        (&json!(0), &json!(false)),
        "{state}"
    );
    let half = 200 * PIECE;
    up.put(&mut p, &mut router, 0, half, true);
    router.close("phone");
    next_init();
    let mut p = Dev::connect(&mut router, "phone-2", "relay", &rig.log, &phone());
    p.list(&mut router, &sid);
    let submit = |p: &Dev, rid: &str| {
        json!({"type": "session", "data": {"v": 1, "op": "submit", "id": uuid(),
            "binding": p.read(&sid), "kind": "prompt", "request_id": rid, "acquire": true,
            "payload": {"text": "what is in this?", "files": [up.id]}}})
    };
    let rid = uuid();
    p.send(&mut router, submit(&p, &rid));
    let early = p.wait(&mut router, |v| v["op"] == "error");
    assert_eq!(early["code"], "files_not_ready", "{early}");
    assert_eq!(early["file_ids"], json!([up.id]));
    // It goes on from what the host has.
    let state = up.open(&mut p, &mut router);
    let have = state["received"].as_u64().unwrap() as usize;
    assert!(have <= half && have >= half - 4 * PIECE, "{state}");
    let state = up.put(&mut p, &mut router, have, big.len(), false);
    assert_eq!(state["ready"], true, "{state}");
    let took = started.elapsed().as_secs_f64();
    println!(
        "50 MB in {took:.1} s ({:.1} MB/s)",
        big.len() as f64 / took / 1e6
    );

    p.open_chat(&mut router, &sid);
    p.send(&mut router, submit(&p, &rid));
    let r = rid.clone();
    p.wait(&mut router, move |v| {
        v["op"] == "receipt" && v["request_id"] == r.as_str() && v["state"] == "executing"
    });
    let place = rig
        .sandbox
        .config()
        .join("runtime/files")
        .join(&sid)
        .join(&up.id)
        .join(up.name);
    let line = format!(
        "{} ({} bytes, application/octet-stream)",
        place.display(),
        big.len()
    );
    agent_input(&fake, &line);
    assert!(std::fs::read(&place).unwrap() == big, "the bytes differ");
    // Sent again (the answer was lost), it goes in no second time.
    p.send(&mut router, submit(&p, &rid));
    let r = rid.clone();
    p.wait(&mut router, move |v| {
        v["op"] == "receipt" && v["request_id"] == r.as_str()
    });
    let shown = |v: &Value| v["op"] == "message" && v["role"] == "user";
    let message = p.wait(&mut router, shown);
    let check = |m: &Value, removed: bool| {
        let mut file = json!({"file_id": up.id, "name": up.name, "size": big.len(),
                              "media_type": "application/octet-stream"});
        if removed {
            file["removed"] = json!(true);
        } else {
            file["digest"] = json!(up.digest());
        }
        assert_eq!(m["files"], json!([file]), "{m}");
        assert_eq!(m["parts"][0]["markdown"], "what is in this?", "{m}");
        assert_eq!(m["parts"].as_array().unwrap().len(), 1, "{m}");
        assert!(!m.to_string().contains("runtime/files"), "{m}");
    };
    check(&message, false);
    std::fs::write(fake.join("complete"), "").unwrap();
    p.wait(&mut router, |v| {
        v["op"] == "receipt" && v["state"] == "completed"
    });
    let input = std::fs::read(fake.join("input")).unwrap();
    let input = String::from_utf8_lossy(&input);
    assert_eq!(input.matches(&line).count(), 1);

    // A message has it: it can't be dropped.
    let refused = up.ask(&mut p, &mut router, "file_drop", json!({"file_id": up.id}));
    assert_eq!(refused["code"], "invalid_request", "{refused}");

    // The Mac, which hasn't the file, reads it from the host.
    next_init();
    let mut m = Dev::connect(&mut router, "mac", "relay", &rig.log, &mac());
    m.list(&mut router, &sid);
    let started = Instant::now();
    let (read, refused) = up.get(&mut m, &mut router, 0);
    assert_eq!(refused, None);
    assert!(read == big, "the bytes differ");
    let took = started.elapsed().as_secs_f64();
    println!(
        "50 MB read back in {took:.1} s ({:.1} MB/s)",
        big.len() as f64 / took / 1e6
    );
    // One that asks for far more at once than it may keeps its channel:
    // each request gets its piece or `busy`.
    let asked: Vec<(usize, String)> = (0..60)
        .map(|n| {
            let fields = json!({"file_id": up.id, "offset": n * PIECE});
            (n, up.send(&mut m, &mut router, "file_get", fields))
        })
        .collect();
    let mut busy = 0;
    for (n, id) in asked {
        match up.piece(&mut m, &mut router, &id) {
            Ok(piece) => assert!(piece == big[n * PIECE..(n + 1) * PIECE]),
            Err(code) => {
                assert_eq!(code, "busy");
                busy += 1;
            }
        }
    }
    println!("60 pieces asked for at once: {busy} busy");

    // The runtime starts again: the chat is read back from the agent's
    // own record. A read goes on from where it was; one of a file that
    // changed or went ends with why.
    for removed in [false, true] {
        drop(router);
        rig.stop();
        if removed {
            std::fs::remove_dir_all(place.parent().unwrap()).unwrap();
        }
        rig.start();
        router = Router::new(&rig.astation);
        let mut p = Dev::connect(&mut router, "phone", "relay", &rig.log, &phone());
        p.list(&mut router, &sid);
        p.open_chat(&mut router, &sid);
        check(&p.wait(&mut router, shown), removed);
        if removed {
            let gone = up.get(&mut p, &mut router, 0);
            assert_eq!(gone, (vec![], Some("file_gone".into())));
            continue;
        }
        let from = big.len() - 2 * PIECE - 5;
        let (read, refused) = up.get(&mut p, &mut router, from);
        assert_eq!((read.as_slice(), refused), (&big[from..], None));
        let mut changed = big.clone();
        changed[0] ^= 1;
        std::fs::write(&place, changed).unwrap();
        let (_, refused) = up.get(&mut p, &mut router, from);
        assert_eq!(refused.as_deref(), Some("file_changed"));
    }
}

/// Files alone are a message of their own, without a text; a chat message
/// takes files into a working agent's turn, and keeps them from when it is
/// given; and a prompt whose file went while it waited is refused before
/// anything is typed.
#[test]
fn files_go_alone_into_a_turn_and_never_half() {
    let rig = Rig::new();
    let (sid, fake) = rig.agent();
    let mut router = Router::new(&rig.astation);
    let mut p = Dev::connect(&mut router, "phone", "relay", &rig.log, &phone());
    p.list(&mut router, &sid);
    p.open_chat(&mut router, &sid);
    let upload = |p: &mut Dev, router: &mut Router, name: &'static str| {
        let up = Upload {
            sid: &sid,
            id: uuid(),
            name,
            bytes: name.as_bytes(),
        };
        up.open(p, router);
        let state = up.put(p, router, 0, name.len(), false);
        assert_eq!(state["ready"], true, "{state}");
        up.id
    };
    let alone = upload(&mut p, &mut router, "alone.txt");
    let mid_turn = upload(&mut p, &mut router, "midturn.png");
    let gone = upload(&mut p, &mut router, "gone.txt");
    let send = |p: &mut Dev, router: &mut Router, text: &str, file: &str, deliver: bool| {
        let rid = uuid();
        let mut data = json!({"v": 1, "op": "submit", "id": uuid(), "binding": p.read(&sid),
            "kind": "prompt", "request_id": rid, "acquire": true,
            "payload": {"text": text, "files": [file]}});
        if deliver {
            data["deliver"] = json!("queue");
        }
        p.send(router, json!({"type": "session", "data": data}));
        rid
    };
    let receipt = |p: &mut Dev, router: &mut Router, rid: &str, state: &str| {
        p.wait(router, |v| {
            v["op"] == "receipt" && v["request_id"] == rid && v["state"] == state
        })
    };
    let user = |p: &mut Dev, router: &mut Router| {
        p.wait(router, |v| v["op"] == "message" && v["role"] == "user")
    };

    let first = send(&mut p, &mut router, "", &alone, false);
    receipt(&mut p, &mut router, &first, "executing");
    let message = user(&mut p, &mut router);
    assert_eq!(message["parts"], json!([]), "{message}");
    assert_eq!(message["files"][0]["name"], "alone.txt", "{message}");
    assert_eq!(message["requestId"], first.as_str(), "{message}");

    // While it works: one waits its turn, one goes into this one.
    let waits = send(&mut p, &mut router, "and this", &gone, false);
    receipt(&mut p, &mut router, &waits, "accepted");
    // It is a message's file from then on.
    let up = Upload {
        sid: &sid,
        id: gone.clone(),
        name: "gone.txt",
        bytes: b"",
    };
    let refused = up.ask(&mut p, &mut router, "file_drop", json!({ "file_id": gone }));
    assert_eq!(refused["code"], "invalid_request", "{refused}");
    // The agent asks something, so the chat message waits.
    std::fs::write(fake.join("question-1"), "").unwrap();
    agent_event(&fake, "question 1");
    std::thread::sleep(Duration::from_millis(800));
    let files = rig.sandbox.config().join("runtime/files").join(&sid);
    let kept_from = || -> Value {
        let about = std::fs::read(files.join(format!("{mid_turn}.json"))).unwrap();
        serde_json::from_slice::<Value>(&about).unwrap()["named_at"].clone()
    };
    let message = send(&mut p, &mut router, "look at it now", &mid_turn, true);
    p.wait(&mut router, |v| {
        v["op"] == "waiting" && v["requestId"] == message.as_str()
    });
    let sent = kept_from();
    std::fs::write(fake.join("answer-1"), "").unwrap();
    let done = receipt(&mut p, &mut router, &message, "completed");
    assert_eq!(done["detail"], "delivered while busy", "{done}");
    agent_input(&fake, "/midturn.png (11 bytes, application/octet-stream)");
    assert!(
        kept_from().as_u64() > sent.as_u64(),
        "from when it is given"
    );

    std::fs::remove_dir_all(files.join(&gone)).unwrap();
    std::fs::write(fake.join("complete"), "").unwrap();
    receipt(&mut p, &mut router, &first, "completed");
    let message = user(&mut p, &mut router);
    assert_eq!(
        message["parts"][0]["markdown"], "look at it now",
        "{message}"
    );
    assert_eq!(message["files"][0]["name"], "midturn.png", "{message}");
    let refused = receipt(&mut p, &mut router, &waits, "rejected");
    assert_eq!(
        refused["detail"], "a file is no longer on this host; send it again",
        "{refused}"
    );
    let input = std::fs::read(fake.join("input")).unwrap();
    assert!(!String::from_utf8_lossy(&input).contains("and this"));
}
