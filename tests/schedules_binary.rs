//! Schedules (designs/messages-and-tasks.md §16, feature `host.schedules`) on
//! a real runtime with a fake agent and real channels: a device makes one,
//! each run reaches the agent and completes, another device is told of each
//! change and ends it, another ends by its time, the owner's terminal lists
//! them, and runtime.log says each change. The hours between two runs go by on
//! the debug host clock.
#![cfg(target_os = "linux")]
mod support;

use atem_client::session::items::{LiveSession, ScheduleAct, Timing};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use support::Sandbox;
use support::astation::{FakeAstation, write_verified_pairing};
use support::delegated::{
    Dev, HostIds, HostRig, complete_turn, complete_turn_with, hosting_toml, in_turn, input,
    private, record, uuid,
};
use support::host_clock::HostClock;
use support::r9::{Router, client_ms, write_pin};
use support::r9log::{MAC, TestLog, secret};
use support::station::Online;

const IDS: HostIds = HostIds {
    account: "acct-schedules",
    host: "host-schedules",
};
const PHONE: &str = "phone";
/// A device that may only look.
const VIEWER: &str = "viewer";
const HOUR: u64 = 3_600_000;

struct Rig {
    sandbox: Sandbox,
    astation: FakeAstation,
    log: TestLog,
    clock: HostClock,
    _station: Online,
    runtime: Option<Child>,
}

impl HostRig for Rig {
    fn config_dir(&self) -> PathBuf {
        self.sandbox.config()
    }

    fn fake_dir(&self) -> PathBuf {
        self.sandbox.dir.path().join("fake")
    }
}

impl Rig {
    /// A verified host that the Mac, a phone and a viewer are members with,
    /// its runtime running on the test's clock.
    fn start() -> Rig {
        let sandbox = Sandbox::new();
        write_verified_pairing(&sandbox.config(), IDS.account, IDS.host, 1);
        let host_seed = secret("schedules host");
        let mut log = TestLog::genesis(IDS.account, &secret("schedules astation"));
        log.add_host(IDS.host, 1, &host_seed);
        log.add_native(PHONE, &["view", "control"]);
        log.add_native(VIEWER, &["view"]);
        write_pin(&sandbox.config(), &log, IDS.host, 1, &host_seed);
        let fake = sandbox.dir.path().join("fake");
        std::fs::create_dir_all(&fake).unwrap();
        let bin = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/approvals/fake-agent.py");
        let env_file = sandbox.dir.path().join("provider.json");
        private(
            &env_file,
            &json!({"CLAUDE_CLI_BIN": bin, "FAKE_DIR": fake}).to_string(),
        );
        private(
            &sandbox.config().join("runtime.toml"),
            &hosting_toml(&sandbox.home, &env_file),
        );
        let astation = FakeAstation::start_with_relay();
        let station = Online::start(&astation, &sandbox.config(), &log, IDS.host, 1);
        let clock = HostClock::start(sandbox.dir.path(), "host-clock");
        let mut rig = Rig {
            sandbox,
            astation,
            log,
            clock,
            _station: station,
            runtime: None,
        };
        rig.runtime = Some(rig.spawn());
        rig
    }

    fn spawn(&self) -> Child {
        let output = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.sandbox.dir.path().join("runtime.log"))
            .unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_atem"));
        command.env_clear();
        command
            .arg("runtime")
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.sandbox.home)
            .env("ATEM_SERVICE", "off")
            .env("XDG_RUNTIME_DIR", &self.sandbox.run)
            .env("ASTATION_RELAY_URL", &self.astation.url)
            .env("ATEM_TEST_HOST_CLOCK", &self.clock.path)
            .env("ATEM_TEST_NO_INIT_LIMIT", "1")
            .stdin(Stdio::null())
            .stdout(output.try_clone().unwrap())
            .stderr(output)
            .spawn()
            .unwrap()
    }

    /// The runtime is gone at once, and another one runs.
    fn crash(&mut self) {
        self.sandbox.track();
        let mut child = self.runtime.take().unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
        self.runtime = Some(self.spawn());
    }

    fn device(&self, r: &mut Router, id: &str) -> Dev {
        Dev::new(r, IDS, &self.log, id, false)
    }

    fn runtime_log(&self) -> String {
        std::fs::read_to_string(self.sandbox.dir.path().join("runtime.log")).unwrap()
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.sandbox.track();
        if let Some(mut child) = self.runtime.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// The answer to a request `dev` sends as the shared core sends it.
fn asked(dev: &mut Dev, r: &mut Router, sent: (String, Vec<u8>)) -> Value {
    let (id, frame) = sent;
    r.frame(dev.handle(), &frame);
    dev.wait(r, |v| v["re"] == id.as_str())
}

/// `dev`'s `schedule_list`: each later change follows on its channel.
fn listed(dev: &mut Dev, r: &mut Router) -> Value {
    let sent = dev.a.send_schedule_list(client_ms()).unwrap();
    asked(dev, r, sent)
}

/// The next `schedule_changed` on `dev`'s channel whose schedule `matches`
/// takes; the ones before it were read, too.
fn told(dev: &mut Dev, r: &mut Router, matches: impl Fn(&Value) -> bool) -> Value {
    loop {
        let message = dev.wait(r, |v| v["op"] == "schedule_changed");
        if matches(&message["schedule"]) {
            return message["schedule"].clone();
        }
    }
}

/// The answer to `act` of the schedule `id`, last read at `rev`.
fn acted(dev: &mut Dev, r: &mut Router, id: &str, rev: u64, act: ScheduleAct) -> Value {
    let sent = (dev.a).send_schedule_act(id, &uuid(), rev, act, client_ms());
    asked(dev, r, sent.unwrap())
}

fn last_is(status: &str) -> impl Fn(&Value) -> bool {
    move |s| s["last"]["status"] == status
}

#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug host clock (ATEM_TEST_HOST_CLOCK)"
)]
fn a_schedule_gives_its_agent_a_run_in_each_interval() {
    let mut rig = Rig::start();
    let mut r = Router::new(&rig.astation);
    let mut mac = rig.device(&mut r, MAC);
    let features = &mac.a.welcome().features;
    assert!(features.iter().any(|f| f == "host.schedules"));
    let launch = mac.session(&mut r, &rig);
    let mut viewer = rig.device(&mut r, VIEWER);
    assert_eq!(listed(&mut viewer, &mut r)["code"], "forbidden");
    let none = listed(&mut mac, &mut r);
    assert_eq!(none["result"], json!({"kind":"schedules","schedules":[]}));

    // The phone makes one and goes; the Mac is told of each change.
    let mut phone = rig.device(&mut r, PHONE);
    let id = uuid();
    let timing = Timing {
        every_ms: HOUR,
        length_ms: 24 * HOUR,
        first_at: None,
    };
    let session = LiveSession {
        session_id: launch["session_id"].as_str().unwrap().into(),
        process_gen: launch["process_gen"].as_str().unwrap().into(),
    };
    let text = "Say which checks failed";
    let put = phone.a.send_schedule_put(
        &id,
        &uuid(),
        0,
        text,
        HOUR,
        Some(timing),
        Some(session.clone()),
        client_ms(),
    );
    let made = asked(&mut phone, &mut r, put.unwrap());
    let schedule = &made["result"]["schedule"];
    assert_eq!(
        (&schedule["rev"], &schedule["state"], &schedule["sender"]),
        (&json!(1), &json!("active"), &json!("member:phone")),
        "{made}"
    );
    phone.close(&mut r);
    let working = told(&mut mac, &mut r, last_is("working"));
    let first = working["last"]["task_id"].clone();
    in_turn(&rig, &first, text);
    assert_eq!(record(&rig, &first)["principal"], "member:phone");
    let answer = "Two checks failed: lint and docs";
    complete_turn_with(&rig, &first, &json!([{"type":"text","text":answer}]));
    let completed = told(&mut mac, &mut r, last_is("completed"));
    assert_eq!(
        (&completed["done"], &completed["last"]["answer"]),
        (&json!(1), &json!(answer)),
        "{completed}"
    );
    let start = completed["starts_at"].as_u64().unwrap();
    assert_eq!(completed["next_at"], json!(start + HOUR));

    // The next one, whose runtime crashes in its turn.
    rig.clock.advance(HOUR);
    let made = told(&mut mac, &mut r, |s| s["last"]["task_id"] != first);
    let second = made["last"]["task_id"].clone();
    let whole = mac.a.send_schedule_get(&id, client_ms()).unwrap();
    let whole = asked(&mut mac, &mut r, whole);
    let runs = whole["result"]["runs"].as_array().unwrap();
    let runs: Vec<_> = runs.iter().map(|run| &run["task_id"]).collect();
    assert_eq!(runs, [&second, &first], "{whole}");
    assert_eq!(whole["result"]["text"], text);
    support::within("the second prompt", || {
        input(&rig).matches(text).count() == 2
    });
    in_turn(&rig, &second, text);
    rig.crash();
    let mut r = Router::new(&rig.astation);
    let mut mac = rig.device(&mut r, MAC);
    let again = listed(&mut mac, &mut r);
    let schedule = &again["result"]["schedules"][0];
    assert_eq!(schedule["last"]["task_id"], second, "{again}");
    complete_turn(&rig, &second);
    let completed = told(&mut mac, &mut r, last_is("completed"));
    let counts = ["done", "failed", "missed", "failures"].map(|key| &completed[key]);
    assert_eq!(counts, [2, 0, 0, 0], "{completed}");

    // At the machine: the owner's terminal, never an agent's session.
    let (out, err, ok) = rig.sandbox.atem(&["schedule", "list"]);
    assert!(
        ok && out.starts_with(&format!("{id}  active\n")),
        "{out}{err}"
    );
    assert!(out.contains(text) && out.contains("2 done, 0 failed, 0 missed"));
    let run = agent_run(&rig, 1, &["schedule", "list"]);
    assert_ne!(run["code"], 0, "{run}");
    let error = run["stderr"].as_str().unwrap();
    assert!(error.contains("only the owner does this"), "{run}");
    let (_, err, ok) = rig.sandbox.atem(&["schedule", "end", &id]);
    assert!(!ok && err.contains("unrecognized subcommand"), "{err}");

    // The Mac pauses it, resumes it (its request comes twice) and ends it.
    acted(&mut mac, &mut r, &id, 1, ScheduleAct::Pause);
    let request = uuid();
    for _ in 0..2 {
        let resume = ScheduleAct::Resume;
        let sent = (mac.a).send_schedule_act(&id, &request, 2, resume, client_ms());
        let resumed = asked(&mut mac, &mut r, sent.unwrap());
        assert_eq!(resumed["result"]["schedule"]["rev"], 3, "{resumed}");
    }
    let before = rig.clock.wall();
    let ended = acted(&mut mac, &mut r, &id, 3, ScheduleAct::End);
    let ended = &ended["result"]["schedule"];
    let at = ended["ended"]["at"].as_u64().unwrap();
    assert!((before..=rig.clock.wall()).contains(&at), "{ended}");
    assert_eq!(
        (&ended["rev"], &ended["done"], &ended["ended"]["by"]),
        (&json!(4), &json!(2), &json!("member:dev-mac")),
        "{ended}"
    );
    let refused = acted(&mut mac, &mut r, &id, 4, ScheduleAct::Resume);
    assert_eq!(refused["code"], "invalid_request", "{refused}");

    // Another one, paused before its first run, is renewed and ends by its
    // time. No channel lives as long: the Mac connects again each day.
    let other = uuid();
    let timing = Timing {
        every_ms: HOUR,
        length_ms: 24 * HOUR,
        first_at: Some(rig.clock.wall() + HOUR),
    };
    let put = mac.a.send_schedule_put(
        &other,
        &uuid(),
        0,
        text,
        HOUR,
        Some(timing),
        Some(session),
        client_ms(),
    );
    let made = asked(&mut mac, &mut r, put.unwrap());
    assert_eq!(made["result"]["schedule"]["rev"], 1, "{made}");
    acted(&mut mac, &mut r, &other, 1, ScheduleAct::Pause);
    rig.clock.advance(24 * HOUR + HOUR / 2);
    let mut mac = rig.device(&mut r, MAC);
    acted(&mut mac, &mut r, &other, 2, ScheduleAct::LetEnd);
    let renewed = acted(&mut mac, &mut r, &other, 3, ScheduleAct::Renew);
    let ends_at = renewed["result"]["schedule"]["ends_at"].as_u64().unwrap();
    rig.clock.advance(25 * HOUR);
    let mut mac = rig.device(&mut r, MAC);
    let both = listed(&mut mac, &mut r);
    let ended = &both["result"]["schedules"][1];
    assert_eq!(
        (&ended["schedule_id"], &ended["ended"]["by"]),
        (&json!(other), &json!("time")),
        "{ended}"
    );
    assert!(ended["ended"]["at"].as_u64().unwrap() >= ends_at, "{ended}");
    let (out, err, ok) = rig.sandbox.atem(&["schedule", "list"]);
    let states = out.lines().filter(|line| line.contains("  ended "));
    let states: Vec<_> = states.collect();
    assert!(
        ok && states.len() == 2
            && states[0].starts_with(&id)
            && states[0].ends_with(" by dev-mac")
            && states[1].starts_with(&other)
            && states[1].ends_with(" by its time"),
        "{out}{err}"
    );

    // The log says each change once, and nothing of what the owner wrote, nor
    // where.
    let log = rig.runtime_log();
    let changes = |id: &str| -> Vec<String> {
        let start = format!("atem runtime: schedule {id}: ");
        let lines = log.lines().filter_map(|line| line.split_once(&start));
        lines.map(|(_, change)| change.to_owned()).collect()
    };
    assert_eq!(
        changes(&id),
        [
            "made, by phone",
            "paused, by dev-mac",
            "resumed, by dev-mac",
            "ended, by dev-mac"
        ]
    );
    assert_eq!(
        changes(&other),
        [
            "made, by dev-mac",
            "paused, by dev-mac",
            "let end, by dev-mac",
            "renewed, by dev-mac",
            "ended, its time came",
        ]
    );
    for private in [text, answer, rig.sandbox.home.to_str().unwrap()] {
        assert!(!log.contains(private), "{private}: {log}");
    }
}

/// `atem` with `args`, run by the fake agent as its own child.
fn agent_run(rig: &Rig, n: u32, args: &[&str]) -> Value {
    let argv: Vec<_> = std::iter::once(env!("CARGO_BIN_EXE_atem"))
        .chain(args.iter().copied())
        .collect();
    let run = rig.fake_dir().join(format!("run-{n}.json"));
    support::delegated::replace(&run, &json!({ "argv": argv }).to_string());
    let out = run.with_extension("out");
    support::within("the agent's command", || out.exists());
    serde_json::from_slice(&std::fs::read(out).unwrap()).unwrap()
}
