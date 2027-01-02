// The owner's commands (`host.commands`, session-v1 R9.19) in the bridge: the
// rig's host with its owner's Mac (a manager), two devices with `control`, one
// without, a service and a browser grant, each on a channel of its own through
// the shared core. The commands are real ones, in `/bin/sh`.

use crate::runtime::command_runs::Terms;
use crate::session_protocol::wire::ErrorCode;
use atem_client::account_key::SignedStatement;
use atem_client::commands::{Command, CommandKind};
use atem_client::session::commands::{CommandsRequest, RunState};

const DEVICES: [&str; 4] = ["mac", "phone", "tablet", "viewer"];
/// What a service needs for a `!` command, and `view`.
const FULL_OPS: [&str; 6] = ["approval", "interrupt", "launch", "prompt", "stop", "view"];

/// The clients attached to a rig, and what they got that nobody asked for.
struct Astation {
    log: TestLog,
    clients: Clients,
    events: Vec<(&'static str, Value)>,
    /// The other messages, for the tests of the chat (`chat_command_tests.rs`).
    heard: Vec<(&'static str, Value)>,
}

fn device_of(handle: &str) -> &'static str {
    match handle.split('-').next() {
        Some("mac") => MAC,
        Some("phone") => "dev-phone",
        Some("tablet") => "dev-tablet",
        Some("viewer") => "dev-viewer",
        _ => panic!("{handle}"),
    }
}

/// A `host.commands` message or an error, as the owner's app reads it.
fn commands_message(event: &atem_client::connect::Event) -> Option<Value> {
    use atem_client::connect::Event;
    match event {
        Event::Family(family) => family.data.clone().filter(|data| {
            let op = data["op"].as_str().unwrap_or_default();
            op.starts_with("command")
        }),
        Event::Error(e) => {
            Some(json!({"op": "error", "re": e.re, "code": e.code, "detail": e.detail}))
        }
        _ => None,
    }
}

impl Astation {
    /// The rig with the list and the devices, each of which listed the
    /// sessions. Commands are off.
    fn new(rig: &mut LocalRig, root: &Path) -> Self {
        let mut log = TestLog::genesis("acct", &secret("commands mac"));
        log.add_host("host", 1, &secret("commands host"));
        log.add_native("dev-phone", &["control", "view"]);
        log.add_native("dev-tablet", &["control", "view"]);
        log.add_native("dev-viewer", &["view"]);
        let ends = host_now().wall_ms + HOUR;
        log.add_service("svc-bot", &["host"], None, &BOT_OPS, ends);
        log.add_service("svc-full", &["host"], None, &FULL_OPS, ends);
        let profile = root.join("profile");
        rig.pin(&profile, &log, "commands host");
        rig.bridge.work.controls_stood_in = true;
        rig.bridge.pairing = Some(crate::profile::Sources::in_dir(&profile).paths.pairing);
        rig.bridge.commands.runs.terms = Some(Terms::of_a_test(root));
        r9_link_up(rig);
        let mut astation = Self {
            log,
            clients: Clients::new(),
            events: Vec::new(),
            heard: Vec::new(),
        };
        for handle in DEVICES {
            astation.connect(rig, handle);
        }
        astation
    }

    fn connect(&mut self, rig: &mut LocalRig, handle: &'static str) {
        let device = device_of(handle);
        self.connect_as(rig, handle, Identity::native(device, auth(device)));
    }

    fn connect_as(&mut self, rig: &mut LocalRig, handle: &'static str, identity: Identity) {
        let client = hello_as(rig, &self.log, handle, identity).unwrap();
        self.clients.insert(handle, client);
        list(rig, &mut self.clients, handle);
        passes(rig, 1);
        self.read(rig);
    }

    fn disconnect(&mut self, rig: &mut LocalRig, handle: &'static str) {
        envelope_in(rig, &envelope::close(handle, None));
        self.clients.remove(handle);
        passes(rig, 1);
    }

    /// Reads what the host sent since the last time.
    fn read(&mut self, rig: &mut LocalRig) {
        let mut out = Vec::new();
        rig.bridge.r9.flush(&mut |text| {
            out.push(text);
            true
        });
        for text in out {
            let Envelope9::Frame { channel, frame } = envelope::parse(&text).unwrap() else {
                continue;
            };
            let mut clients = self.clients.iter_mut();
            let Some((handle, client)) = clients.find(|(handle, _)| ***handle == *channel) else {
                continue;
            };
            for event in client.on_frame(&frame, 1).unwrap() {
                match commands_message(&event) {
                    Some(data) => self.events.push((*handle, data)),
                    None => (self.heard).extend(other_message(event).map(|data| (*handle, data))),
                }
            }
        }
    }

    /// The events since the last call, each with its device.
    fn events(&mut self, rig: &mut LocalRig) -> Vec<(&'static str, Value)> {
        passes(rig, 2);
        self.read(rig);
        std::mem::take(&mut self.events)
    }

    /// The host's answer to `frame`, the request `id`.
    fn answer(
        &mut self,
        rig: &mut LocalRig,
        handle: &str,
        (id, frame): (String, Vec<u8>),
    ) -> Value {
        envelope_in(rig, &envelope::frame(handle, &frame));
        passes(rig, 1);
        self.read(rig);
        let of = |(to, data): &(&str, Value)| *to == handle && data["re"] == *id;
        for got in [&mut self.events, &mut self.heard] {
            if let Some(at) = got.iter().position(of) {
                return got.remove(at).1;
            }
        }
        panic!("no answer to {id}: {:?}", self.heard)
    }

    /// `request` as it is, with none of the core's own checks before.
    fn ask(&mut self, rig: &mut LocalRig, handle: &str, request: CommandsRequest) -> Value {
        let frame = self.client(handle).seal_unchecked(&request.to_json(), 1);
        self.answer(rig, handle, (request.id().to_owned(), frame.unwrap()))
    }

    fn client(&mut self, handle: &str) -> &mut atem_client::connect::Attached {
        self.clients.get_mut(handle).unwrap()
    }

    fn sign_as(&self, device: &str, command: &Command) -> SignedStatement {
        let input = command.signing_input();
        let signature = atem_client::provider::sign(&self.log.keys, &auth(device), &input);
        SignedStatement {
            statement: input.as_bytes().to_vec(),
            signature: signature.unwrap(),
        }
    }

    /// What `handle`'s device signs to turn commands on.
    fn on(&self, handle: &str) -> Command {
        let request = self.clients[handle].commands_on_request(&self.log.log, 1);
        request.unwrap().statement().clone()
    }

    fn set(&mut self, rig: &mut LocalRig, handle: &str, on: bool) -> Value {
        let signed = on.then(|| self.sign_as(device_of(handle), &self.on(handle)));
        let sent = self.client(handle).send_commands_set(signed.as_ref(), 1);
        self.answer(rig, handle, sent.unwrap())
    }

    /// What `handle`'s device signs to run `text` in the rig's session.
    fn command(&self, rig: &LocalRig, handle: &str, text: &str) -> Command {
        let client = &self.clients[handle];
        let request = client.command_run_request(&self.log.log, rig.sid.as_str(), text, 1);
        request.unwrap().statement().clone()
    }

    fn send(&mut self, rig: &mut LocalRig, handle: &str, signed: &SignedStatement) -> Value {
        let sent = self.client(handle).send_command_run(signed, 1).unwrap();
        self.answer(rig, handle, sent)
    }

    /// `text` signed and run by `handle`'s device: the run's id, the answer.
    fn run(&mut self, rig: &mut LocalRig, handle: &str, text: &str) -> (String, Value) {
        let command = self.command(rig, handle, text);
        let signed = self.sign_as(device_of(handle), &command);
        let answer = self.send(rig, handle, &signed);
        (command.run_id.clone(), answer)
    }

    fn open(&mut self, rig: &mut LocalRig, handle: &str, session: Option<&str>) -> Value {
        let sent = self.client(handle).send_command_open(session, 1).unwrap();
        self.answer(rig, handle, sent)
    }

    fn stop(&mut self, rig: &mut LocalRig, handle: &str, session: &str, run: &str) -> Value {
        let sent = self.client(handle).send_command_stop(session, run, 1);
        self.answer(rig, handle, sent.unwrap())
    }

    fn output(&mut self, rig: &mut LocalRig, handle: &str, run: &str, from: u64) -> Value {
        let sid = rig.sid.to_string();
        let sent = self.client(handle).send_command_read(&sid, run, from, 1);
        self.answer(rig, handle, sent.unwrap())
    }

    /// Passes until `handle` was told that the run `run` is `state`: every
    /// event until then.
    async fn until(
        &mut self,
        rig: &mut LocalRig,
        handle: &str,
        run: &str,
        state: &str,
    ) -> Vec<(&'static str, Value)> {
        let start = Instant::now();
        let mut got = Vec::new();
        loop {
            got.extend(self.events(rig));
            let told = |(to, data): &(&str, Value)| {
                *to == handle && data["run"]["run_id"] == run && data["run"]["state"] == state
            };
            if got.iter().any(told) {
                return got;
            }
            assert!(start.elapsed() < Duration::from_secs(15), "{got:?}");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

fn id() -> String {
    uuid::Uuid::new_v4().to_string()
}

fn run_with(signed: &SignedStatement) -> CommandsRequest {
    CommandsRequest::Run {
        id: id(),
        signed: signed.clone(),
    }
}

/// The requests that need no signature.
fn unsigned(session: &str) -> [CommandsRequest; 4] {
    let (session_id, run_id) = (session.to_owned(), id());
    [
        CommandsRequest::Set { id: id(), on: None },
        CommandsRequest::Open {
            id: id(),
            session_id: Some(session_id.clone()),
        },
        CommandsRequest::Stop {
            id: id(),
            session_id: session_id.clone(),
            run_id: run_id.clone(),
        },
        CommandsRequest::Read {
            id: id(),
            session_id,
            run_id,
            from: 0,
        },
    ]
}

fn error(answer: &Value) -> (&str, Option<&str>) {
    assert_eq!(answer["op"], "error", "{answer}");
    (answer["code"].as_str().unwrap(), answer["detail"].as_str())
}

const IS_OFF: (&str, Option<&str>) = ("forbidden", Some("commands are off on this host"));
const DOESNT_FIT: (&str, Option<&str>) = ("forbidden", Some("the signature doesn't fit"));
const NEEDS_CONTROL: (&str, Option<&str>) = ("forbidden", Some("needs control"));
const NEEDS_MANAGE: (&str, Option<&str>) = ("forbidden", Some("needs manage"));

/// The devices that were told whether commands are on, and what.
fn switches(events: &[(&'static str, Value)]) -> Vec<(&'static str, bool)> {
    let told = events.iter().filter(|(_, data)| data["op"] == "commands");
    told.map(|(to, data)| (*to, data["on"].as_bool().unwrap()))
        .collect()
}

/// Each device with `control` is told once it listed the sessions, and at
/// each change; the one that changed it by its answer. A manager turns it on
/// with its signature, and any manager off without one.
#[test]
fn the_switch_is_told_to_the_devices_that_may_use_it() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let mut a = Astation::new(&mut rig, root);
        let bot = Identity::service("svc-bot", auth("svc-bot"));
        a.connect_as(&mut rig, "bot", bot);
        let (grant_id, wall) = (id(), host_now().wall_ms);
        let (grant, key) = a.log.grant(
            "dev-phone",
            &grant_id,
            "host",
            1,
            None,
            &["view", "prompt"],
            wall,
            wall + BROWSER_MS,
        );
        a.connect_as(&mut rig, "browser", Identity::browser(grant, key).unwrap());
        for handle in ["mac", "phone", "bot", "browser"] {
            let features = &a.client(handle).welcome().features;
            assert!(features.iter().any(|f| f == "host.commands"));
        }
        let mut told = switches(&a.events(&mut rig));
        told.sort();
        assert_eq!(told, [("mac", false), ("phone", false), ("tablet", false)]);
        assert_eq!(a.events(&mut rig), []);

        // Not by a device without `manage`, either way.
        let on = a.on("mac");
        let by_phone = Command {
            signer: "dev-phone".into(),
            channel_id: a.client("phone").welcome().channel_id.clone(),
            ..on
        };
        let signed = a.sign_as("dev-phone", &by_phone);
        for on in [Some(&signed), None] {
            let sent = a.client("phone").send_commands_set(on, 1).unwrap();
            assert_eq!(error(&a.answer(&mut rig, "phone", sent)), NEEDS_MANAGE);
        }
        assert_eq!(a.events(&mut rig), []);

        let answer = a.set(&mut rig, "mac", true);
        assert_eq!(
            (&answer["op"], &answer["on"]),
            (&json!("commands"), &json!(true))
        );
        let mut told = switches(&a.events(&mut rig));
        told.sort();
        assert_eq!(told, [("phone", true), ("tablet", true)]);
        // One that comes now is told too.
        a.connect(&mut rig, "phone-2");
        assert_eq!(switches(&a.events(&mut rig)), [("phone-2", true)]);

        // Everything of a service and a browser grant is refused.
        for handle in ["bot", "browser"] {
            for request in unsigned(rig.sid.as_str()) {
                let refused = a.ask(&mut rig, handle, request);
                assert_eq!(error(&refused), ("forbidden", None));
            }
        }

        let answer = a.set(&mut rig, "mac", false);
        assert_eq!(answer["on"], false);
        let told = switches(&a.events(&mut rig));
        assert_eq!(told.len(), 3, "{told:?}");
        assert!(told.iter().all(|(to, on)| !on && *to != "mac"));
    });
}

/// Each way it is off: never turned on, turned off, turned on in another
/// pairing, and a file that doesn't read. What runs then stops, whoever
/// turned it off.
#[test]
fn nothing_runs_while_commands_are_off() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let mut a = Astation::new(&mut rig, root);
        let sid = rig.sid.to_string();
        let refused = |a: &mut Astation, rig: &mut LocalRig| {
            assert_eq!(error(&a.run(rig, "phone", "echo x").1), IS_OFF);
            assert_eq!(error(&a.open(rig, "phone", Some(&sid))), IS_OFF);
            let id = id();
            assert_eq!(error(&a.stop(rig, "phone", &sid, &id)), IS_OFF);
            assert_eq!(error(&a.output(rig, "phone", &id, 0)), IS_OFF);
        };
        refused(&mut a, &mut rig);
        let file = rig.bridge.pairing.as_ref().unwrap().commands.clone();
        let kinds: [fn(&str) -> Option<String>; 4] = [
            // `atem config set commands off`, then a pairing of another
            // generation, another account's, and damage.
            |_| None,
            |on| Some(on.replace("\"host_trust_gen\": 1", "\"host_trust_gen\": 2")),
            |on| Some(on.replace("\"acct\"", "\"acct-2\"")),
            |on| Some(on[1..].into()),
        ];
        for kind in kinds {
            assert_eq!(a.set(&mut rig, "mac", true)["on"], true);
            a.open(&mut rig, "phone", Some(&sid));
            let (run, _) = a.run(&mut rig, "phone", "sleep 30");
            let on = std::fs::read_to_string(&file).unwrap();
            match kind(&on) {
                None => std::fs::remove_file(&file).unwrap(),
                Some(other) => {
                    assert_ne!(other, on);
                    std::fs::write(&file, other).unwrap();
                }
            }
            // Seen within a second, with no request.
            let told = a.until(&mut rig, "phone", &run, "stopped").await;
            assert!(switches(&told).contains(&("phone", false)), "{told:?}");
            refused(&mut a, &mut rig);
        }
        // By a manager: at once.
        a.set(&mut rig, "mac", true);
        a.open(&mut rig, "tablet", Some(&sid));
        let (run, _) = a.run(&mut rig, "phone", "sleep 30");
        a.set(&mut rig, "mac", false);
        a.until(&mut rig, "tablet", &run, "stopped").await;
        refused(&mut a, &mut rig);
    });
}

/// An off that can't be stored is one all the same: what runs stops, the
/// devices are told and nothing runs. Only the answer says that it isn't
/// stored. A later on counts.
#[test]
fn an_off_that_cant_be_stored_is_off() {
    use std::os::unix::fs::PermissionsExt;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let mut a = Astation::new(&mut rig, root);
        a.set(&mut rig, "mac", true);
        let sid = rig.sid.to_string();
        a.open(&mut rig, "phone", Some(&sid));
        let (run, _) = a.run(&mut rig, "phone", "sleep 30");
        a.events(&mut rig);
        let paths = rig.bridge.pairing.clone().unwrap();
        let mode = |mode| {
            let mode = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(paths.dir(), mode).unwrap();
        };
        mode(0o500);
        let answer = a.set(&mut rig, "mac", false);
        mode(0o700);
        assert_eq!(error(&answer), ("busy", Some("the switch can't be stored")));
        assert!(paths.commands.exists());
        let told = a.until(&mut rig, "phone", &run, "stopped").await;
        let mut told = switches(&told);
        told.sort();
        assert_eq!(told, [("mac", false), ("phone", false), ("tablet", false)]);
        // Nor when the file is looked at again.
        rig.bridge.commands_on();
        assert_eq!(a.events(&mut rig), []);
        assert_eq!(error(&a.run(&mut rig, "phone", "echo x").1), IS_OFF);
        assert_eq!(a.set(&mut rig, "mac", true)["on"], true);
        assert_eq!(a.run(&mut rig, "phone", "echo x").1["op"], "command");
    });
}

/// What the statement of a run is refused for: the reader's rules, whose
/// device it is, its rights, its signature, and what it is for.
#[test]
fn a_statement_that_isnt_right_runs_nothing() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let mut a = Astation::new(&mut rig, root);
        a.set(&mut rig, "mac", true);
        a.connect(&mut rig, "phone-2");
        let good = a.command(&rig, "phone", "echo x");
        let other = |change: fn(&mut Command)| {
            let mut command = good.clone();
            change(&mut command);
            command
        };
        let mut wrong = a.sign_as("dev-phone", &good);
        wrong.signature[5] ^= 1;
        let elsewhere = a.command(&rig, "phone-2", "echo x");
        let cases = [
            ("a signature that is wrong", wrong),
            ("another device's key", a.sign_as("dev-tablet", &good)),
            ("another device's statement", {
                a.sign_as("dev-tablet", &other(|c| c.signer = "dev-tablet".into()))
            }),
            (
                "the same device's other connection",
                a.sign_as("dev-phone", &elsewhere),
            ),
            (
                "another account",
                a.sign_as("dev-phone", &other(|c| c.account = "acct-2".into())),
            ),
            (
                "another host",
                a.sign_as("dev-phone", &other(|c| c.host_id = "host-2".into())),
            ),
        ];
        for (what, signed) in cases {
            assert_eq!(
                error(&a.send(&mut rig, "phone", &signed)),
                DOESNT_FIT,
                "{what}"
            );
        }
        // The core sends no such statement itself: these go as they are.
        let text = other(|c| {
            if let CommandKind::Run(run) = &mut c.kind {
                run.text = "echo \u{202e}x".into();
            }
        });
        let signed = a.sign_as("dev-phone", &text);
        let answer = a.ask(&mut rig, "phone", run_with(&signed));
        let why = Some("text has a hidden character");
        assert_eq!(error(&answer), ("invalid_request", why));
        let by_viewer = Command {
            signer: "dev-viewer".into(),
            channel_id: a.client("viewer").welcome().channel_id.clone(),
            ..good.clone()
        };
        let signed = a.sign_as("dev-viewer", &by_viewer);
        let answer = a.ask(&mut rig, "viewer", run_with(&signed));
        assert_eq!(error(&answer), NEEDS_CONTROL);
        // One for a run turns nothing on.
        let request = CommandsRequest::Set {
            id: id(),
            on: Some(a.sign_as("dev-phone", &good)),
        };
        let answer = a.ask(&mut rig, "phone", request);
        let why = Some("the statement's kind isn't on");
        assert_eq!(error(&answer), ("invalid_request", why));
        assert!(rig.bridge.commands.runs.list(rig.sid.as_str()).is_empty());
        // And the good one runs.
        let signed = a.sign_as("dev-phone", &good);
        assert_eq!(a.send(&mut rig, "phone", &signed)["op"], "command");
    });
}

/// A statement held back on its way for more than five minutes does nothing,
/// nor does one of more than half a minute from now; one that was taken is
/// still answered.
#[test]
fn a_statement_counts_for_five_minutes() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let mut a = Astation::new(&mut rig, root);
        let sid = rig.sid.to_string();
        // The host's answer to `request` when it comes `later` ms later.
        let mut held = |a: &mut Astation, handle: &str, request: CommandsRequest, later: u64| {
            let frame = a.client(handle).seal_unchecked(&request.to_json(), 1);
            envelope_in(&mut rig, &envelope::frame(handle, &frame.unwrap()));
            let mut calls = rig.bridge.r9.take_command_calls();
            calls[0].elapsed_ms += later;
            let mut cx = Cx {
                client: &rig.app.astation_client,
                sessions: &mut rig.sessions,
            };
            let answer = rig.bridge.command_call(&calls[0], &mut cx);
            answer.map(|answer| answer["data"]["op"].clone())
        };
        const MINUTES: u64 = 5 * 60 * 1000;
        let late = Err((ErrorCode::StaleTarget, Some("confirmed too long ago")));
        let early = Err((ErrorCode::StaleTarget, Some("its time doesn't fit")));
        let on = |a: &Astation, age_ms: u64| {
            let on = Command {
                age_ms,
                ..a.on("mac")
            };
            CommandsRequest::Set {
                id: id(),
                on: Some(a.sign_as(MAC, &on)),
            }
        };
        let [old, now] = [on(&a, 0), on(&a, 0)];
        assert_eq!(held(&mut a, "mac", old, MINUTES + 1), late);
        let ahead = on(&a, 60_000);
        assert_eq!(held(&mut a, "mac", ahead, 0), early);
        assert_eq!(
            held(&mut a, "mac", now, MINUTES - 60_000),
            Ok(json!("commands"))
        );

        let run = |a: &Astation, age_ms: u64| {
            let request = a.clients["phone"].command_run_request(&a.log.log, &sid, "true", 1);
            let run = request.unwrap().statement().clone();
            run_with(&a.sign_as("dev-phone", &Command { age_ms, ..run }))
        };
        let [old, now] = [run(&a, 0), run(&a, 0)];
        assert_eq!(held(&mut a, "phone", old, MINUTES + 1), late);
        let ahead = run(&a, 60_000);
        assert_eq!(held(&mut a, "phone", ahead, 0), early);
        let taken = Ok(json!("command"));
        assert_eq!(held(&mut a, "phone", now.clone(), MINUTES - 60_000), taken);
        assert_eq!(held(&mut a, "phone", now, MINUTES + 1), taken);
    });
}

/// What is asked of a session that isn't there, isn't that process or is
/// over, and of a run that isn't there.
#[test]
fn a_request_for_what_isnt_there_is_refused() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let mut a = Astation::new(&mut rig, root);
        a.set(&mut rig, "mac", true);
        let sid = rig.sid.to_string();
        let good = a.command(&rig, "phone", "echo x");
        let of = |session: &str, process_gen: Option<String>| {
            let mut command = good.clone();
            command.run_id = id();
            if let CommandKind::Run(run) = &mut command.kind {
                run.session_id = session.into();
                run.process_gen = process_gen.unwrap_or(run.process_gen.clone());
            }
            a.sign_as("dev-phone", &command)
        };
        let process = of(&sid, Some(id()));
        let nowhere = SessionId::new().to_string();
        let gone = of(&nowhere, None);
        let running = of(&sid, None);
        assert_eq!(
            error(&a.send(&mut rig, "phone", &process)).0,
            "stale_target"
        );
        assert_eq!(
            error(&a.send(&mut rig, "phone", &gone)).0,
            "unknown_session"
        );
        let id = id();
        let answers = [
            a.open(&mut rig, "phone", Some(&nowhere)),
            a.stop(&mut rig, "phone", &nowhere, &id),
        ];
        assert!(answers.iter().all(|e| error(e).0 == "unknown_session"));
        assert_eq!(
            error(&a.stop(&mut rig, "phone", &sid, &id)).0,
            "stale_target"
        );
        assert_eq!(
            error(&a.output(&mut rig, "phone", &id, 0)).0,
            "stale_target"
        );

        // The session ends: its command stops, and nothing runs any more.
        a.open(&mut rig, "phone", Some(&sid));
        let (run, answer) = a.run(&mut rig, "phone", "sleep 30");
        assert_eq!(answer["run"]["state"], "running");
        rig.sessions.get_mut(&rig.sid).unwrap().stop().unwrap();
        a.until(&mut rig, "phone", &run, "stopped").await;
        rig.until(|r| {
            let session = r.bridge.host.descriptor_of(r.sid.as_str());
            session.is_none_or(|s| s.state != SessionState::Running)
        })
        .await;
        let answers = [
            a.send(&mut rig, "phone", &running),
            a.open(&mut rig, "phone", Some(&sid)),
            a.stop(&mut rig, "phone", &sid, &run),
            a.output(&mut rig, "phone", &run, 0),
        ];
        for answer in &answers {
            assert_eq!(error(answer).0, "session_closed");
        }
    });
}

/// The runs' states and sizes in `events` for `to`, without repeats.
fn told(events: &[(&'static str, Value)], to: &str) -> Vec<(String, u64)> {
    let of = events
        .iter()
        .filter(|(t, d)| *t == to && d["op"] == "command");
    of.map(|(_, d)| {
        let state = d["run"]["state"].as_str().unwrap().to_owned();
        (state, d["run"]["size"].as_u64().unwrap())
    })
    .collect()
}

/// One device runs a command and reads its output while it runs; another that
/// has the session open is told of its start, that it printed more, at most
/// four times a second, and of its end. A third hears nothing.
#[test]
fn a_run_is_told_to_the_devices_that_have_its_session_open() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let mut a = Astation::new(&mut rig, root);
        a.set(&mut rig, "mac", true);
        let sid = rig.sid.to_string();
        let answer = a.open(&mut rig, "phone", Some(&sid));
        assert_eq!(
            (&answer["op"], &answer["runs"]),
            (&json!("command_runs"), &json!([]))
        );
        a.open(&mut rig, "tablet", Some(&sid));
        a.events(&mut rig);

        let text = "pwd -P; for i in 1 2 3 4 5 6 7 8 9; do echo $i; sleep 0.1; done; exit 3";
        let start = Instant::now();
        let (run, answer) = a.run(&mut rig, "phone", text);
        let first = &answer["run"];
        assert_eq!(first["device_id"], "dev-phone");
        assert_eq!(
            (&first["text"], &first["state"]),
            (&json!(text), &json!("running"))
        );
        assert_eq!(
            (&first["ended_at"], &first["exit_code"]),
            (&Value::Null, &Value::Null)
        );
        // The same session is busy, for every device.
        let (_, busy) = a.run(&mut rig, "tablet", "echo y");
        assert_eq!(error(&busy), ("busy", Some("a command runs already")));

        let mut events = a.until(&mut rig, "tablet", &run, "exited").await;
        let took = start.elapsed();
        events.extend(a.events(&mut rig));
        let size = events.last().unwrap().1["run"]["size"].as_u64().unwrap();
        let tablet = told(&events, "tablet");
        assert_eq!(tablet[0].0, "running", "its start: {tablet:?}");
        assert_eq!(tablet.last().unwrap(), &("exited".into(), size));
        for each in [told(&events, "phone"), tablet] {
            let ends = each.iter().filter(|(state, _)| state == "exited").count();
            assert_eq!(ends, 1, "{each:?}");
            let more = each.len() as u128;
            assert!(
                (3..=took.as_millis() / 250 + 3).contains(&more),
                "{took:?}: {each:?}"
            );
            assert!(each.windows(2).all(|two| two[0] != two[1]), "{each:?}");
        }
        assert_eq!(told(&events, "mac"), []);
        let last = &events
            .iter()
            .rfind(|(_, d)| d["op"] == "command")
            .unwrap()
            .1["run"];
        assert_eq!(last["exit_code"], 3);
        assert!(last["elapsed_ms"].as_u64().unwrap() >= 900);
        assert!(last["ended_at"].as_u64() > last["started_at"].as_u64());

        // Any device reads it, in the session's folder.
        let folder = rig.sessions[&rig.sid].cwd.canonicalize().unwrap();
        let output = format!("{}\n1\n2\n3\n4\n5\n6\n7\n8\n9\n", folder.display());
        let read = a.output(&mut rig, "mac", &run, 0);
        assert_eq!(
            (&read["text"], &read["next"]),
            (&json!(output), &json!(size))
        );
        assert_eq!(a.output(&mut rig, "phone", &run, size - 2)["text"], "9\n");
        assert_eq!(a.output(&mut rig, "phone", &run, size)["text"], "");
        let past = a.output(&mut rig, "phone", &run, size + 1);
        assert_eq!(error(&past), ("invalid_request", Some("from")));

        // Closed, the tab hears nothing any more.
        let answer = a.open(&mut rig, "tablet", None);
        assert_eq!(
            (&answer["session_id"], &answer["runs"]),
            (&Value::Null, &json!([]))
        );
        let (run, _) = a.run(&mut rig, "phone", "echo y");
        let events = a.until(&mut rig, "phone", &run, "exited").await;
        assert_eq!(told(&events, "tablet"), []);
        let ids = a.open(&mut rig, "mac", Some(&sid))["runs"].clone();
        let texts: Vec<_> = ids.as_array().unwrap().iter().map(|r| &r["text"]).collect();
        assert_eq!(texts, [text, "echo y"], "the oldest first");
    });
}

/// The same statement again answers with its run and starts nothing, also
/// once that run isn't kept any more, and turns commands on once. An id is
/// good for one statement, on every connection.
#[test]
fn a_statement_runs_once() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let mut a = Astation::new(&mut rig, root);
        a.set(&mut rig, "mac", true);
        let sid = rig.sid.to_string();
        a.open(&mut rig, "phone", Some(&sid));
        let command = a.command(&rig, "phone", "echo x >> ran; sleep 0.3");
        let run = command.run_id.clone();
        let signed = a.sign_as("dev-phone", &command);
        a.send(&mut rig, "phone", &signed);
        // Another text under its id, here and on another connection: also
        // while it runs.
        let another = |a: &Astation, handle: &str, text: &str| {
            let mut command = a.command(&rig, handle, text);
            command.run_id = run.clone();
            a.sign_as(device_of(handle), &command)
        };
        let here = another(&a, "phone", "echo y");
        let there = ["echo y", "echo z"].map(|text| another(&a, "tablet", text));
        let again = a.send(&mut rig, "phone", &signed);
        assert_eq!(
            (&again["op"], &again["run"]["state"]),
            (&json!("command"), &json!("running"))
        );
        for (state, there) in ["running", "exited"].iter().zip(&there) {
            if *state == "exited" {
                a.until(&mut rig, "phone", &run, state).await;
            }
            assert_eq!(
                error(&a.send(&mut rig, "phone", &here)).0,
                "request_id_reused"
            );
            assert_eq!(
                error(&a.send(&mut rig, "tablet", there)).0,
                "request_id_reused"
            );
        }
        // What became of it is told with commands off too.
        a.set(&mut rig, "mac", false);
        assert_eq!(a.send(&mut rig, "phone", &signed)["run"]["state"], "exited");
        assert_eq!(error(&a.send(&mut rig, "phone", &here)), IS_OFF);
        // The same for turning commands on; its id is good for no run either.
        let on = a.on("mac");
        let signed_on = a.sign_as(MAC, &on);
        let turn_on = |a: &mut Astation, rig: &mut LocalRig| {
            let sent = a.client("mac").send_commands_set(Some(&signed_on), 1);
            a.answer(rig, "mac", sent.unwrap())
        };
        assert_eq!(turn_on(&mut a, &mut rig)["on"], true);
        a.set(&mut rig, "mac", false);
        assert_eq!(error(&turn_on(&mut a, &mut rig)).0, "request_id_reused");
        a.set(&mut rig, "mac", true);
        let run_id = on.run_id;
        let of_mac = a.command(&rig, "mac", "true");
        let of_mac = a.sign_as(MAC, &Command { run_id, ..of_mac });
        assert_eq!(
            error(&a.send(&mut rig, "mac", &of_mac)).0,
            "request_id_reused"
        );

        for _ in 0..20 {
            let (run, _) = a.run(&mut rig, "phone", "true");
            a.until(&mut rig, "phone", &run, "exited").await;
        }
        assert_eq!(error(&a.send(&mut rig, "phone", &signed)).0, "stale_target");
        assert_eq!(
            error(&a.send(&mut rig, "phone", &here)).0,
            "request_id_reused"
        );
        let ran = std::fs::read_to_string(rig.sessions[&rig.sid].cwd.join("ran"));
        assert_eq!(ran.unwrap(), "x\n");
    });
}

/// Nothing that was refused runs later: a statement counts as come the first
/// time, whatever it was refused for. And of two devices' commands that come at
/// once one runs.
#[test]
fn what_was_refused_never_runs() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let mut a = Astation::new(&mut rig, root);
        let sid = rig.sid.to_string();
        let statement = |a: &Astation, rig: &LocalRig, handle: &str, text: &str| {
            let command = a.command(rig, handle, text);
            let signed = a.sign_as(device_of(handle), &command);
            (command.run_id, signed)
        };
        let gone = ("stale_target", None);
        let (_, while_off) = statement(&a, &rig, "phone", "echo x > off");
        assert_eq!(error(&a.send(&mut rig, "phone", &while_off)), IS_OFF);
        a.set(&mut rig, "mac", true);
        assert_eq!(error(&a.send(&mut rig, "phone", &while_off)), gone);

        // Both in one pass.
        a.open(&mut rig, "phone", Some(&sid));
        let (first, of_phone) = statement(&a, &rig, "phone", "sleep 0.2");
        let (_, of_tablet) = statement(&a, &rig, "tablet", "echo x > busy");
        let sent = a.client("phone").send_command_run(&of_phone, 1).unwrap();
        envelope_in(&mut rig, &envelope::frame("phone", &sent.1));
        let busy = a.send(&mut rig, "tablet", &of_tablet);
        assert_eq!(error(&busy), ("busy", Some("a command runs already")));
        a.until(&mut rig, "phone", &first, "exited").await;
        assert_eq!(error(&a.send(&mut rig, "tablet", &of_tablet)), gone);

        // Nor does one whose id another device's run has get that run.
        let mut same_id = a.command(&rig, "tablet", "echo x > id");
        same_id.run_id = first.clone();
        let same_id = a.sign_as("dev-tablet", &same_id);
        assert_eq!(
            error(&a.send(&mut rig, "tablet", &same_id)).0,
            "request_id_reused"
        );
        assert_eq!(error(&a.send(&mut rig, "tablet", &same_id)), gone);

        assert_eq!(rig.bridge.commands.runs.list(&sid).len(), 1);
        for file in ["off", "busy", "id"] {
            assert!(!rig.sessions[&rig.sid].cwd.join(file).exists(), "{file}");
        }
    });
}

/// A device that loses `control` is cut off and starts nothing more, not even
/// with what it had sent already. What it started goes on; another device
/// stops it.
#[test]
fn a_device_that_loses_control_leaves_its_command_to_the_others() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let mut a = Astation::new(&mut rig, root);
        a.set(&mut rig, "mac", true);
        let sid = rig.sid.to_string();
        for handle in ["phone", "tablet"] {
            a.open(&mut rig, handle, Some(&sid));
        }
        let (run, answer) = a.run(&mut rig, "phone", "sleep 30");
        assert_eq!(answer["run"]["state"], "running", "{answer}");
        a.events(&mut rig);
        // It is judged in the pass that takes the new list, before it.
        let stop = a.client("phone").send_command_stop(&sid, &run, 1).unwrap();
        envelope_in(&mut rig, &envelope::frame("phone", &stop.1));
        let demoted = a.log.set_native_roles("dev-phone", &["view"]);
        carry(&mut rig, &a.log, demoted);
        assert_eq!(told(&a.events(&mut rig), "phone"), []);

        a.connect(&mut rig, "phone-2");
        let list = &a.log.log;
        let mine = a.clients["phone-2"].command_run_request(list, &sid, "echo x", 1);
        assert!(mine.is_err(), "the app doesn't ask");
        let of_tablet = a.command(&rig, "tablet", "echo x");
        let signed = Command {
            signer: "dev-phone".into(),
            channel_id: a.client("phone-2").welcome().channel_id.clone(),
            ..of_tablet
        };
        let signed = a.sign_as("dev-phone", &signed);
        let refused = a.ask(&mut rig, "phone-2", run_with(&signed));
        assert_eq!(error(&refused), NEEDS_CONTROL);
        for request in unsigned(&sid) {
            let refused = a.ask(&mut rig, "phone-2", request);
            assert_eq!(error(&refused), NEEDS_CONTROL);
        }

        // Time for the phone's stop to end it, had it counted.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let now = rig.bridge.commands.runs.get(&sid, &run).unwrap();
        assert_eq!(now.state.as_str(), "running");
        let answer = a.stop(&mut rig, "tablet", &sid, &run);
        assert_eq!(answer["run"]["device_id"], "dev-phone", "{answer}");
        // Over by the time of the answer, that tells it and no event does.
        let mut events = match answer["run"]["state"].as_str() {
            Some("stopped") => a.events(&mut rig),
            _ => a.until(&mut rig, "tablet", &run, "stopped").await,
        };
        a.set(&mut rig, "mac", false);
        events.extend(a.events(&mut rig));
        assert_eq!(switches(&events), [("tablet", false)]);
        assert!(events.iter().all(|(to, _)| *to != "phone-2"));
    });
}

/// A device that goes leaves its command running, and finds it again on its
/// next connection.
#[test]
fn a_lost_connection_stops_nothing() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let mut a = Astation::new(&mut rig, root);
        a.set(&mut rig, "mac", true);
        let sid = rig.sid.to_string();
        a.open(&mut rig, "phone", Some(&sid));
        let text = "echo before; until [ -e go ]; do sleep 0.05; done; echo after";
        let command = a.command(&rig, "phone", text);
        let run = command.run_id.clone();
        let signed = a.sign_as("dev-phone", &command);
        a.send(&mut rig, "phone", &signed);
        assert_eq!(rig.bridge.commands.connections.len(), 3);
        a.disconnect(&mut rig, "phone");
        assert_eq!(rig.bridge.commands.connections.len(), 2);

        a.connect(&mut rig, "phone-2");
        // Its old statement is worth nothing here.
        assert_eq!(error(&a.send(&mut rig, "phone-2", &signed)), DOESNT_FIT);
        let runs = a.open(&mut rig, "phone-2", Some(&sid))["runs"].clone();
        assert_eq!(runs[0]["run_id"], *run);
        assert_eq!(runs[0]["state"], "running");
        std::fs::write(rig.sessions[&rig.sid].cwd.join("go"), "").unwrap();
        a.until(&mut rig, "phone-2", &run, "exited").await;
        let read = a.output(&mut rig, "phone-2", &run, 0);
        assert_eq!(read["text"], "before\nafter\n");
    });
}

/// What a device's newer connection was told of a session is the truth: on an
/// earlier one of it, whose messages may still be on their way, no statement
/// counts any more. It gets what it started, and other devices go on.
#[test]
fn a_devices_newer_connection_ends_the_earlier_ones() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let mut a = Astation::new(&mut rig, root);
        a.set(&mut rig, "mac", true);
        let sid = rig.sid.to_string();
        let first = a.command(&rig, "phone", "sleep 0.2");
        let first = a.sign_as("dev-phone", &first);
        a.send(&mut rig, "phone", &first);
        let [late, later] = ["echo x > late", "echo x > later"].map(|text| {
            let command = a.command(&rig, "phone", text);
            a.sign_as("dev-phone", &command)
        });
        let of_tablet = a.command(&rig, "tablet", "true");
        let of_tablet = a.sign_as("dev-tablet", &of_tablet);

        a.connect(&mut rig, "phone-2");
        let runs = a.open(&mut rig, "phone-2", Some(&sid))["runs"].clone();
        let run = runs[0]["run_id"].as_str().unwrap();
        a.until(&mut rig, "phone-2", run, "exited").await;
        assert_eq!(
            error(&a.send(&mut rig, "phone", &late)),
            ("stale_target", None)
        );
        assert_eq!(a.send(&mut rig, "phone", &first)["run"]["state"], "exited");
        // The earlier one's own question ends nothing, nor does the newer
        // one's end bring it back.
        a.open(&mut rig, "phone", Some(&sid));
        let (run, answer) = a.run(&mut rig, "phone-2", "true");
        assert_eq!(answer["op"], "command", "{answer}");
        a.until(&mut rig, "phone-2", &run, "exited").await;
        a.disconnect(&mut rig, "phone-2");
        assert_eq!(
            error(&a.send(&mut rig, "phone", &later)),
            ("stale_target", None)
        );
        assert_eq!(a.send(&mut rig, "tablet", &of_tablet)["op"], "command");
        // Nor does it turn commands on.
        a.connect(&mut rig, "mac-2");
        a.open(&mut rig, "mac-2", Some(&sid));
        a.disconnect(&mut rig, "mac-2");
        let on = a.set(&mut rig, "mac", true);
        assert_eq!(error(&on), ("stale_target", None));
        assert_eq!(a.set(&mut rig, "mac", false)["on"], false);
        let folder = &rig.sessions[&rig.sid].cwd;
        assert!(!folder.join("late").exists() && !folder.join("later").exists());
    });
}

/// The same when the newer connection's question is refused: with commands off,
/// or for a session that isn't there.
#[test]
fn a_question_that_is_refused_ends_the_earlier_connections() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let mut a = Astation::new(&mut rig, root);
        let sid = rig.sid.to_string();
        let nowhere = SessionId::new().to_string();
        for (earlier, newer, on, session) in [
            ("phone", "phone-2", false, &sid),
            ("tablet", "tablet-2", true, &nowhere),
        ] {
            a.set(&mut rig, "mac", on);
            a.connect(&mut rig, newer);
            let refused = a.open(&mut rig, newer, Some(session));
            assert_eq!(refused["op"], "error", "{refused}");
            a.set(&mut rig, "mac", true);
            let (_, answer) = a.run(&mut rig, earlier, "echo x");
            assert_eq!(error(&answer), ("stale_target", None), "{earlier}");
            assert_eq!(a.run(&mut rig, newer, "true").1["op"], "command");
            let sid = sid.clone();
            rig.until(|r| r.bridge.commands.runs.list(&sid)[0].ended_at.is_some())
                .await;
        }
    });
}

/// A device list that froze closes every channel. What runs goes on.
#[test]
fn a_frozen_list_leaves_what_runs() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let mut a = Astation::new(&mut rig, root);
        a.set(&mut rig, "mac", true);
        let sid = rig.sid.to_string();
        let (run, _) = a.run(&mut rig, "phone", "sleep 1.5; echo end");
        let conflict = a.log.conflicting_add("dev-x").to_string();
        let conflict = StrictValue::parse(conflict.as_bytes(), usize::MAX).unwrap();
        let mut cx = Cx {
            client: &rig.app.astation_client,
            sessions: &mut rig.sessions,
        };
        rig.bridge.carry(&[conflict], &mut cx).unwrap();
        assert!(rig.bridge.membership.as_ref().unwrap().is_frozen());
        passes(&mut rig, 1);
        assert!(rig.bridge.commands.connections.is_empty(), "all closed");
        let state = |rig: &LocalRig| rig.bridge.commands.runs.get(&sid, &run).unwrap().state;
        rig.until(|r| state(r) != RunState::Running).await;
        assert_eq!(state(&rig), RunState::Exited(0));
    });
}

/// A device whose link is full gets no events in a queue: once it caught up,
/// the newest one.
#[test]
fn a_device_that_falls_behind_is_told_the_newest_only() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let mut a = Astation::new(&mut rig, root);
        a.set(&mut rig, "mac", true);
        let sid = rig.sid.to_string();
        a.open(&mut rig, "tablet", Some(&sid));
        let fill = "yes | head -c 70000";
        let (big, _) = a.run(&mut rig, "phone", fill);
        a.until(&mut rig, "tablet", &big, "exited").await;
        a.events(&mut rig);
        // Its answers wait on the link.
        let tablet = attachment_of(&rig, "member:dev-tablet");
        for _ in 0..12 {
            let sent = a.client("tablet").send_command_read(&sid, &big, 0, 1);
            envelope_in(&mut rig, &envelope::frame("tablet", &sent.unwrap().1));
        }
        passes(&mut rig, 1);
        assert!(rig.bridge.r9.backlog(&tablet) > R9_FRAME_BACKLOG);
        let text = "echo 1; sleep 0.3; echo 2; sleep 0.3; echo 3";
        let command = a.command(&rig, "phone", text);
        let signed = a.sign_as("dev-phone", &command);
        // Sent without reading: the tablet reads nothing meanwhile.
        let sent = a.client("phone").send_command_run(&signed, 1).unwrap();
        envelope_in(&mut rig, &envelope::frame("phone", &sent.1));
        let ended = |rig: &LocalRig| {
            let run = (rig.bridge.commands.runs).get(&sid, &command.run_id);
            run.is_some_and(|run| run.ended_at.is_some())
        };
        while !ended(&rig) {
            passes(&mut rig, 1);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        passes(&mut rig, 2);
        a.read(&mut rig);
        let events = a.events(&mut rig);
        assert_eq!(told(&events, "tablet"), [("exited".into(), 6)]);
    });
}
