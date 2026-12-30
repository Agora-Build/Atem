// The machine's numbers (`load`, session-v1 R9.18) in the bridge: which
// attachments get a reading, when, and whose disks are in it. The rig's host
// with the phone and the bot, the readings the test's own (`Watch::showing`).

use crate::health::{Reading, Watch};

/// The attached clients, by channel handle.
type Clients = BTreeMap<&'static str, atem_client::connect::Attached>;

/// What each client got since the last call, in order: the handle, the op
/// and its data. Only the session list and the numbers.
fn heard(rig: &mut LocalRig, clients: &mut Clients) -> Vec<(&'static str, String, Value)> {
    use atem_client::connect::Event;
    use atem_client::session::wire::Op;
    let mut out = Vec::new();
    rig.bridge.r9.flush(&mut |text| {
        out.push(text);
        true
    });
    let mut heard = Vec::new();
    for text in out {
        let Envelope9::Frame { channel, frame } = envelope::parse(&text).unwrap() else {
            panic!("a channel closed: {text}");
        };
        let (handle, client) = clients
            .iter_mut()
            .find(|(handle, _)| ***handle == *channel)
            .unwrap();
        for event in client.on_frame(&frame, 1).unwrap() {
            match event {
                Event::Family(f) => {
                    let data = f.data.unwrap();
                    if data["op"] == "load" {
                        heard.push((*handle, "load".into(), data));
                    }
                }
                Event::Session(m) if matches!(m.op, Op::Sessions { .. }) => {
                    heard.push((*handle, "sessions".into(), Value::Null));
                }
                _ => {}
            }
        }
    }
    heard
}

fn list(rig: &mut LocalRig, clients: &mut Clients, handle: &'static str) {
    let (_, frame) = clients.get_mut(handle).unwrap().list(1).unwrap();
    envelope_in(rig, &envelope::frame(handle, &frame));
}

fn show(rig: &mut LocalRig, reading: Reading) {
    rig.bridge.loads.watch = Some(Watch::showing(reading));
}

/// The r9 attachment of `principal`.
fn attachment_of(rig: &LocalRig, principal: &str) -> String {
    let attachments = rig.bridge.r9.attachments();
    let one = attachments.into_iter().find(|(_, name)| name == principal);
    one.unwrap().0
}

/// `heard`'s numbers without their ids: the handle, `[cpu, cpu_long, memory]`
/// and the disks.
fn numbers(heard: &[(&'static str, String, Value)]) -> Vec<(&'static str, Value, Value)> {
    heard
        .iter()
        .filter(|(_, op, _)| op == "load")
        .map(|(handle, _, d)| {
            let used = json!([d["cpu"], d["cpu_long"], d["memory"]]);
            (*handle, used, d["disks"].clone())
        })
        .collect()
}

/// The phone, the bot (scoped to the rig's session) and a browser of the
/// phone's, attached; the rig's list has them.
fn attached_three(rig: &mut LocalRig, root: &Path) -> Clients {
    let start = host_now().wall_ms;
    let os = ManualOs::at(start);
    let mut s = fed_bot_ops(rig, root, &os, start, &BOT_OPS);
    r9_link_up(rig);
    let id = uuid::Uuid::new_v4().to_string();
    let wall = host_now().wall_ms;
    let ends = wall + BROWSER_MS;
    let (grant, key) = (s.log).grant("dev-phone", &id, "host", 1, None, &["view"], wall, ends);
    let identities = [
        ("phone", phone_identity()),
        ("bot", Identity::service("svc-bot", auth("svc-bot"))),
        ("browser", Identity::browser(grant, key).unwrap()),
    ];
    identities
        .into_iter()
        .map(|(handle, identity)| (handle, hello_as(rig, &s.log, handle, identity).unwrap()))
        .collect()
}

/// A member gets the newest reading after its first `sessions`, then each
/// next one, once. A service and a browser grant that list the same sessions
/// get none.
#[test]
fn a_native_member_gets_each_reading_once_it_listed_the_sessions() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        show(&mut rig, Reading::default());
        let mut clients = attached_three(&mut rig, root);
        let (sid, repo) = (rig.sid.to_string(), rig.sessions[&rig.sid].cwd.clone());
        let first = Reading {
            number: 1,
            cpu: None,
            memory: Some(43),
            disks: [(repo.clone(), 84)].into(),
            ..Reading::default()
        };

        // Nothing was read yet, or nobody listed: nothing to send.
        list(&mut rig, &mut clients, "phone");
        passes(&mut rig, 1);
        assert_eq!(numbers(&heard(&mut rig, &mut clients)), []);
        show(&mut rig, first);
        passes(&mut rig, 2);
        let got = heard(&mut rig, &mut clients);
        let disks = json!({ sid.as_str(): 84 });
        assert_eq!(
            numbers(&got),
            [("phone", json!([null, false, 43]), disks.clone())]
        );

        // The others list; the phone does again: no reading is sent twice.
        for handle in ["phone", "bot", "browser"] {
            list(&mut rig, &mut clients, handle);
        }
        passes(&mut rig, 2);
        let got = heard(&mut rig, &mut clients);
        let ops: Vec<_> = got.iter().map(|(_, op, _)| op.as_str()).collect();
        assert_eq!(ops, ["sessions"; 3], "{got:?}");

        let second = Reading {
            number: 2,
            cpu: Some(97),
            cpu_long: true,
            memory: None,
            disks: Default::default(),
        };
        show(&mut rig, second);
        passes(&mut rig, 2);
        let got = numbers(&heard(&mut rig, &mut clients));
        assert_eq!(got, [("phone", json!([97, true, null]), json!({}))]);
    });
}

/// The order on the wire: the numbers come behind the `sessions` that name
/// the sessions they are of, also when both go in one pass.
#[test]
fn the_first_numbers_come_right_after_the_sessions() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        show(
            &mut rig,
            Reading {
                number: 7,
                ..Reading::default()
            },
        );
        let mut clients = attached_three(&mut rig, root);
        passes(&mut rig, 2);
        assert_eq!(heard(&mut rig, &mut clients), [], "before its list");
        list(&mut rig, &mut clients, "phone");
        passes(&mut rig, 1);
        let got = heard(&mut rig, &mut clients);
        let ops: Vec<_> = got.iter().map(|(_, op, _)| op.as_str()).collect();
        assert_eq!(ops, ["sessions", "load"]);
    });
}

/// A member that may not view gets no numbers, as it gets no sessions. (The
/// device list has no such member today: its attachment is made without
/// `view` here.)
#[test]
fn a_member_that_may_not_view_gets_none() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        show(
            &mut rig,
            Reading {
                number: 1,
                ..Reading::default()
            },
        );
        let mut clients = attached_three(&mut rig, root);
        let phone = attachment_of(&rig, PHONE);
        rig.bridge.host.disconnect(&phone);
        let unseeing = Attach {
            client: "phone".into(),
            principal: PHONE.into(),
            attachment_gen: phone.clone(),
            permissions: vec![Permission::Control],
            authorization_ms: HOUR,
        };
        rig.bridge.host.connect(unseeing).unwrap();
        let now = rig.bridge.clock.now();
        rig.bridge.host.welcome_r9(&phone, now).unwrap();
        assert!(rig.bridge.r9.is_native(&phone));
        list(&mut rig, &mut clients, "phone");
        passes(&mut rig, 2);
        assert_eq!(heard(&mut rig, &mut clients), []);
    });
}

/// A number no reader takes would close every app's channel: nothing is
/// sent of that reading, and the next one goes out.
#[test]
fn a_reading_no_app_can_read_isnt_sent() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let reading = |number, cpu| Reading {
            number,
            cpu: Some(cpu),
            ..Reading::default()
        };
        show(&mut rig, reading(1, 101));
        let mut clients = attached_three(&mut rig, root);
        list(&mut rig, &mut clients, "phone");
        passes(&mut rig, 2);
        assert_eq!(numbers(&heard(&mut rig, &mut clients)), []);
        assert_eq!(rig.bridge.loads.refused, Some("cpu"));
        show(&mut rig, reading(2, 100));
        passes(&mut rig, 1);
        let got = numbers(&heard(&mut rig, &mut clients));
        assert_eq!(got, [("phone", json!([100, false, null]), json!({}))]);
    });
}

/// Every session's disk is its folder's, one number for two in the same
/// folder; none for a folder without an answer, nor for a session the
/// attachment doesn't see (shown on the bot's: a member sees every one).
#[test]
fn the_disks_are_those_of_the_sessions_an_attachment_sees() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        show(&mut rig, Reading::default());
        attached_three(&mut rig, root);
        let repo = rig.sessions[&rig.sid].cwd.clone();
        let dead = rig.root.join("dead");
        std::fs::create_dir_all(&dead).unwrap();
        let beside = start_session(&mut rig, &repo).await;
        let unanswered = start_session(&mut rig, &dead).await;
        let known = [&rig.sid, &beside, &unanswered].map(ToString::to_string);
        rig.until(|r| {
            let per = &r.bridge.per;
            (known.iter()).all(|sid| per.get(sid).is_some_and(|p| p.registered))
        })
        .await;

        let reading = Reading {
            number: 1,
            cpu: Some(12),
            memory: Some(43),
            disks: [(repo, 84)].into(),
            ..Reading::default()
        };
        let (phone, bot) = (attachment_of(&rig, PHONE), attachment_of(&rig, BOT));
        let cx = Cx {
            client: &rig.app.astation_client,
            sessions: &mut rig.sessions,
        };
        let disks = |attachment| rig.bridge.load_of(&reading, attachment, &cx).unwrap().disks;
        let [own, beside, _] = &known;
        assert_eq!(
            disks(&phone),
            BTreeMap::from([(own.clone(), 84), (beside.clone(), 84)])
        );
        assert_eq!(disks(&bot), BTreeMap::from([(own.clone(), 84)]));
    });
}
