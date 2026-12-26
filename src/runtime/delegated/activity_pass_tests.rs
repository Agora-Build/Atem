// The activity list on a channel (designs/messages-and-tasks.md §12), in the
// bridge: who reads it, what an entry says of an item however it came, and
// which changes follow on the channel. Included beside the messages' tests,
// whose helpers it shares; every name here starts with `al_`.

/// The member `device` of `log` on a channel the passes keep, the one
/// [`ask_req`] asks on.
fn al_channel(rig: &mut LocalRig, log: &TestLog, device: &str) -> Authority {
    let native = atem_client::channel::Principal::Native {
        device_id: device.into(),
    };
    let reader = resolve(log, native);
    rig.bridge.work.channels = vec![("att-asker".into(), reader.clone())];
    reader
}

/// `who`'s `activity_list`: the page, or the refusal's code.
fn al_ask(
    rig: &mut LocalRig,
    who: &Authority,
    project_id: Option<&str>,
    after: u64,
) -> Result<items::Activity, &'static str> {
    let req = hw::Request::Item(items::Request::ActivityList {
        v: 1,
        id: uuid::Uuid::new_v4().to_string(),
        host: rig.bridge.work_host(),
        project_id: project_id.map(str::to_owned),
        after,
    });
    match ask_req(rig, who, &req).map_err(|e| e.code)? {
        ResultBody::Activity(page) => Ok(page),
        other => panic!("a page: {other:?}"),
    }
}

/// The changes the channel is told after a pass, those not told yet.
fn al_told(rig: &mut LocalRig) -> Vec<items::Entry> {
    passes(rig, 1);
    std::mem::take(&mut rig.bridge.work.changes_sent)
        .into_iter()
        .map(|(attachment, entry)| {
            assert_eq!(attachment, "att-asker");
            entry
        })
        .collect()
}

/// The items of `entries` with their statuses.
fn al_states(entries: &[items::Entry]) -> Vec<(String, String)> {
    entries
        .iter()
        .map(|e| {
            let reason = e.reason().map(|r| format!(" ({})", r.as_text()));
            let state = format!("{}{}", e.status().as_str(), reason.unwrap_or_default());
            (e.id().to_owned(), state)
        })
        .collect()
}

/// A message of `who`'s for `build` here, published: its id.
fn al_message(rig: &mut LocalRig, who: &Authority) -> String {
    let message = ms_message(rig, who, "AL_TEXT");
    ms_publish(rig, who, &message).unwrap();
    message.message_id
}

/// Only a member device holding `manage` reads the list: not the phone, which
/// holds `control`, a viewer, a service, a browser grant or the machine's own
/// frontends. A refused request has nothing follow on its channel.
#[test]
fn al_only_a_manager_reads_the_list() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let mut s = with_bot(&mut rig, root, &os, start + 3 * HOUR);
        let (_, browser) = phones_browser(&mut s, &["message", "notify", "prompt", "view"]);
        phone_task(&mut rig, &s.phone, "AL_TASK", start + HOUR);
        for who in [&s.phone, &s.viewer, &s.bot, &browser] {
            assert_eq!(al_ask(&mut rig, who, None, 0), Err("forbidden"));
        }
        let req = hw::Request::Item(items::Request::activity_list(
            &uuid::Uuid::new_v4().to_string(),
            &rig.bridge.work_host(),
            None,
            0,
        ));
        let local = rig.bridge.work_request_as(
            "att-asker",
            &req,
            Sender::Local,
            &mut Cx {
                client: &rig.app.astation_client,
                sessions: &mut rig.sessions,
            },
        );
        assert_eq!(local, forbidden());
        assert!(rig.bridge.work.followers.is_empty());
        let page = al_ask(&mut rig, &s.mac, None, 0).unwrap();
        assert_eq!(page.entries().len(), 1);
        // The same request for one project, and from beyond the last number.
        let other = uuid::Uuid::new_v4().to_string();
        let page = al_ask(&mut rig, &s.mac, Some(&other), 0).unwrap();
        assert_eq!(
            (page.entries().len(), page.next(), page.more()),
            (0, 0, false)
        );
        let last = rig.bridge.work.store.as_ref().unwrap().activity_seq();
        let last = last.unwrap();
        let page = al_ask(&mut rig, &s.mac, None, last).unwrap();
        assert_eq!((page.entries().len(), page.next()), (0, last));
        assert_eq!(
            al_ask(&mut rig, &s.mac, None, last + 1),
            Err("stale_target")
        );
    });
}

/// What an entry says of an item from each kind of sender, and to each kind
/// of target: its principal and session, its project, its created time.
#[test]
fn al_an_entry_says_where_an_item_came_from_and_went() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = ms_mail_host(&mut rig, root, &os);
        let agents = ms_agents(&mut rig, root, 1).await;
        let (a, b) = (agents[0].sid.to_string(), agents[1].sid.to_string());
        let mac = al_channel(&mut rig, &host.s.log, MAC);
        let project = mb_item().project_id;
        let from_b = ms_from_b(&mut rig, &mut host, "AL_FROM_B", None).task_id;
        rig.until(|r| said(r, &from_b) == "consumed").await;
        let phone = ms_message(&rig, &host.s.phone, "AL_PHONE");
        ms_publish(&mut rig, &host.s.phone, &phone).unwrap();
        // The phone's task for the session itself: its project's.
        let direct = phone_task(
            &mut rig,
            &host.s.phone,
            "AL_DIRECT",
            host_now().wall_ms + HOUR,
        );
        let from = agents[0].sid.clone();
        let mut send =
            |from: Option<&SessionId>, to: &str| ms_send(&mut rig, from, to, "AL_SENT").unwrap().0;
        let here = send(Some(&from), "build/host");
        let there = send(Some(&from), "build/host-b");
        let people = send(Some(&from), "astation");
        let terminal = send(None, "astation");
        rig.until(|r| {
            let agents = |id: &str| {
                let store = r.bridge.work.store.as_ref().unwrap();
                store.agents_of(id).unwrap().len()
            };
            agents(&phone.message_id) == 2 && agents(&here) == 1
        })
        .await;
        let page = al_ask(&mut rig, &mac, None, 0).unwrap();
        let says = |id: &str| {
            let entry = page.entries().iter().find(|e| e.id() == id).unwrap();
            let json = entry.to_json();
            (
                json["from"].clone(),
                json["to"].clone(),
                json["project_id"].clone(),
            )
        };
        let member = json!({"sender": host.s.phone.name()});
        let session = json!({"sender": "host:host", "session": a});
        assert_eq!(page.entries().len(), 7, "one each");
        for (id, expected) in [
            (
                &from_b,
                (
                    json!({"sender": "host:host-b", "session": OTHER_SESSION}),
                    json!({"host_id": "host", "sessions": [a, b]}),
                    json!(project),
                ),
            ),
            (
                &phone.message_id,
                (
                    member.clone(),
                    json!({"host_id": "host", "sessions": [a, b]}),
                    json!(project),
                ),
            ),
            (
                &direct,
                (
                    member,
                    json!({"host_id": "host", "sessions": [a]}),
                    json!(project),
                ),
            ),
            (
                &here,
                (
                    session.clone(),
                    json!({"host_id": "host", "sessions": [b]}),
                    json!(project),
                ),
            ),
            (
                &there,
                (
                    session.clone(),
                    json!({"host_id": "host-b"}),
                    json!(project),
                ),
            ),
            (
                &people,
                (session, json!({"astation": true}), json!(project)),
            ),
            (
                &terminal,
                (
                    json!({"sender": "host:host"}),
                    json!({"astation": true}),
                    Value::Null,
                ),
            ),
        ] {
            let mut said = says(id);
            // A message's agents are named in the order they were found.
            if let Some(sessions) = said.1.get_mut("sessions").and_then(Value::as_array_mut) {
                sessions.sort_by_key(|s| *s != json!(a));
            }
            assert_eq!(said, expected);
        }
        let of_phone = page.entries().iter().find(|e| e.id() == phone.message_id);
        assert_eq!(of_phone.unwrap().created_at(), phone.created_at);
        // The project's alone leave out the terminal's to Astation.
        let page = al_ask(&mut rig, &mac, Some(&project), 0).unwrap();
        assert_eq!(page.entries().len(), 6);
        // Astation finds its message by its entry, and reads it with its id.
        let read = ms_query(&mut rig, &mac, &people).unwrap();
        let ResultBody::Item { item } = read else {
            panic!("an item");
        };
        assert_eq!(item.content().unwrap().text, "AL_SENT");
        assert_eq!(
            al_states(&al_told(&mut rig))
                .into_iter()
                .filter(|(id, _)| *id == people)
                .collect::<Vec<_>>(),
            [(people, "consumed".to_owned())]
        );
    });
}

/// A change follows on the channel as its latest answered request admits:
/// none before one, only those of its project, and those of a later one in
/// their place; a refused one changes nothing. What changed several times
/// between two passes comes once, as it is.
#[test]
fn al_changes_follow_the_channels_latest_answered_request() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let s = host_senders_host(&mut rig, root, &os);
        let mac = al_channel(&mut rig, &s.log, MAC);
        let project = mb_item().project_id;
        let first = al_message(&mut rig, &s.phone);
        waits(&mut rig, &first, "no agent running").await;
        assert_eq!(al_told(&mut rig), [], "it asked for nothing yet");
        let page = al_ask(&mut rig, &mac, None, 0).unwrap();
        assert_eq!(
            al_states(page.entries()),
            [(first.clone(), "delivered (no agent running)".into())]
        );
        assert_eq!(al_told(&mut rig), [], "nothing since");
        // Taken and looked at in one pass: one change, the item as it is.
        let second = al_message(&mut rig, &s.phone);
        let told = al_told(&mut rig);
        assert_eq!(
            al_states(&told),
            [(second.clone(), "delivered (no agent running)".into())]
        );
        let page = al_ask(&mut rig, &mac, None, page.next()).unwrap();
        assert_eq!(page.entries(), told, "as the list has it");
        // Another project's request: nothing of this one's.
        let other = uuid::Uuid::new_v4().to_string();
        al_ask(&mut rig, &mac, Some(&other), 0).unwrap();
        let cancel = |rig: &mut LocalRig, id: &str| {
            ask(rig, &s.phone, Q::Cancel(id)).unwrap();
        };
        cancel(&mut rig, &first);
        assert_eq!(al_told(&mut rig), []);
        // This one's; what changed before it was answered isn't told.
        al_ask(&mut rig, &mac, Some(&project), 0).unwrap();
        assert_eq!(al_told(&mut rig), []);
        // Refused: the one before it still follows.
        let refused = al_ask(&mut rig, &mac, None, 1_000_000);
        assert_eq!(refused, Err("stale_target"));
        cancel(&mut rig, &second);
        assert_eq!(
            al_states(&al_told(&mut rig)),
            [(second, "cancelled (by sender)".into())]
        );
        // An item of no project isn't that project's.
        ms_send(&mut rig, None, "astation", "AL_TERMINAL").unwrap();
        assert_eq!(al_told(&mut rig), []);
    });
}

/// More changes than a page holds, made between two passes, reach the
/// channel a page a pass, each once, in the list's order.
#[test]
fn al_many_changes_follow_a_page_a_pass() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let s = host_senders_host(&mut rig, root, &os);
        let mac = al_channel(&mut rig, &s.log, MAC);
        al_ask(&mut rig, &mac, None, 0).unwrap();
        let ids: Vec<String> = (0..150)
            .map(|_| ms_send(&mut rig, None, "astation", "AL_MANY").unwrap().0)
            .collect();
        let told: Vec<Vec<items::Entry>> = (0..4).map(|_| al_told(&mut rig)).collect();
        let each: Vec<usize> = told.iter().map(Vec::len).collect();
        assert_eq!(each, [64, 64, 22, 0]);
        let told: Vec<&str> = told.iter().flatten().map(items::Entry::id).collect();
        assert_eq!(told, ids);
    });
}

/// Nothing follows on a channel whose device lost `manage`, nor once it has
/// it again until it asks again; a closed channel's request goes with it.
#[test]
fn al_nothing_follows_without_manage_or_a_channel() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut s = host_senders_host(&mut rig, root, &os);
        let roles = |rig: &mut LocalRig, s: &mut HostSenders, roles: &[&str]| {
            let entry = s.log.set_native_roles("dev-phone", roles);
            carry(rig, &s.log, entry);
        };
        let phone = al_channel(&mut rig, &s.log, "dev-phone");
        assert_eq!(al_ask(&mut rig, &phone, None, 0), Err("forbidden"));
        roles(&mut rig, &mut s, &["control", "manage", "view"]);
        al_ask(&mut rig, &phone, None, 0).unwrap();
        let change = |rig: &mut LocalRig| {
            ms_send(rig, None, "astation", "AL_CHANGE").unwrap();
        };
        change(&mut rig);
        assert_eq!(al_told(&mut rig).len(), 1);
        roles(&mut rig, &mut s, &["control", "view"]);
        change(&mut rig);
        assert_eq!(al_told(&mut rig), []);
        assert_eq!(al_ask(&mut rig, &phone, None, 0), Err("forbidden"));
        roles(&mut rig, &mut s, &["control", "manage", "view"]);
        change(&mut rig);
        assert_eq!(al_told(&mut rig), [], "it asks again first");
        let page = al_ask(&mut rig, &phone, None, 0).unwrap();
        assert_eq!(page.entries().len(), 3, "it missed none");
        change(&mut rig);
        assert_eq!(al_told(&mut rig).len(), 1);
        rig.bridge.work.channels.clear();
        change(&mut rig);
        assert_eq!(al_told(&mut rig), []);
        assert!(rig.bridge.work.followers.is_empty());
    });
}
