// The `task_status` push hints (designs/offline-tasks.md §4.4, feature
// `host.task_hints`), in the bridge: the rig's delegated host (the phone, a
// native member holding `control`; the Mac, holding it too; the bot, a
// service a feed covers), the relay played by the test.

/// Hosting on, on the r9 side: the welcome lists `host.task_hints`.
fn task_hints_on(rig: &mut LocalRig) {
    rig.bridge.r9.enable_host_work(true);
    assert!(
        rig.bridge
            .r9
            .advertised_features()
            .iter()
            .any(|f| f == atem_client::session::host_work::TASK_HINTS_FEATURE)
    );
}

/// The relay link is up on the r9 side (the rig has no Astation link, so
/// nothing is flushed to one: [`relay_out`] takes what waits).
fn relay_up(rig: &mut LocalRig) {
    rig.bridge.r9_call(|r9, parts| r9.link_up(1, parts));
}

/// What the r9 side would send the relay now.
fn relay_out(rig: &mut LocalRig) -> Vec<Value> {
    let mut out = Vec::new();
    rig.bridge.r9.flush_relay(&mut |text| {
        out.push(serde_json::from_str(&text).unwrap());
        true
    });
    out
}

/// Unacknowledged hints and seens waiting for the relay.
fn hints_pending(rig: &LocalRig) -> usize {
    rig.bridge.r9.push_status(host_now().wall_ms).pending
}

/// The `task_status` hints among `messages`, verified as a client does
/// against `log`, the host's device list; a resend's copy once.
fn task_hints_in(log: &TestLog, messages: &[Value]) -> Vec<atem_client::push::TaskHint> {
    let mut seen = std::collections::BTreeSet::new();
    messages
        .iter()
        .filter(|m| m["op"] == "push_hint")
        .flat_map(|m| m["hints"].as_array().unwrap().clone())
        .filter(|h| h["body"]["kind"] == atem_client::push::TASK_KIND)
        .map(|h| {
            let object = atem_client::SignedObject::parse(h.to_string().as_bytes()).unwrap();
            atem_client::push::TaskHint::verify(
                &object,
                &log.log,
                host_now().wall_ms,
                atem_client::push::Verifier::Client,
            )
            .unwrap()
        })
        .filter(|h| seen.insert(h.identity()))
        .collect()
}

/// `task`'s `hint_id`, as its row keeps it.
fn hint_id_of(rig: &LocalRig, task: &str) -> Option<String> {
    rig.bridge
        .work
        .store
        .as_ref()
        .unwrap()
        .task_hint_id(task)
        .unwrap()
}

/// Designs/offline-tasks.md §4.4: the phone's task gets a `hint_id` at its
/// admission (a UUID v4, never its task id), and its sender alone (never the
/// Mac, which holds `control` too) one hint at the admission, its status then
/// sealed with the task, and one when it is Completed, a later hint under the
/// same `hint_id`; nothing of the task is in
/// clear. Acknowledged, nothing is resent. A covered service's task gets no
/// `hint_id` and no hint.
#[test]
fn a_natives_task_is_hinted_to_its_sender_at_admission_and_settling() {
    use crate::session_protocol::membership::r9log::enc;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let s = with_bot(&mut rig, root, &os, start + 3 * HOUR);
        task_hints_on(&mut rig);
        relay_up(&mut rig);
        let task = phone_task(&mut rig, &s.phone, "TASK_HINTED", start + HOUR);
        let hint_id = hint_id_of(&rig, &task).expect("a native's task's hint_id");
        assert!(atem_client::session::wire::is_uuid_v4(&hint_id));
        assert_ne!(hint_id, task);
        passes(&mut rig, 1);
        let out = relay_out(&mut rig);
        let text = serde_json::to_string(&out).unwrap();
        assert!(!text.contains(&task), "the task id in clear: {text}");
        let admitted = task_hints_in(&s.log, &out);
        assert_eq!(admitted.len(), 1, "{out:?}");
        let first = admitted[0].clone();
        assert_eq!(first.device_id(), "dev-phone");
        assert_eq!(first.key().hint_id, hint_id);
        let opened = first
            .open(&s.log.keys, &enc("dev-phone"), "dev-phone")
            .unwrap();
        assert_eq!(opened.task_id, task);
        // The pass that hints it handed it to its agent, which hasn't
        // answered yet.
        assert_eq!((opened.status, opened.reason), (Status::Delivered, None));
        assert!(first.open(&s.log.keys, &enc(MAC), MAC).is_err());
        rig.bridge
            .r9
            .relay_message(&atem_client::push::push_ack(&[first.identity()]).to_string());
        // Its turn ends: the settling's hint.
        run(&mut rig, &task, "TASK_HINTED").await;
        passes(&mut rig, 1);
        let settled_hints = task_hints_in(&s.log, &relay_out(&mut rig));
        assert_eq!(settled_hints.len(), 1);
        let second = settled_hints[0].clone();
        assert_eq!(second.key(), first.key());
        assert_eq!(second.device_id(), "dev-phone");
        assert!(second.created_at() > first.created_at());
        let opened = second
            .open(&s.log.keys, &enc("dev-phone"), "dev-phone")
            .unwrap();
        assert_eq!((opened.status, opened.reason), (Status::Completed, None));
        assert_eq!(hints_pending(&rig), 1);
        rig.bridge
            .r9
            .relay_message(&atem_client::push::push_ack(&[second.identity()]).to_string());
        assert_eq!(hints_pending(&rig), 0);
        // More passes and a rewrite of the settled task: no other hint.
        let store = rig.bridge.work.store.as_ref().unwrap();
        store.save_work(&mut stored_record(&rig, &task)).unwrap();
        passes(&mut rig, 3);
        assert!(task_hints_in(&s.log, &relay_out(&mut rig)).is_empty());
        // The bot's task: no hint_id, no hint.
        let bot = bot_task(&mut rig, &s, "BOT_TASK", start + HOUR);
        assert_eq!(hint_id_of(&rig, &bot), None);
        passes(&mut rig, 1);
        assert!(task_hints_in(&s.log, &relay_out(&mut rig)).is_empty());
    });
}

/// A task cancelled before it starts: its admission's hint, then one that it
/// is Cancelled and why, each to the phone; the second dominates the first
/// (its `created_at` later) and replaces it still unacknowledged (the next
/// resend carries only the second).
#[test]
fn a_cancelled_task_is_hinted_cancelled() {
    use crate::session_protocol::membership::r9log::enc;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let s = with_bot(&mut rig, root, &os, start + 3 * HOUR);
        task_hints_on(&mut rig);
        relay_up(&mut rig);
        phone_task(&mut rig, &s.phone, "HINT_RUNNING", start + HOUR);
        rig.until(|r| input(r).contains("HINT_RUNNING")).await;
        let waiting = phone_task(&mut rig, &s.phone, "HINT_WAITING", start + HOUR);
        passes(&mut rig, 1);
        let first = task_hints_in(&s.log, &relay_out(&mut rig));
        assert_eq!(first.len(), 2, "one per task");
        let cancelled = status(ask(&mut rig, &s.phone, Q::Cancel(&waiting)));
        assert_eq!(cancelled.to_string(), "cancelled (by sender)");
        passes(&mut rig, 1);
        let out = relay_out(&mut rig);
        let second = task_hints_in(&s.log, &out);
        assert_eq!(second.len(), 1, "{out:?}");
        let id = hint_id_of(&rig, &waiting).unwrap();
        assert_eq!(second[0].key().hint_id, id);
        let opened = second[0]
            .open(&s.log.keys, &enc("dev-phone"), "dev-phone")
            .unwrap();
        assert_eq!(
            (opened.task_id, opened.status, opened.reason),
            (waiting, Status::Cancelled, Some(Reason::BySender))
        );
        // Unacknowledged: the running task's admission and the waiting
        // one's settling, never its admission again.
        assert_eq!(hints_pending(&rig), 2);
        let ours = first
            .iter()
            .find(|h| h.key().hint_id == id)
            .unwrap()
            .clone();
        assert!(second[0].created_at() > ours.created_at());
    });
}

/// designs/messages-and-tasks.md §7: a task's turn over leaves it Paused, and
/// its sender is hinted with why; a turn that only waits for an approval, or
/// runs, hints nothing.
#[test]
fn a_task_whose_turn_is_over_is_hinted_paused() {
    use crate::session_protocol::membership::r9log::enc;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let s = with_bot(&mut rig, root, &os, start + 3 * HOUR);
        task_hints_on(&mut rig);
        relay_up(&mut rig);
        let task = phone_task(&mut rig, &s.phone, "HINT_PAUSED", start + HOUR);
        turn_journaled(&mut rig, &task, "HINT_PAUSED").await;
        rig.until(|r| stored(r, &task).status == Status::Working)
            .await;
        passes(&mut rig, 1);
        let out = relay_out(&mut rig);
        assert_eq!(task_hints_in(&s.log, &out).len(), 1, "its admission's");
        let interrupted = ask(&mut rig, &s.phone, Q::Interrupt(&task));
        assert!(interrupted.is_ok(), "{interrupted:?}");
        turn_interrupted(&mut rig, &task).await;
        rig.until(|r| said(r, &task) == "paused (interrupted)")
            .await;
        passes(&mut rig, 1);
        let hints = task_hints_in(&s.log, &relay_out(&mut rig));
        let opened = hints
            .last()
            .unwrap()
            .open(&s.log.keys, &enc("dev-phone"), "dev-phone")
            .unwrap();
        assert_eq!(
            (opened.task_id, opened.status, opened.reason),
            (task, Status::Paused, Some(Reason::Interrupted))
        );
    });
}

/// The store's part (designs/offline-tasks.md §4.4): a hint is owed only
/// from committed rows (an admission that rolled back tells nothing); a
/// change read after the task's admission was owed is one fact, as the task
/// is then.
#[test]
fn the_store_owes_a_hint_from_committed_rows_only() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let s = with_bot(&mut rig, root, &os, start + 3 * HOUR);
        let task = phone_task(&mut rig, &s.phone, "STORE_HINT", start + HOUR);
        let mut template = stored_record(&rig, &task);
        template.state = host_work::State::default();
        let store = Store::open(&root.join("another")).unwrap();
        // Another task as the phone's, and its id.
        let another = || {
            let mut record = template.clone();
            record.task.task_id = uuid::Uuid::new_v4().to_string();
            (record.task.task_id.clone(), record)
        };
        // What the hints have to tell: each task with its status.
        let told = || -> std::collections::BTreeMap<String, String> {
            let facts = store.task_hint_changes().unwrap();
            facts
                .into_iter()
                .map(|f| {
                    assert_eq!(f.device_id, "dev-phone");
                    let crate::session_protocol::r9::push::Told::Task(plain) = f.told else {
                        panic!("a task's");
                    };
                    let hint_id = store.task_hint_id(&plain.task_id).unwrap();
                    assert_eq!(hint_id, Some(f.hint_id));
                    let state = host_work::State {
                        status: plain.status,
                        reason: plain.reason,
                        ..Default::default()
                    };
                    (plain.task_id, state.to_string())
                })
                .collect()
        };
        let one = |id: &str, state: &str| [(id.to_owned(), state.to_owned())].into();
        // An admission that rolled back: nothing.
        let (id, mut record) = another();
        {
            let tx = store.db.unchecked_transaction().unwrap();
            assert!(store.enqueue(&record).unwrap());
            drop(tx);
        }
        assert!(store.work(&id).unwrap().is_none());
        assert!(told().is_empty());
        // Admitted, then ended before the look: one fact.
        assert!(store.enqueue(&record).unwrap());
        record.state.set(Reason::SenderRemoved);
        store.save_work(&mut record).unwrap();
        assert_eq!(told(), one(&id, "cancelled (sender removed)"));
        assert!(told().is_empty(), "told once");
        // The same status written again: no change.
        store.save_work(&mut record).unwrap();
        assert!(told().is_empty());
        // Only a turn over is told of a Paused task.
        let (id, mut record) = another();
        assert!(store.enqueue(&record).unwrap());
        assert_eq!(told(), one(&id, "delivered"));
        for (reason, tells) in [
            (Reason::AgentWorking, None),
            (Reason::WaitingForApproval, None),
            (Reason::Failed, Some("paused (failed)")),
        ] {
            record.state.set(reason);
            store.save_work(&mut record).unwrap();
            assert_eq!(told(), tells.map_or_else(Default::default, |t| one(&id, t)));
        }
        // A closed record (`insert_closed`, a native mailbox's task refused at
        // admission): one fact.
        let (id, mut closed) = another();
        closed.state.set(Reason::NotAccepted);
        store.insert_closed(&closed).unwrap();
        assert_eq!(told(), one(&id, "cancelled (not accepted)"));
        // A task admitted from the native mailbox, and a rollback task: each
        // owes its admission's fact.
        let (mailed_id, mut mailed) = another();
        mailed.delegated.mailbox = Some(crate::runtime::delegated::MailboxProvenance {
            object_id: uuid::Uuid::new_v4().to_string(),
            signed_seq: 3,
        });
        assert!(store.enqueue(&mailed).unwrap());
        let (rollback_id, mut rollback) = another();
        rollback.rollback_of = Some(crate::runtime::host_work::RollbackOf {
            task_id: mailed_id.clone(),
        });
        assert!(store.enqueue(&rollback).unwrap());
        let both = [mailed_id, rollback_id].map(|id| (id, "delivered".to_owned()));
        assert_eq!(told(), both.into());
        // This host's own task: no hint_id, nothing owed.
        let (own_id, mut own) = another();
        own.principal = "local".into();
        own.delegated = Admission::for_local(0);
        assert!(store.enqueue(&own).unwrap());
        assert_eq!(store.task_hint_id(&own_id).unwrap(), None);
        assert!(told().is_empty());
    });
}
