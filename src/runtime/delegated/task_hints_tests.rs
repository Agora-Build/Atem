// The `task_status` push hints (designs/offline-tasks.md §4.4, feature
// `host.task_hints`), in the bridge: the rig's delegated host (the phone, a
// native member holding `control`; the Mac, holding it too; the bot, a
// service a feed covers), the relay played by the test. Included beside the
// alerts' tests, whose relay helpers it shares.

/// `host.delegated` and `host.task_hints` on, as the hook turns them on (and
/// on the r9 side with hosting on: the welcome lists `host.task_hints`).
fn task_hints_on(rig: &mut LocalRig) {
    rig.bridge.features = HostFeatures::parse("host.delegated,host.task_hints").unwrap();
    rig.bridge.r9.set_delegated_features(true, false);
    rig.bridge.r9.set_task_hints_feature(true);
    rig.bridge.r9.enable_host_work(true);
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
/// Mac, which holds `control` too) one hint at the admission, its state then
/// sealed with the task, and one at its settling (`completed`, with its
/// detail), a later hint under the same `hint_id`; nothing of the task is in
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
        assert!(!opened.state.terminal(), "{opened:?}");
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
        let status = stored_record(&rig, &task).status;
        assert_eq!(
            (opened.state, opened.detail.as_str()),
            (WorkState::Completed, status.detail.as_str())
        );
        assert_eq!(hints_pending(&rig), 1);
        rig.bridge
            .r9
            .relay_message(&atem_client::push::push_ack(&[second.identity()]).to_string());
        assert_eq!(hints_pending(&rig), 0);
        // More passes and a rewrite of the settled task: no other hint.
        let store = rig.bridge.work.store.as_ref().unwrap();
        store.save_work(&stored_record(&rig, &task)).unwrap();
        passes(&mut rig, 3);
        assert!(task_hints_in(&s.log, &relay_out(&mut rig)).is_empty());
        // The bot's task: no hint_id, no hint.
        let bot = bot_task(&mut rig, &s, "BOT_TASK", start + HOUR);
        assert_eq!(hint_id_of(&rig, &bot), None);
        passes(&mut rig, 1);
        assert!(task_hints_in(&s.log, &relay_out(&mut rig)).is_empty());
    });
}

/// A task cancelled before it starts settles `cancelled`: its admission's
/// hint, then its settling's, each to the phone; the second dominates the
/// first (its `created_at` later) and replaces it still unacknowledged (the
/// next resend carries only the second).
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
        assert_eq!(cancelled.state, WorkState::Cancelled);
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
            (opened.task_id.as_str(), opened.state),
            (waiting.as_str(), WorkState::Cancelled)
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

/// `host.task_hints` off (`host.delegated` alone, as release builds run):
/// a native's task still gets its `hint_id`, but nothing is hinted, at its
/// admission or at its settling, and nothing waits for the relay.
#[test]
fn no_task_hint_without_host_task_hints() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let s = with_bot(&mut rig, root, &os, start + 3 * HOUR);
        rig.bridge.r9.set_delegated_features(true, false);
        rig.bridge.r9.enable_host_work(true);
        relay_up(&mut rig);
        assert!(
            !rig.bridge
                .r9
                .advertised_features()
                .iter()
                .any(|f| f == atem_client::session::host_work::TASK_HINTS_FEATURE)
        );
        let task = phone_task(&mut rig, &s.phone, "NO_HINT", start + HOUR);
        assert!(hint_id_of(&rig, &task).is_some());
        run(&mut rig, &task, "NO_HINT").await;
        passes(&mut rig, 2);
        assert!(relay_out(&mut rig).is_empty());
        assert_eq!(hints_pending(&rig), 0);
    });
}

/// The store's part (designs/offline-tasks.md §4.4): an older `work` table
/// gets the `hint_id` column when the store opens, its rows none; a hint is
/// owed only from committed rows (an admission that rolled back tells
/// nothing); a task of unknown outcome tells nothing (its alert hint is its
/// own); a settling read after the task's admission was owed is one fact,
/// settled; a v1 task never owes one.
#[test]
fn the_store_owes_a_hint_from_committed_rows_only() {
    use crate::runtime::host_work::Store;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let s = with_bot(&mut rig, root, &os, start + 3 * HOUR);
        let task = phone_task(&mut rig, &s.phone, "STORE_HINT", start + HOUR);
        let template = stored_record(&rig, &task);
        // An older table: no column, then the store adds it.
        let dir = root.join("older");
        std::fs::create_dir_all(&dir).unwrap();
        crate::runtime::worker::private_dir(&dir).unwrap();
        {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(dir.join("host-work.sqlite"))
                .unwrap();
            let db = rusqlite::Connection::open(dir.join("host-work.sqlite")).unwrap();
            db.execute_batch(
                "CREATE TABLE work (id TEXT PRIMARY KEY, record TEXT NOT NULL, state TEXT NOT NULL);
                INSERT INTO work(id,record,state) VALUES('old','{}','queued');",
            )
            .unwrap();
        }
        let store = Store::open(&dir).unwrap();
        assert_eq!(store.task_hint_id("old").unwrap(), None);
        assert!(store.task_hint_changes().unwrap().is_empty());
        // An admission that rolled back: nothing.
        let mut record = template.clone();
        let id = uuid::Uuid::new_v4().to_string();
        record.task.task_id = id.clone();
        record.status.task_id = id.clone();
        record.status.state = WorkState::Queued;
        {
            let tx = store.db.unchecked_transaction().unwrap();
            assert!(store.enqueue(&record).unwrap());
            drop(tx);
        }
        assert!(store.work(&id).unwrap().is_none());
        assert!(store.task_hint_changes().unwrap().is_empty());
        // Admitted, then settled before the look: one fact, settled.
        assert!(store.enqueue(&record).unwrap());
        record.status.state = WorkState::Failed;
        record.status.detail = "sender's authority changed".into();
        store.save_work(&record).unwrap();
        let facts = store.task_hint_changes().unwrap();
        assert_eq!(facts.len(), 1, "{facts:?}");
        assert_eq!(
            (
                facts[0].task_id.as_str(),
                facts[0].device_id.as_str(),
                facts[0].state,
                facts[0].hint_id.clone()
            ),
            (
                id.as_str(),
                "dev-phone",
                WorkState::Failed,
                store.task_hint_id(&id).unwrap().unwrap()
            )
        );
        assert!(store.task_hint_changes().unwrap().is_empty(), "told once");
        // The same state written again: not a settling.
        store.save_work(&record).unwrap();
        assert!(store.task_hint_changes().unwrap().is_empty());
        // A task of unknown outcome: nothing (its alert hint is its own);
        // its resolution to `completed` (`resolve`, as `work_resolve` and
        // the owner's `atem task resolve` do): one settling.
        let mut unknown = template.clone();
        let other = uuid::Uuid::new_v4().to_string();
        unknown.task.task_id = other.clone();
        unknown.status.task_id = other.clone();
        unknown.status.state = WorkState::Queued;
        assert!(store.enqueue(&unknown).unwrap());
        unknown.status.state = WorkState::OutcomeUnknown;
        unknown.status.detail = details::AGENT_EXITED.into();
        store.save_work(&unknown).unwrap();
        assert!(store.task_hint_changes().unwrap().is_empty());
        let tx = store.immediate().unwrap();
        crate::runtime::delegated::resolve::resolve(
            &store,
            &tx,
            &other,
            "local",
            &done_with("the owner's answer", 1),
            host_now().wall_ms,
        )
        .unwrap();
        tx.commit().unwrap();
        let facts = store.task_hint_changes().unwrap();
        assert_eq!(
            facts
                .iter()
                .map(|f| (f.task_id.as_str(), f.state))
                .collect::<Vec<_>>(),
            [(other.as_str(), WorkState::Completed)]
        );
        // A closed record (`insert_closed`, a native mailbox's task refused at
        // admission): one fact, settled.
        let mut closed = template.clone();
        let closed_id = uuid::Uuid::new_v4().to_string();
        closed.task.task_id = closed_id.clone();
        closed.status.task_id = closed_id.clone();
        closed.status.state = WorkState::Failed;
        closed.status.detail = "not admitted: target session ended".into();
        store.insert_closed(&closed).unwrap();
        assert!(store.task_hint_id(&closed_id).unwrap().is_some());
        let facts = store.task_hint_changes().unwrap();
        assert_eq!(
            facts
                .iter()
                .map(|f| (f.task_id.as_str(), f.state, f.detail.as_str()))
                .collect::<Vec<_>>(),
            [(
                closed_id.as_str(),
                WorkState::Failed,
                "not admitted: target session ended"
            )]
        );
        // A task admitted from the native mailbox, and a rollback task: each
        // owes its admission's fact.
        let mut mailed = template.clone();
        let mailed_id = uuid::Uuid::new_v4().to_string();
        mailed.task.task_id = mailed_id.clone();
        mailed.status.task_id = mailed_id.clone();
        mailed.status.state = WorkState::Queued;
        mailed.delegated.as_mut().unwrap().mailbox =
            Some(crate::runtime::delegated::MailboxProvenance {
                object_id: uuid::Uuid::new_v4().to_string(),
                signed_seq: 3,
            });
        assert!(store.enqueue(&mailed).unwrap());
        let mut rollback = template.clone();
        let rollback_id = uuid::Uuid::new_v4().to_string();
        rollback.task.task_id = rollback_id.clone();
        rollback.status.task_id = rollback_id.clone();
        rollback.status.state = WorkState::Queued;
        rollback.rollback_of = Some(crate::runtime::host_work::RollbackOf {
            task_id: mailed_id.clone(),
        });
        assert!(store.enqueue(&rollback).unwrap());
        let mut facts: Vec<(String, WorkState)> = store
            .task_hint_changes()
            .unwrap()
            .into_iter()
            .map(|f| (f.task_id, f.state))
            .collect();
        facts.sort_by(|a, b| a.0.cmp(&b.0));
        let mut want = vec![
            (mailed_id, WorkState::Queued),
            (rollback_id, WorkState::Queued),
        ];
        want.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(facts, want);
        // A v1 task: no hint_id, nothing owed.
        let mut v1 = template.clone();
        v1.delegated = None;
        let v1_id = uuid::Uuid::new_v4().to_string();
        v1.task.task_id = v1_id.clone();
        v1.status.task_id = v1_id.clone();
        v1.status.state = WorkState::Queued;
        assert!(store.enqueue(&v1).unwrap());
        assert_eq!(store.task_hint_id(&v1_id).unwrap(), None);
        assert!(store.task_hint_changes().unwrap().is_empty());
        // Dropped when the feature is off: nothing waits.
        let mut late = template.clone();
        let late_id = uuid::Uuid::new_v4().to_string();
        late.task.task_id = late_id.clone();
        late.status.task_id = late_id;
        late.status.state = WorkState::Queued;
        assert!(store.enqueue(&late).unwrap());
        store.drop_task_hints();
        assert!(store.task_hint_changes().unwrap().is_empty());
    });
}
