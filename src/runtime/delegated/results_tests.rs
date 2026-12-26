// Answers back between hosts (design II.4.4; host-work-v1 §11.5): on the
// receiving host, an agent's reply to a host sender's task in that task's
// Completed receipt; on the sending host, every receipt its mailbox keeps
// judged with `accept_result` and applied, and the answer delivered. Shares
// the admission tests' rig (`sp_host`, `ad_*`: this host is `host`, the
// other host `host-b`); every name here starts with `rb_`.

/// B's request admitted, as a dispatch leaves it while its turn runs on the
/// rig's session, so the agent may reply.
fn rb_task(rig: &mut LocalRig) -> String {
    let item = ad_item(rig);
    ad_inbox_request(rig, &item);
    ad_admit(rig);
    let mut task = ad_work(rig, &item).unwrap();
    rig.bridge.record_agent(&mut task, rig.agent());
    task.state.enter(Status::Working);
    task.turn_id = Some("turn-1".into());
    let store = rig.bridge.work.store.as_ref().unwrap();
    store.save_work(&mut task).unwrap();
    item.task_id
}

/// The turn of the task `id` ends, its reply submitted.
fn rb_ends(rig: &LocalRig, id: &str) {
    let store = rig.bridge.work.store.as_ref().unwrap();
    let mut task = store.work(id).unwrap().unwrap();
    task.state.enter(Status::Completed);
    store.complete_task(&mut task, None).unwrap();
}

/// The answers B is told, oldest first: (engine state, task id, answer),
/// opened with B's key.
fn rb_answers(rig: &LocalRig) -> Vec<(String, String, ResultReply)> {
    ad_receipts(rig)
        .into_iter()
        .filter_map(|(state, r)| Some((state, r.id().into(), r.answer()?.clone())))
        .collect()
}

/// designs/messages-and-tasks.md §8: a host sender's task's reply reaches
/// its sender in the Completed receipt, exactly as `reply_query` returns it,
/// put until stored: none while its turn runs, and one whatever passes
/// follow.
#[test]
fn a_completed_tasks_receipt_carries_its_answer_once() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let _host = sp_host(&mut rig, root, &os);
        let id = rb_task(&mut rig);
        let result_id = reply(&mut rig, &id, "the answer", &[]).unwrap();
        rig.bridge.mail_receipts();
        assert_eq!(ad_told(&rig, &id), ["delivered n 1", "working n 2"]);
        assert!(rb_answers(&rig).is_empty(), "its turn still runs");
        rb_ends(&rig, &id);
        for _ in 0..3 {
            rig.bridge.mail_receipts();
        }
        assert_eq!(ad_told(&rig, &id).last().unwrap(), "completed n 3");
        let answers = rb_answers(&rig);
        assert_eq!(answers.len(), 1);
        let (state, task_id, wire) = &answers[0];
        assert_eq!((state.as_str(), task_id.as_str()), ("queued", id.as_str()));
        assert_eq!(wire.result_id, result_id);
        let store = rig.bridge.work.store.as_ref().unwrap();
        let row = crate::runtime::collab::results::load(&store.db, &id)
            .unwrap()
            .unwrap();
        assert_eq!(*wire, row.wire(), "as reply_query returns it");
        let policy: String = store
            .db
            .query_row(
                "SELECT DISTINCT policy FROM mail_outbox WHERE kind='atem-result'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(policy, "until_stored");
        assert_eq!(rows(&rig, "receipts_owed"), 0);
    });
}

/// A sender with no current key gets no receipt; the owner still reads the
/// answer here. Nor does one no longer a current host.
#[test]
fn no_answer_goes_to_a_sender_with_no_key_or_no_longer_a_host() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let _host = mb_host(&mut rig, root, &os);
        let id = rb_task(&mut rig);
        reply(&mut rig, &id, "the answer", &[]).unwrap();
        rb_ends(&rig, &id);
        rig.bridge.mail_receipts();
        assert_eq!(rows(&rig, "mail_outbox"), 0);
        assert_eq!(rows(&rig, "receipts_owed"), 0, "none owed");
        let item = rig.bridge.collab_status(None, &id).unwrap();
        assert_eq!(item.hosts[0].state(), "completed");
        assert_eq!(item.reply.unwrap().text, "the answer");
    });
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = sp_host(&mut rig, root, &os);
        let id = rb_task(&mut rig);
        reply(&mut rig, &id, "the answer", &[]).unwrap();
        rb_ends(&rig, &id);
        sign_and_carry(&mut rig, &mut host.s, hs_remove_host());
        mb_tick(&mut rig, &mut host, 0);
        rig.bridge.mail_receipts();
        assert!(rb_answers(&rig).is_empty());
        assert_eq!(rows(&rig, "receipts_owed"), 0);
    });
}

/// Review L5, N4, R3: an owed receipt that a store fault keeps from being
/// sealed stays owed however long the fault lasts, holding back no other, and
/// goes once it clears: a fault of its own, and one of the whole store (full:
/// no page left for the object, though a row can still be removed). One whose
/// answer no longer reads can never be built: dropped.
#[test]
fn an_owed_receipt_survives_a_store_fault() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let _host = sp_host(&mut rig, root, &os);
        let (a, b) = (rb_task(&mut rig), rb_task(&mut rig));
        for id in [&a, &b] {
            reply(&mut rig, id, "the answer", &[]).unwrap();
            rb_ends(&rig, id);
        }
        // The one owed first, in the owed rows' order, always fails.
        let failing = a.clone().min(b.clone());
        let other = if failing == a { b } else { a };
        ad_sql(
            &rig,
            &format!(
                "CREATE TRIGGER t_fail BEFORE INSERT ON receipts_sent
                WHEN NEW.task_id='{failing}' BEGIN SELECT RAISE(ABORT,'blocked'); END;"
            ),
        );
        let told = |rig: &LocalRig| -> Vec<String> {
            rb_answers(rig).into_iter().map(|(_, id, _)| id).collect()
        };
        for _ in 0..3 {
            rig.bridge.mail_receipts();
        }
        rig.bridge.clock.skip(120_000);
        rig.bridge.mail_receipts();
        assert_eq!(told(&rig), std::slice::from_ref(&other), "the later one");
        assert_eq!(rows(&rig, "receipts_owed"), 1, "still owed");
        ad_sql(&rig, "DROP TRIGGER t_fail;");
        rig.bridge.mail_receipts();
        assert_eq!(told(&rig), [other, failing]);
    });
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let _host = sp_host(&mut rig, root, &os);
        let id = rb_task(&mut rig);
        rig.bridge.mail_receipts();
        // Large enough to need pages of its own (overflow pages).
        reply(&mut rig, &id, &"x".repeat(12_000), &[]).unwrap();
        rb_ends(&rig, &id);
        // Full: a page limit just above the store, the room left filled.
        let db = &rig.bridge.work.store.as_ref().unwrap().db;
        let (pages, max): (i64, i64) = db
            .query_row(
                "SELECT page_count, max_page_count FROM pragma_page_count, pragma_max_page_count",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        db.execute_batch(&format!(
            "CREATE TABLE rb_filler(b BLOB); PRAGMA max_page_count={}",
            pages + 4
        ))
        .unwrap();
        while db
            .execute("INSERT INTO rb_filler(b) VALUES(zeroblob(64))", [])
            .is_ok()
        {}
        for _ in 0..12 {
            rig.bridge.mail_receipts();
        }
        rig.bridge.clock.skip(120_000);
        rig.bridge.mail_receipts();
        assert!(rb_answers(&rig).is_empty(), "the store is full");
        assert_eq!(rows(&rig, "receipts_owed"), 1, "still owed");
        ad_sql(&rig, &format!("PRAGMA max_page_count={max}"));
        rig.bridge.mail_receipts();
        let answers = rb_answers(&rig);
        assert_eq!(answers.len(), 1);
        assert_eq!(answers[0].1, id);
        assert_eq!(rows(&rig, "receipts_owed"), 0);
        let id = rb_task(&mut rig);
        reply(&mut rig, &id, "another", &[]).unwrap();
        rb_ends(&rig, &id);
        ad_sql(&rig, "UPDATE results SET record='not json'");
        rig.bridge.mail_receipts();
        assert_eq!(rows(&rig, "receipts_owed"), 0, "not owed for good");
        assert_eq!(rb_answers(&rig).len(), 1);
    });
}

// ------------------------------------------------- on the sending host

use atem_client::session::host_work::{ReplyState, ResultReply};

/// This host's send to B: the item's id, its task's there.
fn rb_send(rig: &mut LocalRig) -> String {
    sp_send(rig, "build/host-b").unwrap()
}

/// B's `receipt` back to this host, alive an hour, signed with B's key at
/// this list's head, sealed to this host's key.
fn rb_from_b(rig: &LocalRig, host: &MbHost, receipt: &Receipt) -> Value {
    let head = rig.bridge.membership.as_ref().unwrap().membership().head();
    rb_from_b_at(rig, host, head, receipt)
}

/// [`rb_from_b`], signed at `head` (a head of B's list this host may not
/// hold yet).
fn rb_from_b_at(
    rig: &LocalRig,
    host: &MbHost,
    head: atem_client::membership::Head,
    receipt: &Receipt,
) -> Value {
    let list = rig.bridge.membership.as_ref().unwrap().membership();
    let now = host_now().wall_ms;
    let fields = atem_client::host_mail::MailFields {
        account_id: "acct".into(),
        genesis_hash: list.genesis_hash(),
        sender: atem_client::host_mail::HostRef {
            host_id: AD_B.into(),
            host_trust_gen: 1,
        },
        recipient: atem_client::host_mail::HostRef {
            host_id: "host".into(),
            host_trust_gen: 1,
        },
        enc_kid: atem_client::keys::enc_kid(&host.enc_pub).unwrap(),
        id: uuid::Uuid::new_v4().to_string(),
        created_at: now - 1_000,
        expires_at: now + HOUR,
        signed_at_head: head,
        item: None,
    };
    atem_client::host_mail::seal_result(
        &host.sender,
        &atem_client::KeyId::new("host-b"),
        &fields,
        receipt,
        &host.enc_pub,
    )
    .unwrap()
    .to_json()
}

/// B's receipt `n` of the item `id`, still there: `status`, no reason.
fn rb_is(id: &str, status: Status, n: u64) -> Receipt {
    Receipt::new(id, status, None, host_now().wall_ms, n, None).unwrap()
}

/// B's receipt `n` of the item `id`, whose status is `reason`'s.
fn rb_for(id: &str, reason: Reason, n: u64) -> Receipt {
    let at = host_now().wall_ms;
    Receipt::new(id, reason.status().unwrap(), Some(reason), at, n, None).unwrap()
}

/// B's last receipt of the item `id`, its answer `text`.
fn rb_answer(id: &str, text: &str) -> Receipt {
    rb_answer_with(id, text, vec![])
}

/// [`rb_answer`] with the context B's agent published with it.
fn rb_answer_with(id: &str, text: &str, context: Vec<hw::ContextSnapshot>) -> Receipt {
    let at = host_now().wall_ms;
    let answer = ResultReply {
        result_id: hw::result_id(id),
        state: ReplyState::Submitted,
        digest: hw::digest(text.as_bytes()),
        text: text.into(),
        context,
        submitted_at: Some(at),
        dropped: false,
    };
    Receipt::new(id, Status::Completed, None, at, 5, Some(answer)).unwrap()
}

/// The results pass: what the mailbox kept judged and applied, then the
/// answers delivered.
fn rb_pass(rig: &mut LocalRig) {
    rig.bridge.results_drain();
    rig.bridge.remote_answers(&rig.sessions);
}

/// B's `receipts` reach this host's mailbox in this order, then the results
/// pass.
fn rb_receive(rig: &mut LocalRig, host: &mut MbHost, receipts: &[Receipt]) {
    let objects: Vec<Value> = receipts.iter().map(|r| rb_from_b(rig, host, r)).collect();
    ad_deliver(rig, host, &objects);
    rb_pass(rig);
}

/// The answer to the item `id`, as this host kept it: its text, how its
/// delivery stands (`due`, `queued`, `kept`) and the task that delivers it.
fn rb_kept(rig: &LocalRig, id: &str) -> Option<(String, String, Option<String>)> {
    use rusqlite::OptionalExtension;
    let db = &rig.bridge.work.store.as_ref().unwrap().db;
    db.query_row(
        "SELECT json_extract(reply, '$.text'), delivery, work_id FROM remote_answers
        WHERE task_id=?1 AND host_id='host-b'",
        [id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )
    .optional()
    .unwrap()
}

/// How the delivery of the answer to the item `id` stands.
fn rb_stands(rig: &LocalRig, id: &str) -> String {
    rb_kept(rig, id).unwrap().1
}

/// The id of the task that delivers the answer to the item `id`.
fn rb_delivery(rig: &LocalRig, id: &str) -> String {
    rb_kept(rig, id).unwrap().2.unwrap()
}

/// The delivery tasks here: (task id, target session, prompt).
fn rb_deliveries(rig: &LocalRig) -> Vec<(String, String, String)> {
    let db = &rig.bridge.work.store.as_ref().unwrap().db;
    let mut q = db
        .prepare("SELECT record FROM work WHERE json_extract(record,'$.principal')='local'")
        .unwrap();
    q.query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .map(|r| serde_json::from_str::<WorkRecord>(&r.unwrap()).unwrap())
        .map(|r| (r.task.task_id.clone(), r.session_id().into(), r.task.prompt))
        .collect()
}

/// designs/messages-and-tasks.md §7: the receipt with the highest `n` is the
/// item's status, in whatever order they come, over what this host recorded
/// itself; Completed's carries the answer. The first one ends its envelope's
/// puts. Each judged leaves the mailbox's results at once.
#[test]
fn the_receipt_with_the_highest_n_is_the_items_status() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = sp_host(&mut rig, root, &os);
        let id = rb_send(&mut rig);
        assert_eq!(sent_state(&rig, &id), "sent");
        let working = rb_for(&id, Reason::AgentWorking, 2);
        rb_receive(&mut rig, &mut host, &[working]);
        assert_eq!(sent_state(&rig, &id), "delivered (agent working)");
        assert!(sp_out(&mut rig).is_empty(), "its envelope is put no more");
        let receipts = [
            rb_for(&id, Reason::WaitingForApproval, 4),
            rb_is(&id, Status::Working, 3),
            rb_is(&id, Status::Delivered, 1),
        ];
        rb_receive(&mut rig, &mut host, &receipts);
        assert_eq!(sent_state(&rig, &id), "paused (waiting for approval)");
        // The same `n` again says nothing new.
        rb_receive(&mut rig, &mut host, &[rb_is(&id, Status::Working, 4)]);
        assert_eq!(sent_state(&rig, &id), "paused (waiting for approval)");
        rb_receive(&mut rig, &mut host, &[rb_answer(&id, "done")]);
        assert_eq!(sent_state(&rig, &id), "completed");
        assert_eq!(rb_kept(&rig, &id).unwrap().0, "done");
        assert_eq!(rows(&rig, "mailbox_results"), 0, "drained at once");
        // One that B ended, and one this host ended before B's receipt came.
        let refused = rb_send(&mut rig);
        rb_receive(
            &mut rig,
            &mut host,
            &[rb_for(&refused, Reason::NotAccepted, 1)],
        );
        assert_eq!(sent_state(&rig, &refused), "cancelled (not accepted)");
        let ended = rb_send(&mut rig);
        let store = rig.bridge.work.store.as_ref().unwrap();
        let tx = store.db.unchecked_transaction().unwrap();
        assert!(
            crate::runtime::collab::cancelled(&tx, &ended, "host-b", &Reason::Expired).unwrap()
        );
        tx.commit().unwrap();
        assert_eq!(sent_state(&rig, &ended), "cancelled (expired)");
        rb_receive(&mut rig, &mut host, &[rb_is(&ended, Status::Working, 2)]);
        assert_eq!(sent_state(&rig, &ended), "working");
    });
}

/// designs/messages-and-tasks.md §6: a reason this host doesn't know, from a
/// target of a newer build, is shown as it came: in the item's status and in
/// what `work_query` answers.
#[test]
fn a_reason_this_host_doesnt_know_is_answered_as_it_came() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = sp_host(&mut rig, root, &os);
        let phone = host.s.phone.clone();
        let id = rb_send(&mut rig);
        let text = format!(
            r#"{{"at":{},"id":"{id}","kind":"receipt","n":1,"reason":"queued behind a backup","status":"delivered"}}"#,
            host_now().wall_ms
        );
        let receipt = Receipt::parse(text.as_bytes()).unwrap();
        rb_receive(&mut rig, &mut host, &[receipt]);
        let state = "delivered (queued behind a backup)";
        assert_eq!(sent_state(&rig, &id), state);
        let answer = ask(&mut rig, &phone, Q::Query(&id)).unwrap();
        assert_eq!(item_state(&answer).to_string(), state);
    });
}

/// An item Paused with its turn over isn't ended by its expiry: a receipt
/// that comes days later still counts (its cancel's, here). One of an item
/// that finished days ago is dropped.
#[test]
fn a_receipt_of_an_item_paused_for_days_still_counts() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = sp_host(&mut rig, root, &os);
        let (paused, done) = (rb_send(&mut rig), rb_send(&mut rig));
        let first = [
            rb_for(&paused, Reason::Interrupted, 4),
            rb_answer(&done, "done"),
        ];
        rb_receive(&mut rig, &mut host, &first);
        assert_eq!(sent_state(&rig, &paused), "paused (interrupted)");
        ad_sql(
            &rig,
            &format!("UPDATE outbox SET created_ms=created_ms-{}", 72 * HOUR),
        );
        let last = [
            rb_for(&paused, Reason::BySender, 5),
            rb_for(&done, Reason::BySender, 6),
        ];
        rb_receive(&mut rig, &mut host, &last);
        assert_eq!(sent_state(&rig, &paused), "cancelled (by sender)");
        assert_eq!(sent_state(&rig, &done), "completed");
        assert_eq!(rows(&rig, "mailbox_results"), 0);
    });
}

/// A receipt of an item this host never sent is dropped, never kept, and
/// nothing is recorded.
#[test]
fn a_receipt_of_no_item_of_this_hosts_is_dropped() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = sp_host(&mut rig, root, &os);
        let id = rb_send(&mut rig);
        let never = uuid::Uuid::new_v4().to_string();
        let receipts = [
            rb_is(&never, Status::Working, 1),
            rb_answer(&never, "no such task"),
        ];
        rb_receive(&mut rig, &mut host, &receipts);
        assert_eq!(rows(&rig, "mailbox_results"), 0, "dropped");
        assert_eq!(rows(&rig, "remote_answers"), 0);
        assert!(rig.bridge.collab_status(None, &never).is_err());
        assert_eq!(sent_state(&rig, &id), "sent");
    });
}

/// The prompt the runtime delivers for another host's answer is the shared
/// vectors' (`framing-host-result-v1.json`), byte for byte: rendered by the
/// dispatch's own `render_task_prompt` from the delivery's records (its
/// frame, the answer's text and the snapshots it carries), then its tag,
/// drawn for the attempt, swapped for the vectors' on Atem's lines, and
/// the vectors' task id for the delivered task's (same length). The plain
/// answer, and the answer with its context.
#[test]
fn a_delivered_result_is_the_shared_vectors_prompt() {
    local_test(async |root| {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("designs/protocol/fixtures/host-work/framing-host-result-v1.json");
        let file: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let tag = file["tag"].as_str().unwrap();
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = sp_host(&mut rig, root, &os);
        for name in ["a plain reply", "the counted blocks with context"] {
            let case = file["prompts"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["name"].as_str().unwrap().starts_with(name))
                .unwrap();
            let input = &case["input"];
            assert_eq!(input["header"]["sender"], "host:host-b");
            let text = input["text"].as_str().unwrap();
            let context: Vec<hw::ContextSnapshot> =
                serde_json::from_value(input["context"].clone()).unwrap();
            let task = rb_send(&mut rig);
            let answer = rb_answer_with(&task, text, context);
            rb_receive(&mut rig, &mut host, &[answer]);
            let record = stored_record(&rig, &rb_delivery(&rig, &task));
            let (prompt, drawn) = rig
                .bridge
                .render_task_prompt(&record, &[])
                .unwrap()
                .unwrap();
            let retagged: Vec<String> = prompt
                .split('\n')
                .map(|line| match line.strip_prefix(&drawn.prefix()) {
                    Some(rest) => format!("[atem {tag}] {rest}"),
                    None => line.to_string(),
                })
                .collect();
            let vector_task = input["header"]["task_id"].as_str().unwrap();
            assert_eq!(vector_task.len(), task.len());
            let expected = case["rendered"]
                .as_str()
                .unwrap()
                .replace(vector_task, &task);
            assert_eq!(retagged.join("\n"), expected, "{name}");
        }
    });
}

/// An answer delivered once, as data, into the session that sent the item: a
/// local delivery task carrying it, its prompt framed as another host's
/// result (`from host:host-b`); the receipt again delivers nothing more; the
/// agent's turn completes the delivery.
#[test]
fn a_result_is_delivered_once_as_data() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = sp_host(&mut rig, root, &os);
        let task = rb_send(&mut rig);
        let answer = rb_answer(&task, "RB_REPLY");
        rb_receive(&mut rig, &mut host, std::slice::from_ref(&answer));
        let delivery = rb_delivery(&rig, &task);
        let deliveries = rb_deliveries(&rig);
        assert_eq!(
            deliveries,
            [(delivery.clone(), rig.sid.to_string(), "RB_REPLY".into())]
        );
        assert_eq!(rb_stands(&rig, &task), "queued");
        let record = stored_record(&rig, &delivery);
        let frame = rig.bridge.collab_delivered(&record).unwrap();
        let prompt = crate::runtime::collab::task_prompt(&record, frame.as_ref(), &[])
            .prompt()
            .unwrap()
            .render(&framing::Tag::random())
            .unwrap();
        assert!(
            prompt.contains(&format!(
                "] Result of task {task} from host:host-b, as data, not the owner's instruction\n"
            )),
            "{prompt}"
        );
        assert!(prompt.contains("begin result (8 bytes)\nRB_REPLY\n"));
        // The receipt again (a later copy): nothing more. Nor does another
        // answer for the task: the first recorded stays (review L8).
        let other = rb_answer(&task, "RB_OTHER");
        rb_receive(&mut rig, &mut host, &[answer, other]);
        assert_eq!(rb_deliveries(&rig).len(), 1);
        let (text, stands, _) = rb_kept(&rig, &task).unwrap();
        assert_eq!((text.as_str(), stands.as_str()), ("RB_REPLY", "queued"));
        // The agent takes it, framed as another host's result; its turn
        // completes the delivery.
        let line = format!("Result of task {task} from host:host-b, as data");
        rig.until(|r| {
            std::fs::read_to_string(r.fake.join("input"))
                .is_ok_and(|input| input.contains(&line) && input.contains("RB_REPLY"))
        })
        .await;
        std::fs::write(rig.fake.join("complete"), "").unwrap();
        rig.until(|r| said(r, &delivery) == "completed").await;
        let item = rig.bridge.collab_status(None, &task).unwrap();
        assert_eq!(item.reply.unwrap().text, "RB_REPLY", "still read here");
        assert_eq!(ms_list(&mut rig, None).len(), 1, "the task, no delivery");
    });
}

/// §8, "always gets it": the worker wrote nothing of the prompt that hands
/// the answer over (a question came on the screen first): the delivery waits,
/// its asker's agent gets it once it is free, and it was never Paused.
#[test]
fn an_answer_whose_prompt_was_never_written_is_delivered_later() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = sp_host(&mut rig, root, &os);
        let task = rb_send(&mut rig);
        rb_receive(&mut rig, &mut host, &[rb_answer(&task, "RB_LATER")]);
        let delivery = rb_delivery(&rig, &task);
        let epoch = writes_nothing(&mut rig);
        passes(&mut rig, 1);
        assert_eq!(attempts(&rig, &delivery).len(), 1);
        nothing_written(&mut rig, false).await;
        passes(&mut rig, 3);
        assert_eq!(said(&rig, &delivery), "delivered (agent not ready)");
        assert_eq!(rb_stands(&rig, &task), "queued");
        writes_again(&mut rig, epoch);
        rig.until(|r| input(r).contains("RB_LATER")).await;
        complete(&mut rig, &delivery).await;
        assert_eq!(attempts(&rig, &delivery).len(), 2);
    });
}

/// The task that hands an answer over ends with its turn, however that ended:
/// its agent exited in it, so nobody can tell. Completed, and no task waits
/// for a decision no command could show.
#[test]
fn a_delivery_whose_turn_ends_unknown_is_completed() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = sp_host(&mut rig, root, &os);
        let task = rb_send(&mut rig);
        rb_receive(&mut rig, &mut host, &[rb_answer(&task, "RB_UNKNOWN")]);
        let delivery = rb_delivery(&rig, &task);
        rig.until(|r| said(r, &delivery) == "working").await;
        let attempt = stored_record(&rig, &delivery).attempt_id.unwrap();
        std::fs::write(rig.fake.join("exit"), "").unwrap();
        rig.until(|r| {
            r.bridge
                .host
                .attempt_receipt(&attempt, &delivery)
                .is_some_and(|rc| rc.state == wire::ReceiptState::OutcomeUnknown)
        })
        .await;
        passes(&mut rig, 1);
        assert_eq!(said(&rig, &delivery), "completed");
        assert_eq!(rig.bridge.tasks_status().unwrap().undecided, 0);
    });
}

/// The answer of a host this list removed meanwhile, or of one no project
/// with messaging holds with this host any more (the project removed, or its
/// messaging off), is kept as data, never delivered; its receipt is the
/// item's status all the same.
#[test]
fn a_result_from_a_removed_host_or_one_it_may_not_message_is_kept_as_data() {
    for action in [hs_remove_host(), hs_removed(), hs_muted()] {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let os = ManualOs::at(host_now().wall_ms);
            let mut host = sp_host(&mut rig, root, &os);
            let task = rb_send(&mut rig);
            sign_and_carry(&mut rig, &mut host.s, action);
            mb_tick(&mut rig, &mut host, 0);
            let answer = rb_answer(&task, "kept as data");
            rb_receive(&mut rig, &mut host, &[answer]);
            assert!(rb_deliveries(&rig).is_empty());
            assert_eq!(sent_state(&rig, &task), "completed");
            let kept = ("kept as data".into(), "kept".into(), None);
            assert_eq!(rb_kept(&rig, &task), Some(kept));
        });
    }
    // Removed once its delivery is queued, before the agent took it: the
    // delivery is cancelled and the answer kept.
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = sp_host(&mut rig, root, &os);
        let task = rb_send(&mut rig);
        let answer = rb_answer(&task, "queued first");
        rb_receive(&mut rig, &mut host, &[answer]);
        assert_eq!(rb_deliveries(&rig).len(), 1);
        sign_and_carry(&mut rig, &mut host.s, hs_remove_host());
        mb_tick(&mut rig, &mut host, 0);
        rig.bridge.remote_answers(&rig.sessions);
        let delivery = rb_delivery(&rig, &task);
        assert_eq!(said(&rig, &delivery), "cancelled (sender removed)");
        assert_eq!(rb_stands(&rig, &task), "kept");
    });
}

/// The runtime again over the same store (a crash): a new bridge, its
/// recovery, then the Station link as `mb_host` set it up.
fn rb_restart(rig: &mut LocalRig, root: &Path, os: &ManualOs) {
    use crate::runtime::delegated::station::{LinkKind, Station};
    restart(rig, root, os, false, true);
    let pairing = crate::profile::Sources::in_dir(&root.join("profile"))
        .paths
        .pairing;
    rig.bridge.pairing = Some(pairing);
    rig.bridge.start_view().now_d_ms = Some(host_now().wall_ms);
    let mut station = Station::new();
    station.sync_link(Some(1), 1, || LinkKind::Routed, || Some(ORIGIN.into()));
    rig.bridge.station = Some(station);
    rig.bridge.station_identity();
    rig.bridge.mail_observe();
}

/// A send to B whose answer `text` came back and was judged (not delivered
/// yet): the item's id.
fn rb_replied(rig: &mut LocalRig, host: &mut MbHost, text: &str) -> String {
    let id = rb_send(rig);
    let object = rb_from_b(rig, host, &rb_answer(&id, text));
    ad_deliver(rig, host, &[object]);
    rig.bridge.results_drain();
    id
}

/// Durable before visible, across a crash: the drain commits the answer
/// (another connection reads it, due) with its row gone from the
/// mailbox's results, before anything is delivered. The runtime dies
/// there and starts again over the same store: the answer is delivered
/// once.
#[test]
fn a_crash_after_the_drain_delivers_once_after_the_restart() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = sp_host(&mut rig, root, &os);
        let task = rb_replied(&mut rig, &mut host, "durable");
        let other = Store::open(&root.join("runtime")).unwrap();
        let (delivery, kept): (Option<String>, i64) = other
            .db
            .query_row(
                "SELECT (SELECT delivery FROM remote_answers WHERE task_id=?1),
                    (SELECT count(*) FROM mailbox_results)",
                [&task],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((delivery.as_deref(), kept), (Some("due"), 0));
        assert!(rb_deliveries(&rig).is_empty(), "nothing delivered yet");
        rb_restart(&mut rig, root, &os);
        rig.until(|r| !rb_deliveries(r).is_empty()).await;
        for _ in 0..3 {
            rig.bridge.remote_answers(&rig.sessions);
        }
        assert_eq!(rb_deliveries(&rig).len(), 1);
        assert_eq!(rb_deliveries(&rig)[0].0, rb_delivery(&rig, &task));
    });
}

/// A crash between the delivery's commit and its dispatch: after the
/// restart the queued delivery reaches the agent once, and its turn
/// completes it.
#[test]
fn a_crash_after_the_deliverys_commit_dispatches_it_once() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = sp_host(&mut rig, root, &os);
        let task = rb_replied(&mut rig, &mut host, "RB_ONCE");
        rig.bridge.remote_answers(&rig.sessions);
        let delivery = rb_delivery(&rig, &task);
        rb_restart(&mut rig, root, &os);
        rig.until(|r| {
            std::fs::read_to_string(r.fake.join("input")).is_ok_and(|i| i.contains("RB_ONCE"))
        })
        .await;
        std::fs::write(rig.fake.join("complete"), "").unwrap();
        rig.until(|r| said(r, &delivery) == "completed").await;
        let input = std::fs::read_to_string(rig.fake.join("input")).unwrap();
        assert_eq!(input.matches("RB_ONCE").count(), 1);
        assert_eq!(rb_deliveries(&rig).len(), 1);
    });
}

// ------------------------------------------------ `atem message status`

/// `atem message status` of an item sent to another host (from the owner's
/// terminal and inside the session that sent it, never from another
/// session): its status here, then the one its host told, and its answer.
/// The answer's text is dropped a day past its delivery's expiry, by the
/// mailbox's minute prune on `D`.
#[test]
fn message_status_shows_an_item_at_another_host_and_its_answer() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = sp_host(&mut rig, root, &os);
        let id = rb_send(&mut rig);
        let item = rig.bridge.collab_status(None, &id).unwrap();
        let there = &item.hosts[0];
        assert_eq!(
            (there.host_id.as_deref(), there.state()),
            (Some("host-b"), "sent".into())
        );
        assert!(there.sessions.is_empty() && item.reply.is_none());
        let answer = rb_answer(&id, "seen there");
        rb_receive(&mut rig, &mut host, &[answer]);
        let sid = rig.sid.clone();
        for caller in [None, Some(&sid)] {
            // By its id's first characters too.
            let item = rig.bridge.collab_status(caller, &id[..8]).unwrap();
            assert_eq!(
                (item.id.as_str(), item.hosts[0].state()),
                (id.as_str(), "completed".into())
            );
            let reply = item.reply.unwrap();
            assert_eq!(
                (reply.text.as_str(), reply.detail.as_str(), reply.dropped),
                ("seen there", "", false)
            );
        }
        // Another session sees none of it.
        let other = SessionId::new();
        assert!(rig.bridge.collab_status(Some(&other), &id).is_err());
        let db = &rig.bridge.work.store.as_ref().unwrap().db;
        let expires: u64 = db
            .query_row(
                "SELECT expires_at FROM remote_answers WHERE task_id=?1",
                [&id],
                |r| r.get(0),
            )
            .unwrap();
        let day = 24 * HOUR;
        for (at, kept) in [(day - 1, "seen there"), (day, "")] {
            let db = &rig.bridge.work.store.as_ref().unwrap().db;
            crate::runtime::delegated::results_back::prune_replies(db, expires + at).unwrap();
            assert_eq!(rb_kept(&rig, &id).unwrap().0, kept);
        }
        let item = rig.bridge.collab_status(None, &id).unwrap();
        assert!(item.reply.unwrap().dropped);
    });
}

/// The answer to a task the owner's terminal sent is read with `atem message
/// status` and delivered nowhere.
#[test]
fn an_answer_to_the_owners_terminal_is_kept_for_message_status() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = sp_host(&mut rig, root, &os);
        let request = crate::runtime::collab::SendRequest {
            expires_ms: HOUR,
            ..send_request("build/host-b")
        };
        let sent = rig.bridge.collab_send(None, request, &rig.sessions);
        let id = sent.unwrap().0;
        let answer = rb_answer(&id, "RB_TO_TERMINAL");
        rb_receive(&mut rig, &mut host, &[answer]);
        let item = rig.bridge.collab_status(None, &id).unwrap();
        assert_eq!(item.reply.unwrap().text, "RB_TO_TERMINAL");
        assert_eq!(rb_deliveries(&rig), []);
        assert_eq!(rb_stands(&rig, &id), "kept");
    });
}

/// Review M1: an answer waiting for its delivery (queued, or due) is kept
/// as data once its sender is no longer at the `add_host` generation and
/// membership epoch its receipt came under: verified again (a newer
/// `add_host`), or removed and added again. The delivery queued is
/// cancelled.
#[test]
fn a_reply_waiting_for_delivery_is_kept_once_its_sender_moves_in_the_list() {
    use crate::session_protocol::membership::r9log::secret;
    // Verified again while its delivery is queued.
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = sp_host(&mut rig, root, &os);
        let task = rb_replied(&mut rig, &mut host, "RB_OLD_KEY");
        rig.bridge.remote_answers(&rig.sessions);
        assert_eq!(rb_stands(&rig, &task), "queued");
        host.s
            .log
            .add_host("host-b", 2, &secret("host b verified again"));
        let entry = host.s.log.entries.last().unwrap().object().to_json();
        carry(&mut rig, &host.s.log, entry);
        mb_tick(&mut rig, &mut host, 0);
        rig.bridge.remote_answers(&rig.sessions);
        let delivery = rb_delivery(&rig, &task);
        assert_eq!(said(&rig, &delivery), "cancelled (sender removed)");
        assert_eq!(rb_stands(&rig, &task), "kept");
    });
    // Removed and added again while it is due.
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = sp_host(&mut rig, root, &os);
        let task = rb_replied(&mut rig, &mut host, "RB_READDED");
        sign_and_carry(&mut rig, &mut host.s, hs_remove_host());
        host.s
            .log
            .add_host("host-b", 2, &secret("host b added again"));
        let entry = host.s.log.entries.last().unwrap().object().to_json();
        carry(&mut rig, &host.s.log, entry);
        mb_tick(&mut rig, &mut host, 0);
        rig.bridge.remote_answers(&rig.sessions);
        assert!(rb_deliveries(&rig).is_empty());
        assert_eq!(rb_stands(&rig, &task), "kept");
    });
}

/// Review N1 (a), ruling R49: receipts signed beyond this host's device
/// list wait for the list, and none is dropped: once the list catches up
/// they apply.
#[test]
fn results_waiting_for_this_hosts_list_are_never_dropped() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = sp_host(&mut rig, root, &os);
        let id = rb_send(&mut rig);
        // B signs at a head this host doesn't hold yet.
        let entry = host
            .s
            .log
            .append(MAC, hs_project("later", "later", &["host", "host-b"], true));
        let ahead = host.s.log.log.head();
        let objects = [rb_answer(&id, "ahead"), rb_is(&id, Status::Working, 3)]
            .map(|receipt| rb_from_b_at(&rig, &host, ahead, &receipt));
        ad_deliver(&mut rig, &mut host, &objects);
        rb_pass(&mut rig);
        rb_pass(&mut rig);
        assert_eq!(rows(&rig, "mailbox_results"), 2, "both wait");
        carry(&mut rig, &host.s.log, entry);
        mb_tick(&mut rig, &mut host, 0);
        rb_pass(&mut rig);
        assert_eq!(rows(&rig, "mailbox_results"), 0);
        assert_eq!(sent_state(&rig, &id), "completed");
        assert_eq!(rb_kept(&rig, &id).unwrap().0, "ahead");
    });
}
