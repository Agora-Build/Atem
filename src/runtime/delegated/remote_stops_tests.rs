// The cancel of an item on another host (design II.4.4, II.7; host-work-v1
// §11.5, "On the sending host"): the item's id goes in a sealed `cancel`
// envelope of its own, put every 10 minutes until a receipt shows the item
// finished, or it expires. Nothing here seals a `complete`: nobody completes
// a task from the sender's side (designs/messages-and-tasks.md §8). Shares
// the results tests' rig (`sp_host`, `rb_*`); every name here starts with
// `rs_`.

/// This host's send to B, B's `receipt` of it applied: the item's id.
fn rs_task(rig: &mut LocalRig, host: &mut MbHost, receipt: impl Fn(&str) -> Receipt) -> String {
    let task = rb_send(rig);
    let receipt = receipt(&task);
    rb_receive(rig, host, &[receipt]);
    task
}

/// The engine rows of the cancels of `task`: their object id, state, policy
/// and bytes.
fn rs_cancels(rig: &LocalRig, task: &str) -> Vec<(String, String, String, Vec<u8>)> {
    let db = &rig.bridge.work.store.as_ref().unwrap().db;
    db.prepare(
        "SELECT o.object_id, o.state, o.policy, o.bytes FROM item_envelopes e
        JOIN mail_outbox o ON o.n=e.outbox_n WHERE e.task_id=?1 AND e.cancel ORDER BY o.n",
    )
    .unwrap()
    .query_map([task], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
    .unwrap()
    .collect::<rusqlite::Result<_>>()
    .unwrap()
}

/// A cancel of an item at B is sealed to B as its own envelope, committed
/// (another connection reads it) before any put; a second one while it stands
/// sends nothing more. It is put again every 10 minutes, the same bytes,
/// whatever receipts come, until one shows the item finished. The item's
/// status here is always its newest receipt's.
#[test]
fn a_cancel_is_put_until_a_receipt_shows_its_item_finished() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = sp_host(&mut rig, root, &os);
        let t = host_now().wall_ms;
        sp_d(&rig, t);
        let task = rs_task(&mut rig, &mut host, |id| {
            rb_for(id, Reason::AgentWorking, 2)
        });
        let item = rig.bridge.collab_cancel(None, &task).unwrap();
        assert_eq!(
            item.hosts[0].state(),
            "delivered (agent working)",
            "B says when"
        );
        let other = Store::open(&root.join("runtime")).unwrap();
        let committed: i64 = other
            .db
            .query_row(
                "SELECT count(*) FROM item_envelopes WHERE cancel AND task_id=?1",
                [&task],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(committed, 1, "committed before any put");
        let (id, state, policy, bytes) = rs_cancels(&rig, &task).remove(0);
        assert_eq!((state.as_str(), policy.as_str()), ("queued", "repeat"));
        assert_eq!(
            sp_open(&rig, &bytes),
            atem_client::host_mail::EnvelopePlain::Cancel { id: task.clone() }
        );
        let object = atem_client::host_mail::parse_object(&bytes).unwrap();
        let (_, body) = atem_client::host_mail::MailBody::from_object(&object).unwrap();
        assert_eq!(body.id, id);
        assert_eq!((body.created_at, body.expires_at), (t, t + 24 * HOUR));
        rig.bridge.collab_cancel(None, &task).unwrap();
        assert_eq!(rs_cancels(&rig, &task).len(), 1);
        let puts = sp_out(&mut rig);
        assert_eq!(puts.len(), 1);
        assert_eq!(puts[0].object().to_json().to_string().into_bytes(), bytes);
        // Stored for a host that is offline: that is the cancel, not the item.
        sp_stored_for(&mut rig, &puts[0], false);
        assert_eq!(sent_state(&rig, &task), "delivered (agent working)");
        let working = rb_is(&task, Status::Working, 3);
        rb_receive(&mut rig, &mut host, &[working]);
        sp_d(&rig, t + 10 * 60_000);
        let again = sp_out(&mut rig);
        assert_eq!(again.len(), 1, "put again in 10 minutes");
        assert_eq!(again[0].object(), puts[0].object());
        sp_stored(&mut rig, &again[0]);
        let ended = rb_for(&task, Reason::BySender, 4);
        rb_receive(&mut rig, &mut host, &[ended]);
        assert_eq!(rs_cancels(&rig, &task)[0].1, "done");
        assert_eq!(sent_state(&rig, &task), "cancelled (by sender)");
        sp_d(&rig, t + 20 * 60_000);
        assert!(sp_out(&mut rig).is_empty(), "put no more");
    });
}

/// designs/messages-and-tasks.md §9, §14: the session that sent an item, or
/// the owner outside any session, cancels it, at any moment before it is
/// finished: one that runs, and one Paused whose expiry is past, too.
/// Nothing is sealed for a refused cancel.
#[test]
fn who_may_cancel_an_item_at_another_host_and_when() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = sp_host(&mut rig, root, &os);
        let t = host_now().wall_ms;
        sp_d(&rig, t);
        let task = rs_task(&mut rig, &mut host, |id| rb_is(id, Status::Working, 3));
        let stranger = SessionId::parse("ses-zzzzzzzzzzzz").unwrap();
        assert_eq!(
            rig.bridge
                .collab_cancel(Some(&stranger), &task)
                .unwrap_err()
                .to_string(),
            format!(
                "item {task} wasn't sent by this session; only the session that sent it (or the owner, outside any session) cancels it"
            )
        );
        assert!(rs_cancels(&rig, &task).is_empty());
        let sid = rig.sid.clone();
        assert!(rig.bridge.collab_cancel(Some(&sid), &task).is_ok());
        assert_eq!(rs_cancels(&rig, &task).len(), 1);
        let paused = rs_task(&mut rig, &mut host, |id| rb_for(id, Reason::Interrupted, 4));
        let unread = rs_task(&mut rig, &mut host, |id| rb_for(id, Reason::NotAccepted, 1));
        assert_eq!(
            rig.bridge
                .collab_cancel(None, &unread)
                .unwrap_err()
                .to_string(),
            format!("item {unread} is cancelled (not accepted)")
        );
        assert!(rs_cancels(&rig, &unread).is_empty());
        sp_d(&rig, t + 2 * HOUR);
        mb_tick(&mut rig, &mut host, 0);
        assert_eq!(sent_state(&rig, &paused), "paused (interrupted)");
        assert!(rig.bridge.collab_cancel(None, &paused).is_ok());
        let puts = sp_out(&mut rig);
        let cancel = &rs_cancels(&rig, &paused)[0].0;
        assert!(puts.iter().any(|p| p.mail().unwrap().1.id == *cancel));
    });
}

/// An item whose context is still being published is Cancelled here at once,
/// here by the owner's terminal, a session's: nothing of it is on another host.
#[test]
fn an_item_still_publishing_its_context_is_cancelled_here() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let _host = sp_host(&mut rig, root, &os);
        let id = sp_context_send(&mut rig, root);
        let item = rig.bridge.collab_cancel(None, &id).unwrap();
        assert_eq!(item.hosts[0].state(), "cancelled (by owner)");
        assert!(!sp_publishing(&rig, &id));
        idle(&mut rig, 300).await;
        assert_eq!(rows(&rig, "mail_outbox"), 0);
    });
}

/// A cancel that can't be sealed now (B at another trust generation than the
/// item went to) is refused with why, nothing kept.
#[test]
fn a_cancel_that_cant_be_sealed_is_refused_with_why() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = sp_host(&mut rig, root, &os);
        sp_d(&rig, host_now().wall_ms);
        let task = rs_task(&mut rig, &mut host, |id| rb_is(id, Status::Delivered, 1));
        let key = crate::session_protocol::membership::r9log::secret("host b verified again");
        host.s.log.add_host("host-b", 2, &key);
        let entry = host.s.log.entries.last().unwrap().object().to_json();
        carry(&mut rig, &host.s.log, entry);
        mb_tick(&mut rig, &mut host, 0);
        assert_eq!(
            rig.bridge
                .collab_cancel(None, &task)
                .unwrap_err()
                .to_string(),
            "host host-b is no longer a current host at trust generation 1"
        );
        assert!(rs_cancels(&rig, &task).is_empty());
    });
}
