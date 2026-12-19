// The native mailbox in the bridge (designs/offline-tasks.md §3.2; the
// rules of host-work-v1 §11.5's mailbox calls, as host senders' mailbox
// keeps them): the rig's host with `host.native_mail` on (alone, as a
// `[delegated]` host runs it, or beside `host.senders`), its encryption key
// set by a manager's entry, its Station link up by hand, the Station's
// messages read by the link's reader and routed to their client, and the
// phone's (`dev-phone`, a native holding `control`) objects sealed with the
// shared core. Included beside host senders' mailbox tests, whose rig
// (`mb_host_with`) and helpers it shares; every name here starts with
// `nm_`.

const NM_MAILBOX: &str = "4c1b8a2e-7d3f-4e6a-9b5c-1d2e3f4a5b6c";
const NM_MAILBOX_2: &str = "6a1e9c3d-2b4f-4a8e-9d7c-5b3a1f2e4d6c";

/// The rig as a `[delegated]` host: native mail alone.
fn nm_host(rig: &mut LocalRig, root: &Path, os: &ManualOs) -> MbHost {
    mb_host_with(rig, root, os, "host.delegated", (false, true))
}

/// The rig with both mailboxes on one link.
fn nm_both(rig: &mut LocalRig, root: &Path, os: &ManualOs) -> MbHost {
    mb_host_with(rig, root, os, "host.delegated,host.senders", (true, true))
}

/// `heads` announcing host senders' mailbox (`mailbox`) and the native
/// mailbox (`native`), each `(mailbox_id, head)`.
fn nm_heads(rig: &mut LocalRig, mailbox: Option<(&str, u64)>, native: Option<(&str, u64)>) {
    let membership = rig.bridge.membership.as_ref().unwrap().head();
    let head_of = |(id, head): (&str, u64)| atem_client::control::MailboxHead {
        mailbox_id: id.into(),
        head,
    };
    let text = atem_client::control::HeadsWithMailbox {
        heads: atem_client::control::Heads {
            feeds: Vec::new(),
            membership,
        },
        mailbox: mailbox.map(head_of),
        native_mailbox: native.map(head_of),
    }
    .to_json()
    .unwrap()
    .to_string();
    mb_receive(rig, &text);
}

/// The phone's cancel to this host, signed at the list's head.
fn nm_cancel(rig: &LocalRig, host: &MbHost) -> Value {
    nm_object(
        rig,
        host,
        &atem_client::host_mail::NativePlain::Cancel {
            task_id: uuid::Uuid::new_v4().to_string(),
        },
    )
}

/// The phone's object `plain` to this host, signed at the list's head.
fn nm_object(rig: &LocalRig, host: &MbHost, plain: &atem_client::host_mail::NativePlain) -> Value {
    use crate::session_protocol::membership::r9log::auth;
    let list = rig.bridge.membership.as_ref().unwrap().membership();
    let now = host_now().wall_ms;
    let fields = atem_client::host_mail::NativeFields {
        account_id: "acct".into(),
        genesis_hash: list.genesis_hash(),
        device_id: "dev-phone".into(),
        recipient: atem_client::host_mail::HostRef {
            host_id: "host".into(),
            host_trust_gen: 1,
        },
        enc_kid: atem_client::keys::enc_kid(&host.enc_pub).unwrap(),
        id: uuid::Uuid::new_v4().to_string(),
        created_at: now - 1_000,
        expires_at: now + HOUR,
        signed_at_head: list.head(),
    };
    atem_client::host_mail::seal_native_envelope(
        &host.s.log.keys,
        &auth("dev-phone"),
        &fields,
        plain,
        &host.enc_pub,
    )
    .unwrap()
    .to_json()
}

/// The native mailbox's store for the host's identity now.
fn nm_store(rig: &LocalRig) -> crate::runtime::delegated::mailbox::Observed {
    let (store, identity) = rig
        .bridge
        .mail_store_of(crate::runtime::delegated::mailbox::MailboxKind::Native)
        .expect("the native mailbox's store");
    crate::runtime::delegated::mailbox_store::read_in(
        store,
        crate::runtime::delegated::mailbox::MailboxKind::Native,
        &identity,
    )
    .unwrap()
}

/// The calls the bridge hands the link now, split by mailbox: the syncs
/// and dones naming `mailbox_id`.
fn nm_out_of(
    out: &(
        Vec<atem_client::host_mail::mailbox::MailboxSync>,
        Vec<atem_client::host_mail::mailbox::MailboxDone>,
    ),
    mailbox_id: &str,
) -> (
    Vec<atem_client::host_mail::mailbox::MailboxSync>,
    Vec<atem_client::host_mail::mailbox::MailboxDone>,
) {
    (
        out.0
            .iter()
            .filter(|s| s.mailbox_id == mailbox_id)
            .cloned()
            .collect(),
        out.1
            .iter()
            .filter(|d| d.mailbox_id == mailbox_id)
            .cloned()
            .collect(),
    )
}

fn nm_done_answer(done: &atem_client::host_mail::mailbox::MailboxDone) -> String {
    atem_client::host_mail::mailbox::MailboxDoneResult {
        request_id: done.request_id.clone(),
        mailbox_id: done.mailbox_id.clone(),
        position: done.position,
    }
    .to_json()
    .unwrap()
    .to_string()
}

fn nm_positions(dones: &[atem_client::host_mail::mailbox::MailboxDone]) -> Vec<u64> {
    dones.iter().map(|d| d.position).collect()
}

/// The native mailbox's part of natives' gate now.
fn nm_part(rig: &LocalRig) -> delegated_mail_pass::NativePart {
    rig.bridge
        .native_mail_gate()
        .expect("native mail runs")
        .part
}

/// Whether the native part is closed (announced and not open).
fn nm_closed(rig: &LocalRig) -> bool {
    matches!(nm_part(rig), delegated_mail_pass::NativePart::Closed(_))
}

/// The native gate's inputs: its part open, these natives undecided.
fn nm_open_with(devices: &[&str]) -> Option<delegated_mail_pass::NativeMailGate> {
    Some(delegated_mail_pass::NativeMailGate {
        part: delegated_mail_pass::NativePart::Open,
        undecided: devices.iter().map(|d| d.to_string()).collect(),
    })
}

/// designs/offline-tasks.md §3.2 on a `[delegated]` host (native mail
/// alone): `heads.native_mailbox` asks a sync of that mailbox; the page's
/// verdicts, rows, owed dones and cursor commit before any done goes (at
/// the crash point the store owes the done and none is live); the phone's
/// opened cancel is an inbox row holding its own starts; the done goes
/// after, its answer clears it. Only the native mailbox's tables are made.
#[test]
fn a_native_mailbox_page_commits_before_its_done_goes() {
    use crate::runtime::delegated::mailbox_store;
    use crate::runtime::delegated::native_mail_store;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = nm_host(&mut rig, root, &os);
        nm_heads(&mut rig, None, Some((NM_MAILBOX, 1)));
        let (syncs, dones) = mb_out(&mut rig);
        assert_eq!((syncs.len(), dones.len()), (1, 0));
        assert_eq!(
            (syncs[0].mailbox_id.as_str(), syncs[0].after),
            (NM_MAILBOX, 0)
        );
        let cancel = nm_cancel(&rig, &host);
        mb_receive(&mut rig, &mb_page(&syncs[0], 1, &[cancel]));
        assert_eq!(rig.bridge.work.native_mail.crash_probe, [(vec![1], vec![])]);
        assert!(rig.bridge.work.mail.crash_probe.is_empty());
        let observed = nm_store(&rig);
        assert_eq!(
            (observed.cursor, observed.inbox),
            (Some((NM_MAILBOX.into(), 1)), 1)
        );
        assert_eq!(rig.bridge.native_mail_gate(), nm_open_with(&["dev-phone"]));
        let (syncs, dones) = mb_out(&mut rig);
        assert!(syncs.is_empty());
        assert_eq!(
            (dones[0].mailbox_id.as_str(), nm_positions(&dones)),
            (NM_MAILBOX, vec![1])
        );
        mb_receive(&mut rig, &nm_done_answer(&dones[0]));
        assert!(nm_store(&rig).owed.is_empty());
        mb_tick(&mut rig, &mut host, 40_000);
        assert_eq!(mb_out(&mut rig), (vec![], vec![]), "nothing again");
        let store = rig.bridge.work.store.as_ref().unwrap();
        assert!(native_mail_store::made_in(store));
        assert!(!mailbox_store::made_in(store), "no host senders' table");
        assert_eq!(
            rig.bridge.mail_status().as_deref(),
            Some(
                "the native mailbox read to its head; 1 mailbox object(s) wait for \
                admission, holding the tasks of member:dev-phone only"
            )
        );
    });
}

/// The feature off (`-host.native_mail`, a host before it): no native
/// table, no native call and no status part; a `heads` naming the native
/// mailbox is refused by the link's reader (the Station sends it only on a
/// link that announced `host.native_mail`), never acted on.
#[test]
fn without_native_mail_the_native_mailbox_is_never_read() {
    use crate::runtime::delegated::native_mail_store;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = mb_host_with(
            &mut rig,
            root,
            &os,
            "host.delegated,-host.native_mail",
            (false, false),
        );
        let membership = rig.bridge.membership.as_ref().unwrap().head();
        let text = atem_client::control::HeadsWithMailbox {
            heads: atem_client::control::Heads {
                feeds: Vec::new(),
                membership,
            },
            mailbox: None,
            native_mailbox: Some(atem_client::control::MailboxHead {
                mailbox_id: NM_MAILBOX.into(),
                head: 1,
            }),
        }
        .to_json()
        .unwrap()
        .to_string();
        let inbound = rig
            .bridge
            .station
            .as_mut()
            .unwrap()
            .receive(&text, Some(membership), None);
        assert_eq!(
            inbound,
            crate::runtime::delegated::station::Inbound::Nothing
        );
        rig.bridge.mail_observe();
        rig.bridge.mail_step();
        mb_tick(&mut rig, &mut host, 2_000);
        assert!(rig.bridge.mail_outgoing().is_empty());
        assert_eq!(rig.bridge.mail_status(), None);
        assert_eq!(rig.bridge.native_mail_gate(), None);
        assert!(
            rig.bridge
                .station
                .as_ref()
                .unwrap()
                .native
                .announced()
                .is_none()
        );
        assert!(!native_mail_store::made_in(
            rig.bridge.work.store.as_ref().unwrap()
        ));
    });
}

/// Rule 7 for the native mailbox: a reset is marked durably before
/// anything is asked for it, another `mailbox_id` or a head below the
/// cursor under the same one; then read from 0, no done to the old one.
#[test]
fn a_native_mailbox_reset_is_marked_before_anything_is_asked() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = nm_host(&mut rig, root, &os);
        nm_heads(&mut rig, None, Some((NM_MAILBOX, 2)));
        let (syncs, _) = mb_out(&mut rig);
        mb_receive(&mut rig, &mb_page(&syncs[0], 2, &[json!("junk")]));
        let (syncs, _) = mb_out(&mut rig);
        mb_receive(&mut rig, &mb_page(&syncs[0], 2, &[json!("junk 2")]));
        let observed = nm_store(&rig);
        assert_eq!(
            (observed.cursor, observed.owed),
            (Some((NM_MAILBOX.into(), 2)), vec![1, 2])
        );
        // The same id, its head below the cursor: a reset.
        nm_heads(&mut rig, None, Some((NM_MAILBOX, 1)));
        let observed = nm_store(&rig);
        assert_eq!(observed.cursor, Some((NM_MAILBOX.into(), 0)));
        assert!(observed.owed.is_empty(), "the old mailbox's dones dropped");
        let (syncs, dones) = mb_out(&mut rig);
        assert_eq!(
            (syncs[0].mailbox_id.as_str(), syncs[0].after),
            (NM_MAILBOX, 0)
        );
        assert!(dones.is_empty());
        mb_receive(&mut rig, &mb_page(&syncs[0], 1, &[json!("junk 3")]));
        // Another id: a reset too; while its mark can't be written nothing
        // is asked of the new mailbox, nor anything more of the old one.
        let db = |rig: &LocalRig, sql: &str| {
            rig.bridge
                .work
                .store
                .as_ref()
                .unwrap()
                .db
                .execute_batch(sql)
                .unwrap()
        };
        db(
            &rig,
            "CREATE TRIGGER nm_block BEFORE UPDATE ON native_mailbox_cursor BEGIN SELECT RAISE(ABORT, 'blocked'); END;",
        );
        nm_heads(&mut rig, None, Some((NM_MAILBOX_2, 3)));
        mb_tick(&mut rig, &mut host, 2_000);
        assert_eq!(mb_out(&mut rig), (vec![], vec![]));
        assert_eq!(nm_store(&rig).cursor, Some((NM_MAILBOX.into(), 1)));
        db(&rig, "DROP TRIGGER nm_block");
        mb_tick(&mut rig, &mut host, 2_000);
        assert_eq!(nm_store(&rig).cursor, Some((NM_MAILBOX_2.into(), 0)));
        let (syncs, _) = mb_out(&mut rig);
        assert_eq!(
            (syncs[0].mailbox_id.as_str(), syncs[0].after),
            (NM_MAILBOX_2, 0)
        );
        assert!(nm_closed(&rig), "read to the head first");
    });
}

/// Rule 8 for the native mailbox: a done whose answer is lost goes again
/// 35 s later with a fresh id; a page unanswered for 35 s is retired, asked
/// again, and its late answer is drained (nothing applies); the re-ask's
/// page applies.
#[test]
fn lost_and_late_native_mailbox_answers() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = nm_host(&mut rig, root, &os);
        nm_heads(&mut rig, None, Some((NM_MAILBOX, 2)));
        let (syncs, _) = mb_out(&mut rig);
        mb_receive(&mut rig, &mb_page(&syncs[0], 2, &[json!("junk")]));
        let (late, dones) = mb_out(&mut rig);
        assert_eq!(nm_positions(&dones), [1]);
        // The done's answer is lost; the page for position 2 too.
        mb_tick(&mut rig, &mut host, 36_000);
        let (syncs, again) = mb_out(&mut rig);
        assert_eq!(nm_positions(&again), [1]);
        assert_ne!(again[0].request_id, dones[0].request_id);
        assert_eq!(syncs.len(), 1, "asked again");
        assert_ne!(syncs[0].request_id, late[0].request_id);
        // The late page: drained.
        mb_receive(&mut rig, &mb_page(&late[0], 2, &[json!("late")]));
        assert_eq!(nm_store(&rig).cursor, Some((NM_MAILBOX.into(), 1)));
        // The first done's late answer: nothing (its id retired).
        mb_receive(&mut rig, &nm_done_answer(&dones[0]));
        assert_eq!(nm_store(&rig).owed, [1]);
        mb_receive(&mut rig, &nm_done_answer(&again[0]));
        assert!(nm_store(&rig).owed.is_empty());
        mb_receive(&mut rig, &mb_page(&syncs[0], 2, &[json!("junk 2")]));
        assert_eq!(nm_store(&rig).cursor, Some((NM_MAILBOX.into(), 2)));
        assert_eq!(nm_part(&rig), delegated_mail_pass::NativePart::Open);
    });
}

/// §3.2 back-pressure: the native inbox's share full, the phone's next
/// cancel is left on the Station (no row, no claim, no done) and closes the
/// native mailbox's gate part; once admission takes a row, the cursor
/// rewinds and the re-read opens it.
#[test]
fn a_full_native_inbox_is_read_again_once_room_frees() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = nm_host(&mut rig, root, &os);
        rig.bridge.work.mail_limits.inbox_per_sender = 1;
        nm_heads(&mut rig, None, Some((NM_MAILBOX, 2)));
        let (syncs, _) = mb_out(&mut rig);
        let first = nm_cancel(&rig, &host);
        mb_receive(&mut rig, &mb_page(&syncs[0], 2, &[first]));
        let (syncs, _) = mb_out(&mut rig);
        let second = nm_cancel(&rig, &host);
        mb_receive(
            &mut rig,
            &mb_page(&syncs[0], 2, std::slice::from_ref(&second)),
        );
        let observed = nm_store(&rig);
        assert!(observed.skipped_inbox);
        assert_eq!(observed.owed, [1]);
        assert!(nm_closed(&rig));
        assert!(
            rig.bridge.mail_status().unwrap().contains("room"),
            "{:?}",
            rig.bridge.mail_status()
        );
        // Admission takes the first row.
        rig.bridge
            .work
            .store
            .as_ref()
            .unwrap()
            .db
            .execute("DELETE FROM native_mailbox_inbox", [])
            .unwrap();
        mb_tick(&mut rig, &mut host, 1_000);
        let (syncs, _) = mb_out(&mut rig);
        assert_eq!(syncs[0].after, 1, "read again from just before it");
        mb_receive(&mut rig, &mb_page(&syncs[0], 2, &[second]));
        let observed = nm_store(&rig);
        assert!(!observed.skipped_inbox);
        assert_eq!((observed.inbox, observed.owed), (1, vec![1, 2]));
        assert_eq!(rig.bridge.native_mail_gate(), nm_open_with(&["dev-phone"]));
    });
}

/// §11.4 "An identity change" for the native mailbox: its live calls are
/// retired with host senders', its late page drained, and nothing more is
/// synced or marked done on that socket.
#[test]
fn an_identity_change_retires_the_native_mailbox_calls() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = nm_host(&mut rig, root, &os);
        nm_heads(&mut rig, None, Some((NM_MAILBOX, 2)));
        let (syncs, _) = mb_out(&mut rig);
        mb_receive(&mut rig, &mb_page(&syncs[0], 2, &[json!("junk")]));
        let (syncs, _) = mb_out(&mut rig);
        let mut moved = crate::runtime::delegated::sync::HostIdentity {
            host: rig.bridge.work_host(),
            genesis: Some(head_genesis(&rig)),
            host_key: None,
        };
        moved.host.host_trust_gen += 1;
        rig.bridge.station.as_mut().unwrap().on_identity(moved);
        mb_receive(&mut rig, &mb_page(&syncs[0], 2, &[json!("junk 2")]));
        assert_eq!(
            nm_store(&rig).cursor,
            Some((NM_MAILBOX.into(), 1)),
            "drained"
        );
        mb_tick(&mut rig, &mut host, 40_000);
        nm_heads(&mut rig, None, Some((NM_MAILBOX, 2)));
        assert_eq!(mb_out(&mut rig), (vec![], vec![]), "that socket");
        // That socket's announcement is gone: whether a native mailbox is
        // announced isn't known on it, so the part is closed (the gate's
        // ruling, row 5's re-review), and the status says why.
        assert_eq!(
            nm_part(&rig),
            delegated_mail_pass::NativePart::Closed("this host's identity changed".into())
        );
        assert_eq!(
            rig.bridge.mail_status().as_deref(),
            Some("the native mailbox not checked (this host's identity changed)")
        );
        assert_eq!(
            rig.bridge.start_view().gates.native_mail(),
            crate::runtime::delegated::gate::NativeMail::Closed
        );
    });
}

/// Both mailboxes on one link (designs/offline-tasks.md §3.2): each its
/// own sync (its own mailbox and id), cursor and dones, its pages routed
/// to it, within the link's rule 8 budget, which the two share (Atem's
/// reading, for Astation's agreement): one `mailbox_sync` live at a time,
/// the mailbox that didn't send the last going first, so the two alternate
/// and neither starves. Neither blocks the other otherwise: a native page
/// the host never asked for, or a native reset, closes the native
/// mailbox's part only, while host senders' gate stays open and their
/// sync goes on. A refusal that answers no live call is taken by both.
#[test]
fn both_mailboxes_run_apart_on_one_link() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = nm_both(&mut rig, root, &os);
        nm_heads(&mut rig, Some((MB_MAILBOX, 2)), Some((NM_MAILBOX, 2)));
        let out = mb_out(&mut rig);
        let (host_syncs, _) = nm_out_of(&out, MB_MAILBOX);
        assert_eq!(host_syncs.len(), 1);
        assert!(
            nm_out_of(&out, NM_MAILBOX).0.is_empty(),
            "the native sync waits its turn"
        );
        assert!(mb_out(&mut rig).0.is_empty(), "one sync live on the link");
        // Host senders' page: the native mailbox's sync goes next, host
        // senders' own next one waiting.
        mb_receive(&mut rig, &mb_page(&host_syncs[0], 2, &[json!("junk")]));
        let out = mb_out(&mut rig);
        let (host_syncs, host_dones) = nm_out_of(&out, MB_MAILBOX);
        let (native_syncs, _) = nm_out_of(&out, NM_MAILBOX);
        assert_eq!((host_syncs.len(), native_syncs.len()), (0, 1));
        assert_eq!(nm_positions(&host_dones), [1]);
        let first_native = native_syncs[0].clone();
        // Each page to its own client and tables.
        let cancel = nm_cancel(&rig, &host);
        mb_receive(&mut rig, &mb_page(&first_native, 2, &[cancel]));
        assert_eq!(nm_store(&rig).cursor, Some((NM_MAILBOX.into(), 1)));
        assert_eq!(nm_store(&rig).inbox, 1);
        assert_eq!(mb_store(&rig).cursor, Some((MB_MAILBOX.into(), 1)));
        assert_eq!(mb_store(&rig).inbox, 0);
        // Host senders' turn now.
        let out = mb_out(&mut rig);
        let (host_syncs, _) = nm_out_of(&out, MB_MAILBOX);
        let (native_syncs, native_dones) = nm_out_of(&out, NM_MAILBOX);
        assert_eq!((host_syncs.len(), native_syncs.len()), (1, 0));
        assert_eq!(nm_positions(&native_dones), [1]);
        // A native page never asked for: the native part only.
        let mut stranger = first_native.clone();
        stranger.request_id = "b06daa5d-9f48-4512-8a98-c6d98b159d8e".into();
        mb_receive(&mut rig, &mb_page(&stranger, 2, &[]));
        assert!(nm_closed(&rig));
        mb_receive(&mut rig, &mb_page(&host_syncs[0], 2, &[json!("junk 2")]));
        assert!(mb_gate(&rig), "host senders' gate stays open");
        assert_eq!(mb_store(&rig).cursor, Some((MB_MAILBOX.into(), 2)));
        // A native reset: host senders' cursor and dones untouched.
        nm_heads(&mut rig, Some((MB_MAILBOX, 2)), Some((NM_MAILBOX_2, 0)));
        assert_eq!(nm_store(&rig).cursor, Some((NM_MAILBOX_2.into(), 0)));
        assert_eq!(mb_store(&rig).cursor, Some((MB_MAILBOX.into(), 2)));
        assert_eq!(mb_store(&rig).owed, [1, 2]);
        assert!(mb_gate(&rig));
        // A refusal answering no live sync: both take it.
        let refused = atem_client::host_mail::mailbox::MailboxCallRefused {
            call: atem_client::host_mail::mailbox::MailboxRefusedCall::Sync,
            code: atem_client::control::RefusalCode::Forbidden,
            mailbox_id: None,
        }
        .to_json()
        .unwrap()
        .to_string();
        mb_receive(&mut rig, &refused);
        assert!(!mb_gate(&rig));
        assert!(nm_closed(&rig));
        let status = rig.bridge.mail_status().unwrap();
        assert!(
            status.starts_with("host senders' mailbox not checked (Station refused mailbox access"),
            "{status}"
        );
        assert!(
            status.contains("; the native mailbox not checked (Station refused mailbox access"),
            "{status}"
        );
        // Past the backoff each asks again, one at a time: the native
        // mailbox first (host senders' went last), then host senders'.
        mb_tick(&mut rig, &mut host, 31_000);
        nm_heads(&mut rig, Some((MB_MAILBOX, 2)), Some((NM_MAILBOX_2, 0)));
        let out = mb_out(&mut rig);
        assert_eq!(nm_out_of(&out, MB_MAILBOX).0.len(), 0);
        let (native_syncs, _) = nm_out_of(&out, NM_MAILBOX_2);
        assert_eq!(native_syncs.len(), 1);
        mb_receive(&mut rig, &mb_page(&native_syncs[0], 0, &[]));
        let out = mb_out(&mut rig);
        assert_eq!(nm_out_of(&out, MB_MAILBOX).0.len(), 1);
        assert!(native_dones.iter().all(|d| d.mailbox_id == NM_MAILBOX));
    });
}

/// Rule 8's link budget shared (Atem's reading, for Astation's agreement):
/// a sync waiting for its turn isn't unanswered (its 35 s count from its
/// hand-off: host senders' live one times out, the native mailbox's
/// waiting one doesn't, and goes next); with both behind, their syncs
/// alternate, one live at a time; while both owe dones, each keeps at most
/// half of the link's 8 live.
#[test]
fn both_mailboxes_share_the_links_dones_and_its_sync() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = nm_both(&mut rig, root, &os);
        nm_heads(&mut rig, Some((MB_MAILBOX, 6)), Some((NM_MAILBOX, 6)));
        let (syncs, _) = mb_out(&mut rig);
        assert_eq!(syncs.len(), 1);
        assert_eq!(syncs[0].mailbox_id, MB_MAILBOX);
        mb_tick(&mut rig, &mut host, 36_000);
        let timeouts = |rig: &LocalRig, native: bool| {
            let station = rig.bridge.station.as_ref().unwrap();
            let client = if native {
                &station.native
            } else {
                &station.mailbox
            };
            client.dump()["timeouts"].as_u64().unwrap()
        };
        assert_eq!((timeouts(&rig, false), timeouts(&rig, true)), (1, 0));
        // Then each reads its six objects, a page at a time, alternating.
        let mut asked = Vec::new();
        for _ in 0..40 {
            let (syncs, _) = mb_out(&mut rig);
            assert!(syncs.len() <= 1, "one sync live on the link");
            let Some(sync) = syncs.first() else {
                break;
            };
            asked.push(sync.mailbox_id.clone());
            let junk = json!(format!("junk {}", sync.after));
            mb_receive(&mut rig, &mb_page(sync, 6, &[junk]));
        }
        assert_eq!(asked.len(), 12, "{asked:?}");
        assert_eq!(asked[0], NM_MAILBOX, "the native mailbox's turn first");
        assert!(
            asked.windows(2).all(|w| w[0] != w[1]),
            "alternating: {asked:?}"
        );
        assert_eq!(mb_store(&rig).owed.len(), 6);
        assert_eq!(nm_store(&rig).owed.len(), 6);
        mb_out(&mut rig);
        let station = rig.bridge.station.as_ref().unwrap();
        assert_eq!(station.mailbox.dump()["dones"].as_array().unwrap().len(), 4);
        assert_eq!(station.native.dump()["dones"].as_array().unwrap().len(), 4);
    });
}

/// Rule 8's dones split only while both mailboxes owe some (the final
/// re-review, R3): host senders owing alone keep all 8 of the link's live,
/// as on main (a `[host_senders]` host whose Station has no native
/// mailbox); once the native mailbox owes too, each keeps at most 4, never
/// more than 8 in all: the native mailbox's wait for room as host senders'
/// are answered, and host senders' don't refill past their half.
#[test]
fn a_mailbox_owing_dones_alone_keeps_all_eight() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = nm_both(&mut rig, root, &os);
        let live = |rig: &LocalRig, native: bool| {
            let station = rig.bridge.station.as_ref().unwrap();
            let client = if native {
                &station.native
            } else {
                &station.mailbox
            };
            client.dump()["dones"].as_array().unwrap().len()
        };
        // Read every page the link asks for (heads `host` and `native`).
        let read = |rig: &mut LocalRig, host: u64, native: u64| {
            nm_heads(rig, Some((MB_MAILBOX, host)), Some((NM_MAILBOX, native)));
            let mut dones = Vec::new();
            for _ in 0..40 {
                let (syncs, more) = mb_out(rig);
                dones.extend(more);
                let Some(sync) = syncs.first() else {
                    break;
                };
                let head = if sync.mailbox_id == MB_MAILBOX {
                    host
                } else {
                    native
                };
                let objects = if sync.after < head {
                    vec![json!(format!("junk {} {}", sync.mailbox_id, sync.after))]
                } else {
                    Vec::new()
                };
                mb_receive(rig, &mb_page(sync, head, &objects));
            }
            dones.extend(mb_out(rig).1);
            dones
        };
        // Host senders alone owe: all 8.
        let host_dones = read(&mut rig, 10, 0);
        assert_eq!(mb_store(&rig).owed_count, 10);
        assert_eq!((live(&rig, false), live(&rig, true)), (8, 0));
        assert_eq!(host_dones.len(), 8);
        // The native mailbox owes too: no room yet (8 live in all).
        mb_tick(&mut rig, &mut host, 2_000);
        let native_dones = read(&mut rig, 10, 3);
        assert_eq!(nm_store(&rig).owed_count, 3);
        assert!(native_dones.is_empty(), "the link's 8 are live");
        assert_eq!((live(&rig, false), live(&rig, true)), (8, 0));
        // Host senders' answered one by one: the native mailbox takes the
        // room (its half), host senders' stay at theirs.
        for done in &host_dones[..4] {
            mb_receive(&mut rig, &nm_done_answer(done));
        }
        let (_, dones) = mb_out(&mut rig);
        assert_eq!(
            nm_positions(&nm_out_of(&(Vec::new(), dones.clone()), NM_MAILBOX).1),
            [1, 2, 3]
        );
        assert!(nm_out_of(&(Vec::new(), dones), MB_MAILBOX).1.is_empty());
        assert_eq!((live(&rig, false), live(&rig, true)), (4, 3));
        for done in &host_dones[4..] {
            mb_receive(&mut rig, &nm_done_answer(done));
        }
        let (_, dones) = mb_out(&mut rig);
        assert_eq!(dones.len(), 2, "host senders' last two, within their half");
        assert_eq!((live(&rig, false), live(&rig, true)), (2, 3));
    });
}

/// designs/offline-tasks.md §2.4 with native mail alone: a native mailbox
/// page over 256 KiB (within the mailbox calls' 512 KiB) reaches the
/// native mailbox's client through the link's reader and commits; its
/// object (here junk) is judged and its done owed.
#[test]
fn a_native_page_over_256_kib_commits_with_native_mail_alone() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let _host = nm_host(&mut rig, root, &os);
        nm_heads(&mut rig, None, Some((NM_MAILBOX, 1)));
        let (syncs, _) = mb_out(&mut rig);
        let big = json!("A".repeat(300 * 1024));
        let page = mb_page(&syncs[0], 1, &[big]);
        assert!(page.len() > crate::app::hosted::RELAY_MESSAGE_BYTES);
        mb_receive(&mut rig, &page);
        let observed = nm_store(&rig);
        assert_eq!(
            (observed.cursor, observed.owed),
            (Some((NM_MAILBOX.into(), 1)), vec![1])
        );
    });
}

/// `atem status`'s `Control feeds:` line counts the native mailbox's
/// faults and refusals as host senders' are counted, and names them as the
/// native mailbox's.
#[test]
fn the_status_counts_the_native_mailboxs_alerts() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let _host = nm_host(&mut rig, root, &os);
        // No `heads` yet on the routed link: not known, so closed, with why
        // (designs/offline-tasks.md §3.7).
        let status = rig.bridge.feeds_status().unwrap();
        assert!(
            status.contains("the native mailbox not checked (waiting for the Station's heads)"),
            "{status}"
        );
        assert_eq!(
            nm_part(&rig),
            delegated_mail_pass::NativePart::Closed("waiting for the Station's heads".into())
        );
        nm_heads(&mut rig, None, Some((NM_MAILBOX, 0)));
        let (syncs, _) = mb_out(&mut rig);
        mb_receive(&mut rig, &mb_page(&syncs[0], 0, &[]));
        let status = rig.bridge.feeds_status().unwrap();
        assert!(
            status.contains("the native mailbox read to its head"),
            "{status}"
        );
        let mut never = syncs[0].clone();
        never.request_id = "b06daa5d-9f48-4512-8a98-c6d98b159d8e".into();
        mb_receive(&mut rig, &mb_page(&never, 0, &[]));
        let refused = atem_client::host_mail::mailbox::MailboxCallRefused {
            call: atem_client::host_mail::mailbox::MailboxRefusedCall::Done,
            code: atem_client::control::RefusalCode::Forbidden,
            mailbox_id: None,
        }
        .to_json()
        .unwrap()
        .to_string();
        mb_receive(&mut rig, &refused);
        let status = rig.bridge.feeds_status().unwrap();
        assert!(
            status.contains(
                "2 native mailbox alert(s) since the start, the latest: the Station refused this host's mailbox_done of its native mailbox (forbidden); retrying"
            ),
            "{status}"
        );
        // Their runtime.log lines written at the step, host senders'
        // mailbox off.
        assert!(
            rig.bridge
                .station
                .as_mut()
                .unwrap()
                .native
                .take_lines()
                .is_empty()
        );
    });
}

/// designs/offline-tasks.md §5, §6.1: the native mailbox's rows are the
/// host-work store's, so a new host identity (a re-verify) retires them
/// with it: an object committed and not yet admitted, and a done still
/// owed, go aside with the old store (kept, never read again), and the new
/// store starts with no native mailbox state.
#[test]
fn a_new_identity_retires_the_native_mailbox_with_the_store() {
    use crate::runtime::delegated::native_mail_store;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let host = nm_host(&mut rig, root, &os);
        nm_heads(&mut rig, None, Some((NM_MAILBOX, 1)));
        let (syncs, _) = mb_out(&mut rig);
        let cancel = nm_cancel(&rig, &host);
        mb_receive(&mut rig, &mb_page(&syncs[0], 1, &[cancel]));
        assert_eq!((nm_store(&rig).inbox, nm_store(&rig).owed), (1, vec![1]));
        let other = HostTarget {
            account_id: "acct".into(),
            atem_device_id: "host".into(),
            host_trust_gen: 2,
        };
        assert!(rig.bridge.work_store_ready(&other));
        let store = rig.bridge.work.store.as_ref().unwrap();
        assert!(!native_mail_store::made_in(store), "a new store's own");
        let retired: Vec<_> = std::fs::read_dir(root.join("runtime"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| {
                let name = p.file_name().unwrap().to_string_lossy().to_string();
                name.starts_with("host-work.sqlite.retired-") && !name.ends_with("-journal")
            })
            .collect();
        assert_eq!(retired.len(), 1, "{retired:?}");
        let db = rusqlite::Connection::open(&retired[0]).unwrap();
        let count = |table: &str| -> u64 {
            db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
                .unwrap()
        };
        assert_eq!(count("native_mailbox_inbox"), 1, "never admitted");
        assert_eq!(count("native_mailbox_dones"), 1, "the done it still owed");
    });
}

/// The native mailbox of this host's earlier trust generation (a retired
/// store's).
const NM_OLD: &str = "2d7c4b1e-9a3f-4e5d-8c6b-7a1f2e3d4c5b";

/// A store retired beside the rig's: bound to this host at trust
/// generation 0 (the rig's is 1), in its account and genesis, its native
/// mailbox read at [`NM_OLD`] and owing `owed` there. Its file's name.
fn nm_retired(rig: &LocalRig, root: &Path, owed: &[u64]) -> String {
    nm_retired_of(
        rig,
        root,
        crate::runtime::delegated::mailbox::MailboxKind::Native,
        owed,
    )
}

/// [`nm_retired`] of the mailbox `kind` (host senders' at [`NM_OLD`] too).
fn nm_retired_of(
    rig: &LocalRig,
    root: &Path,
    kind: crate::runtime::delegated::mailbox::MailboxKind,
    owed: &[u64],
) -> String {
    use crate::runtime::delegated::mailbox::MailboxKind;
    use crate::runtime::delegated::{mailbox_store, native_mail_store};
    let old = crate::runtime::delegated::sync::HostIdentity {
        host: HostTarget {
            account_id: "acct".into(),
            atem_device_id: "host".into(),
            host_trust_gen: 0,
        },
        genesis: Some(
            rig.bridge
                .membership
                .as_ref()
                .unwrap()
                .membership()
                .genesis_hash(),
        ),
        host_key: None,
    };
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    store.bind(&old.host).unwrap();
    let table = match kind {
        MailboxKind::Native => {
            native_mail_store::prepare(&store).unwrap();
            "native_mailbox_dones"
        }
        MailboxKind::Host => {
            mailbox_store::prepare(&store).unwrap();
            "mailbox_dones"
        }
    };
    mailbox_store::mark_reset_in(&store, kind, &old, NM_OLD).unwrap();
    for position in owed {
        store
            .db
            .execute(
                &format!("INSERT INTO {table}(mailbox_id, position) VALUES(?1, ?2)"),
                rusqlite::params![NM_OLD, position],
            )
            .unwrap();
    }
    let at = host_now().wall_ms;
    let path = store.retire(at).unwrap();
    let name = path.file_name().unwrap().to_str().unwrap().to_string();
    std::fs::copy(&path, root.join("runtime").join(&name)).unwrap();
    name
}

/// Review I2: a host that doesn't run the native mailbox (host senders'
/// alone) sends no retired store's done: its links don't announce
/// `host.native_mail`, the only links where Astation's Station echoes a
/// refusal; those objects expire on the Station. Nothing is read.
#[test]
fn a_host_without_native_mail_sends_no_retired_done() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = mb_host(&mut rig, root, &os);
        nm_retired_of(
            &rig,
            root,
            crate::runtime::delegated::mailbox::MailboxKind::Host,
            &[4],
        );
        rig.bridge.work.retired = Default::default();
        mb_heads(&mut rig, MB_MAILBOX, 0);
        let (syncs, _) = mb_out(&mut rig);
        mb_receive(&mut rig, &mb_page(&syncs[0], 0, &[]));
        mb_tick(&mut rig, &mut host, 1_000);
        assert!(mb_out(&mut rig).1.is_empty(), "no done goes");
        let host_client = rig.bridge.station.as_ref().unwrap().mailbox.dump();
        assert_eq!(host_client["retired_owed"], json!([]));
        assert_eq!(host_client["refusals_echoed"], false);
        let store = rig.bridge.work.store.as_ref().unwrap();
        assert!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM sqlite_master WHERE name='retired_stores_done'",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap()
                == 0,
            "never read"
        );
    });
}

/// Review I2, on a link carrying both mailboxes (it announced
/// `host.native_mail`, so refusals are echoed): host senders' retired
/// store's dones go there; a refusal with no echo while they are live and
/// the native mailbox's own done is live too holds only the retired ones,
/// the native mailbox's done answered and its next ones going.
#[test]
fn an_unechoed_refusal_holds_only_the_retired_dones() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = nm_both(&mut rig, root, &os);
        nm_retired_of(
            &rig,
            root,
            crate::runtime::delegated::mailbox::MailboxKind::Host,
            &[4, 5],
        );
        rig.bridge.work.retired = Default::default();
        nm_heads(&mut rig, Some((MB_MAILBOX, 0)), Some((NM_MAILBOX, 0)));
        let (host_syncs, _) = nm_out_of(&mb_out(&mut rig), MB_MAILBOX);
        mb_receive(&mut rig, &mb_page(&host_syncs[0], 0, &[]));
        mb_tick(&mut rig, &mut host, 1_000);
        let out = mb_out(&mut rig);
        let old = nm_out_of(&out, NM_OLD).1;
        assert_eq!(
            nm_positions(&old),
            [4, 5],
            "the retired ones on the echoing link"
        );
        // The native mailbox's own done live too.
        let (native_syncs, _) = nm_out_of(&out, NM_MAILBOX);
        mb_receive(&mut rig, &mb_page(&native_syncs[0], 1, &[json!("junk")]));
        let (_, native_dones) = nm_out_of(&mb_out(&mut rig), NM_MAILBOX);
        assert_eq!(nm_positions(&native_dones), [1]);
        let refusal = atem_client::host_mail::mailbox::MailboxCallRefused {
            call: atem_client::host_mail::mailbox::MailboxRefusedCall::Done,
            code: atem_client::control::RefusalCode::Forbidden,
            mailbox_id: None,
        }
        .to_json()
        .unwrap()
        .to_string();
        mb_receive(&mut rig, &refusal);
        let station = rig.bridge.station.as_ref().unwrap();
        assert_eq!(station.mailbox.live_done_count(), 0, "the retired held");
        assert_eq!(station.mailbox.dump()["dones_refused"], false);
        assert_eq!(station.native.live_done_count(), 1, "its own stays live");
        assert_eq!(station.native.dump()["dones_refused"], false);
        mb_receive(&mut rig, &nm_done_answer(&native_dones[0]));
        assert!(nm_store(&rig).owed.is_empty());
        mb_tick(&mut rig, &mut host, 40_000);
        assert!(
            nm_out_of(&mb_out(&mut rig), NM_OLD).1.is_empty(),
            "held for the link generation"
        );
    });
}

/// Astation's answer (b) to the owed dones at a re-verify (#120
/// 7808168877): a retired store's owed native dones (this host at an
/// earlier trust generation, in its account and genesis) go on the link,
/// naming its earlier generation's native mailbox, once the link's `heads`
/// announced the native mailbox and the current one owes none; each answer
/// is recorded in the current store, so the store read afresh (a restart)
/// owes only the rest; once every one is answered the store is done with
/// and nothing more goes.
#[test]
fn a_retired_stores_owed_native_dones_go_and_their_answers_are_recorded() {
    use crate::runtime::delegated::retired_dones;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = nm_host(&mut rig, root, &os);
        let file = nm_retired(&rig, root, &[4, 7]);
        // As at a start: the retired store is there when this identity's
        // store loads (the rig's loaded before it was made).
        rig.bridge.work.retired = Default::default();
        nm_heads(&mut rig, None, Some((NM_MAILBOX, 0)));
        let (syncs, dones) = mb_out(&mut rig);
        assert!(dones.is_empty());
        mb_receive(&mut rig, &mb_page(&syncs[0], 0, &[]));
        mb_tick(&mut rig, &mut host, 1_000);
        let (_, dones) = nm_out_of(&mb_out(&mut rig), NM_OLD);
        assert_eq!(nm_positions(&dones), [4, 7]);
        assert!(
            nm_out_of(&mb_out(&mut rig), NM_MAILBOX).1.is_empty(),
            "the current mailbox owes none"
        );
        mb_receive(&mut rig, &nm_done_answer(&dones[0]));
        // Read afresh (a restart): only the done not answered.
        let (store, identity) = rig
            .bridge
            .mail_store_of(crate::runtime::delegated::mailbox::MailboxKind::Native)
            .expect("the native mailbox's store");
        let mut logged = Default::default();
        let read =
            retired_dones::scan(store, &identity, host_now().wall_ms, None, &mut logged).unwrap();
        assert_eq!(read.len(), 1);
        assert_eq!(read[0].file, file);
        assert_eq!(
            read[0].owed,
            [retired_dones::RetiredDone {
                kind: crate::runtime::delegated::mailbox::MailboxKind::Native,
                mailbox_id: NM_OLD.into(),
                position: 7,
            }]
        );
        mb_receive(&mut rig, &nm_done_answer(&dones[1]));
        let (store, identity) = rig
            .bridge
            .mail_store_of(crate::runtime::delegated::mailbox::MailboxKind::Native)
            .unwrap();
        assert!(
            retired_dones::scan(store, &identity, host_now().wall_ms, None, &mut logged)
                .unwrap()
                .is_empty(),
            "done with"
        );
        mb_tick(&mut rig, &mut host, 40_000);
        assert!(mb_out(&mut rig).1.is_empty(), "nothing more goes");
        let native = rig.bridge.station.as_ref().unwrap().native.dump();
        assert_eq!(native["retired_owed"], json!([]));
    });
}

/// A refusal on a link carrying both mailboxes holds only the client(s)
/// whose call of its kind is live (review I1): the native mailbox's done
/// refused while host senders' have none live holds the native dones only,
/// host senders' go on; the native mailbox's sync refused closes the
/// native part only, host senders' gate stays open and their sync goes on.
/// One sync is live on the link at a time (rule 8's budget, shared), so a
/// sync refusal always answers one mailbox: host senders' refused while
/// the native mailbox's sync waits its turn is theirs alone.
#[test]
fn a_refusal_holds_only_the_mailbox_whose_call_it_answers() {
    use atem_client::host_mail::mailbox::{MailboxCallRefused, MailboxRefusedCall};
    let refusal = |call| {
        MailboxCallRefused {
            call,
            code: atem_client::control::RefusalCode::Forbidden,
            mailbox_id: None,
        }
        .to_json()
        .unwrap()
        .to_string()
    };
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = nm_both(&mut rig, root, &os);
        nm_heads(&mut rig, Some((MB_MAILBOX, 1)), Some((NM_MAILBOX, 1)));
        let (host_syncs, _) = nm_out_of(&mb_out(&mut rig), MB_MAILBOX);
        mb_receive(&mut rig, &mb_page(&host_syncs[0], 1, &[json!("junk")]));
        let out = mb_out(&mut rig);
        let (_, host_dones) = nm_out_of(&out, MB_MAILBOX);
        let (native_syncs, _) = nm_out_of(&out, NM_MAILBOX);
        mb_receive(&mut rig, &mb_page(&native_syncs[0], 1, &[json!("junk")]));
        let (_, native_dones) = nm_out_of(&mb_out(&mut rig), NM_MAILBOX);
        assert_eq!((host_dones.len(), native_dones.len()), (1, 1));
        // Host senders' done answered: only the native done is live.
        mb_receive(&mut rig, &nm_done_answer(&host_dones[0]));
        mb_receive(&mut rig, &refusal(MailboxRefusedCall::Done));
        // Host senders' next page's done goes; the native mailbox's owed
        // done doesn't (refused on this link generation).
        mb_tick(&mut rig, &mut host, 2_000);
        nm_heads(&mut rig, Some((MB_MAILBOX, 2)), Some((NM_MAILBOX, 1)));
        let (host_syncs, _) = nm_out_of(&mb_out(&mut rig), MB_MAILBOX);
        mb_receive(&mut rig, &mb_page(&host_syncs[0], 2, &[json!("junk 2")]));
        mb_tick(&mut rig, &mut host, 36_000);
        let out = mb_out(&mut rig);
        assert_eq!(nm_positions(&nm_out_of(&out, MB_MAILBOX).1), [2]);
        assert!(
            nm_out_of(&out, NM_MAILBOX).1.is_empty(),
            "the native dones held"
        );
        assert_eq!(nm_store(&rig).owed, [1]);
        assert!(mb_gate(&rig), "host senders' gate open");
        // The native sync alone live: refused, its part closed only.
        mb_tick(&mut rig, &mut host, 2_000);
        nm_heads(&mut rig, Some((MB_MAILBOX, 2)), Some((NM_MAILBOX, 2)));
        let out = mb_out(&mut rig);
        assert_eq!(nm_out_of(&out, NM_MAILBOX).0.len(), 1);
        assert!(nm_out_of(&out, MB_MAILBOX).0.is_empty(), "read to its head");
        mb_receive(&mut rig, &refusal(MailboxRefusedCall::Sync));
        assert!(nm_closed(&rig));
        assert!(mb_gate(&rig), "host senders' gate stays open");
        mb_tick(&mut rig, &mut host, 2_000);
        nm_heads(&mut rig, Some((MB_MAILBOX, 3)), Some((NM_MAILBOX, 2)));
        let out = mb_out(&mut rig);
        assert_eq!(
            nm_out_of(&out, MB_MAILBOX).0.len(),
            1,
            "host senders' sync goes on"
        );
        assert!(
            nm_out_of(&out, NM_MAILBOX).0.is_empty(),
            "the native backoff"
        );
        // Past the native backoff, its sync waits while host senders' is
        // live; a sync refusal now is host senders' alone (their count and
        // closed text: re-review of row 5, Minor 1), and the native sync
        // goes once theirs is retired.
        mb_tick(&mut rig, &mut host, 31_000);
        nm_heads(&mut rig, Some((MB_MAILBOX, 3)), Some((NM_MAILBOX, 2)));
        let out = mb_out(&mut rig);
        assert!(
            nm_out_of(&out, NM_MAILBOX).0.is_empty(),
            "it waits its turn"
        );
        let client = |rig: &LocalRig, native: bool| {
            let station = rig.bridge.station.as_ref().unwrap();
            let client = if native {
                &station.native
            } else {
                &station.mailbox
            };
            (client.dump()["refusals"].as_u64().unwrap(), client.closed())
        };
        let (host_refusals, _) = client(&rig, false);
        let (native_refusals, _) = client(&rig, true);
        mb_receive(&mut rig, &refusal(MailboxRefusedCall::Sync));
        assert_eq!(
            client(&rig, false),
            (
                host_refusals + 1,
                Some("Station refused mailbox access (forbidden); retrying".into())
            ),
            "host senders' sync refused"
        );
        assert_eq!(client(&rig, true).0, native_refusals, "not the native's");
        assert!(!mb_gate(&rig));
        let out = mb_out(&mut rig);
        assert_eq!(nm_out_of(&out, NM_MAILBOX).0.len(), 1, "its turn now");
    });
}

/// Atem's proposal 1, agreed by Astation (#120 7808168877): a refusal that
/// echoes the refused call's `mailbox_id` holds only the mailbox it names,
/// whatever calls are live. With both mailboxes' dones live on the link, a
/// done refusal echoing the native mailbox holds the native dones only
/// (host senders' done is still live, answered, and their next one goes);
/// without the echo the same refusal holds both (the live-call rule).
#[test]
fn an_echoed_refusal_holds_only_the_mailbox_it_names() {
    use atem_client::host_mail::mailbox::{MailboxCallRefused, MailboxRefusedCall};
    let refusal = |mailbox_id: Option<&str>| {
        MailboxCallRefused {
            call: MailboxRefusedCall::Done,
            code: atem_client::control::RefusalCode::Forbidden,
            mailbox_id: mailbox_id.map(str::to_owned),
        }
        .to_json()
        .unwrap()
        .to_string()
    };
    let live = |rig: &LocalRig| {
        let station = rig.bridge.station.as_ref().unwrap();
        (
            station.mailbox.live_done_count(),
            station.native.live_done_count(),
        )
    };
    for echoed in [true, false] {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let os = ManualOs::at(host_now().wall_ms);
            let mut host = nm_both(&mut rig, root, &os);
            nm_heads(&mut rig, Some((MB_MAILBOX, 1)), Some((NM_MAILBOX, 1)));
            let (host_syncs, _) = nm_out_of(&mb_out(&mut rig), MB_MAILBOX);
            mb_receive(&mut rig, &mb_page(&host_syncs[0], 1, &[json!("junk")]));
            let out = mb_out(&mut rig);
            let (_, host_dones) = nm_out_of(&out, MB_MAILBOX);
            let (native_syncs, _) = nm_out_of(&out, NM_MAILBOX);
            mb_receive(&mut rig, &mb_page(&native_syncs[0], 1, &[json!("junk")]));
            mb_out(&mut rig);
            assert_eq!(live(&rig), (1, 1), "both dones live");
            mb_receive(&mut rig, &refusal(echoed.then_some(NM_MAILBOX)));
            if !echoed {
                assert_eq!(live(&rig), (0, 0), "both held");
                return;
            }
            assert_eq!(live(&rig), (1, 0), "the native dones only");
            mb_receive(&mut rig, &nm_done_answer(&host_dones[0]));
            assert!(mb_store(&rig).owed.is_empty(), "host senders' answered");
            mb_tick(&mut rig, &mut host, 2_000);
            nm_heads(&mut rig, Some((MB_MAILBOX, 2)), Some((NM_MAILBOX, 1)));
            let (host_syncs, _) = nm_out_of(&mb_out(&mut rig), MB_MAILBOX);
            mb_receive(&mut rig, &mb_page(&host_syncs[0], 2, &[json!("junk 2")]));
            mb_tick(&mut rig, &mut host, 36_000);
            let out = mb_out(&mut rig);
            assert_eq!(nm_positions(&nm_out_of(&out, MB_MAILBOX).1), [2]);
            assert!(nm_out_of(&out, NM_MAILBOX).1.is_empty(), "the native held");
            assert_eq!(nm_store(&rig).owed, [1]);
        });
    }
}

/// A put's answer on a host running the native mailbox alone (review
/// M3): it answers no put of this host's, so host senders' puts client
/// counts it as unsolicited; nothing else changes.
#[test]
fn a_puts_answer_on_a_native_only_host_is_counted_unsolicited() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let _host = nm_host(&mut rig, root, &os);
        let stored = atem_client::host_mail::mailbox::MailboxStored {
            request_id: "55aa5bab-e253-4b6c-a83f-c86e6b028aa1".into(),
            id: uuid::Uuid::new_v4().to_string(),
        }
        .to_json()
        .unwrap()
        .to_string();
        mb_receive(&mut rig, &stored);
        let station = rig.bridge.station.as_ref().unwrap();
        assert_eq!(station.puts.dump()["unsolicited"], 1);
        assert!(rig.bridge.mail_outgoing().is_empty());
    });
}

/// designs/offline-tasks.md §3.7 in the bridge: the native mailbox's part
/// and its inbox's senders reach the start view as the live link tells
/// them, after each Station step: a routed link with no `heads` yet is not
/// known (closed, `atem status` saying why); this host's announcement and
/// the `heads` after it tell none at the second (nothing to wait for, no
/// status part); a native mailbox announced and not read closes it; read,
/// the phone's committed cancel holds the phone's starts only, until
/// admission takes it.
#[test]
fn the_native_part_reaches_the_start_view_as_the_link_tells_it() {
    use crate::runtime::delegated::gate::{GateWait, NativeMail};
    use crate::runtime::delegated::station::{NATIVE_AWAITING, NATIVE_NO_HEADS};
    use crate::session_protocol::r9::route::RouteContact;
    use delegated_mail_pass::NativePart;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let host = nm_host(&mut rig, root, &os);
        let viewed = |rig: &LocalRig| rig.bridge.start_view().gates.native_mail();
        let native = |id: &str| crate::runtime::delegated::DelegatedSender::Native {
            device_id: id.into(),
        };
        let wait =
            |rig: &LocalRig, id: &str| rig.bridge.start_view().gates.wait_for(&native(id), None);
        assert_eq!(nm_part(&rig), NativePart::Closed(NATIVE_NO_HEADS.into()));
        assert_eq!(viewed(&rig), NativeMail::Closed);
        assert_eq!(wait(&rig, "dev-phone"), Some(GateWait::Mailbox));
        assert_eq!(
            rig.bridge.mail_status().as_deref(),
            Some("the native mailbox not checked (waiting for the Station's heads)")
        );
        // This host's announcement on the socket, then `heads` with none:
        // the first may have crossed it, the second tells.
        rig.bridge.station.as_mut().unwrap().on_route(RouteContact {
            station_seen: true,
            proofs: 1,
            announced: 1,
            announced_proof: 1,
            retirements: 1,
            announced_retirements: 1,
        });
        nm_heads(&mut rig, None, None);
        assert_eq!(nm_part(&rig), NativePart::Closed(NATIVE_AWAITING.into()));
        assert_eq!(viewed(&rig), NativeMail::Closed);
        nm_heads(&mut rig, None, None);
        assert_eq!(nm_part(&rig), NativePart::NotAnnounced);
        assert_eq!(viewed(&rig), NativeMail::NotAnnounced);
        assert_eq!(wait(&rig, "dev-phone"), None);
        assert_eq!(rig.bridge.mail_status(), None, "nothing waits on it");
        // Announced, not read yet.
        nm_heads(&mut rig, None, Some((NM_MAILBOX, 1)));
        assert_eq!(viewed(&rig), NativeMail::Closed);
        assert_eq!(
            rig.bridge.mail_status().as_deref(),
            Some("the native mailbox not checked (reading the mailbox (0 of 1))")
        );
        // Read: the phone's cancel waits for admission, holding the phone's
        // starts only.
        let (syncs, _) = mb_out(&mut rig);
        let cancel = nm_cancel(&rig, &host);
        mb_receive(&mut rig, &mb_page(&syncs[0], 1, &[cancel]));
        assert_eq!(viewed(&rig), NativeMail::Open);
        assert_eq!(wait(&rig, "dev-phone"), Some(GateWait::Mailbox));
        assert_eq!(wait(&rig, "dev-tablet"), None);
        // Admission takes it (an early stop): nothing holds the phone.
        an_admit(&mut rig);
        assert_eq!(an_inbox_rows(&rig), 0);
        assert_eq!(wait(&rig, "dev-phone"), None);
    });
}

/// designs/offline-tasks.md §3.7 and the gate's ruling: rows committed
/// earlier hold their own native whatever the link says (none announced
/// included: `atem status` shows them), and the native mailbox's state not
/// loaded holds every native (its rows can't be read).
#[test]
fn rows_hold_their_native_with_none_announced_and_an_unloaded_store_holds_all() {
    use crate::runtime::delegated::gate::{GateWait, NativeMail};
    use crate::session_protocol::r9::route::RouteContact;
    use delegated_mail_pass::NativePart;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let host = nm_host(&mut rig, root, &os);
        let native = crate::runtime::delegated::DelegatedSender::Native {
            device_id: "dev-phone".into(),
        };
        rig.bridge.station.as_mut().unwrap().on_route(RouteContact {
            station_seen: true,
            proofs: 1,
            announced: 1,
            announced_proof: 1,
            retirements: 1,
            announced_retirements: 1,
        });
        nm_heads(&mut rig, None, Some((NM_MAILBOX, 1)));
        let (syncs, _) = mb_out(&mut rig);
        let cancel = nm_cancel(&rig, &host);
        mb_receive(&mut rig, &mb_page(&syncs[0], 1, &[cancel]));
        // The Station stops announcing it (a fresh proof under way), then
        // this host announces again and the `heads` tell none.
        nm_heads(&mut rig, None, None);
        assert!(nm_closed(&rig));
        rig.bridge.station.as_mut().unwrap().on_route(RouteContact {
            station_seen: true,
            proofs: 2,
            announced: 2,
            announced_proof: 2,
            retirements: 2,
            announced_retirements: 2,
        });
        nm_heads(&mut rig, None, None);
        nm_heads(&mut rig, None, None);
        assert_eq!(nm_part(&rig), NativePart::NotAnnounced);
        assert_eq!(
            rig.bridge.start_view().gates.wait_for(&native, None),
            Some(GateWait::Mailbox),
            "its committed row"
        );
        assert_eq!(
            rig.bridge.mail_status().as_deref(),
            Some(
                "the native mailbox not announced; 1 mailbox object(s) wait for admission, \
                holding the tasks of member:dev-phone only"
            )
        );
        // The store not loaded for this identity: every native waits.
        rig.bridge.station.as_mut().unwrap().native.observe(None);
        rig.bridge.publish_native_gate();
        assert_eq!(
            nm_part(&rig),
            NativePart::Closed("the mailbox state isn't loaded".into())
        );
        assert_eq!(
            rig.bridge.start_view().gates.native_mail(),
            NativeMail::Closed
        );
    });
}

/// The gate's ruling (row 5's re-review): while the Station's suspension
/// of this host's service holds, whether a native mailbox is announced
/// isn't known (a relay or routed socket's, until a new socket), whatever
/// the link told before: the part is closed and `atem status` says why.
#[test]
fn a_suspension_leaves_the_native_part_closed_with_why() {
    use crate::session_protocol::r9::route::RouteContact;
    use delegated_mail_pass::NativePart;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let _host = nm_host(&mut rig, root, &os);
        rig.bridge.station.as_mut().unwrap().on_route(RouteContact {
            station_seen: true,
            proofs: 1,
            announced: 1,
            announced_proof: 1,
            retirements: 1,
            announced_retirements: 1,
        });
        nm_heads(&mut rig, None, None);
        nm_heads(&mut rig, None, None);
        assert_eq!(nm_part(&rig), NativePart::NotAnnounced);
        assert!(
            rig.bridge
                .station
                .as_mut()
                .unwrap()
                .on_suspended("service suspended: account disabled at Agora.Build")
        );
        rig.bridge.publish_feed_gates();
        assert_eq!(
            nm_part(&rig),
            NativePart::Closed("the Station suspended this host's service".into())
        );
        assert_eq!(
            rig.bridge.start_view().gates.native_mail(),
            crate::runtime::delegated::gate::NativeMail::Closed
        );
        assert_eq!(
            rig.bridge.mail_status().as_deref(),
            Some("the native mailbox not checked (the Station suspended this host's service)")
        );
    });
}
