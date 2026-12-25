// A host held at an action its build doesn't know (designs/projects.md
// §8), in the bridge: on its Station link it makes only the device list's
// fetch (no feed read, no acknowledgment, no mailbox put); the entries it
// committed before the held one still reach host senders' tasks; a send
// to another host is refused. Shares the rigs of the feed pass's, the
// device-list effects' and the send pass's tests; every name here starts
// with `nu_`.

/// The action no build knows.
const NU_ARCHIVE: &str = "project_archive";

/// Where the rig's host is held, if it is.
fn nu_held(rig: &LocalRig) -> Option<atem_client::membership::UnknownAction> {
    rig.bridge
        .membership
        .as_ref()
        .unwrap()
        .needs_update()
        .cloned()
}

/// An entry of [`NU_ARCHIVE`] on `log`'s head, signed by the Mac, carried
/// to the host: the host holds at it, its head where it was, and the view
/// a pass reads follows.
fn nu_hold(rig: &mut LocalRig, log: &TestLog) {
    let at = atem_client::membership::UnknownAction {
        seq: log.log.head().seq + 1,
        action: NU_ARCHIVE.into(),
    };
    carry(rig, log, log.unknown_action(MAC, NU_ARCHIVE));
    assert_eq!(nu_held(rig), Some(at));
    rig.bridge.sync_list_view();
}

/// The acknowledgments the store holds that no link took.
fn nu_owed(rig: &LocalRig) -> i64 {
    rig.bridge
        .work
        .store
        .as_ref()
        .unwrap()
        .db
        .query_row(
            "SELECT count(*) FROM control_acks WHERE sent_gen IS NULL",
            [],
            |r| r.get(0),
        )
        .unwrap()
}

/// A record the host applied owes its Station an acknowledgment when the
/// hold begins, and the Station's next `heads` names its feed and the
/// device list both ahead of the host: the one call the host hands the
/// link is the device list's fetch. No `control_sync` goes and the
/// acknowledgment stays owed, pass after pass.
#[test]
fn a_held_host_makes_only_the_device_list_fetch() {
    use atem_client::control::{ControlAction, ToStation};
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let s = fed_host(&mut rig, root, &os);
        let head = s.log.log.head();
        let mut sent = rig.app.astation_client.capture_sent_for_test();
        rig.bridge.r9_link = Some(1);
        // A record applied outside a Station step (no send loop runs): its
        // acknowledgment is owed.
        let cover = own_record(&s.log, "svc-bot", ControlAction::Cover, 1);
        rig.bridge.feed_advance(clocks_after(0));
        bridge_heads(&mut rig, 1, head);
        bridge_page(&mut rig, 1, &[(1, &cover)]);
        assert_eq!(nu_owed(&rig), 1);
        assert!(sent.texts().is_empty());
        nu_hold(&mut rig, &s.log);
        // The Station's `heads`: its feed one record ahead of the host's
        // cursor, its device list one entry ahead of the host's head.
        let ahead = atem_client::membership::Head {
            seq: head.seq + 1,
            hash: atem_client::Hash32([7; 32]),
        };
        let heads = heads_text(&[(ORIGIN, OWN_FEED, 2)], ahead);
        station_pass(&mut rig, 2_000, vec![heads.clone()]);
        let calls: Vec<ToStation> = sent
            .texts()
            .iter()
            .map(|text| ToStation::decode(text.as_bytes()).unwrap())
            .collect();
        let [ToStation::MembershipFetch(fetch)] = calls.as_slice() else {
            panic!("the device list's fetch alone: {calls:?}");
        };
        assert_eq!(fetch.after, head.seq);
        assert_eq!(nu_owed(&rig), 1, "the acknowledgment stays owed");
        // Later passes, the Station's `heads` again: nothing but a fetch.
        for ms in [40_000, 80_000] {
            station_pass(&mut rig, ms, vec![heads.clone()]);
            for text in sent.texts() {
                let call = ToStation::decode(text.as_bytes()).unwrap();
                assert!(matches!(call, ToStation::MembershipFetch(_)), "{call:?}");
            }
        }
        assert_eq!(nu_owed(&rig), 1);
    });
}

/// One carriage changes a project's repos and then has an entry this build
/// doesn't know: the host commits the first and asks its Station for no
/// document while it is held, whatever makes one due; one it kept is read.
#[test]
fn a_held_host_fetches_no_repos_document() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut s = fed_host(&mut rig, root, &os);
        let station = document_station(&mut rig, root);
        station.serve(&build_repos(&mut rig, &mut s, "kept", &["github.com/a/b"]));
        rig.until(|r| !r.bridge.projects().matching("github.com/a/b").is_empty())
            .await;
        let asked = station.asked.load(Ordering::SeqCst);
        station.serve(&build_repos(&mut rig, &mut s, "build", &[BUILD_REPO]));
        nu_hold(&mut rig, &s.log);
        // A new runtime's documents: the kept one is read from its file.
        let again = document_station(&mut rig, root);
        idle(&mut rig, 300).await;
        assert_eq!(station.asked.load(Ordering::SeqCst), asked);
        assert_eq!(again.asked.load(Ordering::SeqCst), 0);
        assert!(!rig.bridge.projects().matching("github.com/a/b").is_empty());
        let status = rig.bridge.projects_status().unwrap();
        assert!(
            status.contains("build (no repos: not fetched: being read)"),
            "{status}"
        );
    });
}

/// One carriage brings host B's removal and, after it, an entry this
/// build doesn't know. The host commits the removal and holds at the
/// other; host-work's next pass applies the removal to B's tasks (its
/// unstarted task is cancelled, the applied `seq` reaches the removal).
#[test]
fn a_held_host_applies_the_entries_it_committed_before_the_hold() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let mut s = host_senders_host(&mut rig, root, &os);
        hs_phone_running(&mut rig, &s, "NU_RUNNING", start).await;
        let queued = host_task(&mut rig, &s, "NU_QUEUED", start + HOUR);
        blocked(&mut rig, &queued, BEHIND).await;
        let before = applied(&rig);
        hold_host_work(&mut rig);
        let removal = s.log.append(MAC, hs_remove_host());
        let at = s.log.log.head().seq;
        let unknown = s.log.unknown_action(MAC, NU_ARCHIVE);
        let carried: Vec<StrictValue> = [removal, unknown]
            .iter()
            .map(|e| StrictValue::parse(e.to_string().as_bytes(), usize::MAX).unwrap())
            .collect();
        rig.bridge
            .carry(
                &carried,
                &mut Cx {
                    client: &rig.app.astation_client,
                    sessions: &mut rig.sessions,
                },
            )
            .unwrap();
        assert_eq!(rig.bridge.membership.as_ref().unwrap().head().seq, at);
        assert_eq!(
            nu_held(&rig),
            Some(atem_client::membership::UnknownAction {
                seq: at + 1,
                action: NU_ARCHIVE.into(),
            })
        );
        assert_eq!(applied(&rig), before, "the commit alone writes nothing");
        ticks(&mut rig, 1);
        assert_eq!(applied(&rig), at);
        assert_eq!(settled(&rig, &queued), outcome(Event::Removed));
    });
}

/// A send to host B is planned before the hold; under it the same send is
/// refused whole, nothing stored for it.
#[test]
fn a_held_host_refuses_a_send_to_another_host() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let host = sp_host(&mut rig, root, &os);
        let id = sp_send(&mut rig, &["atem:host-b/rh"]).unwrap();
        assert_eq!(
            sp_rows(&rig, &id),
            [("host-b".into(), "ready".into(), None)]
        );
        let stored = |rig: &LocalRig| (rows(rig, "outbox"), rows(rig, "remote_deliveries"));
        let before = stored(&rig);
        nu_hold(&mut rig, &host.s.log);
        for to in [&["atem:host-b/rh"][..], &["project:build"][..]] {
            assert_eq!(
                sp_send(&mut rig, to).unwrap_err().to_string(),
                "the device list isn't loaded yet; see `atem status`",
                "{to:?}"
            );
        }
        assert_eq!(stored(&rig), before);
    });
}

/// A send to host B accepted before the hold waits in the outbox while the
/// host is held: the Station step hands the link nothing, and its row
/// stays as it was.
#[test]
fn a_held_host_puts_nothing_it_accepted_before_the_hold() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = sp_host(&mut rig, root, &os);
        let id = sp_send(&mut rig, &["atem:host-b/rh"]).unwrap();
        nu_hold(&mut rig, &host.s.log);
        let mut sent = rig.app.astation_client.capture_sent_for_test();
        rig.bridge.r9_link = Some(1);
        // The Station step on the mailbox rig's clock, a second later.
        host.mono += 1_000;
        let now = crate::runtime::delegated::sync::Clocks {
            mono_ms: host.mono,
            boot_ms: None,
        };
        rig.bridge.feed_advance(now);
        rig.bridge.station_pass_at(
            Vec::new(),
            now,
            &mut Cx {
                client: &rig.app.astation_client,
                sessions: &mut rig.sessions,
            },
        );
        let texts = sent.texts();
        assert!(texts.is_empty(), "nothing on the link: {texts:?}");
        assert_eq!(sp_engine(&rig, &id).1, "queued");
        assert_eq!(
            sp_rows(&rig, &id),
            [("host-b".into(), "ready".into(), None)]
        );
    });
}
