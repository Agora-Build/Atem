// Unlock custody's r9 carrier in the bridge (#234, the custody plan's row
// 11), on the local rig: the welcome's `host.unlock` follows custody
// running, and a run the operation started (the shared record) gets its
// hints on the link and its resolved hints at its end. Included into the
// host-work bridge's local tests (`include!`), beside the rig. The
// custodians' ops end to end are `tests/custody_unlock_binary.rs`'s.

use crate::runtime::custody::unlock::{Event, Unlocks};
use crate::session_protocol::membership::r9log::MAC;
use atem_client::push::{UnlockHint, UnlockHintState, Verifier};

/// A cred agent that answers nothing (no grant reaches it here).
struct NoAgent;

impl crate::memory::cred_agent::CredAgentApi for NoAgent {
    fn call(
        &self,
        _: crate::memory::cred_agent::Request,
    ) -> anyhow::Result<crate::memory::cred_agent::Reply> {
        anyhow::bail!("no agent")
    }
}

fn pass(rig: &mut LocalRig) {
    for s in rig.sessions.values_mut() {
        s.pump();
    }
    rig.bridge.tick(&mut rig.app, &mut rig.sessions, false);
}

/// The unlock hints the rig's link carried since the last look.
fn unlock_hints(
    sent: &mut crate::websocket_client::SentForTest,
    log: &atem_client::membership::Membership,
) -> Vec<UnlockHint> {
    sent.texts()
        .iter()
        .filter_map(|t| serde_json::from_str::<Value>(t).ok())
        .filter(|v| v["type"] == "relay" && v["op"] == "push_hint")
        .flat_map(|v| v["hints"].as_array().cloned().unwrap_or_default())
        .map(|h| {
            let object = atem_client::SignedObject::parse(h.to_string().as_bytes()).unwrap();
            UnlockHint::verify(&object, log, host_now().wall_ms, Verifier::Client).unwrap()
        })
        .collect()
}

/// Custody runs on a host with a pinned list (in every build since the
/// cutover, the custody plan's row 13): before a list is pinned the
/// welcome doesn't list `host.unlock` and a run gets no hint (the
/// operation is told why); once one is, it does.
#[test]
fn an_unlock_is_hinted_on_the_link_while_custody_runs() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        // The rig's stand-in for a pinned list runs no custody.
        assert!(rig.bridge.list_pinned());
        let mut sent = rig.app.astation_client.capture_sent_for_test();
        rig.app.astation_routed = true;
        rig.app.astation_link_gen = 7;
        let unlocks = Unlocks::new();
        rig.bridge.set_unlocks(unlocks.clone());
        pass(&mut rig);
        let listed = |rig: &LocalRig| {
            rig.bridge
                .r9
                .advertised_features()
                .iter()
                .any(|f| f == "host.unlock")
        };
        assert!(!listed(&rig), "no list pinned");

        // No list pinned: a run gets no hint, and the operation is told why.
        let request = unlocks.request(
            uuid::Uuid::new_v4().to_string(),
            b"a request".to_vec(),
            [7; 64],
            "0a1b2c3d".into(),
            300_000,
        );
        let off = unlocks.start(Arc::new(NoAgent), request);
        pass(&mut rig);
        assert!(matches!(
            &unlocks.take_events(off)[..],
            [Event::NotHinted { why, .. }] if why.contains("doesn't run")
        ));

        let (log, _) = pin_phone_log(&mut rig, root);
        assert!(unlock_hints(&mut sent, &log.log).is_empty());
        pass(&mut rig);
        assert!(listed(&rig), "custody runs: a pinned list");

        // A run the operation starts: its hint to the one custodian (the
        // genesis Mac; the phone holds no `manage`).
        let request = unlocks.request(
            uuid::Uuid::new_v4().to_string(),
            b"a request".to_vec(),
            [7; 64],
            "0a1b2c3d".into(),
            300_000,
        );
        let unlock_id = request.unlock_id.clone();
        let run = unlocks.start(Arc::new(NoAgent), request);
        pass(&mut rig);
        let hints = unlock_hints(&mut sent, &log.log);
        // The first run's resolution (cancelled by the new run, never
        // hinted: nothing) and the new run's hint.
        assert_eq!(hints.len(), 1, "{hints:?}");
        assert_eq!(hints[0].key().unlock_id, unlock_id);
        assert!(
            matches!(hints[0].state(), UnlockHintState::Open { device_id, .. } if device_id == MAC)
        );
        assert!(matches!(
            &unlocks.take_events(run)[..],
            [Event::Hinted { custodians, .. }] if custodians == &[MAC.to_string()]
        ));

        // Its end: the resolved hint.
        unlocks.cancel(run);
        pass(&mut rig);
        let hints = unlock_hints(&mut sent, &log.log);
        assert_eq!(hints.len(), 1, "{hints:?}");
        assert!(matches!(hints[0].state(), UnlockHintState::Resolved { .. }));
    });
}
