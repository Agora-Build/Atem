//! `host_senders_status` on the host (host-work-v1 §11.5 "Host sender
//! status") over real channels, the shared client core on the other end: a
//! read of a native member holding `manage` at the current head.
use super::tests::{HOST, Rig, bot, phone};
use crate::session_protocol::membership::r9log;
use atem_client::connect::{Event as CEvent, Identity};

fn mac() -> Identity {
    Identity::native(r9log::MAC, r9log::auth(r9log::MAC))
}

/// A rig with the Mac (a manager) and the phone (control, no manage)
/// attached.
fn rig() -> Rig {
    let mut rig = Rig::new();
    rig.link_up();
    rig.connect("ch-mac", mac());
    rig.advance(1000);
    rig.connect("ch-phone", phone());
    rig
}

fn errors(rig: &mut Rig, handle: &str) -> Vec<(String, Option<String>)> {
    rig.events(handle)
        .into_iter()
        .filter_map(|e| match e {
            CEvent::Error(e) => Some((e.code, e.detail)),
            _ => None,
        })
        .collect()
}

#[test]
fn host_senders_status_is_a_correlated_native_manager_read() {
    use atem_client::session::host_senders_status::State;
    let mut rig = rig();
    let mono = rig.now.host.mono_ms;
    let (_, superseded) = rig.attached("ch-mac").host_senders_status(mono).unwrap();
    let (id, current) = rig.attached("ch-mac").host_senders_status(mono).unwrap();
    rig.send_frame("ch-mac", &superseded);
    assert!(rig.events("ch-mac").is_empty());
    rig.send_frame("ch-mac", &current);
    assert!(matches!(
        &rig.events("ch-mac")[..],
        [CEvent::HostSendersStatus(result)] if result.re == id && result.state == State::Disabled
    ));

    rig.engine.set_delegated_features(true, false);
    rig.engine.set_senders_feature(true);
    for (hosting, expected) in [(false, State::Paused), (true, State::Enabled)] {
        rig.engine.enable_host_work(hosting);
        let (id, request) = rig.attached("ch-mac").host_senders_status(mono).unwrap();
        rig.send_frame("ch-mac", &request);
        assert!(matches!(
            &rig.events("ch-mac")[..],
            [CEvent::HostSendersStatus(result)] if result.re == id && result.state == expected
        ));
    }

    let (_, request) = rig.attached("ch-phone").host_senders_status(mono).unwrap();
    rig.send_frame("ch-phone", &request);
    assert_eq!(errors(&mut rig, "ch-phone"), [("forbidden".into(), None)]);
    rig.advance(1000);
    rig.connect("ch-bot", bot());
    assert!(
        rig.attached("ch-bot")
            .host_senders_status(mono + 1000)
            .is_err()
    );
}

/// A service's or a browser's `host_senders_status`, which a conforming
/// client never sends (the client core refuses it), sealed raw on its own
/// channel: `forbidden`, as for a native without `manage`, and nothing
/// answered with a state.
#[test]
fn raw_service_and_browser_status_reads_are_forbidden() {
    use atem_client::session::host_senders_status::request;
    let mut rig = rig();
    rig.advance(1000);
    rig.connect("ch-bot", bot());
    let wall = rig.now.host.wall_ms;
    let (g, k) = rig.log.grant(
        "dev-phone",
        "aaaaaaaa-1111-4111-8111-000000000002",
        HOST,
        1,
        None,
        &["view"],
        wall,
        wall + 50 * 60_000,
    );
    rig.advance(1000);
    rig.connect("ch-browser", Identity::browser(g, k).unwrap());
    for handle in ["ch-bot", "ch-browser"] {
        let mono = rig.now.host.mono_ms;
        assert!(
            rig.attached(handle).host_senders_status(mono).is_err(),
            "{handle}: the client core refuses it"
        );
        let raw = request(&uuid::Uuid::new_v4().to_string());
        let frame = rig.attached(handle).seal_unchecked(&raw, mono).unwrap();
        rig.send_frame(handle, &frame);
        assert_eq!(
            errors(&mut rig, handle),
            [("forbidden".into(), None)],
            "{handle}"
        );
    }
}

/// A held device list (a recorded write fault, not yet reconciled): a
/// manager's `host_senders_status` on a channel admitted before the hold
/// is `busy`, `device list not reconciled`, with no state.
#[test]
fn a_held_list_answers_the_status_read_busy() {
    use crate::session_protocol::membership::{DETAIL_NOT_RECONCILED, HostFences, MembershipHost};
    let mut rig = rig();
    std::fs::write(
        &rig.pairing.fault,
        br#"{"v":1,"runtime_epoch":1,"file":"membership.json","at":1}"#,
    )
    .unwrap();
    let mut fences = HostFences::new(&mut rig.rt.host);
    let (m, _) = MembershipHost::open(&rig.pairing, &rig.journal, 2, &rig.now.host, &mut fences)
        .unwrap()
        .unwrap();
    assert!(m.held().is_some());
    rig.m = Some(m);
    let mono = rig.now.host.mono_ms;
    let (_, request) = rig.attached("ch-mac").host_senders_status(mono).unwrap();
    rig.send_frame("ch-mac", &request);
    assert_eq!(
        errors(&mut rig, "ch-mac"),
        [("busy".into(), Some(DETAIL_NOT_RECONCILED.into()))]
    );
}
