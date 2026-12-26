//! The `cred_requested` hints on the host's r9 side (session-v1 R9.9,
//! designs/credentials.md "Requests") in process, as `unlock_tests` has the
//! unlocks': what the third kind of episode does that the other two don't,
//! being open for longer than a hint lives.
use super::tests::Rig;
use super::*;
use crate::session_protocol::membership::r9log::{self, MAC, enc};
use atem_client::SignedObject;
use atem_client::connect::Identity;
use atem_client::credentials::request::REQUEST_LIFETIME_MS;
use atem_client::push::{
    self as cpush, CredRequestHint, CredRequestHintState, CredRequestReason, MAX_HINT_LIFETIME_MS,
    Verifier,
};

const R1: &str = "11111111-1111-4111-8111-111111111111";
/// A second custodian (a P-256 manager besides the Mac).
const KEEPER: &str = "dev-keeper";
const HOUR: u64 = 3_600_000;

fn rig() -> Rig {
    let mut rig = Rig::with(|log| {
        log.add_native(KEEPER, &["control", "manage", "view"]);
    });
    rig.link_up();
    rig
}

fn request(created_at: u64) -> CredRequest {
    CredRequest::new(CredRequest {
        request_id: R1.into(),
        reference: "FISH_AUDIO_DEMO_KEY".into(),
        why: "Run the audio test".into(),
        session_id: Some("ses-abcdefgh2345".into()),
        project_id: None,
        repo: None,
        created_at,
        expires_at: created_at + REQUEST_LIFETIME_MS,
    })
    .unwrap()
}

/// The request made at `created_at`, opened now for who isn't in `had`.
fn open(rig: &mut Rig, created_at: u64, had: &[&str]) -> Vec<String> {
    let had: Vec<String> = had.iter().map(|d| d.to_string()).collect();
    rig.with_parts(|e, p| e.episode_opened(R1, created_at, request(created_at), &had, p))
        .unwrap()
}

fn close(rig: &mut Rig, reason: CredRequestReason) {
    rig.with_parts(|e, p| e.episodes_closed::<CredRequest, _>(&[R1.to_string()], reason, p));
}

/// The hints that went to the relay since the last look, verified as a
/// custodian's app does. In the clear there is nothing of the request.
fn sent(rig: &mut Rig) -> Vec<CredRequestHint> {
    let out = rig.relay_out();
    let mut hints = Vec::new();
    for message in &out {
        let text = message.to_string();
        for secret in ["FISH", "audio", "ses-abcdefgh2345"] {
            assert!(!text.contains(secret), "{text}");
        }
        for hint in message["hints"].as_array().unwrap() {
            let object = SignedObject::parse(hint.to_string().as_bytes()).unwrap();
            let now = rig.now.host.wall_ms;
            hints.push(
                CredRequestHint::verify(&object, &rig.log.log, now, Verifier::Client).unwrap(),
            );
        }
    }
    hints
}

fn recipient(hint: &CredRequestHint) -> &str {
    match hint.state() {
        CredRequestHintState::Open { device_id, .. } => device_id,
        CredRequestHintState::Resolved { .. } => panic!("a resolved hint"),
    }
}

/// Each custodian's hint seals the request and lives 15 minutes from its
/// signing, however old the request is; the resolved one too, from the end.
#[test]
fn a_request_hints_each_custodian_for_fifteen_minutes() {
    let mut rig = rig();
    let created_at = rig.now.host.wall_ms;
    rig.advance(2 * HOUR);
    assert_eq!(open(&mut rig, created_at, &[]), [KEEPER, MAC]);
    let hints = sent(&mut rig);
    let now = rig.now.host.wall_ms;
    assert_eq!(
        hints.iter().map(recipient).collect::<Vec<_>>(),
        [KEEPER, MAC]
    );
    for hint in &hints {
        assert_eq!(hint.key().id, R1);
        assert_eq!(hint.created_at(), now);
        assert_eq!(hint.expires_at(), now + MAX_HINT_LIFETIME_MS);
        let device = recipient(hint).to_string();
        let opened = hint.open(&rig.log.keys, &enc(&device), &device).unwrap();
        assert_eq!(opened, request(created_at));
    }
    rig.relay_in(&cpush::push_ack(&[
        hints[0].identity(),
        hints[1].identity(),
    ]));
    // A custodian promoted an hour later has its own 15 minutes.
    rig.advance(HOUR);
    rig.connect("ch-mac", Identity::native(MAC, r9log::auth(MAC)));
    let promote = rig
        .log
        .set_native_roles("dev-phone", &["control", "manage", "view"]);
    super::push_tests::carry(&mut rig, "ch-mac", &promote);
    rig.advance(100);
    let hints = sent(&mut rig);
    assert_eq!(
        hints.iter().map(recipient).collect::<Vec<_>>(),
        ["dev-phone"]
    );
    let now = rig.now.host.wall_ms;
    assert_eq!(hints[0].expires_at(), now + MAX_HINT_LIFETIME_MS);

    rig.advance(1000);
    close(&mut rig, CredRequestReason::Denied);
    let hints = sent(&mut rig);
    let now = rig.now.host.wall_ms;
    assert_eq!(hints.len(), 1);
    assert_eq!(hints[0].expires_at(), now + MAX_HINT_LIFETIME_MS);
    let CredRequestHintState::Resolved { reason, .. } = hints[0].state() else {
        panic!("an open after the end")
    };
    assert_eq!(*reason, CredRequestReason::Denied);
}

/// A request opened again after the runtime started again: who had its hint
/// gets no second one, and its end is still told.
#[test]
fn a_request_opened_again_hints_nobody_twice() {
    let mut rig = rig();
    let created_at = rig.now.host.wall_ms;
    rig.advance(HOUR);
    assert_eq!(open(&mut rig, created_at, &[MAC]), [KEEPER]);
    let hints = sent(&mut rig);
    assert_eq!(hints.iter().map(recipient).collect::<Vec<_>>(), [KEEPER]);
    let delivered = |rig: &mut Rig| rig.engine.episodes_delivered::<CredRequest>();
    assert_eq!(
        delivered(&mut rig),
        [(R1.to_string(), vec![MAC.to_string()])]
    );
    rig.relay_in(&cpush::push_ack(&[hints[0].identity()]));
    let both = vec![KEEPER.to_string(), MAC.to_string()];
    assert_eq!(delivered(&mut rig), [(R1.to_string(), both)]);

    let mut rig = rig_again();
    assert!(open(&mut rig, created_at, &[MAC, KEEPER]).is_empty());
    rig.advance(10_000);
    assert!(sent(&mut rig).is_empty());
    close(&mut rig, CredRequestReason::Ended);
    let hints = sent(&mut rig);
    assert_eq!(hints.len(), 1);
    assert!(matches!(
        hints[0].state(),
        CredRequestHintState::Resolved {
            reason: CredRequestReason::Ended,
            ..
        }
    ));
}

/// The rig an hour on, as a runtime that started again has it.
fn rig_again() -> Rig {
    let mut rig = rig();
    rig.advance(HOUR);
    rig
}

/// A hint the relay never acknowledged waits no longer than its own window
/// and 300 s, though its request is open for hours yet; a request that ended
/// is forgotten with its resolved hint.
#[test]
fn a_hint_waits_no_longer_than_its_window() {
    let mut rig = rig();
    let created_at = rig.now.host.wall_ms;
    open(&mut rig, created_at, &[]);
    let waiting = |rig: &Rig| rig.engine.push_status(rig.now.host.wall_ms);
    let tracked = |rig: &mut Rig| rig.engine.episodes_delivered::<CredRequest>().len();
    let window = MAX_HINT_LIFETIME_MS + 300_000;
    rig.advance(window - 1);
    assert_eq!(waiting(&rig).oldest_ms, Some(window - 1));
    rig.advance(1);
    assert_eq!((waiting(&rig).pending, waiting(&rig).oldest_ms), (0, None));
    assert_eq!(tracked(&mut rig), 1, "still open");
    close(&mut rig, CredRequestReason::Approved);
    rig.advance(window - 1);
    assert_eq!(tracked(&mut rig), 1, "its resolved hint waits");
    rig.advance(1);
    assert_eq!(tracked(&mut rig), 0);
}
