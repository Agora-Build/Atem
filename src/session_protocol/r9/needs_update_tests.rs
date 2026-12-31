//! A host held at an action its build doesn't know (designs/groups.md §8)
//! and r9 admission, in process: the engine with the real device list, the
//! real session host, and clients that are the shared core. Every `hello`
//! is refused `busy`, "this host needs an update", naming the entry, after
//! its carriage; a channel open when the hold begins closes with the same
//! refusal; no push hint is signed while it lasts.
use super::envelope::{self, Event};
use super::tests::{PGEN, Rig, SID, phone};
use super::*;
use crate::session_protocol::membership::r9log::{self, MAC};
use crate::session_protocol::membership::{HostFences, NEEDS_UPDATE_HELD};
use atem_client::connect::{Event as CEvent, Identity, NextStep};
use atem_client::membership::UnknownAction;
use atem_client::session::r9::HOST_NEEDS_UPDATE;
use serde_json::{Value, json};

/// The action no build knows.
const ARCHIVE: &str = "group_archive";

/// An entry of [`ARCHIVE`] on the rig's head, signed by the Mac (a manager
/// in effect), and where a verifier holds at it.
fn unknown(rig: &Rig) -> (Value, UnknownAction) {
    let at = UnknownAction {
        seq: rig.log.log.head().seq + 1,
        action: ARCHIVE.into(),
    };
    (rig.log.unknown_action(MAC, ARCHIVE), at)
}

/// The host reads `entry` as its own fetch from the Station hands it over.
fn fetched(rig: &mut Rig, entry: &Value) {
    let entry = StrictValue::parse(entry.to_string().as_bytes(), usize::MAX).unwrap();
    let now = rig.now.host.clone();
    let m = rig.m.as_mut().unwrap();
    let mut fences = HostFences::new(&mut rig.rt.host);
    m.apply_carriage(&[entry], &now, &mut fences);
}

fn held_at(rig: &Rig) -> Option<UnknownAction> {
    rig.m.as_ref().unwrap().needs_update().cloned()
}

/// A member's `hello` on a held host: `busy`, "this host needs an update",
/// with `unknown_action`, which the client's connection reads as the host
/// needing an update (`NextStep::HostNeedsUpdate`); a service's and the
/// manager's the same. Nothing is admitted and the head stays.
#[test]
fn a_hello_on_a_held_host_is_busy_and_names_the_entry() {
    let mut rig = Rig::new();
    rig.link_up();
    let head = rig.m.as_ref().unwrap().head();
    let (entry, at) = unknown(&rig);
    fetched(&mut rig, &entry);
    assert_eq!(held_at(&rig), Some(at.clone()));
    for (handle, identity) in [
        ("ch-phone", phone()),
        ("ch-mac", Identity::native(MAC, r9log::auth(MAC))),
        ("ch-bot", super::tests::bot()),
    ] {
        rig.connect(handle, identity);
        let (code, detail) = rig.refused(handle);
        assert_eq!(
            (code.as_str(), detail.as_deref()),
            ("busy", Some(HOST_NEEDS_UPDATE)),
            "{handle}"
        );
        assert_eq!(
            rig.next_steps[handle],
            NextStep::HostNeedsUpdate {
                seq: at.seq,
                action: ARCHIVE.into(),
            },
            "{handle}"
        );
        rig.advance(1000);
    }
    assert_eq!(rig.engine.status().attachments, 0);
    assert_eq!(rig.m.as_ref().unwrap().head(), head);
    assert_eq!(held_at(&rig), Some(at));
}

/// A carriage on an open channel that reaches the unknown action: the hold
/// begins, and the channel that was open closes with the refusal a `hello`
/// gets. Nobody is fenced; every later `hello` is refused.
#[test]
fn a_carriage_that_begins_the_hold_closes_the_open_channels_with_the_refusal() {
    let mut rig = Rig::new();
    rig.link_up();
    let (entry, at) = unknown(&rig);
    // The phone is attached; it then carries the entry on its channel, as
    // a client of a later build would.
    rig.connect("ch-phone", phone());
    rig.attached("ch-phone");
    assert_eq!(rig.engine.status().attachments, 1);
    rig.stalled = true;
    rig.send(
        "ch-phone",
        &json!({"type": "session", "data": {"v": 1, "op": "membership",
            "id": uuid::Uuid::new_v4().to_string(), "entries": [entry]}}),
    );
    assert_eq!(held_at(&rig), Some(at.clone()));
    // Its last record is the refusal, then the envelope's close.
    let mut sent = Vec::new();
    rig.engine.flush(&mut |text| {
        sent.push(text);
        true
    });
    let mono = rig.now.host.mono_ms;
    let mut events = Vec::new();
    let mut closed = None;
    for text in sent {
        match envelope::parse(&text).expect("Atem sends valid envelopes") {
            Event::Frame { channel, frame } => {
                assert_eq!(channel, "ch-phone");
                events.extend(rig.attached("ch-phone").on_frame(&frame, mono).unwrap());
            }
            Event::Close { channel, reason } => closed = Some((channel, reason)),
            Event::Open { .. } => panic!("Atem never opens"),
        }
    }
    let refusal = events
        .iter()
        .rev()
        .find_map(|e| match e {
            CEvent::Error(e) | CEvent::Fenced(e) => Some(e.clone()),
            _ => None,
        })
        .expect("the refusal");
    assert_eq!(
        (refusal.code.as_str(), refusal.detail.as_deref()),
        ("busy", Some(HOST_NEEDS_UPDATE))
    );
    assert_eq!(refusal.unknown_action, Some(at.clone()));
    assert_eq!(
        closed,
        Some(("ch-phone".to_string(), Some("closed".to_string())))
    );
    rig.stalled = false;
    rig.pump();
    assert_eq!(rig.engine.status().attachments, 0);
    rig.advance(1000);
    rig.connect("ch-again", phone());
    assert_eq!(
        rig.refused("ch-again"),
        ("busy".to_string(), Some(HOST_NEEDS_UPDATE.to_string()))
    );
}

/// No push hint while held: an approval opened then signs nothing, and
/// the engine says why.
#[test]
fn a_held_host_signs_no_push_hint() {
    let mut rig = Rig::new();
    rig.link_up();
    let (entry, _) = unknown(&rig);
    fetched(&mut rig, &entry);
    // The session host opens an approval, as the runtime's worker report
    // does; its push effect reaches the engine.
    let info = crate::session_protocol::host::ApprovalInfo {
        tool: "Bash".into(),
        summary: "ls".into(),
        always_rules: Vec::new(),
        ..Default::default()
    };
    let (opened, fx) =
        rig.rt
            .host
            .open_approval_at(SID, PGEN, info, rig.now.mono, rig.now.host.wall_ms);
    opened.expect("an approval");
    rig.rt.apply(fx);
    rig.route();
    rig.advance(10_000);
    assert!(rig.relay_out().is_empty(), "held: no hint");
    assert_eq!(
        rig.engine.push_status(rig.now.host.wall_ms).suppressed,
        Some(NEEDS_UPDATE_HELD)
    );
}
