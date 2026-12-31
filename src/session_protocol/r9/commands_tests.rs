//! The owner's commands (session-v1 R9.19) on the host's r9 side, in process:
//! the rig's real device list and session host, the relay played by the test.
//! What the runtime does with them is in `runtime/command_pass_tests.rs`.
use super::tests::{Rig, bot, phone};
use crate::session_protocol::membership::r9log::{MAC, auth};
use atem_client::KeyProvider;
use atem_client::connect::{Event as CEvent, Identity};
use atem_client::session::commands::{COMMANDS_FEATURE, CommandsRequest};
use serde_json::{Value, json};

/// A message as it is: none of the client core's checks.
fn send(rig: &mut Rig, handle: &str, request: &Value) {
    let mono = rig.now.host.mono_ms;
    let frame = rig.attached(handle).seal_unchecked(request, mono).unwrap();
    rig.send_frame(handle, &frame);
    rig.pump();
}

/// The host's error to `request`: its code and detail.
fn error(rig: &mut Rig, handle: &str, request: &Value) -> (String, Option<String>) {
    send(rig, handle, request);
    let error = rig
        .events(handle)
        .into_iter()
        .find_map(|event| match event {
            CEvent::Error(error) => Some((error.code, error.detail)),
            _ => None,
        });
    error.expect("an error")
}

/// Every host lists `host.commands`. A request reaches the runtime from a
/// device with `control`, read strictly; everyone else is refused before it
/// is read.
#[test]
fn a_devices_request_reaches_the_runtime() {
    let mut rig = Rig::new();
    rig.link_up();
    rig.connect("ch-phone", phone());
    let features = &rig.attached("ch-phone").welcome().features;
    assert!(features.iter().any(|f| f == COMMANDS_FEATURE));
    rig.advance(1000);
    rig.connect("ch-bot", bot());
    let id = || uuid::Uuid::new_v4().to_string();
    let open = CommandsRequest::Open {
        id: id(),
        session_id: Some("ses-aaaaaaaaaaaa".into()),
    };
    let mut damaged = open.to_json();
    damaged["id"] = json!(id());
    damaged["more"] = json!(1);
    let forbidden = ("forbidden".to_owned(), None);
    for request in [&open.to_json(), &damaged] {
        assert_eq!(error(&mut rig, "ch-bot", request), forbidden);
    }
    assert_eq!(error(&mut rig, "ch-phone", &damaged).0, "invalid_request");
    assert!(rig.engine.take_command_calls().is_empty());

    send(&mut rig, "ch-phone", &open.to_json());
    let calls = rig.engine.take_command_calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(
        (&*calls[0].device_id, &calls[0].request),
        ("dev-phone", &open)
    );
    assert_eq!(calls[0].elapsed_ms, 1000, "since its channel's welcome");
    assert!(rig.engine.take_command_calls().is_empty());
}

/// At most 64 requests wait for the runtime. What stops a command always gets
/// a place, and takes none, and a verified statement gets one: once it came it
/// counts, so the runtime has to know it.
#[test]
fn a_stop_and_a_statement_wait_for_no_place() {
    let mut rig = Rig::new();
    rig.link_up();
    rig.connect("ch-phone", phone());
    rig.advance(1000);
    let mac = Identity::native(MAC, auth(MAC));
    rig.connect("ch-mac", mac);
    let id = || uuid::Uuid::new_v4().to_string();
    let open = || CommandsRequest::Open {
        id: id(),
        session_id: None,
    };
    let stop = CommandsRequest::Stop {
        id: id(),
        session_id: "ses-aaaaaaaaaaaa".into(),
        run_id: id(),
    };
    for _ in 0..63 {
        send(&mut rig, "ch-phone", &open().to_json());
    }
    send(&mut rig, "ch-phone", &stop.to_json());
    send(&mut rig, "ch-phone", &open().to_json());
    let refused = error(&mut rig, "ch-phone", &open().to_json());
    assert_eq!(refused, ("busy".to_owned(), None));
    send(&mut rig, "ch-phone", &stop.to_json());
    let list = rig.log.log.clone();
    let mono = rig.now.host.mono_ms;
    let on = rig.attached("ch-mac").commands_on_request(&list, mono);
    let on = on.unwrap();
    let signature = rig.log.keys.sign(&auth(MAC), on.signing_input()).unwrap();
    let on = CommandsRequest::Set {
        id: id(),
        on: Some(on.finish(&signature).unwrap()),
    };
    send(&mut rig, "ch-mac", &on.to_json());
    let calls = rig.engine.take_command_calls();
    assert_eq!(calls.len(), 67);
    assert_eq!((&calls[65].request, &calls[66].request), (&stop, &on));
}
