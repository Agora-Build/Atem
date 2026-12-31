//! The owner's commands (session-v1 R9.19) on the host's r9 side, in process:
//! the rig's real device list and session host, the relay played by the test.
//! What the runtime does with them is in `runtime/command_pass_tests.rs`.
use super::tests::{Rig, bot, phone};
use atem_client::connect::Event as CEvent;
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
    let forbidden = ("forbidden".to_owned(), Some("needs control".to_owned()));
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
    assert!(rig.engine.take_command_calls().is_empty());
}
