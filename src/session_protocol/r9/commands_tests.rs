//! The owner's commands (session-v1 R9.19) on the host's r9 side, in process:
//! the rig's real device list and session host, the relay played by the test.
use super::tests::{Rig, bot, phone};
use atem_client::connect::Event as CEvent;
use atem_client::session::commands::{COMMANDS_FEATURE, CommandsRequest};

/// The host's error to a message sent as it is (none of the client core's
/// checks).
fn error(rig: &mut Rig, handle: &str, request: &CommandsRequest) -> (String, Option<String>) {
    let mono = rig.now.host.mono_ms;
    let frame = rig
        .attached(handle)
        .seal_unchecked(&request.to_json(), mono)
        .unwrap();
    rig.send_frame(handle, &frame);
    rig.pump();
    rig.events(handle)
        .into_iter()
        .find_map(|event| match event {
            CEvent::Error(error) => Some((error.code, error.detail)),
            _ => None,
        })
        .expect("an error")
}

/// A host that doesn't list `host.commands` refuses its requests as those of
/// any feature it doesn't list; a service is refused before that.
#[test]
fn a_host_that_doesnt_list_the_feature_refuses_its_requests() {
    let mut rig = Rig::new();
    rig.link_up();
    rig.connect("ch-phone", phone());
    let features = &rig.attached("ch-phone").welcome().features;
    assert!(!features.iter().any(|f| f == COMMANDS_FEATURE));
    rig.advance(1000);
    rig.connect("ch-bot", bot());
    let id = || uuid::Uuid::new_v4().to_string();
    let session_id = "ses-aaaaaaaaaaaa".to_owned();
    for request in [
        CommandsRequest::Set { id: id(), on: None },
        CommandsRequest::Open {
            id: id(),
            session_id: Some(session_id.clone()),
        },
        CommandsRequest::Stop {
            id: id(),
            session_id: session_id.clone(),
            run_id: id(),
        },
        CommandsRequest::Read {
            id: id(),
            session_id,
            run_id: id(),
            from: 0,
        },
    ] {
        assert_eq!(
            error(&mut rig, "ch-phone", &request),
            (
                "unsupported_version".to_owned(),
                Some("host.commands is not advertised".to_owned())
            ),
            "{}",
            request.op()
        );
        assert_eq!(error(&mut rig, "ch-bot", &request).0, "forbidden");
    }
}
