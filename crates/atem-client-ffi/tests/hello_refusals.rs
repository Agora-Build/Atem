//! `r9-vectors-held-tail`'s `hello_refusals` through the production
//! export: a host's refusal of a hello (its session `error` as sent, the
//! `error_json` of `AtemError::Refused`) and the `NextStep` the connection
//! gives (`refused_next_step`): a `busy` naming a recovery is a host paired
//! during the account's recovery and waiting for it,
//! `HostWaitsForRecovery{entry_hash, effective_at}` (#234 item 2), apart
//! from this device's own `WaitForRecovery`; a `busy` carrying
//! `unknown_action` is a host whose list is held at an entry its Atem
//! doesn't know, `HostNeedsUpdate{seq, action}` (designs/projects.md §8),
//! whatever else it carries. The core's runner is
//! `crates/atem-client/tests/held_tail.rs`.
use atem_client_ffi::connection::refused_next_step;
use atem_client_ffi::error::AtemError;
use atem_client_ffi::types::NextStep;
use serde_json::Value;

fn next_of(want: &Value) -> NextStep {
    let hash = || want["entry_hash"].as_str().unwrap().to_owned();
    let at = || want["effective_at"].as_u64().unwrap();
    match want["type"].as_str().unwrap() {
        "host_waits_for_recovery" => NextStep::HostWaitsForRecovery {
            entry_hash: hash(),
            effective_at: at(),
        },
        "wait_for_recovery" => NextStep::WaitForRecovery {
            entry_hash: hash(),
            effective_at: at(),
        },
        "reconnect" => NextStep::Reconnect {
            need_before: want["need_before"].as_u64(),
        },
        "host_needs_update" => NextStep::HostNeedsUpdate {
            seq: want["seq"].as_u64().unwrap(),
            action: want["action"].as_str().unwrap().to_owned(),
        },
        "retry_later" => NextStep::RetryLater,
        "stop" => NextStep::Stop,
        other => panic!("next {other}"),
    }
}

#[test]
fn hello_refusals_through_the_production_binding() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../designs/protocol/fixtures/r9-vectors-held-tail.json"
    ))
    .unwrap();
    let cases = vectors["hello_refusals"].as_array().unwrap();
    assert_eq!(cases.len(), 20);
    let mut waits = 0;
    let mut updates = 0;
    for case in cases {
        let name = case["case"].as_str().unwrap();
        let got = refused_next_step(case["error"].to_string());
        if case["next"].is_null() {
            assert!(
                matches!(&got, Err(AtemError::Invalid { code, .. }) if code == "malformed"),
                "{name}: {got:?}"
            );
            continue;
        }
        let want = next_of(&case["next"]);
        waits += usize::from(matches!(want, NextStep::HostWaitsForRecovery { .. }));
        updates += usize::from(matches!(want, NextStep::HostNeedsUpdate { .. }));
        assert_eq!(got, Ok(want), "{name}");
    }
    assert_eq!((waits, updates), (2, 3));
    // Not a session error: refused, as the connection would refuse a first
    // record that is neither a welcome nor an error.
    for text in [
        "not json",
        r#"{"type":"session","data":{"v":1,"op":"welcome"}}"#,
        r#"{"type":"terminal","data":{}}"#,
    ] {
        assert!(
            matches!(
                refused_next_step(text.into()),
                Err(AtemError::Invalid { .. })
            ),
            "{text}"
        );
    }
}
