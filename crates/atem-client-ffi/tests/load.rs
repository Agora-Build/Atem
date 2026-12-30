//! `session/load-v1` through the production export: every message that reads,
//! number by number, and the reason of every one refused (the core's runner
//! is `crates/atem-client/tests/session_load.rs`).
use atem_client_ffi::load::{MachineLoad, load_read};
use serde_json::Value;

#[test]
fn shared_loads_through_the_production_binding() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../designs/protocol/fixtures/session/load-v1.json"
    ))
    .unwrap();
    let percent = |v: &Value| v.as_u64().map(|n| n as u8);
    let read = vectors["read"].as_array().unwrap();
    assert_eq!(read.len(), 5);
    for case in read {
        let data = &case["message"]["data"];
        let disks = data["disks"].as_object().unwrap().iter();
        let want = MachineLoad {
            cpu: percent(&data["cpu"]),
            cpu_long: data["cpu_long"].as_bool().unwrap(),
            memory: percent(&data["memory"]),
            disks: disks
                .map(|(sid, used)| (sid.clone(), percent(used).unwrap()))
                .collect(),
        };
        let got = load_read(case["message"].to_string());
        assert_eq!(got.unwrap_or_else(|e| panic!("{case}: {e}")), want);
    }
    let refused = vectors["refused"].as_array().unwrap();
    assert_eq!(refused.len(), 25);
    for case in refused {
        let refusal = load_read(case["message"].to_string()).unwrap_err();
        let why = format!("malformed: {}", case["why"].as_str().unwrap());
        assert_eq!(refusal.to_string(), why, "{case}");
    }

    let message = &read[0]["message"];
    let refusal = load_read(message["data"].to_string()).unwrap_err();
    assert_eq!(refusal.to_string(), "malformed: not a session message");
    let fraction = message.to_string().replace(r#""cpu":12"#, r#""cpu":12.5"#);
    assert_eq!(load_read(fraction).unwrap_err().code(), "not_strict_json");
}
