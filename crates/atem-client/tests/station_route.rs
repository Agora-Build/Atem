use atem_client::station_route::{Accepted, Message, Offer, normalize_relay};
use serde_json::{Value, json};

fn vector() -> Value {
    serde_json::from_str(include_str!(
        "../../../designs/protocol/fixtures/station-route/v1.json"
    ))
    .unwrap()
}

#[test]
fn station_route_independent_mac_vector_and_tampering() {
    let v = vector();
    let Message::Request { request, .. } =
        Message::parse(v["request"].to_string().as_bytes()).unwrap()
    else {
        panic!()
    };
    let token = v["test_session_token"].as_str().unwrap().as_bytes();
    let offer = Offer::sign(request, "https://STATION-DEV.agora.build:443/", token).unwrap();
    assert_eq!(
        Message::Offer {
            v: 1,
            offer: offer.clone()
        }
        .to_json()
        .parse::<Value>()
        .unwrap(),
        v["offer"]
    );
    offer.verify(token).unwrap();
    assert!(offer.verify(b"other-session").is_err());
    for field in [
        "relay_url",
        "id",
        "binding_id",
        "host_trust_gen",
        "account_id",
        "astation_id",
        "atem_id",
        "session_id",
        "genesis_hash",
        "route_revision",
    ] {
        let mut changed = v["offer"].clone();
        let o = &mut changed["data"]["offer"];
        match field {
            "relay_url" => o[field] = json!("https://attacker.example"),
            "id" => o["request"][field] = json!("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeef"),
            "route_revision" => o["request"][field] = json!(99),
            "host_trust_gen" => o["request"]["context"][field] = json!(99),
            "genesis_hash" => o["request"]["context"][field] = json!("34".repeat(32)),
            _ => o["request"]["context"][field] = json!("other"),
        }
        let Message::Offer { offer, .. } = Message::parse(changed.to_string().as_bytes()).unwrap()
        else {
            panic!()
        };
        assert!(offer.verify(token).is_err(), "{field}");
    }
}

#[test]
fn station_route_acceptance_authenticates_the_exact_persisted_offer() {
    let v = vector();
    let token = v["test_session_token"].as_str().unwrap().as_bytes();
    let Message::Offer { offer, .. } = Message::parse(v["offer"].to_string().as_bytes()).unwrap()
    else {
        panic!()
    };
    let accepted = Accepted::sign(offer.clone(), token).unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(
            &Message::Accepted {
                v: 1,
                accepted: accepted.clone()
            }
            .to_json()
        )
        .unwrap(),
        v["accepted"]
    );
    assert_eq!(accepted.verify(&offer, token).unwrap(), 8);
    assert!(accepted.verify(&offer, b"another-session").is_err());
    let mut other = offer.clone();
    other.request.id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeef".into();
    assert!(accepted.verify(&other, token).is_err());
    for field in ["route_revision", "proof", "offer"] {
        let mut changed = v["accepted"].clone();
        let a = &mut changed["data"]["accepted"];
        match field {
            "route_revision" => a[field] = json!(9),
            "proof" => a[field] = json!(atem_client::encoding::b64u(&[0; 32])),
            "offer" => a[field]["relay_url"] = json!("https://other.example"),
            _ => unreachable!(),
        }
        if let Ok(Message::Accepted { accepted, .. }) =
            Message::parse(changed.to_string().as_bytes())
        {
            assert!(accepted.verify(&offer, token).is_err(), "{field}");
        }
    }
}

/// An `atem_id` is ASCII only (owner decision 2026-12-16): a request
/// naming a non-ASCII one, or one outside the relay room's charset, is
/// refused.
#[test]
fn station_route_refuses_a_non_ascii_relay_id() {
    let v = vector();
    let Message::Request { request, .. } =
        Message::parse(v["request"].to_string().as_bytes()).unwrap()
    else {
        panic!()
    };
    assert!(request.validate().is_ok());
    for atem_id in [
        "\u{6211}\u{7684}\u{7535}\u{8111}-abcdef12",
        "caf\u{e9}-abcdef12",
        "host.lan-abcdef12",
        "",
    ] {
        let mut bad = request.clone();
        bad.context.atem_id = atem_id.into();
        assert_eq!(
            bad.validate(),
            Err("invalid routing context"),
            "{atem_id:?}"
        );
        assert!(
            Offer::sign(bad, "https://station-dev.agora.build", b"test-only").is_err(),
            "{atem_id:?}"
        );
    }
}

#[test]
fn station_route_strict_shapes_and_origins() {
    for url in [
        "https://station-dev.agora.build",
        "https://custom.example:8443/",
        "http://127.0.0.1:3210",
        "http://[::1]:3210",
    ] {
        assert!(normalize_relay(url).is_ok(), "{url}");
    }
    for url in [
        "http://custom.example",
        "http://localhost:3210",
        "ws://127.0.0.1",
        "https://user:secret@example.com",
        "https://example.com/path",
        "https://example.com/?token=s",
        "https://example.com/#f",
        "https://example.com\\x",
        " https://example.com",
        "https://example.com\n",
        "file:///tmp/a",
    ] {
        assert!(normalize_relay(url).is_err(), "{url}");
    }
    let original = vector()["offer"].clone();
    for mutate in [
        |v: &mut Value| {
            v["extra"] = json!(true);
        },
        |v: &mut Value| {
            v["data"]["v"] = json!(2);
        },
        |v: &mut Value| {
            v["data"]["offer"]["extra"] = json!(true);
        },
        |v: &mut Value| {
            v["data"]["offer"]["request"]["context"]["host_trust_gen"] = json!(1.0);
        },
        |v: &mut Value| {
            v["data"]["offer"]["request"]["route_revision"] = json!(9007199254740992u64);
        },
        |v: &mut Value| {
            v["data"]["offer"]["relay_url"] = json!("https://STATION-DEV.agora.build/");
        },
    ] {
        let mut v = original.clone();
        mutate(&mut v);
        assert!(Message::parse(v.to_string().as_bytes()).is_err(), "{v}");
    }
    assert!(
        Message::parse(
            br#"{"type":"stationRoute","type":"stationRoute","data":{"v":1,"op":"changed"}}"#
        )
        .is_err()
    );
    assert!(Message::parse(&vec![b' '; 4097]).is_err());
    let mut request = vector()["request"].clone();
    for field in ["account_id", "genesis_hash", "host_device_id"] {
        request["data"]["request"]["context"][field] = Value::Null;
    }
    assert!(Message::parse(request.to_string().as_bytes()).is_ok());
    request["data"]["request"]["context"]
        .as_object_mut()
        .unwrap()
        .remove("account_id");
    assert!(Message::parse(request.to_string().as_bytes()).is_err());
    let mut accepted = vector()["accepted"].clone();
    accepted["data"]["accepted"]["offer"]["proof"] = json!("invalid");
    assert!(Message::parse(accepted.to_string().as_bytes()).is_err());
}

/// The host policy's fields (session-v1 §R9.8a, removed) are gone from the
/// wire: a request's `policy_revision`, an offer's `relay_only` and an
/// acceptance's `direct_blocked` are unknown fields, refused like any
/// other (no compatibility).
#[test]
fn station_route_refuses_the_removed_policy_fields() {
    let v = vector();
    type Mutation = fn(&mut Value);
    let cases: [(&str, Mutation); 4] = [
        ("request", |m| {
            m["data"]["request"]["policy_revision"] = json!(0);
        }),
        ("offer", |m| {
            m["data"]["offer"]["relay_only"] = json!(true);
        }),
        ("offer", |m| {
            m["data"]["offer"]["request"]["policy_revision"] = json!(0);
        }),
        ("accepted", |m| {
            m["data"]["accepted"]["direct_blocked"] = json!(true);
        }),
    ];
    for (kind, mutate) in cases {
        assert!(
            Message::parse(v[kind].to_string().as_bytes()).is_ok(),
            "{kind}"
        );
        let mut message = v[kind].clone();
        mutate(&mut message);
        assert!(
            Message::parse(message.to_string().as_bytes()).is_err(),
            "{message}"
        );
    }
}

#[test]
fn station_route_requires_the_current_shared_version() {
    for version in [None, Some(0), Some(2)] {
        let mut message = vector()["offer"].clone();
        match version {
            Some(version) => message["data"]["v"] = json!(version),
            None => {
                message["data"].as_object_mut().unwrap().remove("v");
            }
        }
        assert_eq!(
            Message::parse(message.to_string().as_bytes()),
            Err(atem_client::station_route::UNSUPPORTED_VERSION)
        );
    }
}
