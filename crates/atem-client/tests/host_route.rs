//! The host route proof (§R9.7b) beyond the shared vectors: a fresh
//! challenge round trip, the challenge's own refusals, a frozen verifier,
//! the builder's bounds, and a removed host's proof (`designs/projects.md`
//! §10) checked in the route proof's own order. Every proof refusal has a
//! vector (`r9-vectors-host-route`, run by `vectors.rs`).
mod support;

use atem_client::encoding::{Hash32, b64u};
use atem_client::host_route::{
    HostChallenge, HostRouteBody, HostRouteRefusal, MAX_ID_BYTES, RemovedHostRoute,
    host_route_message, sign_host_route, verify_host_route, verify_host_route_message,
    verify_removed_host_route,
};
use atem_client::membership::{Entry, Head, Membership};
use atem_client::{KeyId, SignedObject};
use serde_json::json;
use support::*;

const ATEM_ID: &str = "hosta-0000000-1a2b3c4d";

fn log_l(v: &Vectors, clock: &Clock) -> Membership {
    let entries = v.entries(&["E1", "E2", "E3", "E4", "E5", "E6"]);
    Membership::verify_chain(ACCOUNT, &v.hash("E1"), &entries, &clock.now)
        .unwrap()
        .membership
}

fn host_a() -> KeyId {
    KeyId::new("host-a/host_key")
}

/// Log L followed by the host-route vectors' own entries named by `more`
/// (`H7_remove_host`: host-a removed at seq 7).
fn log_with(v: &Vectors, clock: &Clock, more: &[&str]) -> Membership {
    let file = load("r9-vectors-host-route");
    let mut entries = v.entries(&["E1", "E2", "E3", "E4", "E5", "E6"]);
    for label in more {
        let vector = file["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["label"] == *label)
            .unwrap_or_else(|| panic!("no entry {label}"));
        entries.push(Entry::from_strict(&strict(&vector["entry"])).unwrap());
    }
    Membership::verify_chain(ACCOUNT, &v.hash("E1"), &entries, &clock.now)
        .unwrap()
        .membership
}

#[test]
fn a_fresh_challenge_round_trips_through_the_relay_message() {
    let (v, book, clock) = (Vectors::load(), Book::load(), Clock::at(1_793_264_000_000));
    let log = log_l(&v, &clock);
    let challenge = HostChallenge::new("astation-test-1");
    let wire = challenge.to_json().to_string();
    let read = HostChallenge::parse(wire.as_bytes()).unwrap();
    assert_eq!(read, challenge);
    let body = HostRouteBody::at(&log, "host-a", ATEM_ID, &read);
    let proof = sign_host_route(&book.provider, &host_a(), &body).unwrap();
    let message = host_route_message(&proof).to_string();
    let route = verify_host_route_message(
        &log,
        message.as_bytes(),
        &challenge.nonce,
        "astation-test-1",
        ATEM_ID,
    )
    .unwrap();
    assert_eq!(route.host_id, "host-a");
    assert_eq!(route.head, log.head());
    // A second challenge never accepts the first one's proof.
    let next = HostChallenge::new("astation-test-1");
    assert_ne!(next.nonce, challenge.nonce);
    assert_eq!(
        verify_host_route_message(
            &log,
            message.as_bytes(),
            &next.nonce,
            "astation-test-1",
            ATEM_ID
        ),
        Err(HostRouteRefusal::NonceMismatch)
    );
    // The proof alone verifies the same.
    let proof_json = proof.to_json().to_string();
    assert_eq!(
        verify_host_route(
            &log,
            proof_json.as_bytes(),
            &challenge.nonce,
            "astation-test-1",
            ATEM_ID
        ),
        Ok(route)
    );
}

#[test]
fn a_challenge_is_exactly_its_fields() {
    let nonce = b64u(&[7u8; 32]);
    let ok = json!({"type": "relay", "op": "host_challenge", "v": 1, "nonce": nonce, "room": "r"});
    assert!(HostChallenge::parse(ok.to_string().as_bytes()).is_ok());
    let long_room = "r".repeat(MAX_ID_BYTES + 1);
    let short_nonce = b64u(&[7u8; 31]);
    let bad = [
        json!({"type": "relay", "op": "host_challenge", "v": 1, "nonce": nonce, "room": "r", "x": 1}),
        json!({"type": "relay", "op": "host_challenge", "v": 1, "nonce": nonce}),
        json!({"type": "relay", "op": "host_challenge", "v": 2, "nonce": nonce, "room": "r"}),
        json!({"type": "relay", "op": "host_route", "v": 1, "nonce": nonce, "room": "r"}),
        json!({"type": "session", "op": "host_challenge", "v": 1, "nonce": nonce, "room": "r"}),
        json!({"type": "relay", "op": "host_challenge", "v": 1, "nonce": short_nonce, "room": "r"}),
        json!({"type": "relay", "op": "host_challenge", "v": 1, "nonce": "not b64u!", "room": "r"}),
        json!({"type": "relay", "op": "host_challenge", "v": 1, "nonce": nonce, "room": ""}),
        json!({"type": "relay", "op": "host_challenge", "v": 1, "nonce": nonce, "room": long_room}),
        json!({"type": "relay", "op": "host_challenge", "v": 1, "nonce": nonce, "room": 5}),
    ];
    for message in bad {
        assert!(
            matches!(
                HostChallenge::parse(message.to_string().as_bytes()),
                Err(HostRouteRefusal::Malformed(_))
            ),
            "{message}"
        );
    }
    let dup = format!(
        r#"{{"type":"relay","op":"host_challenge","v":1,"nonce":"{nonce}","room":"r","room":"s"}}"#
    );
    assert!(HostChallenge::parse(dup.as_bytes()).is_err());
    let huge = format!(
        r#"{{"type":"relay","op":"host_challenge","v":1,"nonce":"{nonce}","room":"{}"}}"#,
        "r".repeat(20_000)
    );
    assert_eq!(
        HostChallenge::parse(huge.as_bytes()),
        Err(HostRouteRefusal::Malformed("too large"))
    );
}

#[test]
fn a_frozen_verifier_restores_no_route() {
    let (v, book, clock) = (Vectors::load(), Book::load(), Clock::at(1_793_264_000_000));
    let log = log_l(&v, &clock);
    let challenge = HostChallenge::new("astation-test-1");
    let proof = sign_host_route(
        &book.provider,
        &host_a(),
        &HostRouteBody::at(&log, "host-a", ATEM_ID, &challenge),
    )
    .unwrap();
    // C6_mac conflicts with E6 and is signed by a manager: a freeze.
    let frozen = log.evaluate(&[strict(v.wire("C6_mac"))], &clock.now).next;
    assert!(frozen.frozen().is_some());
    let message = host_route_message(&proof).to_string();
    assert_eq!(
        verify_host_route_message(
            &frozen,
            message.as_bytes(),
            &challenge.nonce,
            "astation-test-1",
            ATEM_ID
        ),
        Err(HostRouteRefusal::Frozen)
    );
}

/// A removed host's proof (`designs/projects.md` §10): the route proof's
/// checks in its order with its codes, the host's standing apart. Each
/// proof here has two faults that sit side by side in the order, and gets
/// the earlier one's code; where the host's standing isn't one of the two,
/// the relay's verifier gives a current host's proof of the same faults the
/// same code.
#[test]
fn a_removed_hosts_proof_is_refused_in_the_route_proofs_order() {
    const ROOM: &str = "astation-test-1";
    let (v, book, clock) = (Vectors::load(), Book::load(), Clock::at(1_793_264_000_000));
    let current = log_l(&v, &clock);
    let removed = log_with(&v, &clock, &["H7_remove_host"]);
    assert!(removed.host("host-a").is_none() && removed.removed_host("host-a").is_some());
    let frozen = removed
        .evaluate(&[strict(v.wire("C6_mac"))], &clock.now)
        .next;
    assert!(frozen.frozen().is_some());
    let challenge = HostChallenge::new(ROOM);
    let host_evil = KeyId::new("host-evil/host_key");

    // host-a's body at E6 with `change` applied, signed by `key`.
    let proof = |change: &dyn Fn(&mut HostRouteBody), key: &KeyId| -> Vec<u8> {
        let mut body = HostRouteBody::at(&current, "host-a", ATEM_ID, &challenge);
        change(&mut body);
        sign_host_route(&book.provider, key, &body)
            .unwrap()
            .to_json()
            .to_string()
            .into_bytes()
    };
    let as_removed = |log: &Membership, proof: &[u8]| {
        verify_removed_host_route(log, proof, &challenge.nonce, ROOM, ATEM_ID).map_err(|e| e.code())
    };
    let as_current = |proof: &[u8]| {
        verify_host_route(&current, proof, &challenge.nonce, ROOM, ATEM_ID).map_err(|e| e.code())
    };
    let beyond = |body: &mut HostRouteBody| {
        body.head = Head {
            seq: 99,
            hash: Hash32::from_hex(&"ab".repeat(32)).unwrap(),
        }
    };
    let off_chain = |body: &mut HostRouteBody| body.head.hash = v.hash("C6_mac");
    let old_nonce = |body: &mut HostRouteBody| body.nonce = [9u8; 32];
    let other_room = |body: &mut HostRouteBody| body.room = "astation-other".into();
    let other_atem = |body: &mut HostRouteBody| body.atem_id = "other-atem-00000000".into();

    // The proof alone, with no fault: host-a at its trust generation 1,
    // removed at seq 7; a current host's is refused, and so is the removed
    // host's by the relay's verifier.
    let good = proof(&|_| {}, &host_a());
    assert_eq!(
        verify_removed_host_route(&removed, &good, &challenge.nonce, ROOM, ATEM_ID),
        Ok(RemovedHostRoute {
            host_id: "host-a".into(),
            host_trust_gen: 1,
            removed_at_seq: 7,
        })
    );
    assert_eq!(as_removed(&current, &good), Err("unknown_host"));
    assert_eq!(
        verify_host_route(&removed, &good, &challenge.nonce, ROOM, ATEM_ID).map_err(|e| e.code()),
        Err("unknown_host")
    );
    assert!(as_current(&good).is_ok());

    // malformed, then frozen: another signed type, on a frozen list.
    let other_type = atem_client::SignedObject::sign(
        &book.provider,
        &host_a(),
        json!({"type": "atem-seen", "v": 1, "x": "y"}),
    )
    .unwrap()
    .to_json()
    .to_string()
    .into_bytes();
    assert_eq!(as_removed(&frozen, &other_type), Err("malformed"));
    // frozen, then wrong_account.
    let other_account = proof(&|b| b.account_id = "acct-other".into(), &host_a());
    assert_eq!(as_removed(&frozen, &other_account), Err("frozen"));
    assert_eq!(as_removed(&frozen, &good), Err("frozen"));
    // wrong_account, then unknown_host: another account, by a host the
    // list never held.
    let both = proof(
        &|b| {
            b.account_id = "acct-other".into();
            b.host_id = "host-evil".into();
        },
        &host_evil,
    );
    assert_eq!(as_removed(&removed, &both), Err("wrong_account"));
    // unknown_host, then bad_signature: a current host's body under
    // another host's key; a host never added, whatever signed.
    let wrong_key = proof(&|_| {}, &host_evil);
    assert_eq!(as_removed(&current, &wrong_key), Err("unknown_host"));
    let never = proof(&|b| b.host_id = "host-evil".into(), &host_evil);
    assert_eq!(as_removed(&removed, &never), Err("unknown_host"));
    // bad_signature, then stale_log.
    let both = proof(&beyond, &host_evil);
    assert_eq!(as_removed(&removed, &both), Err("bad_signature"));
    assert_eq!(as_current(&both), Err("bad_signature"));
    // stale_log, then nonce_mismatch (a head is beyond the list or on it,
    // never both: `fork` follows `stale_log` with no proof holding the two).
    let both = proof(
        &|b| {
            beyond(b);
            old_nonce(b)
        },
        &host_a(),
    );
    assert_eq!(as_removed(&removed, &both), Err("stale_log"));
    assert_eq!(as_current(&both), Err("stale_log"));
    // fork, then nonce_mismatch.
    let both = proof(
        &|b| {
            off_chain(b);
            old_nonce(b)
        },
        &host_a(),
    );
    assert_eq!(as_removed(&removed, &both), Err("fork"));
    assert_eq!(as_current(&both), Err("fork"));
    // nonce_mismatch, then room_mismatch.
    let both = proof(
        &|b| {
            old_nonce(b);
            other_room(b)
        },
        &host_a(),
    );
    assert_eq!(as_removed(&removed, &both), Err("nonce_mismatch"));
    assert_eq!(as_current(&both), Err("nonce_mismatch"));
    // room_mismatch, then atem_id_mismatch.
    let both = proof(
        &|b| {
            other_room(b);
            other_atem(b)
        },
        &host_a(),
    );
    assert_eq!(as_removed(&removed, &both), Err("room_mismatch"));
    assert_eq!(as_current(&both), Err("room_mismatch"));
    // atem_id_mismatch alone, the last.
    let last = proof(&other_atem, &host_a());
    assert_eq!(as_removed(&removed, &last), Err("atem_id_mismatch"));
    assert_eq!(as_current(&last), Err("atem_id_mismatch"));
}

/// The removing entry is the host's newest `remove_host`: a host removed,
/// added again and removed again is named at its second removal, with the
/// trust generation of the `add_host` between them, and only that
/// `add_host`'s key signs for it.
#[test]
fn a_host_removed_twice_is_named_at_its_newest_removal() {
    use atem_client::membership::{Action, sign_entry};
    const ROOM: &str = "astation-test-1";
    let (v, book, clock) = (Vectors::load(), Book::load(), Clock::at(1_793_264_000_000));
    let readded = log_with(&v, &clock, &["H7_remove_host", "H8_readd_host_a"]);
    assert_eq!(readded.host("host-a").unwrap().host_trust_gen, 2);
    let body = readded.draft(
        "dev-mac",
        1_792_400_009_000,
        &Action::RemoveHost {
            host_id: "host-a".into(),
        },
    );
    let again = sign_entry(&book.provider, &KeyId::new("dev-mac/auth"), body).unwrap();
    let mut entries = readded.entries().to_vec();
    entries.push(again);
    let twice = Membership::verify_chain(ACCOUNT, &v.hash("E1"), &entries, &clock.now)
        .unwrap()
        .membership;
    assert_eq!(twice.head().seq, 9);
    let challenge = HostChallenge::new(ROOM);
    let signed = |key: &str| {
        let body = HostRouteBody::at(&readded, "host-a", ATEM_ID, &challenge);
        sign_host_route(&book.provider, &KeyId::new(key), &body)
            .unwrap()
            .to_json()
            .to_string()
            .into_bytes()
    };
    // H8_readd_host_a names host-evil's key at trust generation 2.
    assert_eq!(
        verify_removed_host_route(
            &twice,
            &signed("host-evil/host_key"),
            &challenge.nonce,
            ROOM,
            ATEM_ID
        ),
        Ok(RemovedHostRoute {
            host_id: "host-a".into(),
            host_trust_gen: 2,
            removed_at_seq: 9,
        })
    );
    assert_eq!(
        verify_removed_host_route(
            &twice,
            &signed("host-a/host_key"),
            &challenge.nonce,
            ROOM,
            ATEM_ID
        ),
        Err(HostRouteRefusal::BadSignature)
    );
}

#[test]
fn the_builder_refuses_ids_outside_their_bounds_and_signs_nothing_else() {
    let (v, book, clock) = (Vectors::load(), Book::load(), Clock::at(1_793_264_000_000));
    let log = log_l(&v, &clock);
    let challenge = HostChallenge::new("astation-test-1");
    for atem_id in [String::new(), "a".repeat(MAX_ID_BYTES + 1)] {
        let body = HostRouteBody::at(&log, "host-a", &atem_id, &challenge);
        assert!(sign_host_route(&book.provider, &host_a(), &body).is_err());
    }
    // Another signed type in a host_route message is refused as such.
    let seen_like = SignedObject::sign(
        &book.provider,
        &host_a(),
        json!({"type": "atem-seen", "v": 1, "x": "y"}),
    )
    .unwrap();
    let message = host_route_message(&seen_like).to_string();
    assert_eq!(
        verify_host_route_message(
            &log,
            message.as_bytes(),
            &challenge.nonce,
            "astation-test-1",
            ATEM_ID
        ),
        Err(HostRouteRefusal::Malformed("type"))
    );
}

#[test]
fn every_refusal_code_is_a_reply_code_and_replies_round_trip() {
    use atem_client::host_route::{HostRoute, REFUSAL_CODES, RelayReply};
    let all = [
        HostRouteRefusal::Malformed("x"),
        HostRouteRefusal::Frozen,
        HostRouteRefusal::WrongAccount,
        HostRouteRefusal::UnknownHost,
        HostRouteRefusal::BadSignature,
        HostRouteRefusal::StaleLog,
        HostRouteRefusal::Fork,
        HostRouteRefusal::NonceMismatch,
        HostRouteRefusal::RoomMismatch,
        HostRouteRefusal::AtemIdMismatch,
    ];
    assert_eq!(all.each_ref().map(|r| r.code()), REFUSAL_CODES);
    for refusal in &all {
        let reply = RelayReply::refused(refusal);
        let text = reply.to_json().to_string();
        assert_eq!(RelayReply::parse(text.as_bytes()), Some(Ok(reply)));
    }
    let (v, clock) = (Vectors::load(), Clock::at(1_793_264_000_000));
    let log = log_l(&v, &clock);
    let ok = RelayReply::ok(&HostRoute {
        host_id: "host-a".into(),
        head: log.head(),
    });
    let text = ok.to_json().to_string();
    assert_eq!(RelayReply::parse(text.as_bytes()), Some(Ok(ok)));
    // Other relay messages are none of these.
    assert_eq!(
        RelayReply::parse(br#"{"type":"relay","op":"push_ack","acks":[]}"#),
        None
    );
}

/// One kind of proof: the relay's. The proxy kind a Station's challenge
/// through Astation's `:8080` used to get (`atem-host-route-proxy`) is
/// gone (a paired host connects only through the relay, owner decision
/// 2026-12-20; Astation dropped its proxy, #234 7879564098): a body of
/// that type is no signed object the core reads, so every verifier
/// refuses it as `malformed` (its type), as it refuses any unknown type.
#[test]
fn a_proof_of_the_retired_proxy_type_is_refused_as_malformed() {
    use atem_client::SignLabel;
    let (v, book, clock) = (Vectors::load(), Book::load(), Clock::at(1_793_264_000_000));
    let log = log_l(&v, &clock);
    let challenge = HostChallenge::new("astation-test-1");
    let body = HostRouteBody::at(&log, "host-a", ATEM_ID, &challenge);
    let relay = sign_host_route(&book.provider, &host_a(), &body).unwrap();
    assert_eq!(relay.label(), SignLabel::HostRoute);
    assert_eq!(relay.body()["type"], "atem-host-route");
    assert_eq!(SignLabel::of_body_type("atem-host-route-proxy"), None);
    let mut proxy = host_route_message(&relay);
    proxy["proof"]["body"]["type"] = json!("atem-host-route-proxy");
    assert_eq!(
        verify_host_route_message(
            &log,
            proxy.to_string().as_bytes(),
            &challenge.nonce,
            "astation-test-1",
            ATEM_ID
        ),
        Err(HostRouteRefusal::Malformed("type"))
    );
    assert_eq!(
        verify_host_route(
            &log,
            proxy["proof"].to_string().as_bytes(),
            &challenge.nonce,
            "astation-test-1",
            ATEM_ID
        ),
        Err(HostRouteRefusal::Malformed("type"))
    );
}

/// `service_suspended` (the delegated host-work design III.5; its `text`
/// and the disclosure order are Atem's proposal, #120 7207832274, agreed
/// with Astation, #120 7212501350 and 7213560895): a Station's refusal of a
/// proof that verified, not a verifier code. It carries a required `text`
/// (1 to 256 bytes of UTF-8, no Cc, Cf, Zl or Zp), and a verifier code
/// carries none.
#[test]
fn a_service_suspended_refusal_carries_its_text_and_is_no_verifier_code() {
    use atem_client::host_route::{
        MAX_SERVICE_TEXT_BYTES, REFUSAL_CODES, RelayReply, SERVICE_SUSPENDED,
        STATION_REFUSAL_CODES, service_text_ok,
    };
    let text = "service suspended: account disabled at Agora.Build";
    let reply = RelayReply::suspended(text).unwrap();
    assert_eq!(
        reply,
        RelayReply::Suspended {
            text: text.to_owned()
        }
    );
    assert_eq!(
        reply.to_json(),
        json!({"type": "relay", "op": "host_route_refused", "v": 1,
               "code": "service_suspended", "text": text})
    );
    let wire = reply.to_json().to_string();
    assert_eq!(RelayReply::parse(wire.as_bytes()), Some(Ok(reply)));
    // A Station's code, never the verifier's.
    assert_eq!(STATION_REFUSAL_CODES, [SERVICE_SUSPENDED]);
    assert!(!REFUSAL_CODES.contains(&SERVICE_SUSPENDED));

    // The text's grammar: bytes, not characters.
    assert_eq!(MAX_SERVICE_TEXT_BYTES, 256);
    assert!(service_text_ok("x"));
    assert!(service_text_ok(&"a".repeat(256)));
    assert!(!service_text_ok(&"a".repeat(257)));
    assert!(service_text_ok(&"é".repeat(128)));
    assert!(!service_text_ok(&format!("{}a", "é".repeat(128))));
    assert!(service_text_ok("服务已暂停: 账户已停用"));
    for bad in [
        "",
        "a\u{1b}[31mred",
        "a\u{0}b",
        "line\nbreak",
        "a\tb",
        "a\u{7f}b",
        "a\u{85}b",
        "a\u{202e}b",
        "a\u{200b}b",
        "\u{feff}a",
        "a\u{2028}b",
        "a\u{2029}b",
    ] {
        assert!(!service_text_ok(bad), "{bad:?}");
        assert!(RelayReply::suspended(bad).is_err(), "{bad:?}");
    }

    // Read strictly: per code, exactly its fields.
    let refused =
        |fields: &str| format!(r#"{{"type":"relay","op":"host_route_refused","v":1,{fields}}}"#);
    for bad in [
        refused(r#""code":"service_suspended""#),
        refused(r#""code":"service_suspended","text":"""#),
        refused(&format!(
            r#""code":"service_suspended","text":"{}""#,
            "a".repeat(257)
        )),
        refused(r#""code":"service_suspended","text":"a\u001bb""#),
        refused(&format!(
            r#""code":"service_suspended","text":"a{}b""#,
            '\u{202e}'
        )),
        refused(&format!(
            r#""code":"service_suspended","text":"a{}b""#,
            '\u{2028}'
        )),
        refused(r#""code":"service_suspended","text":7"#),
        refused(r#""code":"stale_log","text":"service suspended""#),
        refused(r#""code":"service_suspended","text":"t","extra":1"#),
        refused(r#""code":"service_suspended","text":"t","text":"u""#),
    ] {
        let parsed = RelayReply::parse(bad.as_bytes());
        assert!(
            matches!(parsed, Some(Err(ref e)) if e.code() == "malformed"),
            "{bad}: {parsed:?}"
        );
    }
}

/// A Station's text must be nonblank (Astation's item 3, #120 7213560895):
/// a text of nothing but White_Space (Unicode 18.0.0, the framing module's
/// table) is refused as an empty one is, by both readers and both builders
/// (the route refusal and the open-link notice). The new refusal is the
/// all-Zs case: the other White_Space characters are Cc, Zl or Zp, already
/// refused. Whitespace around a visible character stays valid, as sent.
#[test]
fn a_blank_service_text_is_refused_by_every_reader_and_builder() {
    use atem_client::host_route::{RelayReply, service_text_ok};
    use atem_client::station_notice::ServiceSuspended;
    let blank = [
        "\u{20}".to_owned(),
        "\u{3000}".to_owned(),
        "\u{a0}".to_owned(),
        "\u{1680}".to_owned(),
        "\u{2000}\u{2001}\u{2002}\u{2003}\u{2004}\u{2005}\u{2006}\u{2007}\u{2008}\u{2009}\u{200a}"
            .to_owned(),
        "\u{202f}\u{205f}".to_owned(),
        "\u{20}\u{a0}\u{1680}\u{2005}\u{3000}".to_owned(),
        "\u{a0}".repeat(128),
    ];
    assert_eq!(blank[7].len(), 256);
    for text in &blank {
        assert!(!service_text_ok(text), "{text:?}");
        assert!(RelayReply::suspended(text).is_err(), "{text:?}");
        assert!(ServiceSuspended::new(text).is_err(), "{text:?}");
        let reply = json!({"type": "relay", "op": "host_route_refused", "v": 1,
            "code": "service_suspended", "text": text})
        .to_string();
        let parsed = RelayReply::parse(reply.as_bytes());
        assert!(
            matches!(parsed, Some(Err(ref e)) if e.code() == "malformed"),
            "{text:?}: {parsed:?}"
        );
        let notice =
            json!({"type": "relay", "op": "service_suspended", "v": 1, "text": text}).to_string();
        assert_eq!(
            ServiceSuspended::parse(notice.as_bytes()).map_err(|e| e.code()),
            Err("malformed"),
            "{text:?}"
        );
    }
    for text in [
        "x",
        "\u{3000} x \u{a0}",
        "  service suspended: account disabled at Agora.Build  ",
        "\u{a0}.",
    ] {
        assert!(service_text_ok(text), "{text:?}");
        let reply = RelayReply::suspended(text).unwrap();
        let wire = reply.to_json().to_string();
        assert_eq!(RelayReply::parse(wire.as_bytes()), Some(Ok(reply)));
        let notice = ServiceSuspended::new(text).unwrap();
        assert_eq!(notice.text(), text, "kept as sent");
        let wire = notice.to_json().to_string();
        assert_eq!(ServiceSuspended::parse(wire.as_bytes()), Ok(notice));
    }
}
