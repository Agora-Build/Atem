//! `designs/protocol/fixtures/credentials/host-lock-v1.json` (the host lock
//! statement, designs/credentials.md "Unlock", "Lock by hand, and the off
//! switch"; written and checked by `scripts/gen-host-lock-vectors.py`,
//! which derives every expectation from the rules written in it): every
//! statement, counter, confirmation and signature reproduced by
//! `atem_client::credentials::host_lock`, byte for byte, and every refusal
//! of the builder and of the three verifiers (a Station's, a custodian's,
//! the host's own) its class and reason.
//!
//! The list is the credentials vectors' (`credentials/device-list-v1.json`,
//! verified as a host would; a `frozen` case carries its `fork` first).
//! Each function's refusal order is also pinned pair by pair, on
//! statements this file signs itself, and the rules for a device that was
//! a manager (the host's, and the builder's for a previous statement of
//! one) on a list extended here (a demoted P-256 manager, a removed
//! Ed25519 one), frozen too.
mod support;

use std::collections::BTreeSet;

use atem_client::credentials::host_lock::LOCK_COUNTER_MAX;
use atem_client::credentials::host_lock::{
    HostLock, HostLockRequest, host_lock_request, sign_host_lock, verify_host_lock,
    verify_host_lock_for_custodian, verify_host_lock_for_host,
};
use atem_client::credentials::read::Signed;
use atem_client::credentials::{Confirmation, CredResult};
use atem_client::encoding::{Hash32, hex};
use atem_client::membership::{
    Action, Entry, HostNow, Member, MemberKind, Membership, Role, RolesChange, sign_entry,
};
use atem_client::{KeyId, KeyProvider, SoftwareKeys};
use serde_json::Value;
use support::{load, unhex32};

const FILE: &str = "credentials/host-lock-v1";
const DEVICE_LIST: &str = "credentials/device-list-v1";

fn vectors() -> Value {
    load(FILE)
}

fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "{text}");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

/// A counter or a time: a decimal string (a counter goes to 2^53-1).
fn n(v: &Value) -> u64 {
    s(v).parse().unwrap_or_else(|_| panic!("not a u64: {v}"))
}

fn flag(v: &Value) -> bool {
    v.as_bool().unwrap_or_else(|| panic!("not a flag: {v}"))
}

fn list_now(f: &Value) -> HostNow {
    HostNow {
        wall_ms: f["now"]["wall_ms"].as_u64().unwrap(),
        mono_ms: f["now"]["mono_ms"].as_u64().unwrap(),
        boot_id: s(&f["now"]["boot_id"]).into(),
    }
}

/// The committed list, verified from the fixture as a host would.
fn device_list() -> Membership {
    let f = load(DEVICE_LIST);
    let entries: Vec<_> = f["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| Entry::parse_bytes(e.to_string().as_bytes()).unwrap())
        .collect();
    let verified = Membership::verify_chain(
        s(&f["account_id"]),
        &Hash32::from_hex(s(&f["genesis_hash"])).unwrap(),
        &entries,
        &list_now(&f),
    )
    .unwrap();
    assert_eq!(verified.deferred, None);
    verified.membership
}

/// The list with the fixture's `fork` carried to it: frozen.
fn frozen_list() -> Membership {
    let f = load(DEVICE_LIST);
    let fork = Entry::parse_bytes(f["fork"].to_string().as_bytes()).unwrap();
    let eval = device_list().evaluate_objects(&[fork.object().clone()], &list_now(&f));
    assert!(eval.next.frozen().is_some(), "{:?}", eval.stop);
    eval.next
}

fn list_of(case: &Value, list: &Membership, frozen: &Membership) -> Membership {
    if flag(&case["frozen"]) {
        frozen.clone()
    } else {
        list.clone()
    }
}

/// The vectors' signers, each under its `device_id`.
fn signer_keys(v: &Value) -> SoftwareKeys {
    let mut keys = SoftwareKeys::new();
    for m in v["inputs"]["signers"].as_array().unwrap() {
        let id = KeyId::new(s(&m["device_id"]));
        let secret = unhex32(s(&m["secret"]));
        match s(&m["alg"]) {
            "p256" => keys.insert_p256(id, &secret).unwrap(),
            _ => keys.insert_ed25519(id, &secret),
        }
    }
    keys
}

fn refusal<T: std::fmt::Debug>(got: CredResult<T>) -> (String, String) {
    let r = got.unwrap_err();
    (r.code().to_owned(), r.reason)
}

fn expected(case: &Value) -> Option<(String, String)> {
    let expect = &case["expect"];
    expect
        .get("class")
        .map(|class| (s(class).to_owned(), s(&expect["reason"]).to_owned()))
}

fn word(confirmation: Confirmation) -> &'static str {
    match confirmation {
        Confirmation::Routine => "routine",
        Confirmation::Fresh => "fresh",
    }
}

#[test]
fn statements_are_read_and_written_exactly() {
    let v = vectors();
    let statements = v["statements"].as_array().unwrap();
    assert_eq!(statements.len(), 10);
    for c in statements {
        let bytes = unhex(s(&c["statement"]));
        let lock = HostLock::parse(&bytes).unwrap_or_else(|e| panic!("{}: {e}", s(&c["name"])));
        assert_eq!(
            lock,
            HostLock {
                account: s(&c["account"]).into(),
                signer: s(&c["signer"]).into(),
                host_id: s(&c["host_id"]).into(),
                counter: n(&c["counter"]),
                locked: flag(&c["locked"]),
                auto: flag(&c["auto"]),
                time: n(&c["time"]),
            },
            "{}",
            s(&c["name"])
        );
        assert_eq!(lock.encode(), bytes, "{}", s(&c["name"]));
        assert_eq!(HostLock::new(lock.clone()).unwrap(), lock);
        assert_eq!(lock.signing_input().as_bytes(), bytes.as_slice());
    }
    assert_eq!(n(&v["inputs"]["counter_max"]), LOCK_COUNTER_MAX);
}

/// What the reader refuses, every function that takes a statement
/// refuses, with the reader's reason.
#[test]
fn the_reader_refuses_and_so_does_every_function() {
    let v = vectors();
    let list = device_list();
    let frozen = frozen_list();
    let cases = v["parse_refused"].as_array().unwrap();
    assert_eq!(cases.len(), 28);
    let signature = [0u8; 64];
    for c in cases {
        let bytes = unhex(s(&c["statement"]));
        let expect = (s(&c["class"]).to_owned(), s(&c["reason"]).to_owned());
        assert_eq!(expect.0, "malformed");
        let name = s(&c["name"]);
        assert_eq!(refusal(HostLock::parse(&bytes)), expect, "{name}");
        for list in [&list, &frozen] {
            assert_eq!(
                refusal(verify_host_lock(list, &bytes, &signature, 0)),
                expect,
                "{name}"
            );
            assert_eq!(
                refusal(verify_host_lock_for_custodian(list, &bytes, &signature, 0)),
                expect,
                "{name}"
            );
            assert_eq!(
                refusal(verify_host_lock_for_host(
                    list, &bytes, &signature, "dev-1", 0
                )),
                expect,
                "{name}"
            );
            let previous = Signed {
                statement: bytes.clone(),
                signature: signature.to_vec(),
            };
            assert_eq!(
                refusal(host_lock_request(
                    list,
                    "mgr-1",
                    "dev-1",
                    true,
                    true,
                    1,
                    Some(&previous)
                )),
                expect,
                "{name}"
            );
        }
    }
    // A statement over 256 KiB is refused before anything is decoded.
    let big = vec![0u8; 256 * 1024 + 1];
    assert_eq!(
        refusal(HostLock::parse(&big)).1,
        "a statement is at most 256 KiB"
    );
}

/// A case's `previous`: the host's newest statement as a Station gave it,
/// or none.
fn previous_of(c: &Value) -> Option<Signed> {
    let previous = &c["previous"];
    (!previous.is_null()).then(|| Signed {
        statement: unhex(s(&previous["statement"])),
        signature: unhex(s(&previous["signature"])),
    })
}

fn request_of(c: &Value, list: &Membership) -> CredResult<HostLockRequest> {
    host_lock_request(
        list,
        s(&c["signer"]),
        s(&c["host_id"]),
        flag(&c["locked"]),
        flag(&c["auto"]),
        n(&c["time"]),
        previous_of(c).as_ref(),
    )
}

#[test]
fn the_builder_sets_the_counter_and_says_the_confirmation() {
    let v = vectors();
    let list = device_list();
    let frozen = frozen_list();
    let keys = signer_keys(&v);
    let cases = v["requests"].as_array().unwrap();
    assert_eq!(cases.len(), 89);
    let (mut routine, mut fresh, mut refused) = (0, 0, BTreeSet::new());
    let (mut none, mut verified, mut unchecked) = (0, 0, 0);
    for c in cases {
        let name = s(&c["name"]);
        let list = list_of(c, &list, &frozen);
        let got = request_of(c, &list);
        if let Some(expect) = expected(c) {
            assert_eq!(refusal(got), expect, "{name}");
            refused.insert(expect.0);
            continue;
        }
        let request = got.unwrap_or_else(|e| panic!("{name}: {e}"));
        let expect = &c["expect"];
        assert_eq!(word(request.confirmation()), s(&expect["confirmation"]));
        match request.confirmation() {
            Confirmation::Routine => routine += 1,
            Confirmation::Fresh => fresh += 1,
        }
        let lock = request.statement();
        assert_eq!(lock.counter, n(&expect["counter"]), "{name}");
        assert_eq!(lock.account, list.account_id());
        assert_eq!(lock.signer, s(&c["signer"]));
        assert_eq!(lock.host_id, s(&c["host_id"]));
        assert_eq!(
            (lock.locked, lock.auto, lock.time),
            (flag(&c["locked"]), flag(&c["auto"]), n(&c["time"]))
        );
        assert_eq!(hex(request.bytes()), s(&expect["statement"]), "{name}");
        assert_eq!(request.signing_input().as_bytes(), request.bytes());
        // RFC 6979: the signature byte for byte, and what a Station takes
        // after the previous statement's counter.
        let signature = sign_host_lock(&keys, &KeyId::new(s(&c["signer"])), &request).unwrap();
        assert_eq!(hex(&signature), s(&expect["signature"]), "{name}");
        let taken = verify_host_lock(&list, request.bytes(), &signature, lock.counter - 1).unwrap();
        assert_eq!(&taken, lock);
        // The previous statement, by how far the builder could check it: a
        // current manager's decides the confirmation by its flags; any
        // other signer's leaves only `locked` set with `auto` clear
        // routine.
        match previous_of(c) {
            None => {
                none += 1;
                assert_eq!(
                    (lock.counter, request.confirmation()),
                    (1, Confirmation::Routine)
                );
            }
            Some(previous) => {
                let before = HostLock::parse(&previous.statement).unwrap();
                assert_eq!(lock.counter, before.counter + 1, "{name}");
                let checked = verify_host_lock(
                    &list,
                    &previous.statement,
                    &previous.signature,
                    before.counter - 1,
                );
                let toward_access = match checked {
                    Ok(before) => {
                        verified += 1;
                        (before.locked && !lock.locked) || (!before.auto && lock.auto)
                    }
                    Err(refusal) => {
                        unchecked += 1;
                        assert_eq!(refusal.code(), "signer_not_manager", "{name}");
                        // Its flags aren't trusted: only `locked` set with
                        // `auto` clear is routine.
                        !lock.locked || lock.auto
                    }
                };
                assert_eq!(
                    request.confirmation() == Confirmation::Fresh,
                    toward_access,
                    "{name}"
                );
            }
        }
    }
    // 48 built: every pair of a previous state and a next one among them,
    // after a previous statement that verifies and after one that can't be
    // checked.
    assert_eq!((routine, fresh), (25, 23));
    assert_eq!((none, verified, unchecked), (6, 21, 21));
    let order: Vec<&str> = v["order"]["request"]
        .as_array()
        .unwrap()
        .iter()
        .map(s)
        .collect();
    assert_eq!(
        order,
        [
            "malformed",
            "list_frozen",
            "signer_unknown",
            "signer_not_manager",
            "signer_not_p256",
            "bad_signature",
            "mismatch",
            "counter_refused"
        ]
    );
    assert_eq!(
        refused,
        order
            .iter()
            .map(|c| (*c).to_owned())
            .collect::<BTreeSet<_>>()
    );
}

/// The confirmation of every previous state and every next one, through
/// the builder: a first statement and one after an open host never ask;
/// after any other by a current manager, exactly the ones that clear
/// `locked` or set `auto`; after one by a removed manager, whatever it
/// says, all but `locked` set with `auto` clear.
#[test]
fn only_a_flag_moving_toward_access_asks() {
    let v = vectors();
    let list = device_list();
    let keys = signer_keys(&v);
    let states = [(false, true), (true, true), (false, false), (true, false)];
    for (locked, auto) in states {
        let first = host_lock_request(&list, "mgr-1", "dev-1", locked, auto, 7, None).unwrap();
        assert_eq!(first.confirmation(), Confirmation::Routine);
        assert_eq!(first.statement().counter, 1);
    }
    for (was_locked, was_auto) in states {
        let previous =
            host_lock_request(&list, "mgr-1", "dev-1", was_locked, was_auto, 7, None).unwrap();
        let previous = Signed {
            statement: previous.bytes().to_vec(),
            signature: sign_host_lock(&keys, &KeyId::new("mgr-1"), &previous).unwrap(),
        };
        let past = HostLock {
            locked: was_locked,
            auto: was_auto,
            ..lock_by("mgr-old")
        };
        let past = signed(&keys, "mgr-old", &past);
        for (locked, auto) in states {
            let next = host_lock_request(&list, "mgr-1", "dev-1", locked, auto, 8, Some(&previous))
                .unwrap();
            let toward_access = (was_locked && !locked) || (!was_auto && auto);
            assert_eq!(
                next.confirmation() == Confirmation::Fresh,
                toward_access,
                "{was_locked} {was_auto} -> {locked} {auto}"
            );
            assert_eq!(next.statement().counter, 2);
            // The host takes the pair in order, and never the first again.
            let signature = sign_host_lock(&keys, &KeyId::new("mgr-1"), &next).unwrap();
            verify_host_lock_for_host(&list, next.bytes(), &signature, "dev-1", 1).unwrap();
            assert_eq!(
                refusal(verify_host_lock_for_host(
                    &list,
                    next.bytes(),
                    &signature,
                    "dev-1",
                    2
                ))
                .0,
                "counter_refused"
            );
            // After a removed manager's statement its flags decide nothing.
            let after_past =
                host_lock_request(&list, "mgr-1", "dev-1", locked, auto, 8, Some(&past)).unwrap();
            assert_eq!(
                after_past.confirmation() == Confirmation::Routine,
                (locked, auto) == (true, false),
                "mgr-old {was_locked} {was_auto} -> {locked} {auto}"
            );
            assert_eq!(after_past.statement().counter, 2);
        }
    }
}

#[test]
fn finish_takes_only_the_signers_signature_over_the_held_statement() {
    let v = vectors();
    let list = device_list();
    let keys = signer_keys(&v);
    let request = host_lock_request(&list, "mgr-1", "dev-1", true, true, 7, None).unwrap();
    let signature = sign_host_lock(&keys, &KeyId::new("mgr-1"), &request).unwrap();
    assert_eq!(request.finish(&signature).unwrap(), signature);
    // A high S is normalized; another length, key or statement refused.
    let high = v["verify"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "a_signature_with_high_s")
        .unwrap();
    let held = HostLock::parse(&unhex(s(&high["statement"]))).unwrap();
    let again = host_lock_request(
        &list,
        &held.signer,
        &held.host_id,
        held.locked,
        held.auto,
        held.time,
        None,
    )
    .unwrap();
    assert_eq!(hex(again.bytes()), s(&high["statement"]));
    let low = again.finish(&unhex(s(&high["signature"]))).unwrap();
    assert_eq!(
        low,
        sign_host_lock(&keys, &KeyId::new("mgr-1"), &again).unwrap()
    );
    assert_ne!(hex(&low), s(&high["signature"]));
    assert_eq!(
        refusal(request.finish(&signature[..63])),
        (
            "bad_signature".to_owned(),
            "a signature is 64 bytes".to_owned()
        )
    );
    assert_eq!(refusal(request.finish(&low)).0, "bad_signature");
    assert_eq!(
        refusal(sign_host_lock(&keys, &KeyId::new("mgr-old"), &request)).0,
        "bad_signature"
    );
    assert_eq!(
        refusal(sign_host_lock(&keys, &KeyId::new("nobody"), &request)).0,
        "signing_failed"
    );
}

#[test]
fn a_station_verifies_in_the_order() {
    let v = vectors();
    let list = device_list();
    let frozen = frozen_list();
    let cases = v["verify"].as_array().unwrap();
    assert_eq!(cases.len(), 40);
    let (mut accepted, mut refused) = (0, BTreeSet::new());
    for c in cases {
        let name = s(&c["name"]);
        let statement = unhex(s(&c["statement"]));
        let got = verify_host_lock(
            &list_of(c, &list, &frozen),
            &statement,
            &unhex(s(&c["signature"])),
            n(&c["held_counter"]),
        );
        match expected(c) {
            Some(expect) => {
                assert_eq!(refusal(got), expect, "{name}");
                refused.insert(expect.0);
            }
            None => {
                let lock = got.unwrap_or_else(|e| panic!("{name}: {e}"));
                assert_eq!(lock.encode(), statement, "{name}");
                assert_eq!(lock.counter, n(&c["held_counter"]) + 1);
                accepted += 1;
            }
        }
    }
    assert_eq!(accepted, 8);
    let order: Vec<&str> = v["order"]["verify"]
        .as_array()
        .unwrap()
        .iter()
        .map(s)
        .collect();
    assert_eq!(order, VERIFY_ORDER);
    assert_eq!(
        refused,
        order
            .iter()
            .map(|c| (*c).to_owned())
            .collect::<BTreeSet<_>>()
    );
}

#[test]
fn a_custodian_verifies_in_the_order() {
    let v = vectors();
    let list = device_list();
    let frozen = frozen_list();
    let cases = v["verify_for_custodian"].as_array().unwrap();
    assert_eq!(cases.len(), 42);
    let (mut accepted, mut again, mut refused) = (0, 0, BTreeSet::new());
    for c in cases {
        let name = s(&c["name"]);
        let statement = unhex(s(&c["statement"]));
        let got = verify_host_lock_for_custodian(
            &list_of(c, &list, &frozen),
            &statement,
            &unhex(s(&c["signature"])),
            n(&c["highest_seen"]),
        );
        match expected(c) {
            Some(expect) => {
                assert_eq!(refusal(got), expect, "{name}");
                refused.insert(expect.0);
            }
            None => {
                let lock = got.unwrap_or_else(|e| panic!("{name}: {e}"));
                assert_eq!(lock.encode(), statement, "{name}");
                assert!(lock.counter >= n(&c["highest_seen"]));
                again += usize::from(lock.counter == n(&c["highest_seen"]));
                accepted += 1;
            }
        }
    }
    // Two of them the statement the custodian saw already, read again.
    assert_eq!((accepted, again), (11, 2));
    let order: Vec<&str> = v["order"]["verify_for_custodian"]
        .as_array()
        .unwrap()
        .iter()
        .map(s)
        .collect();
    assert_eq!(order, VERIFY_ORDER);
    assert_eq!(
        refused,
        order
            .iter()
            .map(|c| (*c).to_owned())
            .collect::<BTreeSet<_>>()
    );
}

#[test]
fn the_host_verifies_its_own_in_the_order() {
    let v = vectors();
    let list = device_list();
    let frozen = frozen_list();
    let cases = v["verify_for_host"].as_array().unwrap();
    assert_eq!(cases.len(), 48);
    let (mut accepted, mut on_frozen, mut refused) = (0, (0, 0), BTreeSet::new());
    for c in cases {
        let name = s(&c["name"]);
        let statement = unhex(s(&c["statement"]));
        // A frozen list refuses nothing by itself: the same outcome as at
        // the committed head it froze at.
        if flag(&c["frozen"]) {
            match expected(c) {
                Some(_) => on_frozen.1 += 1,
                None => on_frozen.0 += 1,
            }
            assert_eq!(
                verify_host_lock_for_host(
                    &list,
                    &statement,
                    &unhex(s(&c["signature"])),
                    s(&c["host_id"]),
                    n(&c["applied_counter"]),
                )
                .map_err(|r| (r.code().to_owned(), r.reason)),
                verify_host_lock_for_host(
                    &frozen,
                    &statement,
                    &unhex(s(&c["signature"])),
                    s(&c["host_id"]),
                    n(&c["applied_counter"]),
                )
                .map_err(|r| (r.code().to_owned(), r.reason)),
                "{name}"
            );
        }
        let got = verify_host_lock_for_host(
            &list_of(c, &list, &frozen),
            &statement,
            &unhex(s(&c["signature"])),
            s(&c["host_id"]),
            n(&c["applied_counter"]),
        );
        match expected(c) {
            Some(expect) => {
                assert_eq!(refusal(got), expect, "{name}");
                refused.insert(expect.0);
            }
            None => {
                let lock = got.unwrap_or_else(|e| panic!("{name}: {e}"));
                assert_eq!(lock.encode(), statement, "{name}");
                assert_eq!(lock.host_id, s(&c["host_id"]));
                assert!(lock.counter > n(&c["applied_counter"]));
                accepted += 1;
            }
        }
    }
    assert_eq!(accepted, 13);
    // On a frozen list: three accepted, eight refused, none `list_frozen`.
    assert_eq!(on_frozen, (3, 8));
    let order: Vec<&str> = v["order"]["verify_for_host"]
        .as_array()
        .unwrap()
        .iter()
        .map(s)
        .collect();
    assert_eq!(order, HOST_ORDER);
    assert_eq!(
        refused,
        order
            .iter()
            .map(|c| (*c).to_owned())
            .collect::<BTreeSet<_>>()
    );
}

/// A Station's and a custodian's refusal codes, in the order they make
/// them.
const VERIFY_ORDER: [&str; 8] = [
    "malformed",
    "list_frozen",
    "signer_unknown",
    "signer_not_manager",
    "signer_not_p256",
    "bad_signature",
    "mismatch",
    "counter_refused",
];

/// The host's: no `list_frozen` (it judges at its committed head whatever
/// the list's state), and `mismatch` twice: the account, then the host.
const HOST_ORDER: [&str; 7] = [
    "malformed",
    "signer_unknown",
    "signer_not_manager",
    "signer_not_p256",
    "bad_signature",
    "mismatch",
    "counter_refused",
];

/// A statement of the fixture's account for `dev-1` at counter 1, locked.
fn lock_by(signer: &str) -> HostLock {
    HostLock {
        account: "acct-1".into(),
        signer: signer.into(),
        host_id: "dev-1".into(),
        counter: 1,
        locked: true,
        auto: true,
        time: 7,
    }
}

/// `lock`'s bytes and its signature by `key` (any key of the vectors;
/// P-256 with low S).
fn signed_by(keys: &SoftwareKeys, key: &str, lock: &HostLock) -> (Vec<u8>, Vec<u8>) {
    let signature =
        atem_client::provider::sign(keys, &KeyId::new(key), &lock.signing_input()).unwrap();
    (lock.encode(), signature)
}

/// `lock` as a Station serves it: its bytes with its signature by `key`.
fn signed(keys: &SoftwareKeys, key: &str, lock: &HostLock) -> Signed {
    let (statement, signature) = signed_by(keys, key, lock);
    Signed {
        statement,
        signature,
    }
}

/// The statement with its last field cut: not `enc`.
fn truncated(lock: &HostLock) -> Vec<u8> {
    let mut bytes = lock.encode();
    bytes.pop();
    bytes
}

type Verifier = fn(&Membership, &[u8], &[u8], u64) -> CredResult<HostLock>;

/// Every adjacent pair of a Station's and a custodian's order, which is
/// one up to the counter: a statement that fails both checks is refused by
/// the earlier, and with the earlier one mended, by the later. Then each
/// one's counter rule.
#[test]
fn a_station_and_a_custodian_refuse_by_the_earlier_check() {
    let v = vectors();
    let keys = signer_keys(&v);
    let list = device_list();
    let frozen = frozen_list();
    let good = lock_by("mgr-1");
    let (bytes, signature) = signed_by(&keys, "mgr-1", &good);
    let other = HostLock {
        account: "acct-2".into(),
        ..good.clone()
    };
    let (other_bytes, other_signature) = signed_by(&keys, "mgr-1", &other);
    for verify in [
        verify_host_lock as Verifier,
        verify_host_lock_for_custodian as Verifier,
    ] {
        let code = |list: &Membership, statement: &[u8], signature: &[u8], counter: u64| {
            refusal(verify(list, statement, signature, counter)).0
        };
        verify(&list, &bytes, &signature, 0).unwrap();

        // The parse, then the frozen list.
        assert_eq!(code(&frozen, &truncated(&good), &signature, 0), "malformed");
        assert_eq!(code(&frozen, &bytes, &signature, 0), "list_frozen");
        // The frozen list, then each class of signer.
        for (signer, class) in [
            ("mgr-new", "signer_unknown"),
            ("mgr-old", "signer_not_manager"),
            ("mgr-ed", "signer_not_p256"),
        ] {
            let lock = lock_by(signer);
            let (bytes, signature) = signed_by(&keys, signer, &lock);
            assert_eq!(code(&frozen, &bytes, &signature, 0), "list_frozen");
            assert_eq!(code(&list, &bytes, &signature, 0), class, "{signer}");
            // The signer's class, then the signature: a signature that
            // verifies under no key of the list changes nothing.
            let (_, bad) = signed_by(&keys, "viewer-1", &lock);
            assert_eq!(code(&list, &bytes, &bad, 0), class, "{signer}");
            assert_eq!(code(&list, &bytes, &bad[..63], 0), class, "{signer}");
        }
        let (_, bad) = signed_by(&keys, "viewer-1", &good);
        assert_eq!(code(&list, &bytes, &bad, 0), "bad_signature");
        // The signature, then the account.
        assert_eq!(code(&list, &other_bytes, &bad, 0), "bad_signature");
        assert_eq!(code(&list, &other_bytes, &other_signature, 0), "mismatch");
        // The account, then the counter.
        assert_eq!(code(&list, &other_bytes, &other_signature, 5), "mismatch");
        assert_eq!(code(&list, &bytes, &signature, 5), "counter_refused");
        assert_eq!(code(&list, &bytes, &signature, u64::MAX), "counter_refused");
    }
    let top = HostLock {
        counter: LOCK_COUNTER_MAX,
        ..good.clone()
    };
    let (top_bytes, top_signature) = signed_by(&keys, "mgr-1", &top);
    let later = HostLock {
        counter: 9,
        ..good.clone()
    };
    let (later_bytes, later_signature) = signed_by(&keys, "mgr-1", &later);

    // A Station's counter: exactly one above the held one, at the bounds
    // too.
    let station = |statement: &[u8], signature: &[u8], held: u64| {
        verify_host_lock(&list, statement, signature, held).map_err(|r| r.code().to_owned())
    };
    assert_eq!(
        station(&bytes, &signature, 1),
        Err("counter_refused".into())
    );
    verify_host_lock(&list, &top_bytes, &top_signature, LOCK_COUNTER_MAX - 1).unwrap();
    assert_eq!(
        station(&top_bytes, &top_signature, LOCK_COUNTER_MAX),
        Err("counter_refused".into())
    );
    for held in [0, 7, 9, 10] {
        assert_eq!(
            station(&later_bytes, &later_signature, held),
            Err("counter_refused".into()),
            "{held}"
        );
    }
    assert_eq!(
        station(&later_bytes, &later_signature, 8),
        Ok(later.clone())
    );

    // A custodian's: not below the highest it has seen. The statement it
    // saw already is taken again, and any later one; an earlier one never.
    let custodian = |statement: &[u8], signature: &[u8], seen: u64| {
        verify_host_lock_for_custodian(&list, statement, signature, seen)
            .map_err(|r| (r.code().to_owned(), r.reason))
    };
    assert_eq!(custodian(&bytes, &signature, 1), Ok(good.clone()));
    for seen in [0, 1, 8, 9] {
        assert_eq!(
            custodian(&later_bytes, &later_signature, seen),
            Ok(later.clone()),
            "{seen}"
        );
    }
    assert_eq!(
        custodian(&later_bytes, &later_signature, 10),
        Err((
            "counter_refused".to_owned(),
            "counter 9 is below the highest seen counter 10".to_owned()
        ))
    );
    assert_eq!(
        custodian(&top_bytes, &top_signature, LOCK_COUNTER_MAX),
        Ok(top.clone())
    );
    assert_eq!(
        custodian(&top_bytes, &top_signature, LOCK_COUNTER_MAX + 1)
            .unwrap_err()
            .0,
        "counter_refused"
    );
}

/// Every adjacent pair of `verify_host_lock_for_host`'s order, on the
/// list and on the same list frozen: the host judges at its committed head
/// whatever the list's state.
#[test]
fn the_host_refuses_by_the_earlier_check() {
    let v = vectors();
    let keys = signer_keys(&v);
    let unfrozen = device_list();
    let frozen = frozen_list();
    for list in [&unfrozen, &frozen] {
        let check = |statement: &[u8], signature: &[u8], applied: u64| {
            refusal(verify_host_lock_for_host(
                list, statement, signature, "dev-1", applied,
            ))
        };
        let code = |statement: &[u8], signature: &[u8], applied: u64| {
            check(statement, signature, applied).0
        };
        let good = lock_by("mgr-1");
        let (bytes, signature) = signed_by(&keys, "mgr-1", &good);
        verify_host_lock_for_host(list, &bytes, &signature, "dev-1", 0).unwrap();

        // The parse, then each class of signer: a clearing statement by a
        // removed manager is refused as any other device's.
        assert_eq!(code(&truncated(&good), &signature, 0), "malformed");
        for (signer, locked, class) in [
            ("mgr-new", true, "signer_unknown"),
            ("mgr-old", false, "signer_not_manager"),
            ("viewer-1", true, "signer_not_manager"),
            ("mgr-ed", true, "signer_not_p256"),
        ] {
            let lock = HostLock {
                locked,
                ..lock_by(signer)
            };
            let (bytes, signature) = signed_by(&keys, signer, &lock);
            assert_eq!(code(&truncated(&lock), &signature, 0), "malformed");
            assert_eq!(code(&bytes, &signature, 0), class, "{signer}");
            // The signer's class, then the signature.
            let (_, bad) = signed_by(&keys, "svc-1", &lock);
            assert_eq!(code(&bytes, &bad, 0), class, "{signer}");
            assert_eq!(code(&bytes, &bad[..63], 0), class, "{signer}");
        }
        // A removed manager's lock: its signature under the key the list
        // recorded for it.
        let past = lock_by("mgr-old");
        let (past_bytes, past_signature) = signed_by(&keys, "mgr-old", &past);
        verify_host_lock_for_host(list, &past_bytes, &past_signature, "dev-1", 0).unwrap();
        let (_, by_another) = signed_by(&keys, "mgr-1", &past);
        assert_eq!(code(&past_bytes, &by_another, 0), "bad_signature");
        let (_, bad) = signed_by(&keys, "viewer-1", &good);
        assert_eq!(code(&bytes, &bad, 0), "bad_signature");
        // The signature, then the account.
        let other = HostLock {
            account: "acct-2".into(),
            host_id: "host-old".into(),
            ..good.clone()
        };
        let (other_bytes, other_signature) = signed_by(&keys, "mgr-1", &other);
        assert_eq!(code(&other_bytes, &bad, 0), "bad_signature");
        // The account, then the host: both `mismatch`, told by the reason.
        assert_eq!(
            check(&other_bytes, &other_signature, 0),
            ("mismatch".to_owned(), "another account".to_owned())
        );
        let elsewhere = HostLock {
            host_id: "host-old".into(),
            ..good.clone()
        };
        let (elsewhere_bytes, elsewhere_signature) = signed_by(&keys, "mgr-1", &elsewhere);
        // The host, then the counter.
        assert_eq!(
            check(&elsewhere_bytes, &elsewhere_signature, 5),
            (
                "mismatch".to_owned(),
                "a lock statement for another host".to_owned()
            )
        );
        assert_eq!(code(&bytes, &signature, 5), "counter_refused");
        // The counter: above the last applied, by any step.
        assert_eq!(code(&bytes, &signature, 1), "counter_refused");
        assert_eq!(code(&bytes, &signature, u64::MAX), "counter_refused");
        let later = HostLock {
            counter: 9,
            ..good.clone()
        };
        let (later_bytes, later_signature) = signed_by(&keys, "mgr-1", &later);
        for applied in [0, 1, 8] {
            verify_host_lock_for_host(list, &later_bytes, &later_signature, "dev-1", applied)
                .unwrap();
        }
        assert_eq!(code(&later_bytes, &later_signature, 9), "counter_refused");
        // A host other than the one the statement names takes none of it.
        assert_eq!(
            refusal(verify_host_lock_for_host(
                list, &bytes, &signature, "host-old", 0
            ))
            .1,
            "a lock statement for another host"
        );
    }
}

/// A frozen list at the host: a lock and a clearing statement are each
/// accepted or refused by the signer's standing at the committed head
/// only; a Station, a custodian and a manager's builder judge nothing
/// there.
#[test]
fn the_host_judges_on_a_frozen_list_at_its_committed_head() {
    let v = vectors();
    let keys = signer_keys(&v);
    let frozen = frozen_list();
    let states = [(false, true), (true, true), (false, false), (true, false)];
    for (signer, a_current_manager) in [("mgr-1", true), ("mgr-old", false)] {
        for (locked, auto) in states {
            let lock = HostLock {
                locked,
                auto,
                ..lock_by(signer)
            };
            let (bytes, signature) = signed_by(&keys, signer, &lock);
            let at_the_host = verify_host_lock_for_host(&frozen, &bytes, &signature, "dev-1", 0);
            if a_current_manager || lock.takes_access_away() {
                assert_eq!(at_the_host.unwrap(), lock, "{signer} {locked} {auto}");
            } else {
                assert_eq!(refusal(at_the_host).0, "signer_not_manager", "{signer}");
            }
            assert_eq!(
                refusal(verify_host_lock(&frozen, &bytes, &signature, 0)).0,
                "list_frozen"
            );
            assert_eq!(
                refusal(verify_host_lock_for_custodian(
                    &frozen, &bytes, &signature, 0
                ))
                .0,
                "list_frozen"
            );
            assert_eq!(
                refusal(host_lock_request(
                    &frozen,
                    "mgr-1",
                    "dev-1",
                    locked,
                    auto,
                    7,
                    Some(&Signed {
                        statement: bytes.clone(),
                        signature: signature.clone(),
                    })
                ))
                .0,
                "list_frozen"
            );
        }
    }
}

/// Every adjacent pair of the builder's order.
#[test]
fn the_builder_refuses_by_the_earlier_check() {
    let v = vectors();
    let keys = signer_keys(&v);
    let list = device_list();
    let frozen = frozen_list();
    let build = |list: &Membership, signer: &str, host_id: &str, previous: Option<&Signed>| {
        refusal(host_lock_request(
            list, signer, host_id, true, true, 7, previous,
        ))
    };
    let own = signed(&keys, "mgr-1", &lock_by("mgr-1"));
    host_lock_request(&list, "mgr-1", "dev-1", true, true, 7, Some(&own)).unwrap();
    let cut = Signed {
        statement: truncated(&lock_by("mgr-1")),
        signature: own.signature.clone(),
    };
    let other_account = signed(
        &keys,
        "mgr-1",
        &HostLock {
            account: "acct-2".into(),
            host_id: "host-old".into(),
            ..lock_by("mgr-1")
        },
    );
    let other_host = signed(
        &keys,
        "mgr-1",
        &HostLock {
            host_id: "host-old".into(),
            counter: LOCK_COUNTER_MAX,
            ..lock_by("mgr-1")
        },
    );
    let last = signed(
        &keys,
        "mgr-1",
        &HostLock {
            counter: LOCK_COUNTER_MAX,
            ..lock_by("mgr-1")
        },
    );
    // A signature that verifies under no key of the list.
    let unsigned = |signed: &Signed| Signed {
        statement: signed.statement.clone(),
        signature: vec![7; 64],
    };

    // The host id, then the previous statement's parse.
    assert_eq!(
        build(&frozen, "mgr-new", "dev/1", Some(&cut)).1,
        "host_id is outside the id rule"
    );
    assert_eq!(build(&frozen, "mgr-new", "", None).0, "malformed");
    // The parse, then the frozen list.
    assert_eq!(
        build(&frozen, "mgr-new", "dev-1", Some(&cut)),
        ("malformed".to_owned(), "truncated".to_owned())
    );
    // The frozen list, then each class of the request's signer; its class,
    // then anything about the previous statement.
    let by_an_absent_signer = signed(&keys, "mgr-new", &lock_by("mgr-new"));
    for (signer, class, reason) in [
        (
            "mgr-new",
            "signer_unknown",
            "the signer isn't in this host's committed device list",
        ),
        (
            "mgr-old",
            "signer_not_manager",
            "the signer isn't a current member holding manage",
        ),
        (
            "viewer-1",
            "signer_not_manager",
            "the signer isn't a current member holding manage",
        ),
        (
            "mgr-ed",
            "signer_not_p256",
            "the signer's auth_key isn't P-256",
        ),
    ] {
        for previous in [&other_account, &by_an_absent_signer, &unsigned(&own)] {
            assert_eq!(
                build(&frozen, signer, "dev-1", Some(previous)).0,
                "list_frozen"
            );
            assert_eq!(
                build(&list, signer, "dev-1", Some(previous)),
                (class.to_owned(), reason.to_owned()),
                "{signer}"
            );
        }
    }
    assert_eq!(build(&frozen, "mgr-1", "dev-1", None).0, "list_frozen");
    // The previous statement's signer, then its signature: a signer the
    // list recorded no P-256 key for is refused whatever is signed.
    let by_a_host = signed(&keys, "mgr-1", &lock_by("dev-1"));
    let by_an_ed25519_manager = signed(&keys, "mgr-ed", &lock_by("mgr-ed"));
    for (previous, class, reason) in [
        (
            &by_an_absent_signer,
            "signer_unknown",
            "the previous statement: the signer isn't in this host's committed device list",
        ),
        (
            &by_a_host,
            "signer_not_manager",
            "the previous statement: the device list records no auth_key for the signer",
        ),
        (
            &by_an_ed25519_manager,
            "signer_not_p256",
            "the previous statement: the signer's auth_key isn't P-256",
        ),
    ] {
        for previous in [previous.clone(), unsigned(previous)] {
            assert_eq!(
                build(&list, "mgr-1", "dev-1", Some(&previous)),
                (class.to_owned(), reason.to_owned())
            );
        }
    }
    // The signature, then the account: a current manager's and a removed
    // one's alike, each under its own key only.
    let bad = (
        "bad_signature".to_owned(),
        "the previous statement: the signature doesn't verify with the signer's auth_key (low S)"
            .to_owned(),
    );
    assert_eq!(build(&list, "mgr-1", "dev-1", Some(&unsigned(&own))), bad);
    assert_eq!(
        build(&list, "mgr-1", "dev-1", Some(&unsigned(&other_account))),
        bad
    );
    let past = lock_by("mgr-old");
    host_lock_request(
        &list,
        "mgr-1",
        "dev-1",
        true,
        true,
        7,
        Some(&signed(&keys, "mgr-old", &past)),
    )
    .unwrap();
    assert_eq!(
        build(
            &list,
            "mgr-1",
            "dev-1",
            Some(&signed(&keys, "mgr-1", &past))
        ),
        bad
    );
    assert_eq!(
        build(
            &list,
            "mgr-1",
            "dev-1",
            Some(&signed(&keys, "mgr-old", &lock_by("mgr-1")))
        ),
        bad
    );
    assert_eq!(
        build(
            &list,
            "mgr-1",
            "dev-1",
            Some(&Signed {
                statement: own.statement.clone(),
                signature: own.signature[..63].to_vec(),
            })
        ),
        (
            "bad_signature".to_owned(),
            "the previous statement: a signature is 64 bytes".to_owned()
        )
    );
    // The account, then the host, then the counter.
    assert_eq!(
        build(&list, "mgr-1", "dev-1", Some(&other_account)),
        (
            "mismatch".to_owned(),
            "the previous statement: another account".to_owned()
        )
    );
    assert_eq!(
        build(&list, "mgr-1", "dev-1", Some(&other_host)),
        (
            "mismatch".to_owned(),
            "the previous statement is another host's".to_owned()
        )
    );
    assert_eq!(
        build(&list, "mgr-1", "dev-1", Some(&last)).0,
        "counter_refused"
    );
    // One below the last counter still has a successor.
    let before_last = signed(
        &keys,
        "mgr-1",
        &HostLock {
            counter: LOCK_COUNTER_MAX - 1,
            ..lock_by("mgr-1")
        },
    );
    let request =
        host_lock_request(&list, "mgr-1", "dev-1", true, true, 7, Some(&before_last)).unwrap();
    assert_eq!(request.statement().counter, LOCK_COUNTER_MAX);
}

/// The fixture's list with two entries more, signed by `mgr-1`: `mgr-new`
/// added as a P-256 manager then left with `control` and `view` only, and
/// `mgr-ed`, the Ed25519 manager, removed.
fn list_with_past_managers(keys: &mut SoftwareKeys) -> Membership {
    let f = load(DEVICE_LIST);
    let now = list_now(&f);
    keys.insert_x25519(KeyId::new("mgr-new/enc"), &[0x66; 32]);
    let roles = |names: &[&str]| -> BTreeSet<Role> {
        names.iter().map(|r| Role::parse(r).unwrap()).collect()
    };
    let actions = [
        Action::Add {
            member: Member {
                device_id: "mgr-new".into(),
                auth_key: keys.public_key(&KeyId::new("mgr-new")).unwrap(),
                kind: MemberKind::Native {
                    enc_key: keys.public_key(&KeyId::new("mgr-new/enc")).unwrap(),
                    roles: roles(&["control", "manage", "view"]),
                },
            },
        },
        Action::SetRoles {
            device_id: "mgr-new".into(),
            change: RolesChange::Native(roles(&["control", "view"])),
        },
        Action::Remove {
            device_id: "mgr-ed".into(),
        },
    ];
    let mut list = device_list();
    for action in actions {
        let at = now.wall_ms - 1_000 + list.head().seq;
        let entry = sign_entry(
            &*keys,
            &KeyId::new("mgr-1"),
            list.draft("mgr-1", at, &action),
        )
        .unwrap();
        let eval = list.evaluate_objects(&[entry.object().clone()], &now);
        assert_eq!(eval.stop, None, "{action:?}");
        list = eval.next;
    }
    list
}

/// The host's rule for a signer that isn't a current manager: a device
/// that held `manage` at an earlier entry (removed, or without `manage`
/// since) only takes access away, under the key the list recorded for it,
/// which must be P-256; a Station and a custodian take nothing from it,
/// and a manager's builder, given its statement as the previous one,
/// trusts none of its flags. The same on the list frozen.
#[test]
fn a_past_manager_only_takes_access_away_and_only_at_the_host() {
    let v = vectors();
    let mut keys = signer_keys(&v);
    let list = list_with_past_managers(&mut keys);
    let f = load(DEVICE_LIST);
    let fork = Entry::parse_bytes(f["fork"].to_string().as_bytes()).unwrap();
    let frozen = list
        .evaluate_objects(&[fork.object().clone()], &list_now(&f))
        .next;
    assert!(frozen.frozen().is_some());
    let states = [(false, true), (true, true), (false, false), (true, false)];
    for signer in ["mgr-old", "mgr-new"] {
        for (locked, auto) in states {
            let lock = HostLock {
                locked,
                auto,
                ..lock_by(signer)
            };
            let (bytes, signature) = signed_by(&keys, signer, &lock);
            for list in [&list, &frozen] {
                let at_the_host = verify_host_lock_for_host(list, &bytes, &signature, "dev-1", 0);
                if locked || !auto {
                    assert_eq!(at_the_host.unwrap(), lock, "{signer} {locked} {auto}");
                    // Its own key only.
                    let (_, by_another) = signed_by(&keys, "mgr-1", &lock);
                    assert_eq!(
                        refusal(verify_host_lock_for_host(
                            list,
                            &bytes,
                            &by_another,
                            "dev-1",
                            0
                        ))
                        .0,
                        "bad_signature"
                    );
                } else {
                    assert_eq!(refusal(at_the_host).0, "signer_not_manager", "{signer}");
                }
            }
            assert_eq!(
                refusal(verify_host_lock(&list, &bytes, &signature, 0)).0,
                "signer_not_manager",
                "{signer} {locked} {auto}"
            );
            assert_eq!(
                refusal(verify_host_lock_for_custodian(&list, &bytes, &signature, 0)).0,
                "signer_not_manager",
                "{signer} {locked} {auto}"
            );
            // As the previous statement: it can't be checked, so whatever
            // it says, every next statement asks but `locked` set with
            // `auto` clear; under its own key only.
            let previous = Signed {
                statement: bytes.clone(),
                signature: signature.clone(),
            };
            for (next_locked, next_auto) in states {
                let next = host_lock_request(
                    &list,
                    "mgr-1",
                    "dev-1",
                    next_locked,
                    next_auto,
                    8,
                    Some(&previous),
                )
                .unwrap();
                assert_eq!(next.statement().counter, 2);
                assert_eq!(
                    next.confirmation() == Confirmation::Routine,
                    (next_locked, next_auto) == (true, false),
                    "{signer} {locked} {auto} -> {next_locked} {next_auto}"
                );
            }
            assert_eq!(
                refusal(host_lock_request(
                    &list,
                    "mgr-1",
                    "dev-1",
                    true,
                    false,
                    8,
                    Some(&signed(&keys, "mgr-1", &lock))
                ))
                .0,
                "bad_signature"
            );
        }
        assert_eq!(
            refusal(host_lock_request(
                &list, signer, "dev-1", true, true, 7, None
            ))
            .0,
            "signer_not_manager"
        );
    }
    // A removed Ed25519 manager: the key the list recorded isn't P-256.
    for (locked, auto) in states {
        let lock = HostLock {
            locked,
            auto,
            ..lock_by("mgr-ed")
        };
        let (bytes, signature) = signed_by(&keys, "mgr-ed", &lock);
        let expect = if locked || !auto {
            "signer_not_p256"
        } else {
            "signer_not_manager"
        };
        for list in [&list, &frozen] {
            assert_eq!(
                refusal(verify_host_lock_for_host(
                    list, &bytes, &signature, "dev-1", 0
                ))
                .0,
                expect,
                "{locked} {auto}"
            );
        }
        // As the previous statement: no P-256 key to check it with.
        assert_eq!(
            refusal(host_lock_request(
                &list,
                "mgr-1",
                "dev-1",
                true,
                false,
                8,
                Some(&Signed {
                    statement: bytes,
                    signature,
                })
            )),
            (
                "signer_not_p256".to_owned(),
                "the previous statement: the signer's auth_key isn't P-256".to_owned()
            )
        );
    }
    // Never a manager: a member, a service, a host, the recovery key, an
    // absent device.
    for (signer, class) in [
        ("viewer-1", "signer_not_manager"),
        ("svc-1", "signer_not_manager"),
        ("dev-1", "signer_not_manager"),
        ("host-old", "signer_not_manager"),
        ("recovery", "signer_not_manager"),
        ("nobody", "signer_unknown"),
    ] {
        let lock = lock_by(signer);
        let (bytes, signature) = signed_by(&keys, "mgr-1", &lock);
        assert_eq!(
            refusal(verify_host_lock_for_host(
                &list, &bytes, &signature, "dev-1", 0
            ))
            .0,
            class,
            "{signer}"
        );
    }
}
