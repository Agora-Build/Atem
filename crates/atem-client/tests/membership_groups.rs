//! Groups in the device list (designs/groups.md §2, §6, §10):
//! `group_set` and `group_remove`, through the public API the way a host
//! or a managing device drives the verifier. Each test builds its own log
//! with its own software keys.
use atem_client::encoding::{Hash32, b64u};
use atem_client::membership::{
    Action, ChangeRefusal, Check, Effect, Entry, Group, HostNow, HostRecord, Invalid, MAX_ENTRIES,
    MAX_GROUPS, MAX_HOSTS, Member, MemberKind, Membership, Role, RolesChange, address_from_name,
    check_body, check_change, draft_on, group_remove, group_set, sign_entry,
};
use atem_client::{Alg, KeyId, PublicKey, SoftwareKeys};
use serde_json::{Value, json};

const ACCOUNT: &str = "acct-groups";
const ALL: [Role; 3] = [Role::Control, Role::Manage, Role::View];
const T0: u64 = 1_793_620_800_000;
const P: &str = "3f0c9a52-7d1e-4b8a-9c46-2e5d8f71a0b3";
const Q: &str = "8b1d4c7e-2a6f-4e39-b05d-71c8e3f9a4d2";
const R: &str = "c5e2a1f8-93b4-4d07-8a6e-0f4b7d2c9e15";

fn now(wall_ms: u64) -> HostNow {
    HostNow {
        wall_ms,
        mono_ms: wall_ms,
        boot_id: "b".into(),
    }
}

fn auth() -> KeyId {
    KeyId::new("auth")
}

/// A log on one verifier: `dev-mac` (a native manager, Ed25519) signs
/// every entry; every host shares one host key (nothing here checks it).
struct Log {
    m: Membership,
    mac: SoftwareKeys,
    host_key: PublicKey,
    at: u64,
}

impl Log {
    fn new() -> Log {
        let mut mac = SoftwareKeys::new();
        let auth_key = mac.generate(auth(), Alg::Ed25519).unwrap();
        let enc_key = mac.generate(KeyId::new("enc"), Alg::X25519).unwrap();
        let recovery_key = mac.generate(KeyId::new("kit"), Alg::Ed25519).unwrap();
        let host_key = mac.generate(KeyId::new("host"), Alg::Ed25519).unwrap();
        let body = draft_on(
            ACCOUNT,
            &Hash32([0; 32]),
            1,
            &Hash32([0; 32]),
            "dev-mac",
            T0,
            &Action::Genesis {
                member: Member {
                    device_id: "dev-mac".into(),
                    auth_key,
                    kind: MemberKind::Native {
                        enc_key,
                        roles: ALL.into_iter().collect(),
                    },
                },
                recovery_key,
            },
        );
        let genesis = sign_entry(&mac, &auth(), body).unwrap();
        let m = Membership::from_genesis(ACCOUNT, &genesis.hash(), genesis).unwrap();
        Log {
            m,
            mac,
            host_key,
            at: T0,
        }
    }

    /// The next entry, drafted on the head and signed by `dev-mac`.
    fn sign(&self, action: &Action) -> Result<Entry, Invalid> {
        sign_entry(&self.mac, &auth(), self.m.draft("dev-mac", self.at, action))
    }

    fn check(&self, action: &Action) -> Check {
        self.m.check_next(&self.sign(action).unwrap())
    }

    /// Signed, carried and committed as a host does; the effects.
    fn apply(&mut self, action: Action) -> Vec<Effect> {
        self.at += 1;
        let entry = self.sign(&action).unwrap();
        let eval = self
            .m
            .evaluate_objects(&[entry.object().clone()], &now(self.at));
        assert_eq!(eval.stop, None, "{action:?}");
        self.m = eval.next;
        eval.effects
    }

    fn add_host(&mut self, host_id: &str, host_trust_gen: u64) {
        self.apply(Action::AddHost {
            host: HostRecord {
                host_id: host_id.into(),
                host_trust_gen,
                host_key: self.host_key.clone(),
                machine: None,
            },
        });
    }

    fn remove_host(&mut self, host_id: &str) -> Vec<Effect> {
        self.apply(Action::RemoveHost {
            host_id: host_id.into(),
        })
    }

    /// A `group_set` of `group`, applied.
    fn set(&mut self, group: Group) -> Vec<Effect> {
        let action = group_set(group.clone(), self.at).unwrap_or_else(|e| panic!("{group:?}: {e}"));
        self.apply(action)
    }

    fn remove(&mut self, group_id: &str) -> Vec<Effect> {
        let action = group_remove(group_id, self.at).unwrap();
        self.apply(action)
    }

    /// The stored form reads back as the same state, and a fresh verifier
    /// of the same entries derives the same groups (both replay them).
    fn assert_replays(&self) {
        let back = Membership::from_stored(ACCOUNT, &self.m.genesis_hash(), &self.m.to_stored())
            .unwrap_or_else(|e| panic!("stored form refused: {e}"));
        assert_eq!(back, self.m);
        let fresh = Membership::verify_chain(
            ACCOUNT,
            &self.m.genesis_hash(),
            self.m.entries(),
            &now(self.at),
        )
        .unwrap();
        assert_eq!(fresh.deferred, None);
        assert_eq!(fresh.unknown_action, None);
        assert_eq!(fresh.membership, self.m);
    }
}

/// The group `id` named `name` at `address` with `hosts`, messaging on,
/// no repos.
fn group(id: &str, name: &str, address: &str, hosts: &[&str]) -> Group {
    Group {
        id: id.into(),
        name: name.into(),
        address: address.into(),
        hosts: hosts.iter().map(|h| h.to_string()).collect(),
        messaging: true,
        repos_hash: None,
    }
}

fn filler_id(n: usize) -> String {
    format!("00000000-0000-4000-8000-{n:012}")
}

fn ids<'a>(groups: impl IntoIterator<Item = &'a Group>) -> Vec<&'a str> {
    groups.into_iter().map(|p| p.id.as_str()).collect()
}

/// An unsigned body after a placeholder head: the verifier's structural
/// parse only ([`check_body`]).
fn body(fields: Value) -> Value {
    let mut body = json!({
        "type": "atem-membership-entry", "v": 1, "account_id": ACCOUNT,
        "genesis_hash": "ab".repeat(32), "seq": 2, "prev_hash": "cd".repeat(32),
        "signer": "dev-mac", "signed_at": T0,
    });
    body.as_object_mut()
        .unwrap()
        .extend(fields.as_object().unwrap().clone());
    body
}

fn good_group() -> Value {
    json!({"id": P, "name": "Truck and Genie", "address": "truck-genie",
           "hosts": ["host-a", "host-b"], "messaging": true, "repos_hash": "ab".repeat(32)})
}

fn set_body(group: Value) -> Value {
    body(json!({"action": "group_set", "group": group}))
}

fn remove_body(group_id: Value) -> Value {
    body(json!({"action": "group_remove", "group_id": group_id}))
}

fn read(body: &Value) -> Result<Action, Invalid> {
    check_body(body).map(|e| e.action)
}

/// Parsed as received: the wire bytes `{"body", "sig"}`.
fn parse_wire(body: Value) -> Result<Entry, Invalid> {
    let wire = json!({"body": body, "sig": b64u(&[0u8; 64])});
    Entry::parse_bytes(wire.to_string().as_bytes())
}

#[test]
fn a_group_set_gives_the_group_its_whole_state() {
    let mut log = Log::new();
    for host in ["host-a", "host-b", "host-c"] {
        log.add_host(host, 1);
    }
    let first = Group {
        repos_hash: Some(Hash32([7; 32])),
        ..group(P, "Truck and Genie", "truck-genie", &["host-a", "host-b"])
    };
    let effects = log.set(first.clone());
    assert_eq!(
        effects.last(),
        Some(&Effect::GroupSet { group_id: P.into() })
    );
    assert_eq!(log.m.group(P), Some(&first));
    assert_eq!(ids(log.m.groups()), [P]);
    assert_eq!(log.m.group_by_address("TRUCK-genie"), Some(&first));
    assert_eq!(log.m.group_by_address("truck"), None);
    assert_eq!(ids(log.m.host_groups("host-a")), [P]);
    assert_eq!(ids(log.m.host_groups("host-b")), [P]);
    assert!(log.m.host_groups("host-c").is_empty());
    assert!(!log.m.group_removed(P));
    log.assert_replays();

    // A set naming a live id replaces the group's whole state, a rename
    // included: nothing is merged.
    let second = Group {
        messaging: false,
        ..group(P, "卡车", "trucks", &["host-b", "host-c"])
    };
    log.set(second.clone());
    assert_eq!(log.m.group(P), Some(&second));
    assert_eq!(log.m.groups().count(), 1);
    assert_eq!(log.m.group_by_address("truck-genie"), None);
    assert!(log.m.host_groups("host-a").is_empty());
    assert_eq!(ids(log.m.host_groups("host-c")), [P]);
    // The same state again is a valid entry too.
    assert_eq!(log.check(&group_set(second, log.at).unwrap()), Check::Valid);
    // No hosts at all is a group; so is one host.
    log.set(group(Q, "Empty", "empty", &[]));
    log.set(group(R, "Alone", "alone", &["host-a"]));
    assert_eq!(ids(log.m.groups()), [P, Q, R]);
    assert!(log.m.group(Q).unwrap().hosts.is_empty());
    log.assert_replays();
}

/// designs/groups.md §2's table, the first row of its details: every
/// field of `group` follows the table, read when the entry is read.
#[test]
fn every_field_follows_the_table() {
    assert!(read(&set_body(good_group())).is_ok());
    let edit = |field: &str, value: Value| {
        let mut group = good_group();
        group[field] = value;
        read(&set_body(group))
    };
    let long_hosts: Vec<String> = (0..65).map(|i| format!("host-{i:02}")).collect();
    for (field, bad) in [
        ("id", json!("3F0C9A52-7D1E-4B8A-9C46-2E5D8F71A0B3")),
        ("id", json!("3f0c9a52-7d1e-1b8a-9c46-2e5d8f71a0b3")),
        ("id", json!("3f0c9a527d1e4b8a9c462e5d8f71a0b3")),
        ("id", json!("truck-genie")),
        ("id", json!(7)),
        ("name", json!("")),
        ("name", json!("a".repeat(257))),
        ("name", json!("tab\there")),
        ("name", json!("del\u{7f}")),
        ("name", json!("c1\u{85}")),
        ("name", json!(true)),
        ("address", json!("")),
        ("address", json!("a".repeat(33))),
        ("address", json!("truck_genie")),
        ("address", json!("truck genie")),
        ("address", json!("卡车")),
        ("address", json!("astation")),
        ("address", json!("AStation")),
        ("hosts", json!("host-a")),
        ("hosts", json!(["host/a"])),
        ("hosts", json!([""])),
        ("hosts", json!(long_hosts)),
        ("messaging", json!("true")),
        ("messaging", json!(1)),
        ("repos_hash", json!("AB".repeat(32))),
        ("repos_hash", json!("ab".repeat(31))),
        ("repos_hash", json!("")),
    ] {
        assert_eq!(
            edit(field, bad.clone()),
            Err(Invalid::BadGroup),
            "{field} {bad}"
        );
    }
    for (field, good) in [
        ("name", json!("a".repeat(256))),
        ("name", json!("卡车 🚚 \u{a0}")),
        ("address", json!("a".repeat(32))),
        ("address", json!("Truck-Genie-2")),
        ("address", json!("astation-2")),
        ("address", json!("-")),
        ("hosts", json!([])),
        ("hosts", json!(long_hosts[..64])),
        ("messaging", json!(false)),
    ] {
        assert!(edit(field, good.clone()).is_ok(), "{field} {good}");
    }
    // `repos_hash` absent: the group has no repos. Every other field is
    // required.
    let without = |field: &str| {
        let mut group = good_group();
        group.as_object_mut().unwrap().remove(field);
        read(&set_body(group))
    };
    assert!(matches!(
        without("repos_hash"),
        Ok(Action::GroupSet { group }) if group.repos_hash.is_none()
    ));
    for field in ["id", "name", "address", "hosts", "messaging"] {
        assert_eq!(without(field), Err(Invalid::BadGroup), "{field}");
    }
    for not_an_object in [json!("p"), json!(7), json!(true)] {
        assert_eq!(read(&set_body(not_an_object)), Err(Invalid::BadGroup));
    }
    assert!(matches!(
        read(&body(json!({"action": "group_set"}))),
        Err(Invalid::Malformed(_))
    ));
    // `hosts` is a set on the wire: unsorted or repeated is R9.2's
    // `array_not_canonical`, before the group's own rules.
    for hosts in [json!(["host-b", "host-a"]), json!(["host-a", "host-a"])] {
        assert_eq!(
            edit("hosts", hosts.clone()),
            Err(Invalid::ArrayNotCanonical),
            "{hosts}"
        );
    }
    let mut unsorted_and_bad = good_group();
    unsorted_and_bad["hosts"] = json!(["host-b", "host-a"]);
    unsorted_and_bad["address"] = json!("astation");
    assert_eq!(
        read(&set_body(unsorted_and_bad)),
        Err(Invalid::ArrayNotCanonical)
    );
    // `group` holds exactly its fields; so does the body.
    for (field, value) in [("ops", json!("launch")), ("archived", json!(false))] {
        assert_eq!(edit(field, value), Err(Invalid::UnknownField), "{field}");
    }
    let mut beside = set_body(good_group());
    beside["group_id"] = json!(P);
    assert_eq!(read(&beside), Err(Invalid::UnknownField));
    // No null anywhere.
    assert_eq!(
        parse_wire(set_body({
            let mut group = good_group();
            group["repos_hash"] = Value::Null;
            group
        }))
        .map(|e| e.action),
        Err(Invalid::Malformed("null"))
    );
    // The body stays within R9.1's 4,096-byte cap: 64 hosts with long ids
    // don't fit.
    let wide: Vec<String> = (0..64)
        .map(|i| format!("{}-{i:02}", "h".repeat(100)))
        .collect();
    assert_eq!(edit("hosts", json!(wide)), Err(Invalid::TooLarge));
    assert_eq!(Invalid::BadGroup.code(), "bad_group");

    // `group_remove` carries `group_id` in place of `group`.
    assert_eq!(
        read(&remove_body(json!(P))),
        Ok(Action::GroupRemove { group_id: P.into() })
    );
    for bad in [
        json!("truck-genie"),
        json!(P.to_uppercase()),
        json!(""),
        json!(7),
    ] {
        assert_eq!(
            read(&remove_body(bad.clone())),
            Err(Invalid::BadGroup),
            "{bad}"
        );
    }
    assert!(matches!(
        read(&body(json!({"action": "group_remove"}))),
        Err(Invalid::Malformed(_))
    ));
    let mut with_group = remove_body(json!(P));
    with_group["group"] = good_group();
    assert_eq!(read(&with_group), Err(Invalid::UnknownField));
    assert_eq!(
        read(&remove_body(json!([P]))),
        Err(Invalid::ArrayNotCanonical),
        "an array only where a set is"
    );
}

/// The details after R9.2's own checks come in designs/groups.md §2's
/// order: `group_removed`, `not_a_host`, `address_taken`,
/// `too_many_groups`. Each adjacent pair is an entry that breaks both
/// rules and gets the earlier one's detail.
#[test]
fn the_chain_rules_come_in_their_order() {
    let mut log = Log::new();
    log.add_host("host-a", 1);
    log.add_host("host-b", 1);
    log.set(group(P, "One", "one", &["host-a"]));
    log.set(group(Q, "Two", "two", &[]));
    log.remove(Q);
    let invalid = |log: &Log, group: Group| match log.check(&group_set(group, T0).unwrap()) {
        Check::Invalid(reason) => reason.code(),
        other => panic!("{other:?}"),
    };

    // Each rule alone.
    assert_eq!(invalid(&log, group(Q, "Two", "two", &[])), "group_removed");
    assert_eq!(
        invalid(&log, group(R, "Three", "three", &["host-z"])),
        "not_a_host"
    );
    assert_eq!(
        invalid(&log, group(R, "Three", "ONE", &[])),
        "address_taken"
    );

    // group_removed before not_a_host.
    assert_eq!(
        invalid(&log, group(Q, "Two", "two", &["host-z"])),
        "group_removed"
    );
    // not_a_host before address_taken.
    assert_eq!(
        invalid(&log, group(R, "Three", "one", &["host-z"])),
        "not_a_host"
    );
    // group_removed before address_taken.
    assert_eq!(invalid(&log, group(Q, "Two", "one", &[])), "group_removed");

    // Fill the list: 64 live groups.
    for n in log.m.groups().count()..MAX_GROUPS {
        log.set(group(&filler_id(n), "Filler", &format!("filler-{n}"), &[]));
    }
    assert_eq!(log.m.groups().count(), MAX_GROUPS);
    assert_eq!(
        invalid(&log, group(R, "Three", "three", &[])),
        "too_many_groups"
    );
    // address_taken before too_many_groups.
    assert_eq!(
        invalid(&log, group(R, "Three", "Filler-7", &[])),
        "address_taken"
    );
    // not_a_host before too_many_groups.
    assert_eq!(
        invalid(&log, group(R, "Three", "three", &["host-z"])),
        "not_a_host"
    );
    // A live group's new state adds no group: it still fits, keeps its
    // own address, and may not take another's.
    let seventh = filler_id(7);
    assert_eq!(
        log.check(&group_set(group(&seventh, "Renamed", "FILLER-7", &["host-b"]), T0).unwrap()),
        Check::Valid
    );
    assert_eq!(
        invalid(&log, group(&seventh, "Renamed", "filler-8", &[])),
        "address_taken"
    );
    // A removal makes room again.
    log.remove(&filler_id(9));
    assert_eq!(
        log.check(&group_set(group(R, "Three", "filler-9", &[]), T0).unwrap()),
        Check::Valid
    );
    log.assert_replays();

    // The first row comes when the entry is read, so before every chain
    // rule (a removed id with a reserved address), and R9.2's own checks
    // before the group's (a signer without `manage`, below).
    let mut bad = log.m.draft(
        "dev-mac",
        T0,
        &group_set(group(Q, "Two", "two", &[]), T0).unwrap(),
    );
    bad["group"]["address"] = json!("astation");
    assert_eq!(read(&bad), Err(Invalid::BadGroup));

    // `group_remove`: its id names a live group.
    for gone in [Q, R] {
        assert_eq!(
            log.check(&group_remove(gone, T0).unwrap()),
            Check::Invalid(Invalid::NotAGroup),
            "{gone}"
        );
    }
    for code in [
        (Invalid::GroupRemoved, "group_removed"),
        (Invalid::NotAHost, "not_a_host"),
        (Invalid::AddressTaken, "address_taken"),
        (Invalid::TooManyGroups, "too_many_groups"),
        (Invalid::NotAGroup, "not_a_group"),
    ] {
        assert_eq!(code.0.code(), code.1);
    }
}

#[test]
fn a_removed_group_frees_its_address_and_never_returns() {
    let mut log = Log::new();
    log.add_host("host-a", 1);
    log.add_host("host-b", 1);
    log.set(group(P, "One", "one", &["host-a", "host-b"]));
    assert!(log.m.may_message("host-a", "host-b"));
    let effects = log.remove(P);
    assert_eq!(
        effects.last(),
        Some(&Effect::GroupRemoved { group_id: P.into() })
    );
    assert_eq!(log.m.group(P), None);
    assert!(log.m.group_removed(P));
    assert_eq!(log.m.groups().count(), 0);
    assert!(log.m.host_groups("host-a").is_empty());
    assert!(!log.m.may_message("host-a", "host-b"));
    // The id is never set again, whatever the state; a second removal
    // names no live group.
    assert_eq!(
        log.check(&group_set(group(P, "One", "one", &["host-a", "host-b"]), T0).unwrap()),
        Check::Invalid(Invalid::GroupRemoved)
    );
    assert_eq!(
        log.check(&group_remove(P, T0).unwrap()),
        Check::Invalid(Invalid::NotAGroup)
    );
    // The address is free again.
    log.set(group(Q, "One again", "ONE", &["host-a"]));
    assert_eq!(
        log.m.group_by_address("one").map(|p| p.id.as_str()),
        Some(Q)
    );
    assert!(!log.m.group_removed(Q));
    assert!(!log.m.group_removed(R), "an id never set was never removed");
    log.assert_replays();
}

/// `remove_host` takes the host out of every live group at once, with no
/// entry signed for it; a group left with no hosts stays live; a host
/// added after its removal is in no group until a `group_set` lists it.
#[test]
fn remove_host_takes_the_host_out_of_every_group() {
    let mut log = Log::new();
    for host in ["host-a", "host-b", "host-c"] {
        log.add_host(host, 1);
    }
    log.set(group(P, "One", "one", &["host-a", "host-b", "host-c"]));
    log.set(group(Q, "Two", "two", &["host-c"]));
    log.set(group(R, "Three", "three", &["host-a", "host-b"]));
    let seq = log.m.head().seq;
    let effects = log.remove_host("host-c");
    assert_eq!(log.m.head().seq, seq + 1, "no entry but the remove_host");
    assert!(effects.contains(&Effect::HostRemoved {
        host_id: "host-c".into()
    }));
    assert_eq!(log.m.group(P).unwrap().hosts, ["host-a", "host-b"]);
    assert!(log.m.group(Q).unwrap().hosts.is_empty());
    assert_eq!(
        ids(log.m.groups()),
        [P, Q, R],
        "a group with no hosts stays live"
    );
    assert!(log.m.host_groups("host-c").is_empty());
    assert!(!log.m.may_message("host-a", "host-c"));
    assert!(log.m.may_message("host-a", "host-b"));
    log.assert_replays();
    // A removed host is no current host: no group may list it.
    assert_eq!(
        log.check(&group_set(group(Q, "Two", "two", &["host-c"]), T0).unwrap()),
        Check::Invalid(Invalid::NotAHost)
    );

    // Added again: in no group until a set lists it.
    log.add_host("host-c", 2);
    assert!(log.m.host_groups("host-c").is_empty());
    assert_eq!(log.m.group(P).unwrap().hosts, ["host-a", "host-b"]);
    assert!(!log.m.may_message("host-a", "host-c"));
    log.set(group(P, "One", "one", &["host-a", "host-c"]));
    assert_eq!(ids(log.m.host_groups("host-c")), [P]);
    assert!(log.m.may_message("host-a", "host-c"));
    assert!(log.m.host_groups("host-b").iter().all(|p| p.id == R));
    log.assert_replays();
}

/// An `add_host` of a current host at a higher generation (the host paired
/// again) changes no group.
#[test]
fn a_host_paired_again_keeps_its_groups() {
    let mut log = Log::new();
    log.add_host("host-a", 1);
    log.add_host("host-b", 1);
    log.set(group(P, "One", "one", &["host-a", "host-b"]));
    log.set(group(Q, "Two", "two", &["host-a"]));
    let before: Vec<Group> = log.m.groups().cloned().collect();
    log.add_host("host-a", 2);
    assert_eq!(log.m.host("host-a").unwrap().host_trust_gen, 2);
    assert_eq!(log.m.groups().cloned().collect::<Vec<_>>(), before);
    assert_eq!(ids(log.m.host_groups("host-a")), [P, Q]);
    assert!(log.m.may_message("host-a", "host-b"));
    log.assert_replays();
}

/// designs/groups.md §6: two hosts may message each other when both are
/// current hosts in one live group whose `messaging` is `true`.
#[test]
fn messaging_needs_one_live_group_with_messaging_holding_both() {
    let mut log = Log::new();
    for host in ["host-a", "host-b", "host-c"] {
        log.add_host(host, 1);
    }
    assert!(!log.m.may_message("host-a", "host-b"), "no group");
    let quiet = Group {
        messaging: false,
        ..group(P, "Quiet", "quiet", &["host-a", "host-b"])
    };
    log.set(quiet.clone());
    assert!(log.m.messaging_groups("host-a", "host-b").is_empty());
    assert!(!log.m.may_message("host-a", "host-b"), "messaging is false");
    // Two groups that each hold one of the two don't add up.
    log.set(group(Q, "Loud", "loud", &["host-b", "host-c"]));
    log.set(group(R, "Other", "other", &["host-a"]));
    assert!(!log.m.may_message("host-a", "host-b"));
    assert!(!log.m.may_message("host-a", "host-c"));
    assert!(log.m.may_message("host-b", "host-c"));
    assert!(log.m.may_message("host-c", "host-b"), "either way");
    assert_eq!(ids(log.m.messaging_groups("host-c", "host-b")), [Q]);
    // A host and itself are not two hosts; a host the list never held is
    // in no group.
    assert!(!log.m.may_message("host-b", "host-b"));
    assert!(!log.m.may_message("host-b", "host-z"));
    // Every group that holds both, by id.
    log.set(group(
        P,
        "Quiet no more",
        "quiet",
        &["host-a", "host-b", "host-c"],
    ));
    assert_eq!(ids(log.m.messaging_groups("host-b", "host-c")), [P, Q]);
    assert!(log.m.may_message("host-a", "host-b"));
    // Switched off, left out, removed: each ends it.
    log.set(quiet);
    assert!(!log.m.may_message("host-a", "host-b"));
    log.set(group(Q, "Loud", "loud", &["host-c"]));
    assert!(!log.m.may_message("host-b", "host-c"));
    log.set(group(Q, "Loud", "loud", &["host-b", "host-c"]));
    log.remove(Q);
    assert!(!log.m.may_message("host-b", "host-c"));
    // A group with messaging may list a host that has no `host_enc_key`:
    // none of these hosts has one.
    assert!(log.m.host_enc_key("host-a").is_none());
    log.assert_replays();
}

#[test]
fn group_entries_need_a_native_manager() {
    let mut log = Log::new();
    log.add_host("host-a", 1);
    let mut phone_keys = SoftwareKeys::new();
    let phone = Member {
        device_id: "dev-phone".into(),
        auth_key: phone_keys.generate(auth(), Alg::Ed25519).unwrap(),
        kind: MemberKind::Native {
            enc_key: phone_keys.generate(KeyId::new("enc"), Alg::X25519).unwrap(),
            roles: [Role::Control, Role::View].into(),
        },
    };
    log.apply(Action::Add { member: phone });
    log.set(group(P, "One", "one", &["host-a"]));
    // A native member without `manage`: R9.2's check, before the group's
    // own (a set that also takes a live address and lists no current host,
    // a removal of an id that names no group).
    for action in [
        group_set(group(Q, "Two", "one", &["host-z"]), T0).unwrap(),
        group_remove(Q, T0).unwrap(),
        group_remove(P, T0).unwrap(),
    ] {
        let body = log.m.draft("dev-phone", log.at, &action);
        let entry = sign_entry(&phone_keys, &auth(), body).unwrap();
        assert_eq!(
            log.m.check_next(&entry),
            Check::Invalid(Invalid::SignerNotManager),
            "{action:?}"
        );
    }
    // The recovery key signs only `recovery_add`.
    for mut by_kit in [remove_body(json!(P)), set_body(good_group())] {
        by_kit["signer"] = json!("recovery");
        assert_eq!(read(&by_kit), Err(Invalid::RecoverySignerAction));
    }
}

#[test]
fn the_builders_make_what_the_verifier_reads() {
    let mut log = Log::new();
    log.add_host("host-a", 1);
    log.add_host("host-b", 1);
    // `hosts` is a set: any order, duplicates collapse.
    let set = group_set(
        Group {
            repos_hash: Some(Hash32([0xab; 32])),
            ..group(
                P,
                "Truck and Genie",
                "truck-genie",
                &["host-b", "host-a", "host-b"],
            )
        },
        T0,
    )
    .unwrap();
    let body = log.m.draft("dev-mac", T0, &set);
    // The design's example body (designs/groups.md §2), field for field.
    assert_eq!(body["action"], "group_set");
    assert_eq!(body["group"], good_group());
    assert_eq!(read(&body).unwrap(), set);
    let entry = log.sign(&set).unwrap();
    assert_eq!(entry.action, set);
    assert_eq!(entry.subject(), None);
    // As received: the signed wire bytes parse back to the same entry.
    let again = Entry::parse_bytes(entry.object().to_json().to_string().as_bytes()).unwrap();
    assert_eq!(again, entry);
    // A hand-built action out of order fails at signing, as the verifier
    // would refuse it.
    let unsorted = Action::GroupSet {
        group: group(P, "n", "a", &["host-b", "host-a"]),
    };
    assert_eq!(log.sign(&unsorted), Err(Invalid::ArrayNotCanonical));
    // The builder refuses what the verifier's reading would.
    for bad in [
        group("not-an-id", "n", "a", &[]),
        group(P, "", "a", &[]),
        group(P, "n", "astation", &[]),
        group(P, "n", "a", &["host/a"]),
    ] {
        assert_eq!(
            group_set(bad.clone(), T0),
            Err(Invalid::BadGroup),
            "{bad:?}"
        );
    }

    let remove = group_remove(P, T0).unwrap();
    assert_eq!(remove, Action::GroupRemove { group_id: P.into() });
    let body = log.m.draft("dev-mac", T0, &remove);
    assert_eq!(body["action"], "group_remove");
    assert_eq!(body["group_id"], P);
    assert_eq!(read(&body).unwrap(), remove);
    assert_eq!(group_remove("one", T0), Err(Invalid::BadGroup));
    assert_eq!(set.name(), "group_set");
    assert_eq!(remove.name(), "group_remove");
    assert!(!set.is_pending_type() && !remove.is_pending_type());
}

/// The address a manager's app makes from a name, against the list's live
/// groups.
#[test]
fn an_address_is_made_from_a_name_against_the_list() {
    let mut log = Log::new();
    assert_eq!(log.m.group_address("Truck and Genie"), "Truck-and-Genie");
    log.set(group(P, "Truck and Genie", "truck-and-genie", &[]));
    assert_eq!(log.m.group_address("Truck and Genie"), "Truck-and-Genie-2");
    log.set(group(Q, "Truck and Genie", "Truck-and-Genie-2", &[]));
    assert_eq!(
        log.m.group_address("truck  and  genie"),
        "truck-and-genie-3"
    );
    // A removed group's address is free again.
    log.remove(P);
    assert_eq!(log.m.group_address("Truck and Genie"), "Truck-and-Genie");
    // `astation` is reserved; a name that keeps no character is `group`.
    assert_eq!(log.m.group_address("Astation"), "Astation-2");
    assert_eq!(log.m.group_address("卡车"), "group");
    // What it makes is an address the verifier takes.
    for name in ["Truck and Genie", "astation", "卡车", "", &"x".repeat(300)] {
        let address = log.m.group_address(name);
        let made = group(R, "n", &address, &[]);
        assert_eq!(
            log.check(&group_set(made, T0).unwrap()),
            Check::Valid,
            "{name:?} gave {address:?}"
        );
    }
    let none: [&str; 0] = [];
    assert_eq!(address_from_name("a/b", none), "a-b");
}

#[test]
fn check_change_knows_the_group_limit() {
    let mut log = Log::new();
    for n in 0..MAX_HOSTS {
        log.add_host(&format!("host-{n:02}"), 1);
    }
    let set = group_set(group(P, "One", "one", &["host-00", "host-01"]), log.at).unwrap();
    // Hosts full: a group adds no host.
    assert_eq!(check_change(&log.m, &set, log.at), Ok(()));
    log.apply(set.clone());
    // Never paced: the same group again at once, another state, a
    // removal.
    let wider = group_set(
        group(P, "One", "one", &["host-00", "host-01", "host-02"]),
        log.at,
    )
    .unwrap();
    let remove = group_remove(P, log.at).unwrap();
    for action in [&set, &wider, &remove] {
        assert_eq!(check_change(&log.m, action, log.at), Ok(()), "{action:?}");
        assert_eq!(check_change(&log.m, action, 0), Ok(()), "{action:?}");
    }
    // 64 live groups: no set of an id that isn't live; a live group's
    // change and a removal still fit.
    for n in 1..MAX_GROUPS {
        log.set(group(&filler_id(n), "Filler", &format!("filler-{n}"), &[]));
    }
    let another = group_set(group(Q, "Two", "two", &[]), log.at).unwrap();
    assert_eq!(
        check_change(&log.m, &another, log.at),
        Err(ChangeRefusal::GroupsFull)
    );
    assert_eq!(
        log.check(&another),
        Check::Invalid(Invalid::TooManyGroups),
        "what the verifier would say"
    );
    for action in [&set, &wider, &remove] {
        assert_eq!(check_change(&log.m, action, log.at), Ok(()), "{action:?}");
    }
    log.remove(&filler_id(1));
    assert_eq!(check_change(&log.m, &another, log.at), Ok(()));
    // A full log: no entry at all.
    let phone = {
        let mut keys = SoftwareKeys::new();
        Member {
            device_id: "dev-phone".into(),
            auth_key: keys.generate(auth(), Alg::Ed25519).unwrap(),
            kind: MemberKind::Native {
                enc_key: keys.generate(KeyId::new("enc"), Alg::X25519).unwrap(),
                roles: [Role::View].into(),
            },
        }
    };
    log.apply(Action::Add { member: phone });
    let mut toggle = false;
    while log.m.head().seq < MAX_ENTRIES {
        toggle = !toggle;
        let roles = if toggle {
            [Role::Control, Role::View].into()
        } else {
            [Role::View].into()
        };
        let action = Action::SetRoles {
            device_id: "dev-phone".into(),
            change: RolesChange::Native(roles),
        };
        let entry = parse_wire(log.m.draft("dev-mac", log.at, &action)).unwrap();
        log.m.append_unchecked_for_tests(entry, &now(log.at));
    }
    for action in [&set, &wider, &remove, &another] {
        assert_eq!(
            check_change(&log.m, action, log.at),
            Err(ChangeRefusal::LogFull),
            "{action:?}"
        );
    }
}

/// The list as of each entry (`Membership::prefixes`; designs/groups.md
/// §10: each host acts on what its own committed list says, entry by
/// entry) is the list `verify_chain` derives from that prefix of the
/// entries, with the same genesis pin and clock: its groups, the hosts in
/// them and who may message whom, at every position, read forward once.
#[test]
fn the_list_as_of_each_entry_is_the_verified_prefix() {
    let mut log = Log::new();
    for host in ["host-a", "host-b", "host-c"] {
        log.add_host(host, 1);
    }
    log.set(group(P, "One", "one", &["host-a", "host-b"]));
    log.set(Group {
        messaging: false,
        ..group(P, "One", "one", &["host-a", "host-b"])
    });
    log.set(group(P, "One", "uno", &["host-a", "host-b"]));
    log.set(group(Q, "Two", "two", &["host-a", "host-c"]));
    log.remove(Q);
    log.set(group(R, "Three", "two", &["host-a", "host-c"]));
    log.remove_host("host-c");
    log.add_host("host-c", 2);
    log.add_host("host-b", 2);
    log.set(group(R, "Three", "two", &["host-a", "host-c"]));
    let head = log.m.head().seq;
    let hosts = ["host-a", "host-b", "host-c", "host-z"];
    let mut prefixes = log.m.prefixes();
    for seq in 1..=head {
        let len = usize::try_from(seq).unwrap();
        let fresh = Membership::verify_chain(
            ACCOUNT,
            &log.m.genesis_hash(),
            &log.m.entries()[..len],
            &now(log.at),
        )
        .unwrap();
        assert_eq!(fresh.deferred, None);
        let view = prefixes.as_of(seq).unwrap();
        let then = &fresh.membership;
        assert_eq!(view.head(), then.head());
        assert_eq!(
            view.groups().collect::<Vec<_>>(),
            then.groups().collect::<Vec<_>>(),
            "as of {seq}"
        );
        for id in [P, Q, R] {
            assert_eq!(view.group(id), then.group(id), "{id} as of {seq}");
            assert_eq!(view.group_removed(id), then.group_removed(id));
        }
        for address in ["one", "uno", "two"] {
            assert_eq!(
                view.group_by_address(address),
                then.group_by_address(address)
            );
        }
        for host in hosts {
            assert_eq!(view.host(host), then.host(host), "{host} as of {seq}");
            assert_eq!(view.host_groups(host), then.host_groups(host));
            assert_eq!(
                view.host_membership_epoch(host),
                then.host_membership_epoch(host)
            );
            for other in hosts {
                assert_eq!(
                    view.messaging_groups(host, other),
                    then.messaging_groups(host, other),
                    "{host} and {other} as of {seq}"
                );
                assert_eq!(view.may_message(host, other), then.may_message(host, other));
            }
        }
    }
    let last = prefixes.as_of(head).unwrap();
    assert_eq!(last.head(), log.m.head());
    assert_eq!(last.group(R), log.m.group(R));
    assert!(prefixes.as_of(head - 1).is_none(), "never backwards");
    assert!(prefixes.as_of(head + 1).is_none());
}
