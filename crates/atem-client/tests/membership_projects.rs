//! Projects in the device list (designs/projects.md §2, §6, §10):
//! `project_set` and `project_remove`, through the public API the way a host
//! or a managing device drives the verifier. Each test builds its own log
//! with its own software keys.
use atem_client::encoding::{Hash32, b64u};
use atem_client::membership::{
    Action, ChangeRefusal, Check, Effect, Entry, HostNow, HostRecord, Invalid, MAX_ENTRIES,
    MAX_HOSTS, MAX_PROJECTS, Member, MemberKind, Membership, Project, Role, RolesChange,
    address_from_name, check_body, check_change, draft_on, project_remove, project_set, sign_entry,
};
use atem_client::{Alg, KeyId, PublicKey, SoftwareKeys};
use serde_json::{Value, json};

const ACCOUNT: &str = "acct-projects";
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

    /// A `project_set` of `project`, applied.
    fn set(&mut self, project: Project) -> Vec<Effect> {
        let action =
            project_set(project.clone(), self.at).unwrap_or_else(|e| panic!("{project:?}: {e}"));
        self.apply(action)
    }

    fn remove(&mut self, project_id: &str) -> Vec<Effect> {
        let action = project_remove(project_id, self.at).unwrap();
        self.apply(action)
    }

    /// The stored form reads back as the same state, and a fresh verifier
    /// of the same entries derives the same projects (both replay them).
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

/// The project `id` named `name` at `address` with `hosts`, messaging on,
/// no repos.
fn project(id: &str, name: &str, address: &str, hosts: &[&str]) -> Project {
    Project {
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

fn ids<'a>(projects: impl IntoIterator<Item = &'a Project>) -> Vec<&'a str> {
    projects.into_iter().map(|p| p.id.as_str()).collect()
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

fn good_project() -> Value {
    json!({"id": P, "name": "Truck and Genie", "address": "truck-genie",
           "hosts": ["host-a", "host-b"], "messaging": true, "repos_hash": "ab".repeat(32)})
}

fn set_body(project: Value) -> Value {
    body(json!({"action": "project_set", "project": project}))
}

fn remove_body(project_id: Value) -> Value {
    body(json!({"action": "project_remove", "project_id": project_id}))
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
fn a_project_set_gives_the_project_its_whole_state() {
    let mut log = Log::new();
    for host in ["host-a", "host-b", "host-c"] {
        log.add_host(host, 1);
    }
    let first = Project {
        repos_hash: Some(Hash32([7; 32])),
        ..project(P, "Truck and Genie", "truck-genie", &["host-a", "host-b"])
    };
    let effects = log.set(first.clone());
    assert_eq!(
        effects.last(),
        Some(&Effect::ProjectSet {
            project_id: P.into()
        })
    );
    assert_eq!(log.m.project(P), Some(&first));
    assert_eq!(ids(log.m.projects()), [P]);
    assert_eq!(log.m.project_by_address("TRUCK-genie"), Some(&first));
    assert_eq!(log.m.project_by_address("truck"), None);
    assert_eq!(ids(log.m.host_projects("host-a")), [P]);
    assert_eq!(ids(log.m.host_projects("host-b")), [P]);
    assert!(log.m.host_projects("host-c").is_empty());
    assert!(!log.m.project_removed(P));
    log.assert_replays();

    // A set naming a live id replaces the project's whole state, a rename
    // included: nothing is merged.
    let second = Project {
        messaging: false,
        ..project(P, "卡车", "trucks", &["host-b", "host-c"])
    };
    log.set(second.clone());
    assert_eq!(log.m.project(P), Some(&second));
    assert_eq!(log.m.projects().count(), 1);
    assert_eq!(log.m.project_by_address("truck-genie"), None);
    assert!(log.m.host_projects("host-a").is_empty());
    assert_eq!(ids(log.m.host_projects("host-c")), [P]);
    // The same state again is a valid entry too.
    assert_eq!(
        log.check(&project_set(second, log.at).unwrap()),
        Check::Valid
    );
    // No hosts at all is a project; so is one host.
    log.set(project(Q, "Empty", "empty", &[]));
    log.set(project(R, "Alone", "alone", &["host-a"]));
    assert_eq!(ids(log.m.projects()), [P, Q, R]);
    assert!(log.m.project(Q).unwrap().hosts.is_empty());
    log.assert_replays();
}

/// designs/projects.md §2's table, the first row of its details: every
/// field of `project` follows the table, read when the entry is read.
#[test]
fn every_field_follows_the_table() {
    assert!(read(&set_body(good_project())).is_ok());
    let edit = |field: &str, value: Value| {
        let mut project = good_project();
        project[field] = value;
        read(&set_body(project))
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
            Err(Invalid::BadProject),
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
    // `repos_hash` absent: the project has no repos. Every other field is
    // required.
    let without = |field: &str| {
        let mut project = good_project();
        project.as_object_mut().unwrap().remove(field);
        read(&set_body(project))
    };
    assert!(matches!(
        without("repos_hash"),
        Ok(Action::ProjectSet { project }) if project.repos_hash.is_none()
    ));
    for field in ["id", "name", "address", "hosts", "messaging"] {
        assert_eq!(without(field), Err(Invalid::BadProject), "{field}");
    }
    for not_an_object in [json!("p"), json!(7), json!(true)] {
        assert_eq!(read(&set_body(not_an_object)), Err(Invalid::BadProject));
    }
    assert!(matches!(
        read(&body(json!({"action": "project_set"}))),
        Err(Invalid::Malformed(_))
    ));
    // `hosts` is a set on the wire: unsorted or repeated is R9.2's
    // `array_not_canonical`, before the project's own rules.
    for hosts in [json!(["host-b", "host-a"]), json!(["host-a", "host-a"])] {
        assert_eq!(
            edit("hosts", hosts.clone()),
            Err(Invalid::ArrayNotCanonical),
            "{hosts}"
        );
    }
    let mut unsorted_and_bad = good_project();
    unsorted_and_bad["hosts"] = json!(["host-b", "host-a"]);
    unsorted_and_bad["address"] = json!("astation");
    assert_eq!(
        read(&set_body(unsorted_and_bad)),
        Err(Invalid::ArrayNotCanonical)
    );
    // `project` holds exactly its fields; so does the body.
    for (field, value) in [("ops", json!("launch")), ("archived", json!(false))] {
        assert_eq!(edit(field, value), Err(Invalid::UnknownField), "{field}");
    }
    let mut beside = set_body(good_project());
    beside["project_id"] = json!(P);
    assert_eq!(read(&beside), Err(Invalid::UnknownField));
    // No null anywhere.
    assert_eq!(
        parse_wire(set_body({
            let mut project = good_project();
            project["repos_hash"] = Value::Null;
            project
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
    assert_eq!(Invalid::BadProject.code(), "bad_project");

    // `project_remove` carries `project_id` in place of `project`.
    assert_eq!(
        read(&remove_body(json!(P))),
        Ok(Action::ProjectRemove {
            project_id: P.into()
        })
    );
    for bad in [
        json!("truck-genie"),
        json!(P.to_uppercase()),
        json!(""),
        json!(7),
    ] {
        assert_eq!(
            read(&remove_body(bad.clone())),
            Err(Invalid::BadProject),
            "{bad}"
        );
    }
    assert!(matches!(
        read(&body(json!({"action": "project_remove"}))),
        Err(Invalid::Malformed(_))
    ));
    let mut with_project = remove_body(json!(P));
    with_project["project"] = good_project();
    assert_eq!(read(&with_project), Err(Invalid::UnknownField));
    assert_eq!(
        read(&remove_body(json!([P]))),
        Err(Invalid::ArrayNotCanonical),
        "an array only where a set is"
    );
}

/// The details after R9.2's own checks come in designs/projects.md §2's
/// order: `project_removed`, `not_a_host`, `address_taken`,
/// `too_many_projects`. Each adjacent pair is an entry that breaks both
/// rules and gets the earlier one's detail.
#[test]
fn the_chain_rules_come_in_their_order() {
    let mut log = Log::new();
    log.add_host("host-a", 1);
    log.add_host("host-b", 1);
    log.set(project(P, "One", "one", &["host-a"]));
    log.set(project(Q, "Two", "two", &[]));
    log.remove(Q);
    let invalid = |log: &Log, project: Project| match log.check(&project_set(project, T0).unwrap())
    {
        Check::Invalid(reason) => reason.code(),
        other => panic!("{other:?}"),
    };

    // Each rule alone.
    assert_eq!(
        invalid(&log, project(Q, "Two", "two", &[])),
        "project_removed"
    );
    assert_eq!(
        invalid(&log, project(R, "Three", "three", &["host-z"])),
        "not_a_host"
    );
    assert_eq!(
        invalid(&log, project(R, "Three", "ONE", &[])),
        "address_taken"
    );

    // project_removed before not_a_host.
    assert_eq!(
        invalid(&log, project(Q, "Two", "two", &["host-z"])),
        "project_removed"
    );
    // not_a_host before address_taken.
    assert_eq!(
        invalid(&log, project(R, "Three", "one", &["host-z"])),
        "not_a_host"
    );
    // project_removed before address_taken.
    assert_eq!(
        invalid(&log, project(Q, "Two", "one", &[])),
        "project_removed"
    );

    // Fill the list: 64 live projects.
    for n in log.m.projects().count()..MAX_PROJECTS {
        log.set(project(
            &filler_id(n),
            "Filler",
            &format!("filler-{n}"),
            &[],
        ));
    }
    assert_eq!(log.m.projects().count(), MAX_PROJECTS);
    assert_eq!(
        invalid(&log, project(R, "Three", "three", &[])),
        "too_many_projects"
    );
    // address_taken before too_many_projects.
    assert_eq!(
        invalid(&log, project(R, "Three", "Filler-7", &[])),
        "address_taken"
    );
    // not_a_host before too_many_projects.
    assert_eq!(
        invalid(&log, project(R, "Three", "three", &["host-z"])),
        "not_a_host"
    );
    // A live project's new state adds no project: it still fits, keeps its
    // own address, and may not take another's.
    let seventh = filler_id(7);
    assert_eq!(
        log.check(&project_set(project(&seventh, "Renamed", "FILLER-7", &["host-b"]), T0).unwrap()),
        Check::Valid
    );
    assert_eq!(
        invalid(&log, project(&seventh, "Renamed", "filler-8", &[])),
        "address_taken"
    );
    // A removal makes room again.
    log.remove(&filler_id(9));
    assert_eq!(
        log.check(&project_set(project(R, "Three", "filler-9", &[]), T0).unwrap()),
        Check::Valid
    );
    log.assert_replays();

    // The first row comes when the entry is read, so before every chain
    // rule (a removed id with a reserved address), and R9.2's own checks
    // before the project's (a signer without `manage`, below).
    let mut bad = log.m.draft(
        "dev-mac",
        T0,
        &project_set(project(Q, "Two", "two", &[]), T0).unwrap(),
    );
    bad["project"]["address"] = json!("astation");
    assert_eq!(read(&bad), Err(Invalid::BadProject));

    // `project_remove`: its id names a live project.
    for gone in [Q, R] {
        assert_eq!(
            log.check(&project_remove(gone, T0).unwrap()),
            Check::Invalid(Invalid::NotAProject),
            "{gone}"
        );
    }
    for code in [
        (Invalid::ProjectRemoved, "project_removed"),
        (Invalid::NotAHost, "not_a_host"),
        (Invalid::AddressTaken, "address_taken"),
        (Invalid::TooManyProjects, "too_many_projects"),
        (Invalid::NotAProject, "not_a_project"),
    ] {
        assert_eq!(code.0.code(), code.1);
    }
}

#[test]
fn a_removed_project_frees_its_address_and_never_returns() {
    let mut log = Log::new();
    log.add_host("host-a", 1);
    log.add_host("host-b", 1);
    log.set(project(P, "One", "one", &["host-a", "host-b"]));
    assert!(log.m.may_message("host-a", "host-b"));
    let effects = log.remove(P);
    assert_eq!(
        effects.last(),
        Some(&Effect::ProjectRemoved {
            project_id: P.into()
        })
    );
    assert_eq!(log.m.project(P), None);
    assert!(log.m.project_removed(P));
    assert_eq!(log.m.projects().count(), 0);
    assert!(log.m.host_projects("host-a").is_empty());
    assert!(!log.m.may_message("host-a", "host-b"));
    // The id is never set again, whatever the state; a second removal
    // names no live project.
    assert_eq!(
        log.check(&project_set(project(P, "One", "one", &["host-a", "host-b"]), T0).unwrap()),
        Check::Invalid(Invalid::ProjectRemoved)
    );
    assert_eq!(
        log.check(&project_remove(P, T0).unwrap()),
        Check::Invalid(Invalid::NotAProject)
    );
    // The address is free again.
    log.set(project(Q, "One again", "ONE", &["host-a"]));
    assert_eq!(
        log.m.project_by_address("one").map(|p| p.id.as_str()),
        Some(Q)
    );
    assert!(!log.m.project_removed(Q));
    assert!(
        !log.m.project_removed(R),
        "an id never set was never removed"
    );
    log.assert_replays();
}

/// `remove_host` takes the host out of every live project at once, with no
/// entry signed for it; a project left with no hosts stays live; a host
/// added after its removal is in no project until a `project_set` lists it.
#[test]
fn remove_host_takes_the_host_out_of_every_project() {
    let mut log = Log::new();
    for host in ["host-a", "host-b", "host-c"] {
        log.add_host(host, 1);
    }
    log.set(project(P, "One", "one", &["host-a", "host-b", "host-c"]));
    log.set(project(Q, "Two", "two", &["host-c"]));
    log.set(project(R, "Three", "three", &["host-a", "host-b"]));
    let seq = log.m.head().seq;
    let effects = log.remove_host("host-c");
    assert_eq!(log.m.head().seq, seq + 1, "no entry but the remove_host");
    assert!(effects.contains(&Effect::HostRemoved {
        host_id: "host-c".into()
    }));
    assert_eq!(log.m.project(P).unwrap().hosts, ["host-a", "host-b"]);
    assert!(log.m.project(Q).unwrap().hosts.is_empty());
    assert_eq!(
        ids(log.m.projects()),
        [P, Q, R],
        "a project with no hosts stays live"
    );
    assert!(log.m.host_projects("host-c").is_empty());
    assert!(!log.m.may_message("host-a", "host-c"));
    assert!(log.m.may_message("host-a", "host-b"));
    log.assert_replays();
    // A removed host is no current host: no project may list it.
    assert_eq!(
        log.check(&project_set(project(Q, "Two", "two", &["host-c"]), T0).unwrap()),
        Check::Invalid(Invalid::NotAHost)
    );

    // Added again: in no project until a set lists it.
    log.add_host("host-c", 2);
    assert!(log.m.host_projects("host-c").is_empty());
    assert_eq!(log.m.project(P).unwrap().hosts, ["host-a", "host-b"]);
    assert!(!log.m.may_message("host-a", "host-c"));
    log.set(project(P, "One", "one", &["host-a", "host-c"]));
    assert_eq!(ids(log.m.host_projects("host-c")), [P]);
    assert!(log.m.may_message("host-a", "host-c"));
    assert!(log.m.host_projects("host-b").iter().all(|p| p.id == R));
    log.assert_replays();
}

/// An `add_host` of a current host at a higher generation (the host paired
/// again) changes no project.
#[test]
fn a_host_paired_again_keeps_its_projects() {
    let mut log = Log::new();
    log.add_host("host-a", 1);
    log.add_host("host-b", 1);
    log.set(project(P, "One", "one", &["host-a", "host-b"]));
    log.set(project(Q, "Two", "two", &["host-a"]));
    let before: Vec<Project> = log.m.projects().cloned().collect();
    log.add_host("host-a", 2);
    assert_eq!(log.m.host("host-a").unwrap().host_trust_gen, 2);
    assert_eq!(log.m.projects().cloned().collect::<Vec<_>>(), before);
    assert_eq!(ids(log.m.host_projects("host-a")), [P, Q]);
    assert!(log.m.may_message("host-a", "host-b"));
    log.assert_replays();
}

/// designs/projects.md §6: two hosts may message each other when both are
/// current hosts in one live project whose `messaging` is `true`.
#[test]
fn messaging_needs_one_live_project_with_messaging_holding_both() {
    let mut log = Log::new();
    for host in ["host-a", "host-b", "host-c"] {
        log.add_host(host, 1);
    }
    assert!(!log.m.may_message("host-a", "host-b"), "no project");
    let quiet = Project {
        messaging: false,
        ..project(P, "Quiet", "quiet", &["host-a", "host-b"])
    };
    log.set(quiet.clone());
    assert!(log.m.messaging_projects("host-a", "host-b").is_empty());
    assert!(!log.m.may_message("host-a", "host-b"), "messaging is false");
    // Two projects that each hold one of the two don't add up.
    log.set(project(Q, "Loud", "loud", &["host-b", "host-c"]));
    log.set(project(R, "Other", "other", &["host-a"]));
    assert!(!log.m.may_message("host-a", "host-b"));
    assert!(!log.m.may_message("host-a", "host-c"));
    assert!(log.m.may_message("host-b", "host-c"));
    assert!(log.m.may_message("host-c", "host-b"), "either way");
    assert_eq!(ids(log.m.messaging_projects("host-c", "host-b")), [Q]);
    // A host and itself are not two hosts; a host the list never held is
    // in no project.
    assert!(!log.m.may_message("host-b", "host-b"));
    assert!(!log.m.may_message("host-b", "host-z"));
    // Every project that holds both, by id.
    log.set(project(
        P,
        "Quiet no more",
        "quiet",
        &["host-a", "host-b", "host-c"],
    ));
    assert_eq!(ids(log.m.messaging_projects("host-b", "host-c")), [P, Q]);
    assert!(log.m.may_message("host-a", "host-b"));
    // Switched off, left out, removed: each ends it.
    log.set(quiet);
    assert!(!log.m.may_message("host-a", "host-b"));
    log.set(project(Q, "Loud", "loud", &["host-c"]));
    assert!(!log.m.may_message("host-b", "host-c"));
    log.set(project(Q, "Loud", "loud", &["host-b", "host-c"]));
    log.remove(Q);
    assert!(!log.m.may_message("host-b", "host-c"));
    // A project with messaging may list a host that has no `host_enc_key`:
    // none of these hosts has one.
    assert!(log.m.host_enc_key("host-a").is_none());
    log.assert_replays();
}

#[test]
fn project_entries_need_a_native_manager() {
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
    log.set(project(P, "One", "one", &["host-a"]));
    // A native member without `manage`: R9.2's check, before the project's
    // own (a set that also takes a live address and lists no current host,
    // a removal of an id that names no project).
    for action in [
        project_set(project(Q, "Two", "one", &["host-z"]), T0).unwrap(),
        project_remove(Q, T0).unwrap(),
        project_remove(P, T0).unwrap(),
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
    for mut by_kit in [remove_body(json!(P)), set_body(good_project())] {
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
    let set = project_set(
        Project {
            repos_hash: Some(Hash32([0xab; 32])),
            ..project(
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
    // The design's example body (designs/projects.md §2), field for field.
    assert_eq!(body["action"], "project_set");
    assert_eq!(body["project"], good_project());
    assert_eq!(read(&body).unwrap(), set);
    let entry = log.sign(&set).unwrap();
    assert_eq!(entry.action, set);
    assert_eq!(entry.subject(), None);
    // As received: the signed wire bytes parse back to the same entry.
    let again = Entry::parse_bytes(entry.object().to_json().to_string().as_bytes()).unwrap();
    assert_eq!(again, entry);
    // A hand-built action out of order fails at signing, as the verifier
    // would refuse it.
    let unsorted = Action::ProjectSet {
        project: project(P, "n", "a", &["host-b", "host-a"]),
    };
    assert_eq!(log.sign(&unsorted), Err(Invalid::ArrayNotCanonical));
    // The builder refuses what the verifier's reading would.
    for bad in [
        project("not-an-id", "n", "a", &[]),
        project(P, "", "a", &[]),
        project(P, "n", "astation", &[]),
        project(P, "n", "a", &["host/a"]),
    ] {
        assert_eq!(
            project_set(bad.clone(), T0),
            Err(Invalid::BadProject),
            "{bad:?}"
        );
    }

    let remove = project_remove(P, T0).unwrap();
    assert_eq!(
        remove,
        Action::ProjectRemove {
            project_id: P.into()
        }
    );
    let body = log.m.draft("dev-mac", T0, &remove);
    assert_eq!(body["action"], "project_remove");
    assert_eq!(body["project_id"], P);
    assert_eq!(read(&body).unwrap(), remove);
    assert_eq!(project_remove("one", T0), Err(Invalid::BadProject));
    assert_eq!(set.name(), "project_set");
    assert_eq!(remove.name(), "project_remove");
    assert!(!set.is_pending_type() && !remove.is_pending_type());
}

/// The address a manager's app makes from a name, against the list's live
/// projects.
#[test]
fn an_address_is_made_from_a_name_against_the_list() {
    let mut log = Log::new();
    assert_eq!(log.m.project_address("Truck and Genie"), "Truck-and-Genie");
    log.set(project(P, "Truck and Genie", "truck-and-genie", &[]));
    assert_eq!(
        log.m.project_address("Truck and Genie"),
        "Truck-and-Genie-2"
    );
    log.set(project(Q, "Truck and Genie", "Truck-and-Genie-2", &[]));
    assert_eq!(
        log.m.project_address("truck  and  genie"),
        "truck-and-genie-3"
    );
    // A removed project's address is free again.
    log.remove(P);
    assert_eq!(log.m.project_address("Truck and Genie"), "Truck-and-Genie");
    // `astation` is reserved; a name that keeps no character is `project`.
    assert_eq!(log.m.project_address("Astation"), "Astation-2");
    assert_eq!(log.m.project_address("卡车"), "project");
    // What it makes is an address the verifier takes.
    for name in ["Truck and Genie", "astation", "卡车", "", &"x".repeat(300)] {
        let address = log.m.project_address(name);
        let made = project(R, "n", &address, &[]);
        assert_eq!(
            log.check(&project_set(made, T0).unwrap()),
            Check::Valid,
            "{name:?} gave {address:?}"
        );
    }
    let none: [&str; 0] = [];
    assert_eq!(address_from_name("a/b", none), "a-b");
}

#[test]
fn check_change_knows_the_project_limit() {
    let mut log = Log::new();
    for n in 0..MAX_HOSTS {
        log.add_host(&format!("host-{n:02}"), 1);
    }
    let set = project_set(project(P, "One", "one", &["host-00", "host-01"]), log.at).unwrap();
    // Hosts full: a project adds no host.
    assert_eq!(check_change(&log.m, &set, log.at), Ok(()));
    log.apply(set.clone());
    // Never paced: the same project again at once, another state, a
    // removal.
    let wider = project_set(
        project(P, "One", "one", &["host-00", "host-01", "host-02"]),
        log.at,
    )
    .unwrap();
    let remove = project_remove(P, log.at).unwrap();
    for action in [&set, &wider, &remove] {
        assert_eq!(check_change(&log.m, action, log.at), Ok(()), "{action:?}");
        assert_eq!(check_change(&log.m, action, 0), Ok(()), "{action:?}");
    }
    // 64 live projects: no set of an id that isn't live; a live project's
    // change and a removal still fit.
    for n in 1..MAX_PROJECTS {
        log.set(project(
            &filler_id(n),
            "Filler",
            &format!("filler-{n}"),
            &[],
        ));
    }
    let another = project_set(project(Q, "Two", "two", &[]), log.at).unwrap();
    assert_eq!(
        check_change(&log.m, &another, log.at),
        Err(ChangeRefusal::ProjectsFull)
    );
    assert_eq!(
        log.check(&another),
        Check::Invalid(Invalid::TooManyProjects),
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

/// The list as of each entry (`Membership::prefixes`; designs/projects.md
/// §10: each host acts on what its own committed list says, entry by
/// entry) is the list `verify_chain` derives from that prefix of the
/// entries, with the same genesis pin and clock: its projects, the hosts in
/// them and who may message whom, at every position, read forward once.
#[test]
fn the_list_as_of_each_entry_is_the_verified_prefix() {
    let mut log = Log::new();
    for host in ["host-a", "host-b", "host-c"] {
        log.add_host(host, 1);
    }
    log.set(project(P, "One", "one", &["host-a", "host-b"]));
    log.set(Project {
        messaging: false,
        ..project(P, "One", "one", &["host-a", "host-b"])
    });
    log.set(project(P, "One", "uno", &["host-a", "host-b"]));
    log.set(project(Q, "Two", "two", &["host-a", "host-c"]));
    log.remove(Q);
    log.set(project(R, "Three", "two", &["host-a", "host-c"]));
    log.remove_host("host-c");
    log.add_host("host-c", 2);
    log.add_host("host-b", 2);
    log.set(project(R, "Three", "two", &["host-a", "host-c"]));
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
            view.projects().collect::<Vec<_>>(),
            then.projects().collect::<Vec<_>>(),
            "as of {seq}"
        );
        for id in [P, Q, R] {
            assert_eq!(view.project(id), then.project(id), "{id} as of {seq}");
            assert_eq!(view.project_removed(id), then.project_removed(id));
        }
        for address in ["one", "uno", "two"] {
            assert_eq!(
                view.project_by_address(address),
                then.project_by_address(address)
            );
        }
        for host in hosts {
            assert_eq!(view.host(host), then.host(host), "{host} as of {seq}");
            assert_eq!(view.host_projects(host), then.host_projects(host));
            assert_eq!(
                view.host_membership_epoch(host),
                then.host_membership_epoch(host)
            );
            for other in hosts {
                assert_eq!(
                    view.messaging_projects(host, other),
                    then.messaging_projects(host, other),
                    "{host} and {other} as of {seq}"
                );
                assert_eq!(view.may_message(host, other), then.may_message(host, other));
            }
        }
    }
    let last = prefixes.as_of(head).unwrap();
    assert_eq!(last.head(), log.m.head());
    assert_eq!(last.project(R), log.m.project(R));
    assert!(prefixes.as_of(head - 1).is_none(), "never backwards");
    assert!(prefixes.as_of(head + 1).is_none());
}
