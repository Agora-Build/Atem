//! The hold at an unknown action (designs/projects.md §8) through a
//! carriage and a chain read, the way a host and an app drive the
//! verifier. The entry's own conditions, one by one, are the vectors'
//! (`r9-vectors-membership-log`, the `U*` labels); this file is what
//! happens around a held entry: what commits, what is read after it, and
//! the reply to its carrier.
use atem_client::canonical::StrictValue;
use atem_client::encoding::Hash32;
use atem_client::membership::{
    Action, Admission, Conflict, Entry, HostNow, HostRecord, Invalid, Member, MemberKind,
    Membership, Role, Stop, UnknownAction, UnknownEntry, VERIFIER_VERSION, VerifierInventory,
    action_name_ok, draft_on, known_actions, sign_entry,
};
use atem_client::{Alg, KeyId, PublicKey, SignedObject, SoftwareKeys};
use serde_json::{Value, json};

const ACCOUNT: &str = "acct-hold";
const T0: u64 = 1_793_620_800_000;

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

/// A list whose genesis is `dev-mac`, a native manager; `dev-view` is a
/// native member holding `view` only once [`Log::add_viewer`] ran.
struct Log {
    m: Membership,
    mac: SoftwareKeys,
    viewer: SoftwareKeys,
    host_key: PublicKey,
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
                        roles: [Role::Control, Role::Manage, Role::View]
                            .into_iter()
                            .collect(),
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
            viewer: SoftwareKeys::new(),
            host_key,
        }
    }

    fn add_host(&self, host_id: &str) -> Action {
        Action::AddHost {
            host: HostRecord {
                host_id: host_id.into(),
                host_trust_gen: 1,
                host_key: self.host_key.clone(),
                machine: None,
            },
        }
    }

    /// `action` drafted on `on`'s head and signed by `dev-mac`.
    fn sign_on(&self, on: &Membership, action: &Action) -> Entry {
        sign_entry(&self.mac, &auth(), on.draft("dev-mac", T0 + 1, action)).unwrap()
    }

    /// Commits `action` as a host does.
    fn apply(&mut self, action: &Action) -> Entry {
        let entry = self.sign_on(&self.m, action);
        let eval = self
            .m
            .evaluate_objects(&[entry.object().clone()], &now(T0 + 1));
        assert_eq!(eval.stop, None, "{action:?}");
        self.m = eval.next;
        entry
    }

    fn add_viewer(&mut self) {
        let auth_key = self.viewer.generate(auth(), Alg::Ed25519).unwrap();
        let enc_key = self
            .viewer
            .generate(KeyId::new("enc"), Alg::X25519)
            .unwrap();
        self.apply(&Action::Add {
            member: Member {
                device_id: "dev-view".into(),
                auth_key,
                kind: MemberKind::Native {
                    enc_key,
                    roles: [Role::View].into_iter().collect(),
                },
            },
        });
    }

    /// An entry of the action `project_archive`, which no verifier knows,
    /// drafted on `on`'s head: a known entry's body with the action
    /// replaced and a field no rule names, signed by `dev-mac`.
    fn unknown_on(&self, on: &Membership) -> SignedObject {
        self.unknown_by(on, "dev-mac", &self.mac)
    }

    fn unknown_by(&self, on: &Membership, signer: &str, keys: &SoftwareKeys) -> SignedObject {
        let mut body = on.draft(signer, T0 + 2, &self.add_host("host-z"));
        body["action"] = "project_archive".into();
        body["until"] = json!({"at": 1});
        SignedObject::sign(keys, &auth(), body).unwrap()
    }
}

fn archive(seq: u64) -> UnknownAction {
    UnknownAction {
        seq,
        action: "project_archive".into(),
    }
}

/// After `first`: the list `first` leaves.
fn after(m: &Membership, first: &Entry) -> Membership {
    let eval = m.evaluate_objects(&[first.object().clone()], &now(T0 + 1));
    assert_eq!(eval.stop, None);
    eval.next
}

/// A carriage commits the entries before the unknown action and nothing
/// from it on; whatever follows it isn't read, a known entry or bytes no
/// verifier takes. Nothing is frozen and nobody is fenced: no effect but
/// the committed entries'.
#[test]
fn a_carriage_commits_up_to_the_unknown_action() {
    let log = Log::new();
    let first = log.sign_on(&log.m, &log.add_host("host-a"));
    let second = after(&log.m, &first);
    let unknown = log.unknown_on(&second);
    // What a later verifier would take after it: an entry at seq 4 on a
    // hash this verifier can't compute, so nothing here could judge it.
    let mut later = second.draft("dev-mac", T0 + 3, &log.add_host("host-b"));
    later["seq"] = json!(4);
    let later = SignedObject::sign(&log.mac, &auth(), later).unwrap();

    let carried = [first.object().clone(), unknown.clone(), later];
    let eval = log.m.evaluate_objects(&carried, &now(T0 + 5));
    assert_eq!(
        eval.stop,
        Some(Stop::UnknownAction {
            index: 1,
            unknown: archive(3)
        })
    );
    assert_eq!(eval.appended, 1);
    assert_eq!(eval.next, second, "the list up to the entry before it");
    assert_eq!(eval.next.head().seq, 2);
    assert!(eval.next.frozen().is_none());
    assert!(eval.next.host("host-a").is_some());
    assert!(eval.next.host("host-z").is_none(), "no field of it is read");
    assert_eq!(
        eval.admission("dev-mac", false, &now(T0 + 5)),
        Admission::UnknownAction(archive(3)),
        "its carrier is told the host needs an update"
    );

    // The same carriage again, on the list that committed its first entry:
    // the hold is found again at the same entry (a held host that is
    // carried its tail once more).
    let again = second.evaluate_objects(&carried[1..], &now(T0 + 6));
    assert_eq!(
        again.stop,
        Some(Stop::UnknownAction {
            index: 0,
            unknown: archive(3)
        })
    );
    assert_eq!((again.appended, &again.next), (0, &second));
}

/// An unknown action that doesn't hold refuses the carriage whole, as an
/// entry that doesn't read always did: nothing before it commits either.
#[test]
fn an_unknown_action_that_does_not_hold_refuses_the_whole_carriage() {
    let mut log = Log::new();
    log.add_viewer();
    let first = log.sign_on(&log.m, &log.add_host("host-a"));
    let second = after(&log.m, &first);
    let refused = |object: SignedObject, why: &str| {
        let eval = log
            .m
            .evaluate_objects(&[first.object().clone(), object], &now(T0 + 5));
        assert!(
            matches!(
                eval.stop,
                Some(Stop::Invalid {
                    index: 1,
                    reason: Invalid::Malformed(_)
                })
            ),
            "{why}: {:?}",
            eval.stop
        );
        assert_eq!((eval.appended, &eval.next), (0, &log.m), "{why}");
        assert!(
            matches!(
                eval.admission("dev-mac", false, &now(T0 + 5)),
                Admission::Invalid { index: 1, .. }
            ),
            "{why}"
        );
    };

    refused(
        log.unknown_by(&second, "dev-view", &log.viewer),
        "signed by a member without manage",
    );
    refused(
        log.unknown_by(&second, "dev-mac", &log.viewer),
        "a signature that doesn't verify under the signer's key",
    );
    let mut elsewhere = second.draft("dev-mac", T0 + 2, &log.add_host("host-z"));
    elsewhere["action"] = "project_archive".into();
    elsewhere["prev_hash"] = "ab".repeat(32).into();
    refused(
        SignedObject::sign(&log.mac, &auth(), elsewhere).unwrap(),
        "not chained to the entry before it",
    );
}

/// The entries before it are judged first: when one of them stops the
/// carriage, the unknown entry holds nothing and the carriage is refused
/// at it, the verdict of a carriage with an entry that doesn't read.
#[test]
fn nothing_holds_behind_an_entry_that_stops_the_carriage() {
    let log = Log::new();
    // `first` removes a host the list doesn't have: invalid at its place.
    let first = log.sign_on(
        &log.m,
        &Action::RemoveHost {
            host_id: "host-a".into(),
        },
    );
    let mut body = log.m.draft("dev-mac", T0 + 2, &log.add_host("host-z"));
    body["action"] = "project_archive".into();
    body["seq"] = json!(3);
    let unknown = SignedObject::sign(&log.mac, &auth(), body).unwrap();
    let eval = log
        .m
        .evaluate_objects(&[first.object().clone(), unknown], &now(T0 + 5));
    assert!(
        matches!(
            eval.stop,
            Some(Stop::Invalid {
                index: 1,
                reason: Invalid::Malformed(_)
            })
        ),
        "{:?}",
        eval.stop
    );
    assert_eq!((eval.appended, &eval.next), (0, &log.m));
}

/// A frozen list holds at nothing: it verifies nothing new (R9.4), so an
/// unknown action carried to it gets the frozen list's answer.
#[test]
fn a_frozen_list_holds_at_nothing() {
    let mut log = Log::new();
    let fork = log.sign_on(&log.m, &log.add_host("host-b"));
    log.apply(&log.add_host("host-a"));
    let eval = log
        .m
        .evaluate_objects(&[fork.object().clone()], &now(T0 + 5));
    assert!(
        matches!(
            eval.stop,
            Some(Stop::Conflict {
                outcome: Conflict::Freeze,
                ..
            })
        ),
        "{:?}",
        eval.stop
    );
    let frozen = eval.next;
    assert!(frozen.frozen().is_some());

    let unknown = log.unknown_on(&frozen);
    let entry = UnknownEntry::read(&unknown.to_json()).expect("its common fields read");
    assert_eq!(frozen.holds_at(&entry), None);
    assert_eq!(
        log.m.holds_at(&entry),
        Some(archive(3)),
        "unfrozen, it holds"
    );
    let eval = frozen.evaluate_objects(&[unknown], &now(T0 + 6));
    assert_eq!(eval.stop, Some(Stop::Frozen));
    assert_eq!(
        eval.admission("dev-mac", false, &now(T0 + 6)),
        Admission::Frozen
    );
}

/// A chain read (an app's own log, a host's pin) ends at the held entry:
/// the list up to it, with the entry's index, and nothing after it read.
#[test]
fn a_chain_read_ends_at_the_held_entry() {
    let mut log = Log::new();
    log.apply(&log.add_host("host-a"));
    let unknown = log.unknown_on(&log.m);
    let strict =
        |value: Value| StrictValue::parse(value.to_string().as_bytes(), usize::MAX).unwrap();
    let mut chain: Vec<_> = log
        .m
        .entries()
        .iter()
        .map(|entry| strict(entry.object().to_json()))
        .collect();
    chain.push(strict(unknown.to_json()));
    chain.push(strict(json!({"not": "an entry"})));
    let genesis = log.m.genesis_hash();
    let read = Membership::verify_chain_values(ACCOUNT, &genesis, &chain, &now(T0 + 5)).unwrap();
    assert_eq!(read.unknown_action, Some((2, archive(3))));
    assert_eq!(read.deferred, None);
    assert_eq!(read.membership, log.m);

    // The same chain whose unknown entry a viewer signed doesn't hold: the
    // read fails at it with the reason it didn't read.
    log.add_viewer();
    let by_viewer = log.unknown_by(&log.m, "dev-view", &log.viewer);
    let mut chain: Vec<_> = log
        .m
        .entries()
        .iter()
        .map(|entry| strict(entry.object().to_json()))
        .collect();
    chain.push(strict(by_viewer.to_json()));
    let failed =
        Membership::verify_chain_values(ACCOUNT, &genesis, &chain, &now(T0 + 5)).unwrap_err();
    assert_eq!(failed.index, 3);
    assert!(matches!(failed.reason, Invalid::Malformed(_)), "{failed:?}");
}

/// What a verifier reports of itself (R9.2), and the action grammar the
/// hold reads an unknown action by.
#[test]
fn the_verifier_is_version_3_with_fourteen_actions() {
    let ours = VerifierInventory::ours();
    assert_eq!((ours.version(), VERIFIER_VERSION), (3, 3));
    assert_eq!(
        ours.actions(),
        [
            "add",
            "add_host",
            "genesis",
            "host_enc_key",
            "k_backup",
            "project_remove",
            "project_set",
            "recovery_add",
            "recovery_approve",
            "recovery_veto",
            "remove",
            "remove_host",
            "set_recovery_key",
            "set_roles",
        ]
    );
    assert_eq!(ours.actions(), known_actions());
    for name in ["a", "project_archive", "x9_", &"a".repeat(32)] {
        assert!(action_name_ok(name), "{name}");
    }
    for name in [
        "",
        "9a",
        "_a",
        "Project",
        "project-archive",
        "a b",
        &"a".repeat(33),
    ] {
        assert!(!action_name_ok(name), "{name}");
    }
}

/// The refusal a held host sends carries the entry as `unknown_action`;
/// a reader takes exactly a `seq` within 1 to 2^53 − 1 and a well-formed
/// action, whatever else the object holds.
#[test]
fn the_unknown_action_reads_from_its_refusal() {
    let read = |value: Value| UnknownAction::from_json(&value);
    assert_eq!(
        read(json!({"seq": 9, "action": "project_archive"})),
        Some(archive(9))
    );
    assert_eq!(
        read(json!({"seq": 9, "action": "project_archive", "more": [1]})),
        Some(archive(9)),
        "a member a later host adds is ignored"
    );
    for bad in [
        json!({"seq": 0, "action": "project_archive"}),
        json!({"seq": 9_007_199_254_740_992u64, "action": "project_archive"}),
        json!({"seq": "9", "action": "project_archive"}),
        json!({"seq": 9, "action": "Project"}),
        json!({"seq": 9}),
        json!({"action": "project_archive"}),
        json!("project_archive"),
    ] {
        assert_eq!(read(bad.clone()), None, "{bad}");
    }
}
