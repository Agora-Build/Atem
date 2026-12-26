//! Automatic unlock on a custodian's side (designs/credentials.md "Unlock",
//! "Automatic unlock" and "The machine proof"), through the public API: the
//! machine proof (`machine_proof_input`, `MachineProof::signed`,
//! `verify_machine_proof`) and the five conditions (`check_request_auto`),
//! each with every adjacent pair of its order; and the grant of an
//! automatic unlock, which asks nobody and never outlives W.
//!
//! The list is the credentials vectors' (`credentials/device-list-v1.json`)
//! with four hosts added here, one of each kind of machine and one with
//! none. The vectors of both are `credentials/cred-requests-v1.json`
//! (`tests/cred_requests.rs`).
mod support;

use atem_client::credentials::HostLock;
use atem_client::credentials::read::Signed;
use atem_client::custody::unlock::{
    Ask, AskPerson, AskedBy, AutoEvidence, AutoUnlock, CheckedRequest, DeniedCode, MachineProof,
    MachineRefusal, REQUEST_WINDOW_MS, RequestRefusal, SignRefusal, StationLock,
    UnlockGrantRequest, UnlockRequest, Verdict, W_MS, check_request_auto, machine_proof_input,
    request_hash, sign_unlock_grant, verify_machine_proof,
};
use atem_client::custody::{CustodianRef, CustodyBody, Rotation};
use atem_client::domain::SignLabel;
use atem_client::encoding::{Hash32, enc};
use atem_client::membership::{
    Action, Entry, HostNow, HostRecord, Machine, Membership, sign_entry,
};
use atem_client::{KeyId, KeyProvider, SoftwareKeys};
use serde_json::Value;
use support::{load, unhex32};

const DEVICE_LIST: &str = "credentials/device-list-v1";
/// The hosts added here.
const ENCLAVE: &str = "host-enclave";
const TPM: &str = "host-tpm";
const PRINT: &str = "host-print";
const BARE: &str = "host-bare";

fn now() -> HostNow {
    let f = load(DEVICE_LIST);
    HostNow {
        wall_ms: f["now"]["wall_ms"].as_u64().unwrap(),
        mono_ms: f["now"]["mono_ms"].as_u64().unwrap(),
        boot_id: f["now"]["boot_id"].as_str().unwrap().into(),
    }
}

/// The managers' keys by `device_id` (the host lock vectors' signers), the
/// machines' keys and the hosts' channel keys by name.
fn keys() -> SoftwareKeys {
    let mut keys = SoftwareKeys::new();
    let signers: Value = load("credentials/host-lock-v1")["inputs"]["signers"].clone();
    for m in signers.as_array().unwrap() {
        let id = KeyId::new(m["device_id"].as_str().unwrap());
        let secret = unhex32(m["secret"].as_str().unwrap());
        match m["alg"].as_str().unwrap() {
            "p256" => keys.insert_p256(id, &secret).unwrap(),
            _ => keys.insert_ed25519(id, &secret),
        }
    }
    for (name, seed) in [("enclave", 0x71), ("tpm", 0x72)] {
        keys.insert_p256(KeyId::new(name), &[seed; 32]).unwrap();
    }
    for (at, host) in [ENCLAVE, TPM, PRINT, BARE].into_iter().enumerate() {
        keys.insert_ed25519(KeyId::new(host), &[0x80 + at as u8; 32]);
    }
    keys
}

fn fingerprint() -> Hash32 {
    Hash32::of(b"the machine of host-print")
}

/// The fixture's list with `actions` by `mgr-1` after it.
fn extended(keys: &SoftwareKeys, mut list: Membership, actions: &[Action]) -> Membership {
    let now = now();
    for action in actions {
        let at = now.wall_ms - 1_000 + list.head().seq;
        let entry =
            sign_entry(keys, &KeyId::new("mgr-1"), list.draft("mgr-1", at, action)).unwrap();
        let eval = list.evaluate_objects(&[entry.object().clone()], &now);
        assert_eq!(eval.stop, None, "{action:?}");
        list = eval.next;
    }
    list
}

fn list(keys: &SoftwareKeys) -> Membership {
    let f = load(DEVICE_LIST);
    let entries: Vec<_> = f["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| Entry::parse_bytes(e.to_string().as_bytes()).unwrap())
        .collect();
    let genesis = Hash32::from_hex(f["genesis_hash"].as_str().unwrap()).unwrap();
    let account = f["account_id"].as_str().unwrap();
    let list = Membership::verify_chain(account, &genesis, &entries, &now())
        .unwrap()
        .membership;
    let public = |name: &str| keys.public_key(&KeyId::new(name)).unwrap();
    let hosts = [
        (
            ENCLAVE,
            Some(Machine::SecureEnclave {
                key: public("enclave"),
            }),
        ),
        (TPM, Some(Machine::Tpm2 { key: public("tpm") })),
        (
            PRINT,
            Some(Machine::Fingerprint {
                value: fingerprint(),
            }),
        ),
        (BARE, None),
    ];
    let actions = hosts.map(|(host, machine)| Action::AddHost {
        host: HostRecord {
            host_id: host.into(),
            host_trust_gen: 1,
            host_key: public(host),
            machine,
        },
    });
    extended(keys, list, &actions)
}

fn some_hash() -> Hash32 {
    Hash32::of(b"an atem-unlock-request-v1 statement")
}

/// `host`'s proof of `kind` for `request_hash`, by the key `name`.
fn proof(keys: &SoftwareKeys, kind: &str, name: &str, host: &str, hash: &Hash32) -> MachineProof {
    let signature = keys
        .sign(
            &KeyId::new(name),
            &machine_proof_input("acct-1", host, hash),
        )
        .unwrap();
    MachineProof::signed(kind, &signature).unwrap()
}

/// The same signature with the other S (`n − s`).
fn high_s(sig: &[u8; 64]) -> [u8; 64] {
    let parsed = p256::ecdsa::Signature::from_slice(sig).unwrap();
    let (r, s) = (parsed.r(), parsed.s());
    p256::ecdsa::Signature::from_scalars(r.to_bytes(), (-*s).to_bytes())
        .unwrap()
        .to_bytes()
        .into()
}

#[test]
fn the_input_is_enc_under_its_label() {
    let input = machine_proof_input("acct-1", ENCLAVE, &some_hash());
    assert_eq!(input.label(), SignLabel::MachineProof);
    assert_eq!(
        input.as_bytes(),
        enc(&[
            b"atem-machine-proof-v1",
            b"acct-1",
            ENCLAVE.as_bytes(),
            &some_hash().0
        ])
    );
}

/// The builder takes a hardware key's signature with either S and gives the
/// low one; the check takes the low one only.
#[test]
fn the_builder_gives_a_low_s_and_the_check_takes_nothing_else() {
    let keys = keys();
    let list = list(&keys);
    let hash = some_hash();
    let MachineProof::SecureEnclave { sig: low } =
        proof(&keys, "secure_enclave", "enclave", ENCLAVE, &hash)
    else {
        panic!("a secure_enclave proof");
    };
    let high = high_s(&low);
    assert_eq!(
        MachineProof::signed("secure_enclave", &high),
        Ok(MachineProof::SecureEnclave { sig: low })
    );
    let check =
        |sig| verify_machine_proof(&list, ENCLAVE, &hash, &MachineProof::SecureEnclave { sig });
    assert_eq!(check(low), Ok(()));
    assert_eq!(check(high), Err(MachineRefusal::BadSignature));

    assert_eq!(MachineProof::signed("fingerprint", &low), Err("kind"));
    assert_eq!(MachineProof::signed("tpm", &low), Err("kind"));
    assert_eq!(MachineProof::signed("tpm2", &low[..63]), Err("sig"));
    assert_eq!(MachineProof::signed("tpm2", &[0; 64]), Err("sig"));
}

/// Each kind against its own registration, and each of its five refusals.
#[test]
fn a_proof_counts_only_against_the_machine_of_the_hosts_newest_add_host() {
    let keys = keys();
    let list = list(&keys);
    let hash = some_hash();
    let check = |host: &str, proof: &MachineProof| verify_machine_proof(&list, host, &hash, proof);
    let enclave = |host: &str| proof(&keys, "secure_enclave", "enclave", host, &hash);
    let tpm = |host: &str| proof(&keys, "tpm2", "tpm", host, &hash);
    let print = MachineProof::Fingerprint {
        value: fingerprint(),
    };
    assert_eq!(check(ENCLAVE, &enclave(ENCLAVE)), Ok(()));
    assert_eq!(check(TPM, &tpm(TPM)), Ok(()));
    assert_eq!(check(PRINT, &print), Ok(()));

    // Another machine's fingerprint; another key; a proof for another host
    // or another request.
    assert_eq!(
        check(
            PRINT,
            &MachineProof::Fingerprint {
                value: Hash32::of(b"another machine")
            }
        ),
        Err(MachineRefusal::OtherFingerprint)
    );
    for bad in [
        proof(&keys, "tpm2", "enclave", TPM, &hash),
        tpm(ENCLAVE),
        proof(&keys, "tpm2", "tpm", TPM, &Hash32::of(b"another request")),
    ] {
        assert_eq!(check(TPM, &bad), Err(MachineRefusal::BadSignature));
    }

    // The order, pair by pair: a host that isn't current (with no `machine`
    // to compare either: removed, or never added); one with no machine, for
    // a proof of any kind; another kind before what it proves.
    for host in ["host-old", "host-none", "mgr-1"] {
        assert_eq!(
            check(host, &enclave(host)),
            Err(MachineRefusal::HostNotCurrent),
            "{host}"
        );
    }
    for host in [BARE, "dev-1"] {
        assert_eq!(check(host, &enclave(host)), Err(MachineRefusal::NoMachine));
        assert_eq!(check(host, &print), Err(MachineRefusal::NoMachine));
    }
    // The registered key's own signature under the other kind's name, and
    // one that verifies nowhere.
    let renamed = proof(&keys, "tpm2", "enclave", ENCLAVE, &hash);
    assert_eq!(check(ENCLAVE, &renamed), Err(MachineRefusal::OtherKind));
    assert_eq!(check(ENCLAVE, &tpm(TPM)), Err(MachineRefusal::OtherKind));
    assert_eq!(check(ENCLAVE, &print), Err(MachineRefusal::OtherKind));
    assert_eq!(check(PRINT, &tpm(PRINT)), Err(MachineRefusal::OtherKind));

    // A host paired again on another machine: its newest add_host counts.
    let again = extended(
        &keys,
        list.clone(),
        &[Action::AddHost {
            host: HostRecord {
                host_id: ENCLAVE.into(),
                host_trust_gen: 2,
                host_key: keys.public_key(&KeyId::new("host-tpm")).unwrap(),
                machine: Some(Machine::Tpm2 {
                    key: keys.public_key(&KeyId::new("tpm")).unwrap(),
                }),
            },
        }],
    );
    assert_eq!(
        verify_machine_proof(&again, ENCLAVE, &hash, &enclave(ENCLAVE)),
        Err(MachineRefusal::OtherKind)
    );
    assert_eq!(
        verify_machine_proof(&again, ENCLAVE, &hash, &tpm(ENCLAVE)),
        Ok(())
    );
}

/// The refusals' codes and reasons are distinct.
#[test]
fn every_refusal_has_its_own_code_and_reason() {
    let all = [
        MachineRefusal::HostNotCurrent,
        MachineRefusal::NoMachine,
        MachineRefusal::OtherKind,
        MachineRefusal::BadSignature,
        MachineRefusal::OtherFingerprint,
    ];
    let codes: std::collections::BTreeSet<_> = all.iter().map(|r| r.code()).collect();
    let reasons: std::collections::BTreeSet<_> = all.iter().map(|r| r.reason()).collect();
    assert_eq!((codes.len(), reasons.len()), (5, 5));
}

// ------------------------------------------------------ automatic unlock

const STORAGE_KEY: [u8; 32] = [0x3c; 32];
const KID: &str = "5c6d7e8f";
/// The copy was made an hour before the custodian's clock.
const AGE_MS: u64 = 3_600_000;

/// Everything `check_request_auto` takes, all of it passing: `mgr-1`, a
/// request of `host-tpm` by itself, its copy an hour old, a lock statement
/// (`locked` clear, `auto` set) at the highest counter seen.
#[derive(Clone)]
struct Case {
    list: Membership,
    custodian: &'static str,
    held: Option<CustodyBody>,
    statement: Vec<u8>,
    signature: Vec<u8>,
    now: u64,
    ask: Ask,
    own_channel: bool,
    /// `None`: the Station has none.
    lock: Option<Signed>,
    highest_seen: u64,
    same_network: bool,
    only_link: bool,
}

impl Case {
    fn check(&self) -> Result<AutoUnlock, RequestRefusal> {
        check_request_auto(
            &self.list,
            self.custodian,
            self.held.as_ref(),
            &self.statement,
            &self.signature,
            self.now,
            &self.ask,
            &AutoEvidence {
                own_channel: self.own_channel,
                lock: self
                    .lock
                    .as_ref()
                    .map_or(StationLock::HasNone, StationLock::Statement),
                highest_seen: self.highest_seen,
                same_network: self.same_network,
                only_link: self.only_link,
            },
        )
    }

    /// `f` applied.
    fn but(&self, f: impl FnOnce(&mut Case)) -> Case {
        let mut case = self.clone();
        f(&mut case);
        case
    }

    fn released(&self) -> CheckedRequest {
        match self.check().unwrap() {
            AutoUnlock::Release(checked) => *checked,
            AutoUnlock::AskPerson(ask) => panic!("{ask:?}"),
        }
    }

    /// The condition that failed, and why.
    fn asks(&self) -> (u8, String) {
        match self.check().unwrap() {
            AutoUnlock::AskPerson(AskPerson { condition, reason }) => (condition, reason),
            AutoUnlock::Release(_) => panic!("released"),
        }
    }

    fn refused(&self) -> DeniedCode {
        self.check().unwrap_err().code
    }

    fn age(&mut self, ms: u64) {
        self.held.as_mut().unwrap().rotation.created_at = self.now - ms;
    }
}

struct Rig {
    keys: SoftwareKeys,
    case: Case,
}

impl Rig {
    fn new() -> Rig {
        let mut keys = keys();
        let unlock_auth = KeyId::new("host-tpm/unlock-auth");
        keys.insert_ed25519(unlock_auth.clone(), &[0x91; 32]);
        let list = list(&keys);
        let now = now().wall_ms;
        let rotation = Rotation {
            account_id: "acct-1".into(),
            genesis_hash: list.genesis_hash(),
            host_id: TPM.into(),
            host_trust_gen: 1,
            unlock_auth_pub: keys
                .public_key(&unlock_auth)
                .unwrap()
                .as_bytes()
                .try_into()
                .unwrap(),
            epoch: 1,
            storage_kid: KID.into(),
            prev_storage_kid: None,
            created_at: now - AGE_MS,
            signed_at_head: list.head(),
        };
        let held = CustodyBody {
            custodian: CustodianRef {
                device_id: "mgr-1".into(),
                enc_kid: "0123456789abcdef".into(),
            },
            key_check: rotation.key_check(&STORAGE_KEY),
            sealed_hash: Hash32::of(b"sealed"),
            rotation,
        };
        let request = UnlockRequest {
            account: "acct-1".into(),
            device_id: TPM.into(),
            boot_id: "boot-1".into(),
            ticket: String::new(),
            e_pub: atem_client::hpke::public_of(&[0xaa; 32]).unwrap(),
            nonce: [0xbb; 32],
            time: now / 1000,
            storage_kid: KID.into(),
        };
        let (statement, signature) = signed_request(&keys, &request);
        let machine = Some(proof(&keys, "tpm2", "tpm", TPM, &request_hash(&statement)));
        let case = Case {
            list,
            custodian: "mgr-1",
            held: Some(held),
            statement,
            signature,
            now,
            ask: Ask {
                by: AskedBy::Auto,
                why: None,
                machine,
            },
            own_channel: true,
            lock: Some(lock(&keys, "mgr-1", TPM, 4, false, true)),
            highest_seen: 4,
            same_network: true,
            only_link: true,
        };
        Rig { keys, case }
    }

    /// `f` applied to the request, signed and proved again.
    fn request(&self, f: impl FnOnce(&mut UnlockRequest)) -> Case {
        let mut request = UnlockRequest::parse(&self.case.statement).unwrap();
        f(&mut request);
        self.case.but(|c| {
            (c.statement, c.signature) = signed_request(&self.keys, &request);
            let hash = request_hash(&c.statement);
            c.ask.machine = Some(proof(&self.keys, "tpm2", "tpm", TPM, &hash));
        })
    }
}

fn signed_request(keys: &SoftwareKeys, request: &UnlockRequest) -> (Vec<u8>, Vec<u8>) {
    let signature = keys
        .sign(
            &KeyId::new("host-tpm/unlock-auth"),
            &request.signing_input(),
        )
        .unwrap();
    (request.encode(), signature)
}

fn lock(
    keys: &SoftwareKeys,
    signer: &str,
    host: &str,
    counter: u64,
    locked: bool,
    auto: bool,
) -> Signed {
    let lock = HostLock::new(HostLock {
        account: "acct-1".into(),
        signer: signer.into(),
        host_id: host.into(),
        counter,
        locked,
        auto,
        time: 1_800_000_050_000,
    })
    .unwrap();
    let raw = keys
        .sign(&KeyId::new(signer), &lock.signing_input())
        .unwrap();
    let signature = p256::ecdsa::Signature::from_slice(&raw).unwrap();
    let low = signature.normalize_s().unwrap_or(signature);
    Signed {
        statement: lock.encode(),
        signature: low.to_bytes().to_vec(),
    }
}

/// Every condition holds: the verdict is `auto_release`, which no caller's
/// mode gives, and the grant asks nobody.
#[test]
fn an_automatic_unlock_is_released_with_no_confirmation() {
    let rig = Rig::new();
    let checked = rig.case.released();
    assert_eq!(checked.verdict(), &Verdict::AutoRelease);
    assert_eq!(checked.mode(), None);
    assert_eq!(checked.custodian(), "mgr-1");
    assert_eq!(checked.statement(), rig.case.statement);
    let at = || (&rig.case.list, rig.case.now);
    let request =
        UnlockGrantRequest::new(&rig.case.list, &checked, &STORAGE_KEY, rig.case.now).unwrap();
    assert!(request.confirmations().is_empty());
    let wire = sign_unlock_grant(&rig.keys, &KeyId::new("mgr-1"), &request, &[], at).unwrap();
    assert_eq!(wire.statement, request.bytes());

    // A host with no lock statement, and a custodian that has seen none; a
    // statement above the highest seen.
    rig.case
        .but(|c| (c.lock, c.highest_seen) = (None, 0))
        .released();
    rig.case.but(|c| c.highest_seen = 0).released();
    // A copy exactly W old.
    rig.case.but(|c| c.age(W_MS)).released();
}

/// Condition 5 at signing: an automatic unlock's grant is refused once its
/// copy is past W, as every other: nobody was asked for the stale key.
#[test]
fn an_automatic_grant_never_outlives_w() {
    let rig = Rig::new();
    let case = rig.case.but(|c| c.age(W_MS));
    let checked = case.released();
    let build = |now| UnlockGrantRequest::new(&case.list, &checked, &STORAGE_KEY, now);
    assert_eq!(
        build(case.now + 1).map(|_| ()).unwrap_err().code,
        DeniedCode::CopyTooOld
    );
    let request = build(case.now).unwrap();
    let signature = rig
        .keys
        .sign(&KeyId::new("mgr-1"), &request.signing_input())
        .unwrap();
    assert!(
        request
            .finish(&signature, &[], &case.list, case.now)
            .is_ok()
    );
    match request.finish(&signature, &[], &case.list, case.now + 1) {
        Err(SignRefusal::Refused(refusal)) => assert_eq!(refusal.code, DeniedCode::CopyTooOld),
        other => panic!("{other:?}"),
    }
}

/// Each condition failing alone, each way it can: its number and a reason
/// of its own.
#[test]
fn each_condition_failing_alone_is_named() {
    let rig = Rig::new();
    let case = &rig.case;
    let lock = |signer, host, counter, locked, auto| {
        Some(lock(&rig.keys, signer, host, counter, locked, auto))
    };
    let by_session = AskedBy::Session {
        session_id: "ses-abcdefgh2345".into(),
    };
    let hash = request_hash(&case.statement);
    let tampered = {
        let mut signed = case.lock.clone().unwrap();
        signed.signature[0] ^= 1;
        Some(signed)
    };
    let cases: Vec<(Case, u8, &str)> = vec![
        (
            case.but(|c| c.ask.by = AskedBy::Person),
            1,
            "the host didn't ask by itself (ask.by is person)",
        ),
        (
            case.but(|c| c.ask.by = by_session),
            1,
            "the host didn't ask by itself (ask.by is session)",
        ),
        (
            case.but(|c| c.own_channel = false),
            1,
            "the request didn't come over this custodian's own channel to the host",
        ),
        (
            case.but(|c| c.lock = None),
            2,
            "the Station has no lock statement for the host, and this custodian has seen counter 4",
        ),
        (
            case.but(|c| c.lock = tampered),
            2,
            "the lock statement can't be checked: ",
        ),
        // A manager removed since: its statement can't be checked.
        (
            case.but(|c| c.lock = lock("mgr-old", TPM, 4, false, true)),
            2,
            "the lock statement can't be checked: ",
        ),
        (
            case.but(|c| c.highest_seen = 5),
            2,
            "the lock statement can't be checked: counter 4 is below the highest seen counter 5",
        ),
        (
            case.but(|c| c.lock = lock("mgr-1", ENCLAVE, 4, false, true)),
            2,
            "the lock statement is another host's",
        ),
        (
            case.but(|c| c.lock = lock("mgr-1", TPM, 4, true, true)),
            2,
            "the host is locked by hand",
        ),
        (
            case.but(|c| c.lock = lock("mgr-1", TPM, 4, false, false)),
            2,
            "automatic unlock is switched off for the host",
        ),
        (
            case.but(|c| c.same_network = false),
            3,
            "the host's link isn't from the network of its last unlock",
        ),
        (
            case.but(|c| c.only_link = false),
            3,
            "another link claims to be this host",
        ),
        (
            case.but(|c| c.ask.machine = None),
            4,
            "the unlock carries no machine proof",
        ),
        (
            case.but(|c| {
                c.ask.machine = Some(MachineProof::Fingerprint {
                    value: fingerprint(),
                })
            }),
            4,
            MachineRefusal::OtherKind.reason(),
        ),
        (
            case.but(|c| {
                c.ask.machine = Some(proof(&rig.keys, "tpm2", "enclave", TPM, &hash));
            }),
            4,
            MachineRefusal::BadSignature.reason(),
        ),
        (
            case.but(|c| c.age(W_MS + 1)),
            5,
            "the copy was made 604800001 ms before the custodian's clock",
        ),
    ];
    let mut reasons = std::collections::BTreeSet::new();
    for (case, condition, reason) in cases {
        let (at, why) = case.asks();
        assert_eq!(at, condition, "{why}");
        assert!(why.starts_with(reason), "{why}");
        assert!(reasons.insert(why.clone()), "said twice: {why}");
    }
}

/// Two conditions failing: the earlier is named, for every adjacent pair
/// of the table and of the parts of one condition.
#[test]
fn the_first_condition_that_failed_is_named() {
    let rig = Rig::new();
    let person: fn(&mut Case) = |c| c.ask.by = AskedBy::Person;
    let other_channel: fn(&mut Case) = |c| c.own_channel = false;
    let no_lock: fn(&mut Case) = |c| c.lock = None;
    let network: fn(&mut Case) = |c| c.same_network = false;
    let second_link: fn(&mut Case) = |c| c.only_link = false;
    let no_proof: fn(&mut Case) = |c| c.ask.machine = None;
    let old: fn(&mut Case) = |c| c.age(W_MS + 1);
    type Break = fn(&mut Case);
    let pairs: [(Break, Break, u8, &str); 6] = [
        (person, other_channel, 1, "the host didn't ask by itself"),
        (other_channel, no_lock, 1, "the request didn't come over"),
        (no_lock, network, 2, "the Station has no lock statement"),
        (network, second_link, 3, "the host's link isn't from"),
        (second_link, no_proof, 3, "another link claims"),
        (no_proof, old, 4, "the unlock carries no machine proof"),
    ];
    for (first, second, condition, reason) in pairs {
        let (at, why) = rig
            .case
            .but(|c| {
                first(c);
                second(c);
            })
            .asks();
        assert_eq!(at, condition, "{why}");
        assert!(why.starts_with(reason), "{why}");
    }
    // Inside condition 2: a statement that can't be checked before whose it
    // is, then the host, then `locked`, then `auto`.
    let lock = |signer, host, locked, auto| {
        rig.case
            .but(|c| c.lock = Some(lock(&rig.keys, signer, host, 4, locked, auto)))
            .asks()
            .1
    };
    assert!(lock("mgr-old", ENCLAVE, true, false).contains("can't be checked"));
    assert!(lock("mgr-1", ENCLAVE, true, false).contains("another host's"));
    assert!(lock("mgr-1", TPM, true, false).contains("locked by hand"));
    assert!(lock("mgr-1", TPM, false, false).contains("switched off"));
}

/// `check_request`'s checks 1 to 6 come first: each refuses as it does
/// there, though every condition fails too.
#[test]
fn a_refusal_of_the_requests_checks_comes_before_every_condition() {
    let rig = Rig::new();
    let nothing_holds: fn(&mut Case) = |c| {
        c.ask.by = AskedBy::Person;
        c.own_channel = false;
        c.lock = None;
        c.same_network = false;
        c.only_link = false;
        c.ask.machine = None;
        c.age(W_MS + 1);
    };
    let refusals: Vec<(Case, DeniedCode)> = vec![
        // 1, on a member that isn't a custodian.
        (
            rig.case.but(|c| c.custodian = "viewer-1"),
            DeniedCode::NotACustodian,
        ),
        // 2 and 4.
        (
            rig.case.but(|c| c.statement.truncate(10)),
            DeniedCode::BadRequest,
        ),
        (
            rig.case.but(|c| c.signature[0] ^= 1),
            DeniedCode::BadRequest,
        ),
        // 5.
        (
            rig.request(|r| r.storage_kid = "0a1b2c3d".into()),
            DeniedCode::StorageKidNotCurrent,
        ),
        // 6: the last of them, right before condition 1.
        (
            rig.request(|r| r.time -= REQUEST_WINDOW_MS / 1000 + 1),
            DeniedCode::Time,
        ),
    ];
    for (case, code) in refusals {
        assert_eq!(case.refused(), code);
        assert_eq!(case.but(nothing_holds).refused(), code, "{code:?}");
    }
    // 3.
    let no_copy = rig.case.but(|c| {
        nothing_holds(c);
        c.held = None;
    });
    assert_eq!(no_copy.refused(), DeniedCode::NoCustody);
    // With none of them, the first condition.
    assert_eq!(rig.case.but(nothing_holds).asks().0, 1);
}
