//! Automatic unlock on a custodian's side (designs/credentials.md "Unlock",
//! "Automatic unlock" and "The machine proof"), through the public API: the
//! machine proof (`machine_proof_input`, `MachineProof::signed`,
//! `verify_machine_proof`), with every adjacent pair of its order.
//!
//! The list is the credentials vectors' (`credentials/device-list-v1.json`)
//! with four hosts added here, one of each kind of machine and one with
//! none. The vectors of both are `credentials/cred-requests-v1.json`
//! (`tests/cred_requests.rs`).
mod support;

use atem_client::custody::unlock::{
    MachineProof, MachineRefusal, machine_proof_input, verify_machine_proof,
};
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

fn request_hash() -> Hash32 {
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
    let input = machine_proof_input("acct-1", ENCLAVE, &request_hash());
    assert_eq!(input.label(), SignLabel::MachineProof);
    assert_eq!(
        input.as_bytes(),
        enc(&[
            b"atem-machine-proof-v1",
            b"acct-1",
            ENCLAVE.as_bytes(),
            &request_hash().0
        ])
    );
}

/// The builder takes a hardware key's signature with either S and gives the
/// low one; the check takes the low one only.
#[test]
fn the_builder_gives_a_low_s_and_the_check_takes_nothing_else() {
    let keys = keys();
    let list = list(&keys);
    let hash = request_hash();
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
    let hash = request_hash();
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
