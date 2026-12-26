//! The pairing pin (§R9.2 "Pairing"): what a ceremony's device list must
//! hold, and what pinning writes and clears.
use super::pairing::{PairingInputs, pin_at_pairing_locked, unpin_locked, verify_pairing_log};
use super::r9log::{MAC, TestLog, secret};
use super::store::{DlFile, Store};
use super::*;
use crate::paths::ProfilePaths;
use crate::session_protocol::r9::host_enc::{CeremonyKey, Vouch, make_for_ceremony_locked};
use atem_client::membership::Machine;
use atem_client::{Alg, PublicKey};

const HOST: &str = "host-x";

struct Case {
    dir: tempfile::TempDir,
    pairing: PairingPaths,
    log: TestLog,
    mac_secret: [u8; 32],
    host_seed: [u8; 32],
    /// The host encryption key this ceremony made and revealed
    /// (host-work-v1 §11.5).
    enc: CeremonyKey,
}

/// A ceremony's encryption key for `HOST` at generation 2 on `log`'s
/// account, vouched for by `host_seed`; its id recorded in `pairing`.
fn ceremony_key(pairing: &PairingPaths, log: &TestLog, host_seed: &[u8; 32]) -> CeremonyKey {
    make_for_ceremony_locked(
        pairing,
        &Vouch {
            account_id: "acct-p",
            genesis_hash: &log.genesis_hash(),
            host_id: HOST,
            host_trust_gen: 2,
            host_seed,
        },
    )
    .unwrap()
}

fn mac_pub(secret: &[u8; 32]) -> Vec<u8> {
    p256::ecdsa::SigningKey::from_bytes(secret.into())
        .unwrap()
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec()
}

fn host_pub(seed: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(seed)
        .verifying_key()
        .to_bytes()
}

/// What every ceremony here revealed of the machine.
const MACHINE: Machine = Machine::Fingerprint {
    value: Hash32([6; 32]),
};

/// This host at generation 2, as Astation copies it into the `add_host`.
fn host(seed: &[u8; 32], machine: Option<Machine>) -> HostRecord {
    HostRecord {
        host_id: HOST.into(),
        host_trust_gen: 2,
        host_key: PublicKey::new(Alg::Ed25519, &host_pub(seed)).unwrap(),
        machine,
    }
}

impl Case {
    /// An account whose list ends at this host's `add_host` (gen 2).
    fn new() -> Case {
        Case::of(Some(MACHINE))
    }

    /// [`Case::new`], its `add_host` with `machine`.
    fn of(machine: Option<Machine>) -> Case {
        let dir = tempfile::tempdir().unwrap();
        let pairing = ProfilePaths::in_dir(dir.path()).pairing;
        let mac_secret = secret("astation");
        let host_seed = secret("host seed");
        let mut log = TestLog::genesis("acct-p", &mac_secret);
        log.add_native("dev-phone", &["control", "view"]);
        log.add_host_as(MAC, host(&host_seed, machine));
        let enc = ceremony_key(&pairing, &log, &host_seed);
        Case {
            dir,
            pairing,
            log,
            mac_secret,
            host_seed,
            enc,
        }
    }

    /// Astation appends the ceremony's `host_enc_key` right after the
    /// `add_host` (host-work-v1 §11.5).
    fn with_key_entry(mut self) -> Case {
        let (enc_pub, enc_sig) = (*self.enc.enc_pub(), *self.enc.enc_sig());
        self.log.host_enc_key_entry(HOST, 2, &enc_pub, &enc_sig);
        self
    }

    fn verify(
        &self,
        membership: Option<&Value>,
        f: impl FnOnce(&mut PairingInputs),
    ) -> Result<Membership, String> {
        self.verify_log(membership, f).map(|log| {
            assert!(log.held.is_none(), "nothing held");
            log.list
        })
    }

    fn verify_log(
        &self,
        membership: Option<&Value>,
        f: impl FnOnce(&mut PairingInputs),
    ) -> Result<super::pairing::PairingLog, String> {
        let sign_pub = mac_pub(&self.mac_secret);
        let mut inputs = PairingInputs {
            account_id: "acct-p",
            genesis_hash: self.log.genesis_hash().0,
            astation_sign_pub: &sign_pub,
            host_id: HOST,
            host_trust_gen: 2,
            host_pub: host_pub(&self.host_seed),
            enc_pub: *self.enc.enc_pub(),
            enc_sig: *self.enc.enc_sig(),
            machine: &MACHINE,
        };
        f(&mut inputs);
        let sign_pub = inputs.astation_sign_pub.to_vec();
        let inputs = PairingInputs {
            astation_sign_pub: &sign_pub,
            ..inputs
        };
        verify_pairing_log(membership, &inputs, &self.pairing, &self.log.now)
    }

    fn membership(&self) -> Value {
        json!({"entries": self.log.wire()})
    }
}

#[test]
fn the_ceremonys_list_is_verified_then_pinned_with_its_host_key() {
    let case = Case::new();
    let m = case.verify(Some(&case.membership()), |_| {}).unwrap();
    assert_eq!(m.head().seq, 3);
    let journal = journal_of(&case.pairing);
    store::private_dir(&journal).unwrap();
    store::private_dir(case.pairing.dir()).unwrap();
    // Leftovers of an earlier list, including its host key, are cleared.
    let store = Store::new(&case.pairing, &journal);
    for file in LEFTOVERS {
        std::fs::write(store.path(file), b"old").unwrap();
    }
    pin_at_pairing_locked(
        &case.pairing,
        &m,
        None,
        HOST,
        2,
        &case.host_seed,
        &case.enc,
        None,
    )
    .unwrap();
    for file in [
        DlFile::Carriage,
        DlFile::Intent,
        DlFile::Freeze,
        DlFile::Fault,
    ] {
        assert!(!store.present(file), "{file:?} cleared");
    }
    let seed = host_channel_seed(&case.pairing, m.host(HOST), HOST).unwrap();
    assert_eq!(*seed, case.host_seed, "the new key, not the old one");
    let (host, fenced) = MembershipHost::open(
        &case.pairing,
        &journal,
        1,
        &case.log.now,
        &mut super::tests::RecFences::default(),
    )
    .unwrap()
    .expect("a device list");
    assert!(fenced.is_empty());
    assert_eq!(host.head(), m.head());
    assert_eq!(host.applied().head, m.head());
    assert_eq!(host.pin_of().host_id, HOST);
    assert_eq!(host.pin_of().host_trust_gen, 2);
    assert!(host.held().is_none() && !host.is_frozen());
    // The ceremony's encryption key is kept with it (host-work-v1 §11.5),
    // the list ending at the add_host (the key entry's append failed): the
    // same key is handed out later.
    assert_eq!(kept_key(&case.pairing), Some((2, *case.enc.enc_pub())));
    assert_eq!(recorded(&case.pairing), Some((2, vec![case.enc.enc_kid()])));
    // Taken back after a failed verification: nothing r9 is left but the
    // record of the key's id, which was handed out (no leftover).
    unpin_locked(&case.pairing);
    assert!(!has_device_list_files(&case.pairing));
    assert!(
        !case.pairing.host_enc_key.exists(),
        "the key goes with the pin"
    );
    assert_eq!(recorded(&case.pairing), Some((2, vec![case.enc.enc_kid()])));
    drop(case.dir);
}

/// The `add_host` carries exactly the machine this ceremony revealed
/// (designs/credentials.md, "The machine proof"): a list that dropped it or
/// carries another is refused.
#[test]
fn a_list_with_another_machine_is_refused() {
    let key = PublicKey::new(Alg::P256, &mac_pub(&secret("a TPM"))).unwrap();
    for machine in [
        None,
        Some(Machine::Fingerprint {
            value: Hash32([7; 32]),
        }),
        Some(Machine::Tpm2 { key }),
    ] {
        let case = Case::of(machine.clone()).with_key_entry();
        let e = case.verify(Some(&case.membership()), |_| {}).unwrap_err();
        assert_eq!(
            e,
            "the device list's add_host for this host doesn't carry the machine this ceremony revealed",
            "{machine:?}"
        );
        assert!(!case.pairing.membership.exists());
    }
}

/// The blob of a Mac's Secure Enclave key (`machine_proof`) goes with the
/// pin: private, read back as it was for the proof, replaced by the next
/// one's, gone with a pin taken back and on a host that was removed.
#[test]
fn the_enclave_keys_blob_is_kept_with_the_pin() {
    use crate::machine_proof::kept_blob;
    use std::os::unix::fs::PermissionsExt;
    let case = Case::new();
    let m = case.verify(Some(&case.membership()), |_| {}).unwrap();
    store::private_dir(&journal_of(&case.pairing)).unwrap();
    let blob = &case.pairing.enclave_key;
    let pin = |enclave_key: Option<&[u8]>| {
        let (pairing, seed) = (&case.pairing, &case.host_seed);
        pin_at_pairing_locked(pairing, &m, None, HOST, 2, seed, &case.enc, enclave_key).unwrap();
        kept_blob(pairing).ok()
    };
    assert_eq!(pin(Some(b"a blob")).as_deref(), Some(&b"a blob"[..]));
    let mode = std::fs::metadata(blob).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert_eq!(pin(Some(b"another")).as_deref(), Some(&b"another"[..]));
    assert_eq!(pin(None), None, "a pin without one keeps no earlier one");
    pin(Some(b"a blob"));
    unpin_locked(&case.pairing);
    assert!(kept_blob(&case.pairing).is_err() && !blob.exists());
    pin(Some(b"a blob"));
    super::forget_host_key(&case.pairing).unwrap();
    assert!(kept_blob(&case.pairing).is_err() && !blob.exists());
}

/// `pairing/host_enc_key`'s generation and current key's public half, if
/// any: the v2 key file a pin writes holds its current key only.
fn kept_key(pairing: &PairingPaths) -> Option<(u64, [u8; 32])> {
    let bytes = std::fs::read(&pairing.host_enc_key).ok()?;
    let file: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(file["v"], 2, "{file}");
    assert_eq!(
        file.as_object().unwrap().keys().collect::<Vec<_>>(),
        ["current", "host_trust_gen", "v"],
        "{file}"
    );
    let public =
        atem_client::encoding::b64u_decode(file["current"]["pub"].as_str().unwrap()).unwrap();
    Some((
        file["host_trust_gen"].as_u64().unwrap(),
        public.try_into().unwrap(),
    ))
}

/// `pairing/host_enc_generated`'s generation and ids, if any.
fn recorded(pairing: &PairingPaths) -> Option<(u64, Vec<String>)> {
    let bytes = std::fs::read(&pairing.host_enc_generated).ok()?;
    let file: Value = serde_json::from_slice(&bytes).unwrap();
    let kids = file["kids"].as_array().unwrap();
    Some((
        file["host_trust_gen"].as_u64().unwrap(),
        kids.iter()
            .map(|k| k.as_str().unwrap().to_owned())
            .collect(),
    ))
}

/// host-work-v1 §11.5: the key entry may carry `retire_previous: true`:
/// right after the `add_host` there is no previous key, so it changes
/// nothing (R9.2), and the entry still names the revealed key and its
/// `enc_sig`. Taken like the entry without it.
#[test]
fn the_ceremonys_key_entry_may_retire_a_previous_key_it_doesnt_have() {
    let mut case = Case::new();
    let action = atem_client::membership::host_enc_key(
        HOST,
        2,
        &atem_client::PublicKey::new(atem_client::Alg::X25519, case.enc.enc_pub()).unwrap(),
        case.enc.enc_sig(),
        true,
        1,
    )
    .unwrap();
    case.log.append(MAC, action);
    let m = case.verify(Some(&case.membership()), |_| {}).unwrap();
    let keys = m.host_enc_key(HOST).expect("the key entry");
    assert_eq!(keys.current.key.as_32(), Some(case.enc.enc_pub()));
    assert_eq!(keys.previous, None);
}

/// host-work-v1 §11.5: the ceremony's entries may also end at this host's
/// `host_enc_key` right after its `add_host`, naming the key this ceremony
/// revealed and its `enc_sig`: verified, and pinned with the key kept.
#[test]
fn the_list_may_end_at_the_ceremonys_own_host_enc_key() {
    let case = Case::new().with_key_entry();
    let m = case.verify(Some(&case.membership()), |_| {}).unwrap();
    assert_eq!(m.head().seq, 4);
    let listed = m.host_enc_key(HOST).expect("the key entry").current.clone();
    assert_eq!(listed.key.as_32(), Some(case.enc.enc_pub()));
    assert_eq!(listed.seq, 4);
    store::private_dir(&journal_of(&case.pairing)).unwrap();
    pin_at_pairing_locked(
        &case.pairing,
        &m,
        None,
        HOST,
        2,
        &case.host_seed,
        &case.enc,
        None,
    )
    .unwrap();
    assert_eq!(kept_key(&case.pairing), Some((2, *case.enc.enc_pub())));
    assert_eq!(recorded(&case.pairing), Some((2, vec![case.enc.enc_kid()])));
    let (host, _) = MembershipHost::open(
        &case.pairing,
        &journal_of(&case.pairing),
        1,
        &case.log.now,
        &mut super::tests::RecFences::default(),
    )
    .unwrap()
    .expect("a device list");
    assert_eq!(host.head(), m.head());
}

/// host-work-v1 §11.5: anything else at the end fails the verification
/// (nothing is pinned): a `host_enc_key` of this host that isn't the key
/// this ceremony revealed (another key the host vouched for, valid on the
/// chain, or another `enc_sig`), another host's entry after the `add_host`,
/// or any entry after the key entry.
#[test]
fn a_list_ending_anywhere_else_is_refused() {
    let not_ours =
        "the device list's host_enc_key for this host isn't the key this ceremony revealed";
    let not_at_end =
        "the device list must end at this host's add_host or at its host_enc_key right after it";
    // Another key, vouched for by the same host channel key (chain-valid).
    let mut case = Case::new();
    let other = ceremony_key(&case.pairing, &case.log, &case.host_seed);
    case.log
        .host_enc_key_entry(HOST, 2, other.enc_pub(), other.enc_sig());
    let e = case.verify(Some(&case.membership()), |_| {}).unwrap_err();
    assert_eq!(e, not_ours);
    // The revealed key, but another enc_sig than this ceremony's (the
    // inputs say so: a key entry signed for another reveal).
    let case = Case::new().with_key_entry();
    let e = case
        .verify(Some(&case.membership()), |i| i.enc_sig = [7; 64])
        .unwrap_err();
    assert_eq!(e, not_ours);
    // Another host's key entry right after this host's add_host.
    let mut case = Case::new();
    let other_seed = secret("other host seed");
    let mut log = TestLog::genesis("acct-p", &case.mac_secret);
    log.add_native("dev-phone", &["control", "view"]);
    log.add_host("host-o", 1, &other_seed);
    log.add_host_as(MAC, host(&case.host_seed, Some(MACHINE)));
    let mut keys = atem_client::SoftwareKeys::new();
    keys.insert_ed25519(atem_client::KeyId::new("o"), &other_seed);
    let other_sig = atem_client::membership::sign_host_enc_key(
        &keys,
        &atem_client::KeyId::new("o"),
        "acct-p",
        &log.genesis_hash(),
        "host-o",
        1,
        &[9; 32],
    )
    .unwrap();
    log.host_enc_key_entry("host-o", 1, &[9; 32], &other_sig);
    case.enc = ceremony_key(&case.pairing, &log, &case.host_seed);
    case.log = log;
    let e = case.verify(Some(&case.membership()), |_| {}).unwrap_err();
    assert_eq!(e, not_at_end);
    // An entry after the key entry.
    let mut case = Case::new().with_key_entry();
    case.log.add_native("dev-ipad", &["view"]);
    let e = case.verify(Some(&case.membership()), |_| {}).unwrap_err();
    assert_eq!(e, not_at_end);
    // Nothing of any of them was pinned.
    assert!(!case.pairing.membership.exists());
}

/// host-work-v1 §11.5: the key is written with the pin, before the list:
/// a key that can't be kept fails the pin (the leftovers fail closed until
/// the next pin or unpair), and the record keeps the id it handed out.
#[test]
fn a_key_that_cant_be_kept_fails_the_pin() {
    for file in [DlFile::HostEncKey, DlFile::HostEncGenerated] {
        let case = Case::new();
        let m = case.verify(Some(&case.membership()), |_| {}).unwrap();
        let journal = journal_of(&case.pairing);
        store::private_dir(&journal).unwrap();
        PIN_FAULT.with(|f| {
            f.set(Some(store::Injected {
                file,
                step: store::Step::TempFsync,
            }))
        });
        let e = pin_at_pairing_locked(
            &case.pairing,
            &m,
            None,
            HOST,
            2,
            &case.host_seed,
            &case.enc,
            None,
        )
        .unwrap_err();
        assert!(e.contains(file.name()), "{file:?}: {e}");
        assert!(!case.pairing.membership.exists(), "{file:?}: not pinned");
        assert!(!case.pairing.host_enc_key.exists(), "{file:?}");
        assert_eq!(
            recorded(&case.pairing),
            Some((2, vec![case.enc.enc_kid()])),
            "{file:?}"
        );
        let opened = MembershipHost::open(
            &case.pairing,
            &journal,
            1,
            &case.log.now,
            &mut super::tests::RecFences::default(),
        );
        assert!(opened.is_err(), "{file:?}: leftovers fail closed");
    }
}

#[test]
fn a_list_that_cant_be_pinned_is_refused() {
    let case = Case::new();
    let entries = case.membership();
    // No list at all (an Astation that sends none).
    assert!(
        case.verify(None, |_| {})
            .unwrap_err()
            .contains("no device list")
    );
    // Another genesis than verifyKeys named.
    assert!(
        case.verify(Some(&entries), |i| i.genesis_hash = [1; 32])
            .is_err()
    );
    // Another account than the signed certificate's.
    assert!(
        case.verify(Some(&entries), |i| i.account_id = "acct-other")
            .is_err()
    );
    // Another host key (not the one this ceremony revealed).
    let e = case
        .verify(Some(&entries), |i| i.host_pub = host_pub(&[7; 32]))
        .unwrap_err();
    assert!(e.contains("host key or trust generation"), "{e}");
    // Another trust generation.
    assert!(
        case.verify(Some(&entries), |i| i.host_trust_gen = 3)
            .is_err()
    );
    // Another host.
    let e = case
        .verify(Some(&entries), |i| i.host_id = "host-y")
        .unwrap_err();
    assert!(e.contains("host not in the device list"), "{e}");
    // add_host signed by a manager that isn't the verified Astation.
    let other = mac_pub(&secret("not astation"));
    let e = case
        .verify(Some(&entries), |i| {
            i.astation_sign_pub = Box::leak(other.into_boxed_slice())
        })
        .unwrap_err();
    assert!(e.contains("not signed by the verified Astation"), "{e}");
    // A tampered entry.
    let mut tampered = entries.clone();
    tampered["entries"][1]["body"]["signed_at"] = json!(1);
    assert!(case.verify(Some(&tampered), |_| {}).is_err());
    // Not ending at this host's add_host.
    let mut longer = Case::new();
    longer.log.add_native("dev-ipad", &["view"]);
    let e = longer
        .verify(Some(&longer.membership()), |_| {})
        .unwrap_err();
    assert!(e.contains("must end at this host's add_host"), "{e}");
    // Empty, or not an object of entries.
    assert!(case.verify(Some(&json!({"entries": []})), |_| {}).is_err());
    assert!(case.verify(Some(&json!([])), |_| {}).is_err());
}

#[test]
fn a_genesis_this_host_froze_on_is_never_pinned_again() {
    let case = Case::new();
    let frozen = json!({"v": 1, "genesis": [case.log.genesis_hash().to_hex()]});
    std::fs::create_dir_all(case.pairing.dir()).unwrap();
    crate::paths::write_test_file(&case.pairing.frozen_genesis, frozen.to_string().as_bytes());
    let e = case.verify(Some(&case.membership()), |_| {}).unwrap_err();
    assert!(e.contains("frozen on this host"), "{e}");
}

#[test]
fn a_host_key_that_isnt_the_lists_fails() {
    let case = Case::new();
    let m = case.verify(Some(&case.membership()), |_| {}).unwrap();
    let journal = journal_of(&case.pairing);
    store::private_dir(&journal).unwrap();
    pin_at_pairing_locked(&case.pairing, &m, None, HOST, 2, &[3; 32], &case.enc, None).unwrap();
    let e = host_channel_seed(&case.pairing, m.host(HOST), HOST).unwrap_err();
    assert!(e.contains("isn't the key the device list names"), "{e}");
    std::fs::remove_file(&case.pairing.host_channel_key).unwrap();
    let e = host_channel_seed(&case.pairing, m.host(HOST), HOST).unwrap_err();
    assert!(e.contains("is missing"), "{e}");
}

/// A pin interrupted after it began leaves only leftovers, which fail
/// closed until the next pin or unpair, never a host with no device list.
#[test]
fn an_interrupted_pin_fails_closed() {
    let case = Case::new();
    let m = case.verify(Some(&case.membership()), |_| {}).unwrap();
    let journal = journal_of(&case.pairing);
    store::private_dir(&journal).unwrap();
    PIN_FAULT.with(|f| {
        f.set(Some(store::Injected {
            file: DlFile::State,
            step: store::Step::TempWrite,
        }))
    });
    assert!(
        pin_at_pairing_locked(
            &case.pairing,
            &m,
            None,
            HOST,
            2,
            &case.host_seed,
            &case.enc,
            None
        )
        .is_err()
    );
    let opened = MembershipHost::open(
        &case.pairing,
        &journal,
        1,
        &case.log.now,
        &mut super::tests::RecFences::default(),
    );
    assert!(opened.is_err(), "leftovers without the list fail closed");
}

/// Re-review N3: `frozen_genesis` lost while its mirror is kept is no
/// "never frozen": the mirror still refuses the frozen genesis (and the
/// other way round).
#[test]
fn a_lost_frozen_genesis_is_vouched_for_by_its_mirror() {
    let frozen = |case: &Case| json!({"v": 1, "genesis": [case.log.genesis_hash().to_hex()]});
    let case = Case::new();
    std::fs::create_dir_all(case.pairing.dir()).unwrap();
    crate::paths::write_test_file(
        &super::frozen_genesis_mirror(&case.pairing),
        frozen(&case).to_string().as_bytes(),
    );
    let e = case.verify(Some(&case.membership()), |_| {}).unwrap_err();
    assert!(e.contains("frozen on this host"), "{e}");
}

/// Re-review N3: an unreadable `frozen_genesis` (or mirror) can't tell
/// which device lists this host froze on: pairing is refused, never read
/// as an empty list.
#[test]
fn an_unreadable_frozen_genesis_refuses_pairing() {
    for damaged in [
        b"{not json".as_slice(),
        b"\xff",
        br#"{"v":1,"genesis":["zz"]}"#,
    ] {
        for mirror in [false, true] {
            let case = Case::new();
            std::fs::create_dir_all(case.pairing.dir()).unwrap();
            let path = if mirror {
                super::frozen_genesis_mirror(&case.pairing)
            } else {
                case.pairing.frozen_genesis.clone()
            };
            crate::paths::write_test_file(&path, damaged);
            let e = case.verify(Some(&case.membership()), |_| {}).unwrap_err();
            assert!(
                e.contains("can't be read") && e.contains("pairing is refused"),
                "{e}"
            );
        }
    }
}

/// Re-review F3: the mirror lives in another directory than
/// `frozen_genesis`, so losing every `frozen_genesis*` file in `pairing/`
/// still refuses the frozen genesis.
#[test]
fn the_frozen_genesis_mirror_survives_the_loss_of_pairings_copy() {
    let case = Case::new();
    let mirror = super::frozen_genesis_mirror(&case.pairing);
    assert_ne!(mirror.parent(), case.pairing.frozen_genesis.parent());
    let frozen = json!({"v": 1, "genesis": [case.log.genesis_hash().to_hex()]}).to_string();
    crate::paths::write_test_file(&case.pairing.frozen_genesis, frozen.as_bytes());
    crate::paths::write_test_file(&mirror, frozen.as_bytes());
    for e in std::fs::read_dir(case.pairing.dir())
        .unwrap()
        .filter_map(Result::ok)
    {
        if e.file_name()
            .to_string_lossy()
            .starts_with("frozen_genesis")
        {
            std::fs::remove_file(e.path()).unwrap();
        }
    }
    let e = case.verify(Some(&case.membership()), |_| {}).unwrap_err();
    assert!(e.contains("frozen on this host"), "{e}");
}

// ── During the account's recovery (#234 item 2, option B; owner decision
// 2026-12-20) ──

/// The Recovery Kit manager: the ceremony's Astation, restored from the kit
/// after every manager was lost.
const KIT: &str = "dev-kit";

/// A recovering account: the genesis Mac lost, the kit manager's
/// `recovery_add` (its key the ceremony's identity) pending on this host
/// from its first sight, and the kit manager's `add_host` of this host and
/// the ceremony's key entry behind it (signed once its own 24 h passed:
/// `TestLog`'s view).
fn recovering(before_add_host: impl FnOnce(&mut TestLog)) -> Case {
    let dir = tempfile::tempdir().unwrap();
    let pairing = ProfilePaths::in_dir(dir.path()).pairing;
    let mac_secret = secret("astation");
    let host_seed = secret("host seed");
    let mut log = TestLog::genesis("acct-p", &secret("lost mac"));
    log.add_native("dev-phone", &["control", "view"]);
    log.recovery_add_keyed(KIT, &mac_secret);
    before_add_host(&mut log);
    log.add_host_as(KIT, host(&host_seed, Some(MACHINE)));
    let enc = ceremony_key(&pairing, &log, &host_seed);
    let (enc_pub, enc_sig) = (*enc.enc_pub(), *enc.enc_sig());
    log.host_enc_key_entry_by(KIT, HOST, 2, &enc_pub, &enc_sig);
    Case {
        dir,
        pairing,
        log,
        mac_secret,
        host_seed,
        enc,
    }
}

fn hours_later(now: &HostNow, hours: u64) -> HostNow {
    HostNow {
        wall_ms: now.wall_ms + hours * 3_600_000,
        mono_ms: now.mono_ms + hours * 3_600_000,
        boot_id: now.boot_id.clone(),
    }
}

fn strict_of(wire: &[Value]) -> Vec<StrictValue> {
    wire.iter()
        .map(|v| StrictValue::parse(v.to_string().as_bytes(), usize::MAX).unwrap())
        .collect()
}

/// Pins `case`'s held list and opens it at `now`.
fn pin_held(case: &Case, now: &HostNow) -> MembershipHost {
    let log = case.verify_log(Some(&case.membership()), |_| {}).unwrap();
    store::private_dir(&journal_of(&case.pairing)).unwrap();
    pin_at_pairing_locked(
        &case.pairing,
        &log.list,
        log.held.as_ref(),
        HOST,
        2,
        &case.host_seed,
        &case.enc,
        None,
    )
    .unwrap();
    MembershipHost::open(
        &case.pairing,
        &journal_of(&case.pairing),
        1,
        now,
        &mut super::tests::RecFences::default(),
    )
    .unwrap()
    .expect("a device list")
    .0
}

/// The list ends at this host's `add_host` and key entry, both behind the
/// kit manager's pending `recovery_add`: every entry verified, the list
/// pinned up to the recovery with the rest held, and the recovery's 24 h
/// counted from the pin on this host's clock. Until they pass the host is
/// paired, waiting: no r9 client admitted, its key the held `add_host`'s;
/// a restart keeps the wait's start; at 24 h the held entries apply and
/// the host is a host like any other.
#[test]
fn a_list_held_behind_the_accounts_recovery_is_pinned_and_waits_its_own_24_h() {
    let case = recovering(|_| {});
    let now = case.log.now.clone();
    let log = case.verify_log(Some(&case.membership()), |_| {}).unwrap();
    assert_eq!(log.list.head().seq, 3, "pinned up to the recovery_add");
    let held = log.held.as_ref().expect("held");
    assert_eq!(
        held.entries.iter().map(|e| e.seq).collect::<Vec<_>>(),
        [4, 5]
    );
    assert_eq!(log.waits_until(&now), Some(now.wall_ms + RECOVERY_WAIT_MS));
    let host = pin_held(&case, &now);
    let wait = host.recovery_wait(&now).expect("waiting");
    assert_eq!(
        wait,
        RecoveryWait::Waiting {
            entry_hash: held.on,
            effective_at: now.wall_ms + RECOVERY_WAIT_MS
        }
    );
    assert_eq!(
        wait.list_text(now.wall_ms),
        "paired, waiting for the recovery (usable after about 24 h more of this host running)"
    );
    assert_eq!(host.head().seq, 3);
    assert_eq!(host.applied().head.seq, 3);
    // Its key is the held add_host's; the committed list doesn't hold it.
    assert!(host.membership().host(HOST).is_none());
    let seed = host_channel_seed(&case.pairing, host.own_host(), HOST).unwrap();
    assert_eq!(*seed, case.host_seed);
    // No r9 client: the phone, a member in effect, is refused for the wait.
    assert_eq!(
        host.decide_hello("dev-phone", None, None, false, &now),
        Hello::RecoveryWait(wait)
    );
    // 23 h later, a restart: the wait goes on from the pin.
    let mut host = host;
    let later = hours_later(&now, 23);
    host.advance(&later, &mut super::tests::RecFences::default());
    assert!(host.close(&later));
    drop(host);
    let mut host = MembershipHost::open(
        &case.pairing,
        &journal_of(&case.pairing),
        2,
        &later,
        &mut super::tests::RecFences::default(),
    )
    .unwrap()
    .unwrap()
    .0;
    assert_eq!(
        host.recovery_wait(&later),
        Some(RecoveryWait::Waiting {
            entry_hash: case.log.entries[2].hash(),
            effective_at: now.wall_ms + RECOVERY_WAIT_MS
        })
    );
    let mut fences = super::tests::RecFences::default();
    assert!(
        host.apply_held(&later, &mut fences).is_none(),
        "still waiting"
    );
    // 24 h after the pin: in effect; the held entries apply.
    let day = hours_later(&now, 24);
    host.advance(&day, &mut fences);
    assert_eq!(host.recovery_wait(&day), Some(RecoveryWait::TakingEffect));
    let result = host.apply_held(&day, &mut fences).expect("applied");
    assert_eq!(result.carried, Carried::Committed);
    assert_eq!(host.head().seq, 5);
    assert_eq!(host.recovery_wait(&day), None);
    assert!(host.held_tail().is_none());
    assert_eq!(
        host.own_host().map(|h| h.host_key.as_bytes().to_vec()),
        Some(host_pub(&case.host_seed).to_vec())
    );
    assert!(host.membership().current_manager_key(KIT).is_some());
    assert!(matches!(
        host.decide_hello("dev-phone", None, None, false, &day),
        Hello::Admit(Admission::Member { .. })
    ));
    // Written without the held entries: a restart reads a plain list.
    drop(host);
    let host = MembershipHost::open(
        &case.pairing,
        &journal_of(&case.pairing),
        3,
        &day,
        &mut super::tests::RecFences::default(),
    )
    .unwrap()
    .unwrap()
    .0;
    assert_eq!(host.head().seq, 5);
    assert!(host.held_tail().is_none());
    let state: Value =
        serde_json::from_slice(&std::fs::read(&case.pairing.membership).unwrap()).unwrap();
    assert!(state.get("held").is_none(), "{state}");
}

/// A manager in effect here (the genesis Mac, found again) approves the
/// recovery after the held entries: a carriage holding them and the
/// approval ends the wait at once (the approval itself a valid entry with
/// no effect then).
#[test]
fn a_managers_approval_behind_the_held_entries_ends_the_wait() {
    let mut case = recovering(|_| {});
    let now = case.log.now.clone();
    let mut host = pin_held(&case, &now);
    let target = case.log.entries[2].hash();
    case.log.append(MAC, Action::RecoveryApprove { target });
    let carried = strict_of(&case.log.wire()[3..]);
    let mut fences = super::tests::RecFences::default();
    let result = host.apply_carriage(&carried, &hours_later(&now, 1), &mut fences);
    assert_eq!(result.carried, Carried::Committed);
    assert_eq!(host.head().seq, 6);
    let record = host.membership().record(&target).unwrap();
    assert_eq!(record.state(), RecoveryState::Active);
    assert_eq!(
        record.decision.as_ref().map(|d| (d.reason, d.at_seq)),
        Some((atem_client::membership::RecoveryReason::Approved, 3))
    );
    assert_eq!(host.recovery_wait(&now), None);
    assert!(host.membership().host(HOST).is_some());
}

/// A manager vetoes the recovery after the held entries: the recovery is
/// cancelled here, its subject's entries (this host's `add_host` among
/// them) never apply, and the host is left unusable: nothing admitted, no
/// key, pair again once the account is secure.
#[test]
fn a_managers_veto_behind_the_held_entries_leaves_the_host_unusable() {
    let mut case = recovering(|_| {});
    let now = case.log.now.clone();
    let mut host = pin_held(&case, &now);
    let target = case.log.entries[2].hash();
    case.log.append(MAC, Action::RecoveryVeto { target });
    let carried = strict_of(&case.log.wire()[3..]);
    let mut fences = super::tests::RecFences::default();
    let result = host.apply_carriage(&carried, &now, &mut fences);
    assert_eq!(result.carried, Carried::Committed);
    assert_eq!(host.head().seq, 3);
    assert_eq!(
        host.membership().record(&target).unwrap().state(),
        RecoveryState::Cancelled
    );
    let wait = host.recovery_wait(&now).unwrap();
    assert_eq!(wait, RecoveryWait::Vetoed);
    assert!(
        wait.list_text(now.wall_ms)
            .contains("pair it again once the account is secure")
    );
    assert!(host.own_host().is_none());
    assert!(host_channel_seed(&case.pairing, host.own_host(), HOST).is_err());
    assert_eq!(
        host.decide_hello("dev-mac", None, None, false, &now),
        Hello::RecoveryWait(RecoveryWait::Vetoed)
    );
    // Even 24 h on, nothing applies.
    let day = hours_later(&now, 25);
    host.advance(&day, &mut fences);
    assert!(host.apply_held(&day, &mut fences).is_none());
    assert_eq!(host.recovery_wait(&day), Some(RecoveryWait::Vetoed));
}

/// A manager's decision of the recovery held in the pairing's own list
/// (between the kit manager's entries and this host's `add_host`): an
/// approval pins the list in effect, nothing held; a veto refuses the
/// pairing.
#[test]
fn a_decision_inside_the_pairings_list_pins_it_in_effect_or_refuses_it() {
    for veto in [false, true] {
        let case = recovering(|log| {
            log.add_native_by(KIT, "dev-tablet", &["view"]);
            let target = log.entries[2].hash();
            let action = if veto {
                Action::RecoveryVeto { target }
            } else {
                Action::RecoveryApprove { target }
            };
            log.append(MAC, action);
        });
        let verified = case.verify_log(Some(&case.membership()), |_| {});
        if veto {
            let e = verified.unwrap_err();
            assert!(e.contains("recovery was vetoed"), "{e}");
            continue;
        }
        let log = verified.unwrap();
        assert!(log.held.is_none());
        assert_eq!(log.list.head().seq, 7);
        assert!(log.list.host(HOST).is_some());
    }
}

/// A deferral of any other kind is still refused at pairing: an entry
/// waiting for a `kit: "lost"` replacement of the recovery key.
#[test]
fn a_deferral_on_a_kit_replacement_is_still_refused() {
    let dir = tempfile::tempdir().unwrap();
    let pairing = ProfilePaths::in_dir(dir.path()).pairing;
    let mac_secret = secret("astation");
    let host_seed = secret("host seed");
    let mut log = TestLog::genesis("acct-p", &mac_secret);
    let kit2 = atem_client::KeyId::new("kit 2");
    log.keys.insert_ed25519(kit2.clone(), &secret("kit 2"));
    let kit2_pub = atem_client::KeyProvider::public_key(&log.keys, &kit2).unwrap();
    log.append(
        MAC,
        Action::SetRecoveryKey {
            recovery_key: kit2_pub,
            kit: atem_client::membership::KitMode::Lost,
        },
    );
    let member = {
        let mut other = TestLog::genesis("acct-p", &secret("other"));
        other.add_native("dev-x", &["control", "manage", "view"]);
        match &other.entries[1].action {
            Action::Add { member } => member.clone(),
            _ => unreachable!(),
        }
    };
    log.append_with_key("recovery", &kit2, Action::RecoveryAdd { member });
    log.add_host_as(MAC, host(&host_seed, Some(MACHINE)));
    let enc = ceremony_key(&pairing, &log, &host_seed);
    let case = Case {
        dir,
        pairing,
        log,
        mac_secret,
        host_seed,
        enc,
    };
    let e = case
        .verify_log(Some(&case.membership()), |_| {})
        .unwrap_err();
    assert_eq!(
        e,
        "device list entry 2 waits for a pending kit replacement; pair again later"
    );
    assert!(!case.pairing.membership.exists());
}

/// The end-of-list rule holds with a held tail too (review M7), read on the
/// list as it will stand: an entry after this host's key entry, or a held
/// tail whose `add_host` is another host's, is refused; nothing is pinned.
#[test]
fn a_held_list_ending_anywhere_else_is_refused() {
    let mut case = recovering(|_| {});
    case.log.add_native_by(KIT, "dev-tablet", &["view"]);
    let e = case
        .verify_log(Some(&case.membership()), |_| {})
        .unwrap_err();
    assert_eq!(
        e,
        "the device list must end at this host's add_host or at its host_enc_key right after it"
    );
    // The held add_host names another host: this one isn't in the list.
    let case = recovering(|_| {});
    let e = case
        .verify_log(Some(&case.membership()), |i| i.host_id = "host-y")
        .unwrap_err();
    assert!(e.contains("host not in the device list"), "{e}");
    assert!(!case.pairing.membership.exists());
}

/// `membership.json`'s held entries are checked again when the list opens
/// (review M7): a held entry that was changed (its signature), a `held`
/// that doesn't read (its `on`, its entries), or held entries that no
/// longer verify behind the pending recovery fail the open closed
/// (damaged), never a host that serves.
#[test]
fn a_changed_or_unreadable_held_tail_fails_the_open() {
    type Edit = (&'static str, fn(&mut Value));
    let edits: [Edit; 4] = [
        ("a held entry's signature changed", |state| {
            let sig = state["held"]["entries"][0]["sig"]
                .as_str()
                .unwrap()
                .to_owned();
            let mut bytes = atem_client::encoding::b64u_decode(&sig).unwrap();
            *bytes.last_mut().unwrap() ^= 1;
            state["held"]["entries"][0]["sig"] = json!(atem_client::encoding::b64u(&bytes));
        }),
        ("an unreadable on", |state| {
            state["held"]["on"] = json!("zz")
        }),
        ("entries that aren't a list", |state| {
            state["held"]["entries"] = json!({})
        }),
        ("held entries out of order", |state| {
            let entries = state["held"]["entries"].as_array_mut().unwrap();
            entries.reverse();
        }),
    ];
    for (what, edit) in edits {
        let case = recovering(|_| {});
        let now = case.log.now.clone();
        drop(pin_held(&case, &now));
        let mut state: Value =
            serde_json::from_slice(&std::fs::read(&case.pairing.membership).unwrap()).unwrap();
        edit(&mut state);
        crate::paths::write_test_file(&case.pairing.membership, state.to_string().as_bytes());
        let opened = MembershipHost::open(
            &case.pairing,
            &journal_of(&case.pairing),
            2,
            &now,
            &mut super::tests::RecFences::default(),
        );
        let e = opened.err().unwrap_or_else(|| panic!("{what}: opened"));
        assert!(e.contains("is damaged"), "{what}: {e}");
    }
}

/// A recovery the replacement of its Recovery Kit cancels (§R9.5,
/// `kit_replaced`) is reported as such, not as a veto (review M6): a manager
/// in effect here replaces the kit with the current one's co-signature on
/// this host's head, so the held entries never apply.
#[test]
fn a_recovery_cancelled_by_a_kit_replacement_is_said_so() {
    let case = recovering(|_| {});
    let now = case.log.now.clone();
    let mut host = pin_held(&case, &now);
    let mut keys = atem_client::SoftwareKeys::new();
    let kit2 = atem_client::KeyId::new("kit 2");
    keys.insert_ed25519(kit2.clone(), &secret("kit 2"));
    let action = Action::SetRecoveryKey {
        recovery_key: atem_client::KeyProvider::public_key(&keys, &kit2).unwrap(),
        kit: atem_client::membership::KitMode::Current,
    };
    let body = host.membership().draft(MAC, now.wall_ms, &action);
    let entry = atem_client::membership::sign_entry_cosigned(
        &case.log.keys,
        &super::r9log::auth(super::r9log::MAC),
        &case.log.keys,
        &atem_client::KeyId::new("recovery"),
        body,
    )
    .unwrap();
    let carried = strict_of(&[entry.object().to_json()]);
    let result = host.apply_carriage(&carried, &now, &mut super::tests::RecFences::default());
    assert_eq!(result.carried, Carried::Committed);
    let wait = host.recovery_wait(&now).unwrap();
    assert_eq!(wait, RecoveryWait::KitReplaced);
    assert!(
        wait.list_text(now.wall_ms)
            .starts_with("the account's recovery was cancelled (its Recovery Kit was replaced)"),
        "{}",
        wait.list_text(now.wall_ms)
    );
    assert!(host.own_host().is_none());
}

/// Held entries that don't apply once the recovery took effect (one
/// invalid there: here one changed on disk after the wait ended, when the
/// open no longer checks it) end the attempts of the run (review M2): the
/// host is `NotApplied` (pair again), and the next pass applies nothing
/// and records no carriage again.
#[test]
fn held_entries_that_dont_apply_end_the_attempts() {
    let case = recovering(|_| {});
    let now = case.log.now.clone();
    let mut host = pin_held(&case, &now);
    let day = hours_later(&now, 25);
    let mut fences = super::tests::RecFences::default();
    host.advance(&day, &mut fences);
    assert_eq!(host.recovery_wait(&day), Some(RecoveryWait::TakingEffect));
    drop(host);
    let mut state: Value =
        serde_json::from_slice(&std::fs::read(&case.pairing.membership).unwrap()).unwrap();
    let sig = state["held"]["entries"][1]["sig"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut bytes = atem_client::encoding::b64u_decode(&sig).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    state["held"]["entries"][1]["sig"] = json!(atem_client::encoding::b64u(&bytes));
    crate::paths::write_test_file(&case.pairing.membership, state.to_string().as_bytes());
    let mut host = MembershipHost::open(
        &case.pairing,
        &journal_of(&case.pairing),
        2,
        &day,
        &mut fences,
    )
    .unwrap()
    .unwrap()
    .0;
    let result = host.apply_held(&day, &mut fences).expect("tried once");
    assert!(matches!(
        result.evaluation.and_then(|e| e.stop),
        Some(atem_client::membership::Stop::Invalid { .. })
    ));
    // The add_host applied; the changed key entry didn't.
    assert_eq!(host.head().seq, 4);
    assert_eq!(host.recovery_wait(&day), Some(RecoveryWait::NotApplied));
    assert!(host.apply_held(&day, &mut fences).is_none(), "no retry");
    assert!(!case.pairing.carriage.exists());
}

/// A faulted list (a write failed in this run) doesn't try its held
/// entries again every pass (re-review M2): once the carriage of them
/// couldn't be recorded, `apply_held` makes no attempt and writes no line
/// until a restart.
#[test]
fn a_faulted_list_makes_no_attempt_at_its_held_entries() {
    let case = recovering(|_| {});
    let now = case.log.now.clone();
    let mut host = pin_held(&case, &now);
    let day = hours_later(&now, 25);
    let mut fences = super::tests::RecFences::default();
    host.advance(&day, &mut fences);
    assert_eq!(host.recovery_wait(&day), Some(RecoveryWait::TakingEffect));
    host.store_mut().inject(store::Injected {
        file: DlFile::Carriage,
        step: store::Step::TempWrite,
    });
    let result = host.apply_held(&day, &mut fences).expect("tried");
    assert_eq!(result.carried, Carried::NotRecorded);
    assert!(host.faulted().is_some());
    LOGGED.with(|l| l.borrow_mut().clear());
    for _ in 0..3 {
        assert!(host.apply_held(&day, &mut fences).is_none(), "no attempt");
    }
    assert!(
        LOGGED.with(|l| l.borrow().is_empty()),
        "{:?}",
        LOGGED.with(|l| l.borrow().clone())
    );
}
