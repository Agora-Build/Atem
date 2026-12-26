//! K rotation v2's test chain (e2e-encryption.md "K rotation v2 (#234)";
//! `keys/keys-v1.json`'s chain, which `scripts/gen-key-vectors.py` writes
//! independently and `tests/account_key.rs` compares byte for byte): log L
//! (E1 to E6), then
//!
//! - K7: `add` dev-desk, an Ed25519 native manager (never a custodian);
//! - K8: `k_backup` `[KID1]` (blob 1): the account's first key;
//! - K9: `set_roles` dev-phone to control and view (demoted);
//! - K10: `add` dev-laptop, a P-256 manager added later;
//! - K11: `k_backup` `[KID2, KID1]` (blob 2): a rotation, KID2 current;
//! - K12: `remove` dev-laptop;
//! - K13: `recovery_add` dev-newmac (by the genesis kit): pending on the
//!   judge's clock;
//! - K14: `recovery_veto` of K13 by dev-mac: dev-newmac cancelled;
//! - K15: `add_host` host-b (generation 1, its published `host_key`);
//! - K16: `remove_host` host-b: a removed host;
//! - K17: `k_backup` `[KID3, KID2, KID1]` (blob 3): a second rotation, KID3
//!   current, KID1 still listed (an `on KID2` applied before it retired
//!   KID1 for good: R-9).
//!
//! Every entry but K13 is signed by dev-mac with RFC 6979, at `T0 + seq ×
//! 1000`. The host is host-a (E2, generation 1); its device key is the test
//! key `host-a device`.
use atem_client::encoding::{Hash32, enc};
use atem_client::hpke;
use atem_client::keys::Alg;
use atem_client::membership::{
    Action, HostNow, HostRecord, KBackupRecord, Member, MemberKind, Membership, RECOVERY_SIGNER,
    Role, RolesChange,
};
use atem_client::{KeyId, PublicKey, SignedObject};

use super::{ACCOUNT, Book, Clock, Vectors, genesis_hash};

/// Every entry's `signed_at` is `T0 + seq × 1000`.
pub const T0: u64 = 1_793_264_000_000;
/// The judge's clock: after every entry, within K13's 24 h wait.
pub const JUDGE_NOW: u64 = 1_793_264_500_000;
/// The first key's kid, the rotated key's, and the second rotation's.
pub const KID1: &str = "b982533d";
pub const KID2: &str = "7a3c9e10";
pub const KID3: &str = "5d1f0c24";
pub const HOST: &str = "host-a";

/// The r9 test keys: `SHA-256(enc(["atem-r9-test-key", label]))`.
pub fn test_secret(label: &str) -> [u8; 32] {
    Hash32::of(&enc(&[b"atem-r9-test-key", label.as_bytes()])).0
}

/// KID1's `K` (`K-gen-2`), KID2's (`K-gen-3`, r9-vectors-keys) and KID3's
/// (`K-gen-4`).
pub fn k_of(kid: &str) -> [u8; 32] {
    match kid {
        KID1 => test_secret("K-gen-2"),
        KID2 => test_secret("K-gen-3"),
        KID3 => test_secret("K-gen-4"),
        _ => panic!("no test K for {kid}"),
    }
}

/// host-a's X25519 device secret and its public key.
pub fn host_device_secret() -> [u8; 32] {
    test_secret("host-a device")
}

pub fn host_device_pub() -> [u8; 32] {
    hpke::public_of(&host_device_secret()).unwrap()
}

/// The judge's clock.
pub fn judge_now() -> HostNow {
    Clock::at(JUDGE_NOW).now
}

/// The test book with dev-laptop's keys (P-256 `auth`, X25519 `enc`) and
/// host-a's device key (`host-a/device`) added.
pub fn book() -> Book {
    let mut book = Book::load();
    book.provider
        .insert_p256(
            KeyId::new("dev-laptop/auth"),
            &test_secret("dev-laptop auth"),
        )
        .unwrap();
    book.provider
        .insert_x25519(KeyId::new("dev-laptop/enc"), &test_secret("dev-laptop enc"));
    book.provider
        .insert_x25519(KeyId::new("host-a/device"), &host_device_secret());
    book
}

fn native(book: &Book, device: &str, roles: &[Role]) -> Member {
    Member {
        device_id: device.into(),
        auth_key: book.public(&format!("{device}/auth")),
        kind: MemberKind::Native {
            enc_key: book.public(&format!("{device}/enc")),
            roles: roles.iter().copied().collect(),
        },
    }
}

fn k_backup(list: &Membership, blob_version: u64, kids: &[&str]) -> Action {
    Action::KBackup(KBackupRecord {
        blob_version,
        kids: kids.iter().map(|k| (*k).to_owned()).collect(),
        recovery_key: list.recovery_key().clone(),
        backup_hash: Hash32::of_enc(&[
            b"atem-key-vectors-backup",
            blob_version.to_string().as_bytes(),
        ]),
    })
}

/// One step of the chain: its signer and the action, drafted on the list
/// before it.
type Step<'a> = Box<dyn Fn(&Membership) -> Action + 'a>;

/// The chain's lists, by head: `lists[n]` is the list at seq `n` (`lists[0]`
/// unused), each verified on the judge's clock.
pub struct KeysChain {
    pub book: Book,
    pub entries: Vec<SignedObject>,
    lists: Vec<Membership>,
}

impl KeysChain {
    pub fn build() -> KeysChain {
        let book = book();
        let v = Vectors::load();
        let now = judge_now();
        let mut entries: Vec<SignedObject> = ["E1", "E2", "E3", "E4", "E5", "E6"]
            .iter()
            .map(|l| v.object(l))
            .collect();
        let mut list = Membership::verify_chain(
            ACCOUNT,
            &genesis_hash(),
            &v.entries(&["E1", "E2", "E3", "E4", "E5", "E6"]),
            &now,
        )
        .unwrap()
        .membership;
        let mut lists = vec![list.clone(); 7];
        let steps: Vec<(&str, Step)> = vec![
            (
                "dev-mac",
                Box::new(|_| Action::Add {
                    member: native(
                        &book,
                        "dev-desk",
                        &[Role::Control, Role::Manage, Role::View],
                    ),
                }),
            ),
            ("dev-mac", Box::new(|l| k_backup(l, 1, &[KID1]))),
            (
                "dev-mac",
                Box::new(|_| Action::SetRoles {
                    device_id: "dev-phone".into(),
                    change: RolesChange::Native([Role::Control, Role::View].into_iter().collect()),
                }),
            ),
            (
                "dev-mac",
                Box::new(|_| Action::Add {
                    member: native(
                        &book,
                        "dev-laptop",
                        &[Role::Control, Role::Manage, Role::View],
                    ),
                }),
            ),
            ("dev-mac", Box::new(|l| k_backup(l, 2, &[KID2, KID1]))),
            (
                "dev-mac",
                Box::new(|_| Action::Remove {
                    device_id: "dev-laptop".into(),
                }),
            ),
            (
                RECOVERY_SIGNER,
                Box::new(|_| Action::RecoveryAdd {
                    member: native(
                        &book,
                        "dev-newmac",
                        &[Role::Control, Role::Manage, Role::View],
                    ),
                }),
            ),
            (
                "dev-mac",
                Box::new(|l| Action::RecoveryVeto {
                    target: l.head().hash,
                }),
            ),
            (
                "dev-mac",
                Box::new(|_| Action::AddHost {
                    host: HostRecord {
                        host_id: "host-b".into(),
                        host_trust_gen: 1,
                        host_key: book.public("host-b/host_key"),
                        machine: None,
                    },
                }),
            ),
            (
                "dev-mac",
                Box::new(|_| Action::RemoveHost {
                    host_id: "host-b".into(),
                }),
            ),
            ("dev-mac", Box::new(|l| k_backup(l, 3, &[KID3, KID2, KID1]))),
        ];
        for (signer, action) in steps {
            let seq = list.head().seq + 1;
            let body = list.draft(signer, T0 + seq * 1000, &action(&list));
            let key = if signer == RECOVERY_SIGNER {
                KeyId::new("recovery/sign")
            } else {
                KeyId::new(format!("{signer}/auth"))
            };
            let object = SignedObject::sign(&book.provider, &key, body).unwrap();
            let evaluation = list.evaluate_objects(std::slice::from_ref(&object), &now);
            assert_eq!(evaluation.appended, 1, "K{seq}: {:?}", evaluation.stop);
            list = evaluation.next;
            entries.push(object);
            lists.push(list.clone());
        }
        KeysChain {
            book,
            entries,
            lists,
        }
    }

    /// The list at seq `seq`.
    pub fn at(&self, seq: u64) -> &Membership {
        &self.lists[seq as usize]
    }

    /// The newest head.
    pub fn head(&self) -> u64 {
        (self.lists.len() - 1) as u64
    }

    /// The list at `seq`, frozen by a sibling of its entry `seq` (a fork):
    /// its last committed head stays `seq`.
    pub fn frozen_at(&self, seq: u64) -> Membership {
        let sibling = SignedObject::sign(
            &self.book.provider,
            &KeyId::new("dev-mac/auth"),
            self.at(seq - 1).draft(
                "dev-mac",
                T0 + 999,
                &Action::Remove {
                    device_id: "svc-discord".into(),
                },
            ),
        )
        .unwrap();
        let frozen = self.at(seq).evaluate_objects(&[sibling], &judge_now()).next;
        assert!(frozen.frozen().is_some(), "a fork freezes the list");
        assert_eq!(frozen.head(), self.at(seq).head());
        frozen
    }

    /// A key's public half (`<device>/auth`, `<device>/enc`).
    pub fn public(&self, id: &str) -> PublicKey {
        self.book.public(id)
    }
}

/// Whether `key` is P-256.
pub fn is_p256(key: &PublicKey) -> bool {
    key.alg() == Alg::P256
}
