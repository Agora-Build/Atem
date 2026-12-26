//! A test account's r9 device list, built and signed with `atem-client`
//! (software keys): the Astation (Mac) genesis, this host's `add_host`,
//! a phone, a scoped bot and browser grants. Shared by the in-crate tests
//! (`#[path]`-included) and the binary tests; only `atem_client` APIs.
#![allow(dead_code)]

use atem_client::canonical::StrictValue;
use atem_client::encoding::{Hash32, b64u};
use atem_client::membership::entry::{
    Action, HostRecord, Member, MemberKind, Role, RolesChange, Scope,
};
use atem_client::membership::{Entry, Head, HostNow, Machine, Membership, sign_entry};
use atem_client::principal::{BrowserGrant, Op};
use atem_client::{Alg, KeyId, PublicKey, SignedObject, SoftwareKeys};
use serde_json::Value;
use std::collections::BTreeSet;

pub const ACCOUNT: &str = "acct-r9";
pub const MAC: &str = "dev-mac";

/// A device list and every key behind it.
pub struct TestLog {
    pub keys: SoftwareKeys,
    pub account: String,
    pub entries: Vec<Entry>,
    pub log: Membership,
    pub now: HostNow,
}

fn now_wall() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

pub fn host_now() -> HostNow {
    HostNow {
        wall_ms: now_wall(),
        mono_ms: 1,
        boot_id: "test".into(),
    }
}

/// The P-256 public key of a software key.
fn p256_pub(secret: &[u8; 32]) -> Vec<u8> {
    let key = p256::ecdsa::SigningKey::from_bytes(secret.into()).unwrap();
    key.verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec()
}

fn ed_pub(seed: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(seed)
        .verifying_key()
        .to_bytes()
}

/// A deterministic 32-byte secret per label (P-256 needs it below n:
/// SHA-256 outputs are, with overwhelming probability).
pub fn secret(label: &str) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(format!("atem-r9-test-log {label}")).into()
}

/// A project id for tests: the UUID v4 made from `label` (the same label,
/// the same id).
pub fn project_id(label: &str) -> String {
    let b = secret(&format!("project {label}"));
    let hex: String = b[..16].iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-4{}-8{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[13..16],
        &hex[17..20],
        &hex[20..32]
    )
}

pub fn auth(device: &str) -> KeyId {
    KeyId::new(format!("{device} auth"))
}

/// A native device's `enc_key` (X25519) in [`TestLog::keys`]: it opens the
/// device's sealed push hints (§R9.9).
pub fn enc(device: &str) -> KeyId {
    KeyId::new(format!("{device} enc"))
}

/// Puts `device`'s X25519 `enc_key` into `keys`: its public key.
fn enc_key(keys: &mut SoftwareKeys, device: &str) -> PublicKey {
    use atem_client::KeyProvider;
    keys.insert_x25519(enc(device), &secret(&format!("{device} enc")));
    keys.public_key(&enc(device)).unwrap()
}

impl TestLog {
    /// A list whose genesis is the Mac, its manager key the P-256
    /// `mac_secret` (Astation's ceremony identity).
    pub fn genesis(account: &str, mac_secret: &[u8; 32]) -> TestLog {
        let mut keys = SoftwareKeys::new();
        keys.insert_p256(auth(MAC), mac_secret).unwrap();
        let mac = Member {
            device_id: MAC.into(),
            auth_key: PublicKey::new(Alg::P256, &p256_pub(mac_secret)).unwrap(),
            kind: MemberKind::Native {
                enc_key: enc_key(&mut keys, MAC),
                roles: BTreeSet::from([Role::Control, Role::Manage, Role::View]),
            },
        };
        let recovery = ed_pub(&secret("recovery"));
        let action = Action::Genesis {
            member: mac,
            recovery_key: PublicKey::new(Alg::Ed25519, &recovery).unwrap(),
        };
        let body = atem_client::membership::draft_on(
            account,
            &Hash32([0; 32]),
            1,
            &Hash32([0; 32]),
            MAC,
            now_wall(),
            &action,
        );
        let genesis = sign_entry(&keys, &auth(MAC), body).unwrap();
        let now = host_now();
        let log = Membership::verify_chain(
            account,
            &genesis.hash(),
            std::slice::from_ref(&genesis),
            &now,
        )
        .unwrap()
        .membership;
        TestLog {
            keys,
            account: account.into(),
            entries: vec![genesis],
            log,
            now,
        }
    }

    /// The committed list `list` again as a [`TestLog`] whose Mac (its
    /// genesis manager) has the P-256 `mac_secret` (Astation's ceremony
    /// identity): the account's managers write on from the head a host
    /// pinned (a `k_backup`, K rotation v2). Only the Mac's keys and the
    /// recovery key are in [`TestLog::keys`].
    pub fn resume(list: &Membership, mac_secret: &[u8; 32]) -> TestLog {
        let mut keys = SoftwareKeys::new();
        keys.insert_p256(auth(MAC), mac_secret).unwrap();
        enc_key(&mut keys, MAC);
        let entries = (1..=list.head().seq)
            .map(|seq| list.entry(seq).expect("a committed entry").clone())
            .collect();
        TestLog {
            keys,
            account: list.account_id().to_owned(),
            entries,
            log: list.clone(),
            now: host_now(),
        }
    }

    /// A `k_backup` by the Mac naming `kids` (the current kid first) under
    /// the genesis recovery key, its `blob_version` one above the newest's
    /// (K rotation v2: `kids[0]` of the newest `k_backup` is the account's
    /// current key).
    pub fn k_backup(&mut self, kids: &[&str]) -> Value {
        use atem_client::membership::entry::KBackupRecord;
        use sha2::Digest;
        let blob_version = self.log.k_backup().map_or(1, |k| k.blob_version + 1);
        let record = KBackupRecord {
            blob_version,
            kids: kids.iter().map(|k| k.to_string()).collect(),
            recovery_key: PublicKey::new(Alg::Ed25519, &ed_pub(&secret("recovery"))).unwrap(),
            backup_hash: Hash32(
                sha2::Sha256::digest(format!("backup {blob_version} {kids:?}")).into(),
            ),
        };
        self.append(MAC, Action::KBackup(record))
    }

    pub fn genesis_hash(&self) -> Hash32 {
        self.log.genesis_hash()
    }

    /// The list verified again from its entries. An entry deferred behind a
    /// pending recovery (signed by its subject: R9.5) is the Recovery Kit
    /// manager's own view: its client signs only once its recovery took
    /// effect on its own clock, 24 h after it first saw it, so the list is
    /// read on from there with every wait ended (a host that first sees the
    /// recovery now still waits its own 24 h: #234 item 2).
    fn relist(&mut self) {
        let verified = Membership::verify_chain(
            &self.account,
            &self.genesis_hash(),
            &self.entries,
            &self.now,
        )
        .unwrap();
        let mut log = verified.membership;
        if let Some((index, _)) = verified.deferred {
            let later = HostNow {
                wall_ms: self.now.wall_ms + atem_client::membership::RECOVERY_WAIT_MS,
                mono_ms: self.now.mono_ms + atem_client::membership::RECOVERY_WAIT_MS,
                boot_id: self.now.boot_id.clone(),
            };
            log.advance(&later);
            let rest: Vec<StrictValue> = self.entries[index..]
                .iter()
                .map(|e| {
                    StrictValue::parse(e.object().to_json().to_string().as_bytes(), usize::MAX)
                        .unwrap()
                })
                .collect();
            for chunk in rest.chunks(32) {
                let eval = log.evaluate(chunk, &later);
                assert!(eval.stop.is_none(), "{:?}", eval.stop);
                log = eval.next;
            }
        }
        self.log = log;
    }

    /// An entry by `signer` on the head signed with `key` (in
    /// [`TestLog::keys`]) and appended; its wire form.
    pub fn append_with_key(&mut self, signer: &str, key: &KeyId, action: Action) -> Value {
        let body = self.log.draft(signer, now_wall(), &action);
        let entry = sign_entry(&self.keys, key, body).unwrap();
        self.entries.push(entry.clone());
        self.relist();
        entry.object().to_json()
    }

    /// An entry by `signer` on the head, signed with its key in
    /// [`TestLog::keys`] and appended; its wire form.
    pub fn append(&mut self, signer: &str, action: Action) -> Value {
        let body = self.log.draft(signer, now_wall(), &action);
        let entry = sign_entry(&self.keys, &auth(signer), body).unwrap();
        self.entries.push(entry.clone());
        self.relist();
        entry.object().to_json()
    }

    pub fn add_host(&mut self, host_id: &str, host_trust_gen: u64, host_seed: &[u8; 32]) -> Value {
        self.add_host_pub(host_id, host_trust_gen, &ed_pub(host_seed))
    }

    /// A `project_set` by the Mac (designs/projects.md §2): the project
    /// whose address and name are `address`, its id [`project_id`] of it,
    /// with `hosts` and `messaging`, no repos. Its id.
    pub fn set_project(&mut self, address: &str, hosts: &[&str], messaging: bool) -> String {
        self.set_project_repos(address, hosts, messaging, None)
    }

    /// [`TestLog::set_project`] naming the repos document `repos_hash`.
    pub fn set_project_repos(
        &mut self,
        address: &str,
        hosts: &[&str],
        messaging: bool,
        repos_hash: Option<atem_client::encoding::Hash32>,
    ) -> String {
        let id = project_id(address);
        let project = atem_client::membership::Project {
            id: id.clone(),
            name: address.to_owned(),
            address: address.to_owned(),
            hosts: hosts.iter().map(|h| h.to_string()).collect(),
            messaging,
            repos_hash,
        };
        self.append(
            MAC,
            atem_client::membership::project_set(project, now_wall()).unwrap(),
        );
        id
    }

    /// A `project_remove` by the Mac of the project [`TestLog::set_project`]
    /// made for `address`.
    pub fn remove_project(&mut self, address: &str) -> Value {
        self.append(
            MAC,
            atem_client::membership::project_remove(&project_id(address), now_wall()).unwrap(),
        )
    }

    /// An entry by `signer` on the head whose action, `action`, no verifier
    /// knows: a `project_remove`'s body under that name. Signed, never
    /// appended to this log (a verifier holds at it, designs/projects.md
    /// §8); its wire form.
    pub fn unknown_action(&self, signer: &str, action: &str) -> Value {
        let removal =
            atem_client::membership::project_remove(&project_id("unknown"), now_wall()).unwrap();
        let mut body = self.log.draft(signer, now_wall(), &removal);
        body["action"] = action.into();
        SignedObject::sign(&self.keys, &auth(signer), body)
            .unwrap()
            .to_json()
    }

    pub fn add_host_pub(
        &mut self,
        host_id: &str,
        host_trust_gen: u64,
        host_pub: &[u8; 32],
    ) -> Value {
        self.add_host_pub_by(MAC, host_id, host_trust_gen, host_pub)
    }

    /// [`TestLog::add_host_pub`] signed by the manager `signer`.
    pub fn add_host_pub_by(
        &mut self,
        signer: &str,
        host_id: &str,
        host_trust_gen: u64,
        host_pub: &[u8; 32],
    ) -> Value {
        let host = HostRecord {
            host_id: host_id.into(),
            host_trust_gen,
            host_key: PublicKey::new(Alg::Ed25519, host_pub).unwrap(),
            machine: None,
        };
        self.add_host_as(signer, host)
    }

    /// An `add_host` of exactly `host` ([`revealed_host`] in a pairing),
    /// signed by the manager `signer`.
    pub fn add_host_as(&mut self, signer: &str, host: HostRecord) -> Value {
        self.append(signer, Action::AddHost { host })
    }

    /// A host's `host_enc_key` entry (II.4.1), signed by the Mac, as
    /// Astation appends the one a verification ceremony revealed right after
    /// its `add_host` (host-work-v1 §11.5): the reveal's `enc_key` and
    /// `enc_sig`, copied unchanged, no `retire_previous`.
    pub fn host_enc_key_entry(
        &mut self,
        host_id: &str,
        host_trust_gen: u64,
        enc_pub: &[u8; 32],
        enc_sig: &[u8],
    ) -> Value {
        self.host_enc_key_entry_by(MAC, host_id, host_trust_gen, enc_pub, enc_sig)
    }

    /// [`TestLog::host_enc_key_entry`] signed by the manager `signer`.
    pub fn host_enc_key_entry_by(
        &mut self,
        signer: &str,
        host_id: &str,
        host_trust_gen: u64,
        enc_pub: &[u8; 32],
        enc_sig: &[u8],
    ) -> Value {
        let enc_key = PublicKey::new(Alg::X25519, enc_pub).unwrap();
        let action = atem_client::membership::host_enc_key(
            host_id,
            host_trust_gen,
            &enc_key,
            enc_sig,
            false,
            now_wall(),
        )
        .unwrap();
        self.append(signer, action)
    }

    /// A native device with these roles (P-256 auth key, X25519 enc key).
    pub fn add_native(&mut self, device: &str, roles: &[&str]) -> Value {
        self.add_native_by(MAC, device, roles)
    }

    /// [`TestLog::add_native`] signed by the manager `signer`.
    pub fn add_native_by(&mut self, signer: &str, device: &str, roles: &[&str]) -> Value {
        let member = self.native_member(device, roles);
        self.append(signer, Action::Add { member })
    }

    /// A native device with these roles whose auth key is Ed25519: a
    /// manager with it is no unlock custodian (custody needs P-256).
    pub fn add_native_ed25519(&mut self, device: &str, roles: &[&str]) -> Value {
        let seed = secret(&format!("{device} auth"));
        self.keys.insert_ed25519(auth(device), &seed);
        let member = Member {
            device_id: device.into(),
            auth_key: PublicKey::new(Alg::Ed25519, &ed_pub(&seed)).unwrap(),
            kind: MemberKind::Native {
                enc_key: enc_key(&mut self.keys, device),
                roles: roles.iter().map(|r| Role::parse(r).unwrap()).collect(),
            },
        };
        self.append(MAC, Action::Add { member })
    }

    /// A scoped service (Ed25519 software key).
    pub fn add_service(
        &mut self,
        device: &str,
        hosts: &[&str],
        sessions: Option<&[&str]>,
        ops: &[&str],
        expires_at: u64,
    ) -> Value {
        self.add_service_projects(device, hosts, None, sessions, ops, expires_at)
    }

    /// [`TestLog::add_service`] with a `projects` scope (project ids,
    /// designs/projects.md §7).
    pub fn add_service_projects(
        &mut self,
        device: &str,
        hosts: &[&str],
        projects: Option<&[&str]>,
        sessions: Option<&[&str]>,
        ops: &[&str],
        expires_at: u64,
    ) -> Value {
        let s = secret(&format!("{device} auth"));
        self.keys.insert_ed25519(auth(device), &s);
        let mut ops: Vec<String> = ops.iter().map(|o| o.to_string()).collect();
        ops.sort();
        let member = Member {
            device_id: device.into(),
            auth_key: PublicKey::new(Alg::Ed25519, &ed_pub(&s)).unwrap(),
            kind: MemberKind::Service {
                scope: Scope {
                    hosts: hosts.iter().map(|h| h.to_string()).collect(),
                    projects: projects.map(|p| {
                        let mut v: Vec<String> = p.iter().map(|x| x.to_string()).collect();
                        v.sort();
                        v
                    }),
                    sessions: sessions.map(|s| {
                        let mut v: Vec<String> = s.iter().map(|x| x.to_string()).collect();
                        v.sort();
                        v
                    }),
                    ops,
                },
                expires_at,
            },
        };
        self.append(MAC, Action::Add { member })
    }

    /// A service enrolled through the shared core's builder
    /// (`atem_client::membership::service_add`, §R9.6), its Ed25519 key in
    /// [`TestLog::keys`].
    pub fn enroll_service(
        &mut self,
        device: &str,
        scope: &atem_client::membership::ServiceScope,
        expires_at: u64,
    ) -> Value {
        let s = secret(&format!("{device} auth"));
        self.keys.insert_ed25519(auth(device), &s);
        let key = PublicKey::new(Alg::Ed25519, &ed_pub(&s)).unwrap();
        let action =
            atem_client::membership::service_add(device, key, scope, expires_at, now_wall())
                .unwrap();
        self.append(MAC, action)
    }

    /// A service `set_roles` by the Mac (the builder's
    /// `service_set_roles`): any change, widening included.
    pub fn set_service(
        &mut self,
        device: &str,
        scope: &atem_client::membership::ServiceScope,
        expires_at: u64,
    ) -> Value {
        let action =
            atem_client::membership::service_set_roles(device, scope, expires_at, now_wall())
                .unwrap();
        self.append(MAC, action)
    }

    /// A renewal by the Mac (`service_renewal`: the current scope, a later
    /// expiry).
    pub fn renew_service(&mut self, device: &str, expires_at: u64) -> Value {
        let action =
            atem_client::membership::service_renewal(&self.log, device, expires_at, now_wall())
                .unwrap();
        self.append(MAC, action)
    }

    /// A narrowing by the Mac (`service_narrowing`; `None`: the expiry
    /// unchanged).
    pub fn narrow_service(
        &mut self,
        device: &str,
        scope: &atem_client::membership::ServiceScope,
        expires_at: Option<u64>,
    ) -> Value {
        let action = atem_client::membership::service_narrowing(
            &self.log,
            device,
            scope,
            expires_at,
            now_wall(),
        )
        .unwrap();
        self.append(MAC, action)
    }

    fn native_member(&mut self, device: &str, roles: &[&str]) -> Member {
        self.native_member_keyed(device, roles, &secret(&format!("{device} auth")))
    }

    /// A native member whose P-256 `auth_key` is `s`'s.
    fn native_member_keyed(&mut self, device: &str, roles: &[&str], s: &[u8; 32]) -> Member {
        self.keys.insert_p256(auth(device), s).unwrap();
        Member {
            device_id: device.into(),
            auth_key: PublicKey::new(Alg::P256, &p256_pub(s)).unwrap(),
            kind: MemberKind::Native {
                enc_key: enc_key(&mut self.keys, device),
                roles: roles.iter().map(|r| Role::parse(r).unwrap()).collect(),
            },
        }
    }

    /// A `recovery_add` of a new native manager, signed by the genesis
    /// recovery key (pending 24 h on each host, §R9.5).
    pub fn recovery_add(&mut self, device: &str) -> Value {
        let s = secret(&format!("{device} auth"));
        self.recovery_add_keyed(device, &s)
    }

    /// [`TestLog::recovery_add`] of a device whose P-256 `auth_key` is
    /// `auth_secret`'s (a kit-restored Astation's ceremony identity, which
    /// then signs a new host's `add_host`: #234 item 2).
    pub fn recovery_add_keyed(&mut self, device: &str, auth_secret: &[u8; 32]) -> Value {
        let member = self.native_member_keyed(device, &["control", "manage", "view"], auth_secret);
        let key = KeyId::new("recovery");
        self.keys.insert_ed25519(key.clone(), &secret("recovery"));
        let body = self
            .log
            .draft("recovery", now_wall(), &Action::RecoveryAdd { member });
        let entry = sign_entry(&self.keys, &key, body).unwrap();
        self.entries.push(entry.clone());
        self.relist();
        entry.object().to_json()
    }

    /// An entry by the Mac (a current manager) at the head's own `seq`
    /// with another body: carried to a host that holds the head, it is a
    /// conflict that freezes (§R9.4). Not appended here.
    pub fn conflicting_add(&mut self, device: &str) -> Value {
        let member = self.native_member(device, &["view"]);
        let head = self.log.head();
        let prev = self.log.entry(head.seq - 1).unwrap().hash();
        let body = atem_client::membership::draft_on(
            &self.account,
            &self.genesis_hash(),
            head.seq,
            &prev,
            MAC,
            now_wall(),
            &Action::Add { member },
        );
        sign_entry(&self.keys, &auth(MAC), body)
            .unwrap()
            .object()
            .to_json()
    }

    pub fn remove(&mut self, device: &str) -> Value {
        self.append(
            MAC,
            Action::Remove {
                device_id: device.into(),
            },
        )
    }

    pub fn set_native_roles(&mut self, device: &str, roles: &[&str]) -> Value {
        self.set_native_roles_by(MAC, device, roles)
    }

    /// [`TestLog::set_native_roles`], signed by the manager `signer`.
    pub fn set_native_roles_by(&mut self, signer: &str, device: &str, roles: &[&str]) -> Value {
        self.append(
            signer,
            Action::SetRoles {
                device_id: device.into(),
                change: RolesChange::Native(
                    roles.iter().map(|r| Role::parse(r).unwrap()).collect(),
                ),
            },
        )
    }

    /// A custody copy (e2e-encryption.md "Unlock custody (#234)") the host
    /// `host_id` writes for the custodian `device` at this list's head: its
    /// generation `host_trust_gen` (its `add_host` signed by `host_seed`'s
    /// key), epoch `epoch`, the storage key `[epoch as u8; 32]` under the
    /// kid `epoch` as 8 hex characters, made now, sealed to `device`'s
    /// `enc_key` and signed with the host's key: what every judge at this
    /// head reads, with the shared core's builder.
    pub fn custody_copy(
        &self,
        host_id: &str,
        host_trust_gen: u64,
        host_seed: &[u8; 32],
        device: &str,
        epoch: u64,
    ) -> atem_client::custody::CustodyObject {
        use atem_client::custody::{Rotation, custodian, seal_copy};
        let mut keys = SoftwareKeys::new();
        let host_key = KeyId::new(format!("{host_id} custody host"));
        keys.insert_ed25519(host_key.clone(), host_seed);
        let rotation = Rotation {
            account_id: self.account.clone(),
            genesis_hash: self.genesis_hash(),
            host_id: host_id.into(),
            host_trust_gen,
            unlock_auth_pub: ed_pub(&secret(&format!("{host_id} unlock auth"))),
            epoch,
            storage_kid: format!("{epoch:08x}"),
            prev_storage_kid: None,
            created_at: now_wall(),
            signed_at_head: self.log.head(),
        };
        let custodian = custodian(&self.log, device).expect("a custodian at the head");
        seal_copy(&keys, &host_key, &rotation, &custodian, &[epoch as u8; 32]).expect("a copy")
    }

    /// The lock statement `counter` of host `host_id` (designs/credentials.md
    /// "Unlock"), signed now by the native member `signer`: whatever the
    /// counter before it was, and whether or not it is a manager.
    pub fn host_lock(
        &self,
        signer: &str,
        host_id: &str,
        counter: u64,
        (locked, auto): (bool, bool),
    ) -> atem_client::account_key::SignedStatement {
        use atem_client::KeyProvider;
        let lock = atem_client::credentials::HostLock {
            account: self.account.clone(),
            signer: signer.into(),
            host_id: host_id.into(),
            counter,
            locked,
            auto,
            time: now_wall(),
        };
        let signed = self
            .keys
            .sign(&auth(signer), &lock.signing_input())
            .unwrap();
        // Low S, as a manager's app sends it.
        let signature = p256::ecdsa::Signature::from_slice(&signed).unwrap();
        let signature = signature.normalize_s().unwrap_or(signature);
        atem_client::account_key::SignedStatement {
            signature: signature.to_bytes().to_vec(),
            statement: lock.encode(),
        }
    }

    /// Every entry, wire form.
    pub fn wire(&self) -> Vec<Value> {
        self.entries.iter().map(|e| e.object().to_json()).collect()
    }

    pub fn strict(&self) -> Vec<StrictValue> {
        self.wire()
            .iter()
            .map(|v| StrictValue::parse(v.to_string().as_bytes(), usize::MAX).unwrap())
            .collect()
    }

    /// A browser grant from `issuer` for `host_id`: a fresh P-256 browser
    /// key (inserted as `"browser <grant_id>"`).
    #[allow(clippy::too_many_arguments)]
    pub fn grant(
        &mut self,
        issuer: &str,
        grant_id: &str,
        host_id: &str,
        host_trust_gen: u64,
        session_id: Option<&str>,
        ops: &[&str],
        issued_at: u64,
        expires_at: u64,
    ) -> (SignedObject, KeyId) {
        let key = KeyId::new(format!("browser {grant_id}"));
        let s = secret(&format!("browser {grant_id}"));
        self.keys.insert_p256(key.clone(), &s).unwrap();
        let browser_key = PublicKey::new(Alg::P256, &p256_pub(&s)).unwrap();
        let ops: BTreeSet<Op> = ops.iter().map(|o| Op::parse(o).unwrap()).collect();
        let body = BrowserGrant::body(
            &self.log,
            grant_id,
            issuer,
            &browser_key,
            host_id,
            host_trust_gen,
            session_id,
            &ops,
            issued_at,
            expires_at,
        );
        let grant = BrowserGrant::issue(&self.log, &self.keys, &auth(issuer), body)
            .unwrap()
            .object;
        (grant, key)
    }
}

impl TestLog {
    /// The list grown by the Mac's entries `body` drafts, each on the head
    /// before it, until it gives `None`: chained by hand and the whole chain
    /// verified once at the end ([`TestLog::append`] verifies all of it at
    /// every entry: slow in debug for a long list).
    pub fn grow(&mut self, mut body: impl FnMut(&TestLog, Head) -> Option<Value>) {
        let mut head = self.log.head();
        while let Some(draft) = body(self, head) {
            let entry = sign_entry(&self.keys, &auth(MAC), draft).unwrap();
            head = Head {
                seq: entry.seq,
                hash: entry.hash(),
            };
            self.entries.push(entry);
        }
        self.relist();
    }

    /// The Mac's `add` of service `id` (its Ed25519 key from `secret(id)`)
    /// with `scope`, drafted on `head`; `None` when the builder refuses it
    /// or its body is over the 4,096-byte bound.
    pub fn service_body(
        &self,
        head: Head,
        id: &str,
        scope: &atem_client::membership::ServiceScope,
    ) -> Option<Value> {
        let now = now_wall();
        let key = PublicKey::new(Alg::Ed25519, &ed_pub(&secret(id))).unwrap();
        let action =
            atem_client::membership::service_add(id, key, scope, now + 3_600_000, now).ok()?;
        let body = atem_client::membership::draft_on(
            &self.account,
            &self.genesis_hash(),
            head.seq + 1,
            &head.hash,
            MAC,
            now,
            &action,
        );
        let size = atem_client::canonical::jcs(&body).unwrap().len();
        (size <= atem_client::signed::MAX_BODY_BYTES).then_some(body)
    }

    /// A service `svc-big-<n>` whose entry's body is as near the 4,096-byte
    /// bound as its scope gets: sixteen 128-character hosts, then project
    /// ids, then session ids, each added while the body stays within it
    /// (more than 4,000 bytes).
    pub fn near_max_service(&self, head: Head, n: usize) -> Value {
        use atem_client::membership::ServiceScope;
        let id = format!("svc-big-{n}");
        let hosts: Vec<String> = (0..16)
            .map(|j| format!("{:x<128}", format!("h{n}-{j}-")))
            .collect();
        let fits = |scope: &ServiceScope| self.service_body(head, &id, scope);
        let project = |k: usize| format!("0a0b0c0d-0000-4000-8000-{:012x}", n * 100 + k);
        let session = |k: usize| {
            let digits = format!("{:012}", n * 100 + k);
            let base32: String = digits
                .bytes()
                .map(|d| (b'a' + (d - b'0')) as char)
                .collect();
            format!("ses-{base32}")
        };
        let scope_of = |projects: usize, sessions: usize| {
            let scope = ServiceScope::new(hosts.clone()).ops(["view"]);
            let scope = scope.projects(Some((0..projects).map(project)));
            if sessions == 0 {
                scope
            } else {
                scope.sessions(Some((0..sessions).map(session)))
            }
        };
        let mut projects = 0;
        while projects < 64 && fits(&scope_of(projects + 1, 0)).is_some() {
            projects += 1;
        }
        let mut sessions = 0;
        while sessions < 64 && fits(&scope_of(projects, sessions + 1)).is_some() {
            sessions += 1;
        }
        let body = fits(&scope_of(projects, sessions)).unwrap();
        assert!(
            atem_client::canonical::jcs(&body).unwrap().len() > 4000,
            "a near-max entry"
        );
        body
    }
}

/// The host a `verifyReveal`'s `data` names: its `host_channel_pub` and its
/// `machine` (designs/credentials.md, "The machine proof"), which Astation
/// copies unchanged into the `add_host` it signs. `host_id` and
/// `host_trust_gen` are the `verifyCommit`'s.
pub fn revealed_host(
    reveal: &Value,
    host_id: &str,
    host_trust_gen: u64,
) -> Result<HostRecord, String> {
    use atem_client::encoding::b64u_decode;
    let host_pub = reveal["host_channel_pub"]
        .as_str()
        .and_then(|p| b64u_decode(p).ok())
        .ok_or("host_channel_pub")?;
    let machine = &reveal["machine"];
    let key = || PublicKey::from_json(&machine["key"]).map_err(|e| format!("machine: {e}"));
    let machine = match machine["kind"].as_str() {
        Some("secure_enclave") => Machine::SecureEnclave { key: key()? },
        Some("tpm2") => Machine::Tpm2 { key: key()? },
        Some("fingerprint") => Machine::Fingerprint {
            value: Hash32::from_hex(machine["value"].as_str().unwrap_or_default())
                .map_err(|e| format!("machine: {e}"))?,
        },
        _ => return Err("no machine".into()),
    };
    if reveal["machine"] != machine.to_json() {
        return Err("another form of machine".into());
    }
    Ok(HostRecord {
        host_id: host_id.into(),
        host_trust_gen,
        host_key: PublicKey::new(Alg::Ed25519, &host_pub).map_err(|e| e.to_string())?,
        machine: Some(machine),
    })
}

/// Astation's checks of a `verifyReveal`'s `host_enc_key` (host-work-v1
/// §11.5), on the reveal's `data`: exactly `{host_id, host_trust_gen,
/// enc_key{alg:"x25519", pub}, enc_sig}`, `host_id` and `host_trust_gen` the
/// `verifyCommit`'s, and `enc_sig` verifying with the reveal's
/// `host_channel_pub` for the account and genesis `verifyKeys` named
/// (`verify_host_enc_sig`). The key's public half and `enc_sig`, or why
/// Astation would refuse the reveal (`verifyAbort`).
pub fn reveal_host_enc_key(
    reveal: &Value,
    account_id: &str,
    genesis_hash: &Hash32,
    host_id: &str,
    host_trust_gen: u64,
) -> Result<([u8; 32], [u8; 64]), String> {
    use atem_client::encoding::b64u_decode;
    let object = reveal
        .get("host_enc_key")
        .and_then(Value::as_object)
        .ok_or("no host_enc_key")?;
    let mut fields: Vec<&str> = object.keys().map(String::as_str).collect();
    fields.sort_unstable();
    if fields != ["enc_key", "enc_sig", "host_id", "host_trust_gen"] {
        return Err(format!("fields {fields:?}"));
    }
    if object["host_id"] != host_id {
        return Err("another host_id than the verifyCommit's".into());
    }
    if object["host_trust_gen"] != host_trust_gen {
        return Err("another host_trust_gen than the verifyCommit's".into());
    }
    let enc_key = object["enc_key"].as_object().ok_or("enc_key")?;
    if enc_key.len() != 2 || enc_key.get("alg").and_then(Value::as_str) != Some("x25519") {
        return Err("enc_key isn't {alg:\"x25519\", pub}".into());
    }
    let enc_pub: [u8; 32] = enc_key
        .get("pub")
        .and_then(Value::as_str)
        .and_then(|p| b64u_decode(p).ok())
        .and_then(|p| p.try_into().ok())
        .ok_or("enc_key.pub isn't 32 bytes of base64url")?;
    let enc_sig: [u8; 64] = object["enc_sig"]
        .as_str()
        .and_then(|s| b64u_decode(s).ok())
        .and_then(|s| s.try_into().ok())
        .ok_or("enc_sig isn't 64 bytes of base64url")?;
    let host_pub: [u8; 32] = reveal
        .get("host_channel_pub")
        .and_then(Value::as_str)
        .and_then(|p| b64u_decode(p).ok())
        .and_then(|p| p.try_into().ok())
        .ok_or("host_channel_pub")?;
    atem_client::membership::verify_host_enc_sig(
        &PublicKey::new(Alg::Ed25519, &host_pub).unwrap(),
        account_id,
        genesis_hash,
        host_id,
        host_trust_gen,
        &enc_pub,
        &enc_sig,
    )
    .map_err(|e| format!("enc_sig doesn't verify ({e})"))?;
    Ok((enc_pub, enc_sig))
}

/// `b64u` of a host channel key's public half.
pub fn host_pub_b64u(seed: &[u8; 32]) -> String {
    b64u(&ed_pub(seed))
}

/// The device-list entries about projects and a host's encryption key,
/// for a list where `host_id` is a current host at `host_trust_gen` whose
/// `host_key` is the Ed25519 key of `host_seed`, each valid after the one
/// before it: an `add_host` of `other_host`, a `project_set` (twice: made,
/// then changed) and a `project_remove` (designs/projects.md §2), and the
/// host's `host_enc_key` (the `enc_sig` signed with `host_seed`).
pub fn project_actions(
    account: &str,
    genesis: &Hash32,
    host_id: &str,
    host_trust_gen: u64,
    host_seed: &[u8; 32],
    other_host: &str,
    signed_at: u64,
) -> Vec<Action> {
    use atem_client::KeyProvider;
    use atem_client::membership::{
        Project, host_enc_key, project_remove, project_set, sign_host_enc_key,
    };
    let mut keys = SoftwareKeys::new();
    let host_key = KeyId::new("host key");
    keys.insert_ed25519(host_key.clone(), host_seed);
    let enc = KeyId::new("host enc key");
    keys.insert_x25519(enc.clone(), &secret("host enc key"));
    let enc_key = keys.public_key(&enc).unwrap();
    let enc_sig = sign_host_enc_key(
        &keys,
        &host_key,
        account,
        genesis,
        host_id,
        host_trust_gen,
        enc_key.as_32().unwrap(),
    )
    .unwrap();
    let demo = |messaging: bool| Project {
        id: project_id("demo"),
        name: "Demo".into(),
        address: "demo".into(),
        hosts: vec![host_id.into(), other_host.into()],
        messaging,
        repos_hash: None,
    };
    vec![
        Action::AddHost {
            host: HostRecord {
                host_id: other_host.into(),
                host_trust_gen: 1,
                host_key: PublicKey::new(Alg::Ed25519, &ed_pub(&secret("other host seed")))
                    .unwrap(),
                machine: None,
            },
        },
        project_set(demo(false), signed_at).unwrap(),
        project_set(demo(true), signed_at).unwrap(),
        project_remove(&project_id("demo"), signed_at).unwrap(),
        host_enc_key(
            host_id,
            host_trust_gen,
            &enc_key,
            &enc_sig,
            false,
            signed_at,
        )
        .unwrap(),
    ]
}
