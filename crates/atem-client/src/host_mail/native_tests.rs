//! The native envelope, one rule at a time (designs/offline-tasks.md §1;
//! host-work-v1 §11.5, "Native envelopes").
use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::reason::*;
use super::*;
use crate::encoding::{Hash32, b64u, enc, u64_field};
use crate::error::Error;
use crate::host_mail::mailbox::PutRefusal;
use crate::host_mail::receive::MAX_CREATED_AHEAD_MS;
use crate::host_mail::test_support::{CREATED_AT, ID, ID2};
use crate::host_mail::{
    EnvelopePlain, MailKind, Recipient, VerifiedNative, evidence_hash, open_envelope,
    seal_envelope, seal_info,
};
use crate::hpke;
use crate::keys::{Alg, PublicKey, enc_kid, enc_kid_bytes};
use crate::membership::{
    Action, Head, HostNow, HostRecord, Member, MemberKind, Membership, RECOVERY_SIGNER, Role,
    RolesChange, Scope, draft_on, host_enc_key, sign_entry, sign_host_enc_key,
};
use crate::provider::{KeyId, KeyProvider};
use crate::session::host_work::{ContextKind, ContextSnapshot, HostTarget, WorkTask, digest};
use crate::session::wire::Target;
use crate::signed::{SealedPart, SignedObject};
use crate::software::SoftwareKeys;

const ACCOUNT: &str = "acct-native";
const NOW: u64 = CREATED_AT;
/// Another UUID v4.
const ID3: &str = "8b3e4c6a-5d9f-4a0c-9e23-4f7b9c1d5e6a";
const SESSION: &str = "ses-ab23cd45ef67";
const PROCESS: &str = "1c2d3e4f-5a6b-4c7d-8e9f-0a1b2c3d4e5f";

fn now(wall_ms: u64) -> HostNow {
    HostNow {
        wall_ms,
        mono_ms: wall_ms,
        boot_id: "b".into(),
    }
}

fn auth(device: &str) -> KeyId {
    KeyId::new(format!("{device}/auth"))
}

fn host_key_id(host_id: &str, host_trust_gen: u64) -> KeyId {
    KeyId::new(format!("host:{host_id}:{host_trust_gen}"))
}

fn kit() -> KeyId {
    KeyId::new("kit")
}

fn roles(list: &[Role]) -> std::collections::BTreeSet<Role> {
    list.iter().copied().collect()
}

/// A device list on one verifier: `dev-mac` (P-256, a manager, signs every
/// entry), `dev-phone` (P-256, `control` and `view`), `dev-desk`
/// (Ed25519, `control` and `view`), `svc-bot` (a service), and hosts
/// `host-a` and `host-b` with their encryption keys. Every device key is
/// in `devices`, every host key in `hosts`, every `enc_key` in `encs`.
struct World {
    m: Membership,
    devices: SoftwareKeys,
    hosts: SoftwareKeys,
    encs: SoftwareKeys,
    /// `enc_kid` -> the key behind `encs`.
    enc_ids: BTreeMap<[u8; 8], KeyId>,
    at: u64,
}

impl World {
    fn new() -> World {
        let mut devices = SoftwareKeys::new();
        let auth_key = devices.generate(auth("dev-mac"), Alg::P256).unwrap();
        let enc_key = devices
            .generate(KeyId::new("dev-mac/enc"), Alg::X25519)
            .unwrap();
        let recovery_key = devices.generate(kit(), Alg::Ed25519).unwrap();
        let body = draft_on(
            ACCOUNT,
            &Hash32([0; 32]),
            1,
            &Hash32([0; 32]),
            "dev-mac",
            NOW,
            &Action::Genesis {
                member: Member {
                    device_id: "dev-mac".into(),
                    auth_key,
                    kind: MemberKind::Native {
                        enc_key,
                        roles: roles(&[Role::Control, Role::Manage, Role::View]),
                    },
                },
                recovery_key,
            },
        );
        let genesis = sign_entry(&devices, &auth("dev-mac"), body).unwrap();
        let m = Membership::from_genesis(ACCOUNT, &genesis.hash(), genesis).unwrap();
        let mut w = World {
            m,
            devices,
            hosts: SoftwareKeys::new(),
            encs: SoftwareKeys::new(),
            enc_ids: BTreeMap::new(),
            at: NOW,
        };
        w.add_native("dev-phone", Alg::P256, &[Role::Control, Role::View]);
        w.add_native("dev-desk", Alg::Ed25519, &[Role::Control, Role::View]);
        w.add_service("svc-bot");
        for host in ["host-a", "host-b"] {
            w.add_host(host, 1);
            w.set_enc_key(host, 1, false);
        }
        w
    }

    fn apply_by(&mut self, signer: &str, key: &KeyId, action: Action) -> Hash32 {
        self.at += 1;
        let entry = sign_entry(&self.devices, key, self.m.draft(signer, self.at, &action)).unwrap();
        let hash = entry.hash();
        let eval = self
            .m
            .evaluate_objects(&[entry.object().clone()], &now(self.at));
        assert_eq!(eval.stop, None, "{action:?}");
        self.m = eval.next;
        hash
    }

    fn apply(&mut self, action: Action) -> Hash32 {
        self.apply_by("dev-mac", &auth("dev-mac"), action)
    }

    fn native(&mut self, device: &str, alg: Alg, held: &[Role]) -> Member {
        let auth_key = self.devices.generate(auth(device), alg).unwrap();
        let enc_key = self
            .devices
            .generate(KeyId::new(format!("{device}/enc")), Alg::X25519)
            .unwrap();
        Member {
            device_id: device.into(),
            auth_key,
            kind: MemberKind::Native {
                enc_key,
                roles: roles(held),
            },
        }
    }

    fn add_native(&mut self, device: &str, alg: Alg, held: &[Role]) {
        let member = self.native(device, alg, held);
        self.apply(Action::Add { member });
    }

    fn add_service(&mut self, device: &str) {
        let auth_key = self.devices.generate(auth(device), Alg::Ed25519).unwrap();
        self.apply(Action::Add {
            member: Member {
                device_id: device.into(),
                auth_key,
                kind: MemberKind::Service {
                    scope: Scope {
                        hosts: vec!["host-b".into()],
                        projects: None,
                        sessions: None,
                        ops: vec!["prompt".into(), "view".into()],
                    },
                    expires_at: NOW + 86_400_000,
                },
            },
        });
    }

    fn set_roles(&mut self, device: &str, held: &[Role]) {
        self.apply(Action::SetRoles {
            device_id: device.into(),
            change: RolesChange::Native(roles(held)),
        });
    }

    fn remove(&mut self, device: &str) {
        self.apply(Action::Remove {
            device_id: device.into(),
        });
    }

    /// `dev-new`'s `recovery_add`, signed by the kit: pending here.
    fn recovery_add(&mut self) -> Hash32 {
        let member = self.native(
            "dev-new",
            Alg::P256,
            &[Role::Control, Role::Manage, Role::View],
        );
        self.apply_by(RECOVERY_SIGNER, &kit(), Action::RecoveryAdd { member })
    }

    fn add_host(&mut self, host_id: &str, host_trust_gen: u64) {
        let host_key = self
            .hosts
            .generate(host_key_id(host_id, host_trust_gen), Alg::Ed25519)
            .unwrap();
        self.apply(Action::AddHost {
            host: HostRecord {
                host_id: host_id.into(),
                host_trust_gen,
                host_key,
                machine: None,
            },
        });
    }

    fn set_enc_key(&mut self, host_id: &str, host_trust_gen: u64, retire_previous: bool) {
        let id = KeyId::new(format!("enc:{host_id}:{}", self.enc_ids.len() + 1));
        let key = self.encs.generate(id.clone(), Alg::X25519).unwrap();
        self.enc_ids.insert(enc_kid_bytes(&key).unwrap(), id);
        let sig = sign_host_enc_key(
            &self.hosts,
            &host_key_id(host_id, host_trust_gen),
            ACCOUNT,
            &self.m.genesis_hash(),
            host_id,
            host_trust_gen,
            key.as_32().unwrap(),
        )
        .unwrap();
        self.apply(
            host_enc_key(host_id, host_trust_gen, &key, &sig, retire_previous, NOW).unwrap(),
        );
    }

    fn enc_pub(&self, host_id: &str) -> PublicKey {
        let kid = self.m.host_enc_key(host_id).unwrap().current.kid;
        self.encs.public_key(&self.enc_ids[&kid]).unwrap()
    }

    /// `host_id` as the receiver: its current key (and its previous one
    /// while `previous` says it still opens), every key made.
    fn me(&self, host_id: &str, previous: bool) -> Recipient {
        let keys = self.m.host_enc_key(host_id).unwrap();
        let mut kids = vec![keys.current.kid];
        if let Some(old) = &keys.previous
            && previous
            && !old.retired
        {
            kids.push(old.key.kid);
        }
        Recipient {
            host_id: host_id.into(),
            host_trust_gen: self.m.host(host_id).unwrap().host_trust_gen,
            keys: kids
                .into_iter()
                .map(|kid| (self.enc_ids[&kid].clone(), kid))
                .collect(),
            generated: self.enc_ids.keys().copied().collect(),
        }
    }

    /// A body from `device` to `host-b`, signed at the head now.
    fn fields(&self, device: &str) -> NativeFields {
        NativeFields {
            account_id: ACCOUNT.into(),
            genesis_hash: self.m.genesis_hash(),
            device_id: device.into(),
            recipient: HostRef {
                host_id: "host-b".into(),
                host_trust_gen: self.m.host("host-b").unwrap().host_trust_gen,
            },
            enc_kid: enc_kid(&self.enc_pub("host-b")).unwrap(),
            id: ID.into(),
            created_at: NOW - 1_000,
            expires_at: NOW + 3_600_000,
            signed_at_head: self.m.head(),
        }
    }

    fn seal(&self, f: &NativeFields, plain: &NativePlain) -> SignedObject {
        seal_native_envelope(
            &self.devices,
            &auth(&f.device_id),
            f,
            plain,
            &self.enc_pub(&f.recipient.host_id),
        )
        .unwrap()
    }

    /// Bytes no builder seals, under the native seal and the sender's
    /// signature.
    fn seal_raw(&self, f: &NativeFields, plaintext: &[u8]) -> SignedObject {
        let to = self.enc_pub(&f.recipient.host_id);
        let sealed = hpke::seal(to.as_32().unwrap(), &native_seal_info(f), b"", plaintext).unwrap();
        let body = NativeBody {
            fields: f.clone(),
            sealed_hash: sealed.hash(),
        };
        SignedObject::sign(&self.devices, &auth(&f.device_id), body.to_value())
            .unwrap()
            .with_sealed(SealedPart {
                enc: sealed.enc.to_vec(),
                ct: sealed.ct,
            })
    }

    /// `object`'s body with `edit` applied, signed by `by`, its sealed part
    /// kept.
    fn resigned(
        &self,
        object: &SignedObject,
        by: &str,
        edit: impl FnOnce(&mut NativeFields),
    ) -> SignedObject {
        let mut body = NativeBody::from_object(object).unwrap();
        edit(&mut body.fields);
        SignedObject::sign(&self.devices, &auth(by), body.to_value())
            .unwrap()
            .with_sealed(object.sealed().unwrap().clone())
    }

    fn open(&self, object: &SignedObject, me: &Recipient) -> NativeVerdict {
        self.open_at(object, me, NOW)
    }

    fn open_at(&self, object: &SignedObject, me: &Recipient, now_ms: u64) -> NativeVerdict {
        open_native_envelope(object, &self.m, me, &self.encs, now_ms)
    }
}

/// A task for `host-b`'s session, as `work_enqueue` carries it.
fn task(f: &NativeFields) -> NativePlain {
    let host = HostTarget {
        account_id: f.account_id.clone(),
        atem_device_id: f.recipient.host_id.clone(),
        host_trust_gen: f.recipient.host_trust_gen,
    };
    NativePlain::Task {
        task: WorkTask {
            task_id: ID2.into(),
            workflow_id: ID3.into(),
            target: Target {
                account_id: host.account_id.clone(),
                atem_device_id: host.atem_device_id.clone(),
                host_trust_gen: host.host_trust_gen,
                session_id: SESSION.into(),
                process_gen: PROCESS.into(),
            },
            expires_at: f.expires_at,
            prompt: "Fix the failing test".into(),
            context: vec![memory("ctx-1", "The test is in tests/orders.rs")],
            attachments: vec![],
        },
        host,
        route_id: "direct".into(),
        route_revision: 1,
    }
}

fn memory(id: &str, text: &str) -> ContextSnapshot {
    ContextSnapshot {
        kind: ContextKind::Memory,
        id: id.into(),
        version: 1,
        digest: digest(text.as_bytes()),
        text: text.into(),
    }
}

fn stops() -> Vec<NativePlain> {
    vec![
        NativePlain::Cancel {
            task_id: ID2.into(),
        },
        NativePlain::Interrupt {
            task_id: ID2.into(),
            rollback: None,
        },
        NativePlain::Interrupt {
            task_id: ID2.into(),
            rollback: Some(NativeRollback {
                task_id: ID3.into(),
            }),
        },
        NativePlain::Complete {
            task_id: ID2.into(),
            result: memory("ctx-result", "Done"),
        },
    ]
}

/// `object` as the wire has it, with `edit` applied to the JSON.
fn edited(object: &SignedObject, edit: impl FnOnce(&mut Value)) -> SignedObject {
    let mut value = object.to_json();
    edit(&mut value);
    SignedObject::from_value(&value).unwrap()
}

fn refused(reason: &'static str, object: &SignedObject) -> NativeVerdict {
    NativeVerdict::Refused {
        reason,
        evidence: evidence_hash(object),
    }
}

fn authenticated(reason: &'static str, device_id: &str) -> NativeVerdict {
    NativeVerdict::RefusedAuthenticated {
        object_id: ID.into(),
        reason,
        device_id: device_id.into(),
        closed: None,
    }
}

fn open(device_id: &str, plain: NativePlain) -> NativeVerdict {
    NativeVerdict::Open {
        plain,
        sender: format!("member:{device_id}"),
    }
}

fn pending(device_id: &str) -> NativeVerdict {
    NativeVerdict::Pending {
        device_id: device_id.into(),
    }
}

// ------------------------------------------------------------- the body

#[test]
fn the_body_is_written_and_read_exactly() {
    let w = World::new();
    let f = w.fields("dev-phone");
    let object = w.seal(&f, &task(&f));
    assert_eq!(object.label(), crate::domain::SignLabel::NativeEnvelope);
    let body = NativeBody::from_object(&object).unwrap();
    assert_eq!(body.fields, f);
    assert!(body.names(object.sealed().unwrap()));
    assert_eq!(f.principal(), "member:dev-phone");
    // The wire: its exact fields, the sender a device.
    let v = object.to_json();
    let keys: Vec<&str> = v["body"]
        .as_object()
        .unwrap()
        .keys()
        .map(|k| k.as_str())
        .collect();
    assert_eq!(
        keys,
        [
            "account_id",
            "created_at",
            "expires_at",
            "genesis_hash",
            "id",
            "recipient",
            "sealed_hash",
            "sender",
            "signed_at_head",
            "type",
            "v"
        ]
    );
    assert_eq!(v["body"]["type"], "atem-native-envelope");
    assert_eq!(v["body"]["sender"], json!({"device_id": "dev-phone"}));
    assert_eq!(
        v["body"]["recipient"],
        json!({"host_id": "host-b", "host_trust_gen": 1, "enc_kid": f.enc_kid})
    );
    // Over the wire and back.
    let parsed = parse_native_object(v.to_string().as_bytes()).unwrap();
    assert_eq!(parsed, object);
}

#[test]
fn a_body_is_read_strictly() {
    let w = World::new();
    let f = w.fields("dev-phone");
    let object = w.seal(&f, &task(&f));
    type Edit = Box<dyn Fn(&mut Value)>;
    let bad: Vec<(&str, Edit)> = vec![
        ("extra field", Box::new(|v| v["body"]["note"] = json!("x"))),
        (
            "a host sender",
            Box::new(|v| v["body"]["sender"] = json!({"host_id": "host-a", "host_trust_gen": 1})),
        ),
        (
            "sender extra field",
            Box::new(|v| v["body"]["sender"]["host_trust_gen"] = json!(1)),
        ),
        (
            "no device id",
            Box::new(|v| v["body"]["sender"] = json!({})),
        ),
        (
            "device id with a space",
            Box::new(|v| v["body"]["sender"]["device_id"] = json!("dev phone")),
        ),
        (
            "device id too long",
            Box::new(|v| v["body"]["sender"]["device_id"] = json!("d".repeat(129))),
        ),
        (
            "no kid",
            Box::new(|v| {
                v["body"]["recipient"]
                    .as_object_mut()
                    .unwrap()
                    .remove("enc_kid");
            }),
        ),
        (
            "id not a v4",
            Box::new(|v| v["body"]["id"] = json!("9b1deb4d-3b7d-5bad-9bdd-2b0d7b3dcb6d")),
        ),
        (
            "head seq 0",
            Box::new(|v| v["body"]["signed_at_head"]["seq"] = json!(0)),
        ),
        (
            "empty account",
            Box::new(|v| v["body"]["account_id"] = json!("")),
        ),
        (
            "generation 0",
            Box::new(|v| v["body"]["recipient"]["host_trust_gen"] = json!(0)),
        ),
        (
            "a short enc",
            Box::new(|v| v["enc"] = json!(b64u(&[2u8; 31]))),
        ),
        (
            "a short ct",
            Box::new(|v| v["ct"] = json!(b64u(&[3u8; 15]))),
        ),
        (
            "no sealed part",
            Box::new(|v| {
                v.as_object_mut().unwrap().remove("enc");
                v.as_object_mut().unwrap().remove("ct");
            }),
        ),
    ];
    for (name, edit) in bad {
        let copy = edited(&object, |v| edit(v));
        assert!(NativeBody::from_object(&copy).is_err(), "{name}");
        assert!(
            parse_native_object(copy.to_json().to_string().as_bytes()).is_err(),
            "{name}"
        );
    }
    // A host's objects are no native's.
    let host = edited(&object, |v| v["body"]["type"] = json!("atem-envelope"));
    assert!(NativeBody::from_object(&host).is_err());
}

#[test]
fn a_native_object_on_the_wire_is_bounded() {
    let w = World::new();
    let f = w.fields("dev-phone");
    let object = w.seal(&f, &task(&f));
    let mut text = object.to_json().to_string().into_bytes();
    // Whitespace keeps it the same object, over the bound it isn't read.
    let pad = MAX_MAIL_OBJECT_BYTES - text.len();
    let mut at_bound = text.clone();
    at_bound.splice(1..1, std::iter::repeat_n(b' ', pad));
    assert_eq!(at_bound.len(), MAX_MAIL_OBJECT_BYTES);
    assert_eq!(parse_native_object(&at_bound).unwrap(), object);
    text.splice(1..1, std::iter::repeat_n(b' ', pad + 1));
    assert!(parse_native_object(&text).is_err());
}

#[test]
fn the_seal_binds_ten_fields_under_its_own_label() {
    let w = World::new();
    let f = w.fields("dev-phone");
    assert_eq!(
        native_seal_info(&f),
        enc(&[
            b"atem-native-envelope-seal-v1",
            ACCOUNT.as_bytes(),
            f.genesis_hash.as_bytes(),
            b"dev-phone",
            b"host-b",
            &u64_field(1),
            f.enc_kid.as_bytes(),
            ID.as_bytes(),
            &u64_field(f.created_at),
            &u64_field(f.expires_at),
        ])
    );
    // Neither kind's sealed part opens as the other's: their labels differ.
    let host_fields = crate::host_mail::MailFields {
        account_id: f.account_id.clone(),
        genesis_hash: f.genesis_hash,
        sender: HostRef {
            host_id: "dev-phone".into(),
            host_trust_gen: 1,
        },
        recipient: f.recipient.clone(),
        enc_kid: f.enc_kid.clone(),
        id: f.id.clone(),
        created_at: f.created_at,
        expires_at: f.expires_at,
        signed_at_head: f.signed_at_head,
    };
    assert_ne!(
        native_seal_info(&f),
        seal_info(MailKind::Envelope, &host_fields)
    );
}

// --------------------------------------------------------- the plaintexts

#[test]
fn plaintexts_are_jcs_and_read_back_exactly() {
    let w = World::new();
    let f = w.fields("dev-phone");
    let mut plains = stops();
    plains.push(task(&f));
    for plain in plains {
        let bytes = plain.to_bytes().unwrap();
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            &bytes[..],
            crate::canonical::jcs(&value).unwrap().as_bytes()
        );
        assert_eq!(NativePlain::parse(&bytes).unwrap(), plain);
        assert_eq!(plain.task_id(), ID2);
    }
    assert_eq!(
        &NativePlain::Interrupt {
            task_id: ID2.into(),
            rollback: None
        }
        .to_bytes()
        .unwrap()[..],
        format!(r#"{{"kind":"interrupt","task_id":"{ID2}"}}"#).as_bytes()
    );
    assert_eq!(
        &NativePlain::Interrupt {
            task_id: ID2.into(),
            rollback: Some(NativeRollback {
                task_id: ID3.into()
            })
        }
        .to_bytes()
        .unwrap()[..],
        format!(r#"{{"kind":"interrupt","rollback":{{"task_id":"{ID3}"}},"task_id":"{ID2}"}}"#)
            .as_bytes()
    );
}

#[test]
fn plaintexts_are_read_strictly() {
    let w = World::new();
    let f = w.fields("dev-phone");
    let task_text = String::from_utf8(task(&f).to_bytes().unwrap().to_vec()).unwrap();
    let v5 = "9b1deb4d-3b7d-5bad-9bdd-2b0d7b3dcb6d";
    let bad = [
        // No longer a kind (owner decision 2026-12-15).
        format!(r#"{{"kind":"delete","task_id":"{ID2}"}}"#),
        format!(r#"{{"kind":"request","task_id":"{ID2}"}}"#),
        format!(r#"{{"kind":"cancel","note":"x","task_id":"{ID2}"}}"#),
        format!(r#"{{"kind":"cancel","task_id":"{v5}"}}"#),
        r#"{"kind":"cancel"}"#.to_owned(),
        format!(r#"{{"kind":"interrupt","rollback":{{}},"task_id":"{ID2}"}}"#),
        format!(r#"{{"kind":"interrupt","rollback":{{"task_id":"{v5}"}},"task_id":"{ID2}"}}"#),
        format!(r#"{{"kind":"interrupt","rollback":{{"task_id":"{ID2}"}},"task_id":"{ID2}"}}"#),
        format!(
            r#"{{"kind":"interrupt","rollback":{{"note":"x","task_id":"{ID3}"}},"task_id":"{ID2}"}}"#
        ),
        format!(r#"{{"kind":"interrupt","rollback":"{ID3}","task_id":"{ID2}"}}"#),
        format!(r#"{{"kind":"interrupt","rollback":true,"task_id":"{ID2}"}}"#),
        // Not canonical.
        format!(r#"{{"task_id":"{ID2}","kind":"cancel"}}"#),
        format!(r#"{{"kind": "cancel","task_id":"{ID2}"}}"#),
        // A complete takes a memory or vault snapshot, as work_complete.
        format!(
            r#"{{"kind":"complete","result":{{"digest":"{}","id":"result:x","kind":"result","text":"x","version":1}},"task_id":"{ID2}"}}"#,
            digest(b"x")
        ),
        format!(
            r#"{{"kind":"complete","result":{{"digest":"{}","id":"m","kind":"memory","text":"y","version":1}},"task_id":"{ID2}"}}"#,
            digest(b"x")
        ),
        // A task: an unknown field at each level, an empty attachments
        // list (the canonical form omits it), another route grammar.
        task_text.replacen(r#""kind":"task""#, r#""kind":"task","note":"x""#, 1),
        task_text.replacen(r#""host":{"#, r#""host":{"extra":1,"#, 1),
        task_text.replacen(r#""task":{"#, r#""task":{"attachments":[],"#, 1),
        task_text.replacen(r#""target":{"#, r#""target":{"extra":1,"#, 1),
        task_text.replacen(r#""route_id":"direct""#, r#""route_id":"no route""#, 1),
        task_text.replacen(r#""route_revision":1"#, r#""route_revision":0"#, 1),
        task_text.replacen(r#""route_revision":1"#, r#""route_revision":1.5"#, 1),
        task_text.replacen(r#""kind":"task","#, "", 1),
        "[]".to_owned(),
        "\"cancel\"".to_owned(),
    ];
    for text in bad {
        assert!(NativePlain::parse(text.as_bytes()).is_err(), "{text}");
    }
    assert_eq!(
        NativePlain::parse(
            format!(r#"{{"kind":"cancel","note":null,"task_id":"{ID2}"}}"#).as_bytes()
        ),
        Err(Error::NullValue)
    );
    // A task's attachments and its validity are the receiver's step 6
    // (`attachments_not_allowed`, `invalid_task`): the shape reads.
    let mut blank = task(&f);
    if let NativePlain::Task { task, .. } = &mut blank {
        task.prompt = "  ".into();
    }
    assert_eq!(
        NativePlain::parse(&blank.to_bytes().unwrap()).unwrap(),
        blank
    );
}

#[test]
fn a_plaintext_is_at_most_240_kib() {
    // A complete's snapshot of quotes: each one is two bytes in JSON.
    let complete = |quotes: usize| {
        let text = format!("{}{}", "\"".repeat(quotes), "a".repeat(128 * 1024 - quotes));
        NativePlain::Complete {
            task_id: ID2.into(),
            result: memory("ctx-result", &text),
        }
    };
    let base = complete(0).to_bytes().unwrap().len();
    let at = complete(MAX_PLAINTEXT_BYTES - base);
    let bytes = at.to_bytes().unwrap();
    assert_eq!(bytes.len(), MAX_PLAINTEXT_BYTES);
    assert_eq!(NativePlain::parse(&bytes).unwrap(), at);
    let over = complete(MAX_PLAINTEXT_BYTES - base + 1);
    assert_eq!(over.to_bytes(), Err(Error::TooLarge));
    let text = crate::canonical::jcs(&json!({
        "kind": "complete",
        "result": serde_json::to_value(match &over {
            NativePlain::Complete { result, .. } => result,
            _ => unreachable!(),
        })
        .unwrap(),
        "task_id": ID2,
    }))
    .unwrap();
    assert_eq!(text.len(), MAX_PLAINTEXT_BYTES + 1);
    assert_eq!(NativePlain::parse(text.as_bytes()), Err(Error::TooLarge));
}

// ------------------------------------------------------------ the task's pad

/// The object as a put carries it: its compact JSON.
fn wire_len(object: &SignedObject) -> u64 {
    object.to_json().to_string().len() as u64
}

/// The object's size as the Station measures a put's (`object_bytes()`),
/// checked the same for a put built here (`MailboxPut::new`) and for one read
/// from the phone's HTTPS body, which `relay_mailbox_put` writes as JCS.
fn put_object_len(object: &SignedObject) -> u64 {
    use crate::host_mail::mailbox::MailboxPut;
    let built = MailboxPut::new(ID3, object.clone());
    let body = crate::canonical::jcs(&built.to_json().unwrap()).unwrap();
    let read = MailboxPut::decode(body.as_bytes()).unwrap();
    assert_eq!(read.object_bytes().len(), built.object_bytes().len());
    built.object_bytes().len() as u64
}

/// The bytes sealed in `object`, opened with host B's key.
fn sealed_plaintext(w: &World, object: &SignedObject) -> Vec<u8> {
    let body = NativeBody::from_object(object).unwrap();
    let part = object.sealed().unwrap();
    let kid = crate::encoding::hex_decode_array::<8>(&body.fields.enc_kid).unwrap();
    w.encs
        .hpke_open(
            &w.enc_ids[&kid],
            &part.enc,
            &part.ct,
            &native_seal_info(&body.fields),
            b"",
        )
        .unwrap()
        .to_vec()
}

/// A task with a prompt of `len` bytes.
fn task_of(f: &NativeFields, len: usize) -> NativePlain {
    let mut plain = task(f);
    if let NativePlain::Task { task, .. } = &mut plain {
        task.prompt = "p".repeat(len);
        task.context.clear();
    }
    plain
}

/// The review of row 2's ruling (Atem's proposal, for Astation's
/// agreement): the builder pads every task so its object, as a put carries
/// it, is over 4 KiB, with the fewest spaces that do it; a stop is never
/// padded. So the reserve natives' quotas keep for objects of at most
/// 4 KiB stays free for a cancel or an interrupt, and a complete whose
/// result is small: the Station tells them apart by size only.
#[test]
fn the_builder_pads_a_task_over_4_kib_and_never_a_stop() {
    let w = World::new();
    let f = w.fields("dev-phone");
    let reserved = RESERVED_OBJECT_BYTES;
    for (alg_device, len) in [
        ("dev-phone", 1),
        ("dev-phone", 100),
        ("dev-desk", 1000),
        ("dev-phone", 1800),
    ] {
        let g = NativeFields {
            device_id: alg_device.into(),
            ..f.clone()
        };
        let plain = task_of(&g, len);
        let object = w.seal(&g, &plain);
        let size = wire_len(&object);
        assert!(size > reserved, "{len}: {size}");
        let sealed = sealed_plaintext(&w, &object);
        let value: Value = serde_json::from_slice(&sealed).unwrap();
        let pad = value["pad"].as_str().unwrap();
        assert!(!pad.is_empty() && pad.bytes().all(|b| b == b' '), "{len}");
        // The fewest spaces: one fewer (none: no pad) is at most 4 KiB,
        // whatever the signature's algorithm.
        let shorter = |n: usize| {
            let mut v = value.clone();
            match n {
                0 => drop(v.as_object_mut().unwrap().remove("pad")),
                n => v["pad"] = json!(" ".repeat(n)),
            }
            crate::canonical::jcs(&v).unwrap().len()
        };
        let delta = |n: usize| {
            crate::encoding::b64u(&vec![0; n + 16]).len() as i64
                - crate::encoding::b64u(&vec![0; sealed.len() + 16]).len() as i64
        };
        let less = (size as i64 + delta(shorter(pad.len() - 1))) as u64;
        assert!(less <= reserved, "{len}: {less}");
        // Measured as the Station measures it (Astation's ask, #120
        // 7808168877, §2 item 1): a put's `object_bytes()`, the object as
        // the put carries it, both as built here and as the Station reads
        // the phone's HTTPS body (`relay_mailbox_put`'s JCS): the padded
        // object over 4 KiB, the same object with one space fewer at most.
        assert_eq!(put_object_len(&object), size, "{len}");
        assert!(put_object_len(&object) > reserved, "{len}");
        let mut fewer = value.clone();
        match pad.len() - 1 {
            0 => drop(fewer.as_object_mut().unwrap().remove("pad")),
            n => fewer["pad"] = json!(" ".repeat(n)),
        }
        let fewer = w.seal_raw(&g, crate::canonical::jcs(&fewer).unwrap().as_bytes());
        assert_eq!(put_object_len(&fewer), less, "{len}");
        assert!(put_object_len(&fewer) <= reserved, "{len}");
        // The sealed bytes are what `sealed_bytes` writes, and the host
        // reads the task without its pad.
        assert_eq!(sealed, plain.sealed_bytes(&g).unwrap().to_vec());
        assert_eq!(
            w.open(&object, &w.me("host-b", false)),
            open(alg_device, plain)
        );
    }
    // A task already over 4 KiB gets none.
    let big = task_of(&f, 4000);
    let object = w.seal(&f, &big);
    assert!(wire_len(&object) > reserved);
    assert_eq!(
        sealed_plaintext(&w, &object),
        big.to_bytes().unwrap().to_vec()
    );
    // Stops never: each is at most 4 KiB and sealed as it is.
    for stop in stops() {
        let object = w.seal(&f, &stop);
        assert!(wire_len(&object) <= reserved, "{stop:?}");
        assert_eq!(
            sealed_plaintext(&w, &object),
            stop.to_bytes().unwrap().to_vec()
        );
        assert_eq!(stop.sealed_bytes(&f).unwrap(), stop.to_bytes().unwrap());
    }
}

/// The pad on the wire: a task's optional string of spaces (U+0020) of at
/// most 4 KiB, read and dropped; anything else in it (the review of rows 1
/// to 3: no free-form field from a phone the builder never writes), on a
/// stop, longer, or not a string, the plaintext is malformed. The bytes
/// stay canonical.
#[test]
fn a_tasks_pad_is_read_and_dropped() {
    let w = World::new();
    let me = w.me("host-b", false);
    let f = w.fields("dev-phone");
    let plain = task(&f);
    let with_pad = |pad: Value| {
        let mut v: Value = serde_json::from_slice(&plain.to_bytes().unwrap()).unwrap();
        v["pad"] = pad;
        crate::canonical::jcs(&v).unwrap()
    };
    for pad in [json!(""), json!("   "), json!(" ".repeat(MAX_PAD_BYTES))] {
        let text = with_pad(pad.clone());
        assert_eq!(NativePlain::parse(text.as_bytes()).unwrap(), plain, "{pad}");
        assert_eq!(
            w.open(&w.seal_raw(&f, text.as_bytes()), &me),
            open("dev-phone", plain.clone())
        );
    }
    let stop_with_pad = format!(r#"{{"kind":"cancel","pad":" ","task_id":"{ID2}"}}"#);
    for text in [
        with_pad(json!("not spaces")),
        with_pad(json!(" \t ")),
        with_pad(json!("\u{a0}")),
        with_pad(json!(" ".repeat(MAX_PAD_BYTES + 1))),
        with_pad(json!(1)),
        with_pad(json!([" "])),
        stop_with_pad,
        // Not canonical: the pad last.
        format!(
            "{},\"pad\":\" \"}}",
            with_pad(json!(" "))
                .replacen(r#""pad":" ","#, "", 1)
                .trim_end_matches('}')
        ),
    ] {
        assert!(NativePlain::parse(text.as_bytes()).is_err(), "{text}");
        assert_eq!(
            w.open(&w.seal_raw(&f, text.as_bytes()), &me),
            authenticated(PLAINTEXT_MALFORMED, "dev-phone")
        );
    }
}

// ------------------------------------------------------------- the builder

#[test]
fn the_builder_refuses_what_the_receiver_would() {
    let w = World::new();
    let f = w.fields("dev-phone");
    let seal = |f: &NativeFields, plain: &NativePlain| {
        seal_native_envelope(
            &w.devices,
            &auth("dev-phone"),
            f,
            plain,
            &w.enc_pub("host-b"),
        )
    };
    let edit = |change: &dyn Fn(&mut WorkTask, &mut HostTarget)| {
        let mut plain = task(&f);
        if let NativePlain::Task { task, host, .. } = &mut plain {
            change(task, host);
        }
        plain
    };
    for (name, plain, reason) in [
        (
            "another host",
            edit(&|_, host| host.atem_device_id = "host-a".into()),
            PLAINTEXT_MISMATCH,
        ),
        (
            "another target",
            edit(&|task, _| task.target.host_trust_gen = 2),
            PLAINTEXT_MISMATCH,
        ),
        (
            "another expiry",
            edit(&|task, _| task.expires_at += 1),
            PLAINTEXT_MISMATCH,
        ),
        (
            "an attachment",
            edit(&|task, _| {
                task.attachments = vec![crate::session::attachments::Attachment {
                    attachment_id: ID3.into(),
                    digest: digest(b"png"),
                    size: 68,
                    media_type: "image/png".into(),
                }]
            }),
            ATTACHMENTS_NOT_ALLOWED,
        ),
        (
            "a blank prompt",
            edit(&|task, _| task.prompt = " ".into()),
            INVALID_TASK,
        ),
    ] {
        assert_eq!(seal(&f, &plain), Err(Error::Malformed(reason)), "{name}");
        assert_eq!(plain.refusal(&f), Some(reason), "{name}");
    }
    // A task id that isn't a UUID v4 is out of the grammar (review M1).
    let v5 = edit(&|task, _| task.task_id = "9b1deb4d-3b7d-5bad-9bdd-2b0d7b3dcb6d".into());
    assert_eq!(seal(&f, &v5), Err(Error::Malformed("native plaintext")));
    assert_eq!(task(&f).refusal(&f), None);
    for stop in stops() {
        assert_eq!(stop.refusal(&f), None);
        assert!(seal(&f, &stop).is_ok());
    }
    // Over the bound: nothing is signed.
    let mut big = task(&f);
    if let NativePlain::Task { task, .. } = &mut big {
        task.context = (0..3)
            .map(|i| memory(&format!("ctx-{i}"), &"a".repeat(100 * 1024)))
            .collect();
    }
    assert_eq!(seal(&f, &big), Err(Error::TooLarge));
    // The signer's key: P-256 or Ed25519, as a device list pins it.
    let mut keys = SoftwareKeys::new();
    let x = keys.generate(KeyId::new("x"), Alg::X25519).unwrap();
    let _ = x;
    assert_eq!(
        seal_native_envelope(
            &keys,
            &KeyId::new("x"),
            &f,
            &stops()[0],
            &w.enc_pub("host-b")
        ),
        Err(Error::WrongAlg)
    );
    // The key sealed to is the one `enc_kid` names.
    assert!(matches!(
        seal_native_envelope(
            &w.devices,
            &auth("dev-phone"),
            &f,
            &stops()[0],
            &w.enc_pub("host-a")
        ),
        Err(Error::Malformed(_))
    ));
    // A body field out of its grammar.
    let mut wrong = f.clone();
    wrong.device_id = "dev phone".into();
    assert!(seal(&wrong, &stops()[0]).is_err());
}

// ------------------------------------------------- the seal and the open

#[test]
fn a_native_object_opens_for_its_host_signed_with_p256_or_ed25519() {
    let w = World::new();
    let me = w.me("host-b", false);
    for device in ["dev-phone", "dev-desk"] {
        let f = w.fields(device);
        let mut plains = stops();
        plains.push(task(&f));
        for plain in plains {
            let object = w.seal(&f, &plain);
            assert_eq!(
                w.open(&object, &me),
                open(device, plain.clone()),
                "{device}"
            );
            // Verified, then opened: the only way to the plaintext.
            let key = w.m.member(device).unwrap().member.auth_key.clone();
            let verified = VerifiedNative::verify(&object, &key).unwrap();
            assert_eq!(verified.body().fields, f);
            assert_eq!(
                unseal_native_envelope(&w.encs, &me.keys[0].0, &verified).unwrap(),
                plain
            );
        }
    }
    assert_eq!(
        w.m.member("dev-phone").unwrap().member.auth_key.alg(),
        Alg::P256
    );
    assert_eq!(
        w.m.member("dev-desk").unwrap().member.auth_key.alg(),
        Alg::Ed25519
    );
}

#[test]
fn verified_means_the_senders_key_signed_it_intact() {
    let w = World::new();
    let f = w.fields("dev-phone");
    let object = w.seal(&f, &task(&f));
    let key = w.m.member("dev-phone").unwrap().member.auth_key.clone();
    let desk = w.m.member("dev-desk").unwrap().member.auth_key.clone();
    assert_eq!(
        VerifiedNative::verify(&object, &desk).map(|_| ()),
        Err(Error::BadSignature)
    );
    assert_eq!(
        VerifiedNative::verify(&object, &w.enc_pub("host-b")).map(|_| ()),
        Err(Error::WrongAlg)
    );
    let mut flipped = object.sealed().unwrap().clone();
    flipped.ct[0] ^= 1;
    let copy = object.clone().with_sealed(flipped);
    assert_eq!(
        VerifiedNative::verify(&copy, &key).map(|_| ()),
        Err(Error::OpenFailed)
    );
    // A host's object never verifies as a native's.
    let rig = crate::host_mail::test_support::Rig::new();
    let host_object = seal_envelope(
        &rig.sender,
        &rig.host_key,
        &rig.fields(),
        &EnvelopePlain::Cancel {
            task_id: ID2.into(),
        },
        &rig.enc_pub,
    )
    .unwrap();
    assert!(matches!(
        VerifiedNative::verify(&host_object, &rig.host_key_public()),
        Err(Error::Malformed(_))
    ));
}

// --------------------------------------------------- the receiver's checks

#[test]
fn check_1_strict_parse_and_pin() {
    let w = World::new();
    let me = w.me("host-b", false);
    let f = w.fields("dev-phone");
    let object = w.seal(&f, &task(&f));
    // A host's envelope or result is another kind; a host's relabelled as
    // a native's doesn't read as one.
    let rig = crate::host_mail::test_support::Rig::new();
    let host_object = seal_envelope(
        &rig.sender,
        &rig.host_key,
        &rig.fields(),
        &EnvelopePlain::Cancel {
            task_id: ID2.into(),
        },
        &rig.enc_pub,
    )
    .unwrap();
    assert_eq!(w.open(&host_object, &me), refused(WRONG_KIND, &host_object));
    let relabelled = edited(&host_object, |v| {
        v["body"]["type"] = json!("atem-native-envelope")
    });
    assert_eq!(w.open(&relabelled, &me), refused(MALFORMED, &relabelled));
    // And the native's object is no host's.
    assert_eq!(
        open_envelope(&object, &w.m, &me, &w.encs, NOW),
        crate::host_mail::EnvelopeVerdict::Refused {
            reason: WRONG_KIND,
            evidence: evidence_hash(&object),
        }
    );
    let seen =
        SignedObject::from_value(&json!({"body": {"type": "atem-seen", "v": 1}, "sig": "AA"}))
            .unwrap();
    assert_eq!(w.open(&seen, &me), refused(MALFORMED, &seen));
    let bare = edited(&object, |v| {
        v.as_object_mut().unwrap().remove("enc");
        v.as_object_mut().unwrap().remove("ct");
    });
    assert_eq!(w.open(&bare, &me), refused(MALFORMED, &bare));
    let unknown = edited(&object, |v| v["body"]["kind"] = json!("task"));
    assert_eq!(w.open(&unknown, &me), refused(MALFORMED, &unknown));
    let mut other = f.clone();
    other.account_id = "acct-other".into();
    let pin = w.seal(&other, &stops()[0]);
    assert_eq!(w.open(&pin, &me), refused(PIN_MISMATCH, &pin));
    let mut other = f.clone();
    other.genesis_hash = Hash32([7; 32]);
    let pin = w.seal(&other, &stops()[0]);
    assert_eq!(w.open(&pin, &me), refused(PIN_MISMATCH, &pin));
}

#[test]
fn check_2_the_recipient() {
    let mut w = World::new();
    let f = w.fields("dev-phone");
    let object = w.seal(&f, &task(&f));
    // Another host.
    let a = w.me("host-a", false);
    assert_eq!(w.open(&object, &a), refused(NOT_FOR_THIS_HOST, &object));
    // A routine rotation: the previous key opens while the host lists it,
    // and not once its window ends.
    w.set_enc_key("host-b", 1, false);
    let plain = task(&f);
    assert_eq!(
        w.open(&object, &w.me("host-b", true)),
        open("dev-phone", plain)
    );
    assert_eq!(
        w.open(&object, &w.me("host-b", false)),
        refused(ENC_KEY_NOT_ACCEPTED, &object)
    );
    // Retired at once: refused.
    let f2 = w.fields("dev-phone");
    let before = w.seal(&f2, &stops()[0]);
    w.set_enc_key("host-b", 1, true);
    assert_eq!(
        w.open(&before, &w.me("host-b", true)),
        refused(ENC_KEY_NOT_ACCEPTED, &before)
    );
    // The host verified again: mail to its old generation never opens.
    w.add_host("host-b", 2);
    w.set_enc_key("host-b", 2, false);
    assert_eq!(
        w.open(&object, &w.me("host-b", false)),
        refused(RECIPIENT_GENERATION, &object)
    );
}

#[test]
fn check_3_the_sender_at_a_head_this_list_holds() {
    let mut w = World::new();
    let me = w.me("host-b", false);
    // Never a member.
    let mut f = w.fields("dev-phone");
    f.device_id = "dev-evil".into();
    w.devices.generate(auth("dev-evil"), Alg::P256).unwrap();
    let evil = w.seal(&f, &stops()[0]);
    assert_eq!(w.open(&evil, &me), refused(UNKNOWN_SENDER, &evil));
    // A service member.
    let bot = w.seal(&w.fields("svc-bot"), &stops()[0]);
    assert_eq!(w.open(&bot, &me), refused(NOT_A_NATIVE, &bot));
    // Signed before the member entered (dev-desk is the third entry).
    let mut early = w.fields("dev-desk");
    early.signed_at_head = Head {
        seq: 2,
        hash: w.m.entry_hash_at(2).unwrap(),
    };
    let early = w.seal(&early, &stops()[0]);
    assert_eq!(
        w.open(&early, &me),
        refused(SIGNED_AT_HEAD_BEFORE_MEMBER, &early)
    );
    // A head whose hash isn't this list's.
    let mut wrong = w.fields("dev-phone");
    wrong.signed_at_head.hash = w.m.entry_hash_at(3).unwrap();
    let wrong = w.seal(&wrong, &stops()[0]);
    assert_eq!(
        w.open(&wrong, &me),
        refused(SIGNED_AT_HEAD_WRONG_HASH, &wrong)
    );
    // A recovery_add still pending holds nothing; one cancelled never.
    let entry = w.recovery_add();
    let newcomer = w.seal(&w.fields("dev-new"), &stops()[0]);
    assert_eq!(
        w.open(&newcomer, &me),
        refused(SENDER_NOT_ACTIVE, &newcomer)
    );
    w.apply(Action::RecoveryVeto { target: entry });
    assert_eq!(
        w.open(&newcomer, &me),
        refused(SENDER_NOT_ACTIVE, &newcomer)
    );
    // Removed: refused, before its signature is looked at.
    let phone = w.seal(&w.fields("dev-phone"), &stops()[0]);
    assert_eq!(w.open(&phone, &me), open("dev-phone", stops()[0].clone()));
    w.remove("dev-phone");
    assert_eq!(w.open(&phone, &me), refused(REMOVED_SENDER, &phone));
}

#[test]
fn control_is_not_a_check_of_the_open() {
    // A demoted native's object still opens: `control` is authority,
    // judged at admission (`native_standing`).
    let mut w = World::new();
    let f = w.fields("dev-phone");
    let object = w.seal(&f, &task(&f));
    w.set_roles("dev-phone", &[Role::View]);
    assert_eq!(
        w.open(&object, &w.me("host-b", false)),
        open("dev-phone", task(&f))
    );
    assert_eq!(
        native_standing(&w.m, "dev-phone", f.signed_at_head.seq),
        Err(NO_CONTROL)
    );
}

#[test]
fn beyond_this_head_an_object_waits_unless_settled() {
    let mut w = World::new();
    let before = w.m.clone();
    let me = w.me("host-b", false);
    w.add_native("dev-late", Alg::P256, &[Role::Control, Role::View]);
    w.set_roles("dev-desk", &[Role::Control, Role::View, Role::Manage]);
    let late = w.seal(&w.fields("dev-late"), &stops()[0]);
    let phone = w.seal(&w.fields("dev-phone"), &stops()[0]);
    let bot = w.seal(&w.fields("svc-bot"), &stops()[0]);
    let at = |object: &SignedObject, now_ms: u64| {
        open_native_envelope(object, &before, &me, &w.encs, now_ms)
    };
    // Unknown here: it waits (its key can't be checked yet).
    assert_eq!(at(&late, NOW), pending("dev-late"));
    // Known: verified before it waits.
    assert_eq!(at(&phone, NOW), pending("dev-phone"));
    let forged = w.resigned(&phone, "dev-desk", |_| {});
    assert_eq!(at(&forged, NOW), refused(BAD_SIGNATURE, &forged));
    let mut flipped = phone.sealed().unwrap().clone();
    flipped.ct[0] ^= 1;
    let variant = phone.clone().with_sealed(flipped);
    assert_eq!(at(&variant, NOW), refused(SEALED_HASH_MISMATCH, &variant));
    // Settled at any head, after the body's times: a service, a removed
    // member.
    assert_eq!(at(&bot, NOW), refused(NOT_A_NATIVE, &bot));
    assert_eq!(at(&bot, NOW + 3_600_000), refused(EXPIRED, &bot));
    // A removed member's object signed beyond this head (a stolen phone,
    // say): settled, ids never return; the body's times first.
    w.remove("dev-phone");
    let removed = w.m.clone();
    w.add_host("host-c", 1);
    let ahead = w.seal(&w.fields("dev-phone"), &stops()[0]);
    let on_removed = |now_ms| open_native_envelope(&ahead, &removed, &me, &w.encs, now_ms);
    assert_eq!(on_removed(NOW), refused(REMOVED_SENDER, &ahead));
    assert_eq!(on_removed(NOW + 3_600_000), refused(EXPIRED, &ahead));
    // Sealed to a key this host never made: refused, never held.
    let mut stranger = me.clone();
    stranger.keys.clear();
    stranger.generated.clear();
    assert_eq!(
        open_native_envelope(&late, &before, &stranger, &w.encs, NOW),
        refused(ENC_KEY_NOT_ACCEPTED, &late)
    );
    // Once the list holds the head, it is judged.
    assert_eq!(w.open(&late, &me), open("dev-late", stops()[0].clone()));
}

#[test]
fn check_4_the_signature_and_the_sealed_part() {
    let w = World::new();
    let me = w.me("host-b", false);
    let f = w.fields("dev-phone");
    let object = w.seal(&f, &task(&f));
    // Another device signs the phone's body.
    let forged = w.resigned(&object, "dev-desk", |_| {});
    assert_eq!(w.open(&forged, &me), refused(BAD_SIGNATURE, &forged));
    // A body changed after signing.
    let moved = edited(&object, |v| v["body"]["created_at"] = json!(NOW));
    assert_eq!(w.open(&moved, &me), refused(BAD_SIGNATURE, &moved));
    // A sealed part the signed sealed_hash doesn't name.
    let mut flipped = object.sealed().unwrap().clone();
    flipped.enc[0] ^= 1;
    let copy = object.clone().with_sealed(flipped);
    assert_eq!(w.open(&copy, &me), refused(SEALED_HASH_MISMATCH, &copy));
    // Intact before any authenticated verdict: at its expiry, the same.
    assert_eq!(
        w.open_at(&copy, &me, f.expires_at),
        refused(SEALED_HASH_MISMATCH, &copy)
    );
}

#[test]
fn check_5_the_times() {
    let w = World::new();
    let me = w.me("host-b", false);
    let f = w.fields("dev-phone");
    let object = w.seal(&f, &task(&f));
    assert_eq!(
        w.open_at(&object, &me, f.expires_at),
        authenticated(EXPIRED, "dev-phone")
    );
    assert_eq!(
        w.open_at(&object, &me, f.created_at - MAX_CREATED_AHEAD_MS - 1),
        authenticated(CREATED_TOO_FAR_AHEAD, "dev-phone")
    );
    for (expires_at, reason) in [
        (f.created_at, BAD_TIMES),
        (f.created_at + 86_400_001, LIFETIME_TOO_LONG),
    ] {
        let mut g = f.clone();
        g.expires_at = expires_at;
        // No builder seals it (review L1); the receiver reads the body and
        // refuses the times, authenticated.
        assert_eq!(
            seal_native_envelope(
                &w.devices,
                &auth("dev-phone"),
                &g,
                &stops()[0],
                &w.enc_pub("host-b")
            ),
            Err(Error::Malformed("times"))
        );
        g.check().unwrap();
        let stop = w.seal_raw(&g, &stops()[0].to_bytes().unwrap());
        assert_eq!(w.open(&stop, &me), authenticated(reason, "dev-phone"));
    }
}

#[test]
fn check_6_the_open_and_the_plaintext() {
    let w = World::new();
    let me = w.me("host-b", false);
    let f = w.fields("dev-phone");
    // Re-signed by another member as its own: the seal binds the phone.
    let object = w.seal(&f, &task(&f));
    let resigned = w.resigned(&object, "dev-desk", |f| f.device_id = "dev-desk".into());
    assert_eq!(
        w.open(&resigned, &me),
        authenticated(OPEN_FAILED, "dev-desk")
    );
    for (text, reason) in [
        (
            format!(r#"{{"kind":"cancel","note":null,"task_id":"{ID2}"}}"#),
            PLAINTEXT_NULL,
        ),
        (
            format!(r#"{{"kind":"delete","task_id":"{ID2}"}}"#),
            PLAINTEXT_MALFORMED,
        ),
        (
            format!(r#"{{"kind":"interrupt","rollback":{{"task_id":"{ID2}"}},"task_id":"{ID2}"}}"#),
            PLAINTEXT_MALFORMED,
        ),
        (
            format!(r#"{{"task_id":"{ID2}","kind":"cancel"}}"#),
            PLAINTEXT_MALFORMED,
        ),
        ("x".repeat(MAX_PLAINTEXT_BYTES + 1), PLAINTEXT_TOO_LARGE),
    ] {
        let raw = w.seal_raw(&f, text.as_bytes());
        assert_eq!(
            w.open(&raw, &me),
            authenticated(reason, "dev-phone"),
            "{reason}"
        );
    }
    // What the task says against the body: the plaintext read is kept,
    // but never one that contradicts the body (review M1).
    let with = |change: &dyn Fn(&mut WorkTask, &mut HostTarget)| {
        let mut plain = task(&f);
        if let NativePlain::Task { task, host, .. } = &mut plain {
            change(task, host);
        }
        plain
    };
    for (plain, reason) in [
        (with(&|_, host| host.host_trust_gen = 2), PLAINTEXT_MISMATCH),
        (
            with(&|task, _| task.expires_at = NOW + 60_000),
            PLAINTEXT_MISMATCH,
        ),
        (
            with(&|task, _| {
                task.attachments = vec![crate::session::attachments::Attachment {
                    attachment_id: ID3.into(),
                    digest: digest(b"png"),
                    size: 68,
                    media_type: "image/png".into(),
                }]
            }),
            ATTACHMENTS_NOT_ALLOWED,
        ),
        (with(&|task, _| task.prompt = String::new()), INVALID_TASK),
    ] {
        let raw = w.seal_raw(&f, &plain.to_bytes().unwrap());
        assert_eq!(
            w.open(&raw, &me),
            NativeVerdict::RefusedAuthenticated {
                object_id: ID.into(),
                reason,
                device_id: "dev-phone".into(),
                closed: (reason != PLAINTEXT_MISMATCH).then(|| NativeClosed {
                    task_id: ID2.into(),
                    workflow_id: ID3.into(),
                    expires_at: f.expires_at,
                }),
            },
            "{reason}"
        );
    }
}

/// Review M1: a plaintext whose task id or workflow id isn't a UUID v4 is
/// malformed (no plaintext, no record), and one whose deadline contradicts
/// the body carries none.
#[test]
fn a_refusal_never_hands_back_an_unchecked_task() {
    let w = World::new();
    let me = w.me("host-b", false);
    let f = w.fields("dev-phone");
    let with = |change: &dyn Fn(&mut WorkTask)| {
        let mut plain = task(&f);
        if let NativePlain::Task { task, .. } = &mut plain {
            change(task);
        }
        plain
    };
    for plain in [
        with(&|t| t.task_id = "not-a-uuid".into()),
        with(&|t| t.task_id = "9b1deb4d-3b7d-5bad-9bdd-2b0d7b3dcb6d".into()),
        with(&|t| t.workflow_id = "not-a-uuid".into()),
    ] {
        // Nothing writes it, nothing reads it.
        assert!(plain.to_bytes().is_err());
        let value = match &plain {
            NativePlain::Task {
                host,
                route_id,
                route_revision,
                task,
            } => json!({"kind": "task", "host": host, "route_id": route_id,
                        "route_revision": route_revision, "task": task}),
            _ => unreachable!(),
        };
        let text = crate::canonical::jcs(&value).unwrap();
        assert!(NativePlain::parse(text.as_bytes()).is_err());
        let raw = w.seal_raw(&f, text.as_bytes());
        assert_eq!(
            w.open(&raw, &me),
            authenticated(PLAINTEXT_MALFORMED, "dev-phone")
        );
    }
    let far = with(&|t| t.expires_at = crate::canonical::MAX_SAFE_INTEGER);
    let raw = w.seal_raw(&f, &far.to_bytes().unwrap());
    assert_eq!(
        w.open(&raw, &me),
        authenticated(PLAINTEXT_MISMATCH, "dev-phone")
    );
}

/// The object id is never a task's workflow id either (review of row 2,
/// a nit): the builder refuses it, the receiver too, `plaintext_mismatch`,
/// with nothing handed back.
#[test]
fn the_object_id_is_never_a_workflow_id() {
    let w = World::new();
    let me = w.me("host-b", false);
    let mut f = w.fields("dev-phone");
    f.id = ID3.into();
    let plain = task(&f);
    assert_eq!(plain.refusal(&f), Some(PLAINTEXT_MISMATCH));
    assert_eq!(
        seal_native_envelope(
            &w.devices,
            &auth("dev-phone"),
            &f,
            &plain,
            &w.enc_pub("host-b")
        ),
        Err(Error::Malformed(PLAINTEXT_MISMATCH))
    );
    let raw = w.seal_raw(&f, &plain.to_bytes().unwrap());
    assert_eq!(
        w.open(&raw, &me),
        NativeVerdict::RefusedAuthenticated {
            object_id: ID3.into(),
            reason: PLAINTEXT_MISMATCH,
            device_id: "dev-phone".into(),
            closed: None,
        }
    );
}

/// Review M2: the object id is never a task id, nor a rollback's.
#[test]
fn the_object_id_is_never_a_task_id() {
    let w = World::new();
    let me = w.me("host-b", false);
    let mut f = w.fields("dev-phone");
    // The object's id is the task's (ID2), or the rollback's (ID3).
    f.id = ID2.into();
    let mut plains = stops();
    plains.push(task(&f));
    for plain in plains {
        assert_eq!(plain.refusal(&f), Some(PLAINTEXT_MISMATCH));
        assert_eq!(
            seal_native_envelope(
                &w.devices,
                &auth("dev-phone"),
                &f,
                &plain,
                &w.enc_pub("host-b")
            ),
            Err(Error::Malformed(PLAINTEXT_MISMATCH))
        );
        let raw = w.seal_raw(&f, &plain.to_bytes().unwrap());
        assert_eq!(
            w.open(&raw, &me),
            NativeVerdict::RefusedAuthenticated {
                object_id: ID2.into(),
                reason: PLAINTEXT_MISMATCH,
                device_id: "dev-phone".into(),
                closed: None,
            }
        );
    }
    let mut g = w.fields("dev-phone");
    g.id = ID3.into();
    let rollback = NativePlain::Interrupt {
        task_id: ID2.into(),
        rollback: Some(NativeRollback {
            task_id: ID3.into(),
        }),
    };
    assert_eq!(rollback.refusal(&g), Some(PLAINTEXT_MISMATCH));
    let raw = w.seal_raw(&g, &rollback.to_bytes().unwrap());
    assert!(matches!(
        w.open(&raw, &me),
        NativeVerdict::RefusedAuthenticated {
            reason: PLAINTEXT_MISMATCH,
            closed: None,
            ..
        }
    ));
}

/// Review L3: a cancelled `recovery_add` is final, at any head.
#[test]
fn a_cancelled_recovery_is_settled_at_any_head() {
    let mut w = World::new();
    let entry = w.recovery_add();
    w.apply(Action::RecoveryVeto { target: entry });
    let cancelled = w.m.clone();
    w.add_host("host-c", 1);
    let newcomer = w.seal(&w.fields("dev-new"), &stops()[0]);
    let me = w.me("host-b", false);
    assert_eq!(
        open_native_envelope(&newcomer, &cancelled, &me, &w.encs, NOW),
        refused(SENDER_NOT_ACTIVE, &newcomer)
    );
    // The body's times first, as for every refusal settled at any head.
    assert_eq!(
        open_native_envelope(&newcomer, &cancelled, &me, &w.encs, NOW + 3_600_000),
        refused(EXPIRED, &newcomer)
    );
}

/// Review L2: a recovery that took effect by its wait ending counts from
/// the head where this verifier ended it (local to each verifier): what
/// the phone signed before that head is refused (fail-closed).
#[test]
fn a_recovery_by_its_wait_ending_counts_from_where_this_list_ended_it() {
    let mut w = World::new();
    w.recovery_add();
    let added = w.m.head().seq;
    w.add_host("host-c", 1);
    let later = w.m.head().seq;
    let mut m = w.m.clone();
    let wait = crate::membership::RECOVERY_WAIT_MS + 1;
    m.advance(&now(w.at + wait));
    assert_eq!(
        m.member("dev-new").unwrap().status,
        crate::membership::MemberStatus::Active
    );
    assert_eq!(
        native_standing(&m, "dev-new", added),
        Err(SIGNED_AT_HEAD_BEFORE_MEMBER)
    );
    assert_eq!(native_standing(&m, "dev-new", later), Ok(()));
}

/// Info: a plaintext's and a verdict's `Debug` never show a prompt or a
/// context's text.
#[test]
fn debug_output_redacts_what_the_sender_wrote() {
    let w = World::new();
    let f = w.fields("dev-phone");
    let plain = task(&f);
    let complete = NativePlain::Complete {
        task_id: ID2.into(),
        result: memory("ctx-result", "Secret result text"),
    };
    for text in [
        format!("{plain:?}"),
        format!("{:?}", open("dev-phone", plain.clone())),
        format!("{complete:?}"),
    ] {
        for secret in [
            "Fix the failing test",
            "The test is in tests/orders.rs",
            "Secret result text",
        ] {
            assert!(!text.contains(secret), "{text}");
        }
        assert!(text.contains("bytes"), "{text}");
    }
    // What a log needs stays: the ids.
    assert!(format!("{plain:?}").contains(ID2));
}

/// Info: a sealed part whose plaintext would be over the bound is refused
/// before it is opened (the key provider is never asked).
#[test]
fn an_oversized_sealed_part_is_refused_before_the_open() {
    let w = World::new();
    let me = w.me("host-b", false);
    let f = w.fields("dev-phone");
    let raw = w.seal_raw(&f, "x".repeat(MAX_PLAINTEXT_BYTES + 1).as_bytes());
    let empty = SoftwareKeys::new();
    assert_eq!(
        open_native_envelope(&raw, &w.m, &me, &empty, NOW),
        authenticated(PLAINTEXT_TOO_LARGE, "dev-phone")
    );
    // At the bound it is opened (the empty provider can't).
    let at = w.seal_raw(&f, "x".repeat(MAX_PLAINTEXT_BYTES).as_bytes());
    assert!(matches!(
        open_native_envelope(&at, &w.m, &me, &empty, NOW),
        NativeVerdict::Unavailable { .. }
    ));
}

#[test]
fn a_key_provider_that_fails_decides_nothing() {
    let w = World::new();
    let f = w.fields("dev-phone");
    let object = w.seal(&f, &task(&f));
    let me = w.me("host-b", false);
    let empty = SoftwareKeys::new();
    assert!(matches!(
        open_native_envelope(&object, &w.m, &me, &empty, NOW),
        NativeVerdict::Unavailable { .. }
    ));
}

#[test]
fn every_reason_is_listed_once() {
    for list in [&ALL[..], &STANDING[..], &RECIPIENT[..]] {
        let set: std::collections::BTreeSet<_> = list.iter().collect();
        assert_eq!(set.len(), list.len(), "{list:?}");
    }
    assert_eq!(ALL.len(), 25);
    // The checks' reasons are the host envelope's where they mean the same.
    for reason in ALL {
        assert!(
            crate::host_mail::receive::reason::ALL.contains(&reason)
                || [
                    NOT_A_NATIVE,
                    SENDER_NOT_ACTIVE,
                    SIGNED_AT_HEAD_BEFORE_MEMBER,
                    INVALID_TASK
                ]
                .contains(&reason),
            "{reason}"
        );
    }
    assert!(RECIPIENT.iter().all(|r| !ALL.contains(r)));
}

// ---------------------------------------------------- native_standing

#[test]
fn standing_needs_control_from_the_head_signed_at_to_this_head() {
    let mut w = World::new();
    let signed = w.m.head().seq;
    assert_eq!(native_standing(&w.m, "dev-phone", signed), Ok(()));
    assert_eq!(native_standing(&w.m, "dev-desk", signed), Ok(()));
    assert_eq!(native_standing(&w.m, "dev-mac", 1), Ok(()));
    assert_eq!(
        native_standing(&w.m, "dev-phone", signed + 1),
        Err(SIGNED_AT_HEAD_AHEAD)
    );
    assert_eq!(
        native_standing(&w.m, "dev-evil", signed),
        Err(UNKNOWN_SENDER)
    );
    assert_eq!(native_standing(&w.m, "svc-bot", signed), Err(NOT_A_NATIVE));
    // dev-phone entered at seq 2.
    assert_eq!(
        native_standing(&w.m, "dev-phone", 1),
        Err(SIGNED_AT_HEAD_BEFORE_MEMBER)
    );
    // A native without control.
    w.add_native("dev-view", Alg::P256, &[Role::View]);
    let at = w.m.head().seq;
    assert_eq!(native_standing(&w.m, "dev-view", at), Err(NO_CONTROL));
    // Demoted, then promoted again: what was signed before the demotion
    // stays refused; what is signed after the promotion holds.
    w.set_roles("dev-phone", &[Role::View]);
    let demoted = w.m.head().seq;
    assert_eq!(native_standing(&w.m, "dev-phone", signed), Err(NO_CONTROL));
    w.set_roles("dev-phone", &[Role::Control, Role::View]);
    let promoted = w.m.head().seq;
    assert_eq!(
        native_standing(&w.m, "dev-phone", signed),
        Err(CONTROL_LAPSED)
    );
    assert_eq!(
        native_standing(&w.m, "dev-phone", demoted),
        Err(CONTROL_LAPSED)
    );
    assert_eq!(native_standing(&w.m, "dev-phone", promoted), Ok(()));
    // Roles that keep control change nothing.
    w.set_roles("dev-phone", &[Role::Control, Role::Manage, Role::View]);
    assert_eq!(native_standing(&w.m, "dev-phone", promoted), Ok(()));
    // A pending recovery_add holds nothing; approved, it holds from the
    // approval (where its roles took effect on this list).
    let entry = w.recovery_add();
    let added = w.m.head().seq;
    assert_eq!(
        native_standing(&w.m, "dev-new", added),
        Err(SENDER_NOT_ACTIVE)
    );
    w.apply(Action::RecoveryApprove { target: entry });
    let approved = w.m.head().seq;
    assert_eq!(
        native_standing(&w.m, "dev-new", added),
        Err(SIGNED_AT_HEAD_BEFORE_MEMBER)
    );
    assert_eq!(native_standing(&w.m, "dev-new", approved), Ok(()));
    // Removed, at any head.
    w.remove("dev-desk");
    assert_eq!(
        native_standing(&w.m, "dev-desk", signed),
        Err(REMOVED_SENDER)
    );
}

// ---------------------------------------------------- native_recipient

#[test]
fn the_recipient_is_the_hosts_newest_generation_and_current_key() {
    let mut w = World::new();
    let got = native_recipient(&w.m, "host-b").unwrap();
    assert_eq!(
        got.host,
        HostRef {
            host_id: "host-b".into(),
            host_trust_gen: 1
        }
    );
    assert_eq!(got.enc_key, w.enc_pub("host-b"));
    assert_eq!(got.enc_kid, enc_kid(&w.enc_pub("host-b")).unwrap());
    // A rotation: the new key, never the previous one.
    w.set_enc_key("host-b", 1, false);
    assert_eq!(
        native_recipient(&w.m, "host-b").unwrap().enc_key,
        w.enc_pub("host-b")
    );
    assert_eq!(
        native_recipient(&w.m, "host-z").map(|_| ()),
        Err(UNKNOWN_HOST)
    );
    // Verified again: no key for the new generation until its entry.
    w.add_host("host-b", 2);
    assert_eq!(
        native_recipient(&w.m, "host-b").map(|_| ()),
        Err(NO_HOST_ENC_KEY)
    );
    w.set_enc_key("host-b", 2, false);
    assert_eq!(
        native_recipient(&w.m, "host-b")
            .unwrap()
            .host
            .host_trust_gen,
        2
    );
    w.apply(Action::RemoveHost {
        host_id: "host-a".into(),
    });
    assert_eq!(
        native_recipient(&w.m, "host-a").map(|_| ()),
        Err(HOST_REMOVED)
    );
}

/// Sealed to what `native_recipient` names, the host opens it.
#[test]
fn what_native_recipient_names_the_host_opens() {
    let w = World::new();
    let to = native_recipient(&w.m, "host-b").unwrap();
    let f = NativeFields {
        recipient: to.host.clone(),
        enc_kid: to.enc_kid.clone(),
        ..w.fields("dev-phone")
    };
    let object =
        seal_native_envelope(&w.devices, &auth("dev-phone"), &f, &task(&f), &to.enc_key).unwrap();
    assert_eq!(
        w.open(&object, &w.me("host-b", false)),
        open("dev-phone", task(&f))
    );
}

// ------------------------------------------------- the phone's builder

/// A phone's choices for an object to `host-b`; the rest is its list's.
fn send(device: &str) -> NativeSend {
    NativeSend {
        device_id: device.into(),
        host_id: "host-b".into(),
        created_at: NOW - 1_000,
        expires_at: NOW + 3_600_000,
    }
}

/// The phone's builder takes the account, the pin, the head signed at and
/// the recipient (the host's newest generation and current key) from the
/// phone's own verified list, and mints the object's id: the body is
/// exactly those fields, a fresh UUID v4 each time, and the host opens what
/// it seals, P-256 and Ed25519, every kind.
#[test]
fn the_phones_builder_fills_the_body_from_its_own_list() {
    let w = World::new();
    let f = w.fields("dev-phone");
    let mut ids = std::collections::BTreeSet::new();
    for plain in std::iter::once(task(&f)).chain(stops()) {
        let object = seal_native_for(
            &w.devices,
            &auth("dev-phone"),
            &w.m,
            &send("dev-phone"),
            &plain,
        )
        .unwrap();
        let fields = NativeBody::from_object(&object).unwrap().fields;
        assert!(
            crate::session::wire::is_uuid_v4(&fields.id),
            "{}",
            fields.id
        );
        assert!(ids.insert(fields.id.clone()));
        assert_eq!(
            fields,
            NativeFields {
                id: fields.id.clone(),
                ..f.clone()
            }
        );
        let object_id = fields.id.clone();
        let opened = w.open(&object, &w.me("host-b", false));
        assert_eq!(opened, open("dev-phone", plain), "{object_id}");
    }
    let cancel = stops().remove(0);
    let object = seal_native_for(
        &w.devices,
        &auth("dev-desk"),
        &w.m,
        &send("dev-desk"),
        &cancel,
    )
    .unwrap();
    assert_eq!(
        w.open(&object, &w.me("host-b", false)),
        open("dev-desk", cancel)
    );
    // The task's `host` is the recipient as the list names it.
    let NativePlain::Task { host, .. } = task(&f) else {
        unreachable!()
    };
    assert_eq!(f.host_target(), host);
}

/// What the phone's list says no host takes is refused before anything is
/// signed, naming why: a host it can't seal to (`native_recipient`'s
/// reasons), a device that doesn't hold `control` at the head
/// (`native_standing`'s), and a key other than the one the list pins for
/// the device (`auth_key_mismatch`: it would never verify). And what
/// `seal_native_envelope` refuses (times no host takes).
#[test]
fn the_phones_builder_refuses_what_its_list_says_no_host_takes() {
    let mut w = World::new();
    let cancel = stops().remove(0);
    let refused = |w: &World, send: &NativeSend, key: &KeyId| match seal_native_for(
        &w.devices, key, &w.m, send, &cancel,
    ) {
        Err(Error::Malformed(reason)) => reason,
        other => panic!("{other:?}"),
    };
    let to = |host: &str| NativeSend {
        host_id: host.into(),
        ..send("dev-phone")
    };
    assert_eq!(refused(&w, &to("host-z"), &auth("dev-phone")), UNKNOWN_HOST);
    assert_eq!(
        refused(&w, &send("svc-bot"), &auth("svc-bot")),
        NOT_A_NATIVE
    );
    assert_eq!(
        refused(&w, &send("dev-nobody"), &auth("dev-phone")),
        UNKNOWN_SENDER
    );
    assert_eq!(
        refused(&w, &send("dev-phone"), &auth("dev-desk")),
        AUTH_KEY_MISMATCH
    );
    // The builder's own refusals: the times, the plaintext against the body.
    let late = NativeSend {
        expires_at: NOW - 2_000,
        ..send("dev-phone")
    };
    assert_eq!(refused(&w, &late, &auth("dev-phone")), "times");
    w.set_roles("dev-phone", &[Role::View]);
    assert_eq!(
        refused(&w, &send("dev-phone"), &auth("dev-phone")),
        NO_CONTROL
    );
    w.remove("dev-desk");
    assert_eq!(
        refused(&w, &send("dev-desk"), &auth("dev-desk")),
        REMOVED_SENDER
    );
    w.add_host("host-b", 2);
    assert_eq!(
        refused(&w, &send("dev-mac"), &auth("dev-mac")),
        NO_HOST_ENC_KEY
    );
    w.apply(Action::RemoveHost {
        host_id: "host-a".into(),
    });
    assert_eq!(refused(&w, &to("host-a"), &auth("dev-mac")), HOST_REMOVED);
}

// ------------------------------------------------- the Station's put check

/// The put's bytes, as the phone's HTTPS body carries them.
fn put_bytes(object: &SignedObject) -> Vec<u8> {
    crate::host_mail::mailbox::MailboxPut::new(ID3, object.clone())
        .to_json()
        .unwrap()
        .to_string()
        .into_bytes()
}

fn refused_put(check: NativePutCheck) -> Option<PutRefusal> {
    match check {
        NativePutCheck::Refused { code, put } => {
            // The refusal names the put it answers.
            assert_eq!(put.request_id, ID3);
            Some(code)
        }
        _ => None,
    }
}

#[test]
fn the_station_takes_a_put_from_a_current_native_holding_control() {
    let w = World::new();
    let f = w.fields("dev-phone");
    let object = w.seal(&f, &task(&f));
    match native_put_check(&w.m, &put_bytes(&object), NOW) {
        NativePutCheck::Passed { put, body } => {
            assert_eq!(put.object(), &object);
            assert_eq!(body.fields, f);
        }
        other => panic!("{other:?}"),
    }
    // Ed25519 natives too, and every kind.
    let desk = w.fields("dev-desk");
    for plain in stops() {
        let object = w.seal(&desk, &plain);
        assert!(matches!(
            native_put_check(&w.m, &put_bytes(&object), NOW),
            NativePutCheck::Passed { .. }
        ));
    }
    // Who may put: the list's current natives holding control, each with
    // its key.
    let natives = NativeSenders::of(&w.m);
    assert_eq!(
        natives.devices().collect::<Vec<_>>(),
        ["dev-desk", "dev-mac", "dev-phone"]
    );
    assert_eq!(
        natives.key("dev-phone"),
        Some(&w.m.member("dev-phone").unwrap().member.auth_key)
    );
}

#[test]
fn the_station_refuses_every_other_put_forbidden() {
    let mut w = World::new();
    let f = w.fields("dev-phone");
    let object = w.seal(&f, &task(&f));
    // A host's object on the phone's carrier.
    let rig = crate::host_mail::test_support::Rig::new();
    let host_object = seal_envelope(
        &rig.sender,
        &rig.host_key,
        &rig.fields(),
        &EnvelopePlain::Cancel {
            task_id: ID2.into(),
        },
        &rig.enc_pub,
    )
    .unwrap();
    let forbidden = |w: &World, object: &SignedObject| {
        refused_put(native_put_check(&w.m, &put_bytes(object), NOW))
    };
    assert_eq!(forbidden(&w, &host_object), Some(PutRefusal::Forbidden));
    // Another account; a device no member entry names; a service.
    let mut other = f.clone();
    other.account_id = "acct-other".into();
    assert_eq!(
        forbidden(&w, &w.seal(&other, &stops()[0])),
        Some(PutRefusal::Forbidden)
    );
    let mut evil = f.clone();
    evil.device_id = "dev-evil".into();
    w.devices.generate(auth("dev-evil"), Alg::P256).unwrap();
    assert_eq!(
        forbidden(&w, &w.seal(&evil, &stops()[0])),
        Some(PutRefusal::Forbidden)
    );
    assert_eq!(
        forbidden(&w, &w.seal(&w.fields("svc-bot"), &stops()[0])),
        Some(PutRefusal::Forbidden)
    );
    // A signature by another device over the phone's body; a sealed part
    // its sealed_hash doesn't name.
    let forged = w.resigned(&object, "dev-desk", |_| {});
    assert_eq!(forbidden(&w, &forged), Some(PutRefusal::Forbidden));
    let mut flipped = object.sealed().unwrap().clone();
    flipped.ct[0] ^= 1;
    assert_eq!(
        forbidden(&w, &object.clone().with_sealed(flipped)),
        Some(PutRefusal::Forbidden)
    );
    // A recipient that isn't a current host at that generation.
    let mut gen2 = f.clone();
    gen2.recipient.host_trust_gen = 2;
    let to_gen2 = w.seal_raw(&gen2, &stops()[0].to_bytes().unwrap());
    assert_eq!(forbidden(&w, &to_gen2), Some(PutRefusal::Forbidden));
    // A native demoted, removed, or still a pending recovery.
    let before = w.m.clone();
    w.set_roles("dev-phone", &[Role::View]);
    assert_eq!(forbidden(&w, &object), Some(PutRefusal::Forbidden));
    w.set_roles("dev-phone", &[Role::Control, Role::View]);
    assert!(matches!(
        native_put_check(&w.m, &put_bytes(&object), NOW),
        NativePutCheck::Passed { .. }
    ));
    w.remove("dev-phone");
    assert_eq!(forbidden(&w, &object), Some(PutRefusal::Forbidden));
    w.recovery_add();
    assert_eq!(
        forbidden(&w, &w.seal(&w.fields("dev-new"), &stops()[0])),
        Some(PutRefusal::Forbidden)
    );
    // The host removed.
    let mut gone = World::new();
    let g = gone.fields("dev-phone");
    let to_gone = gone.seal(&g, &stops()[0]);
    gone.apply(Action::RemoveHost {
        host_id: "host-b".into(),
    });
    assert_eq!(forbidden(&gone, &to_gone), Some(PutRefusal::Forbidden));
    let _ = before;
}

#[test]
fn the_station_refuses_times_no_receiver_takes_expired() {
    let w = World::new();
    let f = w.fields("dev-phone");
    let object = w.seal(&f, &task(&f));
    assert_eq!(
        refused_put(native_put_check(&w.m, &put_bytes(&object), f.expires_at)),
        Some(PutRefusal::Expired)
    );
    for expires_at in [f.created_at, f.created_at + 86_400_001] {
        let mut g = f.clone();
        g.expires_at = expires_at;
        assert_eq!(
            refused_put(native_put_check(
                &w.m,
                &put_bytes(&w.seal_raw(&g, &stops()[0].to_bytes().unwrap())),
                NOW
            )),
            Some(PutRefusal::Expired)
        );
    }
    // Created too far ahead of the Station's clock (review of row 2, L2):
    // no far-future object holds a quota. At the bound it is taken.
    let ahead = |created_at: u64| {
        let mut g = f.clone();
        g.created_at = created_at;
        g.expires_at = created_at + 3_600_000;
        refused_put(native_put_check(
            &w.m,
            &put_bytes(&w.seal(&g, &stops()[0])),
            NOW,
        ))
    };
    assert_eq!(ahead(NOW + MAX_CREATED_AHEAD_MS), None);
    assert_eq!(
        ahead(NOW + MAX_CREATED_AHEAD_MS + 1),
        Some(PutRefusal::Expired)
    );
    // Forbidden comes first.
    let mut other = f.clone();
    other.account_id = "acct-other".into();
    assert_eq!(
        refused_put(native_put_check(
            &w.m,
            &put_bytes(&w.seal(&other, &stops()[0])),
            f.expires_at
        )),
        Some(PutRefusal::Forbidden)
    );
}

#[test]
fn a_put_the_reader_refuses_has_no_frame() {
    let w = World::new();
    assert_eq!(
        native_put_check(&w.m, b"{", NOW),
        NativePutCheck::Unread(crate::control::RelayError::NotStrict)
    );
    let f = w.fields("dev-phone");
    let object = w.seal(&f, &stops()[0]);
    let mut wire: Value = serde_json::from_slice(&put_bytes(&object)).unwrap();
    wire["object"]["body"]["sender"] = json!({"device_id": "dev phone"});
    assert_eq!(
        native_put_check(&w.m, wire.to_string().as_bytes(), NOW),
        NativePutCheck::Unread(crate::control::RelayError::Malformed("object"))
    );
    // An object over what a page carries: too_large (HTTP 413 on the
    // phone's carrier).
    let mut text = String::from_utf8(put_bytes(&object)).unwrap();
    let at = text.find("\"object\":").unwrap() + "\"object\":".len();
    text.insert_str(
        at,
        &" ".repeat(crate::host_mail::mailbox::MAX_SERVED_OBJECT_BYTES),
    );
    assert_eq!(
        native_put_check(&w.m, text.as_bytes(), NOW),
        NativePutCheck::Unread(crate::control::RelayError::TooLarge)
    );
}
