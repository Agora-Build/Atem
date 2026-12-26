//! `designs/protocol/fixtures/r9-vectors-mailbox-calls.json`: the mailbox
//! calls of host-work-v1 §11.5 ("The mailbox calls"), as the shared core's
//! builders write them and its readers read them, `object_hash` known
//! answers, `heads`' mailbox head, and scenarios run against the Station's
//! reference mailbox (`host_mail::reference::ReferenceMailbox`).
//!
//! `write_mailbox_call_vectors` (ignored) writes the file from
//! `mailbox_call_vectors`, which runs every scenario through the reference
//! mailbox and checks each outcome against the one written here by hand. The
//! other tests read the file: that it is what the generator makes now, that
//! every call is built byte for byte from its fields and read back to them,
//! that every invalid text is refused with its code, the `heads` forms, the
//! `object_hash` answers, and every scenario's events run against a fresh
//! reference mailbox, answer, outcome and state. `scripts/check-r9-vectors.py`
//! checks the file independently, with a model of its own.
mod support;

use std::collections::BTreeSet;

use atem_client::control::{
    Accept, Heads, HeadsWithMailbox, LinkAssociation, MailboxHead, RefusalCode, RelayError,
};
use atem_client::encoding::{Hash32, enc, hex};
use atem_client::host_mail::mailbox::{
    MAX_MAILBOX_MESSAGE_BYTES, MAX_SERVED_OBJECT_BYTES, MailboxCallRefused, MailboxDone,
    MailboxDoneResult, MailboxEntry, MailboxPut, MailboxPutRefused, MailboxRefusedCall,
    MailboxStored, MailboxSync, MailboxSyncResult, MailboxToHost, MailboxToStation, PutRefusal,
};
use atem_client::host_mail::receive::MAX_CREATED_AHEAD_MS;
use atem_client::host_mail::reference::{
    CurrentHosts, Dropped, MAX_LIFETIME_MS, Outcome, Quota, Quotas, ReferenceMailbox, Reset,
};
use atem_client::host_mail::reference::{MailboxKind, RESERVED_OBJECT_BYTES, native_mailbox_id};
use atem_client::host_mail::{
    EnvelopePlain, HostRef, MailFields, MailItem, NativeFields, NativePlain, NativeSenders,
    object_hash, seal_envelope_with_ikm, seal_native_envelope_with_ikm, seal_result_with_ikm,
};
use atem_client::keys::enc_kid;
use atem_client::membership::Head;
use atem_client::session::items::{Kind, Reason, Receipt, Status};
use atem_client::{KeyId, KeyProvider, SignedObject, SoftwareKeys};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use support::{fixtures_dir, genesis_hash, load, unhex32};

const FILE: &str = "r9-vectors-mailbox-calls";
const ACCOUNT: &str = "acct-test-1";
const CONNECTION: &str = "conn-1";
const T0: u64 = 1_793_620_800_000;
const MINUTE: u64 = 60_000;
const HOUR: u64 = 60 * MINUTE;
/// §11.4's bound, which `heads` keeps.
const HEADS_MAX_BYTES: usize = 256 * 1024;

/// SHA-256 of `enc(["atem-r9-test-ikm", "mailbox-calls " + label])`: the
/// ephemerals, ids and seed of this file.
fn derived(label: &str) -> [u8; 32] {
    Sha256::digest(enc(&[
        b"atem-r9-test-ikm",
        format!("mailbox-calls {label}").as_bytes(),
    ]))
    .into()
}

/// A lowercase UUID v4 from `derived(label)`.
fn uuid4(label: &str) -> String {
    let mut b = derived(label);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex(&b[..16]);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

fn seed() -> [u8; 32] {
    derived("seed")
}

fn s<'a>(v: &'a Value, field: &str) -> &'a str {
    v[field]
        .as_str()
        .unwrap_or_else(|| panic!("{field} is not a string in {v}"))
}

fn u(v: &Value, field: &str) -> u64 {
    v[field]
        .as_u64()
        .unwrap_or_else(|| panic!("{field} is not a number in {v}"))
}

fn text(value: &Value) -> String {
    value.to_string()
}

// ------------------------------------------------------------ objects

/// The hosts' keys of `r9-vectors-keys`: each host signs with its
/// `host_key`; objects are sealed to `host-a-enc-1` or `host-b-enc-1`.
struct Keys {
    provider: SoftwareKeys,
}

impl Keys {
    fn load() -> Self {
        let keys = load("r9-vectors-keys")["keys"].clone();
        let mut provider = SoftwareKeys::new();
        for host in ["host-a", "host-b", "host-evil"] {
            let secret = unhex32(s(&keys[host]["host_key"], "secret_hex"));
            provider.insert_ed25519(KeyId::new(host), &secret);
        }
        for enc in ["host-a-enc-1", "host-b-enc-1"] {
            let secret = unhex32(s(&keys[enc]["enc"], "secret_hex"));
            provider.insert_x25519(KeyId::new(enc), &secret);
        }
        // Natives' device-list keys (designs/offline-tasks.md §1.3), and a
        // service's.
        for device in NATIVE_SIGNERS {
            let auth = &keys[device]["auth"];
            let secret = unhex32(s(auth, "secret_hex"));
            match s(auth, "alg") {
                "p256" => provider.insert_p256(KeyId::new(device), &secret).unwrap(),
                _ => provider.insert_ed25519(KeyId::new(device), &secret),
            }
        }
        Keys { provider }
    }

    fn public(&self, id: &str) -> atem_client::PublicKey {
        self.provider.public_key(&KeyId::new(id)).unwrap()
    }
}

/// The devices whose objects the file's native puts carry.
const NATIVE_SIGNERS: [&str; 5] = [
    "dev-phone",
    "dev-desk",
    "dev-evil",
    "dev-newmac",
    "svc-discord",
];

/// One object of the file: who sends it, to whom, its id's label and the
/// label of its sealed part (the ephemeral and the plaintext's ids), and a
/// change of its fields.
struct Spec {
    label: &'static str,
    note: &'static str,
    from: &'static str,
    to: (&'static str, u64),
    id: &'static str,
    seal: &'static str,
    edit: fn(&mut MailFields),
}

fn no_edit(_: &mut MailFields) {}

const SPECS: &[Spec] = &[
    Spec {
        label: "o1",
        note: "a cancel envelope from host-a to host-b",
        from: "host-a",
        to: ("host-b", 1),
        id: "o1",
        seal: "o1",
        edit: no_edit,
    },
    Spec {
        label: "o2",
        note: "another of host-a's envelopes to host-b",
        from: "host-a",
        to: ("host-b", 1),
        id: "o2",
        seal: "o2",
        edit: no_edit,
    },
    Spec {
        label: "o3",
        note: "another of host-a's envelopes to host-b",
        from: "host-a",
        to: ("host-b", 1),
        id: "o3",
        seal: "o3",
        edit: no_edit,
    },
    Spec {
        label: "o4",
        note: "another of host-a's envelopes to host-b",
        from: "host-a",
        to: ("host-b", 1),
        id: "o4",
        seal: "o4",
        edit: no_edit,
    },
    Spec {
        label: "o5",
        note: "another of host-a's envelopes to host-b",
        from: "host-a",
        to: ("host-b", 1),
        id: "o5",
        seal: "o5",
        edit: no_edit,
    },
    Spec {
        label: "o1_other",
        note: "o1's id from host-a with another sealed part: other bytes under o1's key",
        from: "host-a",
        to: ("host-b", 1),
        id: "o1",
        seal: "o1 other",
        edit: no_edit,
    },
    Spec {
        label: "o1_resigned",
        note: "o1's sealed part signed again at a newer head (signed_at_head.seq 11): other bytes under o1's key",
        from: "host-a",
        to: ("host-b", 1),
        id: "o1",
        seal: "o1",
        edit: |f| f.signed_at_head.seq = 11,
    },
    Spec {
        label: "e1",
        note: "an envelope from host-evil, a current host of the account, to host-b",
        from: "host-evil",
        to: ("host-b", 1),
        id: "e1",
        seal: "e1",
        edit: no_edit,
    },
    Spec {
        label: "e2",
        note: "another of host-evil's envelopes to host-b",
        from: "host-evil",
        to: ("host-b", 1),
        id: "e2",
        seal: "e2",
        edit: no_edit,
    },
    Spec {
        label: "e_o1",
        note: "host-evil's envelope to host-b with o1's id: another sender's key",
        from: "host-evil",
        to: ("host-b", 1),
        id: "o1",
        seal: "e o1",
        edit: no_edit,
    },
    Spec {
        label: "e_to_a",
        note: "host-evil's envelope to host-a",
        from: "host-evil",
        to: ("host-a", 1),
        id: "e3",
        seal: "e3",
        edit: no_edit,
    },
    Spec {
        label: "r1",
        note: "an atem-result from host-b to host-a: a refusal of o1",
        from: "host-b",
        to: ("host-a", 1),
        id: "r1",
        seal: "r1",
        edit: no_edit,
    },
    Spec {
        label: "short",
        note: "host-a to host-b, expiring 10 minutes after its created_at",
        from: "host-a",
        to: ("host-b", 1),
        id: "short",
        seal: "short",
        edit: |f| f.expires_at = T0 + 10 * MINUTE,
    },
    Spec {
        label: "day",
        note: "host-a to host-b, expiring exactly 24 hours after its created_at",
        from: "host-a",
        to: ("host-b", 1),
        id: "day",
        seal: "day",
        edit: |f| f.expires_at = T0 + MAX_LIFETIME_MS,
    },
    Spec {
        label: "long",
        note: "host-a to host-b, expiring 24 hours and 1 ms after its created_at",
        from: "host-a",
        to: ("host-b", 1),
        id: "long",
        seal: "long",
        edit: |f| f.expires_at = T0 + MAX_LIFETIME_MS + 1,
    },
    Spec {
        label: "equal",
        note: "host-a to host-b, expires_at equal to created_at (2 hours ahead)",
        from: "host-a",
        to: ("host-b", 1),
        id: "equal",
        seal: "equal",
        edit: |f| {
            f.created_at = T0 + 2 * HOUR;
            f.expires_at = T0 + 2 * HOUR;
        },
    },
    Spec {
        label: "before",
        note: "host-a to host-b, expires_at an hour before created_at",
        from: "host-a",
        to: ("host-b", 1),
        id: "before",
        seal: "before",
        edit: |f| {
            f.created_at = T0 + 2 * HOUR;
            f.expires_at = T0 + HOUR;
        },
    },
    Spec {
        label: "other_account",
        note: "host-a to host-b, naming another account",
        from: "host-a",
        to: ("host-b", 1),
        id: "other account",
        seal: "other account",
        edit: |f| f.account_id = "acct-test-2".into(),
    },
    Spec {
        label: "other_root",
        note: "host-a to host-b, naming another genesis",
        from: "host-a",
        to: ("host-b", 1),
        id: "other root",
        seal: "other root",
        edit: |f| f.genesis_hash = Hash32([0x33; 32]),
    },
    Spec {
        label: "to_b2",
        note: "host-a to host-b at generation 2, which isn't current",
        from: "host-a",
        to: ("host-b", 2),
        id: "to b2",
        seal: "to b2",
        edit: no_edit,
    },
    Spec {
        label: "to_z",
        note: "host-a to host-z, no host of the account",
        from: "host-a",
        to: ("host-z", 1),
        id: "to z",
        seal: "to z",
        edit: no_edit,
    },
    Spec {
        label: "sender_gen_2",
        note: "host-a to host-b, its body naming host-a at generation 2",
        from: "host-a",
        to: ("host-b", 1),
        id: "sender gen 2",
        seal: "sender gen 2",
        edit: |f| f.sender.host_trust_gen = 2,
    },
];

fn head() -> Head {
    Head {
        seq: 10,
        hash: Hash32(derived("signed_at_head")),
    }
}

fn make(keys: &Keys, spec: &Spec) -> SignedObject {
    let enc_name = if spec.to.0 == "host-a" {
        "host-a-enc-1"
    } else {
        "host-b-enc-1"
    };
    let enc_pub = keys.provider.public_key(&KeyId::new(enc_name)).unwrap();
    let mut fields = MailFields {
        account_id: ACCOUNT.into(),
        genesis_hash: genesis_hash(),
        sender: HostRef {
            host_id: spec.from.into(),
            host_trust_gen: 1,
        },
        recipient: HostRef {
            host_id: spec.to.0.into(),
            host_trust_gen: spec.to.1,
        },
        enc_kid: enc_kid(&enc_pub).unwrap(),
        id: uuid4(&format!("id {}", spec.id)),
        created_at: T0,
        expires_at: T0 + HOUR,
        signed_at_head: head(),
        item: (spec.label != "r1").then(|| MailItem {
            kind: Kind::Task,
            project_id: uuid4("project"),
        }),
    };
    (spec.edit)(&mut fields);
    let signer = KeyId::new(spec.from);
    let ikm = derived(&format!("seal {}", spec.seal));
    if spec.label == "r1" {
        let reason = Some(Reason::NotAccepted);
        let receipt =
            Receipt::new(&uuid4("id o1"), Status::Cancelled, reason, T0, 1, None).unwrap();
        seal_result_with_ikm(&keys.provider, &signer, &fields, &receipt, &enc_pub, &ikm)
    } else {
        let plain = EnvelopePlain::Cancel {
            id: uuid4(&format!("task {}", spec.seal)),
        };
        seal_envelope_with_ikm(&keys.provider, &signer, &fields, &plain, &enc_pub, &ikm)
    }
    .unwrap()
}

/// Every object, by label.
struct Objects(
    Vec<(&'static str, &'static str, SignedObject)>,
    /// Natives' objects: label, note, object, the key that signed it.
    Vec<(String, String, SignedObject, String)>,
);

impl Objects {
    fn make() -> Self {
        let keys = Keys::load();
        Objects(
            SPECS
                .iter()
                .map(|spec| (spec.label, spec.note, make(&keys, spec)))
                .collect(),
            native_objects(&keys),
        )
    }

    fn get(&self, label: &str) -> &SignedObject {
        self.0
            .iter()
            .find(|(l, _, _)| *l == label)
            .map(|(_, _, o)| o)
            .or_else(|| {
                self.1
                    .iter()
                    .find(|(l, ..)| l == label)
                    .map(|(_, _, o, _)| o)
            })
            .unwrap_or_else(|| panic!("no object {label}"))
    }

    fn native_file(&self) -> Value {
        Value::Array(
            self.1
                .iter()
                .map(|(label, note, object, signer)| {
                    json!({
                        "label": label,
                        "note": note,
                        "signed_with": format!("{signer}/auth"),
                        "object": object.to_json(),
                        "object_hash": object_hash(object).to_hex(),
                        "bytes": object.to_json().to_string().len(),
                    })
                })
                .collect(),
        )
    }

    fn file(&self) -> Value {
        Value::Array(
            self.0
                .iter()
                .map(|(label, note, object)| {
                    json!({
                        "label": label,
                        "note": note,
                        "object": object.to_json(),
                        "object_hash": object_hash(object).to_hex(),
                        "bytes": object.to_json().to_string().len(),
                    })
                })
                .collect(),
        )
    }
}

// ------------------------------------------------- natives' objects

/// A native's object to `to`: `len` bytes sealed (the Station reads the body
/// only; a small one is a stop's size, at most 4 KiB as received), body id
/// `uuid4("id " + id)`, sealed from `derived("seal " + seal)`, `edit`
/// applied to its fields.
fn native_object(
    keys: &Keys,
    from: &str,
    to: (&str, u64),
    id: &str,
    seal: &str,
    len: usize,
    edit: impl FnOnce(&mut NativeFields),
) -> SignedObject {
    let enc_name = if to.0 == "host-a" {
        "host-a-enc-1"
    } else {
        "host-b-enc-1"
    };
    let enc_pub = keys.public(enc_name);
    let mut fields = NativeFields {
        account_id: ACCOUNT.into(),
        genesis_hash: genesis_hash(),
        device_id: from.into(),
        recipient: HostRef {
            host_id: to.0.into(),
            host_trust_gen: to.1,
        },
        enc_kid: enc_kid(&enc_pub).unwrap(),
        id: uuid4(&format!("id {id}")),
        created_at: T0,
        expires_at: T0 + HOUR,
        signed_at_head: head(),
    };
    edit(&mut fields);
    let sealed = atem_client::hpke::seal_with_ikm(
        enc_pub.as_32().unwrap(),
        &atem_client::host_mail::native_seal_info(&fields),
        b"",
        "a".repeat(len).as_bytes(),
        &derived(&format!("seal {seal}")),
    )
    .unwrap();
    let body = atem_client::host_mail::NativeBody {
        fields,
        sealed_hash: sealed.hash(),
    };
    SignedObject::sign(&keys.provider, &KeyId::new(from), body.to_value())
        .unwrap()
        .with_sealed(atem_client::signed::SealedPart {
            enc: sealed.enc.to_vec(),
            ct: sealed.ct,
        })
}

/// What a small object seals.
const SMALL_TEXT: usize = 80;
/// How many tasks to each host the reserve scenarios use.
const LARGE_TO_B: usize = 16;
const LARGE_TO_A: usize = 8;

/// A native's task to `to` (body id `uuid4("id " + id)`, sealed from
/// `derived("seal " + seal)`), as the builder seals it: padded so its
/// object, as a put carries it, is over 4 KiB (review of row 2).
fn native_task(keys: &Keys, from: &str, to: (&str, u64), id: &str, seal: &str) -> SignedObject {
    use atem_client::session::host_work::WorkTask;
    use atem_client::session::items::{Aim, Target};
    let enc_name = if to.0 == "host-a" {
        "host-a-enc-1"
    } else {
        "host-b-enc-1"
    };
    let enc_pub = keys.public(enc_name);
    let fields = NativeFields {
        account_id: ACCOUNT.into(),
        genesis_hash: genesis_hash(),
        device_id: from.into(),
        recipient: HostRef {
            host_id: to.0.into(),
            host_trust_gen: to.1,
        },
        enc_kid: enc_kid(&enc_pub).unwrap(),
        id: uuid4(&format!("id {id}")),
        created_at: T0,
        expires_at: T0 + HOUR,
        signed_at_head: head(),
    };
    let host = fields.host_target();
    let plain = NativePlain::Task {
        task: WorkTask {
            task_id: uuid4(&format!("task {seal}")),
            workflow_id: uuid4(&format!("workflow {seal}")),
            target: Target::new(
                host.clone(),
                Aim::Session {
                    session_id: "ses-ab23cd45ef67".into(),
                    process_gen: uuid4("process"),
                },
            )
            .unwrap(),
            expires_at: fields.expires_at,
            prompt: "Fix the failing test".into(),
            context: vec![],
            attachments: vec![],
            mark: None,
        },
        host,
    };
    seal_native_envelope_with_ikm(
        &keys.provider,
        &KeyId::new(from),
        &fields,
        &plain,
        &enc_pub,
        &derived(&format!("seal {seal}")),
    )
    .unwrap()
}

/// A small object from dev-phone to host-b of exactly `bytes` as a put
/// carries it: its plaintext's length and the head it names (the Station
/// reads neither) chosen by the size's arithmetic, then sealed once.
fn stop_of(keys: &Keys, label: &str, bytes: u64) -> SignedObject {
    let b64 = |n: u64| (4 * n).div_ceil(3);
    let len_of = |object: &SignedObject| object.to_json().to_string().len() as u64;
    for seq in [9, 90, 900, 9000] {
        let at = |text: usize| {
            native_object(keys, "dev-phone", ("host-b", 1), label, label, text, |f| {
                f.signed_at_head.seq = seq
            })
        };
        let base = at(2000);
        let ct = |text: u64| b64(base.sealed().unwrap().ct.len() as u64 - 2000 + text);
        if let Some(text) = (2000..3200u64).find(|t| len_of(&base) - ct(2000) + ct(*t) == bytes) {
            let object = at(text as usize);
            assert_eq!(len_of(&object), bytes, "{label}");
            return object;
        }
    }
    panic!("no stop of {bytes} bytes")
}

fn native_objects(keys: &Keys) -> Vec<(String, String, SignedObject, String)> {
    let b = ("host-b", 1);
    let mut out: Vec<(String, String, SignedObject, String)> = Vec::new();
    let mut add = |label: &str, note: &str, object: SignedObject, signer: &str| {
        out.push((label.into(), note.into(), object, signer.into()))
    };
    let small = |from: &str, id: &str, seal: &str| {
        native_object(keys, from, b, id, seal, SMALL_TEXT, |_| {})
    };
    for n in 1..=4 {
        add(
            &format!("n{n}"),
            "a small object (a stop's size) from dev-phone to host-b",
            small("dev-phone", &format!("n{n}"), &format!("n{n}")),
            "dev-phone",
        );
    }
    add(
        "n1_other",
        "n1's id from dev-phone with another sealed part: other bytes under n1's key",
        small("dev-phone", "n1", "n1 other"),
        "dev-phone",
    );
    add(
        "d1",
        "dev-desk's (Ed25519) object to host-b with n1's id: another device's key",
        small("dev-desk", "n1", "d1"),
        "dev-desk",
    );
    add(
        "evil1",
        "an object signed by dev-evil, no native of the Station's",
        small("dev-evil", "evil1", "evil1"),
        "dev-evil",
    );
    add(
        "svc1",
        "an object signed by svc-discord, a service member, not a native",
        small("svc-discord", "svc1", "svc1"),
        "svc-discord",
    );
    add(
        "newmac1",
        "an object signed by dev-newmac (a recovery_add's subject in r9-vectors-native-envelope)",
        small("dev-newmac", "newmac1", "newmac1"),
        "dev-newmac",
    );
    let n1 = small("dev-phone", "n1", "n1");
    let body = atem_client::host_mail::NativeBody::from_object(&n1).unwrap();
    let forged = SignedObject::sign(&keys.provider, &KeyId::new("dev-desk"), body.to_value())
        .unwrap()
        .with_sealed(n1.sealed().unwrap().clone());
    add(
        "n_forged",
        "n1's body (sender dev-phone) signed by dev-desk: not its sender's signature",
        forged,
        "dev-desk",
    );
    let mut sealed = n1.sealed().unwrap().clone();
    sealed.ct[3] ^= 1;
    add(
        "n_tampered",
        "n1 with a byte of its ciphertext changed after signing: no copy of the sender's (sealed_hash doesn't name it)",
        n1.clone().with_sealed(sealed),
        "dev-phone",
    );
    type Edit = fn(&mut NativeFields);
    let edited: [(&str, &str, Edit); 5] = [
        (
            "n_to_b2",
            "dev-phone to host-b at generation 2, which isn't current",
            |f| f.recipient.host_trust_gen = 2,
        ),
        (
            "n_to_z",
            "dev-phone to host-z, no host of the account",
            |f| f.recipient.host_id = "host-z".into(),
        ),
        (
            "n_other_account",
            "dev-phone to host-b, naming another account",
            |f| f.account_id = "acct-test-2".into(),
        ),
        (
            "n_short",
            "dev-phone to host-b, expiring 10 minutes after its created_at",
            |f| f.expires_at = T0 + 10 * MINUTE,
        ),
        (
            "n_long",
            "dev-phone to host-b, expiring 24 hours and 1 ms after its created_at (no builder seals it)",
            |f| f.expires_at = T0 + MAX_LIFETIME_MS + 1,
        ),
    ];
    for (label, note, edit) in edited {
        let object = native_object(keys, "dev-phone", b, label, label, SMALL_TEXT, edit);
        add(label, note, object, "dev-phone");
    }
    add(
        "n_to_a",
        "a small object from dev-phone to host-a",
        native_object(
            keys,
            "dev-phone",
            ("host-a", 1),
            "n to a",
            "n to a",
            SMALL_TEXT,
            |_| {},
        ),
        "dev-phone",
    );
    for i in 1..=LARGE_TO_B {
        add(
            &format!("big{i}"),
            "a task from dev-phone to host-b, as the builder seals it: padded over 4 KiB",
            native_task(keys, "dev-phone", b, &format!("big{i}"), &format!("big{i}")),
            "dev-phone",
        );
    }
    add(
        "stop_4096",
        "an object from dev-phone to host-b of exactly 4,096 bytes as received: at most 4 KiB",
        stop_of(keys, "stop 4096", RESERVED_OBJECT_BYTES),
        "dev-phone",
    );
    add(
        "stop_4097",
        "an object from dev-phone to host-b of exactly 4,097 bytes as received: one byte over the line, large whatever it carries",
        stop_of(keys, "stop 4097", RESERVED_OBJECT_BYTES + 1),
        "dev-phone",
    );
    for i in 1..=LARGE_TO_A {
        add(
            &format!("big_a{i}"),
            "a task from dev-phone to host-a, as the builder seals it: padded over 4 KiB",
            native_task(
                keys,
                "dev-phone",
                ("host-a", 1),
                &format!("big a{i}"),
                &format!("big a{i}"),
            ),
            "dev-phone",
        );
    }
    out
}

/// The object as a page or a put writes it, with its keys in another order
/// and spaces: the same object (`object_hash` is of its canonical form).
fn respaced(object: &SignedObject) -> String {
    let wire = object.to_json();
    let mut parts = Vec::new();
    for key in ["sig", "ct", "body", "enc"] {
        parts.push(format!("\n  \"{key}\" : {}", wire[key]));
    }
    format!("{{{} }}", parts.join(" ,"))
}

// --------------------------------------------------------------- calls

const R1: &str = "55aa5bab-e253-4b6c-a83f-c86e6b028aa1";
const R2: &str = "3e9fd05f-183e-4b70-be0e-3ffa66120f48";
const R3: &str = "e5df8ab5-b35a-40f6-8536-8e17b8634743";
const MAILBOX: &str = "9d2f6c1e-3b4a-4c5d-8e6f-7a8b9c0d1e2f";
const NATIVE_MAILBOX: &str = "4c3b2a19-8d7e-4f60-9a1b-2c3d4e5f6071";

/// A valid message: its name, `op`, who reads it, a note, its fields and
/// the message the builders make from them.
fn call_case(name: &str, direction: &str, note: &str, fields: Value, wire: Value) -> Value {
    json!({
        "name": name,
        "op": wire["op"],
        "direction": direction,
        "note": note,
        "fields": fields,
        "wire": text(&wire),
    })
}

fn calls(objects: &Objects) -> Vec<Value> {
    let o1 = objects.get("o1");
    let r1 = objects.get("r1");
    let id = |label: &str| s(&objects.get(label).to_json()["body"], "id").to_owned();
    let mut out = Vec::new();
    for (name, object, note) in [
        (
            "mailbox_put",
            o1,
            "host-a puts its cancel envelope to host-b; request_id names this call (a fresh lowercase UUID v4 for every call)",
        ),
        (
            "mailbox_put_result",
            r1,
            "host-b puts an atem-result to host-a: the Station takes both kinds, reading the body only",
        ),
    ] {
        let put = MailboxPut::new(R1, object.clone());
        out.push(call_case(
            name,
            "to_station",
            note,
            json!({"request_id": R1, "object": object.to_json()}),
            put.to_json().unwrap(),
        ));
    }
    for (name, online, note) in [
        (
            "mailbox_stored",
            true,
            "the put is durably stored in host-b's mailbox (also the answer to a put of the same object, already stored); host-b has a link to the Station now",
        ),
        (
            "mailbox_stored_recipient_offline",
            false,
            "the same while host-b has none: the sender shows it Relayed, `host-b is offline`",
        ),
    ] {
        let stored = MailboxStored {
            request_id: R1.into(),
            id: id("o1"),
            online,
        };
        out.push(call_case(
            name,
            "to_host",
            note,
            json!({"request_id": R1, "id": id("o1"), "online": online}),
            stored.to_json().unwrap(),
        ));
    }
    for code in PutRefusal::ALL {
        let refused = MailboxPutRefused {
            request_id: R1.into(),
            id: id("o1"),
            code,
        };
        out.push(call_case(
            &format!("mailbox_put_refused_{}", code.code()),
            "to_host",
            "a refusal naming the put: its request_id and its object's id",
            json!({"request_id": R1, "id": id("o1"), "code": code.code()}),
            refused.to_json().unwrap(),
        ));
    }
    let sync = MailboxSync {
        request_id: R2.into(),
        mailbox_id: MAILBOX.into(),
        after: 9,
    };
    out.push(call_case(
        "mailbox_sync",
        "to_station",
        "host-b reads its own mailbox, the one the last heads announced, after position 9",
        json!({"request_id": R2, "mailbox_id": MAILBOX, "after": 9}),
        sync.to_json().unwrap(),
    ));
    let page = |after: u64, head: u64, through: u64, entries: Vec<(u64, &SignedObject)>| {
        MailboxSyncResult {
            request_id: R2.into(),
            mailbox_id: MAILBOX.into(),
            after,
            head,
            through,
            objects: entries
                .iter()
                .map(|(position, object)| MailboxEntry::new(*position, object))
                .collect(),
        }
    };
    for (name, note, page) in [
        (
            "mailbox_sync_result",
            "position 10 holds no object (done or expired), 11 holds o1: the cursor moves to 11, through",
            page(9, 12, 11, vec![(11, o1)]),
        ),
        (
            "mailbox_sync_result_read_to_the_head",
            "nothing after 12: objects empty, through the head",
            page(12, 12, 12, vec![]),
        ),
        (
            "mailbox_sync_result_reset",
            "the mailbox went back under the same id: head 3 below after 12, no objects, through equal to head",
            page(12, 3, 3, vec![]),
        ),
    ] {
        let fields = json!({
            "request_id": R2,
            "mailbox_id": MAILBOX,
            "after": page.after,
            "head": page.head,
            "through": page.through,
            "objects": page.objects.iter()
                .map(|e| json!({"position": e.position, "object": e.raw()}))
                .collect::<Vec<_>>(),
        });
        out.push(call_case(
            name,
            "to_host",
            note,
            fields,
            page.to_json().unwrap(),
        ));
    }
    let done = MailboxDone {
        request_id: R3.into(),
        mailbox_id: MAILBOX.into(),
        position: 11,
    };
    out.push(call_case(
        "mailbox_done",
        "to_station",
        "host-b is through with the object at position 11 of its own mailbox",
        json!({"request_id": R3, "mailbox_id": MAILBOX, "position": 11}),
        done.to_json().unwrap(),
    ));
    let done_result = MailboxDoneResult {
        request_id: R3.into(),
        mailbox_id: MAILBOX.into(),
        position: 11,
    };
    out.push(call_case(
        "mailbox_done_result",
        "to_host",
        "the done, echoed; the same when nothing was there",
        json!({"request_id": R3, "mailbox_id": MAILBOX, "position": 11}),
        done_result.to_json().unwrap(),
    ));
    for call in [MailboxRefusedCall::Sync, MailboxRefusedCall::Done] {
        let refused = MailboxCallRefused {
            call,
            code: RefusalCode::Forbidden,
            mailbox_id: None,
        };
        out.push(call_case(
            call.op(),
            "to_host",
            "exactly code forbidden, naming a call kind, never a request",
            json!({"code": "forbidden"}),
            refused.to_json().unwrap(),
        ));
    }
    for call in [MailboxRefusedCall::Sync, MailboxRefusedCall::Done] {
        let refused = MailboxCallRefused {
            call,
            code: RefusalCode::Forbidden,
            mailbox_id: Some(MAILBOX.into()),
        };
        out.push(call_case(
            &format!("{}_mailbox_id", call.op()),
            "to_host",
            "the refused call's mailbox_id echoed (optional; Atem's proposal 1, agreed by Astation, #120 7808168877: only toward a host that announced host.native_mail), never a request",
            json!({"code": "forbidden", "mailbox_id": MAILBOX}),
            refused.to_json().unwrap(),
        ));
    }
    out
}

/// A call's message from its fields, by the builders.
fn build(op: &str, f: &Value) -> Value {
    let object = |v: &Value| SignedObject::parse(text(v).as_bytes()).unwrap();
    match op {
        "mailbox_put" => MailboxPut::new(s(f, "request_id"), object(&f["object"])).to_json(),
        "mailbox_stored" => MailboxStored {
            request_id: s(f, "request_id").into(),
            id: s(f, "id").into(),
            online: f["online"].as_bool().unwrap(),
        }
        .to_json(),
        "mailbox_put_refused" => MailboxPutRefused {
            request_id: s(f, "request_id").into(),
            id: s(f, "id").into(),
            code: PutRefusal::from_code(s(f, "code")).unwrap(),
        }
        .to_json(),
        "mailbox_sync" => MailboxSync {
            request_id: s(f, "request_id").into(),
            mailbox_id: s(f, "mailbox_id").into(),
            after: u(f, "after"),
        }
        .to_json(),
        "mailbox_sync_result" => MailboxSyncResult {
            request_id: s(f, "request_id").into(),
            mailbox_id: s(f, "mailbox_id").into(),
            after: u(f, "after"),
            head: u(f, "head"),
            through: u(f, "through"),
            objects: f["objects"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| MailboxEntry::new(u(e, "position"), &object(&e["object"])))
                .collect(),
        }
        .to_json(),
        "mailbox_done" => MailboxDone {
            request_id: s(f, "request_id").into(),
            mailbox_id: s(f, "mailbox_id").into(),
            position: u(f, "position"),
        }
        .to_json(),
        "mailbox_done_result" => MailboxDoneResult {
            request_id: s(f, "request_id").into(),
            mailbox_id: s(f, "mailbox_id").into(),
            position: u(f, "position"),
        }
        .to_json(),
        refused => MailboxCallRefused {
            call: [MailboxRefusedCall::Sync, MailboxRefusedCall::Done]
                .into_iter()
                .find(|c| c.op() == refused)
                .unwrap_or_else(|| panic!("no builder for {refused}")),
            code: RefusalCode::from_code(s(f, "code")).unwrap(),
            mailbox_id: f
                .get("mailbox_id")
                .map(|id| id.as_str().unwrap().to_owned()),
        }
        .to_json(),
    }
    .unwrap()
}

/// What a message reads as, in the file's `fields` form.
fn describe_to_station(m: &MailboxToStation) -> Value {
    match m {
        MailboxToStation::Put(p) => {
            json!({"request_id": p.request_id, "object": p.object().to_json()})
        }
        MailboxToStation::Sync(c) => {
            json!({"request_id": c.request_id, "mailbox_id": c.mailbox_id, "after": c.after})
        }
        MailboxToStation::Done(d) => {
            json!({"request_id": d.request_id, "mailbox_id": d.mailbox_id, "position": d.position})
        }
    }
}

fn describe_to_host(m: &MailboxToHost) -> Value {
    match m {
        MailboxToHost::Stored(a) => {
            json!({"request_id": a.request_id, "id": a.id, "online": a.online})
        }
        MailboxToHost::PutRefused(a) => {
            json!({"request_id": a.request_id, "id": a.id, "code": a.code.code()})
        }
        MailboxToHost::SyncResult(p) => json!({
            "request_id": p.request_id,
            "mailbox_id": p.mailbox_id,
            "after": p.after,
            "head": p.head,
            "through": p.through,
            "objects": p.objects.iter()
                .map(|e| json!({"position": e.position, "object": e.raw()}))
                .collect::<Vec<_>>(),
        }),
        MailboxToHost::DoneResult(d) => {
            json!({"request_id": d.request_id, "mailbox_id": d.mailbox_id, "position": d.position})
        }
        MailboxToHost::SyncRefused { code, mailbox_id }
        | MailboxToHost::DoneRefused { code, mailbox_id } => match mailbox_id {
            Some(id) => json!({"code": code.code(), "mailbox_id": id}),
            None => json!({"code": code.code()}),
        },
    }
}

/// The reader `direction` names, and what it reads.
fn read(direction: &str, bytes: &[u8]) -> Result<Value, RelayError> {
    match direction {
        "to_station" => MailboxToStation::decode(bytes).map(|m| describe_to_station(&m)),
        "to_host" => MailboxToHost::decode(bytes).map(|m| describe_to_host(&m)),
        other => panic!("no reader {other}"),
    }
}

// ------------------------------------------------------------- invalid

/// A text of `bytes` bytes: `prefix`, `count` times `fill`, `suffix`.
fn fill_recipe(prefix: &str, fill: &str, count: usize, suffix: &str) -> Value {
    let bytes = prefix.len() + fill.len() * count + suffix.len();
    json!({"prefix": prefix, "fill": fill, "count": count, "suffix": suffix, "bytes": bytes})
}

fn from_recipe(recipe: &Value) -> String {
    format!(
        "{}{}{}",
        s(recipe, "prefix"),
        s(recipe, "fill").repeat(u(recipe, "count") as usize),
        s(recipe, "suffix")
    )
}

/// A put of `o1` whose object, as received, is exactly `object_len` bytes:
/// its `ct` a run of `A`s (zero bytes in base64url), after `inner` spaces
/// following the object's opening brace (one more when a run of the length
/// left isn't base64url), the message padded with spaces after it to `total`
/// bytes. The object's compact JSON is `object_len` less those spaces.
fn big_put(
    objects: &Objects,
    request_id: &str,
    object_len: usize,
    inner: usize,
    total: usize,
) -> Value {
    let mut object = objects.get("o1").to_json();
    object["ct"] = json!("@");
    let object_text = text(&object);
    let (o_prefix, o_suffix) = object_text.split_once('@').unwrap();
    let mut inner = inner;
    let mut count = object_len - inner - o_prefix.len() - o_suffix.len();
    if count % 4 == 1 {
        count -= 1;
        inner += 1;
    }
    let head = format!("{{\"object\":{{{}{}", " ".repeat(inner), &o_prefix[1..]);
    let tail = format!(
        "{o_suffix},\"op\":\"mailbox_put\",\"request_id\":\"{request_id}\",\"type\":\"relay\"}}"
    );
    let pad = total - head.len() - count - tail.len();
    let recipe = fill_recipe(&head, "A", count, &format!("{tail}{}", " ".repeat(pad)));
    let wire = from_recipe(&recipe);
    assert_eq!(wire.len(), total);
    let value: Value = serde_json::from_str(&wire).unwrap();
    assert_eq!(text(&value["object"]).len(), object_len - inner, "compact");
    recipe
}

fn invalid_case(name: &str, op: &str, reader: &str, code: &str, wire: String) -> Value {
    json!({"name": name, "op": op, "reader": reader, "code": code, "wire": wire})
}

fn invalid(objects: &Objects, calls: &[Value]) -> Vec<Value> {
    let wire_of = |name: &str| -> Value {
        let case = calls.iter().find(|c| c["name"] == name).unwrap();
        serde_json::from_str(s(case, "wire")).unwrap()
    };
    let changed = |name: &str, edit: &dyn Fn(&mut Value)| -> String {
        let mut wire = wire_of(name);
        edit(&mut wire);
        text(&wire)
    };
    let mut out = Vec::new();
    let mut add = |name: &str, op: &str, reader: &str, code: &str, wire: String| {
        out.push(invalid_case(name, op, reader, code, wire));
    };
    let v5 = "80160896-4fcd-5e6e-adac-98bac5497321";
    let put = "mailbox_put";
    let st = "to_station";
    let ho = "to_host";
    // mailbox_put
    add(
        "put_unknown_field",
        put,
        st,
        "unknown_field",
        changed(put, &|w| w["extra"] = json!(1)),
    );
    add(
        "put_request_id_missing",
        put,
        st,
        "malformed",
        changed(put, &|w| {
            w.as_object_mut().unwrap().remove("request_id");
        }),
    );
    add(
        "put_request_id_null",
        put,
        st,
        "malformed",
        changed(put, &|w| w["request_id"] = Value::Null),
    );
    add(
        "put_request_id_upper_case",
        put,
        st,
        "malformed",
        changed(put, &|w| w["request_id"] = json!(R1.to_uppercase())),
    );
    add(
        "put_request_id_not_uuid_v4",
        put,
        st,
        "malformed",
        changed(put, &|w| w["request_id"] = json!(v5)),
    );
    add(
        "put_object_missing",
        put,
        st,
        "malformed",
        changed(put, &|w| {
            w.as_object_mut().unwrap().remove("object");
        }),
    );
    add(
        "put_object_not_an_object",
        put,
        st,
        "malformed",
        changed(put, &|w| w["object"] = json!("o1")),
    );
    add(
        "put_object_two_objects",
        put,
        st,
        "malformed",
        changed(put, &|w| {
            let o = w["object"].clone();
            w["object"] = json!([o.clone(), o]);
        }),
    );
    add(
        "put_object_without_its_sealed_part",
        put,
        st,
        "malformed",
        changed(put, &|w| {
            let o = w["object"].as_object_mut().unwrap();
            o.remove("enc");
            o.remove("ct");
        }),
    );
    add(
        "put_object_body_unknown_field",
        put,
        st,
        "malformed",
        changed(put, &|w| w["object"]["body"]["note"] = json!("x")),
    );
    add(
        "put_object_body_without_id",
        put,
        st,
        "malformed",
        changed(put, &|w| {
            w["object"]["body"].as_object_mut().unwrap().remove("id");
        }),
    );
    add(
        "put_object_of_another_type",
        put,
        st,
        "malformed",
        changed(put, &|w| {
            w["object"]["body"]["type"] = json!("atem-membership-entry")
        }),
    );
    add(
        "put_object_enc_31_bytes",
        put,
        st,
        "malformed",
        changed(put, &|w| {
            w["object"]["enc"] = json!(atem_client::encoding::b64u(&[7u8; 31]))
        }),
    );
    add(
        "put_object_ct_15_bytes",
        put,
        st,
        "malformed",
        changed(put, &|w| {
            w["object"]["ct"] = json!(atem_client::encoding::b64u(&[7u8; 15]))
        }),
    );
    add("put_duplicate_key", put, st, "not_strict", {
        let t = text(&wire_of(put));
        t.replacen("\"op\":", &format!("\"request_id\":\"{R2}\",\"op\":"), 1)
    });
    add(
        "put_not_a_relay_message",
        put,
        st,
        "wrong_message",
        changed(put, &|w| w["type"] = json!("session")),
    );
    add(
        "put_read_by_the_host",
        put,
        ho,
        "wrong_message",
        text(&wire_of(put)),
    );
    // mailbox_sync
    let sync = "mailbox_sync";
    add(
        "sync_unknown_field",
        sync,
        st,
        "unknown_field",
        changed(sync, &|w| w["extra"] = json!(1)),
    );
    add(
        "sync_after_missing",
        sync,
        st,
        "malformed",
        changed(sync, &|w| {
            w.as_object_mut().unwrap().remove("after");
        }),
    );
    add(
        "sync_after_negative",
        sync,
        st,
        "malformed",
        changed(sync, &|w| w["after"] = json!(-1)),
    );
    add(
        "sync_after_a_fraction",
        sync,
        st,
        "not_strict",
        text(&wire_of(sync)).replace("\"after\":9", "\"after\":9.0"),
    );
    add(
        "sync_after_unsafe",
        sync,
        st,
        "not_strict",
        text(&wire_of(sync)).replace("\"after\":9", "\"after\":9007199254740992"),
    );
    add(
        "sync_mailbox_id_upper_case",
        sync,
        st,
        "malformed",
        changed(sync, &|w| w["mailbox_id"] = json!(MAILBOX.to_uppercase())),
    );
    add(
        "sync_mailbox_id_not_a_uuid",
        sync,
        st,
        "malformed",
        changed(sync, &|w| w["mailbox_id"] = json!("mailbox-1")),
    );
    add(
        "sync_read_by_the_host",
        sync,
        ho,
        "wrong_message",
        text(&wire_of(sync)),
    );
    // mailbox_done
    let done = "mailbox_done";
    add(
        "done_unknown_field",
        done,
        st,
        "unknown_field",
        changed(done, &|w| w["extra"] = json!(1)),
    );
    add(
        "done_position_zero",
        done,
        st,
        "malformed",
        changed(done, &|w| w["position"] = json!(0)),
    );
    add(
        "done_position_missing",
        done,
        st,
        "malformed",
        changed(done, &|w| {
            w.as_object_mut().unwrap().remove("position");
        }),
    );
    // The Station's messages.
    let stored = "mailbox_stored";
    add(
        "stored_unknown_field",
        stored,
        ho,
        "unknown_field",
        changed(stored, &|w| w["extra"] = json!(1)),
    );
    add(
        "stored_id_missing",
        stored,
        ho,
        "malformed",
        changed(stored, &|w| {
            w.as_object_mut().unwrap().remove("id");
        }),
    );
    add(
        "stored_id_not_uuid_v4",
        stored,
        ho,
        "malformed",
        changed(stored, &|w| w["id"] = json!(v5)),
    );
    add(
        "stored_online_missing",
        stored,
        ho,
        "malformed",
        changed(stored, &|w| {
            w.as_object_mut().unwrap().remove("online");
        }),
    );
    add(
        "stored_online_not_a_bool",
        stored,
        ho,
        "malformed",
        changed(stored, &|w| w["online"] = json!(1)),
    );
    add(
        "stored_read_by_the_station",
        stored,
        st,
        "wrong_message",
        text(&wire_of(stored)),
    );
    let refused = "mailbox_put_refused_quota";
    add(
        "put_refused_code_unknown",
        "mailbox_put_refused",
        ho,
        "malformed",
        changed(refused, &|w| w["code"] = json!("busy")),
    );
    add(
        "put_refused_code_upper_case",
        "mailbox_put_refused",
        ho,
        "malformed",
        changed(refused, &|w| w["code"] = json!("Quota")),
    );
    add(
        "put_refused_id_missing",
        "mailbox_put_refused",
        ho,
        "malformed",
        changed(refused, &|w| {
            w.as_object_mut().unwrap().remove("id");
        }),
    );
    let page = "mailbox_sync_result";
    let op_page = "mailbox_sync_result";
    add(
        "page_unknown_field",
        op_page,
        ho,
        "unknown_field",
        changed(page, &|w| w["extra"] = json!(1)),
    );
    add(
        "page_two_objects",
        op_page,
        ho,
        "too_large",
        changed(page, &|w| {
            let item = w["objects"][0].clone();
            let mut first = item.clone();
            first["position"] = json!(10);
            w["objects"] = json!([first, item]);
        }),
    );
    add(
        "page_object_at_after",
        op_page,
        ho,
        "malformed",
        changed(page, &|w| w["objects"][0]["position"] = json!(9)),
    );
    add(
        "page_object_past_through",
        op_page,
        ho,
        "malformed",
        changed(page, &|w| w["objects"][0]["position"] = json!(12)),
    );
    add(
        "page_position_zero",
        op_page,
        ho,
        "malformed",
        changed(page, &|w| {
            w["after"] = json!(0);
            w["objects"][0]["position"] = json!(0);
        }),
    );
    add(
        "page_through_past_head",
        op_page,
        ho,
        "malformed",
        changed(page, &|w| {
            w["through"] = json!(13);
        }),
    );
    add(
        "page_through_below_after",
        op_page,
        ho,
        "malformed",
        changed(page, &|w| {
            w["through"] = json!(8);
            w["objects"] = json!([]);
        }),
    );
    add(
        "page_reset_through_not_head",
        op_page,
        ho,
        "malformed",
        changed("mailbox_sync_result_reset", &|w| w["through"] = json!(12)),
    );
    add(
        "page_reset_with_an_object",
        op_page,
        ho,
        "malformed",
        changed("mailbox_sync_result_reset", &|w| {
            w["objects"] = json!([{"position": 3, "object": objects.get("o1").to_json()}]);
        }),
    );
    add(
        "page_item_unknown_field",
        op_page,
        ho,
        "unknown_field",
        changed(page, &|w| w["objects"][0]["extra"] = json!(1)),
    );
    add(
        "page_item_without_object",
        op_page,
        ho,
        "malformed",
        changed(page, &|w| {
            w["objects"][0].as_object_mut().unwrap().remove("object");
        }),
    );
    add(
        "page_objects_missing",
        op_page,
        ho,
        "malformed",
        changed(page, &|w| {
            w.as_object_mut().unwrap().remove("objects");
        }),
    );
    add(
        "page_head_missing",
        op_page,
        ho,
        "malformed",
        changed(page, &|w| {
            w.as_object_mut().unwrap().remove("head");
        }),
    );
    add(
        "page_not_strict_inside_an_object",
        op_page,
        ho,
        "not_strict",
        {
            let t = text(&wire_of(page));
            t.replacen("\"sealed_hash\":", "\"v\":1,\"sealed_hash\":", 1)
        },
    );
    let done_result = "mailbox_done_result";
    add(
        "done_result_unknown_field",
        done_result,
        ho,
        "unknown_field",
        changed(done_result, &|w| w["extra"] = json!(1)),
    );
    add(
        "done_result_position_zero",
        done_result,
        ho,
        "malformed",
        changed(done_result, &|w| w["position"] = json!(0)),
    );
    let sync_refused = "mailbox_sync_refused";
    add(
        "sync_refused_names_a_request",
        sync_refused,
        ho,
        "unknown_field",
        changed(sync_refused, &|w| w["request_id"] = json!(R2)),
    );
    let echoed = "mailbox_sync_refused_mailbox_id";
    for (name, value) in [
        ("sync_refused_mailbox_id_null", json!(null)),
        ("sync_refused_mailbox_id_a_number", json!(1)),
        ("sync_refused_mailbox_id_empty", json!("")),
        (
            "sync_refused_mailbox_id_upper_case",
            json!(MAILBOX.to_uppercase()),
        ),
        ("sync_refused_mailbox_id_v5", json!(v5)),
    ] {
        add(
            name,
            sync_refused,
            ho,
            "malformed",
            changed(echoed, &|w| w["mailbox_id"] = value.clone()),
        );
    }
    add(
        "done_refused_mailbox_id_not_a_uuid",
        "mailbox_done_refused",
        ho,
        "malformed",
        changed("mailbox_done_refused_mailbox_id", &|w| {
            w["mailbox_id"] = json!("not-a-uuid")
        }),
    );
    add(
        "done_refused_names_a_position",
        "mailbox_done_refused",
        ho,
        "unknown_field",
        changed("mailbox_done_refused_mailbox_id", &|w| {
            w["position"] = json!(1)
        }),
    );
    add(
        "sync_refused_code_quota",
        sync_refused,
        ho,
        "malformed",
        changed(sync_refused, &|w| w["code"] = json!("quota")),
    );
    add(
        "done_refused_code_busy",
        "mailbox_done_refused",
        ho,
        "malformed",
        changed("mailbox_done_refused", &|w| w["code"] = json!("busy")),
    );
    add("not_json", put, st, "not_strict", "not json".into());
    out
}

/// The texts at and over the bounds, as recipes.
fn bounds(objects: &Objects) -> Vec<Value> {
    let max = MAX_MAILBOX_MESSAGE_BYTES;
    let served = MAX_SERVED_OBJECT_BYTES;
    let page_over = {
        let wire = MailboxDoneResult {
            request_id: R3.into(),
            mailbox_id: MAILBOX.into(),
            position: 11,
        }
        .to_json()
        .unwrap();
        let whole = text(&wire);
        // Spaces after the message: a done result of 524,289 bytes.
        fill_recipe(&whole, " ", max + 1 - whole.len(), "")
    };
    vec![
        json!({
            "name": "put_at_the_bound",
            "op": "mailbox_put",
            "reader": "to_station",
            "note": "a put of exactly 524,288 bytes whose object, as received, is exactly max_served_object_bytes (524,013): read; a page carries it at every position (the message padded with spaces after it; the object's ct a run of zero bytes: the Station never opens it)",
            "wire_fill": big_put(objects, R1, served, 0, max),
            "accepts": true,
        }),
        json!({
            "name": "put_object_over_what_a_page_carries",
            "op": "mailbox_put",
            "reader": "to_station",
            "note": "a put of 524,288 bytes whose object, as received, is 524,014 bytes: a page with every number at its largest couldn't carry it (one at position 1 could, up to 524,073, but the bound is position-independent): too_large",
            "wire_fill": big_put(objects, R1, served + 1, 0, max),
            "code": "too_large",
        }),
        json!({
            "name": "put_object_spaced_over_what_a_page_carries",
            "op": "mailbox_put",
            "reader": "to_station",
            "note": "an object of 524,014 bytes as received, 8 of them spaces inside it: its compact JSON is under the bound, but the bytes as received count: too_large",
            "wire_fill": big_put(objects, R1, served + 1, 8, max),
            "code": "too_large",
        }),
        json!({
            "name": "put_over_the_bound",
            "op": "mailbox_put",
            "reader": "to_station",
            "note": "a put of 524,289 bytes: refused before any parse",
            "wire_fill": big_put(objects, R1, served, 0, max + 1),
            "code": "too_large",
        }),
        json!({
            "name": "answer_over_the_bound",
            "op": "mailbox_done_result",
            "reader": "to_host",
            "note": "a host's reader keeps the same bound",
            "wire_fill": page_over,
            "code": "too_large",
        }),
    ]
}

// ---------------------------------------------------------------- heads

fn heads_base() -> Heads {
    Heads {
        feeds: vec![],
        membership: Head {
            seq: 10,
            hash: Hash32(derived("membership head")),
        },
    }
}

fn heads_cases() -> Vec<Value> {
    let with = |mailbox: Option<MailboxHead>| {
        HeadsWithMailbox {
            heads: heads_base(),
            mailbox,
            native_mailbox: None,
        }
        .to_json()
        .unwrap()
    };
    let announced = with(Some(MailboxHead {
        mailbox_id: MAILBOX.into(),
        head: 12,
    }));
    let native_head = MailboxHead {
        mailbox_id: NATIVE_MAILBOX.into(),
        head: 3,
    };
    let native_alone_value = HeadsWithMailbox {
        heads: heads_base(),
        mailbox: None,
        native_mailbox: Some(native_head.clone()),
    }
    .to_json()
    .unwrap();
    let native_alone = text(&native_alone_value);
    let both = HeadsWithMailbox {
        heads: heads_base(),
        mailbox: Some(MailboxHead {
            mailbox_id: MAILBOX.into(),
            head: 12,
        }),
        native_mailbox: Some(native_head),
    }
    .to_json()
    .unwrap();
    let native_changed = |edit: &dyn Fn(&mut Value)| {
        let mut w = native_alone_value.clone();
        edit(&mut w);
        text(&w)
    };
    let changed = |edit: &dyn Fn(&mut Value)| {
        let mut w = announced.clone();
        edit(&mut w);
        text(&w)
    };
    let accepted = |name: &str, reader: &str, note: &str, wire: String, mailbox: Option<Value>| {
        let mut case = json!({"name": name, "reader": reader, "note": note, "wire": wire.clone()});
        case["accepts"] = match mailbox {
            Some(m) => json!({"mailbox": m}),
            None => json!({}),
        };
        // A native mailbox the case's text announces, where read.
        if matches!(reader, "native_mail" | "both")
            && let Some(native) = serde_json::from_str::<Value>(&wire)
                .unwrap()
                .get("native_mailbox")
        {
            case["accepts"]["native_mailbox"] = native.clone();
        }
        case
    };
    let refused = |name: &str, reader: &str, note: &str, wire: String, code: &str| json!({"name": name, "reader": reader, "note": note, "wire": wire, "code": code});
    let at_bound = {
        let whole = text(&announced);
        let (prefix, suffix) = whole.split_at(whole.find("[]").unwrap() + 1);
        let count = HEADS_MAX_BYTES - whole.len();
        let recipe = fill_recipe(prefix, " ", count, suffix);
        assert_eq!(from_recipe(&recipe).len(), HEADS_MAX_BYTES);
        recipe
    };
    let over_bound = {
        let mut r = at_bound.clone();
        r["count"] = json!(u(&r, "count") + 1);
        r["bytes"] = json!(HEADS_MAX_BYTES + 1);
        r
    };
    let fill_case = |name: &str, note: &str, recipe: Value, outcome: Value| {
        let mut case =
            json!({"name": name, "reader": "mailbox", "note": note, "wire_fill": recipe});
        for (k, v) in outcome.as_object().unwrap() {
            case[k] = v.clone();
        }
        case
    };
    vec![
        accepted(
            "heads_with_its_mailbox",
            "mailbox",
            "a host that announced host.senders on this connection, after a verified route proof, reads its own mailbox's id and head",
            text(&announced),
            Some(json!({"mailbox_id": MAILBOX, "head": 12})),
        ),
        accepted(
            "heads_with_an_empty_mailbox",
            "mailbox",
            "head 0: nothing stored yet",
            changed(&|w| w["mailbox"]["head"] = json!(0)),
            Some(json!({"mailbox_id": MAILBOX, "head": 0})),
        ),
        accepted(
            "heads_without_a_mailbox",
            "mailbox",
            "optional at that reader: no mailbox announced, so host senders' gate stays closed",
            text(&with(None)),
            None,
        ),
        accepted(
            "heads_without_a_mailbox_read_strictly",
            "strict",
            "§11.4's heads, as every other host reads it",
            text(&with(None)),
            None,
        ),
        refused(
            "heads_with_a_mailbox_read_strictly",
            "strict",
            "§11.4's strict reader, every host's without host.senders, refuses the field",
            text(&announced),
            "unknown_field",
        ),
        refused(
            "mailbox_unknown_field",
            "mailbox",
            "exactly {mailbox_id, head}",
            changed(&|w| w["mailbox"]["extra"] = json!(1)),
            "unknown_field",
        ),
        refused(
            "mailbox_id_upper_case",
            "mailbox",
            "a lowercase UUID v4",
            changed(&|w| w["mailbox"]["mailbox_id"] = json!(MAILBOX.to_uppercase())),
            "malformed",
        ),
        refused(
            "mailbox_id_not_uuid_v4",
            "mailbox",
            "a lowercase UUID v4",
            changed(&|w| {
                w["mailbox"]["mailbox_id"] = json!("80160896-4fcd-5e6e-adac-98bac5497321")
            }),
            "malformed",
        ),
        refused(
            "mailbox_head_negative",
            "mailbox",
            "an integer from 0",
            changed(&|w| w["mailbox"]["head"] = json!(-1)),
            "malformed",
        ),
        refused(
            "mailbox_head_missing",
            "mailbox",
            "both fields",
            changed(&|w| {
                w["mailbox"].as_object_mut().unwrap().remove("head");
            }),
            "malformed",
        ),
        refused(
            "mailbox_null",
            "mailbox",
            "omitted, never null",
            changed(&|w| w["mailbox"] = Value::Null),
            "malformed",
        ),
        refused(
            "mailbox_not_an_object",
            "mailbox",
            "an object",
            changed(&|w| w["mailbox"] = json!(MAILBOX)),
            "malformed",
        ),
        // The native mailbox (designs/offline-tasks.md §2.4): a host that
        // announced host.native_mail reads its own; every other reader
        // refuses the field, as `mailbox`'s.
        accepted(
            "heads_with_its_native_mailbox",
            "native_mail",
            "a host that announced host.native_mail (and not host.senders) reads its own native mailbox's id and head",
            native_alone.clone(),
            None,
        ),
        accepted(
            "heads_with_both_mailboxes",
            "both",
            "a host that announced both reads both mailboxes",
            text(&both),
            Some(json!({"mailbox_id": MAILBOX, "head": 12})),
        ),
        refused(
            "native_mailbox_read_by_the_host_senders_reader",
            "mailbox",
            "a host with host.senders only refuses the native mailbox",
            native_alone.clone(),
            "unknown_field",
        ),
        refused(
            "native_mailbox_read_strictly",
            "strict",
            "every other host refuses it",
            native_alone.clone(),
            "unknown_field",
        ),
        refused(
            "mailbox_read_by_the_native_reader",
            "native_mail",
            "a host with host.native_mail only refuses host senders' mailbox",
            text(&announced),
            "unknown_field",
        ),
        refused(
            "native_mailbox_unknown_field",
            "native_mail",
            "exactly {mailbox_id, head}",
            native_changed(&|w| w["native_mailbox"]["extra"] = json!(1)),
            "unknown_field",
        ),
        refused(
            "native_mailbox_id_not_uuid_v4",
            "native_mail",
            "a lowercase UUID v4",
            native_changed(&|w| w["native_mailbox"]["mailbox_id"] = json!("not-a-uuid")),
            "malformed",
        ),
        refused(
            "native_mailbox_null",
            "native_mail",
            "omitted, never null",
            native_changed(&|w| w["native_mailbox"] = Value::Null),
            "malformed",
        ),
        fill_case(
            "heads_at_the_bound",
            "a heads with a mailbox of exactly 262,144 bytes (spaces in its feeds): read",
            at_bound,
            json!({"accepts": {"mailbox": {"mailbox_id": MAILBOX, "head": 12}}}),
        ),
        fill_case(
            "heads_over_the_bound",
            "a byte more: heads keeps §11.4's 256 KiB bound, mailbox or not",
            over_bound,
            json!({"code": "too_large"}),
        ),
    ]
}

/// A heads case read by its reader: the mailbox it announces (`Value::Null`
/// for none) or the code it refuses with.
fn read_heads(reader: &str, bytes: &[u8]) -> Result<Value, RelayError> {
    let accept = match reader {
        "mailbox" => Accept {
            mailbox: true,
            native_mailbox: false,
        },
        "native_mail" => Accept {
            mailbox: false,
            native_mailbox: true,
        },
        "both" => Accept {
            mailbox: true,
            native_mailbox: true,
        },
        "strict" => Accept::default(),
        other => panic!("no reader {other}"),
    };
    Heads::decode_with(bytes, accept).map(|read| {
        let mut accepts = json!({});
        for (key, head) in [
            ("mailbox", read.mailbox),
            ("native_mailbox", read.native_mailbox),
        ] {
            if let Some(m) = head {
                accepts[key] = json!({"mailbox_id": m.mailbox_id, "head": m.head});
            }
        }
        accepts
    })
}

// --------------------------------------------------------- object_hash

fn object_hash_cases(objects: &Objects) -> Vec<Value> {
    let o1 = objects.get("o1");
    let mut out = Vec::new();
    for (name, note, label) in [
        (
            "o1",
            "SHA-256(enc([jcs(body), sig, enc, ct])), sig, enc and ct as decoded bytes",
            "o1",
        ),
        (
            "o1_other",
            "another sealed part under o1's key: another object",
            "o1_other",
        ),
        (
            "o1_resigned",
            "o1's sealed part under a re-signed body: another object",
            "o1_resigned",
        ),
        ("r1", "an atem-result", "r1"),
    ] {
        let object = objects.get(label);
        out.push(json!({
            "name": name,
            "note": note,
            "object_text": text(&object.to_json()),
            "object_hash": object_hash(object).to_hex(),
        }));
    }
    let respaced_text = respaced(o1);
    assert_eq!(
        object_hash(&SignedObject::parse(respaced_text.as_bytes()).unwrap()),
        object_hash(o1)
    );
    out.push(json!({
        "name": "o1_serialized_again",
        "note": "o1 with its keys in another order and spaces: the same object, compared in canonical form",
        "object_text": respaced_text,
        "object_hash": object_hash(o1).to_hex(),
    }));
    out
}

// ------------------------------------------------------------ scenarios

fn link(host_id: &str, host_trust_gen: u64) -> LinkAssociation {
    LinkAssociation {
        account_id: ACCOUNT.into(),
        genesis_hash: genesis_hash(),
        host_id: host_id.into(),
        host_trust_gen,
        connection_id: CONNECTION.into(),
    }
}

fn host_json(host_id: &str, host_trust_gen: u64) -> Value {
    json!({"host_id": host_id, "host_trust_gen": host_trust_gen})
}

fn quotas_json(q: &Quotas) -> Value {
    let one = |q: Quota| json!({"objects": q.objects, "bytes": q.bytes});
    json!({"sender": one(q.sender), "receiver": one(q.receiver), "account": one(q.account)})
}

fn quotas_of(v: &Value) -> Quotas {
    let one = |q: &Value| Quota {
        objects: u(q, "objects"),
        bytes: u(q, "bytes"),
    };
    Quotas {
        sender: one(&v["sender"]),
        receiver: one(&v["receiver"]),
        account: one(&v["account"]),
    }
}

fn hosts_of(v: &Value) -> CurrentHosts {
    CurrentHosts::new(
        v.as_array()
            .unwrap()
            .iter()
            .map(|h| (s(h, "host_id").to_owned(), u(h, "host_trust_gen"))),
    )
}

fn outcome_json(o: &Outcome) -> Value {
    match o {
        Outcome::Stored { position } => json!({"outcome": "stored", "position": position}),
        Outcome::AlreadyStored { position } => {
            json!({"outcome": "already_stored", "position": position})
        }
        Outcome::PutRefused(code) => json!({"outcome": "put_refused", "code": code.code()}),
        Outcome::Dropped(Dropped::Unread(e)) => json!({"outcome": "dropped", "why": e.code()}),
        Outcome::Page {
            through,
            position,
            reset,
        } => {
            let mut v = json!({"outcome": "page", "through": through, "reset": reset});
            if let Some(p) = position {
                v["position"] = json!(p);
            }
            v
        }
        Outcome::Done { removed } => json!({"outcome": "done", "removed": removed}),
        Outcome::Refused(call) => json!({"outcome": "refused", "op": call.op()}),
        Outcome::Heads {
            mailbox,
            native_mailbox,
        } => {
            let mut v = json!({"outcome": "heads"});
            if let Some(m) = mailbox {
                v["mailbox"] = json!({"mailbox_id": m.mailbox_id, "head": m.head});
            }
            if let Some(m) = native_mailbox {
                v["native_mailbox"] = json!({"mailbox_id": m.mailbox_id, "head": m.head});
            }
            v
        }
    }
}

fn state_json(m: &ReferenceMailbox) -> Value {
    let mut state =
        json!({"dropped": m.dropped(), "mailboxes": mailboxes_json(m, MailboxKind::Host)});
    // Natives' mailboxes, listed only once there is one (the host senders'
    // scenarios' states are as they were).
    let native = mailboxes_json(m, MailboxKind::Native);
    if !native.is_empty() {
        state["native_mailboxes"] = json!(native);
    }
    state
}

fn mailboxes_json(m: &ReferenceMailbox, kind: MailboxKind) -> Vec<Value> {
    m.receivers_of(kind)
        .map(|(host_id, host_trust_gen)| {
            let head = m.mailbox_of(kind, host_id, host_trust_gen).unwrap();
            json!({
                "host_id": host_id,
                "host_trust_gen": host_trust_gen,
                "mailbox_id": head.mailbox_id,
                "head": head.head,
                "stored": m.stored_of(kind, host_id, host_trust_gen).iter().map(|v| json!({
                    "position": v.position,
                    "sender": v.sender,
                    "id": v.id,
                    "object_hash": v.object_hash.to_hex(),
                    "bytes": v.bytes,
                    "expires_at": v.expires_at,
                })).collect::<Vec<_>>(),
            })
        })
        .collect()
}

/// A scenario being written: the reference mailbox it runs on and the
/// events so far, each with the outcome written here by hand, checked
/// against the mailbox's.
struct Scenario<'a> {
    objects: &'a Objects,
    keys: &'a Keys,
    number: u64,
    calls: u64,
    file: Value,
    m: ReferenceMailbox,
}

const A: (&str, u64) = ("host-a", 1);
const B: (&str, u64) = ("host-b", 1);
const EVIL: (&str, u64) = ("host-evil", 1);

impl<'a> Scenario<'a> {
    fn new(objects: &'a Objects, number: u64, name: &str, note: &str, quotas: Quotas) -> Self {
        Self::new_with(objects, &KEYS, number, name, note, quotas)
    }

    fn new_with(
        objects: &'a Objects,
        keys: &'a Keys,
        number: u64,
        name: &str,
        note: &str,
        quotas: Quotas,
    ) -> Self {
        let hosts = [A, B, EVIL];
        let m = ReferenceMailbox::new(ACCOUNT, genesis_hash(), quotas, seed())
            .unwrap()
            .list_moved(CurrentHosts::new(
                hosts.iter().map(|(h, g)| (h.to_string(), *g)),
            ));
        let file = json!({
            "name": name,
            "note": note,
            "quotas": quotas_json(&quotas),
            "hosts": hosts.iter().map(|(h, g)| host_json(h, *g)).collect::<Vec<_>>(),
            "events": [],
        });
        Scenario {
            objects,
            keys,
            number,
            calls: 0,
            file,
            m,
        }
    }

    fn request_id(&mut self) -> String {
        self.calls += 1;
        format!("{:08x}-0000-4000-8000-{:012x}", self.number, self.calls)
    }

    fn push(&mut self, mut event: Value, note: &str) {
        if !note.is_empty() {
            event["note"] = json!(note);
        }
        event["state"] = state_json(&self.m);
        self.file["events"].as_array_mut().unwrap().push(event);
    }

    /// A call's bytes from `caller` at `at`, with its expected outcome.
    fn call_bytes(
        &mut self,
        at: u64,
        caller: (&str, u64),
        call: Value,
        bytes: &[u8],
        expect: Value,
        note: &str,
    ) {
        let t = self.m.call(&link(caller.0, caller.1), bytes, at).unwrap();
        assert_eq!(
            outcome_json(&t.outcome),
            expect,
            "{}: {note}",
            self.file["name"]
        );
        self.m = t.next;
        let mut event = json!({"event": "call", "at": at, "caller": host_json(caller.0, caller.1)});
        for (k, v) in call.as_object().unwrap() {
            event[k] = v.clone();
        }
        event["expect"] = expect;
        if let Some(answer) = t.answer {
            event["answer"] = json!(text(&answer));
        }
        self.push(event, note);
    }

    fn call(&mut self, at: u64, caller: (&str, u64), text: String, expect: Value, note: &str) {
        let bytes = text.clone().into_bytes();
        self.call_bytes(at, caller, json!({"call": text}), &bytes, expect, note);
    }

    fn call_fill(
        &mut self,
        at: u64,
        caller: (&str, u64),
        recipe: Value,
        expect: Value,
        note: &str,
    ) {
        let bytes = from_recipe(&recipe).into_bytes();
        self.call_bytes(
            at,
            caller,
            json!({"call_fill": recipe}),
            &bytes,
            expect,
            note,
        );
    }

    fn put(&mut self, at: u64, caller: (&str, u64), label: &str, expect: Value, note: &str) {
        let put = MailboxPut::new(self.request_id(), self.objects.get(label).clone());
        self.call(at, caller, text(&put.to_json().unwrap()), expect, note);
    }

    fn sync(
        &mut self,
        at: u64,
        caller: (&str, u64),
        mailbox_id: &str,
        after: u64,
        expect: Value,
        note: &str,
    ) {
        let sync = MailboxSync {
            request_id: self.request_id(),
            mailbox_id: mailbox_id.into(),
            after,
        };
        self.call(at, caller, text(&sync.to_json().unwrap()), expect, note);
    }

    fn done(
        &mut self,
        at: u64,
        caller: (&str, u64),
        mailbox_id: &str,
        position: u64,
        expect: Value,
        note: &str,
    ) {
        let done = MailboxDone {
            request_id: self.request_id(),
            mailbox_id: mailbox_id.into(),
            position,
        };
        self.call(at, caller, text(&done.to_json().unwrap()), expect, note);
    }

    /// The caller's mailbox id now (minted if needed by a heads first).
    fn mailbox_id(&self, host: (&str, u64)) -> String {
        self.m.mailbox(host.0, host.1).unwrap().mailbox_id
    }

    fn heads(
        &mut self,
        at: u64,
        caller: (&str, u64),
        host_senders: bool,
        expect_head: Option<u64>,
        note: &str,
    ) {
        let t = self
            .m
            .heads(&link(caller.0, caller.1), &heads_base(), host_senders, at)
            .unwrap();
        let got = match &t.outcome {
            Outcome::Heads { mailbox, .. } => mailbox.as_ref().map(|m| m.head),
            other => panic!("{other:?}"),
        };
        assert_eq!(got, expect_head, "{}: {note}", self.file["name"]);
        let expect = outcome_json(&t.outcome);
        self.m = t.next;
        let event = json!({
            "event": "heads",
            "at": at,
            "caller": host_json(caller.0, caller.1),
            "host_senders": host_senders,
            "expect": expect,
            "answer": text(&t.answer.unwrap()),
        });
        self.push(event, note);
    }

    fn reset(&mut self, host: (&str, u64), reset: Reset, note: &str) {
        self.m = self.m.reset(host.0, host.1, reset).unwrap();
        let reset = match reset {
            Reset::NewMailbox => json!("new_mailbox"),
            Reset::HeadBack { head } => json!({"head_back": head}),
        };
        let event =
            json!({"event": "reset", "host_id": host.0, "host_trust_gen": host.1, "reset": reset});
        self.push(event, note);
    }

    fn hosts(&mut self, hosts: &[(&str, u64)], note: &str) {
        self.m = self.m.list_moved(CurrentHosts::new(
            hosts.iter().map(|(h, g)| (h.to_string(), *g)),
        ));
        let event = json!({
            "event": "hosts",
            "hosts": hosts.iter().map(|(h, g)| host_json(h, *g)).collect::<Vec<_>>(),
        });
        self.push(event, note);
    }

    fn links(&mut self, online: &[&str], note: &str) {
        self.m = self.m.links_moved(online.iter().map(|h| (*h).to_owned()));
        self.push(json!({"event": "links", "online": online}), note);
    }

    fn tick(&mut self, at: u64, note: &str) {
        self.m = self.m.tick(at);
        self.push(json!({"event": "tick", "at": at}), note);
    }

    /// The Station's natives holding `control` (designs/offline-tasks.md
    /// §2.2) and natives' quotas, given for the scenario.
    fn with_natives(mut self, native_quotas: Quotas, natives: &[&str]) -> Self {
        self.m = self
            .m
            .with_native_quotas(native_quotas)
            .natives_moved(natives_of(self.keys(), natives));
        self.file["native_quotas"] = quotas_json(&native_quotas);
        self.file["natives"] = json!(natives);
        self
    }

    fn keys(&self) -> &Keys {
        self.keys
    }

    /// The Station's natives moved.
    fn natives(&mut self, natives: &[&str], note: &str) {
        self.m = self.m.natives_moved(natives_of(self.keys, natives));
        self.push(json!({"event": "natives", "natives": natives}), note);
    }

    /// A phone's put of `label` over its HTTPS carrier at `at`.
    fn native_put(&mut self, at: u64, label: &str, expect: Value, note: &str) {
        let put = MailboxPut::new(self.request_id(), self.objects.get(label).clone());
        self.native_put_text(at, text(&put.to_json().unwrap()), expect, note);
    }

    fn native_put_text(&mut self, at: u64, call: String, expect: Value, note: &str) {
        let t = self.m.native_put(call.as_bytes(), at);
        assert_eq!(
            outcome_json(&t.outcome),
            expect,
            "{}: {note}",
            self.file["name"]
        );
        self.m = t.next;
        let mut event = json!({"event": "native_put", "at": at, "call": call, "expect": expect});
        if let Some(answer) = t.answer {
            event["answer"] = json!(text(&answer));
        }
        self.push(event, note);
    }

    /// A heads on a connection that announced `host.senders` and, or,
    /// `host.native_mail`, with the native mailbox head it names.
    fn heads_with(
        &mut self,
        at: u64,
        caller: (&str, u64),
        host_senders: bool,
        native_mail: bool,
        expect_native: Option<u64>,
        note: &str,
    ) {
        let t = self
            .m
            .heads_with(
                &link(caller.0, caller.1),
                &heads_base(),
                host_senders,
                native_mail,
                at,
            )
            .unwrap();
        let got = match &t.outcome {
            Outcome::Heads { native_mailbox, .. } => native_mailbox.as_ref().map(|m| m.head),
            other => panic!("{other:?}"),
        };
        assert_eq!(got, expect_native, "{}: {note}", self.file["name"]);
        let expect = outcome_json(&t.outcome);
        self.m = t.next;
        let mut event = json!({
            "event": "heads",
            "at": at,
            "caller": host_json(caller.0, caller.1),
            "host_senders": host_senders,
            "expect": expect,
            "answer": text(&t.answer.unwrap()),
        });
        if native_mail {
            event["native_mail"] = json!(true);
        }
        self.push(event, note);
    }

    /// The caller's native mailbox id now.
    fn native_mailbox_id(&self, host: (&str, u64)) -> String {
        self.m.native_mailbox(host.0, host.1).unwrap().mailbox_id
    }

    fn reset_native(&mut self, host: (&str, u64), reset: Reset, note: &str) {
        self.m = self
            .m
            .reset_of(MailboxKind::Native, host.0, host.1, reset)
            .unwrap();
        let reset = match reset {
            Reset::NewMailbox => json!("new_mailbox"),
            Reset::HeadBack { head } => json!({"head_back": head}),
        };
        let event = json!({"event": "reset", "kind": "native", "host_id": host.0,
                           "host_trust_gen": host.1, "reset": reset});
        self.push(event, note);
    }

    fn finish(self) -> Value {
        self.file
    }
}

/// The Station's natives: each device's key as r9-vectors-keys has it.
fn natives_of(keys: &Keys, natives: &[&str]) -> NativeSenders {
    NativeSenders::new(natives.iter().map(|d| (d.to_string(), keys.public(d))))
}

/// The keys, loaded once.
static KEYS: std::sync::LazyLock<Keys> = std::sync::LazyLock::new(Keys::load);

fn stored(position: u64) -> Value {
    json!({"outcome": "stored", "position": position})
}

fn already(position: u64) -> Value {
    json!({"outcome": "already_stored", "position": position})
}

fn put_refused(code: &str) -> Value {
    json!({"outcome": "put_refused", "code": code})
}

fn page(through: u64, position: Option<u64>) -> Value {
    let mut v = json!({"outcome": "page", "through": through, "reset": false});
    if let Some(p) = position {
        v["position"] = json!(p);
    }
    v
}

fn reset_page(through: u64) -> Value {
    json!({"outcome": "page", "through": through, "reset": true})
}

fn done(removed: bool) -> Value {
    json!({"outcome": "done", "removed": removed})
}

fn refused(op: &str) -> Value {
    json!({"outcome": "refused", "op": op})
}

fn dropped(why: &str) -> Value {
    json!({"outcome": "dropped", "why": why})
}

fn scenarios(objects: &Objects) -> Vec<Value> {
    let at = |minutes: u64| T0 + minutes * MINUTE;
    let mut out = Vec::new();
    let roomy = Quota {
        objects: 1024,
        bytes: 1 << 30,
    };

    // 1
    let mut sc = Scenario::new(
        objects,
        1,
        "put_then_the_same_object_again",
        "a put is stored at the next position of its recipient's mailbox; the same object again, under a fresh request_id or serialized again, is answered mailbox_stored and charged once",
        Quotas::default(),
    );
    sc.heads(at(1), B, true, Some(0), "host-b's heads mints its mailbox");
    sc.links(
        &["host-a", "host-b"],
        "host-b has a link: its puts are answered online",
    );
    sc.put(at(1), A, "o1", stored(1), "");
    sc.links(&["host-a"], "host-b's link is gone");
    sc.put(
        at(2),
        A,
        "o1",
        already(1),
        "a retry with a fresh request_id",
    );
    let again = format!(
        "{{\"type\":\"relay\",\"op\":\"mailbox_put\",\"request_id\":\"{}\",\"object\":{}}}",
        sc.request_id(),
        respaced(objects.get("o1"))
    );
    sc.call(
        at(3),
        A,
        again,
        already(1),
        "o1 serialized again (keys in another order, spaces): the same object_hash",
    );
    sc.heads(at(3), B, true, Some(1), "");
    let mailbox = sc.mailbox_id(B);
    sc.sync(at(4), B, &mailbox, 0, page(1, Some(1)), "");
    out.push(sc.finish());

    // 2
    let mut sc = Scenario::new(
        objects,
        2,
        "other_bytes_under_the_same_key",
        "another object under (host-a, o1's id) is id_reused and the first stays; the same id from another sending host is another key",
        Quotas::default(),
    );
    sc.put(at(1), A, "o1", stored(1), "");
    sc.put(
        at(2),
        A,
        "o1_other",
        put_refused("id_reused"),
        "another sealed part",
    );
    sc.put(
        at(3),
        A,
        "o1_resigned",
        put_refused("id_reused"),
        "the same sealed part signed again: other bytes",
    );
    sc.put(
        at(4),
        EVIL,
        "e_o1",
        stored(2),
        "host-evil's object with o1's id",
    );
    sc.put(at(5), A, "o1", already(1), "the first stays");
    out.push(sc.finish());

    // 3
    let one = objects.get("o1").to_json().to_string().len() as u64;
    let mut sc = Scenario::new(
        objects,
        3,
        "quotas_per_sending_host_receiving_host_and_account",
        "quotas of 2 objects per sending host, 3 per receiving host and 4 per account (bytes roomy): each refuses `quota`, a stored retry is never charged twice even at the limit, and done frees the quota",
        Quotas {
            sender: Quota {
                objects: 2,
                bytes: roomy.bytes,
            },
            receiver: Quota {
                objects: 3,
                bytes: roomy.bytes,
            },
            account: Quota {
                objects: 4,
                bytes: roomy.bytes,
            },
        },
    );
    sc.put(at(1), A, "o1", stored(1), "");
    sc.put(at(1), A, "o2", stored(2), "");
    sc.put(
        at(2),
        A,
        "o3",
        put_refused("quota"),
        "host-a holds 2 objects: its sending quota",
    );
    sc.put(
        at(2),
        A,
        "o1",
        already(1),
        "a stored retry at the limit: answered stored, charged nothing",
    );
    sc.put(at(3), EVIL, "e1", stored(3), "another sending host");
    sc.put(
        at(3),
        EVIL,
        "e2",
        put_refused("quota"),
        "host-b's mailbox holds 3: its receiving quota",
    );
    sc.put(
        at(4),
        B,
        "r1",
        stored(1),
        "host-b to host-a: the account's 4th object",
    );
    sc.put(
        at(4),
        EVIL,
        "e_to_a",
        put_refused("quota"),
        "the account holds 4",
    );
    sc.heads(at(5), B, true, Some(3), "");
    let mailbox = sc.mailbox_id(B);
    sc.done(at(5), B, &mailbox, 1, done(true), "done frees o1's quota");
    sc.put(at(6), A, "o3", stored(4), "");
    out.push(sc.finish());

    // 4
    let mut sc = Scenario::new(
        objects,
        4,
        "quota_in_encoded_bytes",
        "a sending host's quota of twice o1's encoded size (its bytes as received, its compact JSON here): the third object of the same size is refused",
        Quotas {
            sender: Quota {
                objects: 100,
                bytes: 2 * one,
            },
            receiver: roomy,
            account: roomy,
        },
    );
    sc.put(at(1), A, "o1", stored(1), "");
    sc.put(at(1), A, "o2", stored(2), "");
    sc.put(at(2), A, "o3", put_refused("quota"), "");
    out.push(sc.finish());

    // 5
    let mut sc = Scenario::new(
        objects,
        5,
        "pages_over_removed_and_expired_positions",
        "a page lists at most one object, and its fixed through covers every position marked done or expired up to the next stored object, or the head",
        Quotas::default(),
    );
    for (n, label) in ["o1", "o2", "o3", "o4", "short", "o5"].iter().enumerate() {
        sc.put(at(1), A, label, stored(n as u64 + 1), "");
    }
    sc.heads(at(1), B, true, Some(6), "");
    let mailbox = sc.mailbox_id(B);
    sc.done(at(2), B, &mailbox, 2, done(true), "");
    sc.done(at(2), B, &mailbox, 3, done(true), "");
    sc.sync(
        at(3),
        B,
        &mailbox,
        0,
        page(3, Some(1)),
        "o1, then 2 and 3 done",
    );
    sc.sync(at(3), B, &mailbox, 3, page(4, Some(4)), "");
    sc.sync(
        at(10),
        B,
        &mailbox,
        4,
        page(6, Some(6)),
        "`short` (position 5) expired at minute 10",
    );
    sc.sync(at(11), B, &mailbox, 6, page(6, None), "read to the head");
    sc.sync(
        at(11),
        B,
        &mailbox,
        9,
        reset_page(6),
        "a cursor past the head gets the reset page",
    );
    out.push(sc.finish());

    // 6
    let mut sc = Scenario::new(
        objects,
        6,
        "only_the_mailboxs_own_host_syncs_and_marks_done",
        "sync and done name only the caller's own mailbox (forbidden otherwise, nothing served or removed); done answers the same when nothing is there",
        Quotas::default(),
    );
    sc.put(at(1), A, "o1", stored(1), "");
    sc.put(at(1), A, "o2", stored(2), "");
    sc.heads(at(2), B, true, Some(2), "");
    sc.heads(
        at(2),
        EVIL,
        true,
        Some(0),
        "host-evil has a mailbox of its own",
    );
    let mailbox = sc.mailbox_id(B);
    sc.done(
        at(3),
        EVIL,
        &mailbox,
        1,
        refused("mailbox_done_refused"),
        "host-evil names host-b's mailbox",
    );
    sc.sync(
        at(3),
        EVIL,
        &mailbox,
        0,
        refused("mailbox_sync_refused"),
        "",
    );
    sc.sync(
        at(3),
        A,
        &mailbox,
        0,
        refused("mailbox_sync_refused"),
        "the sending host neither",
    );
    let unknown = uuid4("unknown mailbox");
    sc.sync(
        at(3),
        B,
        &unknown,
        0,
        refused("mailbox_sync_refused"),
        "an id no mailbox has",
    );
    sc.done(at(4), B, &mailbox, 1, done(true), "");
    sc.done(
        at(4),
        B,
        &mailbox,
        1,
        done(false),
        "again: nothing there, the same answer",
    );
    sc.done(
        at(4),
        B,
        &mailbox,
        9,
        done(false),
        "beyond the head: the same answer",
    );
    sc.sync(at(5), B, &mailbox, 0, page(2, Some(2)), "");
    out.push(sc.finish());

    // 7
    let mut sc = Scenario::new(
        objects,
        7,
        "reset_under_a_new_mailbox_id",
        "a Station that can't vouch for a mailbox's positions mints a new one: what it held is lost, the old id is refused forbidden, and the senders' resends are stored again from position 1",
        Quotas::default(),
    );
    sc.put(at(1), A, "o1", stored(1), "");
    sc.put(at(1), A, "o2", stored(2), "");
    sc.heads(at(1), B, true, Some(2), "");
    let old = sc.mailbox_id(B);
    sc.sync(at(2), B, &old, 0, page(1, Some(1)), "");
    sc.reset(B, Reset::NewMailbox, "a lost store");
    sc.heads(at(3), B, true, Some(0), "the new id");
    let new = sc.mailbox_id(B);
    sc.sync(
        at(3),
        B,
        &old,
        1,
        refused("mailbox_sync_refused"),
        "the old id: never answered on the new mailbox",
    );
    sc.done(at(3), B, &old, 1, refused("mailbox_done_refused"), "");
    sc.sync(at(3), B, &new, 0, page(0, None), "");
    sc.put(at(4), A, "o1", stored(1), "host-a's resend, charged again");
    sc.sync(at(4), B, &new, 0, page(1, Some(1)), "");
    out.push(sc.finish());

    // 8
    let mut sc = Scenario::new(
        objects,
        8,
        "reset_with_the_head_back_under_the_same_id",
        "a mailbox gone back under its id (a Station's fault): what it stored after the new head is lost, a cursor past the head gets the reset page, and the next object is stored after the head",
        Quotas::default(),
    );
    for (n, label) in ["o1", "o2", "o3", "o4"].iter().enumerate() {
        sc.put(at(1), A, label, stored(n as u64 + 1), "");
    }
    sc.heads(at(1), B, true, Some(4), "");
    let mailbox = sc.mailbox_id(B);
    sc.sync(
        at(2),
        B,
        &mailbox,
        3,
        page(4, Some(4)),
        "the host has read to 4",
    );
    sc.reset(
        B,
        Reset::HeadBack { head: 2 },
        "back to head 2 under the same id",
    );
    sc.heads(
        at(3),
        B,
        true,
        Some(2),
        "the same id, head 2: below the host's cursor",
    );
    sc.sync(at(3), B, &mailbox, 4, reset_page(2), "");
    sc.sync(
        at(3),
        B,
        &mailbox,
        0,
        page(1, Some(1)),
        "the host reads from 0",
    );
    sc.put(at(4), A, "o3", stored(3), "o3's key was freed with it");
    out.push(sc.finish());

    // 9
    let mut sc = Scenario::new(
        objects,
        9,
        "undecided_overflow_marked_done_is_read_again",
        "the receiver's back-pressure (rule 5, Atem's refinement agreed with Astation): an object the host drops undecided over its pending limits is marked done all the same, so the sender's identical resend is stored again, at a new position, charged again, and read again",
        Quotas::default(),
    );
    sc.put(at(1), A, "o1", stored(1), "");
    sc.heads(at(1), B, true, Some(1), "");
    let mailbox = sc.mailbox_id(B);
    sc.sync(at(2), B, &mailbox, 0, page(1, Some(1)), "");
    sc.done(
        at(2),
        B,
        &mailbox,
        1,
        done(true),
        "dropped undecided over the pending limits, and marked done",
    );
    sc.put(
        at(12),
        A,
        "o1",
        stored(2),
        "host-a's resend 10 minutes later: a new delivery",
    );
    sc.heads(at(12), B, true, Some(2), "");
    sc.sync(
        at(12),
        B,
        &mailbox,
        1,
        page(2, Some(2)),
        "read again, judged anew",
    );
    out.push(sc.finish());

    // 10
    let mut sc = Scenario::new(
        objects,
        10,
        "undecided_overflow_left_undone_is_never_read_again",
        "what rule 5's refinement avoids: left behind the cursor without a done, the object keeps its key, so the sender's identical resend is answered stored at the old position and never read again until it expires",
        Quotas::default(),
    );
    sc.put(at(1), A, "o1", stored(1), "");
    sc.heads(at(1), B, true, Some(1), "");
    let mailbox = sc.mailbox_id(B);
    sc.sync(at(2), B, &mailbox, 0, page(1, Some(1)), "no done follows");
    sc.put(
        at(12),
        A,
        "o1",
        already(1),
        "host-a's resend: the same object, still stored",
    );
    sc.sync(
        at(12),
        B,
        &mailbox,
        1,
        page(1, None),
        "nothing after the cursor",
    );
    sc.tick(at(60), "o1's expires_at");
    sc.put(at(60), A, "o1", put_refused("expired"), "");
    out.push(sc.finish());

    // 11
    let mut sc = Scenario::new(
        objects,
        11,
        "expiry_by_the_clock",
        "an object is removed at its expires_at, its key and quota freed; a put at or past its expires_at, or with expires_at not after created_at or more than 24 hours after it, is expired",
        Quotas::default(),
    );
    sc.put(at(1), A, "short", stored(1), "expires at minute 10");
    sc.tick(at(10) - 1, "a millisecond before");
    sc.tick(at(10), "removed");
    sc.put(
        at(10),
        A,
        "short",
        put_refused("expired"),
        "the clock at its expires_at",
    );
    sc.put(
        at(10),
        A,
        "long",
        put_refused("expired"),
        "24 hours and 1 ms",
    );
    sc.put(
        at(10),
        A,
        "equal",
        put_refused("expired"),
        "expires_at equal to created_at",
    );
    sc.put(
        at(10),
        A,
        "before",
        put_refused("expired"),
        "expires_at before created_at",
    );
    sc.put(at(10), A, "day", stored(2), "exactly 24 hours");
    out.push(sc.finish());

    // 12
    let mut sc = Scenario::new(
        objects,
        12,
        "forbidden_puts",
        "a put comes from a current host of the account with its own objects, to a current host at the generation the object names; any other is forbidden",
        Quotas::default(),
    );
    sc.put(
        at(1),
        EVIL,
        "o1",
        put_refused("forbidden"),
        "host-a's object, put by host-evil",
    );
    sc.put(at(1), A, "other_account", put_refused("forbidden"), "");
    sc.put(at(1), A, "other_root", put_refused("forbidden"), "");
    sc.put(
        at(1),
        A,
        "to_b2",
        put_refused("forbidden"),
        "host-b isn't current at generation 2",
    );
    sc.put(at(1), A, "to_z", put_refused("forbidden"), "");
    sc.put(
        at(1),
        ("host-a", 2),
        "o1",
        put_refused("forbidden"),
        "a link of host-a at generation 2, which isn't current",
    );
    sc.put(
        at(1),
        A,
        "sender_gen_2",
        stored(1),
        "the body's sender generation is the receiver's to judge (rule 1 names the host)",
    );
    sc.hosts(
        &[A, EVIL],
        "host-b removed from the Station's copy of the list",
    );
    sc.put(at(2), A, "o2", put_refused("forbidden"), "");
    let mailbox = sc.mailbox_id(B);
    sc.sync(at(2), B, &mailbox, 0, refused("mailbox_sync_refused"), "host-b's own mailbox, but host-b is no current host of the list: refused, as a put would be");
    sc.done(at(2), B, &mailbox, 1, refused("mailbox_done_refused"), "");
    out.push(sc.finish());

    // 13
    let mut sc = Scenario::new(
        objects,
        13,
        "calls_the_station_drops",
        "a call the shared core's reader refuses gets no answer: the Station drops and counts it, and the sender retires it at its deadline; a put whose object a page couldn't carry at every position is one (too_large)",
        Quotas::default(),
    );
    sc.call(at(1), A, "not json".into(), dropped("not_strict"), "");
    let mut no_id = MailboxPut::new(sc.request_id(), objects.get("o1").clone())
        .to_json()
        .unwrap();
    no_id["object"]["body"]
        .as_object_mut()
        .unwrap()
        .remove("id");
    sc.call(
        at(1),
        A,
        text(&no_id),
        dropped("malformed"),
        "no id in its body",
    );
    let mut short_enc = MailboxPut::new(sc.request_id(), objects.get("o1").clone())
        .to_json()
        .unwrap();
    short_enc["object"]["enc"] = json!(atem_client::encoding::b64u(&[7u8; 31]));
    sc.call(
        at(1),
        A,
        text(&short_enc),
        dropped("malformed"),
        "a sealed part of the wrong shape",
    );
    let answer = MailboxStored {
        request_id: sc.request_id(),
        id: uuid4("id o1"),
        online: true,
    }
    .to_json()
    .unwrap();
    sc.call(
        at(1),
        A,
        text(&answer),
        dropped("wrong_message"),
        "a Station's message, sent to it",
    );
    let (max, served) = (MAX_MAILBOX_MESSAGE_BYTES, MAX_SERVED_OBJECT_BYTES);
    let request_id = sc.request_id();
    let over_served = big_put(objects, &request_id, served + 1, 0, max);
    sc.call_fill(at(1), A, over_served, dropped("too_large"), "a put of 524,288 bytes whose object, as received, is 524,014: the reader refuses it (Atem's reading, for Astation's agreement)");
    let request_id = sc.request_id();
    let spaced = big_put(objects, &request_id, served + 1, 8, max);
    sc.call_fill(at(1), A, spaced, dropped("too_large"), "the same with 8 spaces inside the object: its compact JSON is under the bound, the bytes as received are over");
    let request_id = sc.request_id();
    let over = big_put(objects, &request_id, served, 0, max + 1);
    sc.call_fill(
        at(1),
        A,
        over,
        dropped("too_large"),
        "a put of 524,289 bytes",
    );
    sc.put(at(2), A, "o1", stored(1), "nothing was stored before");
    out.push(sc.finish());

    // 14
    let mut sc = Scenario::new(
        objects,
        14,
        "heads_with_and_without_host_senders",
        "heads carries the caller's own mailbox only toward a connection that announced host.senders after a verified route proof (host-work-v1 §11.5 rule 6)",
        Quotas::default(),
    );
    sc.heads(
        at(1),
        B,
        false,
        None,
        "without host.senders: §11.4's heads, no mailbox minted",
    );
    sc.heads(at(1), B, true, Some(0), "");
    sc.put(at(2), A, "o1", stored(1), "");
    sc.heads(at(2), B, true, Some(1), "");
    sc.heads(at(2), EVIL, true, Some(0), "each host its own");
    sc.heads(at(2), B, false, None, "");
    out.push(sc.finish());

    // 15
    let mut sc = Scenario::new(
        objects,
        15,
        "the_largest_object_a_page_carries",
        "a put of exactly 524,288 bytes whose object, as received, is exactly max_served_object_bytes: stored, and charged its 524,013 bytes",
        Quotas::default(),
    );
    let request_id = sc.request_id();
    let at_bound = big_put(objects, &request_id, served, 0, max);
    sc.call_fill(at(1), A, at_bound, stored(1), "");
    sc.heads(at(1), B, true, Some(1), "");
    out.push(sc.finish());

    // 16
    let mut sc = Scenario::new(
        objects,
        16,
        "charged_as_received",
        "the quotas count an object's exact bytes as received (design II.4.3, \"the encoded wire bytes it received\"), not its compact form; a page serves it compact",
        Quotas::default(),
    );
    let spaced = format!(
        "{{\"type\":\"relay\",\"op\":\"mailbox_put\",\"request_id\":\"{}\",\"object\":{}}}",
        sc.request_id(),
        respaced(objects.get("o1"))
    );
    sc.call(
        at(1),
        A,
        spaced,
        stored(1),
        "o1 with its keys in another order and spaces: charged those bytes",
    );
    sc.put(
        at(2),
        A,
        "o1",
        already(1),
        "o1 compact: the same object, charged nothing",
    );
    sc.heads(at(2), B, true, Some(1), "");
    let mailbox = sc.mailbox_id(B);
    sc.sync(
        at(3),
        B,
        &mailbox,
        0,
        page(1, Some(1)),
        "the page carries o1 compact",
    );
    sc.done(at(3), B, &mailbox, 1, done(true), "");
    sc.put(
        at(4),
        A,
        "o1",
        stored(2),
        "sent again compact: charged its compact bytes",
    );
    out.push(sc.finish());

    // 17
    let mut sc = Scenario::new(
        objects,
        17,
        "receiving_host_quota_in_encoded_bytes",
        "a receiving host's quota of twice o1's encoded size: its mailbox takes two, then refuses `quota`; another receiving host's isn't held",
        Quotas {
            sender: roomy,
            receiver: Quota {
                objects: 100,
                bytes: 2 * one,
            },
            account: roomy,
        },
    );
    sc.put(at(1), A, "o1", stored(1), "");
    sc.put(at(1), A, "o2", stored(2), "");
    sc.put(at(2), A, "o3", put_refused("quota"), "");
    sc.put(at(2), B, "r1", stored(1), "to host-a");
    out.push(sc.finish());

    // 18
    let e1 = objects.get("e1").to_json().to_string().len() as u64;
    let mut sc = Scenario::new(
        objects,
        18,
        "account_quota_in_encoded_bytes_mints_no_mailbox",
        "an account quota of o1's and e1's encoded sizes: a third object, to host-a, which has no mailbox yet, is refused `quota`, and a refused put mints no mailbox",
        Quotas {
            sender: roomy,
            receiver: roomy,
            account: Quota {
                objects: 100,
                bytes: one + e1,
            },
        },
    );
    sc.put(at(1), A, "o1", stored(1), "");
    sc.put(at(1), EVIL, "e1", stored(2), "");
    sc.put(
        at(2),
        EVIL,
        "e_to_a",
        put_refused("quota"),
        "host-a's mailbox isn't minted",
    );
    out.push(sc.finish());

    // 19 to 21: one limit at a time, o1's compact size.
    let tight = Quota {
        objects: 100,
        bytes: one,
    };
    for (number, name, quotas) in [
        (
            19,
            "quota_decided_on_bytes_as_received_per_sending_host",
            Quotas {
                sender: tight,
                receiver: roomy,
                account: roomy,
            },
        ),
        (
            20,
            "quota_decided_on_bytes_as_received_per_receiving_host",
            Quotas {
                sender: roomy,
                receiver: tight,
                account: roomy,
            },
        ),
        (
            21,
            "quota_decided_on_bytes_as_received_per_account",
            Quotas {
                sender: roomy,
                receiver: roomy,
                account: tight,
            },
        ),
    ] {
        let mut sc = Scenario::new(
            objects,
            number,
            name,
            "one limit of exactly o1's compact size: o1 spaced, larger as received, is refused `quota`; o1 compact is stored (a Station measuring the compact form at this limit would store the spaced copy)",
            quotas,
        );
        let spaced = format!(
            "{{\"type\":\"relay\",\"op\":\"mailbox_put\",\"request_id\":\"{}\",\"object\":{}}}",
            sc.request_id(),
            respaced(objects.get("o1"))
        );
        sc.call(at(1), A, spaced, put_refused("quota"), "o1 spaced");
        sc.put(
            at(1),
            A,
            "o1",
            stored(1),
            "o1 compact, at the limit exactly",
        );
        out.push(sc.finish());
    }

    // 22
    let mut sc = Scenario::new(
        objects,
        22,
        "a_host_at_a_new_generation_has_a_new_mailbox",
        "host-b re-verified at generation 2: its link at generation 1 is no current host, so its sync and done on its old mailbox are refused (a Station checking only that host-b is current at some generation fails here); at generation 2 it has a new mailbox, and the old one's id is another mailbox's",
        Quotas::default(),
    );
    sc.put(at(1), A, "o1", stored(1), "");
    sc.heads(at(1), B, true, Some(1), "");
    let old = sc.mailbox_id(B);
    sc.hosts(
        &[A, ("host-b", 2), EVIL],
        "host-b at generation 2 in the Station's copy of the list",
    );
    sc.sync(
        at(2),
        B,
        &old,
        0,
        refused("mailbox_sync_refused"),
        "host-b's link at generation 1, its own old mailbox",
    );
    sc.done(at(2), B, &old, 1, refused("mailbox_done_refused"), "");
    let b2 = ("host-b", 2);
    sc.heads(at(3), b2, true, Some(0), "generation 2's own mailbox");
    let new = sc.mailbox_id(b2);
    sc.put(at(3), A, "to_b2", stored(1), "to host-b at generation 2");
    sc.sync(
        at(4),
        b2,
        &old,
        0,
        refused("mailbox_sync_refused"),
        "the old mailbox is another mailbox now",
    );
    sc.sync(at(4), b2, &new, 0, page(1, Some(1)), "");
    out.push(sc.finish());

    out.extend(native_scenarios(objects));
    out
}

/// Natives' mailboxes (designs/offline-tasks.md §2, agreed with Astation,
/// #120 7689760742): a phone's puts over its carrier, each carrier's own
/// kind, who may put, the key (device_id, id), natives' quotas with the
/// reserve within each limit, heads and the host's sync and done of its
/// native mailbox, and a native mailbox's reset.
fn native_scenarios(objects: &Objects) -> Vec<Value> {
    let at = |minutes: u64| T0 + minutes * MINUTE;
    let natives = ["dev-desk", "dev-phone"];
    let roomy = Quota {
        objects: 1 << 20,
        bytes: 1 << 40,
    };
    let mut out = Vec::new();
    let new = |number, name: &str, note: &str, native_quotas: Quotas| {
        Scenario::new_with(objects, &KEYS, number, name, note, Quotas::default())
            .with_natives(native_quotas, &natives)
    };

    // 23
    let mut sc = new(
        23,
        "native_put_then_the_same_object_again",
        "a phone's put over its carrier goes to its recipient's native mailbox, minted then, apart from host senders' mailbox; the same bytes again are stored already and charged once, other bytes under (device_id, id) are id_reused, another device's same id is another key; host-b reads its native mailbox with heads.native_mailbox, a page and done",
        Quotas::native(),
    );
    sc.native_put(at(1), "n1", stored(1), "minted by the store");
    sc.native_put(
        at(2),
        "n1",
        already(1),
        "the same bytes under a fresh request_id",
    );
    sc.native_put(
        at(2),
        "n1_other",
        put_refused("id_reused"),
        "other bytes under n1's key",
    );
    sc.native_put(
        at(2),
        "d1",
        stored(2),
        "dev-desk's object with n1's id: another key",
    );
    sc.heads_with(at(3), B, true, true, Some(2), "host-b announced host.senders and host.native_mail: both mailboxes, its host senders' one minted now");
    let native = sc.native_mailbox_id(B);
    sc.sync(
        at(3),
        B,
        &native,
        0,
        page(1, Some(1)),
        "its native mailbox, by its id",
    );
    sc.done(at(3), B, &native, 1, done(true), "");
    sc.sync(at(3), B, &native, 1, page(2, Some(2)), "");
    sc.done(at(3), B, &native, 2, done(true), "");
    sc.native_put(
        at(4),
        "n1",
        stored(3),
        "the key free again after done: stored and charged again",
    );
    sc.sync(
        at(4),
        A,
        &native,
        0,
        refused("mailbox_sync_refused"),
        "another host never reads it",
    );
    sc.done(at(4), A, &native, 3, refused("mailbox_done_refused"), "");
    out.push(sc.finish());

    // 24
    let mut sc = new(
        24,
        "each_carrier_takes_only_its_own_kind",
        "routed by type alone: a host link putting a native's object is forbidden, a phone putting a host's object is forbidden, and neither mints a mailbox; a put the reader refuses is dropped (no frame on the phone's carrier)",
        Quotas::native(),
    );
    sc.put(
        at(1),
        A,
        "n1",
        put_refused("forbidden"),
        "a native's object on host-a's link",
    );
    sc.native_put(
        at(1),
        "o1",
        put_refused("forbidden"),
        "a host sender's envelope on the phone's carrier",
    );
    sc.native_put_text(
        at(1),
        "{".into(),
        dropped("not_strict"),
        "not strict JSON: no frame",
    );
    let mut broken: Value = serde_json::from_str(&text(
        &MailboxPut::new(sc.request_id(), objects.get("n2").clone())
            .to_json()
            .unwrap(),
    ))
    .unwrap();
    broken["object"]["body"]["sender"] = json!({"device_id": "dev phone"});
    sc.native_put_text(
        at(1),
        text(&broken),
        dropped("malformed"),
        "a body no reader reads",
    );
    sc.heads_with(
        at(2),
        B,
        false,
        true,
        Some(0),
        "host.native_mail alone: its native mailbox only, minted now",
    );
    out.push(sc.finish());

    // 25
    let mut sc = new(
        25,
        "a_natives_put_is_forbidden_unless_its_sender_may_put",
        "the Station's check (native_put_check): forbidden unless a native of this account, holding control in the Station's copy of the list, whose key signed it, intact, to a current host at that generation; then expired; nothing refused mints a mailbox",
        Quotas::native(),
    );
    sc.native_put(
        at(1),
        "evil1",
        put_refused("forbidden"),
        "dev-evil, no native of the Station's",
    );
    sc.native_put(
        at(1),
        "svc1",
        put_refused("forbidden"),
        "svc-discord, a service",
    );
    sc.native_put(
        at(1),
        "n_forged",
        put_refused("forbidden"),
        "dev-phone's body signed by dev-desk",
    );
    sc.native_put(
        at(1),
        "n_tampered",
        put_refused("forbidden"),
        "a sealed part its sealed_hash doesn't name",
    );
    sc.native_put(
        at(1),
        "n_to_b2",
        put_refused("forbidden"),
        "host-b at generation 2, not current",
    );
    sc.native_put(
        at(1),
        "n_to_z",
        put_refused("forbidden"),
        "no host of the account",
    );
    sc.native_put(
        at(1),
        "n_other_account",
        put_refused("forbidden"),
        "another account than the one admitted",
    );
    sc.native_put(
        at(1),
        "n_long",
        put_refused("expired"),
        "a lifetime over 24 hours",
    );
    sc.native_put(
        at(10),
        "n_short",
        put_refused("expired"),
        "at its expires_at",
    );
    sc.native_put(
        at(1),
        "n1",
        stored(1),
        "dev-phone, a native holding control",
    );
    sc.natives(
        &["dev-desk"],
        "dev-phone demoted or removed in the Station's copy of the list",
    );
    sc.native_put(
        at(2),
        "n2",
        put_refused("forbidden"),
        "dev-phone no longer may put",
    );
    out.push(sc.finish());

    // 26, 27, 28: the reserve within each limit, in objects.
    let by_objects = Quota {
        objects: 16,
        bytes: 1 << 40,
    };
    for (number, name, limit) in [
        (26, "native_quota_per_sending_native_keeps_a_reserve", 0),
        (27, "native_quota_per_native_mailbox_keeps_a_reserve", 1),
        (28, "native_quota_per_account_keeps_a_reserve", 2),
    ] {
        let mut q = Quotas {
            sender: roomy,
            receiver: roomy,
            account: roomy,
        };
        *[&mut q.sender, &mut q.receiver, &mut q.account][limit] = by_objects;
        let mut sc = new(
            number,
            name,
            "one limit of 16 objects: 1/16 of it, 1 object (and 4 KiB of its bytes), is reserved for objects of at most 4 KiB as received; 15 tasks (the builder pads each over 4 KiB) take the rest, a 16th task is refused quota, a stop takes the reserve, and the limit itself refuses the next",
            q,
        );
        for i in 1..=15 {
            sc.native_put(at(1), &format!("big{i}"), stored(i as u64), "");
        }
        sc.native_put(
            at(1),
            "big16",
            put_refused("quota"),
            "a task: never the reserve",
        );
        sc.native_put(at(1), "n1", stored(16), "a stop takes the reserve");
        sc.native_put(at(1), "n2", put_refused("quota"), "the limit itself");
        out.push(sc.finish());
    }

    // 29: the account's limit counts every native mailbox.
    let mut q = Quotas {
        sender: roomy,
        receiver: roomy,
        account: by_objects,
    };
    q.account = by_objects;
    let mut sc = new(
        29,
        "native_quota_per_account_counts_every_native_mailbox",
        "the account's limit of 16 objects over host-a's and host-b's native mailboxes: 8 tasks to host-a and 7 to host-b take all but the reserve; a task is refused, a stop takes the reserve",
        q,
    );
    for i in 1..=8 {
        sc.native_put(at(1), &format!("big_a{i}"), stored(i as u64), "to host-a");
    }
    for i in 1..=7 {
        sc.native_put(at(1), &format!("big{i}"), stored(i as u64), "to host-b");
    }
    sc.native_put(at(1), "big8", put_refused("quota"), "");
    sc.native_put(
        at(1),
        "n_to_a",
        stored(9),
        "a small one to host-a takes the reserve",
    );
    sc.native_put(at(1), "n1", put_refused("quota"), "the limit itself");
    out.push(sc.finish());

    // 30: the reserve in bytes.
    let large = objects.get("big1").to_json().to_string().len() as u64;
    let small = objects.get("n1").to_json().to_string().len() as u64;
    assert!(small <= RESERVED_OBJECT_BYTES && large > RESERVED_OBJECT_BYTES);
    let mut sc = new(
        30,
        "native_quota_reserve_in_bytes",
        "a native mailbox's limit of 16 objects and two tasks' bytes plus 4 KiB: the reserve's 4 KiB of bytes is kept from a third task, and a stop takes it",
        Quotas {
            sender: roomy,
            receiver: Quota {
                objects: 16,
                bytes: 2 * large + RESERVED_OBJECT_BYTES,
            },
            account: roomy,
        },
    );
    sc.native_put(at(1), "big1", stored(1), "");
    sc.native_put(at(1), "big2", stored(2), "");
    sc.native_put(
        at(1),
        "big3",
        put_refused("quota"),
        "into the reserved bytes",
    );
    sc.native_put(at(1), "n1", stored(3), "a stop takes them");
    out.push(sc.finish());

    // 33: the line itself, at 4,096 and 4,097 bytes.
    let mut sc = new(
        33,
        "a_padded_task_is_large_and_a_stop_small_at_the_4_kib_line",
        "a sending native's limit of 16 objects: 15 tasks stored; a 16th task, padded over 4 KiB however short its prompt, is refused quota, as is a stop of 4,097 bytes; a stop of exactly 4,096 bytes takes the reserve. The Station tells a task from a stop by size only, and the builder keeps every task over the line (review of row 2)",
        Quotas {
            sender: by_objects,
            receiver: roomy,
            account: roomy,
        },
    );
    for i in 1..=15 {
        sc.native_put(at(1), &format!("big{i}"), stored(i as u64), "");
    }
    sc.native_put(
        at(1),
        "big16",
        put_refused("quota"),
        "a task: over the line",
    );
    sc.native_put(
        at(1),
        "stop_4097",
        put_refused("quota"),
        "4,097 bytes: over the line",
    );
    sc.native_put(at(1), "stop_4096", stored(16), "4,096 bytes: the reserve's");
    out.push(sc.finish());

    // 31: the two kinds' quotas apart.
    let one = Quota {
        objects: 1,
        bytes: 1 << 30,
    };
    let ones = Quotas {
        sender: one,
        receiver: one,
        account: one,
    };
    let mut sc = Scenario::new_with(
        objects,
        &KEYS,
        31,
        "host_senders_and_natives_quotas_are_apart",
        "one object at every limit of each kind: a host sender's object and a native's are both stored, each at its own limits; the next of each is refused quota",
        ones,
    )
    .with_natives(ones, &natives);
    sc.put(at(1), A, "o1", stored(1), "host-a's envelope to host-b");
    sc.native_put(at(1), "n1", stored(1), "dev-phone's object to host-b");
    sc.put(at(1), A, "o2", put_refused("quota"), "");
    sc.native_put(at(1), "n2", put_refused("quota"), "");
    out.push(sc.finish());

    // 32: a native mailbox's reset.
    let mut sc = new(
        32,
        "a_native_mailbox_resets_on_its_own",
        "a reset of host-b's native mailbox under a new id loses what it held and leaves host senders' mailbox as it was; the old id is no mailbox now",
        Quotas::native(),
    );
    sc.put(at(1), A, "o1", stored(1), "");
    sc.native_put(at(1), "n1", stored(1), "");
    sc.heads_with(at(1), B, true, true, Some(1), "");
    let old = sc.native_mailbox_id(B);
    sc.reset_native(
        B,
        Reset::NewMailbox,
        "the Station can't vouch for the native mailbox's positions",
    );
    sc.heads_with(at(2), B, true, true, Some(0), "a new id, head 0");
    sc.sync(
        at(2),
        B,
        &old,
        0,
        refused("mailbox_sync_refused"),
        "the old id",
    );
    let host = sc.mailbox_id(B);
    sc.sync(
        at(2),
        B,
        &host,
        0,
        page(1, Some(1)),
        "host senders' mailbox, as it was",
    );
    out.push(sc.finish());

    out
}

// ----------------------------------------------------------- put checks

/// The Station's copy of the device list: log L of r9-vectors-membership-log
/// followed by `chain`, labels of r9-vectors-native-envelope's entries,
/// verified at T0.
fn native_list(chain: &[&str]) -> atem_client::membership::Membership {
    use atem_client::membership::{Entry, HostNow, Membership};
    let v = support::Vectors::load();
    let file = load("r9-vectors-native-envelope");
    let by_label: std::collections::BTreeMap<String, Entry> = file["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            (
                s(e, "label").to_owned(),
                Entry::from_strict(&support::strict(&e["entry"])).unwrap(),
            )
        })
        .collect();
    let mut entries = v.entries(&["E1", "E2", "E3", "E4", "E5", "E6"]);
    entries.extend(chain.iter().map(|l| by_label[*l].clone()));
    let now = HostNow {
        wall_ms: T0,
        mono_ms: 1_000,
        boot_id: "boot-1".into(),
    };
    let verified = Membership::verify_chain(ACCOUNT, &v.hash("E1"), &entries, &now).unwrap();
    assert!(verified.deferred.is_none());
    verified.membership
}

/// What `native_put_check` gives a put text on a list.
fn put_check_verdict(chain: &[&str], call: &str, now: u64) -> Value {
    use atem_client::host_mail::NativePutCheck;
    match atem_client::host_mail::native_put_check(&native_list(chain), call.as_bytes(), now) {
        NativePutCheck::Passed { body, .. } => json!({
            "verdict": "passed",
            "device_id": body.fields.device_id,
            "id": body.fields.id,
            "recipient": host_json(&body.fields.recipient.host_id, body.fields.recipient.host_trust_gen),
        }),
        NativePutCheck::Refused { code, .. } => json!({"verdict": "refused", "code": code.code()}),
        NativePutCheck::Unread(e) => json!({"verdict": "unread", "code": e.code()}),
    }
}

/// The Station's check of a phone's put on its own copy of the device list
/// (designs/offline-tasks.md §2.2; `native_put_check(list, bytes, now)`):
/// each forbidden cause, expired, unread, and the puts that pass.
fn put_checks(objects: &Objects) -> Vec<Value> {
    const B_LIST: [&str; 3] = ["N7_add_host_b", "N8_enc_b", "N9_add_desk"];
    let on_b = |more: &[&'static str]| -> Vec<&'static str> {
        B_LIST.iter().chain(more).copied().collect()
    };
    let put = |label: &str| {
        text(
            &MailboxPut::new(
                uuid4(&format!("put check {label}")),
                objects.get(label).clone(),
            )
            .to_json()
            .unwrap(),
        )
    };
    let passed = |label: &str, device: &str| {
        let id = s(&objects.get(label).to_json()["body"], "id").to_owned();
        json!({"verdict": "passed", "device_id": device, "id": id,
               "recipient": host_json("host-b", 1)})
    };
    let refused = |code: &str| json!({"verdict": "refused", "code": code});
    let at = T0 + MINUTE;
    // label, note, chain, the put's text, now, what the check gives.
    type Case<'a> = (&'a str, &'a str, Vec<&'a str>, String, u64, Value);
    let cases: Vec<Case> = vec![
        (
            "passes",
            "dev-phone (P-256), a native holding control, to host-b, current at generation 1",
            B_LIST.to_vec(),
            put("n1"),
            at,
            passed("n1", "dev-phone"),
        ),
        (
            "passes_ed25519",
            "dev-desk (Ed25519), a native holding control",
            B_LIST.to_vec(),
            put("d1"),
            at,
            passed("d1", "dev-desk"),
        ),
        (
            "not_a_member",
            "dev-evil: no member entry names it",
            B_LIST.to_vec(),
            put("evil1"),
            at,
            refused("forbidden"),
        ),
        (
            "a_service",
            "svc-discord: a member, not a native",
            B_LIST.to_vec(),
            put("svc1"),
            at,
            refused("forbidden"),
        ),
        (
            "demoted",
            "dev-phone without control (N10_demote_phone)",
            on_b(&["N10_demote_phone"]),
            put("n1"),
            at,
            refused("forbidden"),
        ),
        (
            "removed",
            "dev-phone removed",
            on_b(&["N10_remove_phone"]),
            put("n1"),
            at,
            refused("forbidden"),
        ),
        (
            "recovery_pending",
            "dev-newmac's recovery_add still pending: it holds nothing",
            on_b(&["N10_recovery_newmac"]),
            put("newmac1"),
            at,
            refused("forbidden"),
        ),
        (
            "recovery_approved",
            "dev-newmac in effect, holding control",
            on_b(&["N10_recovery_newmac", "N11_approve_newmac"]),
            put("newmac1"),
            at,
            passed("newmac1", "dev-newmac"),
        ),
        (
            "another_devices_signature",
            "dev-phone's body signed by dev-desk",
            B_LIST.to_vec(),
            put("n_forged"),
            at,
            refused("forbidden"),
        ),
        (
            "not_intact",
            "a sealed part its signed sealed_hash doesn't name",
            B_LIST.to_vec(),
            put("n_tampered"),
            at,
            refused("forbidden"),
        ),
        (
            "recipient_generation",
            "host-b at generation 2, which the list doesn't hold",
            B_LIST.to_vec(),
            put("n_to_b2"),
            at,
            refused("forbidden"),
        ),
        (
            "recipient_removed",
            "host-b removed",
            on_b(&["N10_remove_host_b"]),
            put("n1"),
            at,
            refused("forbidden"),
        ),
        (
            "recipient_not_yet_added",
            "log L alone: no host-b",
            vec![],
            put("n1"),
            at,
            refused("forbidden"),
        ),
        (
            "another_account",
            "an object naming another account than the list's",
            B_LIST.to_vec(),
            put("n_other_account"),
            at,
            refused("forbidden"),
        ),
        (
            "a_host_object",
            "a host sender's envelope on the phone's carrier",
            B_LIST.to_vec(),
            put("o1"),
            at,
            refused("forbidden"),
        ),
        (
            "expired",
            "at its expires_at",
            B_LIST.to_vec(),
            put("n_short"),
            T0 + 10 * MINUTE,
            refused("expired"),
        ),
        (
            "lifetime_too_long",
            "a lifetime over 24 hours",
            B_LIST.to_vec(),
            put("n_long"),
            at,
            refused("expired"),
        ),
        (
            "created_at_the_bound_ahead",
            "created 60 s after the Station's clock: taken",
            B_LIST.to_vec(),
            put("n1"),
            T0 - MAX_CREATED_AHEAD_MS,
            passed("n1", "dev-phone"),
        ),
        (
            "created_too_far_ahead",
            "created more than 60 s after the Station's clock: expired, so no far-future object holds a quota (review of row 2, L2)",
            B_LIST.to_vec(),
            put("n1"),
            T0 - MAX_CREATED_AHEAD_MS - 1,
            refused("expired"),
        ),
        (
            "forbidden_before_expired",
            "another account, at its expires_at: forbidden first",
            B_LIST.to_vec(),
            put("n_other_account"),
            T0 + HOUR,
            refused("forbidden"),
        ),
        (
            "unread",
            "not strict JSON: no frame (the carrier's own refusal)",
            B_LIST.to_vec(),
            "{".into(),
            at,
            json!({"verdict": "unread", "code": "not_strict"}),
        ),
    ];
    cases
        .into_iter()
        .map(|(label, note, chain, call, now, expect)| {
            assert_eq!(put_check_verdict(&chain, &call, now), expect, "{label}");
            json!({"label": label, "note": note, "chain": chain, "call": call, "now": now,
                   "expect": expect})
        })
        .collect()
}

// ----------------------------------------------------------------- file

const NOTE: &str = "The mailbox calls of host-work-v1 §11.5 (rules 1 to 11, agreed with Astation 2026-11-16) as the shared core's builders write them and its readers read them, and scenarios run against the Station's reference mailbox (atem_client::host_mail::reference::ReferenceMailbox). `objects`: the mailbox objects the calls carry ({label, note, object, object_hash, bytes}; `bytes` is the object's compact JSON, what a page carries, and what a put that carries it compact is charged), atem-envelope and atem-result objects sealed and signed by host-a, host-b and host-evil with their r9-vectors-keys host keys (the Station reads the body only and never verifies or opens). `object_hash`: known answers of SHA-256(enc([jcs(body), sig, enc, ct])), sig, enc and ct as decoded bytes, over `object_text` (a copy serialized again is the same object). `calls`: every valid message {name, op, direction, note, fields, wire}: `wire` is the exact text (compact, keys in RFC 8785 order, the builders' order), `direction` the reader that reads it (to_station: a host's call; to_host: a Station's answer; the other refuses it as wrong_message), `fields` what it reads as (a page's object as a value). `invalid`: texts a reader refuses {name, op, reader, code, wire}, one fault each, with the code the reader gives: too_large (over `max_message_bytes`, before any parse), not_strict, wrong_message, unknown_field or malformed. `bounds`: texts at and over the bounds (the message's, and an object's `max_served_object_bytes`) as `wire_fill` recipes ({prefix, fill, count, suffix, bytes}: prefix, count times fill, suffix), `accepts` or a `code`. `heads`: the calling host's mailbox head in heads (rule 6), read with the mailbox (`reader: mailbox`, a host whose welcome lists host.senders) or strictly (`reader: strict`, every other host): `accepts.mailbox` (absent: none announced) or a `code`; heads keeps its 256 KiB bound (`max_heads_bytes`). `scenarios`: event sequences against a fresh reference mailbox of the device list (`link.account_id`, `link.genesis_hash`) with the scenario's `quotas` and current `hosts`, seeded with `seed_hex`: each mailbox_id is the first 16 bytes of SHA-256(enc([\"atem-reference-mailbox-id-v1\", seed, account_id, genesis_hash (32 bytes), host_id, u64(host_trust_gen), u64(n)])) as a lowercase UUID v4 (version 4, variant 10), n counting the mailboxes minted for that receiving host from 0 (a Station mints a random one; the seed makes the vectors reproducible). A Station that mints random ids compares them up to a one-to-one renaming, learned from the heads, the answers and the states: every call names an id announced before it, but one that names an id no mailbox ever had (`only_the_mailboxs_own_host_syncs_and_marks_done`), which stays unknown under any renaming. Events: `call` (the bytes `call`, or the `call_fill` recipe, received at `at` ms on the link of `caller`, of `link`'s account, genesis and connection), `heads` (`heads_base` sent to `caller` at `at`, with `host_senders`), `reset` (of a receiving host's mailbox: `new_mailbox`, or `head_back` to a head under the same id), `hosts` (the Station's copy of the device list moved to these current hosts), `links` (the hosts with a link to the Station now, none at first: a mailbox_stored's `online` says whether its put's recipient is one) and `tick` (the clock at `at`). Each call or heads gives `expect` (the outcome: stored or already_stored at a position, put_refused with a code, dropped with why: the reader's code, page with its through, position and reset, done with removed, refused with the refusal's op, heads with the mailbox announced) and `answer` (the exact text sent back; none when dropped). Every event gives `state` after it: dropped calls, and each mailbox minted (receiving host, mailbox_id, head, stored objects: position, sender, id, object_hash, bytes, expires_at). The model's rules (where §11.5 leaves a choice, its \"reference mailbox's readings\", Atem's, for Astation's agreement): every transition first removes each object whose expires_at is at or before its time; a call the reader refuses is dropped and counted, and the shared put reader refuses (too_large) a put whose object, as received, is over `max_served_object_bytes` (524,013 bytes: 512 KiB less a page's own fields with every number at its largest, so that a page carries the object at every position; a page at position 1 could carry up to 524,073 bytes, but the bound is deliberately position-independent: Atem's reading, for Astation's agreement); a put is forbidden unless the caller is a current host at its link's generation, the body's sender host, of the link's account and genesis, and the recipient a current host at the generation it names; expired at or past its expires_at, with expires_at not after created_at, or more than `max_lifetime_ms` after it; then the key (calling host, body id) in the recipient's mailbox: the same object_hash is already_stored (charged nothing), another id_reused; then the quotas per sending host (its objects in every mailbox), receiving host (its mailbox) and account (every mailbox), in objects and in bytes as received (the object's exact text in the put, not the call's own fields; design II.4.3, \"the encoded wire bytes it received\"); then stored at head + 1, which mints the recipient's mailbox if it has none: a refused put mints none, and a page serves the object compact. A sync or done from a caller that isn't a current host at its link's generation (as for a put), or naming anything but the caller's own mailbox, is refused; a page lists the first stored object after `after` and its through is the position before the next stored object, or the head; with `after` past the head it is the reset page; a done removes what is at its position, if anything. A heads with host_senders mints the caller's mailbox if it has none; heads is the Station's announcement, and checks no current host. A reset to a new mailbox mints the next id and loses everything the old one held; head_back loses what was stored after that head and stores the next object after it. Natives' mailboxes (designs/offline-tasks.md §2, agreed with Astation, #120 7689760742, items 1 and 4): `native_objects` are atem-native-envelope objects ({label, note, signed_with, object, object_hash, bytes}) signed by r9-vectors-keys device keys (dev-phone P-256, dev-desk Ed25519, dev-evil, dev-newmac, and svc-discord, a service) and sealed to host-a-enc-1 or host-b-enc-1; small ones are a stop's size, at most 4 KiB as received, the big ones tasks as the builder seals them, padded with the fewest spaces that put the object over 4 KiB (review of row 2: the Station tells a task from a stop by size only, so every task's object is over 4 KiB and the reserve stays free for a cancel or an interrupt), and stop_4096 and stop_4097 objects of exactly 4,096 and 4,097 bytes as received, either side of the line. Each receiving host has a second mailbox, its native mailbox, with its own ids (`native_mailbox_id_label` in place of the host mailbox's label), positions, quotas and announcement: objects are routed by type, a phone's put of a native's object (`native_put` events: the mailbox_put frame `call` its HTTPS carrier received at `at`, from a caller the Station admitted for this account) to its recipient's native mailbox, a host link's put of one forbidden, a phone's put of anything else forbidden; a put the reader refuses is dropped, no frame (too_large is HTTP 413 there). A phone's put is forbidden unless its object names this account and genesis, its sender is one of the Station's natives (`natives`: current native members holding control, each with its r9-vectors-keys auth key; `natives` events move them) and its signature verifies with that key over enc([\"atem-native-envelope-v1\", jcs(body)]) with its sealed_hash naming enc and ct, and its recipient is a current host at the generation it names; then expired as a host's, or when its created_at is more than 60 s after the Station's clock (no far-future object holds a quota; review of row 2, L2); then the key (device_id, id) in the native mailbox (the same object_hash already_stored, another id_reused); then natives' quotas (a scenario's `native_quotas`, else `native_quotas`: per sending native in every native mailbox, per native mailbox, per account's native mailboxes, apart from host senders'), each keeping a reserve within the limit (`native_reserve`): objects // 16 objects and that many x 4 KiB of bytes that only an object of at most 4 KiB as received may take, so a larger object may use the limit less the reserve and a small one the whole limit (Astation's reserve as its Station computes it, offline-tasks.md §2.3; the arithmetic is Atem's reading, for Astation's confirmation); then stored at head + 1, minting the native mailbox. `heads` events with `native_mail` add the caller's own native mailbox head (`native_mailbox`), minted then, as `host_senders` adds `mailbox`; sync and done name either of the caller's own two mailboxes; `reset` events with `kind: native` reset a native mailbox alone. A state lists `native_mailboxes` once there is one. `heads` cases read with `native_mail` (a host that announced host.native_mail) or `both` take `native_mailbox`; every other reader refuses it. `put_checks`: native_put_check(list, put text, now), the Station's own check on its copy of the device list (log L followed by `chain`, labels of r9-vectors-native-envelope's entries, verified at T0): `expect` passed (device_id, id, recipient), refused with its code, or unread with the reader's code. A `mailbox_sync_refused` or `mailbox_done_refused` may echo the refused call's `mailbox_id` (optional, a lowercase UUID v4, never null: Atem's proposal 1, agreed by Astation, #120 7808168877, sent only toward a host that announced host.native_mail; `calls` has each with and without it); the reference mailbox never echoes it.";

fn mailbox_call_vectors() -> Value {
    let objects = Objects::make();
    let calls = calls(&objects);
    let invalid = invalid(&objects, &calls);
    let file = json!({
        "name": FILE,
        "kind": "vectors",
        "requires": "r9",
        "note": NOTE,
        "max_message_bytes": MAX_MAILBOX_MESSAGE_BYTES,
        "max_heads_bytes": HEADS_MAX_BYTES,
        "max_served_object_bytes": MAX_SERVED_OBJECT_BYTES,
        "max_lifetime_ms": MAX_LIFETIME_MS,
        "link": {
            "account_id": ACCOUNT,
            "genesis_hash": genesis_hash().to_hex(),
            "connection_id": CONNECTION,
        },
        "seed_hex": hex(&seed()),
        "heads_base": text(&heads_base().to_json().unwrap()),
        "objects": objects.file(),
        "native_objects": objects.native_file(),
        "native_quotas": quotas_json(&Quotas::native()),
        "native_reserve": {
            "reserved_object_bytes": RESERVED_OBJECT_BYTES,
            "divisor": atem_client::host_mail::reference::RESERVE_DIVISOR,
        },
        "native_mailbox_id_label": "atem-reference-native-mailbox-id-v1",
        "object_hash": object_hash_cases(&objects),
        "calls": calls,
        "invalid": invalid,
        "bounds": bounds(&objects),
        "heads": heads_cases(),
        "scenarios": scenarios(&objects),
        "put_checks": put_checks(&objects),
    });
    // Every invalid text is refused as the case says, while it is written.
    for case in file["invalid"].as_array().unwrap() {
        let got = read(s(case, "reader"), s(case, "wire").as_bytes()).map(drop);
        assert!(
            same_code(got.clone(), s(case, "code")),
            "{}: {got:?}",
            case["name"]
        );
    }
    file
}

/// Codes compared by name (`Malformed` carries the field).
fn same_code(got: Result<(), RelayError>, code: &str) -> bool {
    matches!(got, Err(e) if e.code() == code)
}

fn file() -> Value {
    load(FILE)
}

// --------------------------------------------------------------- tests

/// Writes the file from `mailbox_call_vectors`.
#[test]
#[ignore = "writes the mailbox-calls vectors"]
fn write_mailbox_call_vectors() {
    let mut text = serde_json::to_string_pretty(&mailbox_call_vectors()).unwrap();
    text.push('\n');
    std::fs::write(fixtures_dir().join(format!("{FILE}.json")), text).unwrap();
}

#[test]
fn mailbox_calls_file_is_what_the_shared_core_makes() {
    let file = file();
    assert_eq!(file["name"], FILE);
    assert_eq!(file["kind"], "vectors");
    assert_eq!(file["requires"], "r9");
    let keys: BTreeSet<&str> = file
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        BTreeSet::from([
            "name",
            "kind",
            "requires",
            "note",
            "max_message_bytes",
            "max_heads_bytes",
            "max_served_object_bytes",
            "max_lifetime_ms",
            "link",
            "seed_hex",
            "heads_base",
            "objects",
            "native_objects",
            "native_quotas",
            "native_reserve",
            "native_mailbox_id_label",
            "object_hash",
            "calls",
            "invalid",
            "bounds",
            "heads",
            "scenarios",
            "put_checks",
        ])
    );
    assert_eq!(
        file,
        mailbox_call_vectors(),
        "regenerate with write_mailbox_call_vectors"
    );
}

#[test]
fn mailbox_calls_build_and_read_byte_for_byte() {
    let file = file();
    assert_eq!(
        u(&file, "max_message_bytes") as usize,
        MAX_MAILBOX_MESSAGE_BYTES
    );
    let mut ops = BTreeSet::new();
    for case in file["calls"].as_array().unwrap() {
        let name = s(case, "name");
        let op = s(case, "op");
        let wire = s(case, "wire");
        assert_eq!(text(&build(op, &case["fields"])), wire, "{name}: built");
        let direction = s(case, "direction");
        assert_eq!(
            read(direction, wire.as_bytes()).unwrap(),
            case["fields"],
            "{name}: read"
        );
        let other = if direction == "to_station" {
            "to_host"
        } else {
            "to_station"
        };
        assert_eq!(
            read(other, wire.as_bytes()),
            Err(RelayError::WrongMessage),
            "{name}"
        );
        ops.insert(op.to_owned());
    }
    assert_eq!(
        ops,
        atem_client::host_mail::mailbox::op::ALL
            .iter()
            .map(|op| op.to_string())
            .collect(),
        "every call and answer has a case"
    );
    // The put refusals: one case per code.
    let codes: BTreeSet<&str> = file["calls"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["op"] == "mailbox_put_refused")
        .map(|c| s(&c["fields"], "code"))
        .collect();
    assert_eq!(
        codes,
        BTreeSet::from(["quota", "id_reused", "expired", "forbidden"])
    );
}

#[test]
fn mailbox_calls_refuse_the_invalid_texts() {
    let file = file();
    for case in file["invalid"].as_array().unwrap() {
        let got = read(s(case, "reader"), s(case, "wire").as_bytes()).map(drop);
        assert!(
            same_code(got.clone(), s(case, "code")),
            "{}: {got:?}",
            case["name"]
        );
    }
    for case in file["bounds"].as_array().unwrap() {
        let name = s(case, "name");
        let wire = from_recipe(&case["wire_fill"]);
        assert_eq!(wire.len() as u64, u(&case["wire_fill"], "bytes"), "{name}");
        let got = read(s(case, "reader"), wire.as_bytes()).map(drop);
        match case.get("code") {
            Some(code) => assert!(same_code(got, code.as_str().unwrap()), "{name}"),
            None => assert_eq!(got, Ok(()), "{name}"),
        }
    }
}

#[test]
fn mailbox_heads_forms() {
    let file = file();
    assert_eq!(u(&file, "max_heads_bytes") as usize, HEADS_MAX_BYTES);
    for case in file["heads"].as_array().unwrap() {
        let name = s(case, "name");
        let wire = match case.get("wire_fill") {
            Some(recipe) => from_recipe(recipe),
            None => s(case, "wire").to_owned(),
        };
        let got = read_heads(s(case, "reader"), wire.as_bytes());
        match case.get("code") {
            Some(code) => assert!(same_code(got.map(drop), code.as_str().unwrap()), "{name}"),
            None => assert_eq!(got.unwrap(), case["accepts"], "{name}"),
        }
    }
}

#[test]
fn mailbox_object_hash_known_answers() {
    let file = file();
    for case in file["object_hash"].as_array().unwrap() {
        let object = SignedObject::parse(s(case, "object_text").as_bytes()).unwrap();
        assert_eq!(
            object_hash(&object).to_hex(),
            s(case, "object_hash"),
            "{}",
            case["name"]
        );
    }
    for v in file["objects"].as_array().unwrap() {
        let object = SignedObject::parse(text(&v["object"]).as_bytes()).unwrap();
        assert_eq!(object_hash(&object).to_hex(), s(v, "object_hash"));
        assert_eq!(object.to_json().to_string().len() as u64, u(v, "bytes"));
    }
    // Natives' objects: each reads as one, signed by the key it names.
    let keys = Keys::load();
    for v in file["native_objects"].as_array().unwrap() {
        let object = SignedObject::parse(text(&v["object"]).as_bytes()).unwrap();
        assert!(atem_client::host_mail::NativeBody::from_object(&object).is_ok());
        assert_eq!(object_hash(&object).to_hex(), s(v, "object_hash"));
        assert_eq!(object.to_json().to_string().len() as u64, u(v, "bytes"));
        let signer = s(v, "signed_with").trim_end_matches("/auth");
        object.verify(&keys.public(signer)).unwrap();
    }
    // The served bound: a page with every field at its largest and an
    // object of exactly that many bytes is 512 KiB.
    assert_eq!(
        u(&file, "max_served_object_bytes") as usize,
        MAX_SERVED_OBJECT_BYTES
    );
}

/// Every scenario's events, from the file, against a fresh reference
/// mailbox: each answer, outcome and state as the file says.
#[test]
fn mailbox_scenarios_against_the_reference_mailbox() {
    let file = file();
    let link_of = |caller: &Value| LinkAssociation {
        account_id: s(&file["link"], "account_id").into(),
        genesis_hash: Hash32::from_hex(s(&file["link"], "genesis_hash")).unwrap(),
        host_id: s(caller, "host_id").into(),
        host_trust_gen: u(caller, "host_trust_gen"),
        connection_id: s(&file["link"], "connection_id").into(),
    };
    let base = Heads::decode(s(&file, "heads_base").as_bytes()).unwrap();
    let seed: [u8; 32] = unhex32(s(&file, "seed_hex"));
    let mut events = 0;
    for sc in file["scenarios"].as_array().unwrap() {
        let name = s(sc, "name");
        let mut m = ReferenceMailbox::new(
            s(&file["link"], "account_id"),
            Hash32::from_hex(s(&file["link"], "genesis_hash")).unwrap(),
            quotas_of(&sc["quotas"]),
            seed,
        )
        .unwrap()
        .list_moved(hosts_of(&sc["hosts"]));
        // Natives' quotas and the Station's natives, where the scenario
        // names them.
        if let Some(q) = sc.get("native_quotas") {
            m = m.with_native_quotas(quotas_of(q));
        }
        if let Some(natives) = sc.get("natives") {
            m = m.natives_moved(natives_of(&KEYS, &strs(natives)));
        }
        for (n, e) in sc["events"].as_array().unwrap().iter().enumerate() {
            let what = format!("{name} event {n}");
            match s(e, "event") {
                "call" => {
                    let bytes = match e.get("call") {
                        Some(call) => call.as_str().unwrap().as_bytes().to_vec(),
                        None => from_recipe(&e["call_fill"]).into_bytes(),
                    };
                    let t = m.call(&link_of(&e["caller"]), &bytes, u(e, "at")).unwrap();
                    assert_eq!(outcome_json(&t.outcome), e["expect"], "{what}");
                    assert_eq!(
                        t.answer.as_ref().map(text),
                        e.get("answer").map(|a| a.as_str().unwrap().to_owned()),
                        "{what}"
                    );
                    m = t.next;
                }
                "native_put" => {
                    let t = m.native_put(s(e, "call").as_bytes(), u(e, "at"));
                    assert_eq!(outcome_json(&t.outcome), e["expect"], "{what}");
                    assert_eq!(
                        t.answer.as_ref().map(text),
                        e.get("answer").map(|a| a.as_str().unwrap().to_owned()),
                        "{what}"
                    );
                    m = t.next;
                }
                "natives" => m = m.natives_moved(natives_of(&KEYS, &strs(&e["natives"]))),
                "heads" => {
                    let t = m
                        .heads_with(
                            &link_of(&e["caller"]),
                            &base,
                            e["host_senders"].as_bool().unwrap(),
                            e.get("native_mail") == Some(&json!(true)),
                            u(e, "at"),
                        )
                        .unwrap();
                    assert_eq!(outcome_json(&t.outcome), e["expect"], "{what}");
                    assert_eq!(text(&t.answer.unwrap()), s(e, "answer"), "{what}");
                    m = t.next;
                }
                "reset" => {
                    let reset = match &e["reset"] {
                        Value::String(r) if r == "new_mailbox" => Reset::NewMailbox,
                        other => Reset::HeadBack {
                            head: u(other, "head_back"),
                        },
                    };
                    let kind = match e.get("kind").and_then(Value::as_str) {
                        Some("native") => MailboxKind::Native,
                        _ => MailboxKind::Host,
                    };
                    m = m
                        .reset_of(kind, s(e, "host_id"), u(e, "host_trust_gen"), reset)
                        .unwrap();
                }
                "hosts" => m = m.list_moved(hosts_of(&e["hosts"])),
                "links" => {
                    m = m.links_moved(strs(&e["online"]).into_iter().map(str::to_owned));
                }
                "tick" => m = m.tick(u(e, "at")),
                other => panic!("{what}: no event {other}"),
            }
            assert_eq!(state_json(&m), e["state"], "{what}: state");
            events += 1;
        }
    }
    assert!(events >= 80, "{events} events");
}

/// What the scenarios cover: every outcome of the reference mailbox, every
/// put refusal, every event kind.
#[test]
fn mailbox_scenarios_cover_every_outcome() {
    let file = file();
    let mut outcomes = BTreeSet::new();
    let mut kinds = BTreeSet::new();
    for sc in file["scenarios"].as_array().unwrap() {
        for e in sc["events"].as_array().unwrap() {
            kinds.insert(s(e, "event").to_owned());
            if let Some(expect) = e.get("expect") {
                let mut key = s(expect, "outcome").to_owned();
                for detail in ["code", "why", "op"] {
                    if let Some(d) = expect.get(detail) {
                        key = format!("{key} {}", d.as_str().unwrap());
                    }
                }
                if expect.get("reset") == Some(&json!(true)) {
                    key.push_str(" reset");
                }
                outcomes.insert(key);
            }
        }
    }
    for want in [
        "stored",
        "already_stored",
        "put_refused quota",
        "put_refused id_reused",
        "put_refused expired",
        "put_refused forbidden",
        "dropped not_strict",
        "dropped malformed",
        "dropped wrong_message",
        "dropped too_large",
        "page",
        "page reset",
        "done",
        "refused mailbox_sync_refused",
        "refused mailbox_done_refused",
        "heads",
    ] {
        assert!(outcomes.contains(want), "no scenario gives {want}");
    }
    assert_eq!(
        kinds,
        BTreeSet::from(
            [
                "call",
                "heads",
                "reset",
                "hosts",
                "links",
                "tick",
                "native_put",
                "natives"
            ]
            .map(String::from)
        )
    );
}

/// The Station's check of a phone's put on its own copy of the device
/// list, every case as the file says.
#[test]
fn native_put_checks_on_the_stations_list() {
    let file = file();
    let mut verdicts = BTreeSet::new();
    for case in file["put_checks"].as_array().unwrap() {
        let chain = strs(&case["chain"]);
        let got = put_check_verdict(&chain, s(case, "call"), u(case, "now"));
        assert_eq!(got, case["expect"], "{}", case["label"]);
        verdicts.insert(format!(
            "{} {}",
            s(&got, "verdict"),
            got.get("code").and_then(Value::as_str).unwrap_or("")
        ));
    }
    for want in [
        "passed ",
        "refused forbidden",
        "refused expired",
        "unread not_strict",
    ] {
        assert!(verdicts.contains(want), "no put check gives {want}");
    }
    // The natives' starting figures and the reserve, as the model has them.
    assert_eq!(quotas_of(&file["native_quotas"]), Quotas::native());
    assert_eq!(
        u(&file["native_reserve"], "reserved_object_bytes"),
        RESERVED_OBJECT_BYTES
    );
    assert_eq!(
        file["native_mailbox_id_label"],
        "atem-reference-native-mailbox-id-v1"
    );
    // A native mailbox id, from its own label.
    assert_ne!(
        native_mailbox_id(&seed(), ACCOUNT, &genesis_hash(), "host-b", 1, 0),
        atem_client::host_mail::reference::mailbox_id(
            &seed(),
            ACCOUNT,
            &genesis_hash(),
            "host-b",
            1,
            0
        )
    );
}

fn strs(v: &Value) -> Vec<&str> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect()
}
