//! Fixtures the `host_mail` tests share (test builds only).
use crate::encoding::Hash32;
use crate::host_mail::{
    EnvelopePlain, HostRef, ItemRequest, MailFields, MailItem, NativeFields, NativePlain,
    ResultPlain, SealedTarget, seal_native_envelope,
};
use crate::keys::{PublicKey, enc_kid};
use crate::membership::Head;
use crate::provider::{KeyId, KeyProvider};
use crate::session::host_work::{ContextKind, ContextSnapshot, ReplyState, ResultReply, digest};
use crate::session::items::Kind;
use crate::signed::SignedObject;
use crate::software::SoftwareKeys;

/// UUID v4s.
pub(crate) const ID: &str = "6f1c2a4e-3b7d-4e8a-9c01-2d5f7a9b3c4e";
pub(crate) const ID2: &str = "7a2d3b5f-4c8e-4f9b-8d12-3e6a8b0c4d5f";
/// A UUID v5 (the id of a task's reply).
pub(crate) const REPLY_ID: &str = "9b1deb4d-3b7d-5bad-9bdd-2b0d7b3dcb6d";

/// The project an envelope names.
pub(crate) const PROJECT: &str = "3f0c9a52-7d1e-4b8a-9c46-2e5d8f71a0b3";

pub(crate) const CREATED_AT: u64 = 1_793_620_800_000;
pub(crate) const EXPIRES_AT: u64 = 1_793_707_200_000;

/// The sending host A with its `host_key`, and the receiving host B with
/// its `enc_key`, each behind its own provider (fixed keys, so two rigs
/// agree).
pub(crate) struct Rig {
    pub sender: SoftwareKeys,
    pub receiver: SoftwareKeys,
    pub host_key: KeyId,
    pub enc_key: KeyId,
    pub enc_pub: PublicKey,
}

impl Rig {
    pub fn new() -> Self {
        let mut sender = SoftwareKeys::new();
        let host_key = KeyId::new("host-key");
        sender.insert_ed25519(host_key.clone(), &[7u8; 32]);
        let mut receiver = SoftwareKeys::new();
        let enc_key = KeyId::new("enc-key");
        receiver.insert_x25519(enc_key.clone(), &[9u8; 32]);
        let enc_pub = receiver.public_key(&enc_key).unwrap();
        Rig {
            sender,
            receiver,
            host_key,
            enc_key,
            enc_pub,
        }
    }

    /// A task's envelope from host A (`host-a`, generation 2) to host B
    /// (`host-b`, generation 3).
    pub fn fields(&self) -> MailFields {
        MailFields {
            account_id: "acct-test-1".into(),
            genesis_hash: Hash32([0x11; 32]),
            sender: HostRef {
                host_id: "host-a".into(),
                host_trust_gen: 2,
            },
            recipient: HostRef {
                host_id: "host-b".into(),
                host_trust_gen: 3,
            },
            enc_kid: enc_kid(&self.enc_pub).unwrap(),
            id: ID.into(),
            created_at: CREATED_AT,
            expires_at: EXPIRES_AT,
            signed_at_head: Head {
                seq: 31,
                hash: Hash32([0x22; 32]),
            },
            item: Some(MailItem {
                kind: Kind::Task,
                project_id: PROJECT.into(),
            }),
        }
    }

    /// [`Rig::fields`] of a result: it names no item.
    pub fn result_fields(&self) -> MailFields {
        MailFields {
            item: None,
            ..self.fields()
        }
    }

    pub fn host_key_public(&self) -> PublicKey {
        self.sender.public_key(&self.host_key).unwrap()
    }

    /// A native member's object from `dev-phone` (a fixed P-256 key,
    /// [`Rig::native_key`]) to host B, sealed to its `enc_key`: a cancel.
    pub fn native_object(&self) -> SignedObject {
        let mut keys = SoftwareKeys::new();
        keys.insert_p256(KeyId::new("dev-phone"), &[5u8; 32])
            .unwrap();
        let f = self.fields();
        let fields = NativeFields {
            account_id: f.account_id,
            genesis_hash: f.genesis_hash,
            device_id: "dev-phone".into(),
            recipient: f.recipient,
            enc_kid: f.enc_kid,
            id: ID2.into(),
            created_at: f.created_at,
            expires_at: f.expires_at,
            signed_at_head: f.signed_at_head,
        };
        let plain = NativePlain::Cancel { task_id: ID.into() };
        seal_native_envelope(
            &keys,
            &KeyId::new("dev-phone"),
            &fields,
            &plain,
            &self.enc_pub,
        )
        .unwrap()
    }

    /// The key [`Rig::native_object`] is signed with.
    pub fn native_key(&self) -> PublicKey {
        let mut keys = SoftwareKeys::new();
        keys.insert_p256(KeyId::new("dev-phone"), &[5u8; 32])
            .unwrap();
        keys.public_key(&KeyId::new("dev-phone")).unwrap()
    }
}

/// A task's request to any agent of the project on host B.
pub(crate) fn request() -> ItemRequest {
    ItemRequest {
        target: SealedTarget::default(),
        workflow_id: ID2.into(),
        from_session: None,
        text: "Review the contract".into(),
        context: vec![],
        reply_to: None,
    }
}

/// A Memory snapshot whose text is `len` bytes.
pub(crate) fn snapshot(index: usize, len: usize) -> ContextSnapshot {
    let text = "a".repeat(len);
    ContextSnapshot {
        kind: ContextKind::Memory,
        id: format!("ctx-{index}"),
        version: 1,
        digest: digest(text.as_bytes()),
        text,
    }
}

/// A request whose plaintext is exactly `target` bytes (three snapshots, the
/// last one sized to fit). (Built without encoding it, so `target` may be
/// beyond the bound.)
pub(crate) fn request_of_size(target: usize) -> ItemRequest {
    let build = |last: usize| ItemRequest {
        context: vec![
            snapshot(0, 80 * 1024),
            snapshot(1, 80 * 1024),
            snapshot(2, last),
        ],
        ..request()
    };
    let probe = 40 * 1024;
    let len = |r: ItemRequest| EnvelopePlain::Request(r).to_bytes().unwrap().len();
    // The text is ASCII with no escapes: one byte per byte.
    build(probe + target - len(build(probe)))
}

/// [`reply`] to the task `task_id`: its `result_id` is the task's
/// (host-work-v1 §11.5, "`result_id`"), as the sending host takes it.
pub(crate) fn reply_to(task_id: &str, contexts: usize) -> ResultReply {
    ResultReply {
        result_id: crate::session::host_work::result_id(task_id),
        ..reply(contexts)
    }
}

/// A submitted reply carrying `contexts` snapshots of 128 KiB each.
pub(crate) fn reply(contexts: usize) -> ResultReply {
    let text = "Done: the contract reads well.".to_owned();
    ResultReply {
        result_id: REPLY_ID.into(),
        state: ReplyState::Submitted,
        digest: digest(text.as_bytes()),
        text,
        context: (0..contexts).map(|i| snapshot(i, 128 * 1024)).collect(),
        submitted_at: Some(CREATED_AT + 60_000),
        dropped: false,
    }
}

/// A `result` plaintext whose `jcs` is exactly `target` bytes: a reply with
/// three snapshots, the last one sized to fit. (Built without encoding it,
/// so `target` may be beyond the bound.)
pub(crate) fn result_of_size(target: usize) -> ResultPlain {
    let build = |last: usize| {
        let mut reply = reply(0);
        reply.context = vec![
            snapshot(0, 60 * 1024),
            snapshot(1, 60 * 1024),
            snapshot(2, last),
        ];
        ResultPlain::Result {
            task_id: ID2.into(),
            reply,
        }
    };
    let probe = 40 * 1024;
    let base = build(probe).to_bytes().unwrap().len();
    // The text is ASCII with no escapes: one byte per byte.
    let plain = build(probe + target - base);
    if target <= crate::host_mail::MAX_PLAINTEXT_BYTES {
        assert_eq!(plain.to_bytes().unwrap().len(), target);
    }
    plain
}
