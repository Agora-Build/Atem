//! A phone for the binary tests (designs/offline-tasks.md §1, §2.2, §7.3):
//! a native member of the test's device list that seals its objects with
//! the shared core (`atem_client::host_mail::seal_native_for`, the phone's
//! builder: the account, the pin, the head signed at and the recipient
//! taken from its own verified list) and puts them through the fake
//! Station ([`FakeStation::put_native`], the Station's check
//! `native_put_check`, as over the phone's HTTPS carrier). Its `auth_key`
//! is the P-256 key [`TestLog::add_native`] gives the device. It is no
//! app: no outbox, no resends of its own (a test puts an object again,
//! byte for byte, as the phone's resend does, §5).
//!
//! What it makes: a task (`work_enqueue`'s fields), a `cancel`, an
//! `interrupt` (with or without `rollback`) and a `complete`, each sealed
//! to a host the list holds a `host_enc_key` for; and, for the host's
//! refusals, objects a Station that skips its checks would store: forged
//! (the phone's body signed with another key), sealed for another host
//! (the body naming it), sealed to a key the host doesn't hold, and an
//! object of the phone's whose id another object of its already took.

use super::r9log::{TestLog, auth, secret};
use super::station::FakeStation;
use atem_client::host_mail::mailbox::{MailboxPut, MailboxPutRefused, MailboxStored, PutRefusal};
use atem_client::host_mail::{
    NativeFields, NativePlain, NativeRollback, NativeSend, native_recipient, seal_native_envelope,
    seal_native_for,
};
use atem_client::membership::Membership;
use atem_client::session::host_work::{ContextSnapshot, HostTarget, WorkTask};
use atem_client::{KeyId, KeyProvider, SignedObject, SoftwareKeys};
use serde_json::Value;

/// How long a stop lives (its `expires_at` after now).
const STOP_LIFE_MS: u64 = 60 * 60 * 1000;

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn uuid() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// A native member's device: its id and its `auth_key`.
pub struct Phone {
    pub device_id: String,
    keys: SoftwareKeys,
}

/// What the Station answered a put.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Put {
    Stored,
    Refused(PutRefusal),
    /// The carrier's own refusal of bytes the shared reader refuses.
    Unread,
}

impl Phone {
    /// The native `device_id` of a [`TestLog`] (its P-256 `auth_key` from
    /// `secret("<device_id> auth")`, as [`TestLog::add_native`] makes it).
    pub fn new(device_id: &str) -> Phone {
        let mut keys = SoftwareKeys::new();
        keys.insert_p256(auth(device_id), &secret(&format!("{device_id} auth")))
            .unwrap();
        Phone {
            device_id: device_id.to_owned(),
            keys,
        }
    }

    /// `plain` sealed to `host_id` by the phone's builder, from its own
    /// verified `list`, made now and alive until `expires_at`.
    pub fn seal(
        &self,
        list: &Membership,
        host_id: &str,
        plain: &NativePlain,
        expires_at: u64,
    ) -> SignedObject {
        let send = NativeSend {
            device_id: self.device_id.clone(),
            host_id: host_id.to_owned(),
            created_at: now_ms() - 1_000,
            expires_at,
        };
        seal_native_for(&self.keys, &auth(&self.device_id), list, &send, plain)
            .expect("the phone's builder seals it")
    }

    /// The task `task` (`work_enqueue`'s `task`, as the channel's request
    /// carries it) to `host_id` through `route_id` at `route_revision`: the
    /// envelope's deadline is the task's.
    pub fn task(
        &self,
        list: &Membership,
        host_id: &str,
        route_id: &str,
        route_revision: u64,
        task: &Value,
    ) -> SignedObject {
        let plain = task_plain(list, host_id, route_id, route_revision, task);
        let expires_at = task["expires_at"].as_u64().unwrap();
        self.seal(list, host_id, &plain, expires_at)
    }

    /// A `cancel` of `task_id`, alive an hour.
    pub fn cancel(&self, list: &Membership, host_id: &str, task_id: &str) -> SignedObject {
        let plain = NativePlain::Cancel {
            task_id: task_id.to_owned(),
        };
        self.seal(list, host_id, &plain, now_ms() + STOP_LIFE_MS)
    }

    /// An `interrupt` of `task_id`, with `rollback` (its rollback task's
    /// id) to stop and roll back, alive an hour.
    pub fn interrupt(
        &self,
        list: &Membership,
        host_id: &str,
        task_id: &str,
        rollback: Option<&str>,
    ) -> SignedObject {
        let plain = NativePlain::Interrupt {
            task_id: task_id.to_owned(),
            rollback: rollback.map(|id| NativeRollback {
                task_id: id.to_owned(),
            }),
        };
        self.seal(list, host_id, &plain, now_ms() + STOP_LIFE_MS)
    }

    /// A `complete` of `task_id` with `result`, alive an hour.
    pub fn complete(
        &self,
        list: &Membership,
        host_id: &str,
        task_id: &str,
        result: ContextSnapshot,
    ) -> SignedObject {
        let plain = NativePlain::Complete {
            task_id: task_id.to_owned(),
            result,
        };
        self.seal(list, host_id, &plain, now_ms() + STOP_LIFE_MS)
    }

    /// The body's fields the builder would make for `host_id` (its newest
    /// generation and current key in `list`), `id` the object's id, made
    /// now, alive until `expires_at`; with the recipient's key.
    fn fields(
        &self,
        list: &Membership,
        host_id: &str,
        id: &str,
        expires_at: u64,
    ) -> (NativeFields, atem_client::PublicKey) {
        let to = native_recipient(list, host_id).expect("a host the list can seal to");
        let fields = NativeFields {
            account_id: list.account_id().to_owned(),
            genesis_hash: list.genesis_hash(),
            device_id: self.device_id.clone(),
            recipient: to.host,
            enc_kid: to.enc_kid,
            id: id.to_owned(),
            created_at: now_ms() - 1_000,
            expires_at,
            signed_at_head: list.head(),
        };
        (fields, to.enc_key)
    }

    /// `plain` sealed as the builder would, its object id `id` (the
    /// builder mints one; a test that needs two objects under one id, a
    /// phone that reused one, names it).
    pub fn seal_with_id(
        &self,
        list: &Membership,
        host_id: &str,
        id: &str,
        plain: &NativePlain,
        expires_at: u64,
    ) -> SignedObject {
        let (fields, enc_key) = self.fields(list, host_id, id, expires_at);
        seal_native_envelope(&self.keys, &auth(&self.device_id), &fields, plain, &enc_key)
            .expect("sealed")
    }

    /// The phone's object signed with a key that isn't its own (one only
    /// the forger holds): forged.
    pub fn forged(
        &self,
        list: &Membership,
        host_id: &str,
        plain: &NativePlain,
        expires_at: u64,
    ) -> SignedObject {
        let (fields, enc_key) = self.fields(list, host_id, &uuid(), expires_at);
        let mut forger = SoftwareKeys::new();
        let key = KeyId::new("forger");
        forger
            .insert_p256(key.clone(), &secret("a forger's key"))
            .unwrap();
        seal_native_envelope(&forger, &key, &fields, plain, &enc_key).expect("sealed")
    }

    /// `plain` sealed by the phone for `other_host` (a host of `list` with
    /// a `host_enc_key`): stored in another host's native mailbox, it is
    /// misrouted there.
    pub fn for_other_host(
        &self,
        list: &Membership,
        other_host: &str,
        plain: &NativePlain,
        expires_at: u64,
    ) -> SignedObject {
        self.seal(list, other_host, plain, expires_at)
    }

    /// `plain` sealed by the phone for `host_id`, but to an X25519 key the
    /// host doesn't hold (`label`'s), named by its `enc_kid`.
    pub fn to_unknown_key(
        &self,
        list: &Membership,
        host_id: &str,
        label: &str,
        plain: &NativePlain,
        expires_at: u64,
    ) -> SignedObject {
        let (mut fields, _) = self.fields(list, host_id, &uuid(), expires_at);
        let mut other = SoftwareKeys::new();
        let enc = KeyId::new("other enc");
        other.insert_x25519(enc.clone(), &secret(label));
        let enc_key = other.public_key(&enc).unwrap();
        fields.enc_kid = atem_client::keys::enc_kid(&enc_key).unwrap();
        seal_native_envelope(&self.keys, &auth(&self.device_id), &fields, plain, &enc_key)
            .expect("sealed")
    }

    /// `object` put through `station` as the phone's HTTPS carrier puts it
    /// (a `mailbox_put` frame of its own): what the Station answered.
    pub fn put(station: &mut FakeStation, object: &SignedObject) -> Put {
        let frame = MailboxPut::new(uuid(), object.clone())
            .to_json()
            .unwrap()
            .to_string();
        match station.put_native(frame.as_bytes()) {
            None => Put::Unread,
            Some(answer) => {
                if MailboxStored::decode(answer.as_bytes()).is_ok() {
                    Put::Stored
                } else {
                    Put::Refused(
                        MailboxPutRefused::decode(answer.as_bytes())
                            .expect("a put's answer")
                            .code,
                    )
                }
            }
        }
    }

    /// [`Phone::put`], stored: its position in its host's native mailbox.
    #[track_caller]
    pub fn put_stored(station: &mut FakeStation, object: &SignedObject) -> u64 {
        assert_eq!(Phone::put(station, object), Put::Stored);
        station
            .native_position_of(&object_id(object))
            .expect("stored")
    }
}

/// `task` (`work_enqueue`'s `task`) to `host_id` through `route_id` at
/// `route_revision`, as a native's `task` plaintext: its `host` the
/// recipient `list` names (§1.5).
pub fn task_plain(
    list: &Membership,
    host_id: &str,
    route_id: &str,
    route_revision: u64,
    task: &Value,
) -> NativePlain {
    let to = native_recipient(list, host_id).expect("a host the list can seal to");
    NativePlain::Task {
        host: HostTarget {
            account_id: list.account_id().to_owned(),
            atem_device_id: to.host.host_id.clone(),
            host_trust_gen: to.host.host_trust_gen,
        },
        route_id: route_id.to_owned(),
        route_revision,
        task: serde_json::from_value::<WorkTask>(task.clone()).expect("a work task"),
    }
}

/// A native object's body `id`.
pub fn object_id(object: &SignedObject) -> String {
    object.body()["id"].as_str().unwrap().to_owned()
}

/// The device list `log` as a phone's own verified list sees it.
pub fn list_of(log: &TestLog) -> &Membership {
    &log.log
}
