//! A native member's sealed object for a host's native mailbox,
//! **`atem-native-envelope`** (designs/offline-tasks.md §1, agreed with
//! Astation, #120 7689760742; host-work-v1 §11.5, "Native envelopes"): a
//! phone signs a task, or a cancel, an interrupt or a complete of one, with
//! its device-list `auth_key` and seals it to a host's `host_enc_key`, so the
//! Station can hold it while the host is offline. The host admits it when
//! it reads its native mailbox, under `work_enqueue`'s checks.
//!
//! ```text
//! {"body":{"type":"atem-native-envelope","v":1,"account_id":…,"genesis_hash":…,
//!          "sender":{"device_id"},
//!          "recipient":{"host_id","host_trust_gen","enc_kid"},
//!          "id":…,"created_at":…,"expires_at":…,
//!          "signed_at_head":{"seq","hash"},"sealed_hash":…},
//!  "sig":…,"enc":…,"ct":…}
//! ```
//!
//! A third mailbox object beside a host's `atem-envelope` and `atem-result`
//! (§1.1): its own `type`, signing label (`atem-native-envelope-v1`) and
//! seal label (`atem-native-envelope-seal-v1`), so no reader of a host's
//! objects takes it ([`super::open_envelope`] refuses it `wrong_kind`) and
//! neither kind's sealed part opens as the other's. What is reused is
//! [`super`]'s: R9.1's rules, the HPKE suite and empty AAD, `sealed_hash`,
//! [`evidence_hash`], the receiver's key rules ([`Recipient`]), the times
//! and the bounds.
//!
//! - **Signature** (§1.3): by the sender's `auth_key` as the device list
//!   pins it (P-256, 64 raw bytes, low S; or Ed25519), over
//!   `enc(["atem-native-envelope-v1", jcs(body)])`. The receiver takes the
//!   key from its own list ([`Membership::keys_ever`]), never from the
//!   object.
//! - **Seal** (§1.4): [`native_seal_info`], ten fields where a host's has
//!   eleven: the sender is a device, with no generation (device ids are
//!   never reused and no entry changes a member's key).
//! - **Plaintexts** (§1.5, [`NativePlain`]): `task` (`work_enqueue`'s
//!   fields, no attachments), `cancel`, `interrupt` (with an optional
//!   `rollback`) and `complete`. The `delete` kind of the agreed design is
//!   gone: **owner decision 2026-12-15**, `interrupt` in its place, mapped to
//!   `work_interrupt`, and its optional `rollback` (stop, then a rollback
//!   task to the same session) the same day; both **for Astation's
//!   agreement**.
//! - **The receiver's checks** ([`open_native_envelope`], §1.8): 1 to 6 in
//!   the agreed order, with the sender's rules for a native.
//!   `control` is no check here: it is authority, judged at admission
//!   against the list's history ([`native_standing`], §3.3).
//! - **The phone's side**: [`seal_native_for`], the builder the bindings
//!   export (§7.3: the recipient, the pin and the head from the phone's own
//!   verified list, never the app's; refused when its list says no host
//!   would take it), over [`native_recipient`] (the generation and key to
//!   seal to) and [`seal_native_envelope`].
//! - **The Station's side** (§2.2, agreed with Astation, #120 7689760742,
//!   item 4): [`native_put_check`], who may put into a host's native
//!   mailbox, checked on the Station's own copy of the device list; the
//!   Station links this crate, not the bindings. The reference mailbox
//!   ([`super::reference`]) runs the same check ([`check_native_put`]).
//!
//! **Atem's readings** (stated here and in host-work-v1 §11.5):
//! - The builder refuses what step 6 refuses for the plaintext's own
//!   content (a task that doesn't name the body's host, target or expiry,
//!   one with attachments, an invalid task), not only the bound: the phone
//!   holds all of it, and an object it can't take back costs the owner a
//!   task.
//! - A refusal at step 6 after the plaintext read strictly, for what a task
//!   says without contradicting its body (`attachments_not_allowed`,
//!   `invalid_task`), carries that plaintext
//!   ([`NativeVerdict::RefusedAuthenticated`]'s `plain`), so the host can
//!   make the closed record of §3.4 with its task (with the body's
//!   `expires_at`, after its dedup and once [`native_standing`] holds).
//!   `plaintext_mismatch` never carries one (security review M1).
//! - The object id is never a task id the plaintext names (the task's, a
//!   stop's, a rollback's): the builder refuses it, the receiver too,
//!   `plaintext_mismatch` (security review M2).
//! - [`native_standing`] counts a `recovery_add`'s member from the decision
//!   that put it in effect on this list (it held nothing while pending).
//!   A recovery that took effect by its wait ending got a position local to
//!   each verifier (its head when its own 24 h ended), so the host may
//!   refuse a task an honest recovered phone signed between the two
//!   positions: fail-closed, never an escalation (security review L2).
//! - A cancelled `recovery_add` is final: refused `sender_not_active` at any
//!   head, never pending (security review L3).
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use super::body::{
    Common, HostRef, canonical_only, check_common, exact, names, plain_bytes, plain_object,
    sealed_part, str_of, take, u64_of, value_of,
};
use super::receive::{
    Failed, KeyChoice, Recipient, check_times, evidence_hash, intact_reason, may_wait, open_with,
    recipient_key,
};
use super::seal::{Sealing, open_object, seal_object};
use super::verified::VerifiedNative;
use super::{MAX_MAIL_OBJECT_BYTES, MAX_PLAINTEXT_BYTES};
use std::collections::BTreeMap;

use super::mailbox::{MailboxPut, PutRefusal};
use super::receive::MAX_CREATED_AHEAD_MS;
use super::reference::{CurrentHosts, RESERVED_OBJECT_BYTES, put_times_refused};
use crate::canonical::{self, MAX_SAFE_INTEGER, Numbers};
use crate::control::RelayError;
use crate::domain::{self, SignLabel};
use crate::encoding::{Hash32, b64u, enc, hex, u64_field};
use crate::error::{Error, Result};
use crate::hpke;
use crate::keys::{Alg, PublicKey};
use crate::membership::entry::id_ok;
use crate::membership::{Action, Head, MemberStatus, Membership, RecoveryState, Role, RolesChange};
use crate::provider::{KeyId, KeyProvider};
use crate::session::host_work::{ContextSnapshot, HostTarget, MAX_LIFETIME_MS, WorkTask};
use crate::session::wire::{is_opaque_id, is_uuid_v4};
use crate::signed::{SealedPart, SignedObject};

/// The reasons [`open_native_envelope`], [`native_standing`] and
/// [`native_recipient`] give: short, snake_case and stable. Those that mean
/// what a host's envelope's do are the same strings
/// ([`super::receive::reason`]).
pub mod reason {
    pub use crate::host_mail::receive::reason::{
        ATTACHMENTS_NOT_ALLOWED, BAD_SIGNATURE, BAD_TIMES, CREATED_TOO_FAR_AHEAD,
        ENC_KEY_NOT_ACCEPTED, EXPIRED, LIFETIME_TOO_LONG, MALFORMED, NOT_FOR_THIS_HOST,
        OPEN_FAILED, PIN_MISMATCH, PLAINTEXT_MALFORMED, PLAINTEXT_MISMATCH, PLAINTEXT_NULL,
        PLAINTEXT_TOO_LARGE, RECIPIENT_GENERATION, REMOVED_SENDER, SEALED_HASH_MISMATCH,
        SIGNED_AT_HEAD_WRONG_HASH, UNKNOWN_SENDER, WRONG_KIND,
    };

    /// Check 3: the device is a member, but not a native one (a service).
    /// Settled at any head: a member's kind never changes.
    pub const NOT_A_NATIVE: &str = "not_a_native";
    /// Check 3: the member isn't in effect here: the subject of a
    /// `recovery_add` still pending, or cancelled.
    pub const SENDER_NOT_ACTIVE: &str = "sender_not_active";
    /// Check 3: the entry that made the device a member comes after
    /// `signed_at_head.seq`.
    pub const SIGNED_AT_HEAD_BEFORE_MEMBER: &str = "signed_at_head_before_member";
    /// Check 6: a `task` whose `WorkTask` isn't one `work_enqueue` takes
    /// (its ids, prompt, context or size).
    pub const INVALID_TASK: &str = "invalid_task";

    /// Every reason of [`open_native_envelope`](super::open_native_envelope),
    /// in the checks' order (the shared vectors have a check for each).
    pub const ALL: [&str; 25] = [
        WRONG_KIND,
        MALFORMED,
        PIN_MISMATCH,
        NOT_FOR_THIS_HOST,
        RECIPIENT_GENERATION,
        ENC_KEY_NOT_ACCEPTED,
        UNKNOWN_SENDER,
        NOT_A_NATIVE,
        REMOVED_SENDER,
        SENDER_NOT_ACTIVE,
        SIGNED_AT_HEAD_BEFORE_MEMBER,
        SIGNED_AT_HEAD_WRONG_HASH,
        BAD_SIGNATURE,
        SEALED_HASH_MISMATCH,
        BAD_TIMES,
        LIFETIME_TOO_LONG,
        EXPIRED,
        CREATED_TOO_FAR_AHEAD,
        OPEN_FAILED,
        PLAINTEXT_NULL,
        PLAINTEXT_TOO_LARGE,
        PLAINTEXT_MALFORMED,
        PLAINTEXT_MISMATCH,
        ATTACHMENTS_NOT_ALLOWED,
        INVALID_TASK,
    ];

    /// [`native_standing`](super::native_standing): `signed_at_head.seq` is
    /// beyond this list's head (not judged here).
    pub const SIGNED_AT_HEAD_AHEAD: &str = "signed_at_head_ahead";
    /// The native doesn't hold `control` at this list's head.
    pub const NO_CONTROL: &str = "no_control";
    /// The native holds `control` at this head, but not at every head
    /// since `signed_at_head` (demoted after signing, or not yet holding it
    /// when it signed): a regained authority doesn't revive what was signed
    /// before it was lost.
    pub const CONTROL_LAPSED: &str = "control_lapsed";

    /// Every reason of [`native_standing`](super::native_standing), in the
    /// order it checks.
    pub const STANDING: [&str; 8] = [
        SIGNED_AT_HEAD_AHEAD,
        UNKNOWN_SENDER,
        NOT_A_NATIVE,
        REMOVED_SENDER,
        SENDER_NOT_ACTIVE,
        SIGNED_AT_HEAD_BEFORE_MEMBER,
        NO_CONTROL,
        CONTROL_LAPSED,
    ];

    /// [`native_recipient`](super::native_recipient): no `add_host` names
    /// the host.
    pub const UNKNOWN_HOST: &str = "unknown_host";
    /// The host was removed.
    pub const HOST_REMOVED: &str = "host_removed";
    /// The list holds no `host_enc_key` for the host's newest `add_host`:
    /// it can't take offline tasks (the phone says so).
    pub const NO_HOST_ENC_KEY: &str = "no_host_enc_key";

    /// Every reason of [`native_recipient`](super::native_recipient).
    pub const RECIPIENT: [&str; 3] = [UNKNOWN_HOST, HOST_REMOVED, NO_HOST_ENC_KEY];

    /// [`seal_native_for`](super::seal_native_for) only: the key behind the
    /// provider isn't the `auth_key` the phone's list pins for the device,
    /// so no host would verify the object.
    pub const AUTH_KEY_MISMATCH: &str = "auth_key_mismatch";
}

use reason::*;

/// The body's `type`.
pub const NATIVE_ENVELOPE_TYPE: &str = "atem-native-envelope";

/// The most a task's `pad` holds, in bytes (Atem's proposal, for
/// Astation's agreement: a wire change to the agreed plaintext).
pub const MAX_PAD_BYTES: usize = 4096;

/// A pad as the builder writes it: spaces (U+0020) only, at most
/// [`MAX_PAD_BYTES`]. Anything else is refused, so no free-form field from
/// a phone reaches the host (the review of rows 1 to 3).
fn pad_ok(pad: &str) -> bool {
    pad.len() <= MAX_PAD_BYTES && pad.bytes().all(|b| b == b' ')
}

/// A native envelope's body before the seal names its `sealed_hash`: what
/// the phone chooses (§1.2). [`NativeBody`] is these and the hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeFields {
    /// The receiver's pin: its device list's account and genesis.
    pub account_id: String,
    pub genesis_hash: Hash32,
    /// The sender, `sender.device_id`: a native member, in the device list's
    /// id grammar. No generation: device ids are never reused, and no entry
    /// changes a member's key.
    pub device_id: String,
    /// The host's newest `add_host` generation in the phone's verified list.
    pub recipient: HostRef,
    /// The `enc_kid` of the `host_enc_key` the phone's list holds for it.
    pub enc_kid: String,
    /// A fresh UUID v4 per object, never a task id (§1.6): the Station keys
    /// on `(device_id, id)`, and task ids stay sealed.
    pub id: String,
    pub created_at: u64,
    /// At most 24 h after `created_at`; a task's deadline is this (§1.6).
    pub expires_at: u64,
    /// The head of the phone's own verified list when it signed.
    pub signed_at_head: Head,
}

impl NativeFields {
    /// The grammar of every field (R9.1, §1.2). The times' order, length
    /// and freshness are the receiver's checks.
    pub fn check(&self) -> Result<()> {
        if !id_ok(&self.device_id) {
            return Err(Error::Malformed("device_id"));
        }
        check_common(&Common {
            account_id: &self.account_id,
            recipient: &self.recipient,
            enc_kid: &self.enc_kid,
            id: &self.id,
            created_at: self.created_at,
            expires_at: self.expires_at,
            signed_at_head: &self.signed_at_head,
        })
    }

    /// The sender's principal, `member:<device_id>`.
    pub fn principal(&self) -> String {
        format!("member:{}", self.device_id)
    }

    /// The `host` a task to this recipient names, and its `task.target`'s
    /// first three fields (§1.5): the body's account and recipient.
    pub fn host_target(&self) -> HostTarget {
        HostTarget {
            account_id: self.account_id.clone(),
            atem_device_id: self.recipient.host_id.clone(),
            host_trust_gen: self.recipient.host_trust_gen,
        }
    }
}

/// The signed body of an `atem-native-envelope`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeBody {
    pub fields: NativeFields,
    /// `SHA-256(enc([enc, ct]))`: names the sealed part beside the body.
    pub sealed_hash: Hash32,
}

/// Exactly a body's fields (R9.1).
const BODY_KEYS: [&str; 11] = [
    "type",
    "v",
    "account_id",
    "genesis_hash",
    "sender",
    "recipient",
    "id",
    "created_at",
    "expires_at",
    "signed_at_head",
    "sealed_hash",
];

impl NativeBody {
    /// The body as JSON.
    pub fn to_value(&self) -> Value {
        let f = &self.fields;
        let mut recipient = f.recipient.to_map();
        recipient.insert("enc_kid".into(), json!(f.enc_kid));
        let mut o = Map::new();
        o.insert("type".into(), json!(NATIVE_ENVELOPE_TYPE));
        o.insert("v".into(), json!(1));
        o.insert("account_id".into(), json!(f.account_id));
        o.insert("genesis_hash".into(), json!(f.genesis_hash.to_hex()));
        o.insert("sender".into(), json!({"device_id": f.device_id}));
        o.insert("recipient".into(), Value::Object(recipient));
        o.insert("id".into(), json!(f.id));
        o.insert("created_at".into(), json!(f.created_at));
        o.insert("expires_at".into(), json!(f.expires_at));
        o.insert("signed_at_head".into(), f.signed_at_head.to_json());
        o.insert("sealed_hash".into(), json!(self.sealed_hash.to_hex()));
        Value::Object(o)
    }

    /// Reads a native envelope's body (§1.8, step 1): its label, exactly
    /// its fields in their grammar, and a sealed part of the right shape
    /// (an encapsulated key of 32 bytes, a ciphertext at least a tag long).
    /// Nothing is verified or opened.
    pub fn from_object(object: &SignedObject) -> Result<NativeBody> {
        if object.label() != SignLabel::NativeEnvelope {
            return Err(Error::Malformed("not a native envelope"));
        }
        sealed_part(object)?;
        let o = object.body().as_object().ok_or(Error::Malformed("body"))?;
        exact(o, &BODY_KEYS)?;
        let part = |key: &'static str| {
            o.get(key)
                .and_then(Value::as_object)
                .ok_or(Error::Malformed(key))
        };
        let hash = |key: &'static str| {
            Hash32::from_hex(str_of(o, key)?).map_err(|_| Error::Malformed(key))
        };
        let sender = part("sender")?;
        exact(sender, &["device_id"])?;
        let recipient = part("recipient")?;
        let fields = NativeFields {
            account_id: str_of(o, "account_id")?.to_owned(),
            genesis_hash: hash("genesis_hash")?,
            device_id: str_of(sender, "device_id")?.to_owned(),
            recipient: HostRef::read(recipient, &["enc_kid"])?,
            enc_kid: str_of(recipient, "enc_kid")?.to_owned(),
            id: str_of(o, "id")?.to_owned(),
            created_at: u64_of(o, "created_at")?,
            expires_at: u64_of(o, "expires_at")?,
            signed_at_head: Head::from_json(&o["signed_at_head"])
                .ok_or(Error::Malformed("signed_at_head"))?,
        };
        fields.check()?;
        Ok(NativeBody {
            fields,
            sealed_hash: hash("sealed_hash")?,
        })
    }

    /// Whether `sealed_hash` names this sealed part.
    pub fn names(&self, sealed: &SealedPart) -> bool {
        names(&self.sealed_hash, sealed)
    }
}

/// Strict parse of a native envelope's wire bytes: at most
/// [`MAX_MAIL_OBJECT_BYTES`], strict I-JSON, the signed-object rules of R9.1
/// and the body's exact fields ([`NativeBody::from_object`]). Nothing is
/// verified or opened.
pub fn parse_native_object(bytes: &[u8]) -> Result<SignedObject> {
    let value = canonical::parse_strict(bytes, MAX_MAIL_OBJECT_BYTES, Numbers::IntegersOnly)?;
    let object = SignedObject::from_value(&value)?;
    NativeBody::from_object(&object)?;
    Ok(object)
}

/// `info = enc(["atem-native-envelope-seal-v1", account_id, genesis_hash,
/// sender.device_id, recipient.host_id, u64(recipient.host_trust_gen),
/// enc_kid, id, u64(created_at), u64(expires_at)])` (§1.4), `genesis_hash`
/// as its 32 raw bytes and `enc_kid` as its 16 hex characters.
/// `signed_at_head` is under the signature alone.
pub fn native_seal_info(fields: &NativeFields) -> Vec<u8> {
    enc(&[
        domain::NATIVE_ENVELOPE_SEAL.as_bytes(),
        fields.account_id.as_bytes(),
        fields.genesis_hash.as_bytes(),
        fields.device_id.as_bytes(),
        fields.recipient.host_id.as_bytes(),
        &u64_field(fields.recipient.host_trust_gen),
        fields.enc_kid.as_bytes(),
        fields.id.as_bytes(),
        &u64_field(fields.created_at),
        &u64_field(fields.expires_at),
    ])
}

/// An `interrupt`'s rollback (owner decision 2026-12-15, for Astation's
/// agreement): the channel's `work_interrupt` rollback, the same type, so
/// the two never drift. After the turn is stopped, the host queues a
/// rollback task of this id to the same session, behind the stopped turn;
/// the agent does the undo.
pub use crate::session::host_work::Rollback as NativeRollback;

/// What a native envelope seals (§1.5): strict I-JSON with no `null`, as
/// `jcs`.
// A task carries a whole `WorkTask` and the stops an id: a plaintext lives
// only while it is sealed or just opened.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, PartialEq, Eq)]
pub enum NativePlain {
    /// `{"kind":"task","host":…,"route_id":…,"route_revision":n,"task":…}`:
    /// `work_enqueue`'s fields (host-work-v1 §4), read with its readers. Its
    /// `host` and `task.target` name the body's account and recipient, and
    /// `task.expires_at` is the body's `expires_at` (else
    /// `plaintext_mismatch`). No attachments in this version.
    ///
    /// On the wire a task may also carry `"pad"`, spaces (U+0020) only, at
    /// most [`MAX_PAD_BYTES`] (the builder's, [`NativePlain::sealed_bytes`]):
    /// read and dropped, so it is no part of the value.
    Task {
        host: HostTarget,
        route_id: String,
        route_revision: u64,
        task: WorkTask,
    },
    /// `{"kind":"cancel","task_id":…}`: `work_cancel`.
    Cancel { task_id: String },
    /// `{"kind":"interrupt","task_id":…}`, with `"rollback":{"task_id":…}`
    /// to stop and roll back: `work_interrupt` (host-work-v1 §11.2). For a
    /// task that has ended it does nothing.
    Interrupt {
        task_id: String,
        rollback: Option<NativeRollback>,
    },
    /// `{"kind":"complete","task_id":…,"result":…}`: `work_complete`, with
    /// a `memory` or `vault` snapshot.
    Complete {
        task_id: String,
        result: ContextSnapshot,
    },
}

impl NativePlain {
    /// The task it names: a task's own id, or the task a stop is for.
    pub fn task_id(&self) -> &str {
        match self {
            NativePlain::Task { task, .. } => &task.task_id,
            NativePlain::Cancel { task_id }
            | NativePlain::Interrupt { task_id, .. }
            | NativePlain::Complete { task_id, .. } => task_id,
        }
    }

    /// The grammar every reader and builder holds it to (what
    /// [`parse`](Self::parse) reads as its shape): a task's `host`, route
    /// and revision as `work_enqueue`'s, its task and workflow ids UUID v4s;
    /// a stop's task a UUID v4; a
    /// rollback's task a UUID v4 that isn't the interrupted one; a
    /// complete's snapshot one `work_complete` takes. A task's own content
    /// ([`refusal`](Self::refusal)) is step 6's check against the body.
    fn check(&self) -> Result<()> {
        let ok = match self {
            // A task's ids too (review M1): a task id or workflow id that
            // isn't a UUID v4 reads as no plaintext at all, so no record is
            // ever made of it.
            NativePlain::Task {
                host,
                route_id,
                route_revision,
                task,
            } => {
                host.valid()
                    && is_opaque_id(route_id)
                    && (1..=MAX_SAFE_INTEGER).contains(route_revision)
                    && is_uuid_v4(&task.task_id)
                    && is_uuid_v4(&task.workflow_id)
            }
            NativePlain::Cancel { task_id } => is_uuid_v4(task_id),
            NativePlain::Interrupt { task_id, rollback } => {
                is_uuid_v4(task_id) && rollback.as_ref().is_none_or(|r| r.valid_for(task_id))
            }
            NativePlain::Complete { task_id, result } => is_uuid_v4(task_id) && result.valid(),
        };
        if ok {
            Ok(())
        } else {
            Err(Error::Malformed("native plaintext"))
        }
    }

    fn to_value(&self) -> Result<Value> {
        Ok(match self {
            NativePlain::Task {
                host,
                route_id,
                route_revision,
                task,
            } => json!({"kind": "task", "host": value_of(host)?, "route_id": route_id,
                        "route_revision": route_revision, "task": value_of(task)?}),
            NativePlain::Cancel { task_id } => json!({"kind": "cancel", "task_id": task_id}),
            NativePlain::Interrupt { task_id, rollback } => match rollback {
                None => json!({"kind": "interrupt", "task_id": task_id}),
                Some(rollback) => json!({"kind": "interrupt", "task_id": task_id,
                                         "rollback": value_of(rollback)?}),
            },
            NativePlain::Complete { task_id, result } => {
                json!({"kind": "complete", "task_id": task_id, "result": value_of(result)?})
            }
        })
    }

    /// `jcs` of the plaintext, wiped when dropped: its grammar, then at most
    /// [`MAX_PLAINTEXT_BYTES`] whatever the kind (§1.7; else `TooLarge`).
    /// No `pad`: what a receiver reads ([`parse`](Self::parse) drops it).
    pub fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.padded(None)
    }

    /// `jcs` of the plaintext with a task's `pad` (none for a stop).
    fn padded(&self, pad: Option<&str>) -> Result<Zeroizing<Vec<u8>>> {
        self.check()?;
        let mut value = self.to_value()?;
        if let Some(pad) = pad {
            if !matches!(self, NativePlain::Task { .. }) || !pad_ok(pad) {
                return Err(Error::Malformed("pad"));
            }
            value["pad"] = Value::String(pad.to_owned());
        }
        let bytes = plain_bytes(value)?;
        if bytes.len() > MAX_PLAINTEXT_BYTES {
            return Err(Error::TooLarge);
        }
        Ok(bytes)
    }

    /// The bytes the builder seals under `fields` (designs/offline-tasks.md
    /// §2.3; Atem's proposal, for Astation's agreement): a stop's
    /// [`to_bytes`](Self::to_bytes), never padded; a task's with the fewest
    /// spaces of `pad` (none when it needs none, at most [`MAX_PAD_BYTES`])
    /// that put the sealed object, as a put carries it, over
    /// [`RESERVED_OBJECT_BYTES`]. The Station tells objects apart by size
    /// only, so a task never takes the reserve its sender's quotas keep for
    /// objects of at most 4 KiB: a full queue of tasks never blocks their
    /// cancel or interrupt, or a complete whose result is small (one with a
    /// large result is over 4 KiB and gets no reserve).
    ///
    /// The size is the object's compact JSON (a put's object as the builder
    /// writes it, [`MailboxPut::new`]): the body with its 64-hex
    /// `sealed_hash`, a 64-byte `sig` (P-256 `r‖s` or Ed25519), the
    /// 32-byte `enc` and the `ct` of the plaintext and its 16-byte tag.
    /// That is the size the Station measures, a put's
    /// [`MailboxPut::object_bytes`], as built here and as read from the
    /// phone's HTTPS body (confirmed for Astation, #120 7808168877; the
    /// test `the_builder_pads_a_task_over_4_kib_and_never_a_stop` ties them).
    pub fn sealed_bytes(&self, fields: &NativeFields) -> Result<Zeroizing<Vec<u8>>> {
        if !matches!(self, NativePlain::Task { .. }) {
            return self.to_bytes();
        }
        let body = NativeBody {
            fields: fields.clone(),
            sealed_hash: Hash32([0; 32]),
        }
        .to_value();
        let object_len = |plaintext_len: usize| {
            json!({
                "body": body,
                "sig": b64u(&[0; 64]),
                "enc": b64u(&[0; 32]),
                "ct": b64u(&vec![0; plaintext_len + 16]),
            })
            .to_string()
            .len() as u64
        };
        let large = |bytes: &Zeroizing<Vec<u8>>| object_len(bytes.len()) > RESERVED_OBJECT_BYTES;
        let bare = self.to_bytes()?;
        if large(&bare) {
            return Ok(bare);
        }
        // The fewest spaces, at least one: the size only grows with them.
        let spaces = |n: usize| " ".repeat(n);
        let (mut lo, mut hi) = (1, MAX_PAD_BYTES);
        if !large(&self.padded(Some(&spaces(hi)))?) {
            return Err(Error::Malformed("pad"));
        }
        while lo < hi {
            let mid = (lo + hi) / 2;
            if large(&self.padded(Some(&spaces(mid)))?) {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        self.padded(Some(&spaces(lo)))
    }

    /// Exactly what [`sealed_bytes`](Self::sealed_bytes) writes (§1.8, step
    /// 6): at most [`MAX_PLAINTEXT_BYTES`], strict I-JSON with no `null`, one
    /// of the four shapes with exactly its fields (a `rollback` exactly
    /// `{task_id}`; a task's optional `pad`, spaces only, at most
    /// [`MAX_PAD_BYTES`], read and dropped), its grammar, and nothing but
    /// the canonical form.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let mut o = plain_object(bytes, MAX_PLAINTEXT_BYTES)?;
        let kind = str_of(&o, "kind")?.to_owned();
        let mut pad_read: Option<String> = None;
        let plain = match kind.as_str() {
            "task" => {
                const TASK: [&str; 5] = ["kind", "host", "route_id", "route_revision", "task"];
                if o.contains_key("pad") {
                    exact(&o, &[&TASK[..], &["pad"]].concat())?;
                    // Read, bounded, spaces only, and dropped: no part of
                    // the task (only `canonical_only` below sees it).
                    let pad: String = take(&mut o, "pad")?;
                    if !pad_ok(&pad) {
                        return Err(Error::Malformed("pad"));
                    }
                    pad_read = Some(pad);
                } else {
                    exact(&o, &TASK)?;
                }
                NativePlain::Task {
                    host: take(&mut o, "host")?,
                    route_id: take(&mut o, "route_id")?,
                    route_revision: take(&mut o, "route_revision")?,
                    task: take(&mut o, "task")?,
                }
            }
            "cancel" => {
                exact(&o, &["kind", "task_id"])?;
                NativePlain::Cancel {
                    task_id: take(&mut o, "task_id")?,
                }
            }
            "interrupt" => {
                let rollback = if o.contains_key("rollback") {
                    exact(&o, &["kind", "task_id", "rollback"])?;
                    Some(take(&mut o, "rollback")?)
                } else {
                    exact(&o, &["kind", "task_id"])?;
                    None
                };
                NativePlain::Interrupt {
                    task_id: take(&mut o, "task_id")?,
                    rollback,
                }
            }
            "complete" => {
                exact(&o, &["kind", "task_id", "result"])?;
                NativePlain::Complete {
                    task_id: take(&mut o, "task_id")?,
                    result: take(&mut o, "result")?,
                }
            }
            // `delete` among them: no longer a kind (owner decision
            // 2026-12-15).
            _ => return Err(Error::Malformed("kind")),
        };
        plain.check()?;
        canonical_only(bytes, &plain.padded(pad_read.as_deref())?)?;
        Ok(plain)
    }

    /// Step 6's checks of what a strictly read plaintext says against its
    /// body `fields` (§1.5, §1.6, §1.8): the body's `id` is no id the
    /// plaintext names (the task's, a stop's, a rollback's, a task's
    /// workflow: an object id is fresh, review M2), and a task's `host` and
    /// `task.target` are the body's account and recipient and
    /// `task.expires_at` its `expires_at` (else `plaintext_mismatch`); no
    /// attachments (`attachments_not_allowed`); a `WorkTask`
    /// `work_enqueue` takes (`invalid_task`). `None` when it passes.
    pub fn refusal(&self, fields: &NativeFields) -> Option<&'static str> {
        let rollback = match self {
            NativePlain::Interrupt {
                rollback: Some(r), ..
            } => Some(r.task_id.as_str()),
            _ => None,
        };
        let workflow = match self {
            NativePlain::Task { task, .. } => Some(task.workflow_id.as_str()),
            _ => None,
        };
        let id = Some(fields.id.as_str());
        if id == Some(self.task_id()) || rollback == id || workflow == id {
            return Some(PLAINTEXT_MISMATCH);
        }
        let NativePlain::Task { host, task, .. } = self else {
            return None;
        };
        let ours = HostTarget {
            account_id: fields.account_id.clone(),
            atem_device_id: fields.recipient.host_id.clone(),
            host_trust_gen: fields.recipient.host_trust_gen,
        };
        if *host != ours || !host.contains(&task.target) || task.expires_at != fields.expires_at {
            return Some(PLAINTEXT_MISMATCH);
        }
        if !task.attachments.is_empty() {
            return Some(ATTACHMENTS_NOT_ALLOWED);
        }
        if !task.valid(host) {
            return Some(INVALID_TASK);
        }
        None
    }
}

/// `Debug` that never shows what the sender wrote: a prompt and each
/// snapshot's text as their lengths, everything else (ids, targets, times,
/// digests) as it is. So a verdict or a plaintext can be logged by
/// accident without leaking a task.
impl std::fmt::Debug for NativePlain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NativePlain::Task {
                host,
                route_id,
                route_revision,
                task,
            } => f
                .debug_struct("Task")
                .field("host", host)
                .field("route_id", route_id)
                .field("route_revision", route_revision)
                .field("task_id", &task.task_id)
                .field("workflow_id", &task.workflow_id)
                .field("target", &task.target)
                .field("expires_at", &task.expires_at)
                .field("prompt", &Redacted(task.prompt.len()))
                .field(
                    "context",
                    &task.context.iter().map(Snapshot).collect::<Vec<_>>(),
                )
                .field("attachments", &task.attachments.len())
                .finish(),
            NativePlain::Cancel { task_id } => {
                f.debug_struct("Cancel").field("task_id", task_id).finish()
            }
            NativePlain::Interrupt { task_id, rollback } => f
                .debug_struct("Interrupt")
                .field("task_id", task_id)
                .field("rollback", rollback)
                .finish(),
            NativePlain::Complete { task_id, result } => f
                .debug_struct("Complete")
                .field("task_id", task_id)
                .field("result", &Snapshot(result))
                .finish(),
        }
    }
}

/// A text shown by its length.
struct Redacted(usize);

impl std::fmt::Debug for Redacted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "<{} bytes>", self.0)
    }
}

/// A snapshot without its text.
struct Snapshot<'a>(&'a ContextSnapshot);

impl std::fmt::Debug for Snapshot<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContextSnapshot")
            .field("kind", &self.0.kind)
            .field("id", &self.0.id)
            .field("version", &self.0.version)
            .field("digest", &self.0.digest)
            .field("text", &Redacted(self.0.text.len()))
            .finish()
    }
}

/// The algorithms a native's `auth_key` may have (R9.1, R9.2).
const NATIVE_ALGS: [Alg; 2] = [Alg::P256, Alg::Ed25519];

/// Seals `plaintext` with `seal` and signs the body with `auth_key`.
fn seal_bytes(
    provider: &dyn KeyProvider,
    auth_key: &KeyId,
    fields: &NativeFields,
    plain: &NativePlain,
    recipient_enc: &PublicKey,
    seal: impl FnOnce(&[u8; 32], &[u8], &[u8]) -> Result<hpke::Sealed>,
) -> Result<SignedObject> {
    fields.check()?;
    // Times no receiver takes (review L1): the body still reads them, so a
    // receiver refuses them as its step 5 says; no builder writes them.
    if fields.expires_at <= fields.created_at
        || fields.expires_at - fields.created_at > MAX_LIFETIME_MS
    {
        return Err(Error::Malformed("times"));
    }
    // Its grammar and bound first, then what it says against the body,
    // then the bytes sealed (a task's padded).
    plain.to_bytes()?;
    if let Some(reason) = plain.refusal(fields) {
        return Err(Error::Malformed(reason));
    }
    let plaintext = plain.sealed_bytes(fields)?;
    let how = Sealing {
        signer: auth_key,
        signer_algs: &NATIVE_ALGS,
        enc_kid: &fields.enc_kid,
        info: &native_seal_info(fields),
        recipient_enc,
    };
    seal_object(
        provider,
        &how,
        &plaintext,
        |sealed_hash| {
            NativeBody {
                fields: fields.clone(),
                sealed_hash,
            }
            .to_value()
        },
        seal,
    )
}

/// An `atem-native-envelope` (§1): `plain` sealed to the host's
/// `host_enc_key` `recipient_enc` (whose `enc_kid` `fields.enc_kid` must
/// be: [`native_recipient`] names both), signed by the sender's `auth_key`
/// behind `provider` (P-256 or Ed25519).
///
/// It refuses, before anything is signed, a body out of its grammar or
/// with times no receiver takes (`expires_at` not after `created_at`, or
/// more than 24 h after it: `Malformed("times")`), a plaintext over
/// [`MAX_PLAINTEXT_BYTES`] (`TooLarge`: only a `complete` with a large
/// snapshot can be, §1.7; it waits for a channel), and a plaintext step 6
/// would refuse for what it says ([`NativePlain::refusal`], as `Malformed`
/// with the receiver's reason).
/// What the receiver judges from its own state (the sender's standing, the
/// head, the times) isn't the builder's.
pub fn seal_native_envelope(
    provider: &dyn KeyProvider,
    auth_key: &KeyId,
    fields: &NativeFields,
    plain: &NativePlain,
    recipient_enc: &PublicKey,
) -> Result<SignedObject> {
    seal_bytes(
        provider,
        auth_key,
        fields,
        plain,
        recipient_enc,
        |recipient, info, plaintext| hpke::seal(recipient, info, b"", plaintext),
    )
}

/// [`seal_native_envelope`] with the HPKE ephemeral `DeriveKeyPair(ikm_e)`,
/// for known-answer vectors only (feature `test-vectors`, never in shipped
/// builds): the same `ikm_e` gives byte-identical objects (P-256 signs with
/// RFC 6979 nonces, Ed25519 deterministically).
#[cfg(feature = "test-vectors")]
pub fn seal_native_envelope_with_ikm(
    provider: &dyn KeyProvider,
    auth_key: &KeyId,
    fields: &NativeFields,
    plain: &NativePlain,
    recipient_enc: &PublicKey,
    ikm_e: &[u8; 32],
) -> Result<SignedObject> {
    seal_bytes(
        provider,
        auth_key,
        fields,
        plain,
        recipient_enc,
        |recipient, info, plaintext| hpke::seal_with_ikm(recipient, info, b"", plaintext, ikm_e),
    )
}

/// The inverse of [`seal_native_envelope`], with the host's `enc_key`
/// behind `provider` (`enc_key_id`): the strictly parsed plaintext (§1.8
/// step 6). It takes a [`VerifiedNative`], an object whose signature
/// verified with the sender's key and whose sealed part its `sealed_hash`
/// names: HPKE base mode is unauthenticated, so an unverified object can't
/// be opened.
///
/// ```compile_fail,E0308
/// use atem_client::host_mail::native::unseal_native_envelope;
/// use atem_client::{KeyId, KeyProvider, SignedObject};
///
/// fn open(provider: &dyn KeyProvider, key: &KeyId, object: &SignedObject) {
///     let _ = unseal_native_envelope(provider, key, object);
/// }
/// ```
pub fn unseal_native_envelope(
    provider: &dyn KeyProvider,
    enc_key_id: &KeyId,
    native: &VerifiedNative,
) -> Result<NativePlain> {
    if over_bound(native.object()) {
        return Err(Error::TooLarge);
    }
    let fields = &native.body().fields;
    NativePlain::parse(&open_object(
        provider,
        enc_key_id,
        native.object(),
        &fields.enc_kid,
        &native.body().sealed_hash,
        &native_seal_info(fields),
    )?)
}

/// Whether the sealed part's plaintext would be over [`MAX_PLAINTEXT_BYTES`]:
/// ChaCha20-Poly1305 adds a 16-byte tag, so `ct` less 16 is the
/// plaintext's length, known before any open.
fn over_bound(object: &SignedObject) -> bool {
    object
        .sealed()
        .is_some_and(|s| s.ct.len().saturating_sub(16) > MAX_PLAINTEXT_BYTES)
}

/// What the receiver decides about a native envelope (§1.8, §1.9).
// An opened task carries a whole `WorkTask`: a verdict lives only until the
// host has acted on it.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NativeVerdict {
    /// Checks 1 to 6 passed. `sender` is `member:<device_id>`. `control`,
    /// the route, the target and the rest of `work_enqueue`'s checks are
    /// admission's (§3.3; [`native_standing`]).
    Open { plain: NativePlain, sender: String },
    /// `signed_at_head` is beyond this host's list, and nothing settled at
    /// any head refused it (and, for a device this list holds, its
    /// signature and sealed part passed): kept, judged again after each
    /// device-list advance and each change of the keys the host accepts.
    /// `device_id` is the claimed one (the pending bound is per claimed
    /// device).
    Pending { device_id: String },
    /// Refused before the copy was shown to be the sender's: kept as
    /// evidence under `evidence` ([`evidence_hash`]), claiming no id.
    Refused {
        reason: &'static str,
        evidence: Hash32,
    },
    /// Refused after the sender's key verified the copy, intact: it claims
    /// `(device_id, object_id)` (§1.9). `closed` is what a closed record
    /// needs when step 6 refused a task for what it says without
    /// contradicting its body (`attachments_not_allowed`, `invalid_task`;
    /// never `plaintext_mismatch`, review M1): its task and workflow ids,
    /// read as UUID v4s, and the body's `expires_at`, never the task that
    /// failed its checks (review of row 2, L3). The host may make its
    /// closed record from it (§3.4) only after its dedup by task id and
    /// once [`native_standing`] holds. Nothing is reported to anyone (a
    /// native has no mailbox, §4).
    RefusedAuthenticated {
        object_id: String,
        reason: &'static str,
        device_id: String,
        closed: Option<NativeClosed>,
    },
    /// A local failure, not the sender's, so retryable: the key provider
    /// failed. Nothing is decided.
    Unavailable { error: Error },
}

/// What a host's closed record of a refused native task needs
/// (designs/offline-tasks.md §3.4; for admission, §8 row 6): the task's id
/// and workflow id, read strictly as UUID v4s, and the body's `expires_at`
/// (the signed one, never the task's own). Nothing else of a task that
/// failed its checks leaves the receiver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeClosed {
    pub task_id: String,
    pub workflow_id: String,
    pub expires_at: u64,
}

/// Checks 1 to 6 of §1.8 for a native envelope `obj` from this host's
/// device list `list`, its identity and keys `me` ([`Recipient`], the same
/// rules as for a host's mail), the provider holding those keys and its
/// clock `now_ms` (the delegated clock, I.6.5):
///
/// 1. **Strict parse and pin**: `wrong_kind` (a host's `atem-envelope` or
///    `atem-result`), `malformed`, `pin_mismatch`.
/// 2. **The recipient**: `not_for_this_host`,
///    `recipient_generation_not_current`, `enc_key_not_accepted` (beyond
///    this head, a key this host made waits; one it never made is refused).
/// 3. **The sender**, at a head this list holds, in this order:
///    `unknown_sender` (no member entry names the device), `not_a_native`,
///    `removed_sender`, `sender_not_active` (a `recovery_add` pending or
///    cancelled), `signed_at_head_before_member`,
///    `signed_at_head_wrong_hash`.
/// 4. **Signature and sealed part**, with the member's `auth_key` from this
///    list: `bad_signature`, `sealed_hash_mismatch` (unauthenticated).
/// 5. **Times**: `bad_times`, `lifetime_too_long`, `expired`,
///    `created_too_far_ahead` (authenticated from here on).
/// 6. **Open and plaintext**: `open_failed`, `plaintext_null`,
///    `plaintext_too_large`, `plaintext_malformed`, `plaintext_mismatch`,
///    `attachments_not_allowed`, `invalid_task`.
///
/// **Pending** beyond this list's head, unless settled at any head:
/// `not_a_native` (a member's kind never changes) and `removed_sender` (ids
/// never return), after the body's times. **Verify before waiting**: when
/// the list holds the device's one key, the copy is verified first, so
/// neither junk nor a variant of the sender's object takes a waiting slot.
pub fn open_native_envelope(
    obj: &SignedObject,
    list: &Membership,
    me: &Recipient,
    provider: &dyn KeyProvider,
    now_ms: u64,
) -> NativeVerdict {
    let refuse = |reason| NativeVerdict::Refused {
        reason,
        evidence: evidence_hash(obj),
    };

    // 1. Strict parse and pin.
    if matches!(obj.label(), SignLabel::Envelope | SignLabel::Result) {
        return refuse(WRONG_KIND);
    }
    let Ok(body) = NativeBody::from_object(obj) else {
        return refuse(MALFORMED);
    };
    let f = &body.fields;
    if f.account_id != list.account_id() || f.genesis_hash != list.genesis_hash() {
        return refuse(PIN_MISMATCH);
    }

    // 2. The recipient: this host, its current generation, an accepted key
    // (at a head this list holds; beyond it, a key this host made waits).
    let head_ahead = f.signed_at_head.seq > list.head().seq;
    let KeyChoice {
        key,
        may_wait: may_wait_for_key,
    } = match recipient_key(me, &f.recipient, &f.enc_kid, head_ahead) {
        Ok(choice) => choice,
        Err(reason) => return refuse(reason),
    };

    // 3. The sender. Its one key, when this list holds it: none for a
    // device no member entry names, or a `recovery_add` not in effect here.
    let state = list.member(&f.device_id);
    let held = list.keys_ever(&f.device_id).into_iter().next();
    // What no entry can change, at any head.
    let settled = state.and_then(|s| {
        if !s.member.is_native() {
            Some(NOT_A_NATIVE)
        } else if s.status == MemberStatus::Removed {
            Some(REMOVED_SENDER)
        } else if s.status == MemberStatus::Cancelled {
            // A cancelled `recovery_add` is final (review L3): its id never
            // returns.
            Some(SENDER_NOT_ACTIVE)
        } else {
            None
        }
    });
    let times = (f.created_at, f.expires_at);
    if head_ahead {
        if let Some(reason) = settled {
            return refuse(
                check_times(times.0, times.1, now_ms)
                    .err()
                    .unwrap_or(reason),
            );
        }
        let verify = held.as_ref().map(|(_, key)| {
            move || {
                VerifiedNative::verify(obj, key)
                    .map(drop)
                    .map_err(intact_reason)
            }
        });
        return match may_wait(times, now_ms, verify, may_wait_for_key) {
            Ok(()) => NativeVerdict::Pending {
                device_id: f.device_id.clone(),
            },
            Err(reason) => refuse(reason),
        };
    }
    // At a head this list holds, it settles the sender.
    if state.is_none() {
        return refuse(UNKNOWN_SENDER);
    }
    if let Some(reason) = settled {
        return refuse(reason);
    }
    let (Some((entered, sender_key)), Some(MemberStatus::Active)) = (held, state.map(|s| s.status))
    else {
        return refuse(SENDER_NOT_ACTIVE);
    };
    if entered > f.signed_at_head.seq {
        return refuse(SIGNED_AT_HEAD_BEFORE_MEMBER);
    }
    if list.entry_hash_at(f.signed_at_head.seq) != Some(f.signed_at_head.hash) {
        return refuse(SIGNED_AT_HEAD_WRONG_HASH);
    }
    // Check 2's key, deferred above only for a head beyond this one.
    let Some(key) = key else {
        return refuse(ENC_KEY_NOT_ACCEPTED);
    };

    // 4. The signature with the member's key, and the sealed part it names.
    let native = match VerifiedNative::verify(obj, &sender_key) {
        Ok(native) => native,
        Err(error) => return refuse(intact_reason(error)),
    };

    // 5. The times; the sender is authenticated now.
    let authenticated = |reason, closed| NativeVerdict::RefusedAuthenticated {
        object_id: f.id.clone(),
        reason,
        device_id: f.device_id.clone(),
        closed,
    };
    if let Err(reason) = check_times(times.0, times.1, now_ms) {
        return authenticated(reason, None);
    }

    // 6. The open and the plaintext's strict reading, then what it says. A
    // sealed part whose plaintext would be over the bound isn't opened.
    if over_bound(obj) {
        return authenticated(PLAINTEXT_TOO_LARGE, None);
    }
    let plain = match open_with(&native, key, provider, unseal_native_envelope) {
        Ok(plain) => plain,
        Err(Failed::Refused(reason)) => return authenticated(reason, None),
        Err(Failed::Unavailable(error)) => return NativeVerdict::Unavailable { error },
    };
    // A plaintext that contradicts its signed body is handed back to no
    // one (review M1): no record is made of it.
    if let Some(reason) = plain.refusal(f) {
        let closed = match (&plain, reason != PLAINTEXT_MISMATCH) {
            (NativePlain::Task { task, .. }, true) => Some(NativeClosed {
                task_id: task.task_id.clone(),
                workflow_id: task.workflow_id.clone(),
                expires_at: f.expires_at,
            }),
            _ => None,
        };
        return authenticated(reason, closed);
    }
    NativeVerdict::Open {
        plain,
        sender: f.principal(),
    }
}

/// The sender's standing for admission (§3.3 step 2, agreed with Astation,
/// #120 7689760742, item 5): `device_id` is an active native member holding
/// `control` at this list's head **and at every head since**
/// `signed_seq` (its object's `signed_at_head.seq`): no `remove`, and no
/// `set_roles` without `control`, between them. A regained authority
/// doesn't revive what was signed before it was lost, as for host senders.
/// `Ok` holds; else the reason, in [`reason::STANDING`]'s order. The host
/// refuses a task or a stop whose sender doesn't hold (`forbidden`).
///
/// A member's standing begins where its roles took effect on this list:
/// its `genesis` or `add` entry, or, for a `recovery_add`, the decision
/// that put it in effect (Atem's reading: it held nothing while pending).
pub fn native_standing(
    list: &Membership,
    device_id: &str,
    signed_seq: u64,
) -> std::result::Result<(), &'static str> {
    if signed_seq > list.head().seq {
        return Err(SIGNED_AT_HEAD_AHEAD);
    }
    let Some(state) = list.member(device_id) else {
        return Err(UNKNOWN_SENDER);
    };
    if !state.member.is_native() {
        return Err(NOT_A_NATIVE);
    }
    match state.status {
        MemberStatus::Active => {}
        MemberStatus::Removed => return Err(REMOVED_SENDER),
        MemberStatus::Pending { .. } | MemberStatus::Cancelled => {
            return Err(SENDER_NOT_ACTIVE);
        }
    }
    // Where its roles took effect, with whether they held `control`, then
    // each `set_roles` of it.
    let mut entered: Option<(u64, bool)> = None;
    let mut changes: Vec<(u64, bool)> = Vec::new();
    for entry in list.entries() {
        match &entry.action {
            Action::Genesis { member, .. } | Action::Add { member }
                if member.device_id == device_id =>
            {
                entered = Some((entry.seq, member.has_role(Role::Control)));
            }
            Action::RecoveryAdd { member } if member.device_id == device_id => {
                let at = list
                    .record(&entry.hash())
                    .and_then(|r| r.decision.as_ref())
                    .filter(|d| d.state == RecoveryState::Active)
                    .map(|d| d.at_seq);
                entered = at.map(|at| (at, member.has_role(Role::Control)));
            }
            Action::SetRoles {
                device_id: target,
                change: RolesChange::Native(roles),
            } if target == device_id => changes.push((entry.seq, roles.contains(&Role::Control))),
            _ => {}
        }
    }
    let Some((entered_at, mut control)) = entered else {
        return Err(SENDER_NOT_ACTIVE);
    };
    if entered_at > signed_seq {
        return Err(SIGNED_AT_HEAD_BEFORE_MEMBER);
    }
    if !state.member.has_role(Role::Control) {
        return Err(NO_CONTROL);
    }
    // Its roles as of the head it signed at, then every change since.
    for (seq, holds) in &changes {
        if *seq <= signed_seq {
            control = *holds;
        } else if !holds {
            return Err(CONTROL_LAPSED);
        }
    }
    if !control {
        return Err(CONTROL_LAPSED);
    }
    Ok(())
}

/// What a phone chooses for a native envelope (§1.2, §1.6); everything
/// else comes from its own verified device list, and the object's id is
/// minted by the builder ([`seal_native_for`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeSend {
    /// This device: a native member holding `control` at the list's head.
    pub device_id: String,
    /// The host it sends to: its newest generation and current
    /// `host_enc_key` come from the list ([`native_recipient`]).
    pub host_id: String,
    pub created_at: u64,
    /// At most 24 h after `created_at`; a task's `expires_at` is this.
    pub expires_at: u64,
}

/// The phone's builder (designs/offline-tasks.md §7.3): `plain` sealed to
/// `send.host_id` and signed by `send.device_id`'s `auth_key` behind
/// `provider` (`auth_key`), with the account, the pin, the head signed at
/// and the recipient (the host's newest `add_host` generation and the
/// current `host_enc_key` for it, [`native_recipient`]) taken from the
/// phone's own verified `list`, never from the app. A task's `host` and
/// `task.target` must name that recipient ([`NativeFields::host_target`]).
///
/// The object's `id` is minted here, a fresh UUID v4 from the OS's CSPRNG,
/// never the caller's: no id the plaintext names can be it (§1.6; security
/// review M2, made structural). The object is what the phone keeps and
/// puts again, byte for byte: a resend never builds it again.
///
/// Refused before anything is signed, `Malformed` naming why: a host it
/// can't seal to ([`reason::RECIPIENT`]); a device that doesn't hold
/// `control` at the list's head ([`native_standing`]'s reasons: the host
/// would refuse the task or stop, `forbidden`); a key other than the one
/// the list pins for the device ([`reason::AUTH_KEY_MISMATCH`]); then
/// everything [`seal_native_envelope`] refuses (the times, the plaintext
/// against the body, the bound).
pub fn seal_native_for(
    provider: &dyn KeyProvider,
    auth_key: &KeyId,
    list: &Membership,
    send: &NativeSend,
    plain: &NativePlain,
) -> Result<SignedObject> {
    let to = native_recipient(list, &send.host_id).map_err(Error::Malformed)?;
    let head = list.head();
    native_standing(list, &send.device_id, head.seq).map_err(Error::Malformed)?;
    // The key the list pins (one per device: ids are never reused and no
    // entry changes a member's key).
    let pinned = list
        .member(&send.device_id)
        .map(|state| state.member.auth_key.clone())
        .ok_or(Error::Malformed(UNKNOWN_SENDER))?;
    if provider.public_key(auth_key)? != pinned {
        return Err(Error::Malformed(AUTH_KEY_MISMATCH));
    }
    let fields = NativeFields {
        account_id: list.account_id().to_owned(),
        genesis_hash: list.genesis_hash(),
        device_id: send.device_id.clone(),
        recipient: to.host,
        enc_kid: to.enc_kid,
        id: fresh_object_id(),
        created_at: send.created_at,
        expires_at: send.expires_at,
        signed_at_head: head,
    };
    seal_native_envelope(provider, auth_key, &fields, plain, &to.enc_key)
}

/// A fresh UUID v4 (RFC 9562) from the OS's CSPRNG.
fn fresh_object_id() -> String {
    let mut b = [0u8; 16];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex(&b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    )
}

/// Where a phone seals a native envelope (§1.3): the host's newest
/// `add_host` generation and the current `host_enc_key` its own verified
/// list holds for it, never a previous key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeRecipient {
    /// The host at its newest generation: the body's `recipient`.
    pub host: HostRef,
    /// The key to seal to (X25519).
    pub enc_key: PublicKey,
    /// Its `enc_kid`, 16 hex characters: the body's `recipient.enc_kid`.
    pub enc_kid: String,
}

/// The recipient a phone seals to for `host_id`, from its own verified
/// `list`: or why none, in [`reason::RECIPIENT`] (`unknown_host`,
/// `host_removed`, `no_host_enc_key`: a host the list holds no
/// `host_enc_key` for can't take offline tasks).
pub fn native_recipient(
    list: &Membership,
    host_id: &str,
) -> std::result::Result<NativeRecipient, &'static str> {
    let Some(host) = list.host(host_id) else {
        return Err(if list.removed_host(host_id).is_some() {
            HOST_REMOVED
        } else {
            UNKNOWN_HOST
        });
    };
    let Some(keys) = list
        .host_enc_key(host_id)
        .filter(|keys| keys.current.host_trust_gen == host.host_trust_gen)
    else {
        return Err(NO_HOST_ENC_KEY);
    };
    Ok(NativeRecipient {
        host: HostRef {
            host_id: host.host_id.clone(),
            host_trust_gen: host.host_trust_gen,
        },
        enc_key: keys.current.key.clone(),
        enc_kid: hex(&keys.current.kid),
    })
}

/// Who may put a native's object (designs/offline-tasks.md §2.2, check 2):
/// each current `native` member holding `control` in the Station's copy of
/// the device list, with its `auth_key` (check 3 verifies with it). A pure
/// view of the list, so a reference model can hold it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NativeSenders(BTreeMap<String, PublicKey>);

impl NativeSenders {
    pub fn new(senders: impl IntoIterator<Item = (String, PublicKey)>) -> Self {
        NativeSenders(senders.into_iter().collect())
    }

    /// A device list's: its members in effect that are native and hold
    /// `control` at its head.
    pub fn of(list: &Membership) -> Self {
        Self::new(list.members().into_iter().filter_map(|device_id| {
            let state = list.member(device_id)?;
            (state.member.is_native() && state.member.has_role(Role::Control))
                .then(|| (device_id.to_owned(), state.member.auth_key.clone()))
        }))
    }

    /// The device's key, if it may put.
    pub fn key(&self, device_id: &str) -> Option<&PublicKey> {
        self.0.get(device_id)
    }

    /// Every device that may put, by id.
    pub fn devices(&self) -> impl Iterator<Item = &str> {
        self.0.keys().map(String::as_str)
    }
}

/// §2.2's checks of a put read by the shared reader, for the device list
/// `(account_id, genesis_hash)` the caller was admitted for (check 1, the
/// carrier's), on the Station's `hosts` and `natives` at `now_ms`:
/// `forbidden` unless the object is a native's (a phone putting a host's
/// object), names that account and genesis, is sent by a current native
/// holding `control` (check 2) whose key signed it, intact (check 3: a copy
/// its `sealed_hash` doesn't name is no copy of the sender's), to a current
/// host at the generation it names (check 4); then `expired`, as rule 3
/// (at or past `expires_at`, or a lifetime no receiver takes). `Ok` is the
/// body to store: in its recipient's native mailbox, under `(device_id,
/// id)`. Idempotency and quotas are the mailbox's.
pub fn check_native_put(
    account: (&str, &Hash32),
    hosts: &CurrentHosts,
    natives: &NativeSenders,
    put: &MailboxPut,
    now_ms: u64,
) -> std::result::Result<NativeBody, PutRefusal> {
    let body = put.native().map_err(|_| PutRefusal::Forbidden)?;
    let f = &body.fields;
    let own_account = f.account_id == account.0 && f.genesis_hash == *account.1;
    let signed = natives
        .key(&f.device_id)
        .is_some_and(|key| VerifiedNative::verify(put.object(), key).is_ok());
    if !own_account
        || !signed
        || !hosts.is_current(&f.recipient.host_id, f.recipient.host_trust_gen)
    {
        return Err(PutRefusal::Forbidden);
    }
    // Times no receiver takes, and (review of row 2, L2) one created too
    // far ahead of the Station's clock: no far-future object holds a quota.
    if put_times_refused(f.created_at, f.expires_at, now_ms)
        || f.created_at > now_ms.saturating_add(MAX_CREATED_AHEAD_MS)
    {
        return Err(PutRefusal::Expired);
    }
    Ok(body)
}

/// What [`native_put_check`] decided about the bytes a phone put.
// A put carries its object: a verdict lives only until the Station acted.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NativePutCheck {
    /// The shared reader refused the bytes: no frame (on the phone's HTTPS
    /// carrier `too_large` is HTTP 413, §2.2; anything else the carrier's
    /// own refusal of a request it can't read).
    Unread(RelayError),
    /// Answer `mailbox_put_refused` with `code` (`forbidden`, final for
    /// those bytes on this carrier, or `expired`).
    Refused { put: MailboxPut, code: PutRefusal },
    /// Store it, if the mailbox's key and quotas allow, in the recipient's
    /// native mailbox under `(device_id, id)`.
    Passed { put: MailboxPut, body: NativeBody },
}

/// The Station's check of a phone's put (designs/offline-tasks.md §2.2,
/// agreed with Astation, #120 7689760742, item 4): the `mailbox_put` frame
/// `bytes` read by the shared reader, then [`check_native_put`] on the
/// Station's own copy of the device list `list` (its account and genesis,
/// its current hosts, its current natives holding `control`), at `now_ms`.
/// A convenience for the Station's own protection: the host judges every
/// object again (§2.5).
pub fn native_put_check(list: &Membership, bytes: &[u8], now_ms: u64) -> NativePutCheck {
    let put = match MailboxPut::decode(bytes) {
        Ok(put) => put,
        Err(error) => return NativePutCheck::Unread(error),
    };
    let genesis = list.genesis_hash();
    match check_native_put(
        (list.account_id(), &genesis),
        &CurrentHosts::of(list),
        &NativeSenders::of(list),
        &put,
        now_ms,
    ) {
        Ok(body) => NativePutCheck::Passed { put, body },
        Err(code) => NativePutCheck::Refused { put, code },
    }
}

#[cfg(test)]
#[path = "native_tests.rs"]
mod tests;
