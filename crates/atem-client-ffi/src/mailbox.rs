//! The mailbox calls of host senders (host-work-v1 §11.5, "The mailbox
//! calls"; delegated host-work design II.4.3) through the bindings: the
//! strict readers of both directions, the one correlation decision and an
//! object's identity in its mailbox, for Station builders (Astation's
//! `:8080` proxy, which used them to forward the calls, is gone since the
//! owner's decision of 2026-12-20). Every paired host makes these calls.
//!
//! - **Readers.** `relay_mailbox_decode_to_station` reads a host's call
//!   (`mailbox_put`, `mailbox_sync`, `mailbox_done`) and
//!   `relay_mailbox_decode_to_host` a Station's answer (`mailbox_stored`,
//!   `mailbox_put_refused`, `mailbox_sync_result`, `mailbox_done_result`,
//!   `mailbox_sync_refused`, `mailbox_done_refused`), each strictly (at most
//!   512 KiB as received, checked before any parse; one strict I-JSON parse;
//!   exactly the message's fields), with the shared core's readers. An
//!   object is given as its exact text as received (`object_json`): forward
//!   it as it is, never a value serialized again. A mailbox-aware `heads` is
//!   `station::relay_decode_to_host_with`'s.
//! - **Correlation.** `relay_mailbox_answers` is the core's `answers` for
//!   each answer and its call: the same `request_id`, then the echoed
//!   fields (rule 8). The link generation, account and genesis captured
//!   with the call, and which calls are live, are the caller's.
//! - **Identity.** `mailbox_object_hash` is `object_hash`, the one function
//!   the Station (a put's idempotency under the calling host and the body's
//!   `id`) and the hosts (evidence, duplicates) use; a put read here carries
//!   it.
//! - **A native's put** (designs/offline-tasks.md §2.2): a phone puts its
//!   `atem-native-envelope` (`native_mail`) into a host's native mailbox
//!   with the same `mailbox_put`, over HTTPS: `relay_mailbox_put` makes the
//!   frame, the answers are read and matched as a host's. The Station's
//!   checks of such a put (`native_put_check`) are the shared core's, in
//!   the `atem-client` crate the Station links, not here.
//!
//! Errors: a text a reader refuses is `Invalid{code}`: `too_large`,
//! `not_strict`, `wrong_message`, `unknown_field` or `malformed` (`detail`
//! names the field), as the Part I relay calls (`station`).
use atem_client::SignedObject;
use atem_client::canonical::StrictValue;
use atem_client::control::{RefusalCode, RelayError};
use atem_client::host_mail::mailbox::{
    MailboxMismatch, MailboxPut, MailboxToHost, MailboxToStation, PutRefusal,
};
use atem_client::host_mail::native::{NativeBody, parse_native_object};
use atem_client::host_mail::{self, HostRef, MAX_MAIL_OBJECT_BYTES, MailBody, MailKind};
use atem_client::session::items::Kind;

use crate::encoding::canonical_lossy;
use crate::error::{AtemError, Result};
use crate::items::ItemKind;
use crate::types::{LogHead, RelayRefusalCode};

record! {
    /// A host at a trust generation (a mail body's `sender` or
    /// `recipient`).
    pub struct MailHostData {
        pub host_id: String,
        pub host_trust_gen: u64,
    }
}

impl From<HostRef> for MailHostData {
    fn from(host: HostRef) -> Self {
        MailHostData {
            host_id: host.host_id,
            host_trust_gen: host.host_trust_gen,
        }
    }
}

unit_enum! {
    /// A mailbox object's kind: its body's `type`.
    pub enum MailObjectType {
        /// `atem-envelope`: the sender asks (a request, a cancel).
        AtemEnvelope,
        /// `atem-result`: the host that ran the work answers (a status, a
        /// refusal, a result).
        AtemResult,
    }
}

io_record! {
    /// What an envelope is about, in its body
    /// (designs/messages-and-tasks.md §4.1): its item's kind and the project
    /// it is sent under.
    pub struct MailItemData {
        pub kind: ItemKind,
        /// The project's id (UUID v4).
        pub project_id: String,
    }
}

record! {
    /// A mailbox object's body as a put carries it: what the Station routes
    /// (`recipient`), checks against the calling host (`sender`), keys its
    /// idempotency on (`id`) and charges, never authority (the receiving host
    /// judges the object). The sealed part is never opened.
    pub struct MailBodyData {
        pub kind: MailObjectType,
        pub account_id: String,
        /// Lowercase hex.
        pub genesis_hash: String,
        /// The host that signs and sends.
        pub sender: MailHostData,
        /// The host it is sealed to, whose mailbox holds it.
        pub recipient: MailHostData,
        /// The short id of the recipient's host encryption key (16 hex).
        pub enc_kid: String,
        /// The object's id (UUID v4): what `mailbox_stored` and
        /// `mailbox_put_refused` echo as `id`.
        pub id: String,
        pub created_at: u64,
        pub expires_at: u64,
        /// The head of the sender's own device list when it signed.
        pub signed_at_head: LogHead,
        /// An envelope's item; none for a result.
        pub item: Option<MailItemData>,
        /// Lowercase hex: names the sealed part beside the body.
        pub sealed_hash: String,
    }
}

record! {
    /// A native member's object's body as a put carries it
    /// (`atem-native-envelope`, designs/offline-tasks.md §1.2): what the
    /// Station routes (`recipient`), checks against its own copy of the
    /// device list (`device_id`: a current native holding `control`, whose
    /// `auth_key` must verify the object) and keys its idempotency on
    /// (`device_id`, `id`); never authority. The sealed part is never
    /// opened.
    pub struct NativeBodyData {
        pub account_id: String,
        /// Lowercase hex.
        pub genesis_hash: String,
        /// The sender, `sender.device_id`.
        pub device_id: String,
        /// The host it is sealed to, whose native mailbox holds it.
        pub recipient: MailHostData,
        /// The short id of the recipient's host encryption key (16 hex).
        pub enc_kid: String,
        /// The object's id (UUID v4).
        pub id: String,
        pub created_at: u64,
        pub expires_at: u64,
        /// The head of the sender's own device list when it signed.
        pub signed_at_head: LogHead,
        /// Lowercase hex: names the sealed part beside the body.
        pub sealed_hash: String,
    }
}

record! {
    /// One object of a page at its position. `object_json` is the object's
    /// exact text as the page carried it, of any JSON type: the receiving
    /// host judges each on its own (one that doesn't parse costs only
    /// itself, refused under the SHA-256 of these bytes), so forward it as it
    /// is.
    pub struct RelayMailboxEntry {
        pub position: u64,
        pub object_json: String,
    }
}

unit_enum! {
    /// Why the Station refused a put (rule 3).
    pub enum RelayPutRefusal {
        /// A limit is reached: not stored; the sender puts it again later.
        Quota,
        /// Another object is stored under `(calling host, id)`: final for
        /// these bytes; the first stays.
        IdReused,
        /// The object has expired (or its lifetime isn't one): final.
        Expired,
        /// Rule 1, or a recipient that isn't a current host at that
        /// generation: final on this link generation.
        Forbidden,
    }
}

data_enum! {
    /// A host's mailbox call to its Station, as
    /// `relay_mailbox_decode_to_station` reads it. Each names itself with a
    /// fresh `request_id`, which its answer echoes.
    // A put carries its body; the others a few fields (a record for the
    // foreign languages, never boxed).
    #[allow(clippy::large_enum_variant)]
    pub enum RelayMailboxToStation {
        /// `mailbox_put`: store `object_json` (the object's exact text as
        /// received) in the mailbox of `body.recipient`. `object_hash`
        /// (lowercase hex) is its identity in the mailbox. Answered by
        /// `mailbox_stored` or `mailbox_put_refused` naming `request_id` and
        /// `body.id`.
        MailboxPut {
            request_id: String,
            object_json: String,
            object_hash: String,
            body: MailBodyData,
        },
        /// `mailbox_put` of a native member's object
        /// (`atem-native-envelope`, designs/offline-tasks.md §2.2): store
        /// it in the native mailbox of `body.recipient`, once the Station's
        /// checks of it pass on its own copy of the device list. As
        /// `MailboxPut`, its answers naming `request_id` and `body.id`.
        NativeMailboxPut {
            request_id: String,
            object_json: String,
            object_hash: String,
            body: NativeBodyData,
        },
        /// `mailbox_sync`: read the calling host's own mailbox `mailbox_id`
        /// after `after`, its cursor (0: none read). Answered by a
        /// `mailbox_sync_result` echoing all three.
        MailboxSync {
            request_id: String,
            mailbox_id: String,
            after: u64,
        },
        /// `mailbox_done`: the host is through with the object at
        /// `position` of its mailbox. Answered by a `mailbox_done_result`
        /// echoing all three.
        MailboxDone {
            request_id: String,
            mailbox_id: String,
            position: u64,
        },
    }
}

data_enum! {
    /// A Station's mailbox message to a host, as
    /// `relay_mailbox_decode_to_host` reads it. Whether an answer answers a
    /// given call: `relay_mailbox_answers`.
    pub enum RelayMailboxToHost {
        /// The put `request_id` names is durably stored (also when that
        /// object was already); `id` is its object's body `id`, and `online`
        /// whether the target host has a link to Station then.
        MailboxStored { request_id: String, id: String, online: bool },
        /// The put `request_id` names is refused: `code` says whether for
        /// now or for good.
        MailboxPutRefused {
            request_id: String,
            id: String,
            code: RelayPutRefusal,
        },
        /// The page answering the sync `request_id` names, on `mailbox_id`,
        /// echoing its `after`: the mailbox's `head` and the scan boundary
        /// `through` (`after ≤ through ≤ head`; every position in `after +
        /// 1 ..= through` but the listed object's holds none, so the cursor
        /// moves to `through`), at most one object. A `head` below `after`
        /// is a reset: no objects, `through` equal to `head`; read from 0
        /// and never move the cursor on it.
        MailboxSyncResult {
            request_id: String,
            mailbox_id: String,
            after: u64,
            head: u64,
            through: u64,
            objects: Vec<RelayMailboxEntry>,
        },
        /// The done `request_id` names, its fields echoed (also when nothing
        /// was there).
        MailboxDoneResult {
            request_id: String,
            mailbox_id: String,
            position: u64,
        },
        /// `mailbox_sync_refused`: the Station refused this link's
        /// `mailbox_sync`. It names a call kind, never a request: it
        /// retires the live sync and answers nothing. `mailbox_id`: the
        /// refused call's mailbox when the Station echoes it (a lowercase
        /// UUID v4; echoed only toward a host that announced
        /// `host.native_mail`, #120 7808168877), telling which of the
        /// host's mailboxes it is for.
        MailboxSyncRefused {
            code: RelayRefusalCode,
            mailbox_id: Option<String>,
        },
        /// `mailbox_done_refused`: it retires every live done on the link;
        /// `mailbox_id` as `MailboxSyncRefused`'s.
        MailboxDoneRefused {
            code: RelayRefusalCode,
            mailbox_id: Option<String>,
        },
    }
}

unit_enum! {
    /// Whether a Station's answer answers a host's mailbox call
    /// (`relay_mailbox_answers`): `Answers`, or the first of its echoed
    /// fields that differs.
    pub enum RelayMailboxVerdict {
        /// The same `request_id` and every echoed field: a put's object `id`;
        /// a sync's `mailbox_id` and `after`; a done's `mailbox_id` and
        /// `position`.
        Answers,
        /// Another call's id: a retired, timed-out or old generation's call,
        /// or none.
        RequestId,
        /// Another object's id than the put's.
        Id,
        /// Another mailbox than the call named.
        MailboxId,
        /// Another `after` than the sync's.
        After,
        /// Another position than the done's.
        Position,
    }
}

fn refusal_code(code: RefusalCode) -> RelayRefusalCode {
    match code {
        RefusalCode::Forbidden => RelayRefusalCode::Forbidden,
    }
}

fn put_refusal(code: PutRefusal) -> RelayPutRefusal {
    match code {
        PutRefusal::Quota => RelayPutRefusal::Quota,
        PutRefusal::IdReused => RelayPutRefusal::IdReused,
        PutRefusal::Expired => RelayPutRefusal::Expired,
        PutRefusal::Forbidden => RelayPutRefusal::Forbidden,
    }
}

fn body_data(kind: MailKind, body: MailBody) -> MailBodyData {
    MailBodyData {
        kind: match kind {
            MailKind::Envelope => MailObjectType::AtemEnvelope,
            MailKind::Result => MailObjectType::AtemResult,
        },
        account_id: body.account_id,
        genesis_hash: body.genesis_hash.to_hex(),
        sender: body.sender.into(),
        recipient: body.recipient.into(),
        enc_kid: body.enc_kid,
        id: body.id,
        created_at: body.created_at,
        expires_at: body.expires_at,
        signed_at_head: body.signed_at_head.into(),
        item: body.item.map(|item| MailItemData {
            kind: match item.kind {
                Kind::Message => ItemKind::Message,
                Kind::Task => ItemKind::Task,
            },
            project_id: item.project_id,
        }),
        sealed_hash: body.sealed_hash.to_hex(),
    }
}

fn native_body_data(body: NativeBody) -> NativeBodyData {
    let f = body.fields;
    NativeBodyData {
        account_id: f.account_id,
        genesis_hash: f.genesis_hash.to_hex(),
        device_id: f.device_id,
        recipient: f.recipient.into(),
        enc_kid: f.enc_kid,
        id: f.id,
        created_at: f.created_at,
        expires_at: f.expires_at,
        signed_at_head: f.signed_at_head.into(),
        sealed_hash: body.sealed_hash.to_hex(),
    }
}

/// An object's exact text: a slice of the received message between JSON
/// tokens, so UTF-8.
fn text(bytes: &[u8]) -> Result<String> {
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| AtemError::malformed("an object's text isn't UTF-8"))
}

fn verdict(answer: std::result::Result<(), MailboxMismatch>) -> RelayMailboxVerdict {
    match answer {
        Ok(()) => RelayMailboxVerdict::Answers,
        Err(MailboxMismatch::RequestId) => RelayMailboxVerdict::RequestId,
        Err(MailboxMismatch::Id) => RelayMailboxVerdict::Id,
        Err(MailboxMismatch::MailboxId) => RelayMailboxVerdict::MailboxId,
        Err(MailboxMismatch::After) => RelayMailboxVerdict::After,
        Err(MailboxMismatch::Position) => RelayMailboxVerdict::Position,
    }
}

/// Reads a host's mailbox call to its Station strictly (at most 512 KiB as
/// received, checked before any parse; one strict I-JSON parse; exactly
/// the message's fields, none `null`; `request_id` and `mailbox_id`
/// lowercase UUID v4s; `after` from 0 and `position` from 1, to 2^53 − 1):
/// `MailboxPut`, `MailboxSync` or `MailboxDone`. Another relay message is
/// `Invalid{wrong_message}` (Part I's calls: `relay_decode_to_station`).
///
/// A put's object is read as the Station reads it (rule 3): an
/// `atem-envelope` or `atem-result` (`MailboxPut`), or a native member's
/// `atem-native-envelope` (`NativeMailboxPut`), whose body reads, with a
/// sealed part of the right shape (otherwise `malformed`, a put the Station
/// drops unanswered), at most 524,013 bytes as received (`too_large`: the
/// most a page carries at every position). Its signature isn't verified and
/// its sealed part never opened. The calling host is the link's verified
/// association, never a field: rule 1 compares `body.sender` with it. A
/// native's put comes over HTTPS from a phone: the Station checks it on its
/// own copy of the device list (`native_put_check`, in the crate).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn relay_mailbox_decode_to_station(message: String) -> Result<RelayMailboxToStation> {
    Ok(match MailboxToStation::decode(message.as_bytes())? {
        MailboxToStation::Put(put) => {
            let object_json = text(put.object_bytes())?;
            let object_hash = host_mail::object_hash(put.object()).to_hex();
            match put.mail() {
                Ok((kind, body)) => RelayMailboxToStation::MailboxPut {
                    object_json,
                    object_hash,
                    body: body_data(kind, body),
                    request_id: put.request_id,
                },
                // The reader took it, so it is one or the other.
                Err(_) => RelayMailboxToStation::NativeMailboxPut {
                    object_json,
                    object_hash,
                    body: native_body_data(put.native()?),
                    request_id: put.request_id,
                },
            }
        }
        MailboxToStation::Sync(sync) => RelayMailboxToStation::MailboxSync {
            request_id: sync.request_id,
            mailbox_id: sync.mailbox_id,
            after: sync.after,
        },
        MailboxToStation::Done(done) => RelayMailboxToStation::MailboxDone {
            request_id: done.request_id,
            mailbox_id: done.mailbox_id,
            position: done.position,
        },
    })
}

/// Reads a Station's mailbox message to a host strictly (at most 512 KiB as
/// received; one strict I-JSON parse; exactly the message's fields): an
/// answer to a call (`MailboxStored`, `MailboxPutRefused`,
/// `MailboxSyncResult`, `MailboxDoneResult`) or a refusal
/// (`MailboxSyncRefused`, `MailboxDoneRefused`: exactly `code: "forbidden"`,
/// naming no request, and the refused call's `mailbox_id` when the Station
/// echoes it). A page lists at most one object, at a position in
/// `after + 1 ..= through`, each as its exact text, of any JSON type; a page
/// that isn't strict I-JSON is refused whole. Another relay message is
/// `Invalid{wrong_message}` (`heads` and Part I's messages:
/// `relay_decode_to_host_with`).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn relay_mailbox_decode_to_host(message: String) -> Result<RelayMailboxToHost> {
    Ok(match MailboxToHost::decode(message.as_bytes())? {
        MailboxToHost::Stored(stored) => RelayMailboxToHost::MailboxStored {
            request_id: stored.request_id,
            id: stored.id,
            online: stored.online,
        },
        MailboxToHost::PutRefused(refused) => RelayMailboxToHost::MailboxPutRefused {
            request_id: refused.request_id,
            id: refused.id,
            code: put_refusal(refused.code),
        },
        MailboxToHost::SyncResult(page) => RelayMailboxToHost::MailboxSyncResult {
            objects: page
                .objects
                .iter()
                .map(|e| {
                    Ok(RelayMailboxEntry {
                        position: e.position,
                        object_json: text(e.bytes())?,
                    })
                })
                .collect::<Result<Vec<_>>>()?,
            request_id: page.request_id,
            mailbox_id: page.mailbox_id,
            after: page.after,
            head: page.head,
            through: page.through,
        },
        MailboxToHost::DoneResult(done) => RelayMailboxToHost::MailboxDoneResult {
            request_id: done.request_id,
            mailbox_id: done.mailbox_id,
            position: done.position,
        },
        MailboxToHost::SyncRefused { code, mailbox_id } => RelayMailboxToHost::MailboxSyncRefused {
            code: refusal_code(code),
            mailbox_id,
        },
        MailboxToHost::DoneRefused { code, mailbox_id } => RelayMailboxToHost::MailboxDoneRefused {
            code: refusal_code(code),
            mailbox_id,
        },
    })
}

/// Whether the Station's `answer` text answers the host's mailbox `call`
/// text, each read strictly by its direction's reader (`Invalid{code}` if
/// either isn't one; the call first): `Answers` when it carries the call's
/// `request_id` and echoes its fields, else the first that differs (rule 8):
/// a `mailbox_stored` or `mailbox_put_refused` against a `mailbox_put`
/// (`RequestId`, then the object's `Id`), a `mailbox_sync_result` against a
/// `mailbox_sync` (`RequestId`, `MailboxId`, `After`), a
/// `mailbox_done_result` against a `mailbox_done` (`RequestId`, `MailboxId`,
/// `Position`). An answer of another call's kind, and a refusal (which names
/// a call kind, never a request), is `Invalid{wrong_message}`: it answers no
/// call. The one matching decision, here so every reader takes the same.
///
/// It compares the two messages only. The caller compares the rest of what
/// it captured with the call (the authenticated link generation, the
/// account and the genesis) and keeps which calls are live: an answer to a
/// retired, timed-out or old-generation call advances nothing. A
/// `request_id` is a correlation value, never authorization.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn relay_mailbox_answers(call: String, answer: String) -> Result<RelayMailboxVerdict> {
    let call = MailboxToStation::decode(call.as_bytes())?;
    let answer = MailboxToHost::decode(answer.as_bytes())?;
    Ok(verdict(match (&call, &answer) {
        (MailboxToStation::Put(put), MailboxToHost::Stored(stored)) => stored.answers(put),
        (MailboxToStation::Put(put), MailboxToHost::PutRefused(refused)) => refused.answers(put),
        (MailboxToStation::Sync(sync), MailboxToHost::SyncResult(page)) => page.answers(sync),
        (MailboxToStation::Done(done), MailboxToHost::DoneResult(result)) => result.answers(done),
        _ => {
            return Err(AtemError::Invalid {
                code: RelayError::WrongMessage.code().into(),
                detail: "not an answer to this call's kind".into(),
            });
        }
    }))
}

/// An object's identity in its mailbox (rule 3), lowercase hex:
/// `SHA-256(enc([jcs(body), sig, enc, ct]))`, from the parsed object, so a
/// copy serialized again (spaces, key order, escapes) is the same object.
/// `object_json` is read as a mailbox object (at most 512 KiB, strict
/// I-JSON, an `atem-envelope`, `atem-result` or `atem-native-envelope`
/// whose body reads and whose sealed part has the right shape;
/// `Invalid{code}` otherwise, the code a host's object's reader gives).
/// Nothing is verified or opened.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn mailbox_object_hash(object_json: String) -> Result<String> {
    Ok(host_mail::object_hash(&mailbox_object(&object_json)?).to_hex())
}

/// A mailbox object of any kind, a host's or a native's.
fn mailbox_object(object_json: &str) -> Result<SignedObject> {
    let bytes = object_json.as_bytes();
    Ok(host_mail::parse_object(bytes).or_else(|e| parse_native_object(bytes).map_err(|_| e))?)
}

/// `mailbox_put{request_id, object}` (rule 3): `object_json`, a mailbox
/// object (a host's, or a native's for a host's native mailbox, the body of
/// a phone's HTTPS put, designs/offline-tasks.md §2.2), read as
/// `mailbox_object_hash` reads it and carried as its canonical JSON (the
/// same object, the same `object_hash`). `request_id` is the caller's, a
/// lowercase UUID v4, fresh for every put: a resend of the same object is a
/// new put of the same bytes. At most 524,013 bytes of object
/// (`too_large`). The answer is `mailbox_stored` or `mailbox_put_refused`
/// naming `request_id` and the object's `id` (`relay_mailbox_answers`).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn relay_mailbox_put(request_id: String, object_json: String) -> Result<String> {
    // Within the mailbox bound before any parse (`too_large`).
    StrictValue::parse(object_json.as_bytes(), MAX_MAIL_OBJECT_BYTES)
        .map_err(atem_client::Error::from)?;
    let object = mailbox_object(&object_json)?;
    let put = MailboxPut::new(request_id, object);
    Ok(canonical_lossy(&put.to_json()?))
}
