//! The signed body of an envelope or a result, and the plaintexts that are
//! sealed beside it (delegated host-work design II.4.2, II.4.4).
//!
//! Every field is read exactly: no unknown field, no `null`, hashes in
//! lowercase hex, an `enc_kid` of 16 lowercase hex characters, ids in the
//! device list's grammar. What the body *says* (that the sender is
//! authorized, that its generation is current, that the times make sense) is
//! the receiver's to judge: a body that parses is a well-formed claim.
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use super::MAX_PLAINTEXT_BYTES;
use super::status::{RecipientReceipt, receipt_valid};
use crate::canonical::{self, MAX_SAFE_INTEGER, Numbers, jcs};
use crate::domain::{self, SignLabel};
use crate::encoding::{Hash32, hex_decode_array};
use crate::error::{Error, Result};
use crate::host_principal::host_principal;
use crate::membership::Head;
use crate::membership::entry::id_ok;
use crate::session::host_work::{ContextSnapshot, HostTarget, ReplyState, ResultReply, WorkTask};
use crate::session::items::{Aim, Content, Kind, Target, repo_part_ok};
use crate::session::wire::{is_session_id, is_uuid_v4};
use crate::signed::SealedPart;
use crate::signed::SignedObject;

/// host-work-v1 §7's error codes: the only ones a refusal names (new
/// `detail` texts, never new codes).
pub const REFUSAL_CODES: [&str; 6] = [
    "forbidden",
    "unauthorized",
    "stale_target",
    "invalid_request",
    "request_id_reused",
    "busy",
];

/// Which of the two objects: they differ in direction, so they differ in `type`, signing label and seal label (III.1): an object of
/// one direction can't be taken for the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MailKind {
    /// `atem-envelope`: the sender asks (request, cancel).
    Envelope,
    /// `atem-result`: the host that ran the work answers (status, result).
    Result,
}

impl MailKind {
    /// The body's `type`.
    pub const fn body_type(self) -> &'static str {
        match self {
            MailKind::Envelope => "atem-envelope",
            MailKind::Result => "atem-result",
        }
    }

    /// The label of the signing input, `enc([label, jcs(body)])`.
    pub const fn sign_label(self) -> SignLabel {
        match self {
            MailKind::Envelope => SignLabel::Envelope,
            MailKind::Result => SignLabel::Result,
        }
    }

    /// The first field of the seal's HPKE `info`.
    pub const fn seal_domain(self) -> &'static str {
        match self {
            MailKind::Envelope => domain::ENVELOPE_SEAL,
            MailKind::Result => domain::RESULT_SEAL,
        }
    }

    /// The kind whose signing label this is.
    pub const fn of_label(label: SignLabel) -> Option<MailKind> {
        match label {
            SignLabel::Envelope => Some(MailKind::Envelope),
            SignLabel::Result => Some(MailKind::Result),
            _ => None,
        }
    }
}

/// A host in the device list at a trust generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostRef {
    /// The `atem_device_id` of its `add_host`.
    pub host_id: String,
    /// The generation of its newest `add_host` (at least 1).
    pub host_trust_gen: u64,
}

impl HostRef {
    /// `host:<host_id>` ([`crate::host_principal`]).
    pub fn principal(&self) -> String {
        host_principal(&self.host_id)
    }

    pub(super) fn check(&self) -> Result<()> {
        // The device list's id grammar, as `host:<id>` is read.
        if !id_ok(&self.host_id) {
            return Err(Error::Malformed("host_id"));
        }
        if !(1..=MAX_SAFE_INTEGER).contains(&self.host_trust_gen) {
            return Err(Error::Malformed("host_trust_gen"));
        }
        Ok(())
    }

    pub(super) fn to_map(&self) -> Map<String, Value> {
        let mut o = Map::new();
        o.insert("host_id".into(), json!(self.host_id));
        o.insert("host_trust_gen".into(), json!(self.host_trust_gen));
        o
    }

    /// A body's `sender` or `recipient` object: `host_id` and
    /// `host_trust_gen`, and exactly the `extra` fields besides.
    pub(super) fn read(host: &Map<String, Value>, extra: &[&str]) -> Result<Self> {
        let mut keys = vec!["host_id", "host_trust_gen"];
        keys.extend_from_slice(extra);
        exact(host, &keys)?;
        Ok(HostRef {
            host_id: str_of(host, "host_id")?.to_owned(),
            host_trust_gen: u64_of(host, "host_trust_gen")?,
        })
    }
}

/// What an envelope is about, in its body, under the signature only
/// (designs/messages-and-tasks.md §4.1). The Station reads both and judges
/// neither.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailItem {
    pub kind: Kind,
    /// The id of the project the sender sends under (UUID v4).
    pub project_id: String,
}

/// An envelope's or a result's body before the seal names its
/// `sealed_hash`: what a sender chooses (II.4.2). [`MailBody`] is these plus
/// the hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailFields {
    pub account_id: String,
    /// The account's genesis hash.
    pub genesis_hash: Hash32,
    /// The host that signs and sends.
    pub sender: HostRef,
    /// The host the object is sealed to.
    pub recipient: HostRef,
    /// The short id of the recipient's `enc_key` (§R9.9, [`crate::keys::enc_kid`]).
    pub enc_kid: String,
    /// The object's id (UUID v4): a request's is its item's id, a
    /// decision's a fresh one.
    pub id: String,
    pub created_at: u64,
    pub expires_at: u64,
    /// The head of the sender's own device list when it signed (II.4.2),
    /// under the signature.
    pub signed_at_head: Head,
    /// An envelope's item; a result has none.
    pub item: Option<MailItem>,
}

impl MailFields {
    /// The grammar of every field of a `kind`'s body (R9.1, II.4.2). The
    /// times' order, length and freshness are the receiver's checks, not the
    /// grammar's.
    pub fn check(&self, kind: MailKind) -> Result<()> {
        self.sender.check()?;
        if self.item.is_some() != (kind == MailKind::Envelope)
            || self
                .item
                .as_ref()
                .is_some_and(|item| !is_uuid_v4(&item.project_id))
        {
            return Err(Error::Malformed("project_id"));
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
}

/// The fields every mailbox object's body has beside its sender (II.4.2):
/// what [`check_common`] reads. An `atem-envelope` or `atem-result` names a
/// host as its sender, an `atem-native-envelope` a native member
/// ([`super::native`]); the rest is one grammar.
pub(super) struct Common<'a> {
    pub account_id: &'a str,
    pub recipient: &'a HostRef,
    pub enc_kid: &'a str,
    pub id: &'a str,
    pub created_at: u64,
    pub expires_at: u64,
    pub signed_at_head: &'a Head,
}

/// The grammar of [`Common`]'s fields (R9.1, II.4.2): `account_id` 1 to 128
/// bytes, the recipient a host at a generation, `enc_kid` 16 lowercase hex
/// characters, `id` a UUID v4, the times and `signed_at_head.seq` within
/// 2^53 - 1 (the head's `seq` at least 1). The times' order, length and
/// freshness are the receiver's checks, not the grammar's.
pub(super) fn check_common(c: &Common) -> Result<()> {
    if !(1..=128).contains(&c.account_id.len()) {
        return Err(Error::Malformed("account_id"));
    }
    c.recipient.check()?;
    hex_decode_array::<8>(c.enc_kid).map_err(|_| Error::Malformed("enc_kid"))?;
    if !is_uuid_v4(c.id) {
        return Err(Error::Malformed("id"));
    }
    if c.created_at > MAX_SAFE_INTEGER || c.expires_at > MAX_SAFE_INTEGER {
        return Err(Error::Malformed("time"));
    }
    if !(1..=MAX_SAFE_INTEGER).contains(&c.signed_at_head.seq) {
        return Err(Error::Malformed("signed_at_head"));
    }
    Ok(())
}

/// The sealed part beside a mailbox object's body, of the right shape: an
/// encapsulated key (32 bytes) and a ciphertext at least a tag long (16)
/// (II.4.2, step 1). Nothing is opened.
pub(super) fn sealed_part(object: &SignedObject) -> Result<&SealedPart> {
    let sealed = object
        .sealed()
        .ok_or(Error::Malformed("a mailbox object carries enc and ct"))?;
    if sealed.enc.len() != 32 || sealed.ct.len() < 16 {
        return Err(Error::Malformed("enc is 32 bytes and ct holds a tag"));
    }
    Ok(sealed)
}

/// Whether `sealed_hash` names `sealed`: `SHA-256(enc([enc, ct]))`, so a
/// changed byte of either, or a byte moved from one to the other, doesn't
/// match.
pub(super) fn names(sealed_hash: &Hash32, sealed: &SealedPart) -> bool {
    Hash32::of_enc(&[&sealed.enc, &sealed.ct]) == *sealed_hash
}

/// The signed body of an envelope or a result (`type` `atem-envelope` or
/// `atem-result`; [`MailKind`] names which).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailBody {
    pub account_id: String,
    pub genesis_hash: Hash32,
    pub sender: HostRef,
    pub recipient: HostRef,
    pub enc_kid: String,
    pub id: String,
    pub created_at: u64,
    pub expires_at: u64,
    pub signed_at_head: Head,
    pub item: Option<MailItem>,
    /// `SHA-256(enc([enc, ct]))`: names the sealed part beside the body.
    pub sealed_hash: Hash32,
}

/// A result's keys; an envelope has [`ITEM_KEYS`] too.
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
const ITEM_KEYS: [&str; 2] = ["kind", "project_id"];

impl MailBody {
    pub fn from_fields(fields: MailFields, sealed_hash: Hash32) -> Self {
        MailBody {
            account_id: fields.account_id,
            genesis_hash: fields.genesis_hash,
            sender: fields.sender,
            recipient: fields.recipient,
            enc_kid: fields.enc_kid,
            id: fields.id,
            created_at: fields.created_at,
            expires_at: fields.expires_at,
            signed_at_head: fields.signed_at_head,
            item: fields.item,
            sealed_hash,
        }
    }

    /// The body without its `sealed_hash`.
    pub fn fields(&self) -> MailFields {
        MailFields {
            account_id: self.account_id.clone(),
            genesis_hash: self.genesis_hash,
            sender: self.sender.clone(),
            recipient: self.recipient.clone(),
            enc_kid: self.enc_kid.clone(),
            id: self.id.clone(),
            created_at: self.created_at,
            expires_at: self.expires_at,
            signed_at_head: self.signed_at_head,
            item: self.item.clone(),
        }
    }

    /// The body as JSON, of `kind`'s `type`; the recipient carries the
    /// `enc_kid`.
    pub fn to_value(&self, kind: MailKind) -> Value {
        let mut recipient = self.recipient.to_map();
        recipient.insert("enc_kid".into(), json!(self.enc_kid));
        let mut o = Map::new();
        o.insert("type".into(), json!(kind.body_type()));
        o.insert("v".into(), json!(1));
        o.insert("account_id".into(), json!(self.account_id));
        o.insert("genesis_hash".into(), json!(self.genesis_hash.to_hex()));
        o.insert("sender".into(), Value::Object(self.sender.to_map()));
        o.insert("recipient".into(), Value::Object(recipient));
        o.insert("id".into(), json!(self.id));
        o.insert("created_at".into(), json!(self.created_at));
        o.insert("expires_at".into(), json!(self.expires_at));
        o.insert("signed_at_head".into(), self.signed_at_head.to_json());
        if let Some(item) = &self.item {
            o.insert("kind".into(), json!(item.kind.as_str()));
            o.insert("project_id".into(), json!(item.project_id));
        }
        o.insert("sealed_hash".into(), json!(self.sealed_hash.to_hex()));
        Value::Object(o)
    }

    /// Reads the body of a mailbox object (II.4.2, step 1): the label is an
    /// envelope's or a result's, the body has exactly its fields in their
    /// grammar, and the sealed part beside it is an encapsulated key (32
    /// bytes) and a ciphertext at least a tag long (16). Nothing is verified
    /// or opened.
    pub fn from_object(object: &SignedObject) -> Result<(MailKind, MailBody)> {
        let kind = MailKind::of_label(object.label())
            .ok_or(Error::Malformed("not an envelope or a result"))?;
        sealed_part(object)?;
        let o = object.body().as_object().ok_or(Error::Malformed("body"))?;
        let item = match kind {
            MailKind::Envelope => {
                exact(o, &[BODY_KEYS.as_slice(), &ITEM_KEYS].concat())?;
                Some(MailItem {
                    kind: Kind::parse(str_of(o, "kind")?).ok_or(Error::Malformed("kind"))?,
                    project_id: str_of(o, "project_id")?.to_owned(),
                })
            }
            MailKind::Result => {
                exact(o, &BODY_KEYS)?;
                None
            }
        };
        let hash = |key: &'static str| {
            Hash32::from_hex(str_of(o, key)?).map_err(|_| Error::Malformed(key))
        };
        let host = |key: &'static str| {
            o.get(key)
                .and_then(Value::as_object)
                .ok_or(Error::Malformed(key))
        };
        let recipient = host("recipient")?;
        let fields = MailFields {
            account_id: str_of(o, "account_id")?.to_owned(),
            genesis_hash: hash("genesis_hash")?,
            sender: HostRef::read(host("sender")?, &[])?,
            recipient: HostRef::read(recipient, &["enc_kid"])?,
            enc_kid: str_of(recipient, "enc_kid")?.to_owned(),
            id: str_of(o, "id")?.to_owned(),
            created_at: u64_of(o, "created_at")?,
            expires_at: u64_of(o, "expires_at")?,
            signed_at_head: Head::from_json(&o["signed_at_head"])
                .ok_or(Error::Malformed("signed_at_head"))?,
            item,
        };
        fields.check(kind)?;
        Ok((kind, MailBody::from_fields(fields, hash("sealed_hash")?)))
    }

    /// Whether `sealed_hash` names this sealed part: `SHA-256(enc([enc,
    /// ct]))`, so a changed byte of either, or a byte moved from one to the
    /// other, doesn't match.
    pub fn names(&self, sealed: &SealedPart) -> bool {
        names(&self.sealed_hash, sealed)
    }
}

pub(super) fn exact(o: &Map<String, Value>, keys: &[&str]) -> Result<()> {
    if o.len() == keys.len() && keys.iter().all(|k| o.contains_key(*k)) {
        Ok(())
    } else {
        Err(Error::Malformed("fields"))
    }
}

pub(super) fn str_of<'a>(o: &'a Map<String, Value>, key: &'static str) -> Result<&'a str> {
    o.get(key)
        .and_then(Value::as_str)
        .ok_or(Error::Malformed(key))
}

pub(super) fn u64_of(o: &Map<String, Value>, key: &'static str) -> Result<u64> {
    o.get(key)
        .and_then(Value::as_u64)
        .ok_or(Error::Malformed(key))
}

/// What a sealed part decodes to: one JSON object (whose `kind` says which),
/// read strictly: within `max` bytes, strict I-JSON, integers only and no
/// `null` anywhere (R9.1; II.4.2 step 6).
pub(super) fn plain_object(bytes: &[u8], max: usize) -> Result<Map<String, Value>> {
    if bytes.len() > max {
        return Err(Error::TooLarge);
    }
    let value = canonical::parse_strict(bytes, max, Numbers::IntegersOnly)?;
    reject_nulls(&value)?;
    match value {
        Value::Object(o) => Ok(o),
        _ => Err(Error::Malformed("plaintext")),
    }
}

/// `Err(NullValue)` for a `null` anywhere in `value`.
fn reject_nulls(value: &Value) -> Result<()> {
    match value {
        Value::Null => Err(Error::NullValue),
        Value::Array(items) => items.iter().try_for_each(reject_nulls),
        Value::Object(o) => o.values().try_for_each(reject_nulls),
        _ => Ok(()),
    }
}

/// Makes `value` strict for sealing (R9.1: absent members are omitted, never
/// `null`): drops every object member whose value is `null`, recursively
/// (the channel's wire types write `"result":null` and the like; serde reads
/// a missing `Option` member as `None`), and refuses an array holding one.
fn drop_nulls(value: &mut Value) -> Result<()> {
    match value {
        Value::Object(o) => {
            o.retain(|_, v| !v.is_null());
            o.values_mut().try_for_each(drop_nulls)
        }
        Value::Array(items) => items.iter_mut().try_for_each(|item| {
            if item.is_null() {
                Err(Error::NullValue)
            } else {
                drop_nulls(item)
            }
        }),
        _ => Ok(()),
    }
}

/// `jcs` of `value` without its `null` members, wiped when dropped.
pub(super) fn plain_bytes(mut value: Value) -> Result<Zeroizing<Vec<u8>>> {
    drop_nulls(&mut value)?;
    Ok(Zeroizing::new(jcs(&value)?.into_bytes()))
}

/// Bytes are the plaintext's own canonical form, and nothing else.
pub(super) fn canonical_only(bytes: &[u8], expected: &[u8]) -> Result<()> {
    if bytes == expected {
        Ok(())
    } else {
        Err(Error::Malformed("plaintext not canonical"))
    }
}

pub(super) fn take<T: serde::de::DeserializeOwned>(
    o: &mut Map<String, Value>,
    key: &'static str,
) -> Result<T> {
    o.remove(key)
        .and_then(|v| serde_json::from_value(v).ok())
        .ok_or(Error::Malformed(key))
}

pub(super) fn value_of<T: serde::Serialize>(value: &T) -> Result<Value> {
    serde_json::to_value(value).map_err(|_| Error::Malformed("plaintext"))
}

/// Where on the receiving host an item goes: the address's repo part and
/// session part, `{}` with neither (designs/messages-and-tasks.md §4.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedTarget {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
}

/// An item's target and content, a `request`'s plaintext beside its `kind`.
/// Its id, its times, its kind and its project are the body's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemRequest {
    pub target: SealedTarget,
    pub workflow_id: String,
    /// The sending session's id; none from the owner's terminal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_session: Option<String>,
    pub text: String,
    pub context: Vec<ContextSnapshot>,
    /// The id of the message this message answers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<String>,
}

impl ItemRequest {
    /// The ids and the target in their grammar. What the text and the
    /// context may be is [`ItemRequest::valid_in`]'s.
    fn check(&self) -> bool {
        is_uuid_v4(&self.workflow_id)
            && self.target.repo.as_deref().is_none_or(repo_part_ok)
            && self.target.session.as_deref().is_none_or(is_session_id)
            && self.from_session.as_deref().is_none_or(is_session_id)
            && self.reply_to.as_deref().is_none_or(is_uuid_v4)
    }

    /// Whether it is an item of `body`'s kind a host may take: a task as
    /// [`WorkTask::valid`] says, answering no message; a message's text and
    /// context as [`Content::valid`] says.
    pub fn valid_in(&self, body: &MailBody) -> bool {
        match body.item.as_ref().map(|item| item.kind) {
            Some(Kind::Task) => {
                self.reply_to.is_none() && self.task(body).is_some_and(|t| t.valid(t.target.host()))
            }
            Some(Kind::Message) => Content {
                text: self.text.clone(),
                context: self.context.clone(),
                from_session: self.from_session.clone(),
            }
            .valid(),
            None => false,
        }
    }

    /// The task it is under `body`: the item's id, times and project from
    /// the body, its address on the body's recipient. None when `body`
    /// isn't an envelope's or a part is out of its grammar.
    pub fn task(&self, body: &MailBody) -> Option<WorkTask> {
        let host = HostTarget {
            account_id: body.account_id.clone(),
            atem_device_id: body.recipient.host_id.clone(),
            host_trust_gen: body.recipient.host_trust_gen,
        };
        let aim = Aim::Project {
            project_id: body.item.as_ref()?.project_id.clone(),
            repo: self.target.repo.clone(),
            session: self.target.session.clone(),
        };
        Some(WorkTask {
            task_id: body.id.clone(),
            workflow_id: self.workflow_id.clone(),
            target: Target::new(host, aim).ok()?,
            expires_at: body.expires_at,
            prompt: self.text.clone(),
            context: self.context.clone(),
            attachments: Vec::new(),
            mark: None,
        })
    }
}

/// The plaintext of an envelope (designs/messages-and-tasks.md §4.1):
/// `{"kind":"request","target","workflow_id","from_session"?,"text",
/// "context","reply_to"?}` or `{"kind":"cancel","id"}`, as `jcs`, at most
/// [`MAX_PLAINTEXT_BYTES`].
// A plaintext lives only while it is sealed or just opened, so the size gap
// costs nothing.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvelopePlain {
    /// The item itself: the body's `id` is its id.
    Request(ItemRequest),
    /// Cancel the item `id` this sender sent; the body's `id` is fresh.
    Cancel { id: String },
}

impl EnvelopePlain {
    /// What a sender may seal and a receiver reads: every id and the target
    /// in their grammar.
    fn check(&self) -> Result<()> {
        match self {
            EnvelopePlain::Request(request) if !request.check() => Err(Error::Malformed("request")),
            EnvelopePlain::Cancel { id } if !is_uuid_v4(id) => Err(Error::Malformed("id")),
            _ => Ok(()),
        }
    }

    fn to_value(&self) -> Result<Value> {
        Ok(match self {
            EnvelopePlain::Request(request) => {
                let mut o = value_of(request)?;
                o["kind"] = json!("request");
                o
            }
            EnvelopePlain::Cancel { id } => json!({"kind": "cancel", "id": id}),
        })
    }

    /// `jcs` of the plaintext, wiped when dropped; `TooLarge` beyond
    /// [`MAX_PLAINTEXT_BYTES`].
    pub fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.check()?;
        let bytes = plain_bytes(self.to_value()?)?;
        if bytes.len() > MAX_PLAINTEXT_BYTES {
            return Err(Error::TooLarge);
        }
        Ok(bytes)
    }

    /// Exactly what [`to_bytes`](Self::to_bytes) writes (II.4.2, step 6):
    /// strict I-JSON with no `null`, one of the two shapes with exactly its
    /// fields, and nothing but the canonical form.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let mut o = plain_object(bytes, MAX_PLAINTEXT_BYTES)?;
        let kind: String = take(&mut o, "kind")?;
        let plain = match kind.as_str() {
            "request" => EnvelopePlain::Request(
                serde_json::from_value(Value::Object(o))
                    .map_err(|_| Error::Malformed("request"))?,
            ),
            "cancel" => {
                exact(&o, &["id"])?;
                EnvelopePlain::Cancel {
                    id: take(&mut o, "id")?,
                }
            }
            _ => return Err(Error::Malformed("kind")),
        };
        plain.check()?;
        canonical_only(bytes, &plain.to_bytes()?)?;
        Ok(plain)
    }
}

/// The plaintext of a result (II.4.4): `{"kind":"status","message_id":…,
/// "recipients":[…]}`, `{"kind":"status","object_id":…,"refused":…}` or
/// `{"kind":"result","task_id":…,"reply":…}`, as `jcs`.
///
/// These reuse host-work-v1's own wire shapes, which write `null` for an
/// absent `Option` (`work.result: null`); the plaintext, strict like every new
/// object (R9.1), leaves such members out and reads a missing one as `None`.
/// The whole plaintext is at most [`MAX_PLAINTEXT_BYTES`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResultPlain {
    /// This host's receipt for the item `message_id`, at acceptance and at
    /// each later change of its task's state: one recipient, whose id is the
    /// item's ([`receipt_valid`]).
    Status {
        message_id: String,
        recipients: Vec<RecipientReceipt>,
    },
    /// An authenticated object this host refused at II.4.2's checks 5 or 6:
    /// one of host-work-v1 §7's codes ([`REFUSAL_CODES`]).
    Refusal { object_id: String, refused: String },
    /// The agent's reply, as `reply_query` returns it once `submitted`.
    Result { task_id: String, reply: ResultReply },
}

impl ResultPlain {
    fn check(&self) -> Result<()> {
        let ok = match self {
            ResultPlain::Status {
                message_id,
                recipients,
            } => receipt_valid(message_id, recipients),
            ResultPlain::Refusal { object_id, refused } => {
                is_uuid_v4(object_id) && REFUSAL_CODES.contains(&refused.as_str())
            }
            // The reply as `reply_query` returns it once `submitted`, and
            // still kept: a reply the host dropped has no text or context
            // left, so it would deliver an empty result.
            ResultPlain::Result { task_id, reply } => {
                is_uuid_v4(task_id)
                    && reply.valid()
                    && reply.state == ReplyState::Submitted
                    && !reply.dropped
            }
        };
        if ok {
            Ok(())
        } else {
            Err(Error::Malformed("result"))
        }
    }

    fn to_value(&self) -> Result<Value> {
        Ok(match self {
            ResultPlain::Status {
                message_id,
                recipients,
            } => json!({"kind": "status", "message_id": message_id,
                        "recipients": value_of(recipients)?}),
            ResultPlain::Refusal { object_id, refused } => {
                json!({"kind": "status", "object_id": object_id, "refused": refused})
            }
            ResultPlain::Result { task_id, reply } => {
                json!({"kind": "result", "task_id": task_id, "reply": value_of(reply)?})
            }
        })
    }

    /// `jcs` of the plaintext without `null` members, wiped when dropped;
    /// `TooLarge` beyond [`MAX_PLAINTEXT_BYTES`].
    pub fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.check()?;
        let bytes = plain_bytes(self.to_value()?)?;
        if bytes.len() > MAX_PLAINTEXT_BYTES {
            return Err(Error::TooLarge);
        }
        Ok(bytes)
    }

    /// Exactly what [`to_bytes`](Self::to_bytes) writes (II.4.2 step 6 for
    /// the receiver of a result): at most [`MAX_PLAINTEXT_BYTES`], no `null`,
    /// the two `status` shapes told apart by their fields, and nothing but
    /// the canonical form.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let mut o = plain_object(bytes, MAX_PLAINTEXT_BYTES)?;
        let kind = str_of(&o, "kind")?.to_owned();
        let plain = match kind.as_str() {
            "status" if o.contains_key("object_id") => {
                exact(&o, &["kind", "object_id", "refused"])?;
                ResultPlain::Refusal {
                    object_id: take(&mut o, "object_id")?,
                    refused: take(&mut o, "refused")?,
                }
            }
            "status" => {
                exact(&o, &["kind", "message_id", "recipients"])?;
                ResultPlain::Status {
                    message_id: take(&mut o, "message_id")?,
                    recipients: take(&mut o, "recipients")?,
                }
            }
            "result" => {
                exact(&o, &["kind", "task_id", "reply"])?;
                ResultPlain::Result {
                    task_id: take(&mut o, "task_id")?,
                    reply: take(&mut o, "reply")?,
                }
            }
            _ => return Err(Error::Malformed("kind")),
        };
        plain.check()?;
        canonical_only(bytes, &plain.to_bytes()?)?;
        Ok(plain)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::canonical::jcs;
    use crate::encoding::{Hash32, b64u};
    use crate::error::Error;
    use crate::host_mail::status::{Delivery, WorkProgress};
    use crate::host_mail::test_support::*;
    use crate::session::host_work::ReplyState;
    use crate::signed::SignedObject;

    /// A well-formed envelope body, as the wire object a parser sees.
    fn object(edit: impl FnOnce(&mut Value)) -> Result<SignedObject> {
        let r = Rig::new();
        let body = MailBody::from_fields(r.fields(), Hash32([0x33; 32]));
        let mut value = json!({
            "body": body.to_value(MailKind::Envelope),
            "sig": b64u(&[1u8; 64]),
            "enc": b64u(&[2u8; 32]),
            "ct": b64u(&[3u8; 40]),
        });
        edit(&mut value);
        SignedObject::from_value(&value)
    }

    fn body_of(edit: impl FnOnce(&mut Value)) -> Result<(MailKind, MailBody)> {
        MailBody::from_object(&object(edit)?)
    }

    #[test]
    fn the_body_round_trips_and_names_its_kind() {
        let r = Rig::new();
        let f = r.fields();
        let body = MailBody::from_fields(f.clone(), Hash32([0x33; 32]));
        assert_eq!(body.fields(), f);
        let (kind, read) = body_of(|_| {}).unwrap();
        assert_eq!(kind, MailKind::Envelope);
        assert_eq!(read, body);
        assert_eq!(read.sender.principal(), "host:host-a");

        // A result's body has the same fields under its own type, but for
        // the item.
        let result = |v: &mut Value| {
            v["body"]["type"] = json!("atem-result");
            let body = v["body"].as_object_mut().unwrap();
            body.remove("kind");
            body.remove("project_id");
        };
        let (kind, read) = body_of(result).unwrap();
        assert_eq!(kind, MailKind::Result);
        assert_eq!(read.fields(), r.result_fields());
        assert!(body_of(|v| v["body"]["type"] = json!("atem-result")).is_err());
        assert_eq!(
            MailKind::of_label(MailKind::Result.sign_label()),
            Some(MailKind::Result)
        );
        assert_eq!(MailKind::Envelope.body_type(), "atem-envelope");
        assert_eq!(MailKind::Result.body_type(), "atem-result");
    }

    #[test]
    fn a_body_is_read_strictly() {
        type Edit = Box<dyn Fn(&mut Value)>;
        let bad: Vec<(&str, Edit)> = vec![
            ("extra field", Box::new(|v| v["body"]["note"] = json!("x"))),
            (
                "no kind",
                Box::new(|v| {
                    v["body"].as_object_mut().unwrap().remove("kind");
                }),
            ),
            (
                "another kind",
                Box::new(|v| v["body"]["kind"] = json!("request")),
            ),
            (
                "no project",
                Box::new(|v| {
                    v["body"].as_object_mut().unwrap().remove("project_id");
                }),
            ),
            (
                "project not a v4",
                Box::new(|v| v["body"]["project_id"] = json!(REPLY_ID)),
            ),
            (
                "no id",
                Box::new(|v| {
                    v["body"].as_object_mut().unwrap().remove("id");
                }),
            ),
            (
                "extra sender field",
                Box::new(|v| v["body"]["sender"]["enc_kid"] = json!("0123456789abcdef")),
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
                "top-level kid",
                Box::new(|v| v["body"]["enc_kid"] = json!("0123456789abcdef")),
            ),
            (
                "upper-case kid",
                Box::new(|v| v["body"]["recipient"]["enc_kid"] = json!("0123456789ABCDEF")),
            ),
            (
                "short kid",
                Box::new(|v| v["body"]["recipient"]["enc_kid"] = json!("0123456789abcde")),
            ),
            (
                "upper-case genesis",
                Box::new(|v| v["body"]["genesis_hash"] = json!("AA".repeat(32))),
            ),
            (
                "short sealed_hash",
                Box::new(|v| v["body"]["sealed_hash"] = json!("aa")),
            ),
            (
                "id not a v4",
                Box::new(|v| v["body"]["id"] = json!(REPLY_ID)),
            ),
            (
                "generation 0",
                Box::new(|v| v["body"]["sender"]["host_trust_gen"] = json!(0)),
            ),
            (
                "generation a string",
                Box::new(|v| v["body"]["recipient"]["host_trust_gen"] = json!("3")),
            ),
            (
                "host id with a space",
                Box::new(|v| v["body"]["sender"]["host_id"] = json!("host a")),
            ),
            (
                "empty account",
                Box::new(|v| v["body"]["account_id"] = json!("")),
            ),
            (
                "account too long",
                Box::new(|v| v["body"]["account_id"] = json!("a".repeat(129))),
            ),
            (
                "time as text",
                Box::new(|v| v["body"]["created_at"] = json!("1")),
            ),
            (
                "time beyond 2^53",
                Box::new(|v| v["body"]["expires_at"] = json!(9_007_199_254_740_992u64)),
            ),
            (
                "head seq 0",
                Box::new(|v| v["body"]["signed_at_head"]["seq"] = json!(0)),
            ),
            (
                "head extra",
                Box::new(|v| v["body"]["signed_at_head"]["x"] = json!(1)),
            ),
            (
                "no head",
                Box::new(|v| {
                    v["body"].as_object_mut().unwrap().remove("signed_at_head");
                }),
            ),
        ];
        for (name, edit) in bad {
            let got = object(|v| edit(v)).and_then(|o| MailBody::from_object(&o));
            assert!(got.is_err(), "{name}: {got:?}");
        }
        // `null` is no value, an absent field is omitted (R9.1).
        assert_eq!(
            object(|v| v["body"]["id"] = Value::Null),
            Err(Error::NullValue)
        );
        // The times' order and length are the receiver's checks (II.4.2
        // step 5), not the parse's: a bad time is an authenticated object.
        assert!(body_of(|v| v["body"]["expires_at"] = json!(1)).is_ok());
        assert!(body_of(|v| v["body"]["created_at"] = json!(1)).is_ok());
    }

    #[test]
    fn a_mail_object_needs_a_well_formed_sealed_part() {
        for edit in [
            (|v: &mut Value| {
                v.as_object_mut().unwrap().remove("enc");
                v.as_object_mut().unwrap().remove("ct");
            }) as fn(&mut Value),
            |v| v["enc"] = json!(b64u(&[2u8; 31])),
            |v| v["enc"] = json!(b64u(&[2u8; 33])),
            |v| v["ct"] = json!(b64u(&[3u8; 15])),
        ] {
            let got = object(edit).and_then(|o| MailBody::from_object(&o));
            assert!(matches!(got, Err(Error::Malformed(_))), "{got:?}");
        }
        // 16 bytes is an empty plaintext's tag: the shortest.
        assert!(body_of(|v| v["ct"] = json!(b64u(&[3u8; 16]))).is_ok());
        // Not a mail object: another label.
        let seen =
            SignedObject::from_value(&json!({"body": {"type": "atem-seen", "v": 1}, "sig": "AA"}))
                .unwrap();
        assert!(matches!(
            MailBody::from_object(&seen),
            Err(Error::Malformed(_))
        ));
    }

    fn envelope_plains() -> Vec<EnvelopePlain> {
        vec![
            EnvelopePlain::Request(request()),
            EnvelopePlain::Request(ItemRequest {
                target: SealedTarget {
                    repo: Some("github.com/acme/api".into()),
                    session: Some("ses-abcdefghijkl".into()),
                },
                from_session: Some("ses-mnopqrstuvwx".into()),
                context: vec![snapshot(0, 10)],
                reply_to: Some(ID.into()),
                ..request()
            }),
            EnvelopePlain::Cancel { id: ID2.into() },
        ]
    }

    #[test]
    fn envelope_plaintexts_are_jcs_and_read_back_exactly() {
        for plain in envelope_plains() {
            let bytes = plain.to_bytes().unwrap();
            let value: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(jcs(&value).unwrap().as_bytes(), &bytes[..]);
            assert_eq!(EnvelopePlain::parse(&bytes).unwrap(), plain);
        }
        let [request, _, cancel] = envelope_plains().try_into().unwrap();
        assert_eq!(
            &cancel.to_bytes().unwrap()[..],
            format!(r#"{{"id":"{ID2}","kind":"cancel"}}"#).as_bytes()
        );
        assert_eq!(
            &request.to_bytes().unwrap()[..],
            format!(
                r#"{{"context":[],"kind":"request","target":{{}},"text":"Review the contract","workflow_id":"{ID2}"}}"#
            )
            .as_bytes()
        );
    }

    #[test]
    fn envelope_plaintexts_are_read_strictly() {
        let cancel = |extra: &str| format!(r#"{{"id":"{ID2}","kind":"cancel"{extra}}}"#);
        assert!(EnvelopePlain::parse(cancel("").as_bytes()).is_ok());
        let good =
            serde_json::from_slice::<Value>(&EnvelopePlain::Request(request()).to_bytes().unwrap())
                .unwrap();
        let request = |edit: &dyn Fn(&mut Value)| {
            let mut v = good.clone();
            edit(&mut v);
            jcs(&v).unwrap()
        };
        assert!(EnvelopePlain::parse(request(&|_| {}).as_bytes()).is_ok());
        let removed = |key: &'static str| {
            request(&move |v| {
                v.as_object_mut().unwrap().remove(key);
            })
        };
        let cases: Vec<(&str, String)> = vec![
            ("extra field", cancel(r#","x":1"#)),
            ("not canonical: spaces", cancel("").replace(':', ": ")),
            (
                "not canonical: order",
                format!(r#"{{"kind":"cancel","id":"{ID2}"}}"#),
            ),
            (
                "unknown kind",
                format!(r#"{{"id":"{ID2}","kind":"retract"}}"#),
            ),
            (
                "a complete, no longer a kind",
                format!(r#"{{"id":"{ID2}","kind":"complete"}}"#),
            ),
            (
                "a result's kind",
                format!(r#"{{"kind":"status","message_id":"{ID}","recipients":[]}}"#),
            ),
            ("id not a uuid", cancel("").replace(ID2, "task-1")),
            ("id not a v4", cancel("").replace(ID2, REPLY_ID)),
            ("null id", r#"{"id":null,"kind":"cancel"}"#.to_string()),
            ("request with nothing", r#"{"kind":"request"}"#.into()),
            ("request without a target", removed("target")),
            ("request without a workflow", removed("workflow_id")),
            ("request without a text", removed("text")),
            ("request without a context", removed("context")),
            ("request with an id", request(&|v| v["id"] = json!(ID2))),
            (
                "a target with a field of its own",
                request(&|v| v["target"]["host"] = json!("host-b")),
            ),
            (
                "a repo part with a space",
                request(&|v| v["target"]["repo"] = json!("a b")),
            ),
            (
                "a target session that isn't a session id",
                request(&|v| v["target"]["session"] = json!("ses-1")),
            ),
            (
                "a sending session that isn't a session id",
                request(&|v| v["from_session"] = json!("ses-1")),
            ),
            (
                "a reply to no v4",
                request(&|v| v["reply_to"] = json!(REPLY_ID)),
            ),
            ("not JSON", "cancel".into()),
            ("two values", format!("{}{}", cancel(""), cancel(""))),
            ("a float", cancel("").replace(ID2, "1.5")),
        ];
        for (name, text) in cases {
            let got = EnvelopePlain::parse(text.as_bytes());
            assert!(got.is_err(), "{name}: {got:?}");
        }
        // The same rules apply when building.
        assert!(EnvelopePlain::Cancel { id: "x".into() }.to_bytes().is_err());
    }

    /// What a request may hold is judged with its body: a task as host work
    /// takes one, answering nothing; a message by its own bounds.
    #[test]
    fn a_request_is_an_item_of_its_bodys_kind() {
        let body = |kind: Kind| {
            let mut f = Rig::new().fields();
            f.item.as_mut().unwrap().kind = kind;
            MailBody::from_fields(f, Hash32([0x33; 32]))
        };
        let with = |edit: &dyn Fn(&mut ItemRequest)| {
            let mut r = request();
            edit(&mut r);
            r
        };
        let task = with(&|r| r.target.repo = Some("api".into()));
        let made = task.task(&body(Kind::Task)).unwrap();
        assert_eq!(made.task_id, ID);
        assert_eq!(made.expires_at, EXPIRES_AT);
        assert_eq!(
            serde_json::to_value(&made.target).unwrap(),
            json!({"account_id": "acct-test-1", "atem_device_id": "host-b", "host_trust_gen": 3,
                   "project_id": PROJECT, "repo": "api"})
        );
        for (request, as_task, as_message) in [
            (request(), true, true),
            (task, true, true),
            // A task's request isn't blank; a message may be its context.
            (
                with(&|r| {
                    r.text = " ".into();
                    r.context = vec![snapshot(0, 10)];
                }),
                false,
                true,
            ),
            (with(&|r| r.text = " ".into()), false, false),
            // 17 KiB and 16 KiB.
            (with(&|r| r.text = "a".repeat(17 * 1024)), true, false),
            (with(&|r| r.text = "a".repeat(17 * 1024 + 1)), false, false),
            (with(&|r| r.text = "a".repeat(16 * 1024)), true, true),
            (with(&|r| r.text = "bell \u{7}".into()), false, false),
            // Only a message answers one.
            (with(&|r| r.reply_to = Some(ID2.into())), false, true),
            // A task's prompt is bounded as rendered.
            (
                with(&|r| r.context = vec![snapshot(0, 40 * 1024)]),
                false,
                true,
            ),
            (
                with(&|r| r.context = (0..9).map(|i| snapshot(i, 1)).collect()),
                false,
                false,
            ),
        ] {
            assert_eq!(request.valid_in(&body(Kind::Task)), as_task, "{request:?}");
            assert_eq!(
                request.valid_in(&body(Kind::Message)),
                as_message,
                "{request:?}"
            );
        }
    }

    fn receipt(id: &str, delivery: Delivery) -> RecipientReceipt {
        RecipientReceipt {
            recipient_id: id.into(),
            delivery,
        }
    }

    fn result_plains() -> Vec<ResultPlain> {
        vec![
            ResultPlain::Status {
                message_id: ID.into(),
                recipients: vec![receipt(
                    ID,
                    Delivery::Refused {
                        code: "forbidden".into(),
                    },
                )],
            },
            ResultPlain::Status {
                message_id: ID.into(),
                recipients: vec![receipt(
                    ID,
                    Delivery::Work {
                        work: WorkProgress {
                            task_id: ID.into(),
                            receipt_id: ID2.into(),
                            state: crate::session::host_work::WorkState::Queued,
                            detail: "waiting for a ready agent".into(),
                            result: None,
                        },
                    },
                )],
            },
            ResultPlain::Refusal {
                object_id: ID.into(),
                refused: "invalid_request".into(),
            },
            ResultPlain::Result {
                task_id: ID2.into(),
                reply: reply(0),
            },
            ResultPlain::Result {
                task_id: ID.into(),
                reply: reply(1),
            },
        ]
    }

    #[test]
    fn result_plaintexts_are_jcs_and_read_back_exactly() {
        for plain in result_plains() {
            let bytes = plain.to_bytes().unwrap();
            let value: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(jcs(&value).unwrap().as_bytes(), &bytes[..]);
            assert_eq!(ResultPlain::parse(&bytes).unwrap(), plain);
        }
        // The design's two status shapes share `kind: "status"`.
        let refusal = ResultPlain::Refusal {
            object_id: ID.into(),
            refused: "invalid_request".into(),
        };
        assert_eq!(
            &refusal.to_bytes().unwrap()[..],
            format!(r#"{{"kind":"status","object_id":"{ID}","refused":"invalid_request"}}"#)
                .as_bytes()
        );
    }

    #[test]
    fn result_plaintexts_are_read_strictly() {
        let refusal =
            |code: &str| format!(r#"{{"kind":"status","object_id":"{ID}","refused":"{code}"}}"#);
        // Only host-work-v1 section 7's codes.
        for code in [
            "forbidden",
            "unauthorized",
            "stale_target",
            "invalid_request",
            "request_id_reused",
            "busy",
        ] {
            assert!(
                ResultPlain::parse(refusal(code).as_bytes()).is_ok(),
                "{code}"
            );
        }
        for code in ["", "denied", "Invalid_request", "invalid_request "] {
            assert!(
                ResultPlain::parse(refusal(code).as_bytes()).is_err(),
                "{code:?}"
            );
        }
        let status = |recipients: Value| {
            jcs(&json!({"kind": "status", "message_id": ID, "recipients": recipients})).unwrap()
        };
        let refused = |id: &str, code: &str| {
            receipt(
                id,
                Delivery::Refused {
                    code: code.to_owned(),
                },
            )
        };
        let list = |receipts: &[RecipientReceipt]| serde_json::to_value(receipts).unwrap();
        let ok = list(&[refused(ID, "forbidden")]);
        assert!(ResultPlain::parse(status(ok.clone()).as_bytes()).is_ok());
        for (name, recipients) in [
            ("no recipients", json!([])),
            (
                "two recipients",
                list(&[refused(ID, "forbidden"), refused(ID, "forbidden")]),
            ),
            (
                "a recipient that isn't the item",
                list(&[refused(ID2, "forbidden")]),
            ),
            ("a code a receipt can't carry", list(&[refused(ID, "busy")])),
            (
                "a state no item has",
                json!([{"recipient_id": ID, "delivery": {"state": "stored"}}]),
            ),
        ] {
            let got = ResultPlain::parse(status(recipients).as_bytes());
            assert!(got.is_err(), "{name}: {got:?}");
        }
        // Both shapes at once, or neither.
        let both = jcs(&json!({"kind":"status","message_id":ID,"recipients":ok,"object_id":ID,"refused":"busy"})).unwrap();
        assert!(ResultPlain::parse(both.as_bytes()).is_err());
        assert!(ResultPlain::parse(br#"{"kind":"status"}"#).is_err());
        assert!(
            ResultPlain::parse(br#"{"kind":"status","object_id":"x","refused":"busy"}"#).is_err()
        );

        // A result: only a submitted, valid reply.
        let result =
            |reply: Value| jcs(&json!({"kind": "result", "task_id": ID2, "reply": reply})).unwrap();
        let good = serde_json::to_value(reply(0)).unwrap();
        assert!(ResultPlain::parse(result(good.clone()).as_bytes()).is_ok());
        let mut publishing = reply(0);
        publishing.state = ReplyState::Publishing;
        publishing.submitted_at = None;
        let mut bad_digest = good.clone();
        bad_digest["digest"] = json!("zz");
        let mut extra = good.clone();
        extra["x"] = json!(1);
        for (name, reply) in [
            (
                "a reply not yet submitted",
                serde_json::to_value(&publishing).unwrap(),
            ),
            ("a bad digest", bad_digest),
            ("an extra field", extra),
        ] {
            let got = ResultPlain::parse(result(reply).as_bytes());
            assert!(got.is_err(), "{name}: {got:?}");
        }
        assert!(
            ResultPlain::Result {
                task_id: "t".into(),
                reply: reply(0)
            }
            .to_bytes()
            .is_err()
        );
        assert!(
            ResultPlain::Result {
                task_id: ID2.into(),
                reply: publishing
            }
            .to_bytes()
            .is_err()
        );
    }

    /// No `null` anywhere in `value`.
    fn nullless(value: &Value) -> bool {
        match value {
            Value::Null => false,
            Value::Array(items) => items.iter().all(nullless),
            Value::Object(o) => o.values().all(nullless),
            _ => true,
        }
    }

    #[test]
    fn sealed_plaintexts_have_no_null() {
        // The receipts' wire type writes `"result":null`; the sealed
        // plaintext leaves the member out, and a missing member reads as
        // `None` again.
        let plain = result_plains().remove(1);
        let bytes = plain.to_bytes().unwrap();
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        assert!(nullless(&value), "{}", String::from_utf8_lossy(&bytes));
        assert!(!String::from_utf8_lossy(&bytes).contains("\"result\""));
        assert_eq!(ResultPlain::parse(&bytes).unwrap(), plain);
        for plain in result_plains() {
            let value: Value = serde_json::from_slice(&plain.to_bytes().unwrap()).unwrap();
            assert!(nullless(&value));
        }
        for plain in envelope_plains() {
            let value: Value = serde_json::from_slice(&plain.to_bytes().unwrap()).unwrap();
            assert!(nullless(&value));
        }
    }

    #[test]
    fn nulls_are_dropped_from_objects_and_refused_in_arrays() {
        let mut v = json!({"a": null, "b": [{"c": null, "d": 1}, []], "e": {"f": null}, "g": 0});
        drop_nulls(&mut v).unwrap();
        assert_eq!(v, json!({"b": [{"d": 1}, []], "e": {}, "g": 0}));
        for mut bad in [
            json!({"a": [1, null]}),
            json!([null]),
            json!({"a": {"b": [[null]]}}),
        ] {
            assert_eq!(drop_nulls(&mut bad), Err(Error::NullValue), "{bad}");
        }
    }

    #[test]
    fn a_plaintext_with_a_null_is_refused_at_parse() {
        let status = result_plains().remove(1);
        // The status written as the wire type writes it, `"result":null`
        // included: canonical JSON otherwise, but not strict.
        let mut value: Value = serde_json::from_slice(&status.to_bytes().unwrap()).unwrap();
        value["recipients"][0]["delivery"]["work"]["result"] = Value::Null;
        let with_null = jcs(&value).unwrap();
        assert!(with_null.contains(r#""result":null"#));
        assert_eq!(
            ResultPlain::parse(with_null.as_bytes()),
            Err(Error::NullValue)
        );
        // Anywhere: a member, an array item, a required field.
        let cancel = |extra: &str| format!(r#"{{"id":"{ID2}","kind":"cancel"{extra}}}"#);
        for text in [
            cancel(r#","x":null"#),
            r#"{"id":null,"kind":"cancel"}"#.to_string(),
            format!(r#"{{"kind":"status","message_id":"{ID}","recipients":[null]}}"#),
            format!(r#"{{"kind":"status","object_id":"{ID}","refused":null}}"#),
        ] {
            assert_eq!(
                EnvelopePlain::parse(text.as_bytes())
                    .err()
                    .or(ResultPlain::parse(text.as_bytes()).err()),
                Some(Error::NullValue),
                "{text}"
            );
        }
        assert_eq!(
            EnvelopePlain::parse(cancel(r#","x":null"#).as_bytes()),
            Err(Error::NullValue)
        );
        assert_eq!(
            ResultPlain::parse(
                format!(r#"{{"kind":"status","message_id":"{ID}","recipients":[null]}}"#)
                    .as_bytes()
            ),
            Err(Error::NullValue)
        );
        // An optional member of a request is omitted, never `null`.
        let mut value = serde_json::to_value(request()).unwrap();
        value["kind"] = json!("request");
        value["reply_to"] = Value::Null;
        assert_eq!(
            EnvelopePlain::parse(jcs(&value).unwrap().as_bytes()),
            Err(Error::NullValue)
        );
    }

    #[test]
    fn a_plaintext_is_bounded_as_a_whole() {
        let at = EnvelopePlain::Request(request_of_size(MAX_PLAINTEXT_BYTES));
        let bytes = at.to_bytes().unwrap();
        assert_eq!(bytes.len(), MAX_PLAINTEXT_BYTES);
        assert_eq!(EnvelopePlain::parse(&bytes).unwrap(), at);
        let over = EnvelopePlain::Request(request_of_size(MAX_PLAINTEXT_BYTES + 1));
        assert_eq!(over.to_bytes(), Err(Error::TooLarge));
        // Not one byte more, even of white space the parse would skip.
        let mut padded = bytes.to_vec();
        padded.push(b' ');
        assert_eq!(EnvelopePlain::parse(&padded), Err(Error::TooLarge));
    }

    #[test]
    fn a_dropped_reply_is_no_result() {
        // A reply the host no longer keeps (text and context gone, the
        // digest kept) is a valid reply but carries nothing to deliver.
        let mut dropped = reply(0);
        dropped.text.clear();
        dropped.dropped = true;
        assert!(dropped.valid());
        let plain = ResultPlain::Result {
            task_id: ID2.into(),
            reply: dropped.clone(),
        };
        assert_eq!(plain.to_bytes(), Err(Error::Malformed("result")));
        let raw = jcs(&json!({"kind": "result", "task_id": ID2,
                              "reply": serde_json::to_value(&dropped).unwrap()}))
        .unwrap();
        assert_eq!(
            ResultPlain::parse(raw.as_bytes()),
            Err(Error::Malformed("result"))
        );
        // The same reply, kept.
        let mut kept = dropped;
        kept.dropped = false;
        let plain = ResultPlain::Result {
            task_id: ID2.into(),
            reply: kept,
        };
        assert_eq!(
            ResultPlain::parse(&plain.to_bytes().unwrap()).unwrap(),
            plain
        );
    }
}
