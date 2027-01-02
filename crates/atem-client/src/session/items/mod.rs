//! Items of v0.20.0 (designs/messages-and-tasks.md): one kind of item, a
//! message or a task, with one set of statuses. This module is the one
//! definition of what an item's status is on the wire: the kinds and the
//! eight statuses (§1, §5), the reasons beside them (§6, [`Reason`]), the
//! status shape a channel request is answered with ([`Item`], §4.2) and the
//! receipt between hosts ([`Receipt`], §7), an address ([`Address`], §3),
//! a channel request's target ([`Target`], §4.2), and the requests
//! `work_resume`, `work_done`, `message_publish` with its [`Message`],
//! `work_cancel`, `work_query`, `message_query`, `work_interrupt` and
//! `activity_list` with their answers and `activity_changed` ([`Request`],
//! [`Response`], §4.2, §9, §12), and schedules with their four requests
//! ([`Schedule`], §16).
//!
//! Every reader is strict: exactly its members, no `null`, each value
//! within its rule. A builder makes nothing a reader refuses.
//!
//! A host answers `work_enqueue` with an [`Item`] too
//! ([`crate::session::host_work::ResultBody::Item`]).

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::canonical::{MAX_SAFE_INTEGER, Numbers, jcs, parse_strict};
use crate::session::framing;
use crate::session::host_work::{ContextSnapshot, ReplyState, ResultReply, result_id};
use crate::session::wire::{MAX_PROMPT_BYTES, is_session_id, is_uuid_v4};

mod address;
mod message;
mod reason;
mod requests;
mod schedule;
mod target;

pub use address::{
    Address, GroupAddress, MAX_ADDRESS_BYTES, MAX_GROUP_ADDRESS_BYTES, MAX_REPO_PART_BYTES,
    group_address_ok, repo_part_ok,
};
pub use message::Message;
pub use reason::{MAX_REASON_BYTES, Reason};
pub use requests::{
    ACTIVITY_FEATURE, Activity, ActivityChanged, Entry, EntryFrom, EntryTo, MAX_ACTIVITY_ENTRIES,
    MESSAGES_FEATURE, Request, Response, ResultBody,
};
pub use schedule::{
    EVERY_MS, LENGTH_MS, LiveSession, MAX_CWD_LABEL_BYTES, MAX_EXCERPT_BYTES, MAX_SCHEDULE_RUNS,
    MAX_SCHEDULES, MAX_START_AHEAD_MS, PauseReason, RUN_MS, Run, RunReason, SCHEDULES_FEATURE,
    START_LATE_MS, Schedule, ScheduleAct, ScheduleAgent, ScheduleAnswer, ScheduleChanged,
    ScheduleFields, ScheduleState, Timing, Unmade, cut, excerpt, list_ok, schedule_text_ok,
};
pub use target::{Aim, Target};

/// What an item is (§1): a task asks for a result, a message doesn't.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Message,
    Task,
}

impl Kind {
    pub const ALL: [Kind; 2] = [Kind::Message, Kind::Task];

    /// The wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Kind::Message => "message",
            Kind::Task => "task",
        }
    }

    pub fn parse(name: &str) -> Option<Kind> {
        Self::ALL.into_iter().find(|k| k.as_str() == name)
    }
}

/// An item's status on one target host (§5), in the table's order. On the
/// wire a status is its name in lowercase.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Status {
    /// The sender recorded the item.
    Sent,
    /// Station holds the envelope in the target host's mailbox.
    Relayed,
    /// The target host opened it and checked the sender and the group.
    Delivered,
    /// An agent took it as its next prompt. A message ends here.
    Consumed,
    /// Task only: the agent's turn is running.
    Working,
    /// Task only: the turn waits for a person, or it is over and the task
    /// didn't finish ([`Reason::turn_over`] says which).
    Paused,
    /// Task only: the turn ended.
    Completed,
    /// Either kind: ended without finishing, with a reason.
    Cancelled,
}

impl Status {
    pub const ALL: [Status; 8] = [
        Status::Sent,
        Status::Relayed,
        Status::Delivered,
        Status::Consumed,
        Status::Working,
        Status::Paused,
        Status::Completed,
        Status::Cancelled,
    ];

    /// The wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Status::Sent => "sent",
            Status::Relayed => "relayed",
            Status::Delivered => "delivered",
            Status::Consumed => "consumed",
            Status::Working => "working",
            Status::Paused => "paused",
            Status::Completed => "completed",
            Status::Cancelled => "cancelled",
        }
    }

    pub fn parse(name: &str) -> Option<Status> {
        Self::ALL.into_iter().find(|s| s.as_str() == name)
    }

    /// Whether an item of `kind` with this status is finished (§5):
    /// Completed or Cancelled, or, for a message, Consumed.
    pub const fn finished(self, kind: Kind) -> bool {
        match self {
            Status::Completed | Status::Cancelled => true,
            Status::Consumed => matches!(kind, Kind::Message),
            _ => false,
        }
    }

    /// Whether a receipt may carry it (§7): every status the target host
    /// reports. Sent and Relayed are never in a receipt: only a sender
    /// records them, Sent for itself and Relayed from Station's answer to
    /// its put.
    pub const fn in_receipt(self) -> bool {
        !matches!(self, Status::Sent | Status::Relayed)
    }

    /// Whether an item of `kind` can have it: Working, Paused and Completed
    /// are a task's only.
    pub const fn of(self, kind: Kind) -> bool {
        match self {
            Status::Working | Status::Paused | Status::Completed => matches!(kind, Kind::Task),
            _ => true,
        }
    }
}

// ------------------------------------------------------ the status shape

type Fields = Map<String, Value>;

/// A JSON object with every member of `required`, any of `optional`,
/// nothing else and no `null`.
fn object<'a>(
    value: &'a Value,
    required: &[&str],
    optional: &[&str],
) -> Result<&'a Fields, &'static str> {
    let o = value.as_object().ok_or("not an object")?;
    let exact = required.iter().all(|k| o.contains_key(*k))
        && o.keys()
            .all(|k| required.contains(&k.as_str()) || optional.contains(&k.as_str()))
        && !o.values().any(Value::is_null);
    exact.then_some(o).ok_or("members")
}

fn text<'a>(o: &'a Fields, key: &'static str) -> Result<&'a str, &'static str> {
    o.get(key).and_then(Value::as_str).ok_or(key)
}

/// An integer within 2^53−1.
fn number(o: &Fields, key: &'static str) -> Result<u64, &'static str> {
    o.get(key)
        .and_then(Value::as_u64)
        .filter(|n| *n <= MAX_SAFE_INTEGER)
        .ok_or(key)
}

/// The `status`, `reason` and `n` an item, a receipt or an activity entry
/// carries, as written ([`read_status`]).
fn read_state(o: &Fields) -> Result<(Status, Option<Reason>, u64), &'static str> {
    let (status, reason) = read_status(o)?;
    Ok((status, reason, number(o, "n")?))
}

/// A `status` and the `reason` beside it, as written: an absent `reason` is
/// none, an empty one or one outside the hint detail's rules is refused, any
/// other text reads ([`Reason::parse`]).
fn read_status(o: &Fields) -> Result<(Status, Option<Reason>), &'static str> {
    let status = Status::parse(text(o, "status")?).ok_or("status")?;
    let reason = match o.get("reason") {
        None => None,
        Some(reason) => Some(
            reason
                .as_str()
                .and_then(|text| Reason::parse(status, text))
                .ok_or("reason")?,
        ),
    };
    Ok((status, reason))
}

/// What holds of a status, its reason and its counter wherever they stand.
/// `kind` is the item's when the place names it. One rule for `n`: Sent and
/// Relayed only with `n` 0, and `n` 0 only with Sent, Relayed or Cancelled.
/// Those are a sending host's own statuses, held before the target's first
/// receipt: Sent and Relayed always, and a Cancelled it recorded itself (a
/// cancel or an expiry before any receipt). An item's status in an answer
/// and an activity entry carry them; a receipt (`receipt`) never does: its
/// status is one a receipt carries ([`Status::in_receipt`]) and its `n`
/// counts from 1. A reason reads beside its status ([`Reason::beside`]);
/// Paused and Cancelled always carry one.
pub(crate) fn check_state(
    kind: Option<Kind>,
    status: Status,
    reason: Option<&Reason>,
    n: u64,
    receipt: bool,
) -> Result<(), &'static str> {
    if kind.is_some_and(|kind| !status.of(kind)) || receipt && !status.in_receipt() {
        return Err("status");
    }
    let reason_ok = match reason {
        Some(reason) => reason.beside(status),
        None => !matches!(status, Status::Paused | Status::Cancelled),
    };
    if !reason_ok {
        return Err("reason");
    }
    let n_ok = match status {
        Status::Sent | Status::Relayed => n == 0,
        Status::Cancelled if !receipt => true,
        _ => n >= 1,
    };
    if !n_ok || n > MAX_SAFE_INTEGER {
        return Err("n");
    }
    Ok(())
}

/// Which of two statuses of one item on one host a reader keeps (§7): the
/// offered one replaces the one it holds only with a higher `n`.
pub fn replaces(n: u64, held_n: u64) -> bool {
    n > held_n
}

/// A message's text bound (§1).
pub const MAX_MESSAGE_TEXT_BYTES: usize = 16 * 1024;
/// The agents one message reaches on a host (§13).
pub const MAX_AGENTS: usize = 32;

/// What a message holds: its text, its context snapshots and the session
/// that sent it (none from the owner's terminal). A message to `astation` is
/// answered with it when a member device holding `manage` reads it (§4.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Content {
    pub text: String,
    pub context: Vec<ContextSnapshot>,
    pub from_session: Option<String>,
}

impl Content {
    /// A message's text (at most 16 KiB), 0 to 8 valid context snapshots, a
    /// session id; text that isn't blank, or at least one snapshot (§1); no
    /// control character but a line feed or a tab in a text; and a prompt
    /// within 32,768 bytes, as a task's is checked (§13,
    /// [`framing::checked_len`]).
    pub fn valid(&self) -> bool {
        let clean = |text: &str| {
            !text
                .chars()
                .any(|c| c.is_control() && c != '\n' && c != '\t')
        };
        self.text.len() <= MAX_MESSAGE_TEXT_BYTES
            && (!self.text.trim().is_empty() || !self.context.is_empty())
            && clean(&self.text)
            && self.context.len() <= 8
            && self.context.iter().all(|c| c.valid() && clean(&c.text))
            && self.from_session.as_deref().is_none_or(is_session_id)
            && framing::checked_len(&self.text, None, &self.context) <= MAX_PROMPT_BYTES
    }
}

/// An item's status on one host, as a channel request is answered (§4.2):
/// the `item` of `{"kind":"item","item":{"id","kind","status","reason"?,
/// "n","at"}}`, the fields of a receipt with the item's kind. A host that
/// holds the item answers the status of its newest receipt, `n` from 1; a
/// sending host that answers for an item it sent, before the target's first
/// receipt, answers the status it has with `n` 0: Sent, Relayed, or a
/// Cancelled it recorded itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    id: String,
    kind: Kind,
    status: Status,
    reason: Option<Reason>,
    n: u64,
    at: u64,
    content: Option<Content>,
}

impl Item {
    /// The item `id` (a UUID v4) of `kind`, `status` with `reason` at the
    /// host's counter `n` and clock `at` (ms). A reason outside the table
    /// ([`Reason::Unknown`]) is shown as it came: the target's, on a receipt.
    pub fn new(
        id: &str,
        kind: Kind,
        status: Status,
        reason: Option<Reason>,
        n: u64,
        at: u64,
    ) -> Result<Item, &'static str> {
        let item = Item {
            id: id.to_owned(),
            kind,
            status,
            reason,
            n,
            at,
            content: None,
        };
        item.check()?;
        Ok(item)
    }

    /// The same with a message's content: what `message_query` answers a
    /// member device that reads a message to `astation`.
    pub fn with_content(mut self, content: Content) -> Result<Item, &'static str> {
        self.content = Some(content);
        self.check()?;
        Ok(self)
    }

    fn check(&self) -> Result<(), &'static str> {
        if !is_uuid_v4(&self.id) {
            return Err("id");
        }
        check_state(
            Some(self.kind),
            self.status,
            self.reason.as_ref(),
            self.n,
            false,
        )?;
        if self.at > MAX_SAFE_INTEGER {
            return Err("at");
        }
        match &self.content {
            Some(content) if self.kind != Kind::Message || !content.valid() => Err("content"),
            _ => Ok(()),
        }
    }

    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn kind(&self) -> Kind {
        self.kind
    }
    pub fn status(&self) -> Status {
        self.status
    }
    pub fn reason(&self) -> Option<&Reason> {
        self.reason.as_ref()
    }
    /// The host's counter for the item: a reader keeps the status with the
    /// higher one ([`replaces`]).
    pub fn n(&self) -> u64 {
        self.n
    }
    /// The reporting host's clock, ms: for display only.
    pub fn at(&self) -> u64 {
        self.at
    }
    pub fn content(&self) -> Option<&Content> {
        self.content.as_ref()
    }

    /// The `item` object.
    pub fn to_json(&self) -> Value {
        let mut o = json!({
            "id": self.id,
            "kind": self.kind.as_str(),
            "status": self.status.as_str(),
            "n": self.n,
            "at": self.at,
        });
        if let Some(reason) = &self.reason {
            o["reason"] = json!(reason.as_text());
        }
        if let Some(content) = &self.content {
            o["text"] = json!(content.text);
            o["context"] = json!(content.context);
            if let Some(session) = &content.from_session {
                o["from_session"] = json!(session);
            }
        }
        o
    }

    /// Reads an `item` object. `text` and `context` come together or not at
    /// all, `from_session` only beside them.
    pub fn read(value: &Value) -> Result<Item, &'static str> {
        let o = object(
            value,
            &["id", "kind", "status", "n", "at"],
            &["reason", "text", "context", "from_session"],
        )?;
        let (status, reason, n) = read_state(o)?;
        let content = match (o.get("text"), o.get("context")) {
            (None, None) if !o.contains_key("from_session") => None,
            (Some(_), Some(context)) => Some(Content {
                text: text(o, "text")?.to_owned(),
                context: snapshots(context)?,
                from_session: match o.get("from_session") {
                    None => None,
                    Some(_) => Some(text(o, "from_session")?.to_owned()),
                },
            }),
            _ => return Err("content"),
        };
        let item = Item {
            id: text(o, "id")?.to_owned(),
            kind: Kind::parse(text(o, "kind")?).ok_or("kind")?,
            status,
            reason,
            n,
            at: number(o, "at")?,
            content,
        };
        item.check()?;
        Ok(item)
    }
}

impl serde::Serialize for Item {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_json().serialize(serializer)
    }
}

impl<'de> serde::Deserialize<'de> for Item {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Item, D::Error> {
        let value = Value::deserialize(deserializer)?;
        Item::read(&value).map_err(serde::de::Error::custom)
    }
}

/// Context snapshots exactly as they are written.
fn snapshots(value: &Value) -> Result<Vec<ContextSnapshot>, &'static str> {
    let list: Vec<ContextSnapshot> =
        serde_json::from_value(value.clone()).map_err(|_| "context")?;
    if serde_json::to_value(&list).ok().as_ref() != Some(value) {
        return Err("context");
    }
    Ok(list)
}

// ---------------------------------------------------------- the receipt

/// A receipt's bound: a host-to-host plaintext's (host-work-v1 §11.5).
pub const MAX_RECEIPT_BYTES: usize = crate::host_mail::MAX_PLAINTEXT_BYTES;

/// A receipt (§7): what a target host tells an item's sender of its status
/// there. Between hosts it is the sealed part of an `atem-result` object,
/// the `jcs` of `{"kind":"receipt","id","status","reason"?,"at","n",
/// "answer"?}`. `answer`, a task's answer as the reply object of
/// host-work-v1 §4 "Reply" (its `result_id` the task's, in state `submitted`
/// and not dropped), comes only with `completed`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    id: String,
    status: Status,
    reason: Option<Reason>,
    at: u64,
    n: u64,
    answer: Option<ResultReply>,
}

impl Receipt {
    /// A receipt. Its reason is one of the table's, never
    /// [`Reason::Unknown`].
    pub fn new(
        id: &str,
        status: Status,
        reason: Option<Reason>,
        at: u64,
        n: u64,
        answer: Option<ResultReply>,
    ) -> Result<Receipt, &'static str> {
        if matches!(reason, Some(Reason::Unknown { .. })) {
            return Err("reason");
        }
        let receipt = Receipt {
            id: id.to_owned(),
            status,
            reason,
            at,
            n,
            answer,
        };
        receipt.check()?;
        if receipt.to_bytes().len() > MAX_RECEIPT_BYTES {
            return Err("too large");
        }
        Ok(receipt)
    }

    fn check(&self) -> Result<(), &'static str> {
        if !is_uuid_v4(&self.id) {
            return Err("id");
        }
        check_state(None, self.status, self.reason.as_ref(), self.n, true)?;
        if self.at > MAX_SAFE_INTEGER {
            return Err("at");
        }
        match &self.answer {
            Some(answer)
                if self.status != Status::Completed
                    || !answer.valid()
                    || answer.state != ReplyState::Submitted
                    || answer.dropped
                    || answer.result_id != result_id(&self.id) =>
            {
                Err("answer")
            }
            _ => Ok(()),
        }
    }

    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn status(&self) -> Status {
        self.status
    }
    pub fn reason(&self) -> Option<&Reason> {
        self.reason.as_ref()
    }
    /// The reporting host's clock, ms: for display only.
    pub fn at(&self) -> u64 {
        self.at
    }
    /// The target host's counter for the item: 1 for its first receipt. A
    /// reader keeps the receipt with the highest ([`replaces`]).
    pub fn n(&self) -> u64 {
        self.n
    }
    pub fn answer(&self) -> Option<&ResultReply> {
        self.answer.as_ref()
    }

    fn to_json(&self) -> Value {
        let mut o = json!({
            "kind": "receipt",
            "id": self.id,
            "status": self.status.as_str(),
            "at": self.at,
            "n": self.n,
        });
        if let Some(reason) = &self.reason {
            o["reason"] = json!(reason.as_text());
        }
        if let Some(answer) = &self.answer {
            o["answer"] = json!(answer);
        }
        o
    }

    /// The plaintext a host seals: the receipt's `jcs`.
    pub fn to_bytes(&self) -> Vec<u8> {
        jcs(&self.to_json())
            .expect("a receipt is canonical JSON")
            .into_bytes()
    }

    /// Reads an opened plaintext: strict JSON within the bound, exactly a
    /// receipt's members, and canonical (the bytes [`Receipt::to_bytes`]
    /// gives back).
    pub fn parse(plain: &[u8]) -> Result<Receipt, &'static str> {
        let value = parse_strict(plain, MAX_RECEIPT_BYTES, Numbers::IntegersOnly)
            .map_err(|_| "not strict JSON")?;
        let o = object(
            &value,
            &["kind", "id", "status", "at", "n"],
            &["reason", "answer"],
        )?;
        if o["kind"] != "receipt" {
            return Err("kind");
        }
        let (status, reason, n) = read_state(o)?;
        let answer = match o.get("answer") {
            None => None,
            Some(answer) => Some(
                serde_json::from_value::<ResultReply>(answer.clone())
                    .ok()
                    .filter(|reply| serde_json::to_value(reply).ok().as_ref() == Some(answer))
                    .ok_or("answer")?,
            ),
        };
        let receipt = Receipt {
            id: text(o, "id")?.to_owned(),
            status,
            reason,
            at: number(o, "at")?,
            n,
            answer,
        };
        receipt.check()?;
        if receipt.to_bytes() != plain {
            return Err("not canonical");
        }
        Ok(receipt)
    }
}
