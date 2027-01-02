//! Items of v0.20.0 (designs/messages-and-tasks.md) over
//! `atem_client::session::items`: a message or a task, its eight statuses
//! and their reasons, as an app reads them. Every reader is the shared
//! core's, so an app, a host and the Station read one item the same way.
//!
//! - [`item_status_read`] and [`item_status_info`]: a status by its wire
//!   name, and what holds of it (in a receipt, a message's or a task's);
//!   [`item_finished`]: whether an item of a kind with a status is finished;
//! - [`item_reason_read`]: the reason beside a status, one of the table's
//!   (§6) with its parts, or an unknown one that keeps its text;
//! - [`item_read`]: an item's status on one host (§4.2), with what a message
//!   to `astation` also carries when a manager reads it (§4.3);
//!   [`item_replaces`]: which of two statuses of one item on one host to
//!   keep;
//! - [`item_address_parse`] and [`item_address_format`]: an address (§3);
//! - [`item_target_session`] and [`item_target_group`]: a channel
//!   request's `target` (§4.2);
//! - `ClientConnection::send_work_resume`, `send_work_done`,
//!   `send_work_cancel`, `send_work_query`, `send_message_query`,
//!   `send_work_interrupt` and `send_activity_list`, and
//!   `ClientConnection::send_json` for a `message_publish`, send the eight
//!   requests (§4.2, §9, §12); their answers arrive as `session` `Family` events with `op` `host_work_result`, read
//!   by [`item_result_read`], and after an answered `activity_list` each
//!   `activity_changed` arrives the same way, read by
//!   [`activity_changed_read`]. The four requests of schedules (§16,
//!   [`crate::schedules`]) are answered the same way.
//!   [`item_request_check`], [`item_request_available`] and
//!   [`item_result_answers`] are the checks the connection applies to all
//!   twelve, for a message an app holds;
//!   [`activity_entry_read`] reads one entry an app kept.
//!
//! A refused value is `Invalid{malformed}` with the core's reason as its
//! `detail` (the member or rule that refuses it, in the vectors' words);
//! JSON that isn't strict is `Invalid{not_strict_json}`. The
//! `astation_message` hint is [`crate::push`]'s.

use atem_client::session::host_work::HostTarget;
use atem_client::session::items::{
    self, Activity, ActivityChanged, Address, Aim, Entry, EntryTo, GroupAddress, Item, Kind,
    Reason, Request, Response, ResultBody, Status, Target,
};

use crate::encoding::{canonical, canonical_lossy, strict};
use crate::error::{AtemError, Result};
use crate::schedules::{ScheduleDetail, ScheduleInfo, detail_info, schedule_info};

io_unit_enum! {
    /// What an item is (§1): a task asks for a result, a message doesn't.
    pub enum ItemKind {
        Message,
        Task,
    }
}

io_unit_enum! {
    /// An item's status on one target host (§5), in the table's order. Its
    /// wire name is its name in lowercase.
    pub enum ItemStatus {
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
        /// Task only: the turn waits for a person, or it is over and the
        /// task didn't finish (`ItemReason.turn_over` says which).
        Paused,
        /// Task only: the turn ended.
        Completed,
        /// Either kind: ended without finishing, with a reason.
        Cancelled,
    }
}

record! {
    /// What holds of a status.
    pub struct ItemStatusInfo {
        /// The wire name.
        pub name: String,
        /// A receipt may carry it (§7). Sent and Relayed are never in one:
        /// only the sender's own host records them.
        pub in_receipt: bool,
        /// A message can have it.
        pub message: bool,
        /// A task can have it.
        pub task: bool,
    }
}

unit_enum! {
    /// Which of §6's reasons a text is beside its status. `Unknown`: a text
    /// the table doesn't hold there, kept as read (show it as it is).
    pub enum ItemReasonKind {
        /// Relayed, `<host> is offline` (`host`).
        HostOffline,
        NoAgentRunning,
        AgentNotReady,
        AgentWorking,
        HostNotReady,
        WaitingForAttachments,
        SenderOnHold,
        /// Delivered, `taken by <k> of <n> agents` (`k`, `n`).
        TakenBy,
        WaitingForApproval,
        WaitingForAnAnswer,
        Interrupted,
        Failed,
        NeedsADecision,
        AnswerNotRead,
        BySender,
        ByOwner,
        Expired,
        NoDecision,
        /// Cancelled, `several agents match: <session ids>` (`sessions`).
        SeveralAgentsMatch,
        SenderLeftTheGroup,
        MessagingOff,
        SenderRemoved,
        NotAccepted,
        Unknown,
    }
}

record! {
    /// The reason beside a status (§6): a contract text and what it reads
    /// as.
    pub struct ItemReason {
        /// The text, exactly as read (at most 256 bytes).
        pub text: String,
        pub kind: ItemReasonKind,
        /// `HostOffline`: the target host's id.
        pub host: Option<String>,
        /// `TakenBy`: the agents that took the message so far.
        pub k: Option<u32>,
        /// `TakenBy`: the agents it is for on that host.
        pub n: Option<u32>,
        /// `SeveralAgentsMatch`: the matching sessions' ids, ascending, as
        /// many as fit; empty for every other reason.
        pub sessions: Vec<String>,
        /// A Paused task's reason: false while its turn is alive and waits
        /// for a person (an approval, an answer), true once the turn is over
        /// and a person decides (`send_work_resume`, `send_work_done` or a
        /// cancel). None for any other reason, an unknown one included.
        pub turn_over: Option<bool>,
    }
}

record! {
    /// What a message to `astation` also carries when a member device
    /// holding `manage` reads it (§4.3).
    pub struct ItemContent {
        /// The message's text (at most 16 KiB). Blank only when `context`
        /// holds a snapshot.
        pub text: String,
        /// Its context snapshots, at most 8, each as canonical JSON
        /// (`{kind, id, version, digest, text}`, host-work-v1 §4).
        pub context: Vec<String>,
        /// The session that sent it; none from the owner's terminal.
        pub from_session: Option<String>,
    }
}

record! {
    /// An item's status on one host, as a channel request is answered
    /// (§4.2).
    pub struct ItemInfo {
        pub id: String,
        pub kind: ItemKind,
        /// Any of the eight. `Sent` and `Relayed` are a sending host's own:
        /// it answers them for an item it sent, before the target's first
        /// receipt.
        pub status: ItemStatus,
        pub reason: Option<ItemReason>,
        /// The status's counter on the target host: of two statuses of one
        /// item on one host, keep the one with the higher `n`
        /// ([`item_replaces`]). 0 while no receipt came from the target
        /// host: always with `Sent` and `Relayed`, and with a `Cancelled`
        /// the sending host recorded itself. Every other status has `n`
        /// from 1.
        pub n: u64,
        /// When the host recorded the status (ms).
        pub at: u64,
        pub content: Option<ItemContent>,
    }
}

record! {
    /// Who sent an item (§12).
    pub struct ActivityFrom {
        /// The sender as a principal: `host:<host_id>`, `member:<device_id>`,
        /// `service:<id>` or `browser:<grant_id>`.
        pub sender: String,
        /// The sending session, when a session sent it.
        pub session: Option<String>,
    }
}

data_enum! {
    /// Where an item went (§12).
    pub enum ActivityTo {
        /// The target host and the agents the item reached there (none yet:
        /// empty).
        Host { host_id: String, sessions: Vec<String> },
        /// The people in Astation.
        Astation,
    }
}

record! {
    /// One entry of a host's activity list (§12): an item on one target
    /// host with the newest status the listing host has. No text, context
    /// or answer.
    pub struct ActivityEntry {
        /// The entry's position in the list, from 1; it rises with every
        /// change, so the cursor is the highest `seq` read.
        pub seq: u64,
        pub id: String,
        pub kind: ItemKind,
        pub group_id: Option<String>,
        /// The schedule this task is a run of (§16); none for any other
        /// item.
        pub schedule_id: Option<String>,
        pub from: ActivityFrom,
        pub to: ActivityTo,
        /// Any of the eight: the sender's own `Sent` and `Relayed` too.
        pub status: ItemStatus,
        pub reason: Option<ItemReason>,
        /// 0 while no receipt came from the target host: always with `Sent`
        /// and `Relayed`, and with a `Cancelled` the listing host recorded
        /// itself. Every other status has `n` from 1.
        pub n: u64,
        pub created_at: u64,
        pub changed_at: u64,
    }
}

record! {
    /// A page of the activity list: at most 64 entries in ascending `seq`.
    pub struct ActivityPage {
        pub entries: Vec<ActivityEntry>,
        /// The cursor for the next `send_activity_list` (`after`).
        pub next: u64,
        /// More entries wait after `next`: ask again.
        pub more: bool,
    }
}

data_enum! {
    /// What a `host_work_result` answers one of the twelve requests with.
    // A schedule has many fields (a record for the foreign languages, never
    // boxed).
    #[allow(clippy::large_enum_variant)]
    pub enum ItemResult {
        /// A request that names an item: its status. A `message_query`'s may
        /// carry the message's content.
        Item { item: ItemInfo },
        /// `activity_list`: a page.
        Activity { page: ActivityPage },
        /// `schedule_list`: every schedule of the host, at most 20, in the
        /// order they were made.
        Schedules { schedules: Vec<ScheduleInfo> },
        /// `schedule_get`, `schedule_put`, `schedule_act`: the schedule it
        /// named, with `detail` for a `schedule_get` alone.
        Schedule { schedule: ScheduleInfo, detail: Option<ScheduleDetail> },
    }
}

record! {
    /// A `host_work_result` answering `work_resume`, `work_done`,
    /// `message_publish`, `work_cancel`, `work_query`, `message_query`,
    /// `work_interrupt`, `activity_list`, `schedule_list`, `schedule_get`,
    /// `schedule_put` or `schedule_act`.
    pub struct ItemResultMessage {
        pub id: String,
        /// The request's `id`.
        pub re: String,
        pub result: ItemResult,
    }
}

record! {
    /// An `activity_changed`: one entry that changed or was added.
    pub struct ActivityChangedMessage {
        pub id: String,
        pub entry: ActivityEntry,
    }
}

data_enum! {
    /// Where an item goes, as its sender wrote it (§3).
    pub enum ItemAddress {
        /// The word `astation`: the people in Astation.
        Astation,
        /// `group[/host[/repo[/session]]]`: the group's address, a host
        /// id of the group or a start of one, a repo's short name or full
        /// key, a session id.
        Group {
            group: String,
            host: Option<String>,
            repo: Option<String>,
            session: Option<String>,
        },
    }
}

fn status_of(status: ItemStatus) -> Status {
    match status {
        ItemStatus::Sent => Status::Sent,
        ItemStatus::Relayed => Status::Relayed,
        ItemStatus::Delivered => Status::Delivered,
        ItemStatus::Consumed => Status::Consumed,
        ItemStatus::Working => Status::Working,
        ItemStatus::Paused => Status::Paused,
        ItemStatus::Completed => Status::Completed,
        ItemStatus::Cancelled => Status::Cancelled,
    }
}

pub(crate) fn status_info(status: Status) -> ItemStatus {
    match status {
        Status::Sent => ItemStatus::Sent,
        Status::Relayed => ItemStatus::Relayed,
        Status::Delivered => ItemStatus::Delivered,
        Status::Consumed => ItemStatus::Consumed,
        Status::Working => ItemStatus::Working,
        Status::Paused => ItemStatus::Paused,
        Status::Completed => ItemStatus::Completed,
        Status::Cancelled => ItemStatus::Cancelled,
    }
}

pub(crate) fn kind_of(kind: ItemKind) -> Kind {
    match kind {
        ItemKind::Message => Kind::Message,
        ItemKind::Task => Kind::Task,
    }
}

fn kind_info(kind: Kind) -> ItemKind {
    match kind {
        Kind::Message => ItemKind::Message,
        Kind::Task => ItemKind::Task,
    }
}

pub(crate) fn reason_info(reason: &Reason) -> ItemReason {
    let kind = match reason {
        Reason::HostOffline { .. } => ItemReasonKind::HostOffline,
        Reason::NoAgentRunning => ItemReasonKind::NoAgentRunning,
        Reason::AgentNotReady => ItemReasonKind::AgentNotReady,
        Reason::AgentWorking => ItemReasonKind::AgentWorking,
        Reason::HostNotReady => ItemReasonKind::HostNotReady,
        Reason::WaitingForAttachments => ItemReasonKind::WaitingForAttachments,
        Reason::SenderOnHold => ItemReasonKind::SenderOnHold,
        Reason::TakenBy { .. } => ItemReasonKind::TakenBy,
        Reason::WaitingForApproval => ItemReasonKind::WaitingForApproval,
        Reason::WaitingForAnAnswer => ItemReasonKind::WaitingForAnAnswer,
        Reason::Interrupted => ItemReasonKind::Interrupted,
        Reason::Failed => ItemReasonKind::Failed,
        Reason::NeedsADecision => ItemReasonKind::NeedsADecision,
        Reason::AnswerNotRead => ItemReasonKind::AnswerNotRead,
        Reason::BySender => ItemReasonKind::BySender,
        Reason::ByOwner => ItemReasonKind::ByOwner,
        Reason::Expired => ItemReasonKind::Expired,
        Reason::NoDecision => ItemReasonKind::NoDecision,
        Reason::SeveralAgentsMatch { .. } => ItemReasonKind::SeveralAgentsMatch,
        Reason::SenderLeftTheGroup => ItemReasonKind::SenderLeftTheGroup,
        Reason::MessagingOff => ItemReasonKind::MessagingOff,
        Reason::SenderRemoved => ItemReasonKind::SenderRemoved,
        Reason::NotAccepted => ItemReasonKind::NotAccepted,
        Reason::Unknown { .. } => ItemReasonKind::Unknown,
    };
    let (mut host, mut taken, mut sessions) = (None, None, Vec::new());
    match reason {
        Reason::HostOffline { host: id } => host = Some(id.clone()),
        Reason::TakenBy { k, n } => taken = Some((*k, *n)),
        Reason::SeveralAgentsMatch { sessions: ids } => sessions = ids.clone(),
        _ => {}
    }
    ItemReason {
        text: reason.as_text(),
        kind,
        host,
        k: taken.map(|(k, _)| k),
        n: taken.map(|(_, n)| n),
        sessions,
        turn_over: reason.turn_over(),
    }
}

fn item_info(item: &Item) -> ItemInfo {
    ItemInfo {
        id: item.id().to_owned(),
        kind: kind_info(item.kind()),
        status: status_info(item.status()),
        reason: item.reason().map(reason_info),
        n: item.n(),
        at: item.at(),
        content: item.content().map(|content| ItemContent {
            text: content.text.clone(),
            context: content
                .context
                .iter()
                .map(|snapshot| canonical_lossy(&serde_json::json!(snapshot)))
                .collect(),
            from_session: content.from_session.clone(),
        }),
    }
}

fn entry_info(entry: &Entry) -> ActivityEntry {
    ActivityEntry {
        seq: entry.seq(),
        id: entry.id().to_owned(),
        kind: kind_info(entry.kind()),
        group_id: entry.group_id().map(str::to_owned),
        schedule_id: entry.schedule_id().map(str::to_owned),
        from: ActivityFrom {
            sender: entry.from().sender.clone(),
            session: entry.from().session.clone(),
        },
        to: match entry.to() {
            EntryTo::Host { host_id, sessions } => ActivityTo::Host {
                host_id: host_id.clone(),
                sessions: sessions.clone(),
            },
            EntryTo::Astation => ActivityTo::Astation,
        },
        status: status_info(entry.status()),
        reason: entry.reason().map(reason_info),
        n: entry.n(),
        created_at: entry.created_at(),
        changed_at: entry.changed_at(),
    }
}

fn page_info(page: &Activity) -> ActivityPage {
    ActivityPage {
        entries: page.entries().iter().map(entry_info).collect(),
        next: page.next(),
        more: page.more(),
    }
}

/// A session message's `data`: the message a `ClientEvent::Family` carries.
pub(crate) fn session_data(message_json: &str) -> Result<serde_json::Value> {
    let value = strict(message_json)?;
    match value.as_object() {
        Some(o) if o.len() == 2 && value["type"] == "session" && o.contains_key("data") => {
            Ok(value["data"].clone())
        }
        _ => Err(AtemError::malformed("not a session message")),
    }
}

/// The status with this wire name (`sent`, `relayed`, `delivered`,
/// `consumed`, `working`, `paused`, `completed`, `cancelled`); none for any
/// other text.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn item_status_read(name: String) -> Option<ItemStatus> {
    Status::parse(&name).map(status_info)
}

/// What holds of `status` (§5).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn item_status_info(status: ItemStatus) -> ItemStatusInfo {
    let status = status_of(status);
    ItemStatusInfo {
        name: status.as_str().into(),
        in_receipt: status.in_receipt(),
        message: status.of(Kind::Message),
        task: status.of(Kind::Task),
    }
}

/// Whether an item of `kind` with `status` is finished (§5): Completed or
/// Cancelled, or, for a message, Consumed. Nothing follows it.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn item_finished(kind: ItemKind, status: ItemStatus) -> bool {
    status_of(status).finished(kind_of(kind))
}

/// Reads the reason `text` beside `status` (§6). None for a text that is
/// no reason at all: empty (a status with no reason carries none), over
/// 256 bytes, or holding a control or format character. Any other text
/// reads: the table's reason when the table ties that text to `status`,
/// else `Unknown` with the text, so an app never refuses a status for a
/// reason it doesn't know.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn item_reason_read(status: ItemStatus, text: String) -> Option<ItemReason> {
    Reason::parse(status_of(status), &text)
        .as_ref()
        .map(reason_info)
}

/// Reads an `item` object (`{id, kind, status, reason?, n, at}`, with the
/// `text`, `context` and `from_session` of a message to `astation` that a
/// manager reads): exactly its members, no `null`, a status its kind can
/// have, a reason that reads beside it (Paused and Cancelled always carry
/// one), `sent` and `relayed` only with `n` 0, and `n` 0 only with `sent`,
/// `relayed` or `cancelled` (a sending host's own status, before the
/// target's first receipt).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn item_read(item_json: String) -> Result<ItemInfo> {
    let item = Item::read(&strict(&item_json)?).map_err(AtemError::malformed)?;
    Ok(item_info(&item))
}

/// Which of two statuses of one item on one host to keep (§7): the one
/// with counter `n` replaces the one held with `held_n` only when `n` is
/// higher. An older or repeated status changes nothing.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn item_replaces(n: u64, held_n: u64) -> bool {
    items::replaces(n, held_n)
}

/// Checks `message_json`, a whole `work_resume`, `work_done`,
/// `message_publish`, `work_cancel`, `work_query`, `message_query`,
/// `work_interrupt`, `activity_list`, `schedule_list`, `schedule_get`,
/// `schedule_put` or `schedule_act` request
/// (`{"type":"session","data":{…}}`), by the shared core's strict reader:
/// what the connection sends. One the reader refuses is `Invalid{malformed}` with why as its `detail` (a host
/// answers every such request `invalid_request`).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn item_request_check(message_json: String) -> Result<()> {
    Request::from_data(&session_data(&message_json)?)
        .map(|_| ())
        .map_err(AtemError::malformed)
}

/// Whether a host whose welcome lists `features` is sent `message_json`,
/// one of the twelve requests: false when the reader refuses it
/// ([`item_request_check`]), else whether its feature is listed:
/// `host.work` for `work_resume`, `work_done`, `work_cancel`, `work_query`
/// and `work_interrupt`, `host.messages` for `message_publish` and
/// `message_query`, `host.activity` for `activity_list`, `host.schedules`
/// for the four of schedules; a `work_interrupt` with `rollback` needs
/// `host.interrupt_rollback` too. The connection refuses it otherwise
/// (`Request` "host feature not available").
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn item_request_available(message_json: String, features: Vec<String>) -> bool {
    request_of(&message_json).is_some_and(|request| request.available_in(&features))
}

fn request_of(message_json: &str) -> Option<Request> {
    let data = session_data(message_json).ok()?;
    Request::from_data(&data).ok()
}

/// Reads the answer to one of the twelve requests from
/// the message a `ClientEvent::Family` carries (`op` `host_work_result`):
/// the named item's status, a page of the activity list (at most 64
/// entries in ascending `seq`), the host's schedules or the named one. The
/// connection already took it only as
/// the answer to its request on this channel. Their refusals arrive as
/// `ClientEvent::Error` with `re` the request's `id`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn item_result_read(message_json: String) -> Result<ItemResultMessage> {
    let response = response_of(&message_json)?;
    Ok(ItemResultMessage {
        id: response.id,
        re: response.re,
        result: match &response.result {
            ResultBody::Item(item) => ItemResult::Item {
                item: item_info(item),
            },
            ResultBody::Activity(page) => ItemResult::Activity {
                page: page_info(page),
            },
            ResultBody::Schedules(schedules) => ItemResult::Schedules {
                schedules: schedules.iter().map(schedule_info).collect(),
            },
            ResultBody::Schedule(answer) => ItemResult::Schedule {
                schedule: schedule_info(answer.schedule()),
                detail: detail_info(answer),
            },
        },
    })
}

fn response_of(message_json: &str) -> Result<Response> {
    let data = session_data(message_json)?;
    Response::from_data(&data).map_err(AtemError::malformed)
}

/// Whether `result_json`, a `host_work_result` message, reads and answers
/// `request_json`, one of the twelve requests (both whole messages). What
/// it checks beyond [`item_result_read`]: the result's `re` is the
/// request's `id` and its `host` the request's; a decision, a `work_query`
/// and a `work_interrupt` are answered by the status of the task they
/// named (never an interrupt's rollback task's), a `work_cancel` by the
/// status of the task or the message it named, a `message_publish` and a
/// `message_query` by the status of the message they named, the second
/// alone perhaps with the message's content; an `activity_list` by a page whose
/// entries all come after the cursor asked with and belong to the group
/// asked for, its `next` never behind that cursor and ahead of it when
/// `more`; a `schedule_list` by the schedules; a `schedule_get` by the
/// schedule it named with its `detail`, a `schedule_put` and a
/// `schedule_act` by that schedule without it, its `rev` past the one they
/// were sent with. Not checked: the channel binding, which only the
/// connection has.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn item_result_answers(request_json: String, result_json: String) -> bool {
    let Some(request) = request_of(&request_json) else {
        return false;
    };
    response_of(&result_json).is_ok_and(|response| response.answers(&request))
}

/// Reads one activity entry (§12; `{seq, id, kind, group_id?, schedule_id?,
/// from, to, status, reason?, n, created_at, changed_at}`), as a page and an
/// `activity_changed` carry it.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn activity_entry_read(entry_json: String) -> Result<ActivityEntry> {
    let entry = Entry::read(&strict(&entry_json)?).map_err(AtemError::malformed)?;
    Ok(entry_info(&entry))
}

/// Reads an `activity_changed` from the message a `ClientEvent::Family`
/// carries: the entry that changed or was added. A host sends them, with
/// no request, to a channel it answered an `activity_list` on; the
/// connection reads none before that, and hands the app every one the host
/// sends there (the host decides which changes follow a list; the
/// connection filters none by the list's `group_id`). Keep the entry with
/// the highest `seq` per item and target host.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn activity_changed_read(message_json: String) -> Result<ActivityChangedMessage> {
    let data = session_data(&message_json)?;
    let changed = ActivityChanged::from_data(&data).map_err(AtemError::malformed)?;
    Ok(ActivityChangedMessage {
        id: changed.id,
        entry: entry_info(&changed.entry),
    })
}

/// Reads an address by §3's splitting rule: split at `/`, first the
/// group's address, then the host part; a last part after them in the
/// form of a session id (`ses-` and 12 characters) is the session; what
/// lies between is the repo part, its own `/` included. The word
/// `astation` alone, in any case, is the people in Astation. Parsing only:
/// which group, hosts and agents the parts name is the sending host's to
/// resolve.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn item_address_parse(text: String) -> Result<ItemAddress> {
    Ok(match Address::parse(&text).map_err(AtemError::malformed)? {
        Address::Astation => ItemAddress::Astation,
        Address::Group(a) => ItemAddress::Group {
            group: a.group().to_owned(),
            host: a.host().map(str::to_owned),
            repo: a.repo().map(str::to_owned),
            session: a.session().map(str::to_owned),
        },
    })
}

/// The text of a group address from its parts, which
/// [`item_address_parse`] reads back as the same parts: a group's
/// address (1 to 32 of `[A-Za-z0-9-]`), a host part (1 to 128 bytes of the
/// device list's id rule), a repo part (at most 256 bytes, with no control
/// or format character and no white space) and a session id. A repo or
/// session part needs the host part. (The people in Astation are addressed
/// by the word `astation`.)
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn item_address_format(
    group: String,
    host: Option<String>,
    repo: Option<String>,
    session: Option<String>,
) -> Result<String> {
    let address = GroupAddress::new(&group, host.as_deref(), repo.as_deref(), session.as_deref())
        .map_err(AtemError::malformed)?;
    Ok(Address::Group(address).format())
}

fn target_json(
    account_id: String,
    atem_device_id: String,
    host_trust_gen: u64,
    aim: Aim,
) -> Result<String> {
    let host = HostTarget {
        account_id,
        atem_device_id,
        host_trust_gen,
    };
    let target = Target::new(host, aim).map_err(AtemError::malformed)?;
    canonical(&target.to_json())
}

/// A channel request's `target` naming one session directly (§4.2), as
/// canonical JSON: the host triple (the welcome's `account_id`,
/// `atem_device_id` and `host_trust_gen`) with the session's `session_id`
/// and `process_gen`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn item_target_session(
    account_id: String,
    atem_device_id: String,
    host_trust_gen: u64,
    session_id: String,
    process_gen: String,
) -> Result<String> {
    target_json(
        account_id,
        atem_device_id,
        host_trust_gen,
        Aim::Session {
            session_id,
            process_gen,
        },
    )
}

/// A channel request's `target` naming a group on the host (§4.2), as
/// canonical JSON: the host triple with `group_id` (the group's id, a
/// UUID v4) and an address's repo part and session part, each optional.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn item_target_group(
    account_id: String,
    atem_device_id: String,
    host_trust_gen: u64,
    group_id: String,
    repo: Option<String>,
    session: Option<String>,
) -> Result<String> {
    target_json(
        account_id,
        atem_device_id,
        host_trust_gen,
        Aim::Group {
            group_id,
            repo,
            session,
        },
    )
}
