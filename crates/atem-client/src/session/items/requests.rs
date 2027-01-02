//! The channel requests answered with v0.20.0's shapes
//! (designs/messages-and-tasks.md §4.2, §9, §10, §12), `session` messages
//! answered by a `host_work_result` or an error as host work's are
//! (host-work-v1 §1, §7): `work_resume` and `work_done`, a person's decision
//! about a task Paused with its turn over; `message_publish`; `work_cancel`,
//! `work_query`, `message_query` and `work_interrupt`; each of those seven
//! answered with the named item's status, `{"kind":"item","item":{…}}`;
//! `activity_list`, one page of the host's activity list, answered with
//! `{"kind":"activity","entries","next","more"}`; the unsolicited
//! `activity_changed` that follows it; and the four requests of schedules
//! (§16), answered with `{"kind":"schedules","schedules"}` or
//! `{"kind":"schedule","schedule","text"?,"runs"?}`.

use serde::Serialize;
use serde_json::{Value, json};

use super::schedule::read_list;
use super::{
    Item, Kind, LiveSession, MAX_AGENTS, Message, RUN_MS, Reason, SCHEDULES_FEATURE, Schedule,
    ScheduleAct, ScheduleAnswer, Status, Timing, check_state, number, object, read_state,
    schedule_text_ok, text,
};
use crate::canonical::MAX_SAFE_INTEGER;
use crate::identity::atem_id_ok;
use crate::membership::entry::id_ok;
use crate::session::host_work::{
    HostTarget, MAX_REQUEST_BYTES, Rollback, WORK_FEATURE, interrupt_rollback_allowed,
};
use crate::session::wire::{is_session_id, is_uuid_v4};

/// `message_publish` and `message_query`.
pub const MESSAGES_FEATURE: &str = "host.messages";
/// `activity_list` and `activity_changed`.
pub const ACTIVITY_FEATURE: &str = "host.activity";
/// An activity page holds at most this many entries.
pub const MAX_ACTIVITY_ENTRIES: usize = 64;

/// The requests' `op`s.
const OPS: [&str; 12] = [
    "work_resume",
    "work_done",
    "activity_list",
    "message_publish",
    "work_cancel",
    "work_query",
    "message_query",
    "work_interrupt",
    "schedule_list",
    "schedule_get",
    "schedule_put",
    "schedule_act",
];

/// One of the requests. Exact fields, as host work's requests: `v` 1,
/// a fresh UUID v4 `id`, the `host` triple the welcome named.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "op")]
pub enum Request {
    /// Resume (§9): one more attempt on the same agent. `busy` unless the
    /// task is Paused with its turn over. `request_id` is a UUID v4: sent
    /// again, it returns the task's status and does nothing more.
    #[serde(rename = "work_resume")]
    WorkResume {
        v: u8,
        id: String,
        host: HostTarget,
        task_id: String,
        request_id: String,
    },
    /// Done (§9): the task is Completed as it stands.
    #[serde(rename = "work_done")]
    WorkDone {
        v: u8,
        id: String,
        host: HostTarget,
        task_id: String,
        request_id: String,
    },
    /// One page of the host's activity list (§12), for a member device
    /// holding `manage`: the entries after `after`, the `seq` of the last
    /// entry read (0 at first), of one group when `group_id` names it.
    #[serde(rename = "activity_list")]
    ActivityList {
        v: u8,
        id: String,
        host: HostTarget,
        #[serde(skip_serializing_if = "Option::is_none")]
        group_id: Option<String>,
        after: u64,
    },
    /// Send a message (§4.2), answered with its status: Delivered with `n`
    /// 1 once the host took it.
    #[serde(rename = "message_publish")]
    MessagePublish {
        v: u8,
        id: String,
        host: HostTarget,
        message: Box<Message>,
    },
    /// Cancel (§9, §10): `task_id` is the id of a task or of a message, a
    /// UUID v4 either way. Answered with that item's status.
    #[serde(rename = "work_cancel")]
    WorkCancel {
        v: u8,
        id: String,
        host: HostTarget,
        task_id: String,
    },
    /// A task's status (§4.2).
    #[serde(rename = "work_query")]
    WorkQuery {
        v: u8,
        id: String,
        host: HostTarget,
        task_id: String,
    },
    /// A message's status (§4.2). For a message to `astation` a member
    /// device reads, the answer carries its content too (§4.3).
    #[serde(rename = "message_query")]
    MessageQuery {
        v: u8,
        id: String,
        host: HostTarget,
        message_id: String,
    },
    /// Interrupt a task's running turn (host-work-v1 §11.2; §10), answered
    /// with the task's status. `rollback`, exactly `{task_id}`, also asks
    /// for a rollback task under that id: a fresh UUID v4, never the
    /// interrupted task's own ([`Rollback::valid_for`]).
    #[serde(rename = "work_interrupt")]
    WorkInterrupt {
        v: u8,
        id: String,
        host: HostTarget,
        task_id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        rollback: Option<Rollback>,
    },
    /// Every schedule of the host (§16.5). After its answer the host sends
    /// that channel `schedule_changed` ([`super::ScheduleChanged`]).
    #[serde(rename = "schedule_list")]
    ScheduleList { v: u8, id: String, host: HostTarget },
    /// One schedule with its whole text and its last runs.
    #[serde(rename = "schedule_get")]
    ScheduleGet {
        v: u8,
        id: String,
        host: HostTarget,
        schedule_id: String,
    },
    /// Makes a schedule (`rev` 0, with `timing` and `session`), or changes
    /// the one whose `rev` the device last read (never with `session`;
    /// without `timing` its times stay). `request_id` is a UUID v4: the one
    /// the schedule accepted last, sent again, changes nothing.
    #[serde(rename = "schedule_put")]
    SchedulePut {
        v: u8,
        id: String,
        host: HostTarget,
        schedule_id: String,
        request_id: String,
        rev: u64,
        text: String,
        run_ms: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        timing: Option<Timing>,
        #[serde(skip_serializing_if = "Option::is_none")]
        session: Option<LiveSession>,
    },
    /// Pauses, resumes, renews or ends a schedule, or lets it end.
    #[serde(rename = "schedule_act")]
    ScheduleAct {
        v: u8,
        id: String,
        host: HostTarget,
        schedule_id: String,
        request_id: String,
        rev: u64,
        act: ScheduleAct,
    },
}

impl Request {
    /// Whether `op` is one of the requests'.
    pub fn is_op(op: &str) -> bool {
        OPS.contains(&op)
    }

    pub fn schedule_list(id: &str, host: &HostTarget) -> Request {
        Request::ScheduleList {
            v: 1,
            id: id.to_owned(),
            host: host.clone(),
        }
    }

    pub fn schedule_get(id: &str, host: &HostTarget, schedule_id: &str) -> Request {
        Request::ScheduleGet {
            v: 1,
            id: id.to_owned(),
            host: host.clone(),
            schedule_id: schedule_id.to_owned(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn schedule_put(
        id: &str,
        host: &HostTarget,
        schedule_id: &str,
        request_id: &str,
        rev: u64,
        text: &str,
        run_ms: u64,
        timing: Option<Timing>,
        session: Option<LiveSession>,
    ) -> Request {
        Request::SchedulePut {
            v: 1,
            id: id.to_owned(),
            host: host.clone(),
            schedule_id: schedule_id.to_owned(),
            request_id: request_id.to_owned(),
            rev,
            text: text.to_owned(),
            run_ms,
            timing,
            session,
        }
    }

    pub fn schedule_act(
        id: &str,
        host: &HostTarget,
        schedule_id: &str,
        request_id: &str,
        rev: u64,
        act: ScheduleAct,
    ) -> Request {
        Request::ScheduleAct {
            v: 1,
            id: id.to_owned(),
            host: host.clone(),
            schedule_id: schedule_id.to_owned(),
            request_id: request_id.to_owned(),
            rev,
            act,
        }
    }

    pub fn work_resume(id: &str, host: &HostTarget, task_id: &str, request_id: &str) -> Request {
        Request::WorkResume {
            v: 1,
            id: id.to_owned(),
            host: host.clone(),
            task_id: task_id.to_owned(),
            request_id: request_id.to_owned(),
        }
    }

    pub fn work_done(id: &str, host: &HostTarget, task_id: &str, request_id: &str) -> Request {
        Request::WorkDone {
            v: 1,
            id: id.to_owned(),
            host: host.clone(),
            task_id: task_id.to_owned(),
            request_id: request_id.to_owned(),
        }
    }

    pub fn activity_list(
        id: &str,
        host: &HostTarget,
        group_id: Option<&str>,
        after: u64,
    ) -> Request {
        Request::ActivityList {
            v: 1,
            id: id.to_owned(),
            host: host.clone(),
            group_id: group_id.map(str::to_owned),
            after,
        }
    }

    pub fn message_publish(id: &str, host: &HostTarget, message: Message) -> Request {
        Request::MessagePublish {
            v: 1,
            id: id.to_owned(),
            host: host.clone(),
            message: Box::new(message),
        }
    }

    pub fn work_cancel(id: &str, host: &HostTarget, task_id: &str) -> Request {
        Request::WorkCancel {
            v: 1,
            id: id.to_owned(),
            host: host.clone(),
            task_id: task_id.to_owned(),
        }
    }

    pub fn work_query(id: &str, host: &HostTarget, task_id: &str) -> Request {
        Request::WorkQuery {
            v: 1,
            id: id.to_owned(),
            host: host.clone(),
            task_id: task_id.to_owned(),
        }
    }

    pub fn message_query(id: &str, host: &HostTarget, message_id: &str) -> Request {
        Request::MessageQuery {
            v: 1,
            id: id.to_owned(),
            host: host.clone(),
            message_id: message_id.to_owned(),
        }
    }

    /// `rollback` is the rollback task's id, when one is asked for.
    pub fn work_interrupt(
        id: &str,
        host: &HostTarget,
        task_id: &str,
        rollback: Option<&str>,
    ) -> Request {
        Request::WorkInterrupt {
            v: 1,
            id: id.to_owned(),
            host: host.clone(),
            task_id: task_id.to_owned(),
            rollback: rollback.map(|task_id| Rollback {
                task_id: task_id.to_owned(),
            }),
        }
    }

    pub fn id(&self) -> &str {
        match self {
            Self::WorkResume { id, .. }
            | Self::WorkDone { id, .. }
            | Self::ActivityList { id, .. }
            | Self::MessagePublish { id, .. }
            | Self::WorkCancel { id, .. }
            | Self::WorkQuery { id, .. }
            | Self::MessageQuery { id, .. }
            | Self::WorkInterrupt { id, .. }
            | Self::ScheduleList { id, .. }
            | Self::ScheduleGet { id, .. }
            | Self::SchedulePut { id, .. }
            | Self::ScheduleAct { id, .. } => id,
        }
    }

    pub fn host(&self) -> &HostTarget {
        match self {
            Self::WorkResume { host, .. }
            | Self::WorkDone { host, .. }
            | Self::ActivityList { host, .. }
            | Self::MessagePublish { host, .. }
            | Self::WorkCancel { host, .. }
            | Self::WorkQuery { host, .. }
            | Self::MessageQuery { host, .. }
            | Self::WorkInterrupt { host, .. }
            | Self::ScheduleList { host, .. }
            | Self::ScheduleGet { host, .. }
            | Self::SchedulePut { host, .. }
            | Self::ScheduleAct { host, .. } => host,
        }
    }

    /// The feature a host lists to serve it. `host.work` for a decision and
    /// for `work_interrupt` (§4.2 "Features"), `host.activity` for the
    /// list, `host.messages` for a message's two, `host.schedules` for the
    /// four of schedules. `work_cancel` and `work_query` need none beyond
    /// `host.work`, which hosting lists.
    pub fn feature(&self) -> &'static str {
        match self {
            Self::WorkResume { .. }
            | Self::WorkDone { .. }
            | Self::WorkCancel { .. }
            | Self::WorkQuery { .. }
            | Self::WorkInterrupt { .. } => WORK_FEATURE,
            Self::MessagePublish { .. } | Self::MessageQuery { .. } => MESSAGES_FEATURE,
            Self::ActivityList { .. } => ACTIVITY_FEATURE,
            Self::ScheduleList { .. }
            | Self::ScheduleGet { .. }
            | Self::SchedulePut { .. }
            | Self::ScheduleAct { .. } => SCHEDULES_FEATURE,
        }
    }

    /// Whether a host whose welcome lists `features` serves it: its
    /// [`Request::feature`], and for a `work_interrupt` with `rollback`
    /// `host.interrupt_rollback` too (host-work-v1 §11.2).
    pub fn available_in<S: AsRef<str>>(&self, features: &[S]) -> bool {
        let rollback = matches!(
            self,
            Self::WorkInterrupt {
                rollback: Some(_),
                ..
            }
        );
        features.iter().any(|f| f.as_ref() == self.feature())
            && (!rollback || interrupt_rollback_allowed(features))
    }

    /// Every field within its rule: what [`Request::from_data`] takes.
    pub fn valid(&self) -> bool {
        let fields = match self {
            Self::WorkCancel { v, task_id, .. } | Self::WorkQuery { v, task_id, .. } => {
                *v == 1 && is_uuid_v4(task_id)
            }
            Self::MessagePublish {
                v, host, message, ..
            } => *v == 1 && message.valid(host),
            Self::MessageQuery { v, message_id, .. } => *v == 1 && is_uuid_v4(message_id),
            Self::WorkInterrupt {
                v,
                task_id,
                rollback,
                ..
            } => {
                *v == 1
                    && is_uuid_v4(task_id)
                    && rollback.as_ref().is_none_or(|r| r.valid_for(task_id))
            }
            Self::WorkResume {
                v,
                task_id,
                request_id,
                ..
            }
            | Self::WorkDone {
                v,
                task_id,
                request_id,
                ..
            } => *v == 1 && is_uuid_v4(task_id) && is_uuid_v4(request_id),
            Self::ActivityList {
                v, group_id, after, ..
            } => {
                *v == 1 && group_id.as_deref().is_none_or(is_uuid_v4) && *after <= MAX_SAFE_INTEGER
            }
            Self::ScheduleList { v, .. } => *v == 1,
            Self::ScheduleGet { v, schedule_id, .. } => *v == 1 && is_uuid_v4(schedule_id),
            Self::SchedulePut {
                v,
                schedule_id,
                request_id,
                rev,
                text,
                run_ms,
                timing,
                session,
                ..
            } => {
                *v == 1
                    && is_uuid_v4(schedule_id)
                    && is_uuid_v4(request_id)
                    && *rev <= MAX_SAFE_INTEGER
                    && schedule_text_ok(text)
                    && RUN_MS.contains(run_ms)
                    && timing.as_ref().is_none_or(Timing::valid)
                    && session.as_ref().is_none_or(LiveSession::valid)
                    && put_members(*rev, timing.is_some(), session.is_some()).is_ok()
            }
            Self::ScheduleAct {
                v,
                schedule_id,
                request_id,
                rev,
                ..
            } => {
                *v == 1
                    && is_uuid_v4(schedule_id)
                    && is_uuid_v4(request_id)
                    && (1..=MAX_SAFE_INTEGER).contains(rev)
            }
        };
        fields && is_uuid_v4(self.id()) && self.host().valid()
    }

    /// [`Request::from_data`] of a `data` whose `op` is one of theirs; none
    /// for any other.
    pub fn read(value: &Value) -> Option<Result<Request, &'static str>> {
        let op = value.get("op").and_then(Value::as_str)?;
        OPS.contains(&op).then(|| Request::from_data(value))
    }

    /// Reads a request's `data` as the host reads it: within host work's
    /// request bound, one of their ops, exactly its fields, no `null`,
    /// each within its rule. A refusal names what it found wrong; the host
    /// answers every one `invalid_request`.
    pub fn from_data(value: &Value) -> Result<Request, &'static str> {
        if serde_json::to_vec(value).map_or(true, |b| b.len() > MAX_REQUEST_BYTES) {
            return Err("too large");
        }
        let op = match value.get("op").and_then(Value::as_str) {
            Some(op) if OPS.contains(&op) => op,
            _ if value.is_object() => return Err("op"),
            _ => return Err("not an object"),
        };
        let o = match op {
            "work_resume" | "work_done" => object(
                value,
                &["v", "op", "id", "host", "task_id", "request_id"],
                &[],
            )?,
            "activity_list" => object(value, &["v", "op", "id", "host", "after"], &["group_id"])?,
            "message_publish" => object(value, &["v", "op", "id", "host", "message"], &[])?,
            "message_query" => object(value, &["v", "op", "id", "host", "message_id"], &[])?,
            "work_interrupt" => {
                object(value, &["v", "op", "id", "host", "task_id"], &["rollback"])?
            }
            "schedule_list" => object(value, &["v", "op", "id", "host"], &[])?,
            "schedule_get" => object(value, &["v", "op", "id", "host", "schedule_id"], &[])?,
            "schedule_put" => object(
                value,
                &[
                    "v",
                    "op",
                    "id",
                    "host",
                    "schedule_id",
                    "request_id",
                    "rev",
                    "text",
                    "run_ms",
                ],
                &["timing", "session"],
            )?,
            "schedule_act" => object(
                value,
                &[
                    "v",
                    "op",
                    "id",
                    "host",
                    "schedule_id",
                    "request_id",
                    "rev",
                    "act",
                ],
                &[],
            )?,
            _ => object(value, &["v", "op", "id", "host", "task_id"], &[])?,
        };
        if o["v"] != 1 {
            return Err("v");
        }
        let id = text(o, "id").ok().filter(|id| is_uuid_v4(id)).ok_or("id")?;
        let host: HostTarget = serde_json::from_value(o["host"].clone())
            .ok()
            .filter(|host: &HostTarget| {
                host.valid() && serde_json::to_value(host).ok().as_ref() == Some(&o["host"])
            })
            .ok_or("host")?;
        let uuid = |key| text(o, key).ok().filter(|id| is_uuid_v4(id)).ok_or(key);
        Ok(match op {
            "activity_list" => Request::activity_list(
                id,
                &host,
                match o.get("group_id") {
                    None => None,
                    Some(_) => Some(uuid("group_id")?),
                },
                number(o, "after")?,
            ),
            "work_resume" => Request::work_resume(id, &host, uuid("task_id")?, uuid("request_id")?),
            "work_done" => Request::work_done(id, &host, uuid("task_id")?, uuid("request_id")?),
            "message_publish" => Request::message_publish(
                id,
                &host,
                serde_json::from_value(o["message"].clone())
                    .ok()
                    .filter(|message: &Message| {
                        message.valid(&host)
                            && serde_json::to_value(message).ok().as_ref() == Some(&o["message"])
                    })
                    .ok_or("message")?,
            ),
            "work_cancel" => Request::work_cancel(id, &host, uuid("task_id")?),
            "work_query" => Request::work_query(id, &host, uuid("task_id")?),
            "message_query" => Request::message_query(id, &host, uuid("message_id")?),
            "schedule_list" => Request::schedule_list(id, &host),
            "schedule_get" => Request::schedule_get(id, &host, uuid("schedule_id")?),
            "schedule_put" => {
                let rev = number(o, "rev")?;
                put_members(rev, o.contains_key("timing"), o.contains_key("session"))?;
                Request::schedule_put(
                    id,
                    &host,
                    uuid("schedule_id")?,
                    uuid("request_id")?,
                    rev,
                    text(o, "text")
                        .ok()
                        .filter(|text| schedule_text_ok(text))
                        .ok_or("text")?,
                    number(o, "run_ms")
                        .ok()
                        .filter(|ms| RUN_MS.contains(ms))
                        .ok_or("run_ms")?,
                    o.get("timing").map(Timing::read).transpose()?,
                    o.get("session").map(LiveSession::read).transpose()?,
                )
            }
            "schedule_act" => Request::schedule_act(
                id,
                &host,
                uuid("schedule_id")?,
                uuid("request_id")?,
                number(o, "rev").ok().filter(|rev| *rev >= 1).ok_or("rev")?,
                text(o, "act")
                    .ok()
                    .and_then(ScheduleAct::parse)
                    .ok_or("act")?,
            ),
            _ => {
                let task_id = uuid("task_id")?;
                let rollback = match o.get("rollback") {
                    None => None,
                    Some(rollback) => Some(
                        object(rollback, &["task_id"], &[])
                            .and_then(|r| text(r, "task_id"))
                            .ok()
                            .filter(|r| is_uuid_v4(r) && *r != task_id)
                            .ok_or("rollback")?,
                    ),
                };
                Request::work_interrupt(id, &host, task_id, rollback)
            }
        })
    }

    /// The `session` message: [`Request::from_data`] reads its `data` back
    /// when the request is [`Request::valid`].
    pub fn to_json(&self) -> Value {
        json!({"type": "session", "data": self})
    }
}

/// A `schedule_put` that makes a schedule (`rev` 0) has `timing` and
/// `session`; one that changes a schedule has no `session` (§16.5).
fn put_members(rev: u64, timing: bool, session: bool) -> Result<(), &'static str> {
    if session != (rev == 0) {
        return Err("session");
    }
    (timing || rev > 0).then_some(()).ok_or("timing")
}

impl Item {
    /// Whether it is the item `request` names: a task's status for a
    /// decision, a `work_query` or a `work_interrupt` (never its rollback
    /// task's), a task's or a message's for a `work_cancel`, a message's
    /// for a `message_publish` and a `message_query`, which alone may come
    /// with the message's content (§4.3).
    pub fn answers(&self, request: &Request) -> bool {
        match request {
            Request::WorkResume { task_id, .. }
            | Request::WorkDone { task_id, .. }
            | Request::WorkQuery { task_id, .. }
            | Request::WorkInterrupt { task_id, .. } => {
                self.id() == task_id && self.kind() == Kind::Task
            }
            Request::WorkCancel { task_id, .. } => self.id() == task_id && self.content().is_none(),
            Request::MessagePublish { message, .. } => {
                self.id() == message.message_id
                    && self.kind() == Kind::Message
                    && self.content().is_none()
            }
            Request::MessageQuery { message_id, .. } => {
                self.id() == message_id && self.kind() == Kind::Message
            }
            Request::ActivityList { .. }
            | Request::ScheduleList { .. }
            | Request::ScheduleGet { .. }
            | Request::SchedulePut { .. }
            | Request::ScheduleAct { .. } => false,
        }
    }
}

impl ScheduleAnswer {
    /// Whether it is the schedule `request` names: with its whole text and
    /// its runs for a `schedule_get` alone, and past the `rev` a
    /// `schedule_put` or a `schedule_act` was accepted with.
    pub fn answers(&self, request: &Request) -> bool {
        match request {
            Request::ScheduleGet { schedule_id, .. } => {
                self.schedule().schedule_id == *schedule_id && self.text().is_some()
            }
            Request::SchedulePut {
                schedule_id, rev, ..
            }
            | Request::ScheduleAct {
                schedule_id, rev, ..
            } => {
                self.schedule().schedule_id == *schedule_id
                    && self.text().is_none()
                    && self.schedule().rev > *rev
            }
            _ => false,
        }
    }
}

// ------------------------------------------------------- the activity list

/// Who sent an item (§12): the sender as a principal (`host:<host_id>`,
/// `member:<device_id>`, `service:<id>` or `browser:<grant_id>`), and the
/// sending session's id when a session sent it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryFrom {
    pub sender: String,
    pub session: Option<String>,
}

/// Where an item went (§12).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryTo {
    /// `{host_id, sessions?}`: the target host and, on that host, the
    /// agents the item reached (none yet: no `sessions`).
    Host {
        host_id: String,
        sessions: Vec<String>,
    },
    /// `{"astation": true}`: the people in Astation.
    Astation,
}

/// One entry of a host's activity list (§12): an item on one target host
/// with the newest status this host has. It holds no text, context or
/// answer. Only [`Entry::new`] and [`Entry::read`] make one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    seq: u64,
    id: String,
    kind: Kind,
    group_id: Option<String>,
    from: EntryFrom,
    to: EntryTo,
    status: Status,
    reason: Option<Reason>,
    n: u64,
    created_at: u64,
    changed_at: u64,
    schedule_id: Option<String>,
}

/// A sender as a principal: one of the four forms, its id by the device
/// list's id rule, a host's by the host id rule ([`atem_id_ok`]).
fn principal_ok(sender: &str) -> bool {
    sender.strip_prefix("host:").is_some_and(atem_id_ok)
        || ["member:", "service:", "browser:"]
            .iter()
            .any(|form| sender.strip_prefix(form).is_some_and(id_ok))
}

impl Entry {
    /// An entry. `seq` counts from 1; `n` is 0 before the target's first
    /// receipt: always with Sent and Relayed, and with a Cancelled this
    /// host recorded itself; every other status has `n` from 1. A task
    /// reached at most one agent, a message at most 32; only a message goes
    /// to the people in Astation. The two times are never compared: an
    /// item's `created_at` is its sender's clock. A reason outside the table
    /// ([`Reason::Unknown`]) is shown as it came: the target's, on a receipt.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        seq: u64,
        id: &str,
        kind: Kind,
        group_id: Option<&str>,
        from: EntryFrom,
        to: EntryTo,
        status: Status,
        reason: Option<Reason>,
        n: u64,
        created_at: u64,
        changed_at: u64,
    ) -> Result<Entry, &'static str> {
        let entry = Entry {
            seq,
            id: id.to_owned(),
            kind,
            group_id: group_id.map(str::to_owned),
            from,
            to,
            status,
            reason,
            n,
            created_at,
            changed_at,
            schedule_id: None,
        };
        entry.check()?;
        Ok(entry)
    }

    /// The same as a run of the schedule `schedule_id` (§16).
    pub fn of_schedule(mut self, schedule_id: &str) -> Result<Entry, &'static str> {
        self.schedule_id = Some(schedule_id.to_owned());
        self.check()?;
        Ok(self)
    }

    fn check(&self) -> Result<(), &'static str> {
        if self.seq == 0 || self.seq > MAX_SAFE_INTEGER {
            return Err("seq");
        }
        if !is_uuid_v4(&self.id) {
            return Err("id");
        }
        if self.group_id.as_deref().is_some_and(|p| !is_uuid_v4(p)) {
            return Err("group_id");
        }
        if !principal_ok(&self.from.sender)
            || self
                .from
                .session
                .as_deref()
                .is_some_and(|s| !is_session_id(s))
        {
            return Err("from");
        }
        let to_ok = match &self.to {
            EntryTo::Astation => self.kind == Kind::Message,
            EntryTo::Host { host_id, sessions } => {
                let most = match self.kind {
                    Kind::Message => MAX_AGENTS,
                    Kind::Task => 1,
                };
                id_ok(host_id)
                    && sessions.len() <= most
                    && sessions.iter().all(|s| is_session_id(s))
                    && sessions
                        .iter()
                        .enumerate()
                        .all(|(i, s)| !sessions[..i].contains(s))
            }
        };
        if !to_ok {
            return Err("to");
        }
        check_state(
            Some(self.kind),
            self.status,
            self.reason.as_ref(),
            self.n,
            false,
        )?;
        if self.created_at > MAX_SAFE_INTEGER {
            return Err("created_at");
        }
        if self.changed_at > MAX_SAFE_INTEGER {
            return Err("changed_at");
        }
        // A run is a task, sent by a member device.
        let run_ok = self.schedule_id.as_deref().is_none_or(|id| {
            is_uuid_v4(id) && self.kind == Kind::Task && self.from.sender.starts_with("member:")
        });
        run_ok.then_some(()).ok_or("schedule_id")
    }

    /// The host's own sequence: each change of any entry takes the next
    /// number, and an entry carries that of its latest change.
    pub fn seq(&self) -> u64 {
        self.seq
    }
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn kind(&self) -> Kind {
        self.kind
    }
    /// None for an item with no group.
    pub fn group_id(&self) -> Option<&str> {
        self.group_id.as_deref()
    }
    pub fn from(&self) -> &EntryFrom {
        &self.from
    }
    pub fn to(&self) -> &EntryTo {
        &self.to
    }
    pub fn status(&self) -> Status {
        self.status
    }
    pub fn reason(&self) -> Option<&Reason> {
        self.reason.as_ref()
    }
    /// The newest counter this host has: 0 before the target's first
    /// receipt.
    pub fn n(&self) -> u64 {
        self.n
    }
    pub fn created_at(&self) -> u64 {
        self.created_at
    }
    pub fn changed_at(&self) -> u64 {
        self.changed_at
    }
    /// The schedule it is a run of; none for any other item.
    pub fn schedule_id(&self) -> Option<&str> {
        self.schedule_id.as_deref()
    }

    pub fn to_json(&self) -> Value {
        let mut from = json!({"sender": self.from.sender});
        if let Some(session) = &self.from.session {
            from["session"] = json!(session);
        }
        let to = match &self.to {
            EntryTo::Astation => json!({"astation": true}),
            EntryTo::Host { host_id, sessions } => {
                let mut to = json!({"host_id": host_id});
                if !sessions.is_empty() {
                    to["sessions"] = json!(sessions);
                }
                to
            }
        };
        let mut o = json!({
            "seq": self.seq,
            "id": self.id,
            "kind": self.kind.as_str(),
            "from": from,
            "to": to,
            "status": self.status.as_str(),
            "n": self.n,
            "created_at": self.created_at,
            "changed_at": self.changed_at,
        });
        if let Some(group_id) = &self.group_id {
            o["group_id"] = json!(group_id);
        }
        if let Some(reason) = &self.reason {
            o["reason"] = json!(reason.as_text());
        }
        if let Some(schedule_id) = &self.schedule_id {
            o["schedule_id"] = json!(schedule_id);
        }
        o
    }

    /// Reads one entry: exactly its members, no `null`, no empty
    /// `sessions`.
    pub fn read(value: &Value) -> Result<Entry, &'static str> {
        let o = object(
            value,
            &[
                "seq",
                "id",
                "kind",
                "from",
                "to",
                "status",
                "n",
                "created_at",
                "changed_at",
            ],
            &["group_id", "reason", "schedule_id"],
        )?;
        let from = object(&o["from"], &["sender"], &["session"]).map_err(|_| "from")?;
        let from = EntryFrom {
            sender: text(from, "sender").map_err(|_| "from")?.to_owned(),
            session: match from.get("session") {
                None => None,
                Some(session) => Some(session.as_str().ok_or("from")?.to_owned()),
            },
        };
        let to = if o["to"].get("astation").is_some() {
            let to = object(&o["to"], &["astation"], &[]).map_err(|_| "to")?;
            if to["astation"] != true {
                return Err("to");
            }
            EntryTo::Astation
        } else {
            let to = object(&o["to"], &["host_id"], &["sessions"]).map_err(|_| "to")?;
            let sessions = match to.get("sessions") {
                None => Vec::new(),
                Some(list) => list
                    .as_array()
                    .filter(|list| (1..=MAX_AGENTS).contains(&list.len()))
                    .and_then(|list| {
                        list.iter()
                            .map(|s| s.as_str().map(str::to_owned))
                            .collect::<Option<Vec<String>>>()
                    })
                    .ok_or("to")?,
            };
            EntryTo::Host {
                host_id: text(to, "host_id").map_err(|_| "to")?.to_owned(),
                sessions,
            }
        };
        let (status, reason, n) = read_state(o)?;
        let entry = Entry {
            seq: number(o, "seq")?,
            id: text(o, "id")?.to_owned(),
            kind: Kind::parse(text(o, "kind")?).ok_or("kind")?,
            group_id: match o.get("group_id") {
                None => None,
                Some(_) => Some(text(o, "group_id")?.to_owned()),
            },
            from,
            to,
            status,
            reason,
            n,
            created_at: number(o, "created_at")?,
            changed_at: number(o, "changed_at")?,
            schedule_id: match o.get("schedule_id") {
                None => None,
                Some(_) => Some(text(o, "schedule_id")?.to_owned()),
            },
        };
        entry.check()?;
        Ok(entry)
    }
}

/// One page of the activity list: at most 64 entries in ascending `seq`,
/// the next page's cursor `next` (never below the last entry's `seq`) and
/// whether more follows. Only [`Activity::new`] and [`Activity::read`] make
/// one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Activity {
    entries: Vec<Entry>,
    next: u64,
    more: bool,
}

impl Activity {
    pub fn new(entries: Vec<Entry>, next: u64, more: bool) -> Result<Activity, &'static str> {
        if entries.len() > MAX_ACTIVITY_ENTRIES
            || !entries.windows(2).all(|pair| pair[0].seq < pair[1].seq)
        {
            return Err("entries");
        }
        if next > MAX_SAFE_INTEGER || entries.last().is_some_and(|last| next < last.seq) {
            return Err("next");
        }
        Ok(Activity {
            entries,
            next,
            more,
        })
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }
    /// The cursor to ask the next page with (`after`).
    pub fn next(&self) -> u64 {
        self.next
    }
    pub fn more(&self) -> bool {
        self.more
    }

    /// Whether the page answers a list asked with `after` and
    /// `group_id`: every entry after the cursor and of that group, the
    /// next cursor never behind the one asked with, and ahead of it when
    /// more follows.
    pub fn follows(&self, after: u64, group_id: Option<&str>) -> bool {
        self.entries.first().is_none_or(|first| first.seq > after)
            && self.next >= after
            && (!self.more || self.next > after)
            && group_id.is_none_or(|p| self.entries.iter().all(|e| e.group_id() == Some(p)))
    }

    /// The page as a result's members but its `kind`.
    fn to_json(&self) -> Value {
        json!({
            "entries": self.entries.iter().map(Entry::to_json).collect::<Vec<_>>(),
            "next": self.next,
            "more": self.more,
        })
    }

    fn read(value: &Value) -> Result<Activity, &'static str> {
        let o = object(value, &["entries", "next", "more"], &[])?;
        let entries = o["entries"]
            .as_array()
            .filter(|list| list.len() <= MAX_ACTIVITY_ENTRIES)
            .ok_or("entries")?
            .iter()
            .map(Entry::read)
            .collect::<Result<Vec<Entry>, _>>()?;
        Activity::new(
            entries,
            number(o, "next")?,
            o["more"].as_bool().ok_or("more")?,
        )
    }
}

impl Serialize for Activity {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_json().serialize(serializer)
    }
}

impl<'de> serde::Deserialize<'de> for Activity {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Activity, D::Error> {
        let value = Value::deserialize(deserializer)?;
        Activity::read(&value).map_err(serde::de::Error::custom)
    }
}

/// What a `host_work_result` answers one of the requests with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResultBody {
    /// `{"kind":"item","item":{…}}`: an item's status (§4.2).
    Item(Item),
    /// `{"kind":"activity","entries","next","more"}`: a page (§12).
    Activity(Activity),
    /// `{"kind":"schedules","schedules":[…]}`: every schedule (§16.5).
    Schedules(Vec<Schedule>),
    /// `{"kind":"schedule","schedule","text"?,"runs"?}`: one schedule.
    Schedule(Box<ScheduleAnswer>),
}

impl ResultBody {
    pub fn to_json(&self) -> Value {
        match self {
            ResultBody::Item(item) => json!({"kind": "item", "item": item.to_json()}),
            ResultBody::Activity(page) => {
                let mut page = page.to_json();
                page["kind"] = json!("activity");
                page
            }
            ResultBody::Schedules(list) => json!({"kind": "schedules", "schedules": list}),
            ResultBody::Schedule(answer) => {
                let mut answer = answer.to_json();
                answer["kind"] = json!("schedule");
                answer
            }
        }
    }

    /// Reads a `result`: by its `kind`, exactly that kind's members.
    pub fn read(value: &Value) -> Result<ResultBody, &'static str> {
        match value.get("kind").and_then(Value::as_str) {
            Some("item") => {
                let o = object(value, &["kind", "item"], &[])?;
                Item::read(&o["item"]).map(ResultBody::Item)
            }
            Some("activity") => {
                let mut page = value.clone();
                page.as_object_mut().map(|page| page.remove("kind"));
                Activity::read(&page).map(ResultBody::Activity)
            }
            Some("schedules") => {
                let o = object(value, &["kind", "schedules"], &[])?;
                read_list(&o["schedules"]).map(ResultBody::Schedules)
            }
            Some("schedule") => {
                let mut answer = value.clone();
                answer.as_object_mut().map(|answer| answer.remove("kind"));
                ScheduleAnswer::read(&answer).map(|a| ResultBody::Schedule(Box::new(a)))
            }
            _ => Err("kind"),
        }
    }
}

/// A `host_work_result` that answers one of the requests: host work's result
/// message (host-work-v1 §7) with a [`ResultBody`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub id: String,
    pub re: String,
    pub host: HostTarget,
    pub attachment_gen: String,
    pub channel_id: String,
    pub result: ResultBody,
}

impl Response {
    /// Reads a result's `data`: exactly its eight members, bound as host
    /// work's results are.
    pub fn from_data(value: &Value) -> Result<Response, &'static str> {
        let o = object(
            value,
            &[
                "v",
                "op",
                "id",
                "re",
                "host",
                "attachment_gen",
                "channel_id",
                "result",
            ],
            &[],
        )
        .map_err(|_| "invalid host work result")?;
        let host: HostTarget =
            serde_json::from_value(o["host"].clone()).map_err(|_| "invalid host work result")?;
        let field = |key| text(o, key).map_err(|_| "invalid host work result");
        let response = Response {
            id: field("id")?.to_owned(),
            re: field("re")?.to_owned(),
            attachment_gen: field("attachment_gen")?.to_owned(),
            channel_id: field("channel_id")?.to_owned(),
            result: ResultBody::read(&o["result"])?,
            host,
        };
        if o["v"] != 1
            || o["op"] != "host_work_result"
            || !is_uuid_v4(&response.id)
            || !is_uuid_v4(&response.re)
            || !response.host.valid()
            || serde_json::to_value(&response.host).ok().as_ref() != Some(&o["host"])
            || !is_uuid_v4(&response.attachment_gen)
            || response.channel_id.is_empty()
        {
            return Err("invalid host work result");
        }
        Ok(response)
    }

    /// Whether it answers `request`: its `re` and host; then the item or the
    /// schedule the request names ([`Item::answers`],
    /// [`ScheduleAnswer::answers`]), or a page that follows the cursor and
    /// the group asked for a list.
    pub fn answers(&self, request: &Request) -> bool {
        if self.re != request.id() || &self.host != request.host() {
            return false;
        }
        match (&self.result, request) {
            (ResultBody::Item(item), _) => item.answers(request),
            (
                ResultBody::Activity(page),
                Request::ActivityList {
                    group_id, after, ..
                },
            ) => page.follows(*after, group_id.as_deref()),
            (ResultBody::Schedules(_), Request::ScheduleList { .. }) => true,
            (ResultBody::Schedule(answer), request) => answer.answers(request),
            _ => false,
        }
    }

    /// The `session` message.
    pub fn to_json(&self) -> Value {
        json!({"type": "session", "data": {
            "v": 1,
            "op": "host_work_result",
            "id": self.id,
            "re": self.re,
            "host": self.host,
            "attachment_gen": self.attachment_gen,
            "channel_id": self.channel_id,
            "result": self.result.to_json(),
        }})
    }
}

/// The unsolicited `activity_changed {entry}` (§12): after an
/// `activity_list`, the host sends that channel one for every later change
/// the request's `group_id` admits. A `session` message of exactly `v` 1,
/// `op`, a fresh UUID v4 `id` and the entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivityChanged {
    pub id: String,
    pub entry: Entry,
}

impl ActivityChanged {
    pub fn from_data(value: &Value) -> Result<ActivityChanged, &'static str> {
        let o = object(value, &["v", "op", "id", "entry"], &[])
            .map_err(|_| "invalid activity_changed")?;
        let id = text(o, "id").map_err(|_| "invalid activity_changed")?;
        if o["v"] != 1 || o["op"] != "activity_changed" || !is_uuid_v4(id) {
            return Err("invalid activity_changed");
        }
        Ok(ActivityChanged {
            id: id.to_owned(),
            entry: Entry::read(&o["entry"])?,
        })
    }

    /// The `session` message.
    pub fn to_json(&self) -> Value {
        json!({"type": "session", "data": {
            "v": 1,
            "op": "activity_changed",
            "id": self.id,
            "entry": self.entry.to_json(),
        }})
    }
}
