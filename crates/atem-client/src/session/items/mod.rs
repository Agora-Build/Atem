//! Items of v0.20.0 (designs/messages-and-tasks.md): one kind of item, a
//! message or a task, with one set of statuses. This module is the one
//! definition of what an item's status is on the wire: the kinds and the
//! eight statuses (§1, §5) and the reasons beside them (§6, [`Reason`]).
//!
//! Nothing in the runtime uses it yet: today's Task, Message, envelope and
//! result plaintexts are unchanged.

mod reason;

pub use reason::{MAX_REASON_BYTES, Reason};

/// What an item is (§1): a task asks for a result, a message doesn't.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
    /// The target host opened it and checked the sender and the project.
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

    /// Completed and Cancelled: nothing follows them.
    pub const fn is_final(self) -> bool {
        matches!(self, Status::Completed | Status::Cancelled)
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
