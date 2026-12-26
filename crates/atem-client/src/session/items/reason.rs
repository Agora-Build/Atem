//! An item's reason (designs/messages-and-tasks.md §6): a contract text
//! beside a status, matched exactly, its parts in `<…>` varying.

use super::{MAX_AGENTS, Status};
use crate::identity::atem_id_ok;
use crate::membership::projects::Project;
use crate::session::wire::is_session_id;

/// A reason's bound: the `task_status` hint detail's.
pub const MAX_REASON_BYTES: usize = crate::push::MAX_TASK_DETAIL_BYTES;

/// Why an item has its status, or what it waits for. Every row of §6's
/// table is one variant, tied to its status ([`Reason::status`]); a text
/// that isn't in the table is [`Reason::Unknown`], which only a reader
/// makes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reason {
    /// Relayed, `<host> is offline`: the target host, by its host id
    /// ([`atem_id_ok`]), has no link to Station.
    HostOffline { host: String },
    /// Delivered, `no agent running`.
    NoAgentRunning,
    /// Delivered, `agent not ready`.
    AgentNotReady,
    /// Delivered, `agent working`.
    AgentWorking,
    /// Delivered, `host not ready`.
    HostNotReady,
    /// Delivered, `waiting for attachments`.
    WaitingForAttachments,
    /// Delivered, `sender on hold`.
    SenderOnHold,
    /// Delivered, `taken by <k> of <n> agents`: a message for `n` agents on
    /// this host, `k` of which took it (`k` below `n`, `n` at most 32).
    TakenBy { k: u32, n: u32 },
    /// Paused, the turn alive, `waiting for approval`.
    WaitingForApproval,
    /// Paused, the turn alive, `waiting for an answer`.
    WaitingForAnAnswer,
    /// Paused, the turn over, `interrupted`.
    Interrupted,
    /// Paused, the turn over, `failed`.
    Failed,
    /// Paused, the turn over, `needs a decision`.
    NeedsADecision,
    /// Paused, the turn over, `answer not read`.
    AnswerNotRead,
    /// Cancelled, `by sender`.
    BySender,
    /// Cancelled, `by owner`.
    ByOwner,
    /// Cancelled, `expired`.
    Expired,
    /// Cancelled, `no decision`.
    NoDecision,
    /// Cancelled, `several agents match: <session ids>`: at least two
    /// session ids, ascending, `, ` between them, as many as fit
    /// ([`Reason::several_agents_match`]).
    SeveralAgentsMatch { sessions: Vec<String> },
    /// Cancelled, `sender left the project`.
    SenderLeftTheProject,
    /// Cancelled, `messaging off`.
    MessagingOff,
    /// Cancelled, `sender removed`.
    SenderRemoved,
    /// Cancelled, `not accepted`.
    NotAccepted,
    /// A text the table doesn't hold beside its status, kept as read. No
    /// builder takes one.
    Unknown { text: String },
}

impl Reason {
    /// The reasons whose text has no varying part, in the table's order.
    pub const FIXED: [Reason; 20] = [
        Reason::NoAgentRunning,
        Reason::AgentNotReady,
        Reason::AgentWorking,
        Reason::HostNotReady,
        Reason::WaitingForAttachments,
        Reason::SenderOnHold,
        Reason::WaitingForApproval,
        Reason::WaitingForAnAnswer,
        Reason::Interrupted,
        Reason::Failed,
        Reason::NeedsADecision,
        Reason::AnswerNotRead,
        Reason::BySender,
        Reason::ByOwner,
        Reason::Expired,
        Reason::NoDecision,
        Reason::SenderLeftTheProject,
        Reason::MessagingOff,
        Reason::SenderRemoved,
        Reason::NotAccepted,
    ];

    /// The reason's name in code and in the vectors, never on the wire.
    pub const fn name(&self) -> &'static str {
        match self {
            Reason::HostOffline { .. } => "host_offline",
            Reason::NoAgentRunning => "no_agent_running",
            Reason::AgentNotReady => "agent_not_ready",
            Reason::AgentWorking => "agent_working",
            Reason::HostNotReady => "host_not_ready",
            Reason::WaitingForAttachments => "waiting_for_attachments",
            Reason::SenderOnHold => "sender_on_hold",
            Reason::TakenBy { .. } => "taken_by",
            Reason::WaitingForApproval => "waiting_for_approval",
            Reason::WaitingForAnAnswer => "waiting_for_an_answer",
            Reason::Interrupted => "interrupted",
            Reason::Failed => "failed",
            Reason::NeedsADecision => "needs_a_decision",
            Reason::AnswerNotRead => "answer_not_read",
            Reason::BySender => "by_sender",
            Reason::ByOwner => "by_owner",
            Reason::Expired => "expired",
            Reason::NoDecision => "no_decision",
            Reason::SeveralAgentsMatch { .. } => "several_agents_match",
            Reason::SenderLeftTheProject => "sender_left_the_project",
            Reason::MessagingOff => "messaging_off",
            Reason::SenderRemoved => "sender_removed",
            Reason::NotAccepted => "not_accepted",
            Reason::Unknown { .. } => "unknown",
        }
    }

    /// The status the table ties the reason to; none for an unknown one.
    pub const fn status(&self) -> Option<Status> {
        Some(match self {
            Reason::HostOffline { .. } => Status::Relayed,
            Reason::NoAgentRunning
            | Reason::AgentNotReady
            | Reason::AgentWorking
            | Reason::HostNotReady
            | Reason::WaitingForAttachments
            | Reason::SenderOnHold
            | Reason::TakenBy { .. } => Status::Delivered,
            Reason::WaitingForApproval
            | Reason::WaitingForAnAnswer
            | Reason::Interrupted
            | Reason::Failed
            | Reason::NeedsADecision
            | Reason::AnswerNotRead => Status::Paused,
            Reason::BySender
            | Reason::ByOwner
            | Reason::Expired
            | Reason::NoDecision
            | Reason::SeveralAgentsMatch { .. }
            | Reason::SenderLeftTheProject
            | Reason::MessagingOff
            | Reason::SenderRemoved
            | Reason::NotAccepted => Status::Cancelled,
            Reason::Unknown { .. } => return None,
        })
    }

    /// For a Paused task's reason, which of the two ways it is paused (§9):
    /// `false` while its turn is alive and waits for a person, `true` once
    /// the turn is over and a person decides. None for any other reason.
    pub const fn turn_over(&self) -> Option<bool> {
        match self {
            Reason::WaitingForApproval | Reason::WaitingForAnAnswer => Some(false),
            Reason::Interrupted
            | Reason::Failed
            | Reason::NeedsADecision
            | Reason::AnswerNotRead => Some(true),
            _ => None,
        }
    }

    /// Why the hosts `a` and `b` may not send to each other under
    /// `project`, a project as a device list holds it (none: it is
    /// removed); none when they may (§2, §10).
    pub fn of_project(project: Option<&Project>, a: &str, b: &str) -> Option<Reason> {
        let Some(project) = project.filter(|p| p.messaging) else {
            return Some(Reason::MessagingOff);
        };
        let holds = |host: &str| project.hosts.iter().any(|h| h == host);
        (!holds(a) || !holds(b)).then_some(Reason::SenderLeftTheProject)
    }

    const fn fixed_text(&self) -> &'static str {
        match self {
            Reason::NoAgentRunning => "no agent running",
            Reason::AgentNotReady => "agent not ready",
            Reason::AgentWorking => "agent working",
            Reason::HostNotReady => "host not ready",
            Reason::WaitingForAttachments => "waiting for attachments",
            Reason::SenderOnHold => "sender on hold",
            Reason::WaitingForApproval => "waiting for approval",
            Reason::WaitingForAnAnswer => "waiting for an answer",
            Reason::Interrupted => "interrupted",
            Reason::Failed => "failed",
            Reason::NeedsADecision => "needs a decision",
            Reason::AnswerNotRead => "answer not read",
            Reason::BySender => "by sender",
            Reason::ByOwner => "by owner",
            Reason::Expired => "expired",
            Reason::NoDecision => "no decision",
            Reason::SenderLeftTheProject => "sender left the project",
            Reason::MessagingOff => "messaging off",
            Reason::SenderRemoved => "sender removed",
            Reason::NotAccepted => "not accepted",
            _ => "",
        }
    }

    /// The contract text.
    pub fn as_text(&self) -> String {
        match self {
            Reason::HostOffline { host } => format!("{host}{OFFLINE}"),
            Reason::TakenBy { k, n } => format!("{TAKEN_BY}{k}{OF}{n}{AGENTS}"),
            Reason::SeveralAgentsMatch { sessions } => {
                format!("{SEVERAL}{}", sessions.join(", "))
            }
            Reason::Unknown { text } => text.clone(),
            fixed => fixed.fixed_text().to_owned(),
        }
    }

    /// Reads the reason `text` beside `status`. None for a text that is
    /// empty (a status with no reason carries no `reason`) or breaks the
    /// hint detail's rules ([`crate::push::task_detail_ok`]: at most 256
    /// bytes, no control or format character). Any other text reads: the
    /// table's reason when the table ties that text to `status`, else
    /// [`Reason::Unknown`] with the text, so a reader never refuses a
    /// status for a reason it doesn't know.
    pub fn parse(status: Status, text: &str) -> Option<Reason> {
        if text.is_empty() || !crate::push::task_detail_ok(text) {
            return None;
        }
        let known = Self::known(text).filter(|r| r.status() == Some(status));
        Some(known.unwrap_or_else(|| Reason::Unknown {
            text: text.to_owned(),
        }))
    }

    /// The table's reason with exactly this text, if any.
    fn known(text: &str) -> Option<Reason> {
        if let Some(fixed) = Self::FIXED.iter().find(|r| r.fixed_text() == text) {
            return Some(fixed.clone());
        }
        if let Some(host) = text.strip_suffix(OFFLINE) {
            return atem_id_ok(host).then(|| Reason::HostOffline {
                host: host.to_owned(),
            });
        }
        if let Some(counts) = text
            .strip_prefix(TAKEN_BY)
            .and_then(|t| t.strip_suffix(AGENTS))
        {
            let (k, n) = counts.split_once(OF)?;
            let (k, n) = (count(k)?, count(n)?);
            return (k < n && n as usize <= MAX_AGENTS).then_some(Reason::TakenBy { k, n });
        }
        if let Some(ids) = text.strip_prefix(SEVERAL) {
            let sessions: Vec<String> = ids.split(", ").map(str::to_owned).collect();
            let ok = sessions.len() >= 2
                && sessions.iter().all(|s| is_session_id(s))
                && sessions.windows(2).all(|w| w[0] < w[1]);
            return ok.then_some(Reason::SeveralAgentsMatch { sessions });
        }
        None
    }

    /// Whether the reason reads back as itself beside `status`: the one
    /// rule of what a status may carry, for readers and builders.
    pub fn beside(&self, status: Status) -> bool {
        Self::parse(status, &self.as_text()).as_ref() == Some(self)
    }

    /// `several agents match: <session ids>` for the agents a task's target
    /// matched: their ids ascending, each once, as many as fit in the
    /// reason's 256 bytes (13). None with fewer than two session ids, or
    /// one that isn't a session id.
    pub fn several_agents_match(sessions: &[String]) -> Option<Reason> {
        let mut sessions = sessions.to_vec();
        sessions.sort();
        sessions.dedup();
        if sessions.len() < 2 || !sessions.iter().all(|s| is_session_id(s)) {
            return None;
        }
        sessions.truncate((MAX_REASON_BYTES - SEVERAL.len() + 2) / (SESSION_ID_BYTES + 2));
        Some(Reason::SeveralAgentsMatch { sessions })
    }
}

const OFFLINE: &str = " is offline";
const TAKEN_BY: &str = "taken by ";
const OF: &str = " of ";
const AGENTS: &str = " agents";
const SEVERAL: &str = "several agents match: ";
/// `ses-` and 12 characters.
const SESSION_ID_BYTES: usize = 16;

/// A count as the texts write it: decimal digits, no leading zero.
fn count(text: &str) -> Option<u32> {
    let plain = !text.is_empty()
        && text.len() <= 2
        && text.bytes().all(|b| b.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    plain.then(|| text.parse().ok()).flatten()
}
