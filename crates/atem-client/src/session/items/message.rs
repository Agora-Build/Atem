//! The Message a member device or a service publishes over a channel
//! (designs/messages-and-tasks.md §4.2).

use serde::{Deserialize, Serialize};

use super::{Content, Target};
use crate::canonical::MAX_SAFE_INTEGER;
use crate::membership::entry::id_ok;
use crate::session::host_work::{ContextSnapshot, HostTarget, MAX_LIFETIME_MS};
use crate::session::wire::is_uuid_v4;

/// `message_publish`'s `message`: `message_id` is the item's id.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Message {
    pub message_id: String,
    pub workflow_id: String,
    /// `member:<device_id>` or `service:<id>`: the channel's own principal,
    /// which the host checks.
    pub sender: String,
    /// The item's times: its expiry after its creation, at most 24 hours
    /// later.
    pub created_at: u64,
    pub expires_at: u64,
    /// One session named directly, or an address the host resolves.
    pub target: Target,
    pub text: String,
    pub context: Vec<ContextSnapshot>,
}

impl Message {
    /// Every field within its rule: its target on `host`, its text and
    /// context as [`Content::valid`] says.
    pub fn valid(&self, host: &HostTarget) -> bool {
        is_uuid_v4(&self.message_id)
            && is_uuid_v4(&self.workflow_id)
            && ["member:", "service:"]
                .iter()
                .any(|form| self.sender.strip_prefix(form).is_some_and(id_ok))
            && self.expires_at <= MAX_SAFE_INTEGER
            && self.created_at < self.expires_at
            && self.expires_at - self.created_at <= MAX_LIFETIME_MS
            && self.target.host() == host
            && self.content().valid()
    }

    /// Its text and context.
    fn content(&self) -> Content {
        Content {
            text: self.text.clone(),
            context: self.context.clone(),
            from_session: None,
        }
    }
}
