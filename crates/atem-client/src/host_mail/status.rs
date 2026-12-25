//! What an `atem-result`'s status says of an item (host-work-v1 §11.5):
//! one recipient, whose id is the item's id, and how far its task is.
use serde::{Deserialize, Serialize};

use crate::canonical::MAX_SAFE_INTEGER;
use crate::session::host_work::{ContextKind, MAX_DETAIL_BYTES, WorkState, WorkStatus, result_id};
use crate::session::wire::{is_digest, is_opaque_id, is_uuid_v4};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum Delivery {
    /// The receiving host didn't take it.
    Refused { code: String },
    /// Its task there.
    Work { work: WorkProgress },
}

/// A result by reference, never a copy of it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextReference {
    pub kind: ContextKind,
    pub id: String,
    pub version: u64,
    pub digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkProgress {
    pub task_id: String,
    pub receipt_id: String,
    pub state: WorkState,
    pub detail: String,
    pub result: Option<ContextReference>,
}

impl From<&WorkStatus> for WorkProgress {
    fn from(work: &WorkStatus) -> Self {
        Self {
            task_id: work.task_id.clone(),
            receipt_id: work.receipt_id.clone(),
            state: work.state,
            detail: work.detail.clone(),
            result: work.result.as_ref().map(|r| ContextReference {
                kind: r.kind,
                id: r.id.clone(),
                version: r.version,
                digest: r.digest.clone(),
            }),
        }
    }
}

impl WorkProgress {
    /// Its forms, and a `result` reference exactly when completed: a
    /// `result` one names only the task's own reply (`result:<result_id>`).
    fn valid(&self) -> bool {
        is_uuid_v4(&self.task_id)
            && is_uuid_v4(&self.receipt_id)
            && self.detail.len() <= MAX_DETAIL_BYTES
            && self.result.as_ref().is_none_or(|r| {
                is_opaque_id(&r.id)
                    && r.version > 0
                    && r.version <= MAX_SAFE_INTEGER
                    && is_digest(&r.digest)
                    && (r.kind != ContextKind::Result
                        || r.id == format!("result:{}", result_id(&self.task_id)))
            })
            && (self.state == WorkState::Completed) == self.result.is_some()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecipientReceipt {
    pub recipient_id: String,
    pub delivery: Delivery,
}

/// The one receipt of the item `id`: its recipient and its task are the
/// item's id.
pub fn receipt_valid(id: &str, recipients: &[RecipientReceipt]) -> bool {
    let [receipt] = recipients else {
        return false;
    };
    is_uuid_v4(id)
        && receipt.recipient_id == id
        && match &receipt.delivery {
            Delivery::Refused { code } => matches!(code.as_str(), "forbidden" | "stale_target"),
            Delivery::Work { work } => work.task_id == id && work.valid(),
        }
}
