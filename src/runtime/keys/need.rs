//! When this host asks the managers for what it lacks (K rotation v2,
//! e2e-encryption.md "K rotation v2 (#234)", "The `key_needed` push hint";
//! Atem's reading R-14), as a pure function of what counts on the host (the
//! cred agent's [`KeyStatus`]), whether Atem's link carries relay messages,
//! and whether the host serves (a pinned list neither frozen nor held):
//!
//! - a need (`grant`, `state`, `on`, for the current kid) opens an
//!   episode: a fresh `need_id`, 15 minutes from `created_at`, its first
//!   hints signed then; only while the link carries relay messages (the
//!   relay refuses an open hint first seen more than 120 s from its
//!   `created_at`), so a need that comes while the link is down waits for
//!   it;
//! - while the need lasts, the next episode starts as the previous window
//!   ends, back to back, so a manager coming online always finds a live
//!   hint; a window ending is not resolved;
//! - a need that ends is resolved once: `applied` when what it asked for
//!   arrived (the same kid, a later need or none), `ended` otherwise (the
//!   kid changed, the host stopped serving: removed, frozen, held, locked);
//! - while the agent can't be read nothing changes.
use atem_client::account_key::{KeyNeed, KeyStatus};
use atem_client::push::{KeyPlain, KeyReason, MAX_HINT_LIFETIME_MS};

/// What the tracker reads each pass.
#[derive(Debug, Clone, Default)]
pub struct NeedFacts {
    /// What counts on the host (`None`: the cred agent couldn't be read).
    pub status: Option<KeyStatus>,
    /// Atem's link carries relay messages now.
    pub link_up: bool,
    /// The host serves: a pinned device list, neither frozen nor held.
    pub serving: bool,
}

/// What to do with the hints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NeedAction {
    /// Open an episode: sign and send its hints now.
    Open {
        need_id: String,
        plain: KeyPlain,
        created_at: u64,
    },
    /// Resolve these episodes (`reason`).
    Close {
        need_ids: Vec<String>,
        reason: KeyReason,
    },
}

/// The open episode.
#[derive(Debug, Clone)]
struct Episode {
    need_id: String,
    kid: String,
    need: KeyNeed,
    expires_at: u64,
}

/// How long after an episode that couldn't be opened (push suppressed, no
/// room) the tracker tries again.
pub const RETRY_MS: u64 = 60_000;

/// The episodes of this host's need (the module docs).
#[derive(Debug, Default)]
pub struct NeedTracker {
    current: Option<Episode>,
    /// An episode that couldn't be opened is tried again from here.
    retry_at: Option<u64>,
}

impl NeedTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// The open episode's `need_id`, kid and need (tests).
    #[cfg(test)]
    pub fn current(&self) -> Option<(&str, &str, KeyNeed)> {
        self.current
            .as_ref()
            .map(|e| (e.need_id.as_str(), e.kid.as_str(), e.need))
    }

    /// One pass at `now` (the host's wall clock, ms).
    pub fn step(&mut self, facts: &NeedFacts, now: u64) -> Vec<NeedAction> {
        let Some(status) = &facts.status else {
            // The agent couldn't be read: nothing changes.
            return Vec::new();
        };
        let wanted = facts
            .serving
            .then(|| status.need.zip(status.current_kid.clone()))
            .flatten();
        let mut actions = Vec::new();
        if let Some(episode) = &self.current
            && wanted
                .as_ref()
                .is_none_or(|(need, kid)| *need != episode.need || *kid != episode.kid)
        {
            let reason = match &wanted {
                // The same kid, and the need moved on (or none is left):
                // what it asked for arrived.
                Some((need, kid)) if *kid == episode.kid && *need > episode.need => {
                    KeyReason::Applied
                }
                None if facts.serving
                    && !status.locked
                    && status.current_kid.as_deref() == Some(episode.kid.as_str()) =>
                {
                    KeyReason::Applied
                }
                _ => KeyReason::Ended,
            };
            actions.push(NeedAction::Close {
                need_ids: vec![episode.need_id.clone()],
                reason,
            });
            self.current = None;
            self.retry_at = None;
        }
        let Some((need, kid)) = wanted else {
            return actions;
        };
        // The window ended: the next episode, back to back (a window's end
        // isn't resolved).
        if self
            .current
            .as_ref()
            .is_some_and(|episode| now >= episode.expires_at)
        {
            self.current = None;
        }
        if self.current.is_none() && facts.link_up && self.retry_at.is_none_or(|at| now >= at) {
            let need_id = uuid::Uuid::new_v4().to_string();
            self.current = Some(Episode {
                need_id: need_id.clone(),
                kid: kid.clone(),
                need,
                expires_at: now.saturating_add(MAX_HINT_LIFETIME_MS),
            });
            self.retry_at = None;
            actions.push(NeedAction::Open {
                need_id,
                plain: KeyPlain { kid, need },
                created_at: now,
            });
        }
        actions
    }

    /// The episode `need_id` couldn't be opened (no hint went out): it is
    /// forgotten, and the next tried at `now` + [`RETRY_MS`].
    pub fn not_opened(&mut self, need_id: &str, now: u64) {
        if self
            .current
            .as_ref()
            .is_some_and(|episode| episode.need_id == need_id)
        {
            self.current = None;
            self.retry_at = Some(now.saturating_add(RETRY_MS));
        }
    }
}

#[cfg(test)]
#[path = "need_tests.rs"]
mod tests;
