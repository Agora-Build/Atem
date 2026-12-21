//! K rotation v2 in the bridge (`runtime::keys`: the module docs). Each
//! pass, after the unlock carrier's and before the relay flush: the
//! custodians' `key_get` and `key_put` handed to the carrier (answered once
//! the cred agent judged them, off the pass), what counts read again when
//! the committed head moved (a reconcile) and every `REFRESH_MS`, a
//! migration started when one is due, and the `key_needed` hints opened and
//! closed (`need::NeedTracker`). While no list is pinned the welcome
//! doesn't list `host.keys` and nothing here runs.
use super::*;
use crate::runtime::keys::carrier::Done;
use crate::runtime::keys::need::{NeedAction, NeedFacts};
use crate::runtime::keys::{REFRESH_MS, log as keys_log};

impl HostBridge {
    /// Whether the host serves for its keys: a pinned list (paired), neither
    /// frozen, faulted nor held.
    fn keys_serving(&self) -> bool {
        self.custody_list()
            && self
                .membership
                .as_ref()
                .is_some_and(|m| !m.is_frozen() && m.faulted().is_none() && m.held().is_none())
    }

    /// `atem status`'s `Memory key:` line (K rotation v2): while a list is
    /// pinned, what the cred agent last said counts, with the custodians the
    /// open episode asked and how the migration's last pass ended without a
    /// report (failed, or held plain rows); `unknown` and why while the
    /// agent can't be read (review 2 of PR B, I2, I3).
    pub fn keys_status(&self) -> Option<String> {
        use crate::runtime::keys::{MIGRATION_RETRY_MS, PassFailure, PassNote};
        if !self.custody_list() {
            return None;
        }
        let now = host_now().wall_ms;
        let retry_in = |at: u64| at.saturating_add(MIGRATION_RETRY_MS).saturating_sub(now);
        Some(match (&self.keys.report, &self.keys.unreadable) {
            (_, Some(why)) => crate::runtime::keys::unread_line(why),
            (Some(report), None) => {
                let migration = &self.keys.migration;
                let note = report.status.current_kid.as_deref().and_then(|kid| {
                    migration
                        .failure(kid)
                        .map(|(at, why)| {
                            PassNote::Failed(PassFailure {
                                ago_ms: now.saturating_sub(at),
                                why,
                                retry_in_ms: retry_in(at),
                                held: migration.held(kid).map(|(_, held)| held),
                            })
                        })
                        .or_else(|| {
                            migration.held(kid).map(|(at, held)| PassNote::Held {
                                held,
                                retry_in_ms: retry_in(at),
                            })
                        })
                });
                crate::runtime::keys::status_line(&report.status, Some(self.keys.asked.len()), note)
            }
            (None, None) => crate::runtime::keys::STATUS_NOT_READ.to_string(),
        })
    }

    /// Whether an open key need would be cut short by the idle exit (review
    /// 2 of PR B, I4): the host lacks the current kid's `K` or a state, a
    /// manager's `on` is asked for, or a migration isn't reported yet (due,
    /// running, or tried again after a failure). The server holds the exit
    /// then, for a bounded time, as custody's. Never on a status the agent
    /// can't give now (re-review of PR B, M-1: no agent, a damaged book, a
    /// failed read: no need, and `Memory key:` says why), nor while the
    /// last pass held plain rows for the owner's decision (nothing the
    /// runtime does moves that).
    pub fn keys_holds_runtime(&self) -> bool {
        if !self.keys_serving() || self.keys.unreadable.is_some() {
            return false;
        }
        self.keys.migration.is_running()
            || self.keys.report.as_ref().is_some_and(|report| {
                let status = &report.status;
                let for_owner = status
                    .current_kid
                    .as_deref()
                    .is_some_and(|kid| self.keys.migration.held(kid).is_some());
                // A migration not reported yet (due now, or again after a
                // failure) holds it too.
                !status.locked
                    && (status.need.is_some()
                        || (status.state == Some(atem_client::account_key::KeyMode::Enabling)
                            && report.migration.is_none()
                            && !for_owner))
            })
    }

    /// The keys pass (the module docs).
    pub(in crate::runtime::host_bridge) fn keys_pass(&mut self) {
        let pinned = self.custody_list();
        let calls = self.r9.take_keys_calls();
        if !pinned && calls.is_empty() && self.keys.carrier.idle() {
            return;
        }
        let host = host_now();
        for call in calls {
            self.keys.carrier.call(call);
        }
        let head = self.membership.as_ref().map(|m| m.head());
        if pinned {
            let moved = head != self.keys.read_at;
            if moved || host.wall_ms >= self.keys.next_refresh {
                self.keys
                    .carrier
                    .refresh(moved && self.keys.read_at.is_some());
                self.keys.read_at = head;
                self.keys.next_refresh = host.wall_ms.saturating_add(REFRESH_MS);
            }
        }
        for done in self.keys.carrier.poll() {
            match done {
                Done::Answered(reply, report) => {
                    self.r9
                        .keys_reply(&reply.attachment, &reply.bytes, host.mono_ms);
                    if let Some(report) = report {
                        self.keys.report = Some(report);
                        self.keys.unreadable = None;
                    }
                }
                Done::Status(Ok(report)) => {
                    self.keys.report = Some(report);
                    self.keys.unreadable = None;
                }
                Done::Status(Err(why)) => {
                    if self.keys.unreadable.as_ref() != Some(&why) {
                        keys_log(&format!(
                            "what counts couldn't be read ({})",
                            crate::runtime::keys::unread_line(&why)
                        ));
                    }
                    self.keys.unreadable = Some(why);
                }
            }
        }
        if !pinned {
            return;
        }
        // A migration that ended: what counts is read again (its report
        // makes the need `on`), and what it held without one goes into the
        // next `key_info`s (R-20).
        if self.keys.migration.poll(host.wall_ms).is_some() {
            let held = self.keys.report.as_ref().and_then(|report| {
                let kid = report.status.current_kid.clone()?;
                let (_, held) = self.keys.migration.held(&kid)?;
                Some((kid, held))
            });
            self.keys.carrier.set_held_plain(held);
            self.keys.carrier.refresh(false);
        }
        if let Some(report) = &self.keys.report
            && self.keys_serving()
            && let Some(due) = self.keys.migration.due(report, host.wall_ms)
        {
            self.keys.migration.start(due, report);
        }
        // No agent running counts as locked (review 2 of PR B, M3): the
        // open episode ends, as custody reads an absent agent; any other
        // failure changes nothing.
        let status = match &self.keys.unreadable {
            None => self
                .keys
                .report
                .as_ref()
                .map(|report| report.status.clone()),
            Some(crate::runtime::keys::carrier::Unread::NoAgent) => {
                self.keys.report.as_ref().map(|report| {
                    let mut status = report.status.clone();
                    status.locked = true;
                    status.need = None;
                    status.held.clear();
                    status.lacking = None;
                    status
                })
            }
            Some(_) => None,
        };
        // Push's own suppression (a halted journal, the recovery wait)
        // opens no episode either (review 2 of PR B, M2).
        let suppressed = self.r9_call(|r9, parts| r9.key_hints_suppressed(parts));
        let facts = NeedFacts {
            status,
            link_up: self.r9_link.is_some() && self.r9.relay_up(),
            serving: self.keys_serving() && suppressed.is_none(),
        };
        for action in self.keys.tracker.step(&facts, host.wall_ms) {
            match action {
                NeedAction::Open {
                    need_id,
                    plain,
                    created_at,
                } => {
                    let opened = self.r9_call(|r9, parts| {
                        r9.key_need_opened(&need_id, created_at, plain, parts)
                    });
                    match opened {
                        Ok(custodians) => self.keys.asked = custodians,
                        Err(why) => {
                            keys_log(&format!("no key_needed hint ({why}); tried again later"));
                            self.keys.tracker.not_opened(&need_id, host.wall_ms);
                            self.keys.asked.clear();
                        }
                    }
                }
                NeedAction::Close { need_ids, reason } => {
                    self.r9_call(|r9, parts| r9.key_need_closed(&need_ids, reason, parts));
                    self.keys.asked.clear();
                }
            }
        }
        for (_, custodians) in self.r9.take_key_hinted() {
            for custodian in custodians {
                if !self.keys.asked.contains(&custodian) {
                    self.keys.asked.push(custodian);
                }
            }
        }
    }
}
