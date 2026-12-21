//! Sealed push hints and seen on the host (atem-session-v1.md §R9.9).
//!
//! An r9 host never sends tool or summary in clear (the r8 `push_approval`
//! and `push_resolved` are gone). For each approval it signs, with its
//! `host_channel_key`, one **open** hint per recipient (every native
//! member with `control` at its head, `push::recipients`), the tool and
//! summary HPKE-sealed to that member's `enc_key`, and later one
//! **resolved** hint; a native device that saw the card makes it sign one
//! **seen**. Everything goes to the relay over Atem's link as
//! `{"type":"relay","op":"push_hint","hints":[…]}` /
//! `{"type":"relay","op":"push_seen","seen":{body, sig}}`, kept in memory
//! and resent (the same bytes) every 10 s and at each link reconnect until
//! the relay's `push_ack` names it, the approval's resolved hint is
//! acknowledged, or `expires_at + 300 s` passes (`atem_client::push::
//! Outbox`). A broker restart ends the approvals and their resends.
//!
//! Sans-I/O, on the device list's host clock (§R9.5: `created_at`,
//! `expires_at`, resends and the guard are its wall ms). What it adds to
//! the crate's `HostApproval`/`Outbox`:
//!
//! - **suppression**: nothing is signed or sent while the device list is
//!   held, frozen or faulted, or the session journal halted; what was
//!   queued is dropped then (fail closed: the relay's own guard bounds
//!   what it still sends);
//! - **the guard on Atem's side**: no open hint and no seen is sent (or
//!   resent) at or after `expires_at − 15 s`, when no provider send could
//!   follow; the resolved hint still goes (it only cancels);
//! - a resolved hint ends the resends of its approval's opens and seens
//!   (it dominates them at the relay);
//! - recipients follow the head: an open hint not yet acknowledged whose
//!   device is no longer a recipient (removed, or lost `control`) is never
//!   sent again (its resolved hint still goes: it carries nothing sealed);
//! - bounds: at most [`MAX_APPROVALS`] approvals tracked. A published
//!   lifecycle is never evicted: an approval whose open hints went out
//!   keeps them until it resolves, and its resolved hint until the relay
//!   acknowledges it (or `expires_at + 300 s`). To make room only an
//!   approval with nothing left to send, then one whose opens were never
//!   published, is forgotten; when nothing can go, the new approval gets
//!   no hint (a counted runtime.log line) and works on the host as
//!   always (§R9.9). Each `push_hint` at most [`MAX_MESSAGE_BYTES`]
//!   (hints due together are split, never one frame the link or relay
//!   refuses forever); at most [`MAX_RELAY_OUT_BYTES`] waiting for the
//!   link (the rest go at the next resend).
//!
//! **`outcome_unknown` hints** (§R9.9, feature `host.alerts`; delegated
//! host-work I.4.6, host-work-v1 §11.3): for each alert the bridge hands
//! over once its row is committed ([`HostPush::alert_opened`]), one hint per
//! recipient (the same recipients), the task, session, sender and reason
//! sealed to each one's `enc_key`, its `created_at` the alert's and its
//! window [`ALERT_HINT_LIFETIME_MS`]. Kept apart from the approvals (by
//! alert id: their own acks, recipients, expiry and room) and delivered as
//! an open hint is: the same bytes every 10 s and at each reconnect until
//! the relay acknowledges each, the alert ends ([`HostPush::alert_ended`]:
//! an alert has no resolved hint and no seen), or `expires_at + 300 s`
//! passes (a resend already queued for the link is taken back when the alert
//! ends); no guard on Atem's side (nothing cancels an alert's hint, and its
//! ack is still wanted). Signed and first sent only while the welcome lists
//! `host.alerts` (`R9Host` checks it); hints already made are resent as
//! above whatever the welcome lists then. The same suppression and the same
//! message bounds;
//! at most [`MAX_ALERTS`] alerts tracked, a published alert never forgotten
//! for room (a new alert finding none gets no hint, a counted runtime.log
//! line; `alert_list` still lists it). A broker restart ends them, as it
//! ends the approvals': alerts raised before it get no hint again.
//!
//! **`unlock_requested` hints** (§R9.9's third kind; unlock custody,
//! e2e-encryption.md "Unlock custody (#234)", "Unlock requests: the
//! carrier"; sent while the host lists `host.unlock`, on every host with a
//! pinned list since the cutover): for each unlock the runtime asks ([`HostPush::unlock_opened`],
//! its first hints within 120 s of the unlock's `created_at`, which the
//! runtime makes sure of by handing it over only while the link can carry
//! them), one hint per unlock custodian at the head (a native member in
//! effect holding `manage` with a P-256 `auth_key`, `custody::custodians`),
//! the request's hash sealed to each one's `enc_key`, signed through the
//! core's `HostUnlock` (each custodian hinted once). A custodian promoted
//! while the unlock is open gets its own hint at the next pass
//! ([`HostPush::unlock_custodians`]: signed then, with the unlock's
//! `expires_at`); one no longer a custodian is never sent its hint again
//! ([`HostPush::sync_recipients`]). When the unlock ends the runtime
//! resolves it ([`HostPush::unlock_closed`]: its own expiry, or the end of
//! its run for both of a retry's `unlock_id`s, `close_unlocks`): the
//! resolved hint replaces its opens still waiting and goes until the relay
//! acknowledges it. Kept apart from the approvals and the alerts (by
//! `unlock_id`): at most [`MAX_UNLOCKS`], a published one never forgotten
//! for room; the same suppression (an unlock asked while push is
//! suppressed gets no hint, and suppression drops every tracked one), the
//! same message bounds, and no guard on Atem's side (its window is the
//! relay's to judge). [`HostPush::unlock_delivered`] tells the runtime
//! which unlocks had an open hint acknowledged (`atem cred unlock`'s
//! "no hint delivered").
//!
//! **`task_status` hints** (§R9.9's fourth kind; designs/offline-tasks.md
//! §4.4, feature `host.task_hints`, listed wherever `host.delegated` is, in
//! every build): for a delegated native task the runtime hands over once
//! its record is committed, at its admission and at each settling
//! ([`HostPush::task_status`], with [`TaskStatusFact`]), one hint to the
//! task's sender device alone (while it is a native member holding
//! `control` at the head), the task, its state and its detail sealed to its
//! `enc_key`, its window [`TASK_HINT_LIFETIME_MS`]. A task's later hint
//! replaces what its earlier one still had to send (a resend queued for
//! the link taken back too), and its `created_at` is after the earlier
//! one's (bumped by 1 ms when the clock reads the same, or less) while the
//! host tracks the task, its acknowledged hints' floor included, so the
//! relay and the device take the later one as the task's: it dominates;
//! otherwise it is the host's wall clock. The same facts again sign
//! nothing. While the link is down nothing is signed: each task's latest
//! fact waits ([`HostPush::defer_task`]) and is signed at the link's
//! return, so a long outage never leaves a hint the relay refuses `skew`.
//! Delivered as an alert's: the same bytes every 10 s and at each reconnect
//! until the relay acknowledges each, or `expires_at + 300 s` passes; no
//! guard on Atem's side. Signed and first sent only while the welcome
//! lists `host.task_hints` (`R9Host` checks it), resent whatever it lists
//! then. Kept apart from the approvals, the alerts and the unlocks (by
//! `hint_id`). The bounds:
//!
//! - at most [`MAX_TASKS`] tasks tracked; to make room the oldest task
//!   whose hints are all acknowledged is forgotten (its last `created_at`
//!   kept as a floor until its window passes; at most [`MAX_TASK_FLOORS`]
//!   floors, the one whose window ends first dropped), never one with a
//!   published hint still to finish; a task is forgotten `expires_at + 300
//!   s` after its latest hint;
//! - a new task's fact finding no room waits, as one does while the link
//!   is down ([`HostPush::defer_task`]): at most [`MAX_PENDING_TASKS`]
//!   tasks' latest facts, in the order each task first waited, signed as
//!   room frees (`R9Host` takes them with [`HostPush::next_pending_task`]
//!   at the link's return and at each pass: a tracked task's at once, a new
//!   task's in order while there is room); past that bound the oldest is
//!   dropped (that task gets no hint for it, a counted runtime.log line;
//!   `work_query` still reads it). Only a recipient's fact waits: one whose
//!   device is no longer a native member holding `control` at the head is
//!   dropped ([`HostPush::sync_recipients`], and `R9Host` before it
//!   defers one).
//!
//! The same suppression and message bounds; a broker restart ends them (a
//! task's next hint is then signed afresh).
//!
//! **`key_needed` hints** (§R9.9's fifth kind; K rotation v2,
//! e2e-encryption.md "K rotation v2 (#234)", "The `key_needed` push hint";
//! sent while the host lists `host.keys`): for each episode of a need the
//! runtime opens ([`HostPush::key_need_opened`], its first hints within
//! 120 s of the episode's `created_at`), one hint per custodian at the head,
//! the current kid and what the host needs sealed to its `enc_key`, signed
//! through the core's `HostKeyNeed` (each custodian hinted once, a custodian
//! promoted while the episode is open at the next pass,
//! [`HostPush::key_need_custodians`]). An episode's window ends unresolved
//! (the runtime starts the next back to back while the need lasts); a need
//! that ends is resolved ([`HostPush::key_need_closed`]: `applied` or
//! `ended`), its resolved hint replacing its opens still waiting. Kept as
//! the unlocks are (by `need_id`): at most [`MAX_KEY_NEEDS`], a published
//! one never forgotten for room; the same suppression and bounds.
use super::HostKey;
use atem_client::PublicKey;
use atem_client::membership::Membership;
use atem_client::push::{
    self, AlertHint, AlertKey, AlertPlain, ApprovalKey, GUARD_MARGIN_MS, Hint, HintPlain,
    HostApproval, HostKeyNeed, HostUnlock, Identity, KeyHint, KeyNeedKey, KeyPlain, KeyReason,
    Outbox, SeenOutcome, TaskHint, TaskHintKey, TaskPlain, UnlockHint, UnlockKey, UnlockPlain,
    UnlockReason, Verifier,
};
use atem_client::session::host_work::WorkState;
use std::collections::{BTreeMap, VecDeque};

/// Approvals whose hints are tracked at most (see the module docs for
/// what makes room).
pub const MAX_APPROVALS: usize = 64;
/// Bytes of relay messages waiting for the link at most (the rest are
/// resent at the next tick).
pub const MAX_RELAY_OUT_BYTES: usize = 16 << 20;
/// One `push_hint` message at most (well under the link's 2 MiB bound;
/// one open hint is about 1.5 KiB).
pub const MAX_MESSAGE_BYTES: usize = 256 << 10;
/// The suppression reason of a host without a device list.
pub const NO_LIST: &str = "no device list";
/// Alerts whose `outcome_unknown` hints are tracked at most, apart from
/// the approvals (see the module docs for what makes room).
pub const MAX_ALERTS: usize = 64;
/// An alert hint's window (`expires_at − created_at`): the longest a hint
/// may have (§R9.9: "a notification is pushed at most for a quarter of an
/// hour"). An alert has no expiry of its own: it lasts until its task is
/// resolved, and `alert_list` and Astation's daily reminder outlast it.
pub const ALERT_HINT_LIFETIME_MS: u64 = push::MAX_HINT_LIFETIME_MS;
/// How long after `expires_at` the outbox still resends (§R9.9).
const RESEND_AFTER_EXPIRY_MS: u64 = push::CLIENT_SKEW_MS;
/// Unlocks whose `unlock_requested` hints are tracked at most (a run
/// holds two; an ended one waits for its resolved hint's ack).
pub const MAX_UNLOCKS: usize = 16;
/// Key needs whose `key_needed` hints are tracked at most: an episode open
/// and the ended ones whose resolved hints wait for their acks (K rotation
/// v2).
pub const MAX_KEY_NEEDS: usize = 4;
/// Tasks whose `task_status` hints are tracked at most, apart from the
/// approvals, the alerts and the unlocks (see the module docs for what makes
/// room).
pub const MAX_TASKS: usize = 64;
/// A task hint's window (`expires_at − created_at`): the longest a hint may
/// have (designs/offline-tasks.md §4.4: "a window of 900 s").
pub const TASK_HINT_LIFETIME_MS: u64 = push::MAX_HINT_LIFETIME_MS;
/// Tasks' facts waiting for the link's return or for room at most (the
/// oldest dropped, counted as unhinted).
pub const MAX_PENDING_TASKS: usize = 1024;
/// `created_at` floors of tasks forgotten for room kept at most (the one
/// whose window ends first dropped).
pub const MAX_TASK_FLOORS: usize = 4096;

/// What a `task_status` hint tells, as the runtime hands it over
/// (designs/offline-tasks.md §4.4): a delegated native task's `hint_id`
/// (drawn at its admission, kept on its record), its sender device, and its
/// committed state and detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskStatusFact {
    pub hint_id: String,
    pub device_id: String,
    pub task_id: String,
    pub state: WorkState,
    pub detail: String,
}

fn log(line: &str) {
    eprintln!("atem runtime: r9: push: {line}");
}

struct Tracked {
    approval: HostApproval,
    /// The devices its open hints went to (fixed at the open): only their
    /// seen is signed (§R9.9).
    recipients: std::collections::BTreeSet<String>,
    /// Each unacknowledged hint or seen and when it was first queued.
    unacked: BTreeMap<Identity, u64>,
    /// Its open hints were handed to the link (or acknowledged): the
    /// relay may hold them, so its lifecycle is kept to the end.
    published: bool,
}

impl Tracked {
    fn guard_passed(&self, now: u64) -> bool {
        now >= push::guard(self.approval.expires_at)
    }

    /// The opens and seens still waiting (never the resolved).
    fn opens_and_seens(&self) -> Vec<Identity> {
        self.unacked
            .keys()
            .filter(|id| !matches!(id, Identity::Resolved { .. }))
            .cloned()
            .collect()
    }
}

/// One alert's `outcome_unknown` hints on the host.
struct TrackedAlert {
    expires_at: u64,
    /// Each unacknowledged hint and when it was first queued.
    unacked: BTreeMap<Identity, u64>,
    /// Its hints were handed to the link (or acknowledged): the relay may
    /// hold them, so the alert is never forgotten to make room.
    published: bool,
}

/// One unlock's `unlock_requested` hints on the host.
struct TrackedUnlock {
    unlock: HostUnlock,
    plain: UnlockPlain,
    /// Each unacknowledged hint and when it was first queued.
    unacked: BTreeMap<Identity, u64>,
    /// Its hints were handed to the link (or acknowledged): the relay may
    /// hold them, so its lifecycle is kept to the end.
    published: bool,
    /// An open hint of it was acknowledged.
    delivered: bool,
}

/// One key need's episode's `key_needed` hints on the host (by its
/// `need_id`).
struct TrackedKeyNeed {
    need: HostKeyNeed,
    plain: KeyPlain,
    /// Each unacknowledged hint and when it was first queued.
    unacked: BTreeMap<Identity, u64>,
    /// Its hints were handed to the link (or acknowledged): the relay may
    /// hold them, so its lifecycle is kept to the end.
    published: bool,
}

impl TrackedKeyNeed {
    fn opens(&self) -> Vec<Identity> {
        self.unacked
            .keys()
            .filter(|id| matches!(id, Identity::KeyOpen { .. }))
            .cloned()
            .collect()
    }
}

/// One task's `task_status` hints on the host (by its `hint_id`).
struct TrackedTask {
    key: TaskHintKey,
    /// The task's sender, the hints' one recipient.
    device_id: String,
    /// The latest hint's facts (the same again sign nothing) and times (a
    /// later hint's `created_at` comes after it).
    plain: TaskPlain,
    created_at: u64,
    expires_at: u64,
    /// Each unacknowledged hint and when it was first queued.
    unacked: BTreeMap<Identity, u64>,
    /// Its hints were handed to the link (or acknowledged): the relay may
    /// hold them, so the task is never forgotten to make room.
    published: bool,
}

impl TrackedUnlock {
    fn opens(&self) -> Vec<Identity> {
        self.unacked
            .keys()
            .filter(|id| matches!(id, Identity::UnlockOpen { .. }))
            .cloned()
            .collect()
    }
}

/// What `atem status` shows of the relay delivery.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PushStatus {
    /// Hints and seens not yet acknowledged by the relay.
    pub pending: usize,
    /// How long the oldest of them has waited (ms).
    pub oldest_ms: Option<u64>,
    /// Why nothing is sent now, if nothing is.
    pub suppressed: Option<&'static str>,
}

/// The host's push state (see the module docs).
#[derive(Default)]
pub struct HostPush {
    approvals: BTreeMap<String, Tracked>,
    order: VecDeque<String>,
    outbox: Outbox,
    out: VecDeque<String>,
    out_bytes: usize,
    link: bool,
    suppressed: Option<&'static str>,
    /// New approvals that got no hint because every tracked one holds a
    /// published lifecycle.
    unhinted: u64,
    /// The alerts' `outcome_unknown` hints, by alert id (keyed apart from
    /// the approvals).
    alerts: BTreeMap<String, TrackedAlert>,
    alert_order: VecDeque<String>,
    /// New alerts that got no hint because every tracked one is published.
    unhinted_alerts: u64,
    /// The unlocks' `unlock_requested` hints, by `unlock_id`.
    unlocks: BTreeMap<String, TrackedUnlock>,
    unlock_order: VecDeque<String>,
    /// The key needs' `key_needed` hints, by `need_id`.
    key_needs: BTreeMap<String, TrackedKeyNeed>,
    key_need_order: VecDeque<String>,
    /// The tasks' `task_status` hints, by `hint_id`.
    tasks: BTreeMap<String, TrackedTask>,
    task_order: VecDeque<String>,
    /// New tasks that got no hint because every tracked one still had a
    /// hint to finish.
    unhinted_tasks: u64,
    /// The last `created_at` and `expires_at` of tasks forgotten for room
    /// once their hints were all acknowledged, by `hint_id`, until that
    /// window passes: a later hint of the task still comes after it.
    task_floor: BTreeMap<String, (u64, u64)>,
    /// The tasks' latest facts waiting: handed over while the link was
    /// down, signed only at the link's return (`R9Host` re-reads each then:
    /// a hint signed long before the link came back would be refused `skew`
    /// by the relay), or a new task's finding no room, signed as room
    /// frees. In the order each task first waited.
    task_pending: VecDeque<TaskStatusFact>,
}

/// What signing needs: the verified log, the host's key.
pub struct Signer<'a> {
    pub log: &'a Membership,
    pub key: &'a HostKey,
}

impl HostPush {
    /// A new approval (`created_at` its creation, the `approval_request`'s
    /// `created_at`; `expires_at` = `created_at` + the hook's wait; `now`
    /// the host clock): its open hints, one per recipient, queued and sent
    /// while the link is up.
    #[allow(clippy::too_many_arguments)]
    pub fn opened(
        &mut self,
        key: ApprovalKey,
        created_at: u64,
        expires_at: u64,
        plain: &HintPlain,
        signer: Option<Signer<'_>>,
        now: u64,
    ) {
        let Some(signer) = self.usable(signer) else {
            log(&format!(
                "approval {}: no hint ({})",
                key.approval_id,
                self.suppressed.unwrap_or(NO_LIST)
            ));
            return;
        };
        if now.max(created_at) >= push::guard(expires_at) {
            log(&format!(
                "approval {}: no hint (opened within {} s of its expiry)",
                key.approval_id,
                GUARD_MARGIN_MS / 1000
            ));
            return;
        }
        let approval_id = key.approval_id.clone();
        let approval = HostApproval::new(key, created_at, expires_at);
        let objects = match approval.open_hints(&signer.key.keys, &signer.key.id, signer.log, plain)
        {
            Ok(objects) => objects,
            Err(e) => {
                log(&format!("approval {approval_id}: no hint ({e})"));
                return;
            }
        };
        let hints: Vec<Hint> = objects
            .iter()
            .filter_map(|o| {
                match Hint::verify(o, signer.log, now.max(created_at), Verifier::Client) {
                    Ok(h) => Some(h),
                    Err(r) => {
                        log(&format!(
                            "approval {approval_id}: a hint failed its own check ({})",
                            r.code()
                        ));
                        None
                    }
                }
            })
            .collect();
        if hints.is_empty() {
            // No native member with control: nobody to notify, nothing to
            // resolve or see.
            log(&format!("approval {approval_id}: no recipient"));
            return;
        }
        if self.approvals.len() >= MAX_APPROVALS && !self.make_room() {
            // Every tracked approval holds a published lifecycle: the new
            // one goes unhinted (its card and answers work as always).
            self.unhinted += 1;
            if self.unhinted.is_power_of_two() {
                log(&format!(
                    "approval {approval_id}: no hint ({MAX_APPROVALS} published approvals pending or resolving; {} unhinted so far)",
                    self.unhinted
                ));
            }
            return;
        }
        let mut tracked = Tracked {
            approval,
            recipients: hints
                .iter()
                .filter_map(|h| match h.identity() {
                    Identity::Open { device_id, .. } => Some(device_id),
                    _ => None,
                })
                .collect(),
            unacked: BTreeMap::new(),
            published: self.link,
        };
        for h in &hints {
            tracked.unacked.insert(h.identity(), now);
        }
        let message = self.outbox.send_hints(&hints, now);
        self.queue(message);
        log(&format!(
            "approval {approval_id}: {} sealed hint(s)",
            hints.len()
        ));
        self.order.push_back(approval_id.clone());
        self.approvals.insert(approval_id, tracked);
    }

    /// The approval is no longer pending (`reason` the `approval_closed`
    /// reason): its resolved hint replaces the opens and seens still
    /// waiting, and is sent until acknowledged.
    pub fn resolved(
        &mut self,
        approval_id: &str,
        reason: &str,
        signer: Option<Signer<'_>>,
        now: u64,
    ) {
        if !self.approvals.contains_key(approval_id) {
            return;
        }
        let Some(signer) = self.usable(signer) else {
            self.forget(approval_id);
            return;
        };
        let t = self.approvals.get_mut(approval_id).expect("tracked");
        if t.approval.is_closed() {
            return;
        }
        let object = match t
            .approval
            .close(&signer.key.keys, &signer.key.id, reason, now)
        {
            Ok(object) => object,
            Err(e) => {
                log(&format!("approval {approval_id}: no resolved hint ({e})"));
                self.forget(approval_id);
                return;
            }
        };
        let hint = match Hint::verify(&object, signer.log, now, Verifier::Client) {
            Ok(hint) => hint,
            Err(r) => {
                // Stale (past `expires_at + 300 s`): nothing to cancel.
                log(&format!(
                    "approval {approval_id}: no resolved hint ({})",
                    r.code()
                ));
                self.forget(approval_id);
                return;
            }
        };
        let done = t.opens_and_seens();
        self.outbox.on_ack(&done);
        for id in &done {
            t.unacked.remove(id);
        }
        t.unacked.insert(hint.identity(), now);
        let message = self.outbox.send_hints(&[hint], now);
        self.queue(message);
    }

    /// A native device's first `approval_seen` for a pending approval of
    /// exactly that session and process (the caller checked `control`
    /// and that it is pending): the signed seen, sent until acknowledged.
    /// A later seen of the same device is never re-signed.
    #[allow(clippy::too_many_arguments)]
    pub fn seen(
        &mut self,
        approval_id: &str,
        session_id: &str,
        process_gen: &str,
        device_id: &str,
        signer: Option<Signer<'_>>,
        now: u64,
    ) {
        let Some(signer) = self.usable(signer) else {
            return;
        };
        let Some(t) = self.approvals.get_mut(approval_id) else {
            return;
        };
        if t.guard_passed(now) {
            return;
        }
        if !t.recipients.contains(device_id) {
            // Added or given `control` after the open: no hint went to it,
            // so its seen could only wait as pending at the relay.
            log(&format!(
                "approval {approval_id}: {device_id} is not a recipient; its seen is not signed"
            ));
            return;
        }
        let outcome = t.approval.seen(
            &signer.key.keys,
            &signer.key.id,
            device_id,
            true,
            session_id,
            process_gen,
            now,
        );
        let object = match outcome {
            Ok(SeenOutcome::Signed(object)) => object,
            Ok(_) => return,
            Err(e) => {
                log(&format!("approval {approval_id}: no seen ({e})"));
                return;
            }
        };
        let seen = match push::Seen::verify(&object, signer.log) {
            Ok(seen) => seen,
            Err(r) => {
                log(&format!(
                    "approval {approval_id}: a seen failed its own check ({})",
                    r.code()
                ));
                return;
            }
        };
        t.unacked.insert(seen.identity(), now);
        let expires_at = t.approval.expires_at;
        let message = self.outbox.send_seen(&seen, expires_at, now);
        self.queue(message);
    }

    /// An alert was raised (its row committed; host-work-v1 §11.3): its
    /// `outcome_unknown` hints, one per recipient of the head (every native
    /// member with `control`), the task, session, sender and reason
    /// (`plain`) sealed to each one's `enc_key`, queued and sent while the
    /// link is up. `created_at` is the alert's (one clock for `alert_list`
    /// and the hint), `expires_at` = `created_at` +
    /// [`ALERT_HINT_LIFETIME_MS`], `now` the host clock. An alert already
    /// tracked signs nothing new: its hints go on with their first bytes.
    pub fn alert_opened(
        &mut self,
        key: AlertKey,
        created_at: u64,
        plain: &AlertPlain,
        signer: Option<Signer<'_>>,
        now: u64,
    ) {
        let alert_id = key.alert_id.clone();
        if self.alerts.contains_key(&alert_id) {
            return;
        }
        let Some(signer) = self.usable(signer) else {
            log(&format!(
                "alert {alert_id}: no hint ({})",
                self.suppressed.unwrap_or(NO_LIST)
            ));
            return;
        };
        let expires_at = created_at.saturating_add(ALERT_HINT_LIFETIME_MS);
        if now.max(created_at) >= push::guard(expires_at) {
            log(&format!(
                "alert {alert_id}: no hint (its window ends within {} s)",
                GUARD_MARGIN_MS / 1000
            ));
            return;
        }
        if push::recipients(signer.log).is_empty() {
            // No native member with control: nobody to tell.
            log(&format!("alert {alert_id}: no recipient"));
            return;
        }
        if self.alerts.len() >= MAX_ALERTS && !self.make_alert_room() {
            // Every tracked alert's hints are published and unacknowledged:
            // the new one goes unhinted (`alert_list` lists it as always).
            self.unhinted_alerts += 1;
            if self.unhinted_alerts.is_power_of_two() {
                log(&format!(
                    "alert {alert_id}: no hint ({MAX_ALERTS} published alerts unacknowledged; {} unhinted so far)",
                    self.unhinted_alerts
                ));
            }
            return;
        }
        let objects = match push::alert_hints(
            &signer.key.keys,
            &signer.key.id,
            signer.log,
            &key,
            created_at,
            expires_at,
            plain,
        ) {
            Ok(objects) => objects,
            Err(e) => {
                log(&format!("alert {alert_id}: no hint ({e})"));
                return;
            }
        };
        let hints: Vec<AlertHint> = objects
            .iter()
            .filter_map(|o| {
                match AlertHint::verify(o, signer.log, now.max(created_at), Verifier::Client) {
                    Ok(h) => Some(h),
                    Err(r) => {
                        log(&format!(
                            "alert {alert_id}: a hint failed its own check ({})",
                            r.code()
                        ));
                        None
                    }
                }
            })
            .collect();
        if hints.is_empty() {
            return;
        }
        let tracked = TrackedAlert {
            expires_at,
            unacked: hints.iter().map(|h| (h.identity(), now)).collect(),
            published: self.link,
        };
        let message = self.outbox.send_alert_hints(&hints, now);
        self.queue(message);
        log(&format!("alert {alert_id}: {} sealed hint(s)", hints.len()));
        self.alert_order.push_back(alert_id.clone());
        self.alerts.insert(alert_id, tracked);
    }

    /// The alert ended (its task resolved, or a reply moved it to
    /// `awaiting_result`): its hints not yet acknowledged are not sent
    /// again. An alert has no resolved hint (§R9.9): `alert_list` no longer
    /// lists it, and that is what a device reads.
    pub fn alert_ended(&mut self, alert_id: &str) {
        if self.alerts.contains_key(alert_id) {
            log(&format!(
                "alert {alert_id}: ended; its hints are not sent again"
            ));
            self.forget_alert(alert_id);
            self.unqueue_alert(alert_id);
        }
    }

    /// The alerts whose hints wait for the relay, oldest first.
    pub fn alert_ids(&self) -> Vec<String> {
        self.alert_order.iter().cloned().collect()
    }

    /// An unlock asked at `created_at` (the runtime's request, on the host
    /// clock; `now` the host clock): its open hints, one per custodian at
    /// the head (`plain` its request's hash, sealed to each), queued and
    /// sent while the link is up. Gives the custodians hinted (none when
    /// the head has no custodian; nothing new for an unlock already
    /// tracked), or why no hint goes: suppressed, its first hints more than
    /// 120 s from `created_at` (the relay would refuse them, `skew`), no
    /// room, or a hint that couldn't be signed.
    pub fn unlock_opened(
        &mut self,
        key: UnlockKey,
        created_at: u64,
        plain: &UnlockPlain,
        signer: Option<Signer<'_>>,
        now: u64,
    ) -> Result<Vec<String>, String> {
        let unlock_id = key.unlock_id.clone();
        if self.unlocks.contains_key(&unlock_id) {
            return Ok(Vec::new());
        }
        let Some(signer) = self.usable(signer) else {
            let why = self.suppressed.unwrap_or(NO_LIST).to_string();
            log(&format!("unlock {unlock_id}: no hint ({why})"));
            return Err(why);
        };
        if now.abs_diff(created_at) > push::RELAY_SKEW_MS {
            let why = format!(
                "its first hints would be signed more than {} s from its request",
                push::RELAY_SKEW_MS / 1000
            );
            log(&format!("unlock {unlock_id}: no hint ({why})"));
            return Err(why);
        }
        let mut unlock = HostUnlock::new(key, created_at).map_err(|e| {
            log(&format!("unlock {unlock_id}: no hint ({e})"));
            e.to_string()
        })?;
        if self.unlocks.len() >= MAX_UNLOCKS && !self.make_unlock_room() {
            let why = format!("{MAX_UNLOCKS} published unlocks resolving");
            log(&format!("unlock {unlock_id}: no hint ({why})"));
            return Err(why);
        }
        let objects = unlock
            .open_hints(&signer.key.keys, &signer.key.id, signer.log, plain, now)
            .map_err(|e| {
                log(&format!("unlock {unlock_id}: no hint ({e})"));
                e.to_string()
            })?;
        let hints = verified_unlock_hints(&unlock_id, &objects, signer.log, now);
        let tracked = TrackedUnlock {
            unlock,
            plain: plain.clone(),
            unacked: hints.iter().map(|h| (h.identity(), now)).collect(),
            published: self.link && !hints.is_empty(),
            delivered: false,
        };
        let custodians = recipients_of(&hints);
        if hints.is_empty() {
            log(&format!("unlock {unlock_id}: no custodian at the head"));
        } else {
            let message = self.outbox.send_unlock_hints(&hints, now);
            self.queue(message);
            log(&format!(
                "unlock {unlock_id}: {} sealed hint(s)",
                hints.len()
            ));
        }
        self.unlock_order.push_back(unlock_id.clone());
        self.unlocks.insert(unlock_id, tracked);
        Ok(custodians)
    }

    /// The pass: each unlock still open gets a hint for every custodian at
    /// the head that has none yet (one promoted while it is open: "the host
    /// resends the hints when its custodian set changes"), signed now with
    /// the unlock's `expires_at`. Gives, per unlock, the custodians hinted
    /// now.
    pub fn unlock_custodians(
        &mut self,
        signer: Option<Signer<'_>>,
        now: u64,
    ) -> Vec<(String, Vec<String>)> {
        let Some(signer) = self.usable(signer) else {
            return Vec::new();
        };
        let mut hinted = Vec::new();
        let mut messages = Vec::new();
        for (unlock_id, t) in self.unlocks.iter_mut() {
            if t.unlock.is_closed() || now >= t.unlock.expires_at {
                continue;
            }
            let objects = match t.unlock.open_hints(
                &signer.key.keys,
                &signer.key.id,
                signer.log,
                &t.plain,
                now,
            ) {
                Ok(objects) => objects,
                Err(e) => {
                    log(&format!("unlock {unlock_id}: no hint ({e})"));
                    continue;
                }
            };
            if objects.is_empty() {
                continue;
            }
            let hints = verified_unlock_hints(unlock_id, &objects, signer.log, now);
            if hints.is_empty() {
                continue;
            }
            for h in &hints {
                t.unacked.insert(h.identity(), now);
            }
            t.published |= self.link;
            let custodians = recipients_of(&hints);
            log(&format!(
                "unlock {unlock_id}: sealed hint(s) for {}, a custodian since it was asked",
                custodians.join(", ")
            ));
            messages.push(self.outbox.send_unlock_hints(&hints, now));
            hinted.push((unlock_id.clone(), custodians));
        }
        for message in messages {
            self.queue(message);
        }
        hinted
    }

    /// These unlocks ended (`reason`: an unlock's own expiry, or the end of
    /// its run, `close_unlocks`): each one's resolved hint, once, replaces
    /// its opens still waiting and is sent until acknowledged. An unlock
    /// not tracked (never hinted) has nothing to resolve.
    pub fn unlock_closed(
        &mut self,
        unlock_ids: &[String],
        reason: UnlockReason,
        signer: Option<Signer<'_>>,
        now: u64,
    ) {
        let Some(signer) = self.usable(signer) else {
            for unlock_id in unlock_ids {
                self.forget_unlock(unlock_id);
            }
            return;
        };
        for unlock_id in unlock_ids {
            let Some(t) = self.unlocks.get_mut(unlock_id) else {
                continue;
            };
            let object = match t
                .unlock
                .close(&signer.key.keys, &signer.key.id, reason, now)
            {
                Ok(Some(object)) => object,
                Ok(None) => continue,
                Err(e) => {
                    log(&format!("unlock {unlock_id}: no resolved hint ({e})"));
                    self.forget_unlock(unlock_id);
                    continue;
                }
            };
            let hint = match UnlockHint::verify(&object, signer.log, now, Verifier::Client) {
                Ok(hint) => hint,
                Err(r) => {
                    // Stale (past `expires_at + 300 s`): nothing to close.
                    log(&format!(
                        "unlock {unlock_id}: no resolved hint ({})",
                        r.code()
                    ));
                    self.forget_unlock(unlock_id);
                    continue;
                }
            };
            let t = self.unlocks.get_mut(unlock_id).expect("tracked");
            let opens = t.opens();
            for id in &opens {
                t.unacked.remove(id);
            }
            t.unacked.insert(hint.identity(), now);
            if !t.published {
                // No open of it ever went out: no prompt to close.
                self.outbox.on_ack(&opens);
                self.forget_unlock(unlock_id);
                continue;
            }
            self.outbox.on_ack(&opens);
            log(&format!(
                "unlock {unlock_id}: resolved ({})",
                reason.as_str()
            ));
            let message = self.outbox.send_unlock_hints(&[hint], now);
            self.queue(message);
        }
    }

    /// The unlocks one of whose open hints the relay acknowledged.
    pub fn unlock_delivered(&self) -> Vec<String> {
        self.unlocks
            .iter()
            .filter(|(_, t)| t.delivered)
            .map(|(id, _)| id.clone())
            .collect()
    }

    /// A key need's episode opened at `created_at` (the runtime's, on the
    /// host clock; `now` the host clock): its open hints, one per custodian
    /// at the head (`plain` the current kid and the need, sealed to each),
    /// queued and sent while the link is up. Gives the custodians hinted
    /// (none when the head has no custodian; nothing new for an episode
    /// already tracked), or why no hint goes: suppressed, its first hints
    /// more than 120 s from `created_at` (the relay would refuse them,
    /// `skew`), no room, or a hint that couldn't be signed.
    pub fn key_need_opened(
        &mut self,
        key: KeyNeedKey,
        created_at: u64,
        plain: &KeyPlain,
        signer: Option<Signer<'_>>,
        now: u64,
    ) -> Result<Vec<String>, String> {
        let need_id = key.need_id.clone();
        if self.key_needs.contains_key(&need_id) {
            return Ok(Vec::new());
        }
        let Some(signer) = self.usable(signer) else {
            let why = self.suppressed.unwrap_or(NO_LIST).to_string();
            log(&format!("key need {need_id}: no hint ({why})"));
            return Err(why);
        };
        if now.abs_diff(created_at) > push::RELAY_SKEW_MS {
            let why = format!(
                "its first hints would be signed more than {} s from its episode's start",
                push::RELAY_SKEW_MS / 1000
            );
            log(&format!("key need {need_id}: no hint ({why})"));
            return Err(why);
        }
        let mut need = HostKeyNeed::new(key, created_at).map_err(|e| {
            log(&format!("key need {need_id}: no hint ({e})"));
            e.to_string()
        })?;
        if self.key_needs.len() >= MAX_KEY_NEEDS && !self.make_key_need_room() {
            let why = format!("{MAX_KEY_NEEDS} published key needs resolving");
            log(&format!("key need {need_id}: no hint ({why})"));
            return Err(why);
        }
        let objects = need
            .open_hints(&signer.key.keys, &signer.key.id, signer.log, plain, now)
            .map_err(|e| {
                log(&format!("key need {need_id}: no hint ({e})"));
                e.to_string()
            })?;
        let hints = verified_key_hints(&need_id, &objects, signer.log, now);
        let tracked = TrackedKeyNeed {
            need,
            plain: plain.clone(),
            unacked: hints.iter().map(|h| (h.identity(), now)).collect(),
            published: self.link && !hints.is_empty(),
        };
        let custodians = key_recipients_of(&hints);
        if hints.is_empty() {
            log(&format!("key need {need_id}: no custodian at the head"));
        } else {
            let message = self.outbox.send_key_hints(&hints, now);
            self.queue(message);
            log(&format!(
                "key need {need_id}: {} sealed hint(s) ({} for {})",
                hints.len(),
                plain.need.as_str(),
                plain.kid
            ));
        }
        self.key_need_order.push_back(need_id.clone());
        self.key_needs.insert(need_id, tracked);
        Ok(custodians)
    }

    /// The pass: each key need's episode still open gets a hint for every
    /// custodian at the head that has none yet (one promoted meanwhile),
    /// signed now with the episode's `expires_at`. Gives, per episode, the
    /// custodians hinted now.
    pub fn key_need_custodians(
        &mut self,
        signer: Option<Signer<'_>>,
        now: u64,
    ) -> Vec<(String, Vec<String>)> {
        let Some(signer) = self.usable(signer) else {
            return Vec::new();
        };
        let mut hinted = Vec::new();
        let mut messages = Vec::new();
        for (need_id, t) in self.key_needs.iter_mut() {
            if t.need.is_closed() || now >= t.need.expires_at {
                continue;
            }
            let objects =
                match t
                    .need
                    .open_hints(&signer.key.keys, &signer.key.id, signer.log, &t.plain, now)
                {
                    Ok(objects) => objects,
                    Err(e) => {
                        log(&format!("key need {need_id}: no hint ({e})"));
                        continue;
                    }
                };
            if objects.is_empty() {
                continue;
            }
            let hints = verified_key_hints(need_id, &objects, signer.log, now);
            if hints.is_empty() {
                continue;
            }
            for h in &hints {
                t.unacked.insert(h.identity(), now);
            }
            t.published |= self.link;
            let custodians = key_recipients_of(&hints);
            log(&format!(
                "key need {need_id}: sealed hint(s) for {}, a custodian since it opened",
                custodians.join(", ")
            ));
            messages.push(self.outbox.send_key_hints(&hints, now));
            hinted.push((need_id.clone(), custodians));
        }
        for message in messages {
            self.queue(message);
        }
        hinted
    }

    /// These key needs ended (`reason`: what they asked for arrived, or
    /// the need changed): each one's resolved hint, once, replaces its opens
    /// still waiting and is sent until acknowledged. One not tracked has
    /// nothing to resolve.
    pub fn key_need_closed(
        &mut self,
        need_ids: &[String],
        reason: KeyReason,
        signer: Option<Signer<'_>>,
        now: u64,
    ) {
        let Some(signer) = self.usable(signer) else {
            for need_id in need_ids {
                self.forget_key_need(need_id);
            }
            return;
        };
        for need_id in need_ids {
            let Some(t) = self.key_needs.get_mut(need_id) else {
                continue;
            };
            let object = match t.need.close(&signer.key.keys, &signer.key.id, reason, now) {
                Ok(Some(object)) => object,
                Ok(None) => continue,
                Err(e) => {
                    log(&format!("key need {need_id}: no resolved hint ({e})"));
                    self.forget_key_need(need_id);
                    continue;
                }
            };
            let hint = match KeyHint::verify(&object, signer.log, now, Verifier::Client) {
                Ok(hint) => hint,
                Err(r) => {
                    // Stale (past `expires_at + 300 s`): nothing to close.
                    log(&format!(
                        "key need {need_id}: no resolved hint ({})",
                        r.code()
                    ));
                    self.forget_key_need(need_id);
                    continue;
                }
            };
            let t = self.key_needs.get_mut(need_id).expect("tracked");
            let opens = t.opens();
            for id in &opens {
                t.unacked.remove(id);
            }
            t.unacked.insert(hint.identity(), now);
            self.outbox.on_ack(&opens);
            if !t.published {
                // No open of it ever went out: no prompt to close.
                self.forget_key_need(need_id);
                continue;
            }
            log(&format!(
                "key need {need_id}: resolved ({})",
                reason.as_str()
            ));
            let message = self.outbox.send_key_hints(&[hint], now);
            self.queue(message);
        }
    }

    /// The key needs tracked, by `need_id` (tests).
    #[cfg(test)]
    pub fn key_need_ids(&self) -> Vec<String> {
        self.key_need_order.iter().cloned().collect()
    }

    /// A delegated native task was admitted or settled (its record
    /// committed; designs/offline-tasks.md §4.4): one `task_status` hint to
    /// its sender `device_id` (the caller checked it is a recipient at the
    /// head and gives its `enc_key`), `plain` sealed to it, queued and sent
    /// while the link is up. `now` is the host clock: the hint's
    /// `created_at`, after the task's earlier hint's if it had one, which
    /// the new one replaces (its resends end; a resend queued for the link
    /// is taken back). The same facts as the task's latest hint sign
    /// nothing.
    pub fn task_status(
        &mut self,
        key: TaskHintKey,
        device_id: &str,
        enc_key: &PublicKey,
        plain: TaskPlain,
        signer: Option<Signer<'_>>,
        now: u64,
    ) {
        let hint_id = key.hint_id.clone();
        let Some(signer) = self.usable(signer) else {
            log(&format!(
                "task hint {hint_id}: no hint ({})",
                self.suppressed.unwrap_or(NO_LIST)
            ));
            return;
        };
        let previous = self.tasks.get(&hint_id);
        if previous.is_some_and(|t| t.plain == plain && t.device_id == device_id && t.key == key) {
            return;
        }
        // After the task's previous hint: the one tracked, else the floor a
        // task forgotten for room left (else the host's clock alone).
        let floor = previous
            .map(|t| t.created_at)
            .or_else(|| self.task_floor.get(&hint_id).map(|(at, _)| *at));
        let created_at = floor.map_or(now, |at| now.max(at.saturating_add(1)));
        let expires_at = created_at.saturating_add(TASK_HINT_LIFETIME_MS);
        // The relay may hold the earlier hint: the task stays published.
        let was_published = previous.is_some_and(|t| t.published);
        if previous.is_none() && self.tasks.len() >= MAX_TASKS && !self.make_task_room() {
            // Every tracked task has a published hint still to finish: the
            // new one goes unhinted (`work_query` reads it as always).
            self.unhinted_tasks += 1;
            if self.unhinted_tasks.is_power_of_two() {
                log(&format!(
                    "task hint {hint_id}: no hint ({MAX_TASKS} tasks' published hints unacknowledged; {} unhinted so far)",
                    self.unhinted_tasks
                ));
            }
            return;
        }
        let object = match push::task_hint(
            &signer.key.keys,
            &signer.key.id,
            &key,
            created_at,
            expires_at,
            device_id,
            enc_key,
            &plain,
        ) {
            Ok(object) => object,
            Err(e) => {
                log(&format!("task hint {hint_id}: no hint ({e})"));
                return;
            }
        };
        let hint = match TaskHint::verify(&object, signer.log, created_at, Verifier::Client) {
            Ok(hint) => hint,
            Err(r) => {
                log(&format!(
                    "task hint {hint_id}: a hint failed its own check ({})",
                    r.code()
                ));
                return;
            }
        };
        // The task's earlier hint: what it still had to send ends (the new
        // one dominates it at the relay and the device).
        if let Some(t) = self.tasks.remove(&hint_id) {
            let done: Vec<Identity> = t.unacked.into_keys().collect();
            self.outbox.on_ack(&done);
            self.unqueue_task(&hint_id);
        } else {
            self.task_order.push_back(hint_id.clone());
        }
        let state = serde_json::to_value(plain.state)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        let tracked = TrackedTask {
            key,
            device_id: device_id.to_owned(),
            plain,
            created_at,
            expires_at,
            unacked: BTreeMap::from([(hint.identity(), now)]),
            published: self.link || was_published,
        };
        let message = self
            .outbox
            .send_task_hints(std::slice::from_ref(&hint), now);
        self.queue(message);
        log(&format!("task hint {hint_id}: a sealed hint ({state})"));
        self.task_floor.remove(&hint_id);
        // A fact of it still waiting is older than this one: done.
        self.task_pending.retain(|f| f.hint_id != hint_id);
        self.tasks.insert(hint_id, tracked);
    }

    /// Whether a fact of the task `hint_id` can be signed now: the link is
    /// up, and the task is tracked (its later hint replaces its earlier
    /// one), or it is new, no other fact waits ahead of it, and there is
    /// room ([`HostPush::task_room`]). Otherwise it waits
    /// ([`HostPush::defer_task`]).
    pub fn task_signable(&self, hint_id: &str) -> bool {
        self.link
            && (self.tasks.contains_key(hint_id)
                || (self.task_pending.is_empty() && self.task_room()))
    }

    /// Room for a new task's hints: fewer than [`MAX_TASKS`] tracked, or
    /// one [`HostPush::make_task_room`] may forget.
    fn task_room(&self) -> bool {
        self.tasks.len() < MAX_TASKS
            || self
                .tasks
                .values()
                .any(|t| t.unacked.is_empty() || !t.published)
    }

    /// A task's fact that can't be signed now (the link is down, or a new
    /// task finds no room, [`HostPush::task_signable`]): kept, its latest
    /// fact only (a newer one replaces it in its place), and signed at the
    /// link's return or as room frees ([`HostPush::next_pending_task`]), so
    /// its hint's `created_at` is when it can go. Nothing is kept while
    /// push is suppressed. At most [`MAX_PENDING_TASKS`] (the oldest
    /// dropped, counted).
    pub fn defer_task(&mut self, fact: TaskStatusFact) {
        if let Some(why) = self.suppressed {
            log(&format!("task hint {}: no hint ({why})", fact.hint_id));
            return;
        }
        if let Some(kept) = self
            .task_pending
            .iter_mut()
            .find(|f| f.hint_id == fact.hint_id)
        {
            *kept = fact;
            return;
        }
        self.task_pending.push_back(fact);
        if self.task_pending.len() > MAX_PENDING_TASKS
            && let Some(dropped) = self.task_pending.pop_front()
        {
            self.unhinted_tasks += 1;
            log(&format!(
                "task hint {}: no hint ({MAX_PENDING_TASKS} tasks wait for the link or for room)",
                dropped.hint_id
            ));
        }
    }

    /// A waiting fact that can be signed now, taken out of the queue: with
    /// the link up, a tracked task's first (it needs no room), else the
    /// oldest waiting while there is room ([`HostPush::task_room`]); `None`
    /// when none can. The caller signs each it takes (`R9Host`, which reads
    /// the rules again, the recipient among them).
    pub fn next_pending_task(&mut self) -> Option<TaskStatusFact> {
        if !self.link || self.task_pending.is_empty() {
            return None;
        }
        let tracked = self
            .task_pending
            .iter()
            .position(|f| self.tasks.contains_key(&f.hint_id));
        match tracked {
            Some(at) => self.task_pending.remove(at),
            None if self.task_room() => self.task_pending.pop_front(),
            None => None,
        }
    }

    /// Drops every waiting fact (hosting went off or paused, or the welcome
    /// stopped listing `host.task_hints`): a fact is never signed later,
    /// out of date, once the task's settling went unhinted. Counted as
    /// unhinted.
    pub fn drop_pending_tasks(&mut self) {
        for fact in std::mem::take(&mut self.task_pending) {
            self.unhinted_tasks += 1;
            log(&format!(
                "task hint {}: no hint (hosting is off or task hints are not listed)",
                fact.hint_id
            ));
        }
    }

    /// Drops the task `hint_id`'s waiting fact (its sender is no recipient
    /// any more: a newer fact of it found so).
    pub fn drop_pending_task(&mut self, hint_id: &str) {
        self.task_pending.retain(|f| f.hint_id != hint_id);
    }

    /// The relay's `push_ack` (any other relay message is ignored): each
    /// identity it names is done; an acknowledged resolved hint ends its
    /// approval, an alert whose every hint is acknowledged ends its
    /// tracking. Returns how many tracked identities it acknowledged.
    pub fn ack(&mut self, message: &serde_json::Value) -> usize {
        let acks = push::parse_push_ack(message);
        if acks.is_empty() {
            return 0;
        }
        self.outbox.on_ack(&acks);
        let mut matched = 0;
        let mut ended = Vec::new();
        for ack in &acks {
            for (id, t) in self.approvals.iter_mut() {
                if t.unacked.remove(ack).is_some() {
                    matched += 1;
                    t.published = true;
                }
                if matches!(ack, Identity::Resolved { key } if *key == t.approval.key) {
                    ended.push(id.clone());
                }
            }
        }
        for id in ended {
            self.forget(&id);
        }
        let mut acknowledged = Vec::new();
        for ack in &acks {
            if let Identity::Alert { key, .. } = ack
                && let Some(t) = self.alerts.get_mut(&key.alert_id)
                && t.unacked.remove(ack).is_some()
            {
                matched += 1;
                t.published = true;
                if t.unacked.is_empty() {
                    acknowledged.push(key.alert_id.clone());
                }
            }
        }
        for id in acknowledged {
            self.forget_alert(&id);
        }
        let mut resolved = Vec::new();
        for ack in &acks {
            match ack {
                Identity::UnlockOpen { key, .. } => {
                    if let Some(t) = self.unlocks.get_mut(&key.unlock_id)
                        && t.unlock.key == *key
                        && t.unacked.remove(ack).is_some()
                    {
                        matched += 1;
                        t.published = true;
                        t.delivered = true;
                    }
                }
                Identity::UnlockResolved { key } => {
                    if let Some(t) = self.unlocks.get(&key.unlock_id)
                        && t.unlock.key == *key
                    {
                        matched += usize::from(t.unacked.contains_key(ack));
                        resolved.push(key.unlock_id.clone());
                    }
                }
                _ => {}
            }
        }
        for id in resolved {
            self.forget_unlock(&id);
        }
        let mut resolved = Vec::new();
        for ack in &acks {
            match ack {
                Identity::KeyOpen { key, .. } => {
                    if let Some(t) = self.key_needs.get_mut(&key.need_id)
                        && t.need.key == *key
                        && t.unacked.remove(ack).is_some()
                    {
                        matched += 1;
                        t.published = true;
                    }
                }
                Identity::KeyResolved { key } => {
                    if let Some(t) = self.key_needs.get(&key.need_id)
                        && t.need.key == *key
                    {
                        matched += usize::from(t.unacked.contains_key(ack));
                        resolved.push(key.need_id.clone());
                    }
                }
                _ => {}
            }
        }
        for id in resolved {
            self.forget_key_need(&id);
        }
        for ack in &acks {
            if let Identity::Task { key, .. } = ack
                && let Some(t) = self.tasks.get_mut(&key.hint_id)
                && t.key == *key
                && t.unacked.remove(ack).is_some()
            {
                // Kept until its window ends: the task's next hint comes
                // after this one.
                matched += 1;
                t.published = true;
            }
        }
        matched
    }

    /// The head moved (or the pass): open hints and alert hints not yet
    /// acknowledged whose device is no longer a recipient at the head
    /// (removed, or lost `control`; a device id is never reused, so its
    /// `enc_key` never changes) are never sent again; what waits for the
    /// link is rebuilt without them. Returns how many were dropped.
    pub fn sync_recipients(&mut self, membership: &Membership, now: u64) -> usize {
        let current: std::collections::BTreeSet<String> = push::recipients(membership)
            .into_iter()
            .map(|(device, _)| device)
            .collect();
        let mut gone = Vec::new();
        for (id, t) in self.approvals.iter_mut() {
            let stale: Vec<Identity> = t
                .unacked
                .keys()
                .filter(|i| matches!(i, Identity::Open { device_id, .. } if !current.contains(device_id)))
                .cloned()
                .collect();
            for i in stale {
                if let Identity::Open { device_id, .. } = &i {
                    log(&format!(
                        "approval {id}: {device_id} is no longer a recipient; its hint is not sent again"
                    ));
                }
                if let Identity::Open { device_id, .. } = &i {
                    t.recipients.remove(device_id);
                }
                t.unacked.remove(&i);
                gone.push(i);
            }
        }
        let mut emptied = Vec::new();
        for (id, t) in self.alerts.iter_mut() {
            let stale: Vec<Identity> = t
                .unacked
                .keys()
                .filter(|i| matches!(i, Identity::Alert { device_id, .. } if !current.contains(device_id)))
                .cloned()
                .collect();
            if stale.is_empty() {
                continue;
            }
            for i in stale {
                if let Identity::Alert { device_id, .. } = &i {
                    log(&format!(
                        "alert {id}: {device_id} is no longer a recipient; its hint is not sent again"
                    ));
                }
                t.unacked.remove(&i);
                gone.push(i);
            }
            if t.unacked.is_empty() {
                emptied.push(id.clone());
            }
        }
        // An unlock's hints go to its custodians: one no longer a custodian
        // at the head (removed, demoted) is never sent its hint again (read
        // only while an unlock is tracked: never while custody doesn't run).
        let custodians: std::collections::BTreeSet<String> =
            if self.unlocks.is_empty() && self.key_needs.is_empty() {
                Default::default()
            } else {
                atem_client::custody::custodians(membership)
                    .into_iter()
                    .map(|c| c.device_id)
                    .collect()
            };
        for (id, t) in self.unlocks.iter_mut() {
            let stale: Vec<Identity> = t
                .unacked
                .keys()
                .filter(|i| matches!(i, Identity::UnlockOpen { device_id, .. } if !custodians.contains(device_id)))
                .cloned()
                .collect();
            for i in stale {
                if let Identity::UnlockOpen { device_id, .. } = &i {
                    log(&format!(
                        "unlock {id}: {device_id} is no longer a custodian; its hint is not sent again"
                    ));
                }
                t.unacked.remove(&i);
                gone.push(i);
            }
        }
        for (id, t) in self.key_needs.iter_mut() {
            let stale: Vec<Identity> = t
                .unacked
                .keys()
                .filter(|i| matches!(i, Identity::KeyOpen { device_id, .. } if !custodians.contains(device_id)))
                .cloned()
                .collect();
            for i in stale {
                if let Identity::KeyOpen { device_id, .. } = &i {
                    log(&format!(
                        "key need {id}: {device_id} is no longer a custodian; its hint is not sent again"
                    ));
                }
                t.unacked.remove(&i);
                gone.push(i);
            }
        }
        // A task's hints go to its sender while it is a recipient: one
        // removed or demoted is never sent its hint again, and its tasks'
        // facts still waiting are dropped.
        self.task_pending.retain(|f| {
            let keep = current.contains(&f.device_id);
            if !keep {
                log(&format!(
                    "task hint {}: {} is no longer a recipient; its waiting fact is dropped",
                    f.hint_id, f.device_id
                ));
            }
            keep
        });
        for (id, t) in self.tasks.iter_mut() {
            let stale: Vec<Identity> = t
                .unacked
                .keys()
                .filter(|i| matches!(i, Identity::Task { device_id, .. } if !current.contains(device_id)))
                .cloned()
                .collect();
            for i in stale {
                log(&format!(
                    "task hint {id}: {} is no longer a recipient; its hint is not sent again",
                    t.device_id
                ));
                t.unacked.remove(&i);
                gone.push(i);
            }
        }
        if gone.is_empty() {
            return 0;
        }
        self.outbox.on_ack(&gone);
        for id in emptied {
            self.forget_alert(&id);
        }
        if self.link && !self.out.is_empty() {
            // Messages already waiting may hold them: rebuilt from what is
            // still pending (a resend now is idempotent at the relay).
            self.out.clear();
            self.out_bytes = 0;
            for m in self.outbox.reconnect(now) {
                self.queue(m);
            }
        }
        gone.len()
    }

    /// The pass: suppression drops everything; the guard ends the opens
    /// and seens of approvals within 15 s of their expiry; what is due for
    /// a resend (every 10 s) is queued while the link is up.
    pub fn tick(&mut self, suppressed: Option<&'static str>, now: u64) {
        if self.suppress(suppressed) {
            return;
        }
        self.prune(now);
        let messages = self.outbox.tick(now);
        if self.link {
            for m in messages {
                self.queue(m);
            }
        }
    }

    /// Atem's link came up (a new generation): everything unacknowledged
    /// goes now, the same bytes.
    pub fn link_up(&mut self, suppressed: Option<&'static str>, now: u64) {
        self.link = true;
        if self.suppress(suppressed) {
            return;
        }
        self.prune(now);
        // Everything still pending goes now: published from here on.
        for t in self.approvals.values_mut() {
            if !t.unacked.is_empty() {
                t.published = true;
            }
        }
        for t in self.alerts.values_mut() {
            t.published = true;
        }
        for t in self.unlocks.values_mut() {
            if !t.unacked.is_empty() {
                t.published = true;
            }
        }
        for t in self.key_needs.values_mut() {
            if !t.unacked.is_empty() {
                t.published = true;
            }
        }
        for t in self.tasks.values_mut() {
            if !t.unacked.is_empty() {
                t.published = true;
            }
        }
        for m in self.outbox.reconnect(now) {
            self.queue(m);
        }
    }

    /// Atem's link dropped: what waited for it goes at the reconnect.
    pub fn link_down(&mut self) {
        self.link = false;
        self.out.clear();
        self.out_bytes = 0;
    }

    /// The device list was pinned again or removed: every approval's and
    /// alert's hints belong to the old identity and are dropped.
    pub fn reset(&mut self) {
        if !self.approvals.is_empty()
            || !self.alerts.is_empty()
            || !self.unlocks.is_empty()
            || !self.key_needs.is_empty()
            || !self.tasks.is_empty()
        {
            // Main's line while no alert or unlock is tracked (always, with
            // the hooks off).
            let alerts = if self.alerts.is_empty() {
                String::new()
            } else {
                format!(" and {} alert(s)", self.alerts.len())
            };
            let unlocks = if self.unlocks.is_empty() {
                String::new()
            } else {
                format!(" and {} unlock(s)", self.unlocks.len())
            };
            let tasks = if self.tasks.is_empty() {
                String::new()
            } else {
                format!(" and {} task hint(s)", self.tasks.len())
            };
            let keys = if self.key_needs.is_empty() {
                String::new()
            } else {
                format!(" and {} key need(s)", self.key_needs.len())
            };
            log(&format!(
                "{} approval(s){alerts}{unlocks}{tasks}{keys} dropped (the device list changed)",
                self.approvals.len()
            ));
        }
        let link = self.link;
        *self = HostPush::default();
        self.link = link;
    }

    /// Hands the queued relay messages to `send`; one it refuses (the link
    /// is full or gone) and the rest wait for the next resend.
    pub fn flush(&mut self, send: &mut dyn FnMut(String) -> bool) {
        while let Some(text) = self.out.pop_front() {
            self.out_bytes -= text.len();
            if !send(text) {
                self.out.clear();
                self.out_bytes = 0;
                return;
            }
        }
    }

    pub fn status(&self, now: u64) -> PushStatus {
        let oldest = self
            .approvals
            .values()
            .flat_map(|t| t.unacked.values())
            .chain(self.alerts.values().flat_map(|t| t.unacked.values()))
            .chain(self.unlocks.values().flat_map(|t| t.unacked.values()))
            .chain(self.key_needs.values().flat_map(|t| t.unacked.values()))
            .chain(self.tasks.values().flat_map(|t| t.unacked.values()))
            .min()
            .copied();
        PushStatus {
            pending: self.outbox.len(),
            oldest_ms: oldest.map(|at| now.saturating_sub(at)),
            suppressed: self.suppressed,
        }
    }

    /// New approvals that got no hint for want of room (tests).
    #[cfg(test)]
    pub fn unhinted(&self) -> u64 {
        self.unhinted
    }

    /// Whether `approval_id` has push state (tests).
    #[cfg(test)]
    pub fn tracks(&self, approval_id: &str) -> bool {
        self.approvals.contains_key(approval_id)
    }

    /// Whether `alert_id` has hints tracked (tests).
    #[cfg(test)]
    pub fn tracks_alert(&self, alert_id: &str) -> bool {
        self.alerts.contains_key(alert_id)
    }

    /// New alerts that got no hint for want of room (tests).
    #[cfg(test)]
    pub fn unhinted_alerts(&self) -> u64 {
        self.unhinted_alerts
    }

    /// Whether the task of `hint_id` has hints tracked (tests).
    #[cfg(test)]
    pub fn tracks_task(&self, hint_id: &str) -> bool {
        self.tasks.contains_key(hint_id)
    }

    /// New tasks that got no hint for want of room (tests).
    #[cfg(test)]
    pub fn unhinted_tasks(&self) -> u64 {
        self.unhinted_tasks
    }

    /// The facts waiting for the link or for room (tests).
    #[cfg(test)]
    pub fn pending_tasks(&self) -> usize {
        self.task_pending.len()
    }

    /// The task `hint_id`'s floor's `created_at`, while it is kept (tests).
    #[cfg(test)]
    pub fn task_floor(&self, hint_id: &str) -> Option<u64> {
        self.task_floor.get(hint_id).map(|(at, _)| *at)
    }

    /// Floors kept (tests).
    #[cfg(test)]
    pub fn task_floors(&self) -> usize {
        self.task_floor.len()
    }

    /// [`HostPush::keep_task_floor`] (tests).
    #[cfg(test)]
    pub fn keep_task_floor_for_test(&mut self, hint_id: &str, created_at: u64, expires_at: u64) {
        self.keep_task_floor(hint_id.to_owned(), (created_at, expires_at));
    }

    // ── Internal ──

    fn usable<'a>(&mut self, signer: Option<Signer<'a>>) -> Option<Signer<'a>> {
        if self.suppressed.is_some() {
            return None;
        }
        signer
    }

    /// Records the suppression state (the caller's, before each call);
    /// when it starts, everything queued is dropped. True while suppressed.
    pub fn suppress(&mut self, suppressed: Option<&'static str>) -> bool {
        match (self.suppressed, suppressed) {
            (None, Some(why)) => {
                let n = self.outbox.len();
                // A host without a device list (r8) has nothing to say.
                if n > 0 || why != NO_LIST {
                    log(&format!(
                        "suppressed ({why}); {n} unacknowledged hint(s)/seen(s) dropped"
                    ));
                }
                let link = self.link;
                *self = HostPush::default();
                self.link = link;
                self.suppressed = Some(why);
            }
            (Some(was), None) => {
                if was != NO_LIST {
                    log("no longer suppressed");
                }
                self.suppressed = None;
            }
            (Some(_), Some(why)) => self.suppressed = Some(why),
            (None, None) => {}
        }
        self.suppressed.is_some()
    }

    /// The guard (opens and seens end at `expires_at − 15 s`) and expiry
    /// (an approval, or an alert's hints, forgotten at `expires_at + 300
    /// s`; an alert's hints have no guard on Atem's side).
    fn prune(&mut self, now: u64) {
        let mut gone = Vec::new();
        for (id, t) in self.approvals.iter_mut() {
            if now >= t.approval.expires_at.saturating_add(RESEND_AFTER_EXPIRY_MS) {
                gone.push(id.clone());
                continue;
            }
            if t.guard_passed(now) {
                let done = t.opens_and_seens();
                if !done.is_empty() {
                    log(&format!(
                        "approval {id}: {} open hint(s)/seen(s) no longer sent (within {} s of its expiry)",
                        done.len(),
                        GUARD_MARGIN_MS / 1000
                    ));
                    self.outbox.on_ack(&done);
                    for d in &done {
                        t.unacked.remove(d);
                    }
                }
            }
        }
        for id in gone {
            self.forget(&id);
        }
        let expired: Vec<String> = self
            .alerts
            .iter()
            .filter(|(_, t)| now >= t.expires_at.saturating_add(RESEND_AFTER_EXPIRY_MS))
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired {
            self.forget_alert(&id);
        }
        let ended: Vec<String> = self
            .unlocks
            .iter()
            .filter(|(_, t)| now >= t.unlock.expires_at.saturating_add(RESEND_AFTER_EXPIRY_MS))
            .map(|(id, _)| id.clone())
            .collect();
        for id in ended {
            self.forget_unlock(&id);
        }
        let done: Vec<String> = self
            .key_needs
            .iter()
            .filter(|(_, t)| now >= t.need.expires_at.saturating_add(RESEND_AFTER_EXPIRY_MS))
            .map(|(id, _)| id.clone())
            .collect();
        for id in done {
            self.forget_key_need(&id);
        }
        let over: Vec<String> = self
            .tasks
            .iter()
            .filter(|(_, t)| now >= t.expires_at.saturating_add(RESEND_AFTER_EXPIRY_MS))
            .map(|(id, _)| id.clone())
            .collect();
        for id in over {
            self.forget_task(&id);
        }
        self.task_floor
            .retain(|_, (_, expires_at)| now < expires_at.saturating_add(RESEND_AFTER_EXPIRY_MS));
    }

    /// Forgets one tracked task to make room, never one with a published
    /// hint still to finish (the relay may hold it): the oldest whose hints
    /// are all acknowledged (its last `created_at` kept as its floor until
    /// its window passes, so its next hint still comes after it), else the
    /// oldest whose hints never went out. False when there is none.
    fn make_task_room(&mut self) -> bool {
        let pick = |want: &dyn Fn(&TrackedTask) -> bool| {
            self.task_order
                .iter()
                .find(|id| self.tasks.get(*id).is_some_and(want))
                .cloned()
        };
        if let Some(victim) = pick(&|t: &TrackedTask| t.unacked.is_empty()) {
            let t = &self.tasks[&victim];
            let floor = (t.created_at, t.expires_at);
            self.forget_task(&victim);
            self.keep_task_floor(victim, floor);
            return true;
        }
        let Some(victim) = pick(&|t: &TrackedTask| !t.published) else {
            return false;
        };
        log(&format!(
            "task hint {victim}: forgotten to make room (its hints never went out)"
        ));
        self.forget_task(&victim);
        true
    }

    /// Keeps a task's last `(created_at, expires_at)` as its floor until
    /// its window passes ([`HostPush::prune`]); past [`MAX_TASK_FLOORS`]
    /// the floor whose window ends first is dropped (the one just kept
    /// among them).
    fn keep_task_floor(&mut self, hint_id: String, floor: (u64, u64)) {
        self.task_floor.insert(hint_id, floor);
        if self.task_floor.len() > MAX_TASK_FLOORS
            && let Some(oldest) = self
                .task_floor
                .iter()
                .min_by_key(|(_, (_, expires_at))| *expires_at)
                .map(|(id, _)| id.clone())
        {
            self.task_floor.remove(&oldest);
        }
    }

    /// Drops a task's hints and everything of them still waiting.
    fn forget_task(&mut self, hint_id: &str) {
        if let Some(t) = self.tasks.remove(hint_id) {
            let pending: Vec<Identity> = t.unacked.into_keys().collect();
            self.outbox.on_ack(&pending);
        }
        self.task_order.retain(|t| t != hint_id);
    }

    /// Takes the task `hint_id`'s hints out of what waits for the link (a
    /// resend queued earlier in this pass).
    fn unqueue_task(&mut self, hint_id: &str) {
        self.unqueue_hints(&|h: &serde_json::Value| {
            h["body"]["kind"] == push::TASK_KIND && h["body"]["hint_id"] == hint_id
        });
    }

    /// Forgets one tracked unlock to make room, never a published one: the
    /// oldest with nothing left to send, else one whose hints never went
    /// out. False when there is none.
    fn make_unlock_room(&mut self) -> bool {
        let pick = |want: &dyn Fn(&TrackedUnlock) -> bool| {
            self.unlock_order
                .iter()
                .find(|id| self.unlocks.get(*id).is_some_and(want))
                .cloned()
        };
        let Some(victim) = pick(&|t: &TrackedUnlock| t.unacked.is_empty())
            .or_else(|| pick(&|t: &TrackedUnlock| !t.published))
        else {
            return false;
        };
        log(&format!(
            "unlock {victim}: forgotten to make room (nothing published left to finish)"
        ));
        self.forget_unlock(&victim);
        true
    }

    /// Forgets one tracked key need to make room, never a published one:
    /// the oldest with nothing left to send, else one whose hints never
    /// went out. False when there is none.
    fn make_key_need_room(&mut self) -> bool {
        let pick = |want: &dyn Fn(&TrackedKeyNeed) -> bool| {
            self.key_need_order
                .iter()
                .find(|id| self.key_needs.get(*id).is_some_and(want))
                .cloned()
        };
        let Some(victim) = pick(&|t: &TrackedKeyNeed| t.unacked.is_empty())
            .or_else(|| pick(&|t: &TrackedKeyNeed| !t.published))
        else {
            return false;
        };
        log(&format!(
            "key need {victim}: forgotten to make room (nothing published left to finish)"
        ));
        self.forget_key_need(&victim);
        true
    }

    /// Drops a key need's hints and everything of them still waiting.
    fn forget_key_need(&mut self, need_id: &str) {
        if let Some(t) = self.key_needs.remove(need_id) {
            // An acknowledged resolved ends every pending entry of its key.
            self.outbox
                .on_ack(&[Identity::KeyResolved { key: t.need.key }]);
        }
        self.key_need_order.retain(|u| u != need_id);
    }

    /// Drops an unlock's hints and everything of them still waiting.
    fn forget_unlock(&mut self, unlock_id: &str) {
        if let Some(t) = self.unlocks.remove(unlock_id) {
            // An acknowledged resolved ends every pending entry of its key.
            self.outbox
                .on_ack(&[Identity::UnlockResolved { key: t.unlock.key }]);
        }
        self.unlock_order.retain(|u| u != unlock_id);
    }

    /// Forgets one tracked alert to make room, never a published one (the
    /// relay may hold its hints): the oldest whose hints never went out.
    /// An alert whose hints are all acknowledged is forgotten at once, so
    /// none of those is left. False when there is none.
    fn make_alert_room(&mut self) -> bool {
        let Some(victim) = self
            .alert_order
            .iter()
            .find(|id| self.alerts.get(*id).is_some_and(|t| !t.published))
            .cloned()
        else {
            return false;
        };
        log(&format!(
            "alert {victim}: forgotten to make room (its hints never went out)"
        ));
        self.forget_alert(&victim);
        true
    }

    /// Takes `alert_id`'s hints out of what waits for the link (a resend
    /// queued earlier in this pass), leaving every other message as it was
    /// queued; a message left with no hint goes.
    fn unqueue_alert(&mut self, alert_id: &str) {
        self.unqueue_hints(&|h: &serde_json::Value| {
            h["body"]["kind"] == push::ALERT_KIND && h["body"]["alert_id"] == alert_id
        });
    }

    /// Takes the hints `named` names out of what waits for the link,
    /// leaving every other message as it was queued; a message left with no
    /// hint goes.
    fn unqueue_hints(&mut self, named: &dyn Fn(&serde_json::Value) -> bool) {
        if self.out.is_empty() {
            return;
        }
        let mut kept = VecDeque::new();
        let mut bytes = 0;
        for text in std::mem::take(&mut self.out) {
            let text = match serde_json::from_str::<serde_json::Value>(&text) {
                Ok(mut m)
                    if m["op"] == "push_hint"
                        && m["hints"]
                            .as_array()
                            .is_some_and(|hs| hs.iter().any(&named)) =>
                {
                    let hints = m["hints"].as_array_mut().expect("an array");
                    hints.retain(|h| !named(h));
                    if hints.is_empty() {
                        continue;
                    }
                    m.to_string()
                }
                _ => text,
            };
            bytes += text.len();
            kept.push_back(text);
        }
        self.out = kept;
        self.out_bytes = bytes;
    }

    /// Drops an alert's hints and everything of them still waiting.
    fn forget_alert(&mut self, alert_id: &str) {
        if let Some(t) = self.alerts.remove(alert_id) {
            let pending: Vec<Identity> = t.unacked.into_keys().collect();
            self.outbox.on_ack(&pending);
        }
        self.alert_order.retain(|a| a != alert_id);
    }

    /// Forgets one tracked approval to make room, never a published
    /// lifecycle: first one with nothing left to send (its resolution
    /// acknowledged, or none ever owed), then one whose opens were never
    /// published, pending or closed (the relay holds nothing of it, so its
    /// resolution is owed to nobody). False when there is none.
    fn make_room(&mut self) -> bool {
        let pick = |want: &dyn Fn(&Tracked) -> bool| {
            self.order
                .iter()
                .find(|id| self.approvals.get(*id).is_some_and(want))
                .cloned()
        };
        let victim =
            pick(&|t: &Tracked| t.unacked.is_empty() && (t.approval.is_closed() || !t.published))
                .or_else(|| pick(&|t: &Tracked| !t.published));
        let Some(victim) = victim else {
            return false;
        };
        log(&format!(
            "approval {victim}: forgotten to make room (nothing published left to finish)"
        ));
        self.forget(&victim);
        true
    }

    /// Drops an approval and everything of it still waiting.
    fn forget(&mut self, approval_id: &str) {
        if let Some(t) = self.approvals.remove(approval_id) {
            // An acknowledged resolved ends every pending entry of its key.
            self.outbox.on_ack(&[Identity::Resolved {
                key: t.approval.key.clone(),
            }]);
        }
        self.order.retain(|a| a != approval_id);
    }

    fn queue(&mut self, message: serde_json::Value) {
        if !self.link {
            return;
        }
        for text in split(message) {
            if self.out_bytes + text.len() > MAX_RELAY_OUT_BYTES {
                // Resent at the next tick (every 10 s).
                log("the link is backed up; the rest waits for the next resend");
                return;
            }
            self.out_bytes += text.len();
            self.out.push_back(text);
        }
    }
}

/// An unlock's hints as signed, each verified as a custodian's app does
/// (one that fails its own check is logged and dropped).
fn verified_unlock_hints(
    unlock_id: &str,
    objects: &[atem_client::SignedObject],
    log_of: &Membership,
    now: u64,
) -> Vec<UnlockHint> {
    objects
        .iter()
        .filter_map(
            |o| match UnlockHint::verify(o, log_of, now, Verifier::Client) {
                Ok(h) => Some(h),
                Err(r) => {
                    log(&format!(
                        "unlock {unlock_id}: a hint failed its own check ({})",
                        r.code()
                    ));
                    None
                }
            },
        )
        .collect()
}

/// A key need's hints as signed, each verified as a custodian's app does
/// (one that fails its own check is logged and dropped).
fn verified_key_hints(
    need_id: &str,
    objects: &[atem_client::SignedObject],
    log_of: &Membership,
    now: u64,
) -> Vec<KeyHint> {
    objects
        .iter()
        .filter_map(
            |o| match KeyHint::verify(o, log_of, now, Verifier::Client) {
                Ok(h) => Some(h),
                Err(r) => {
                    log(&format!(
                        "key need {need_id}: a hint failed its own check ({})",
                        r.code()
                    ));
                    None
                }
            },
        )
        .collect()
}

/// The custodians open key hints go to, by device id.
fn key_recipients_of(hints: &[KeyHint]) -> Vec<String> {
    hints
        .iter()
        .filter_map(|h| match h.identity() {
            Identity::KeyOpen { device_id, .. } => Some(device_id),
            _ => None,
        })
        .collect()
}

/// The custodians open unlock hints go to, by device id.
fn recipients_of(hints: &[UnlockHint]) -> Vec<String> {
    hints
        .iter()
        .filter_map(|h| match h.identity() {
            Identity::UnlockOpen { device_id, .. } => Some(device_id),
            _ => None,
        })
        .collect()
}

/// A `push_hint` whose hints don't fit [`MAX_MESSAGE_BYTES`] as several,
/// in order (one hint always fits); anything else as is.
pub(super) fn split(message: serde_json::Value) -> Vec<String> {
    let text = message.to_string();
    if text.len() <= MAX_MESSAGE_BYTES || message["op"] != "push_hint" {
        return vec![text];
    }
    let Some(hints) = message["hints"].as_array() else {
        return vec![text];
    };
    // The message's own bytes around the array, with margin.
    const FRAME: usize = 64;
    let message_of = |batch: &[serde_json::Value]| {
        serde_json::json!({"type": "relay", "op": "push_hint", "hints": batch}).to_string()
    };
    let mut out = Vec::new();
    let mut batch: Vec<serde_json::Value> = Vec::new();
    let mut bytes = 0;
    for h in hints {
        let n = h.to_string().len() + 1;
        if !batch.is_empty() && FRAME + bytes + n > MAX_MESSAGE_BYTES {
            out.push(message_of(&batch));
            batch.clear();
            bytes = 0;
        }
        bytes += n;
        batch.push(h.clone());
    }
    if !batch.is_empty() {
        out.push(message_of(&batch));
    }
    out
}
