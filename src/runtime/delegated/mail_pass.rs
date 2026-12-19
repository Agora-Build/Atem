//! The receiving host's mailbox clients in the bridge (host-work-v1 §11.5,
//! "The mailbox calls"; the delegated host-work design II.4.2, II.4.3,
//! II.5; designs/offline-tasks.md §3.2): host senders' mailbox with
//! `host.senders` on (the `[host_senders]` opt-in, or the debug-only hook),
//! and the native mailbox with `host.native_mail` on (with `host.delegated`
//! in the on mode, whichever opt-in turned it on), each run the same way
//! ([`MailboxKind`]): the Station link's mailbox messages handed to their
//! client ([`MailboxClient`]) with its store as committed, each page
//! committed in one transaction before anything of it is visible
//! ([`mailbox_store::commit_in`]: host senders' objects decided by
//! [`mailbox_store::DecideCx`], natives' by [`NativeCx`]), a reset marked
//! durably before it is read, the clients' calls handed to the link at the
//! end of the Station step, and each mailbox's gate part copied into the
//! start view: host senders' ([`HostBridge::publish_mail_gate`]) and the
//! native mailbox's with its inbox's senders, natives' only
//! ([`HostBridge::native_mail_gate`], [`HostBridge::publish_native_gate`];
//! designs/offline-tasks.md §3.7).
//!
//! A retired store's owed dones (Astation's answer (b) to the owed dones at
//! a re-verify, #120 7808168877; [`retired_dones`]) are read once for the
//! identity whose store is loaded, handed to each running mailbox's client
//! (`retired_dones_pass`, each pass with the mailboxes' tick), and each
//! answer recorded in the current store (`retired_done_answered`).
//!
//! A mailbox reads and writes only while the store is this identity's (the
//! control feeds loaded for the committed device list and the host's
//! identity, the receipt database healthy, a pinned list): another
//! identity's store, kept while hosting is paused across a re-verify, takes
//! nothing and owes nothing on this link. With a mailbox's feature off
//! nothing of it runs: no table is made, no call goes.
use super::*;
use crate::runtime::delegated::mailbox::{MAX_LIVE_DONES, MailboxClient, MailboxKind, PageCheck};
use crate::runtime::delegated::mailbox_store::{self, Commit, Judge};
use crate::runtime::delegated::native_mail_store::{self, NativeCx};
use crate::runtime::delegated::retired_dones;
use crate::runtime::delegated::station::{Call, MailTo, NativeKnown, Station};
use crate::runtime::delegated::sync::HostIdentity;
use atem_client::control::RelayError;
use atem_client::host_mail::mailbox::MailboxToHost;
use std::sync::atomic::{AtomicU64, Ordering};

/// A runtime.log line that would come at every pass (a store the mailbox
/// can't use): the first, then at powers of two.
pub(super) fn log_limited(count: &AtomicU64, line: impl FnOnce() -> String) {
    let n = count.fetch_add(1, Ordering::Relaxed) + 1;
    if n.is_power_of_two() {
        eprintln!("{} ({n} so far)", line());
    }
}

/// Each mailbox's own count per kind of line (by [`slot`]), so one
/// mailbox's lasting fault never spends the other's log lines.
static UNPREPARED: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];
static UNREADABLE: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];
static UNJUDGED: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];
static UNPRUNED: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];
static UNMARKED: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];
static UNREWOUND: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];
static UNKEYED: AtomicU64 = AtomicU64::new(0);

/// A mailbox's slot in the per-mailbox line counts.
fn slot(kind: MailboxKind) -> usize {
    match kind {
        MailboxKind::Host => 0,
        MailboxKind::Native => 1,
    }
}

/// While the device list stands still, the waiting objects are judged
/// again for a passed expiry at most this often.
const MAIL_REJUDGE_EVERY: std::time::Duration = std::time::Duration::from_secs(10);
/// The mailbox's claims and evidence are pruned at most this often.
const MAIL_PRUNE_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// Both of the host's mailboxes, host senders' first.
const KINDS: [MailboxKind; 2] = [MailboxKind::Host, MailboxKind::Native];

/// One mailbox's pass state in the bridge (host senders' `work.mail`, the
/// native mailbox's `work.native_mail`).
#[derive(Debug, Default)]
pub(super) struct MailState {
    /// The identity whose store has the mailbox's tables
    /// ([`HostBridge::mail_observe`]).
    pub(super) prepared: Option<HostTarget>,
    /// The device-list head, the room freed (`mailbox_store::freed_in`) and
    /// the host keys' changes (`host_keys_changed`) the mailbox's waiting
    /// objects were last judged again at.
    pub(super) rejudged: Option<(HostTarget, u64, atem_client::encoding::Hash32, u64, u64)>,
    /// When the waiting objects were last judged again for an expiry (at
    /// most every [`MAIL_REJUDGE_EVERY`] while the list stands still).
    pub(super) rejudge_at: Option<Instant>,
    /// The last re-judging failed: tried again only after the throttle.
    pub(super) rejudge_failed: bool,
    /// When the mailbox's claims and evidence were last pruned.
    pub(super) pruned_at: Option<Instant>,
    /// Tests: at the mailbox's crash point (after a page's commit, before
    /// its dones), the dones the store owed and the positions of the dones
    /// live then.
    #[cfg(test)]
    pub(super) crash_probe: Vec<(Vec<u64>, Vec<u64>)>,
}

/// A retired store's owed mailbox dones as the bridge holds them
/// (Astation's answer (b) to the owed dones at a re-verify, #120
/// 7808168877; [`retired_dones`]): read once for the identity whose store
/// is loaded, each running mailbox's handed to its client
/// ([`MailboxClient::set_retired_owed`]), each answer recorded.
#[derive(Debug, Default)]
pub(super) struct RetiredState {
    /// The identity (its host and device-list genesis) they were read for.
    for_identity: Option<(HostTarget, Option<atem_client::encoding::Hash32>)>,
    /// The retired stores with dones still owed.
    stores: Vec<retired_dones::RetiredStore>,
    /// The files whose unreadable line went in this run.
    logged: std::collections::BTreeSet<String>,
    /// When a read last failed (the record or the directory): read again
    /// a minute later.
    failed_at: Option<Instant>,
}

/// How long after a failed read of the retired stores it is tried again.
const RETIRED_RETRY_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

static UNRETIRED: AtomicU64 = AtomicU64::new(0);

/// What a mailbox's lines call it.
fn noun(kind: MailboxKind) -> &'static str {
    match kind {
        MailboxKind::Host => "host senders' mailbox",
        MailboxKind::Native => "the native mailbox",
    }
}

impl Station {
    /// The client of the host's mailbox `kind`.
    pub(super) fn client(&self, kind: MailboxKind) -> &MailboxClient {
        match kind {
            MailboxKind::Host => &self.mailbox,
            MailboxKind::Native => &self.native,
        }
    }

    pub(super) fn client_mut(&mut self, kind: MailboxKind) -> &mut MailboxClient {
        match kind {
            MailboxKind::Host => &mut self.mailbox,
            MailboxKind::Native => &mut self.native,
        }
    }
}

impl HostBridge {
    /// The host's identity as the mailbox binds it: the session host's
    /// account, device and trust generation and the pinned list's genesis.
    fn mail_identity(&self) -> Option<HostIdentity> {
        let genesis = self
            .membership
            .as_ref()
            .filter(|m| !m.unpaired())
            .map(|m| m.membership().genesis_hash())?;
        Some(HostIdentity {
            host: self.work_host(),
            genesis: Some(genesis),
            host_key: self.host_key.as_ref().and_then(|key| key.public_key()),
        })
    }

    /// Whether the mailbox `kind` runs: host senders' with `host.senders`,
    /// the native mailbox with `host.native_mail`, each with
    /// `host.delegated`.
    pub(crate) fn mailbox_runs(&self, kind: MailboxKind) -> bool {
        self.features.delegated
            && match kind {
                MailboxKind::Host => self.features.senders,
                MailboxKind::Native => self.features.native_mail,
            }
    }

    /// The pass state of the mailbox `kind`.
    fn mail_state(&mut self, kind: MailboxKind) -> &mut MailState {
        match kind {
            MailboxKind::Host => &mut self.work.mail,
            MailboxKind::Native => &mut self.work.native_mail,
        }
    }

    /// The store host senders' mailbox reads and writes, and the identity
    /// it binds (the module docs): none with `host.senders` off (the
    /// opt-in, or the debug hook, turns it on).
    pub(crate) fn mail_store(&self) -> Option<(&Store, HostIdentity)> {
        self.mail_store_of(MailboxKind::Host)
    }

    /// [`HostBridge::mail_store`] of the mailbox `kind`.
    pub(crate) fn mail_store_of(&self, kind: MailboxKind) -> Option<(&Store, HostIdentity)> {
        if !self.mailbox_runs(kind) {
            return None;
        }
        let identity = self.mail_identity()?;
        let list = self.start_view().list.clone();
        delegated_feed_pass::loaded(&self.work, list.as_ref(), &identity.host)?;
        Some((self.work.store.as_ref()?, identity))
    }

    /// Each running mailbox's store as committed, for its client (none:
    /// not loaded, or a stored state of another identity, fail closed). A
    /// mailbox's tables are made in this identity's store first.
    pub(crate) fn mail_observe(&mut self) {
        for kind in KINDS {
            self.mail_observe_of(kind);
        }
    }

    pub(crate) fn mail_observe_of(&mut self, kind: MailboxKind) {
        if !self.mailbox_runs(kind) || self.station.is_none() {
            return;
        }
        if let Some((store, identity)) = self.mail_store_of(kind)
            && self.mail_state_prepared(kind) != Some(&identity.host)
        {
            let made = match kind {
                // The sending host's outbox tables too (`remote_send`),
                // admission's (`admit`) and the results back's
                // (`results_back`).
                MailboxKind::Host => mailbox_store::prepare(store)
                    .and_then(|()| crate::runtime::delegated::remote_send::prepare(store))
                    .and_then(|()| crate::runtime::delegated::admit::prepare(store))
                    .and_then(|()| crate::runtime::delegated::results_back::prepare(store)),
                MailboxKind::Native => native_mail_store::prepare(store),
            };
            match made {
                Ok(()) => self.mail_state(kind).prepared = Some(identity.host),
                Err(error) => log_limited(&UNPREPARED[slot(kind)], || {
                    format!(
                        "atem runtime: {}'s tables couldn't be made ({error:#})",
                        noun(kind)
                    )
                }),
            }
        }
        let observed = self.mail_store_of(kind).and_then(|(store, identity)| {
            match mailbox_store::read_in(store, kind, &identity) {
                Ok(observed) => Some(observed),
                Err(error) => {
                    log_limited(&UNREADABLE[slot(kind)], || {
                        format!(
                            "atem runtime: {}'s state unreadable ({error:#})",
                            noun(kind)
                        )
                    });
                    None
                }
            }
        });
        if let Some(station) = self.station.as_mut() {
            station.client_mut(kind).observe(observed);
        }
    }

    /// The identity whose store has the mailbox `kind`'s tables.
    fn mail_state_prepared(&self, kind: MailboxKind) -> Option<&HostTarget> {
        match kind {
            MailboxKind::Host => self.work.mail.prepared.as_ref(),
            MailboxKind::Native => self.work.native_mail.prepared.as_ref(),
        }
    }

    /// A mailbox message on the link, after it was read strictly, for the
    /// client the Station link routed it to ([`MailTo`]; both take a
    /// refusal).
    pub(crate) fn mail_inbound(&mut self, to: MailTo, message: Result<MailboxToHost, RelayError>) {
        // Answers to this host's own puts (the sending host's outbox): host
        // senders' puts client's whichever mailbox runs, which counts one
        // it never asked for as unsolicited (a host running the native
        // mailbox alone puts nothing).
        if let Ok(answer @ (MailboxToHost::Stored(_) | MailboxToHost::PutRefused(_))) = message {
            self.outbox_answer(answer);
            self.mail_step();
            return;
        }
        let kinds: &[MailboxKind] = match to {
            MailTo::Host => &[MailboxKind::Host],
            MailTo::Native => &[MailboxKind::Native],
            MailTo::Both => &KINDS,
        };
        for &kind in kinds {
            if self.mailbox_runs(kind) {
                self.mail_inbound_of(kind, message.clone());
            }
        }
        self.mail_step();
    }

    /// The mailbox `kind`'s message.
    fn mail_inbound_of(&mut self, kind: MailboxKind, message: Result<MailboxToHost, RelayError>) {
        self.mail_observe_of(kind);
        let Some(station) = self.station.as_mut() else {
            return;
        };
        let client = station.client_mut(kind);
        let check = match message {
            Ok(MailboxToHost::SyncResult(page)) => client.on_page(Ok(page)),
            Err(error) => client.on_page(Err(error)),
            Ok(MailboxToHost::SyncRefused { .. }) => {
                client.on_sync_refused();
                PageCheck::Nothing
            }
            Ok(MailboxToHost::DoneRefused { mailbox_id, .. }) => {
                client.on_done_refused(mailbox_id.as_deref());
                PageCheck::Nothing
            }
            Ok(MailboxToHost::DoneResult(result)) => {
                // A retired store's by the live call's own mark (review M4).
                match client.on_done_result(result) {
                    Some((mailbox_id, position, true)) => {
                        self.retired_done_answered(kind, &mailbox_id, position)
                    }
                    Some((mailbox_id, position, false)) => {
                        self.mail_done_answered(kind, &mailbox_id, position)
                    }
                    None => {}
                }
                PageCheck::Nothing
            }
            // Answers to this host's own puts: `mail_inbound`'s.
            Ok(MailboxToHost::Stored(_) | MailboxToHost::PutRefused(_)) => PageCheck::Nothing,
        };
        if let PageCheck::Apply(applying) = check {
            self.mail_commit(kind, applying);
        }
    }

    /// The done of `position` answered: no longer owed (a write that fails
    /// leaves it owed, sent again: harmless). A retired store's is recorded
    /// in its own record instead ([`HostBridge::retired_done_answered`]).
    fn mail_done_answered(&mut self, kind: MailboxKind, mailbox_id: &str, position: u64) {
        if let Some((store, identity)) = self.mail_store_of(kind)
            && let Err(error) =
                mailbox_store::done_answered_in(store, kind, &identity, mailbox_id, position)
        {
            eprintln!(
                "atem runtime: an answered done of {} couldn't be cleared ({error:#})",
                noun(kind)
            );
        }
        self.mail_observe_of(kind);
    }

    /// This host as the receiver its objects are decided with (design
    /// II.4.2; designs/offline-tasks.md §3.2, the native mailbox's too):
    /// its committed device list, its own identity's host id and trust
    /// generation with the keys that list accepts (`host_enc::
    /// recipient_at`, which first brings the key file to the list: a
    /// rotation's promotion and the retirements due, before any mail is
    /// opened), and the delegated clock's `D`. None while the list doesn't
    /// serve, `D` can't be read, or the key file can't be brought to the
    /// list: nothing is decided then.
    pub(super) fn mail_receiver(
        &mut self,
    ) -> Option<(
        crate::session_protocol::membership::ListState,
        crate::session_protocol::r9::host_enc::HostRecipient,
        u64,
    )> {
        let view = self.start_view();
        let list = view.list.clone().filter(FeedStore::serves)?;
        let now = delegated_host_key_pass::view_now(&view)?;
        let now_ms = now.d_ms;
        drop(view);
        let host = self.work_host();
        let receiver = match crate::session_protocol::r9::host_enc::recipient_at(
            self.pairing.as_ref()?,
            host.atem_device_id,
            host.host_trust_gen,
            &list.membership,
            Some(now),
        ) {
            Ok(receiver) => receiver,
            Err(why) => {
                log_limited(&UNKEYED, || {
                    format!(
                        "atem runtime: host encryption key: {why}; no mailbox object is decided"
                    )
                });
                return None;
            }
        };
        self.host_keys_reconciled(&receiver.reconciled);
        Some((list, receiver, now_ms))
    }

    /// A page that answers the mailbox `kind`'s live call, committed from
    /// the store's own cursor in one transaction: its objects' decisions,
    /// their rows, the dones owed and the cursor. Only then is any done
    /// sent.
    fn mail_commit(
        &mut self,
        kind: MailboxKind,
        applying: crate::runtime::delegated::mailbox::Applying,
    ) {
        let receiver = if applying.page.objects.is_empty() {
            None
        } else {
            self.mail_receiver()
        };
        let limits = self.work.mail_limits;
        let committed = match self.mail_store_of(kind) {
            Some((store, identity)) => {
                let host_cx;
                let native_cx;
                let judge: Option<&dyn Judge> = match (&receiver, kind) {
                    (None, _) => None,
                    (Some((list, r, now_ms)), MailboxKind::Host) => {
                        host_cx = mailbox_store::DecideCx {
                            list: &list.membership,
                            recipient: &r.recipient,
                            provider: &r.provider,
                            now_ms: *now_ms,
                            limits,
                        };
                        Some(&host_cx)
                    }
                    (Some((list, r, now_ms)), MailboxKind::Native) => {
                        native_cx = NativeCx {
                            list: &list.membership,
                            recipient: &r.recipient,
                            provider: &r.provider,
                            now_ms: *now_ms,
                            limits,
                        };
                        Some(&native_cx)
                    }
                };
                mailbox_store::commit_in(store, kind, &identity, &applying.page, judge)
            }
            None => Ok(Commit::Undecided),
        };
        // Debug builds: the runtime is killed here, the page's decisions
        // and owed dones durable, no done sent yet (tests: what the store
        // owes and which dones are live at that point).
        if matches!(&committed, Ok(Commit::Committed(c)) if !c.decided.is_empty()) {
            #[cfg(not(test))]
            match kind {
                MailboxKind::Host => crate::runtime::test_hooks::crash_point(
                    "crash_after_mailbox_commit",
                    "after a mailbox page's commit, before its dones",
                ),
                MailboxKind::Native => crate::runtime::test_hooks::crash_point(
                    "crash_after_native_mailbox_commit",
                    "after a native mailbox page's commit, before its dones",
                ),
            }
            #[cfg(test)]
            {
                let owed = self
                    .mail_store_of(kind)
                    .and_then(|(store, identity)| {
                        mailbox_store::owed_dones_in(store, kind, &identity).ok()
                    })
                    .unwrap_or_default();
                let live = self
                    .station
                    .as_ref()
                    .map(|station| station.client(kind).live_done_positions())
                    .unwrap_or_default();
                self.mail_state(kind).crash_probe.push((owed, live));
            }
        }
        self.mail_observe_of(kind);
        // Admission takes what the page opened on the next pass (host
        // senders' and natives', designs/offline-tasks.md §3.3).
        if matches!(&committed, Ok(Commit::Committed(c)) if !c.decided.is_empty()) {
            self.work.admit_due = true;
            // And the sending host's results back what it kept.
            if kind == MailboxKind::Host {
                self.work.results_due = true;
            }
        }
        let Some(station) = self.station.as_mut() else {
            return;
        };
        let client = station.client_mut(kind);
        match committed {
            Ok(Commit::Committed(_)) => client.committed(applying),
            Ok(Commit::Stale) => client.failed(),
            Ok(Commit::Undecided) => client.failed(),
            Err(error) => {
                eprintln!(
                    "atem runtime: a page of {} couldn't be committed ({error:#}); nothing of it applied, asked again",
                    noun(kind)
                );
                client.failed();
            }
        }
    }

    /// After every mailbox step: a reset found is marked durably before
    /// it is read (rule 7), a rewind due is made, each mailbox's gate part
    /// goes to the start view, and the mailboxes' alert lines to
    /// runtime.log.
    pub(crate) fn mail_step(&mut self) {
        for kind in KINDS {
            if self.mailbox_runs(kind) {
                self.mail_step_of(kind);
            }
        }
        if self.mailbox_runs(MailboxKind::Host) {
            self.publish_mail_gate();
        } else {
            self.mail_lines();
        }
        self.publish_native_gate();
    }

    /// Both mailboxes' alert lines not written yet, to runtime.log.
    fn mail_lines(&mut self) {
        let Some(station) = self.station.as_mut() else {
            return;
        };
        for kind in KINDS {
            for line in station.client_mut(kind).take_lines() {
                eprintln!("{line}");
            }
        }
    }

    fn mail_step_of(&mut self, kind: MailboxKind) {
        let due = self
            .station
            .as_ref()
            .and_then(|station| station.client(kind).reset_due());
        if let Some(mailbox_id) = due {
            let marked = self.mail_store_of(kind).map(|(store, identity)| {
                mailbox_store::mark_reset_in(store, kind, &identity, &mailbox_id)
            });
            match marked {
                Some(Ok(())) => {
                    self.mail_observe_of(kind);
                    if let Some(station) = self.station.as_mut() {
                        station.client_mut(kind).reset_written();
                    }
                }
                // Nothing is asked of it until it is marked.
                Some(Err(error)) => log_limited(&UNMARKED[slot(kind)], || {
                    format!(
                        "atem runtime: a reset of {} not marked ({error:#})",
                        noun(kind)
                    )
                }),
                None => {}
            }
        }
        // Room freed since an object was left on the Station for want of
        // it (ruling R31), or `D` past the expiry of every such object
        // (review P4: the Station has dropped them): the cursor rewound
        // durably, then read again.
        let now_d = self.start_view().now_d_ms;
        let due = self.station.as_ref().is_some_and(|station| {
            let client = station.client(kind);
            client.rewind_due()
                || client
                    .skip_expires()
                    .zip(now_d)
                    .is_some_and(|(expires, now)| expires <= now)
        });
        if due {
            let now = now_d.unwrap_or(0);
            let rewound = self.mail_store_of(kind).map(|(store, identity)| {
                mailbox_store::rewind_if_room_in(store, kind, &identity, now)
            });
            match rewound {
                Some(Ok(true)) => {
                    self.mail_observe_of(kind);
                    if let Some(station) = self.station.as_mut() {
                        station.client_mut(kind).cursor_rewound();
                    }
                }
                Some(Err(error)) => log_limited(&UNREWOUND[slot(kind)], || {
                    format!("atem runtime: {} not rewound ({error:#})", noun(kind))
                }),
                _ => {}
            }
        }
    }

    /// The mailbox `kind`'s waiting objects judged again, in one
    /// transaction, after the committed device list moved or once one's
    /// expiry passed (design II.4.2): those decided owe their dones.
    /// Nothing is read beyond the store while nothing waits or neither
    /// changed.
    fn mail_rejudge(&mut self, kind: MailboxKind) {
        let due = {
            let Some((store, identity)) = self.mail_store_of(kind) else {
                return;
            };
            let Ok(Some(earliest)) = mailbox_store::pending_expiry_in(store, kind) else {
                return;
            };
            let view = self.start_view();
            let Some(head) = view.list.as_ref().map(|l| l.membership.head()) else {
                return;
            };
            let state = match kind {
                MailboxKind::Host => &self.work.mail,
                MailboxKind::Native => &self.work.native_mail,
            };
            // A passed expiry, or a failed attempt, is tried again only
            // after the throttle; a list that moved at once.
            let throttled = state
                .rejudge_at
                .is_some_and(|at| at.elapsed() < MAIL_REJUDGE_EVERY);
            let expired = view.now_d_ms.is_some_and(|now| earliest <= now) && !throttled;
            // Room freed since moves it too (review P1): a waiting object
            // that decided to open with no room is judged again then.
            let freed = mailbox_store::freed_in(store, kind).unwrap_or(0);
            // And a change of the keys this host accepts (a rotation's
            // promotion, a retirement): what waits for a key may settle.
            let key = (
                identity.host,
                head.seq,
                head.hash,
                freed,
                self.work.host_keys_changed,
            );
            let moved =
                state.rejudged.as_ref() != Some(&key) && !(state.rejudge_failed && throttled);
            (expired || moved).then_some(key)
        };
        let Some(key) = due else {
            return;
        };
        self.mail_state(kind).rejudge_at = Some(std::time::Instant::now());
        let Some((list, receiver, now_ms)) = self.mail_receiver() else {
            return;
        };
        let limits = self.work.mail_limits;
        let Some((store, identity)) = self.mail_store_of(kind) else {
            return;
        };
        let judged = match kind {
            MailboxKind::Host => {
                let cx = mailbox_store::DecideCx {
                    list: &list.membership,
                    recipient: &receiver.recipient,
                    provider: &receiver.provider,
                    now_ms,
                    limits,
                };
                mailbox_store::rejudge_in(store, kind, &identity, &cx)
            }
            MailboxKind::Native => {
                let cx = NativeCx {
                    list: &list.membership,
                    recipient: &receiver.recipient,
                    provider: &receiver.provider,
                    now_ms,
                    limits,
                };
                mailbox_store::rejudge_in(store, kind, &identity, &cx)
            }
        };
        self.mail_state(kind).rejudge_failed = judged.is_err();
        match judged {
            Ok(decided) => {
                self.mail_state(kind).rejudged = Some(key);
                // Admission takes what opened on the next pass.
                self.work.admit_due |= !decided.is_empty();
            }
            Err(error) => log_limited(&UNJUDGED[slot(kind)], || {
                format!(
                    "atem runtime: {}'s waiting objects not judged again ({error:#})",
                    noun(kind)
                )
            }),
        }
    }

    /// The mailbox `kind`'s claims, evidence and (host senders') kept
    /// results whose time is over (a margin after their object's expiry,
    /// on the delegated clock's `D`), at most once a minute.
    fn mail_prune(&mut self, kind: MailboxKind) {
        if self
            .mail_state(kind)
            .pruned_at
            .is_some_and(|at| at.elapsed() < MAIL_PRUNE_EVERY)
        {
            return;
        }
        let Some(now_ms) = self.start_view().now_d_ms else {
            return;
        };
        // Not while a forward jump's anchor is pending: `D` may still come
        // back down, and pruning on it would be early (review O3). A step
        // the OS reports synchronized makes no anchor: admission's own
        // dedupe of `(sender host, message id)` against its permanent
        // records is what keeps a pruned claim from re-admitting a request.
        if self
            .work
            .clock
            .as_ref()
            .is_some_and(crate::runtime::host_clock::HostClock::anchored)
        {
            return;
        }
        let Some((store, _)) = self.mail_store_of(kind) else {
            return;
        };
        let pruned = match kind {
            // Admission's early stops past their expiry too: their request
            // can no longer come (review M1: here, never under an anchor).
            MailboxKind::Host => mailbox_store::prune(store, now_ms)
                .and_then(|_| crate::runtime::delegated::admit::prune_stops(&store.db, now_ms))
                .and_then(|_| crate::runtime::delegated::admit::prune_refusals(&store.db, now_ms))
                .and_then(|_| {
                    crate::runtime::delegated::results_back::prune_replies(&store.db, now_ms)
                })
                .map(drop),
            // Admission's early stops past their expiry too (offline-
            // tasks.md §3.5).
            MailboxKind::Native => mailbox_store::prune_in(store, kind, now_ms)
                .and_then(|_| native_mail_store::prune_stops(&store.db, now_ms))
                .map(|pruned| {
                    // A place freed: a held stop is decided again.
                    self.work.native_held_due |= pruned > 0;
                }),
        };
        if let Err(error) = pruned {
            log_limited(&UNPRUNED[slot(kind)], || {
                format!(
                    "atem runtime: {}'s records not pruned ({error:#})",
                    noun(kind)
                )
            });
        }
        self.mail_state(kind).pruned_at = Some(std::time::Instant::now());
    }

    /// A retired store's owed dones (Astation's answer (b), #120
    /// 7808168877; [`retired_dones`]), each pass: read for the identity
    /// whose store is loaded (once, or a minute after a failed read), a
    /// store past its bound done with, and each running mailbox's handed to
    /// its client (none while no store is loaded for this identity).
    fn retired_dones_pass(&mut self) {
        // Only a host running the native mailbox (review I2): its links
        // announce `host.native_mail`, where Astation's Station echoes a
        // refusal. One without it sends none: those objects expire on the
        // Station.
        if !self.mailbox_runs(MailboxKind::Native) {
            self.retired_hand_over(false);
            return;
        }
        let running: Vec<MailboxKind> = KINDS
            .into_iter()
            .filter(|&kind| self.mailbox_runs(kind))
            .collect();
        let loaded = running.iter().find_map(|&kind| {
            self.mail_store_of(kind)
                .map(|(_, identity)| (kind, identity))
        });
        let Some((kind, identity)) = loaded else {
            self.retired_hand_over(false);
            return;
        };
        let key = (identity.host.clone(), identity.genesis);
        let wall = host_now().wall_ms;
        // The delegated clock's `D` (review M3): a wall clock set back
        // doesn't stretch the bound past `D`'s.
        let now_d = self.start_view().now_d_ms;
        if self.work.retired.for_identity.as_ref() != Some(&key)
            && self
                .work
                .retired
                .failed_at
                .is_none_or(|at| at.elapsed() >= RETIRED_RETRY_EVERY)
        {
            let mut logged = std::mem::take(&mut self.work.retired.logged);
            let read = self.mail_store_of(kind).map(|(store, identity)| {
                retired_dones::scan(store, &identity, wall, now_d, &mut logged)
            });
            self.work.retired.logged = logged;
            match read {
                Some(Ok(stores)) => {
                    self.work.retired.stores = stores;
                    self.work.retired.for_identity = Some(key);
                    self.work.retired.failed_at = None;
                }
                Some(Err(error)) => {
                    self.work.retired.stores.clear();
                    self.work.retired.failed_at = Some(Instant::now());
                    log_limited(&UNRETIRED, || {
                        format!(
                            "atem runtime: the retired stores' owed mailbox dones not read ({error:#}); tried again in a minute"
                        )
                    });
                }
                None => {}
            }
        }
        // A store past its bound: every object it owed a done for has
        // expired.
        let expired: Vec<String> = self
            .work
            .retired
            .stores
            .iter()
            .filter(|s| s.expired(wall, now_d))
            .map(|s| s.file.clone())
            .collect();
        if !expired.is_empty() {
            self.work
                .retired
                .stores
                .retain(|s| !expired.contains(&s.file));
            if let Some((store, _)) = self.mail_store_of(kind) {
                for file in &expired {
                    if let Err(error) =
                        retired_dones::finish(store, file, retired_dones::why::EXPIRED)
                    {
                        log_limited(&UNRETIRED, || {
                            format!(
                                "atem runtime: the retired store {file} not recorded done with ({error:#})"
                            )
                        });
                    }
                }
            }
        }
        self.retired_hand_over(true);
    }

    /// Each mailbox client's share of the retired stores' owed dones (none
    /// for a mailbox that doesn't run, or while `loaded` is false).
    fn retired_hand_over(&mut self, loaded: bool) {
        let owed = |kind: MailboxKind, this: &Self| -> Vec<(String, u64)> {
            if !loaded || !this.mailbox_runs(kind) {
                return Vec::new();
            }
            this.work
                .retired
                .stores
                .iter()
                .flat_map(|s| s.owed.iter())
                .filter(|d| d.kind == kind)
                .map(|d| (d.mailbox_id.clone(), d.position))
                .collect()
        };
        let shares: Vec<(MailboxKind, Vec<(String, u64)>)> = KINDS
            .into_iter()
            .map(|kind| (kind, owed(kind, self)))
            .collect();
        if let Some(station) = self.station.as_mut() {
            for (kind, share) in shares {
                station.client_mut(kind).set_retired_owed(share);
            }
        }
    }

    /// The answered retired store's done `(mailbox_id, position)` of
    /// mailbox `kind` (the live call's own mark, review M4): recorded
    /// answered in the current store (a write that fails leaves it
    /// unrecorded: a restart sends it again, answered the same), and the
    /// store done with once it owes none.
    fn retired_done_answered(&mut self, kind: MailboxKind, mailbox_id: &str, position: u64) {
        let is = |d: &retired_dones::RetiredDone| {
            d.kind == kind && d.mailbox_id == mailbox_id && d.position == position
        };
        let Some(i) = self
            .work
            .retired
            .stores
            .iter()
            .position(|s| s.owed.iter().any(is))
        else {
            return;
        };
        let file = self.work.retired.stores[i].file.clone();
        self.work.retired.stores[i].owed.retain(|d| !is(d));
        let done_with = self.work.retired.stores[i].owed.is_empty();
        if done_with {
            self.work.retired.stores.remove(i);
        }
        if let Some((store, _)) = self.mail_store_of(kind) {
            let written =
                retired_dones::answered(store, &file, mailbox_id, position).and_then(|()| {
                    if done_with {
                        retired_dones::finish(store, &file, retired_dones::why::ANSWERED)
                    } else {
                        Ok(())
                    }
                });
            if let Err(error) = written {
                log_limited(&UNRETIRED, || {
                    format!(
                        "atem runtime: an answered done of the retired store {file} not recorded ({error:#})"
                    )
                });
            }
        }
        self.retired_hand_over(true);
    }

    /// The pass's tick, after its messages: each running mailbox's waiting
    /// objects judged again when due, a call unanswered for 35 s retired,
    /// a sync due asked; then the sending host's puts.
    pub(crate) fn mail_tick(&mut self, now_mono: u64) {
        let kinds: Vec<MailboxKind> = KINDS
            .into_iter()
            .filter(|&kind| self.mailbox_runs(kind))
            .collect();
        if kinds.is_empty() {
            return;
        }
        for kind in kinds {
            // The tables made first (N1), then the waiting objects and
            // pruning.
            self.mail_observe_of(kind);
            self.mail_rejudge(kind);
            self.mail_prune(kind);
            self.mail_observe_of(kind);
            if let Some(station) = self.station.as_mut() {
                station.client_mut(kind).tick(now_mono);
            }
        }
        // A retired store's owed dones, for the clients' next calls.
        self.retired_dones_pass();
        self.mail_step();
        // The sending host's puts.
        if self.mailbox_runs(MailboxKind::Host) {
            self.outbox_tick(now_mono);
        }
    }

    /// Host senders' gate part and the senders their inbox holds into the
    /// start view (host senders only, design II.5), from one observation
    /// of the store. Both mailboxes' alert lines go to runtime.log here.
    pub(crate) fn publish_mail_gate(&mut self) {
        self.mail_lines();
        let Some(station) = self.station.as_mut() else {
            self.start_view().gates.set_mailbox(false);
            return;
        };
        let open = station.mailbox.open();
        let undecided = station.mailbox.undecided();
        let mut view = self.start_view();
        view.gates.set_mailbox(open);
        view.gates.set_mailbox_undecided(undecided);
    }

    /// The native mailbox's inputs to natives' gate (designs/offline-
    /// tasks.md §3.7): its part ([`NativePart`]) and the natives
    /// (`device_id`s) whose starts their own inbox rows hold, read from the
    /// committed rows. The part follows what the live Station link tells
    /// of the native mailbox's announcement ([`Station::native_known`]):
    /// nothing to wait for with no Station on the link, or once the live
    /// link's `heads`, read after this host's announcement on its socket,
    /// tell none; the client's own gate part once one is announced;
    /// closed for whatever isn't known yet, and while the native mailbox's
    /// state isn't loaded (its rows can't be read: fail closed). Closed
    /// too while it runs and the bridge has no Station link object that
    /// reads it (before the first link sync: never open by default). None
    /// only while `host.native_mail` is off.
    pub(crate) fn native_mail_gate(&self) -> Option<NativeMailGate> {
        if !self.mailbox_runs(MailboxKind::Native) {
            return None;
        }
        let Some(station) = self.station.as_ref().filter(|s| s.native_mail()) else {
            return Some(NativeMailGate {
                part: NativePart::Closed(NO_NATIVE_LINK.into()),
                undecided: std::collections::BTreeSet::new(),
            });
        };
        let client = &station.native;
        let part = match station.native_known() {
            NativeKnown::Announced => match client.closed() {
                None => NativePart::Open,
                Some(why) => NativePart::Closed(why),
            },
            NativeKnown::Unknown(why) => NativePart::Closed(why.into()),
            _ if !client.loaded() => NativePart::Closed(MailboxClient::UNLOADED.into()),
            NativeKnown::NoStation => NativePart::NoStation,
            NativeKnown::NotAnnounced => NativePart::NotAnnounced,
        };
        Some(NativeMailGate {
            part,
            undecided: client.undecided(),
        })
    }

    /// The native mailbox's part and its inbox's senders into the start
    /// view ([`HostBridge::native_mail_gate`]; off while `host.native_mail`
    /// is): after each Station step, mailbox step and admission, before
    /// anything of the pass is dispatched.
    pub(crate) fn publish_native_gate(&mut self) {
        use crate::runtime::delegated::gate::NativeMail;
        let (part, undecided) = match self.native_mail_gate() {
            None => (NativeMail::Off, std::collections::BTreeSet::new()),
            Some(gate) => (gate.part.gate(), gate.undecided),
        };
        self.start_view().gates.set_native_mail(part, undecided);
    }

    /// `atem status`'s mailboxes' part, on the `Control feeds:` line: each
    /// running mailbox's (host senders' with `host.senders`, the native
    /// mailbox's with `host.native_mail`), why it is closed or read to its
    /// head, the inbox rows that wait and the mailbox's alerts.
    pub(crate) fn mail_status(&self) -> Option<String> {
        let station = self.station.as_ref()?;
        let mut parts: Vec<String> = Vec::new();
        if self.mailbox_runs(MailboxKind::Host) {
            parts.push(mail_part(MailboxKind::Host, &station.mailbox));
        }
        // The native mailbox's part whenever it holds natives' tasks: closed
        // (announced and not read to its head, or not known on the live
        // link, with why), or its rows waiting; and once announced (read to
        // its head). With none to wait for and no row, nothing
        // (designs/offline-tasks.md §3.7).
        if let Some(gate) = self.native_mail_gate() {
            let client = &station.native;
            let part = match gate.part {
                NativePart::Open => Some(mail_part(MailboxKind::Native, client)),
                NativePart::Closed(why) => Some(with_alerts(
                    MailboxKind::Native,
                    client,
                    format!("the native mailbox not checked ({why})"),
                )),
                NativePart::NoStation | NativePart::NotAnnounced => {
                    client.holding().map(|holding| {
                        with_alerts(
                            MailboxKind::Native,
                            client,
                            format!("the native mailbox not announced; {holding}"),
                        )
                    })
                }
            };
            parts.extend(part);
        }
        (!parts.is_empty()).then(|| parts.join("; "))
    }

    /// The mailbox calls to hand the link now, both mailboxes' syncs and
    /// dones, then this host's puts.
    ///
    /// **Rule 8's limits are the link's**, whichever way a Station counts
    /// them (Atem's reading, for Astation's agreement; host-work-v1 §11.5,
    /// "The native mailbox on the receiving host"): one `mailbox_sync` live
    /// per link generation and at most [`MAX_LIVE_DONES`] dones, shared by
    /// the host's two mailboxes. A mailbox's sync waits, unsent, while the
    /// other's is live; when both wait, the one that didn't send the last
    /// goes first, so neither starves. While both owe dones each keeps at
    /// most half the dones live; one owing alone may use all 8 (as on a
    /// `[host_senders]` host whose Station has no native mailbox).
    pub(crate) fn mail_outgoing(&mut self) -> Vec<Call> {
        let mut calls: Vec<Call> = Vec::new();
        let running: Vec<MailboxKind> = KINDS
            .into_iter()
            .filter(|&kind| self.mailbox_runs(kind))
            .collect();
        let echoed = self.mailbox_runs(MailboxKind::Native);
        let Some(station) = self.station.as_mut() else {
            return Vec::new();
        };
        // The link announced `host.native_mail` and the Station took it (its
        // `heads` carry the native mailbox): refusals are echoed on it, and
        // only there does a retired store's done go (review I2).
        let echoed = echoed && station.native.announced().is_some();
        for &kind in &running {
            station.client_mut(kind).set_refusals_echoed(echoed);
        }
        // The link's dones split only while every running mailbox owes some.
        let share = if running.len() > 1
            && running
                .iter()
                .all(|&kind| station.client(kind).owes_dones())
        {
            MAX_LIVE_DONES / running.len()
        } else {
            MAX_LIVE_DONES
        };
        let mut sync_live = running.iter().any(|&kind| station.client(kind).live_sync());
        // The one that didn't send the last sync first.
        let mut order = running.clone();
        if let Some(last) = self.work.mail_sync_last {
            order.sort_by_key(|&kind| kind == last);
        }
        for kind in order {
            // Never more than the link's 8 live in all.
            let others: usize = running
                .iter()
                .filter(|&&other| other != kind)
                .map(|&other| station.client(other).live_done_count())
                .sum();
            let max_dones = share.min(MAX_LIVE_DONES.saturating_sub(others));
            let out = station
                .client_mut(kind)
                .take_outgoing_with(!sync_live, max_dones);
            if !out.sync.is_empty() {
                sync_live = true;
                self.work.mail_sync_last = Some(kind);
            }
            calls.extend(out.sync.into_iter().map(Call::MailboxSync));
            calls.extend(out.dones.into_iter().map(Call::MailboxDone));
        }
        if self.mailbox_runs(MailboxKind::Host) {
            calls.extend(self.outbox_outgoing());
        }
        calls
    }
}

/// Why the native part is closed with `host.native_mail` running and no
/// Station link object reading it yet (the first link sync makes one).
const NO_NATIVE_LINK: &str = "the Station link isn't up yet";

/// The native mailbox's part of natives' gate (designs/offline-tasks.md
/// §3.7), as the bridge reads it ([`HostBridge::native_mail_gate`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NativePart {
    /// No Station on the link ([`NativeKnown::NoStation`]): nothing to
    /// wait for; the caught-up channel opens a native's gate.
    NoStation,
    /// The live link's `heads`, read after this host's announcement on its
    /// socket, tell no native mailbox ([`NativeKnown::NotAnnounced`]):
    /// nothing to wait for; the caught-up channel opens a native's gate.
    NotAnnounced,
    /// Announced and read to its head, nothing waiting for room.
    Open,
    /// Every native waits, why, as `atem status` says it: announced and not
    /// read to its head, not known on the live link
    /// ([`NativeKnown::Unknown`]), or the native mailbox's state not loaded.
    Closed(String),
}

impl NativePart {
    /// For the state dump: `no_station`, `not_announced`, `open`, or
    /// `closed: <why>`.
    pub(crate) fn dump(&self) -> String {
        match self {
            NativePart::NoStation => "no_station".into(),
            NativePart::NotAnnounced => "not_announced".into(),
            NativePart::Open => "open".into(),
            NativePart::Closed(why) => format!("closed: {why}"),
        }
    }

    /// The part as the start view holds it.
    pub(crate) fn gate(&self) -> crate::runtime::delegated::gate::NativeMail {
        use crate::runtime::delegated::gate::NativeMail;
        match self {
            NativePart::NoStation | NativePart::NotAnnounced => NativeMail::NotAnnounced,
            NativePart::Open => NativeMail::Open,
            NativePart::Closed(_) => NativeMail::Closed,
        }
    }
}

/// The native mailbox's inputs to natives' gate
/// ([`HostBridge::native_mail_gate`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NativeMailGate {
    pub part: NativePart,
    /// The natives whose own inbox rows wait for admission.
    pub undecided: std::collections::BTreeSet<String>,
}

/// One mailbox's part of `atem status`'s `Control feeds:` line.
fn mail_part(kind: MailboxKind, client: &MailboxClient) -> String {
    let name = match kind {
        MailboxKind::Host => "host senders' mailbox",
        MailboxKind::Native => "the native mailbox",
    };
    let part = match (client.closed(), client.holding()) {
        (None, None) => format!("{name} read to its head"),
        (None, Some(holding)) => format!("{name} read to its head; {holding}"),
        (Some(why), _) => format!("{name} not checked ({why})"),
    };
    with_alerts(kind, client, part)
}

/// A mailbox's status `part` with its alerts in this run.
fn with_alerts(kind: MailboxKind, client: &MailboxClient, part: String) -> String {
    let alerts = match kind {
        MailboxKind::Host => "mailbox alert(s)",
        MailboxKind::Native => "native mailbox alert(s)",
    };
    match client.alerts() {
        (0, _) | (_, None) => part,
        (n, Some(latest)) => {
            format!("{part}; {n} {alerts} since the start, the latest: {latest}")
        }
    }
}
