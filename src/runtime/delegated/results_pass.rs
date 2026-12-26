//! (`impl HostBridge`) The sending host's receipts back (the delegated
//! host-work design II.4.4; host-work-v1 §11.5, "On the sending host"); the
//! answers' store is [`results_back`].
//!
//! - **The drain** ([`HostBridge::results_drain`]): every receipt the mailbox
//!   kept (`mailbox_results`) is judged with the shared core's
//!   `accept_result_among` against the items this host sent to its sender,
//!   before anything reads it; then, in one `BEGIN IMMEDIATE` transaction, its
//!   effect and its removal from the mailbox's results. The one with the
//!   highest `n` is the item's status there (`collab::received`), and a Completed
//!   one's answer is recorded (kept as data when its sender is removed, or
//!   may no longer message this host). One signed beyond this host's list and
//!   one a local fault left undecided wait; what `accept_result` refuses for
//!   good is dropped, with a runtime.log line. Run on the pass after the
//!   mailbox kept an object, and once a minute for those that wait.
//! - **The delivery** ([`HostBridge::remote_answers`]): an answer `due` is
//!   delivered once, as data, into the session that sent the item (a local
//!   task carrying it, its prompt framed as another host's result), only
//!   while that session runs (the same process), within 24 h of its receipt,
//!   and while its sender is still a host this one takes work from (not
//!   removed, a live project with `messaging` holding both:
//!   designs/projects.md §6).
//!   Otherwise it is kept as data, for `atem message status`. A delivery
//!   that still waits is looked at again each pass: one whose sender no
//!   longer qualifies is cancelled and its answer kept.
use super::*;
use crate::runtime::collab::{self, results};
use crate::runtime::delegated::remote_send;
use crate::runtime::delegated::results_back::{self, Delivering};
use atem_client::host_mail::receive::reason::DOES_NOT_ANSWER_OUTBOX_ROW;
use atem_client::host_mail::{
    ExpectedResult, MailBody, ResultVerdict, accept_result_among, parse_object,
};
use atem_client::membership::Membership;
use std::collections::HashMap;
use std::sync::atomic::AtomicU64;

/// Kept receipts judged per drain, at most (the mailbox keeps 256).
const RESULTS_PER_DRAIN: usize = 256;
/// Receipts that wait (a list advance) are judged again at most this often.
const RESULTS_AGAIN_EVERY: Duration = Duration::from_secs(60);

static DROPPED: AtomicU64 = AtomicU64::new(0);
static UNAPPLIED: AtomicU64 = AtomicU64::new(0);

/// What an answer's delivery check found.
enum Check {
    /// Delivered now, into the session that sent the item.
    Go(Box<collab::Sent>, wire::Target),
    /// Not now, maybe later (no list read yet, the queue full).
    Wait,
    /// Never: kept as data.
    Keep,
}

/// Whether `list` still lets `d`'s sender reach this host `me`
/// (designs/projects.md §6): a current host at the `add_host` generation and
/// membership epoch its answer was accepted under (review M1: verified
/// again, or removed and added again, the key it came under is gone), in one
/// live project whose `messaging` is `true` with this host.
fn still_sends(list: &Membership, me: &str, d: &Delivering) -> bool {
    let host_id = d.host_id.as_str();
    list.host(host_id)
        .is_some_and(|h| h.host_trust_gen == d.sender_gen)
        && list.host_membership_epoch(host_id) == Some(d.sender_epoch)
        && list.may_message(host_id, me)
}

impl HostBridge {
    /// The results pass, each scheduling pass while hosting runs: the drain
    /// when due, then the deliveries.
    pub(super) fn results_pass(&mut self, sessions: &BTreeMap<SessionId, BrokerSession>) {
        let due = std::mem::take(&mut self.work.results_due)
            || self
                .work
                .results_drained_at
                .is_none_or(|at| at.elapsed() >= RESULTS_AGAIN_EVERY);
        if due {
            self.results_drain();
        }
        self.remote_answers(sessions);
    }

    /// Every receipt the mailbox kept judged and applied (the module docs).
    pub(super) fn results_drain(&mut self) {
        // Debug builds: held while a test says (`<pty faults>/hold_results`).
        if crate::runtime::test_hooks::results_held() {
            return;
        }
        // Nothing can be judged now (the store isn't this identity's, the
        // list doesn't serve, no `D`): tried again on the next pass (the
        // receiver, which reads this host's key, only once the store is).
        if self.mail_store().is_none() {
            self.work.results_due = true;
            return;
        }
        let Some((list, receiver, now_d)) = self.mail_receiver() else {
            self.work.results_due = true;
            return;
        };
        let Some((store, _)) = self.mail_store() else {
            return;
        };
        let kept = match results_back::kept(&store.db, RESULTS_PER_DRAIN) {
            Ok(kept) => kept,
            Err(error) => {
                super::delegated_mail_pass::log_limited(&UNAPPLIED, || {
                    format!("atem runtime: hosts' receipts not read ({error:#})")
                });
                return;
            }
        };
        // The items a sender's receipts may be about, read once a drain per
        // sender and generation (review L7).
        let mut rows_of: HashMap<(String, u64), Vec<ExpectedResult>> = HashMap::new();
        for (hash, bytes) in kept {
            if let Err(error) =
                self.result_judged(store, &list, &receiver, now_d, &mut rows_of, &hash, &bytes)
            {
                super::delegated_mail_pass::log_limited(&UNAPPLIED, || {
                    format!("atem runtime: a host's receipt not applied ({error:#}); tried again")
                });
            }
        }
        self.work.results_drained_at = Some(Instant::now());
        self.mail_observe();
    }

    /// One kept receipt judged with the shared core against the items sent to
    /// its sender (`rows_of`, read once), then, in one `BEGIN IMMEDIATE`
    /// transaction, applied or dropped with its removal. One left undecided
    /// (a local fault, or signed beyond this host's list) stays, bounded by
    /// the share and its expiry.
    #[allow(clippy::too_many_arguments)]
    fn result_judged(
        &self,
        store: &Store,
        list: &crate::session_protocol::membership::ListState,
        receiver: &crate::session_protocol::r9::host_enc::HostRecipient,
        now_d: u64,
        rows_of: &mut HashMap<(String, u64), Vec<ExpectedResult>>,
        hash: &str,
        bytes: &[u8],
    ) -> anyhow::Result<()> {
        let drop = |reason: &str| -> anyhow::Result<()> {
            super::delegated_mail_pass::log_limited(&DROPPED, || {
                format!("atem runtime: a host's receipt refused ({reason}); dropped")
            });
            let tx = store.immediate()?;
            results_back::judged(&tx, hash)?;
            Ok(tx.commit()?)
        };
        let Ok(object) = parse_object(bytes) else {
            return drop("its bytes don't read");
        };
        let Ok((_, body)) = MailBody::from_object(&object) else {
            return drop("its bytes don't read");
        };
        let key = (body.sender.host_id.clone(), body.sender.host_trust_gen);
        if !rows_of.contains_key(&key) {
            let since = now_d.saturating_sub(results_back::CANDIDATES_SINCE_MS);
            let found = results_back::candidates(&store.db, &body.sender, since)?;
            rows_of.insert(key.clone(), found);
        }
        let rows = &rows_of[&key];
        if rows.is_empty() {
            return drop(DOES_NOT_ANSWER_OUTBOX_ROW);
        }
        let judged = accept_result_among(
            &object,
            &list.membership,
            &receiver.recipient,
            rows,
            &receiver.provider,
            now_d,
        );
        let (receipt, kept, c) = match (judged.verdict, judged.row) {
            (ResultVerdict::Accepted { receipt, .. }, Some(i)) => (receipt, false, &rows[i]),
            (ResultVerdict::NotDelivered { receipt, .. }, Some(i)) => (receipt, true, &rows[i]),
            (ResultVerdict::Pending { .. } | ResultVerdict::Unavailable { .. }, _) => {
                return Ok(());
            }
            (ResultVerdict::Refused { reason, .. }, _)
            | (ResultVerdict::RefusedAuthenticated { reason, .. }, _) => return drop(reason),
            (_, None) => return drop(DOES_NOT_ANSWER_OUTBOX_ROW),
        };
        let id = receipt.id();
        let tx = store.immediate()?;
        let sender = &c.recipient;
        if let Some(row) = collab::sent(&tx, id)?
            && collab::received(&tx, &sender.host_id, &receipt)?
        {
            let finished = receipt.status().finished(row.sent.kind);
            remote_send::settle(&tx, id, &sender.host_id, finished)?;
            if let Some(reply) = receipt.answer() {
                // The sender's `add_host` generation (the row's, which the
                // check held it to) and membership epoch now (review M1).
                let epoch = list.membership.host_membership_epoch(&sender.host_id);
                let standing = (sender.host_trust_gen, epoch.unwrap_or(0));
                let until = now_d.saturating_add(hw::MAX_LIFETIME_MS);
                results_back::record(&tx, c, until, reply, kept, body.created_at, standing)?;
            }
        }
        results_back::judged(&tx, hash)?;
        Ok(tx.commit()?)
    }

    /// The answers due delivered or kept, and the deliveries that still wait
    /// looked at again (the module docs). Wall time, as this host's own
    /// return grants.
    pub(super) fn remote_answers(&mut self, sessions: &BTreeMap<SessionId, BrokerSession>) {
        let Some(store) = self.work.store.as_ref() else {
            return;
        };
        let now = host_now().wall_ms;
        let (due, queued) = match (
            results_back::due(&store.db),
            results_back::queued(&store.db),
        ) {
            (Ok(due), Ok(queued)) => (due, queued),
            (Err(error), _) | (_, Err(error)) => {
                super::delegated_mail_pass::log_limited(&UNAPPLIED, || {
                    format!("atem runtime: hosts' answers not read ({error:#})")
                });
                return;
            }
        };
        let failed = |error: anyhow::Error| {
            super::delegated_mail_pass::log_limited(&UNAPPLIED, || {
                format!("atem runtime: a host's answer not delivered ({error:#}); tried again")
            });
        };
        for d in due {
            let check = self.answer_check(&d, sessions, now);
            if let Err(error) = self.answer_deliver(&d, check) {
                failed(error);
            }
        }
        let Some(list) = self.send_list() else {
            return;
        };
        let me = self.work_host().atem_device_id;
        for d in queued.iter().filter(|d| !still_sends(&list, &me, d)) {
            let kept = (|| -> anyhow::Result<()> {
                let work_id = d.work_id.as_deref().unwrap_or_default();
                let store = self.work.store.as_ref().unwrap();
                if let Some(mut task) = store.work(work_id)? {
                    self.stop_task(&mut task, Reason::SenderRemoved)?;
                }
                let tx = store.immediate()?;
                results_back::keep(&tx, d)?;
                Ok(tx.commit()?)
            })();
            if let Err(error) = kept {
                failed(error);
            }
        }
    }

    /// Whether `d`'s answer may be delivered at `now`.
    fn answer_check(
        &self,
        d: &Delivering,
        sessions: &BTreeMap<SessionId, BrokerSession>,
        now: u64,
    ) -> Check {
        let Some(list) = self.send_list() else {
            return Check::Wait;
        };
        let me = self.work_host().atem_device_id;
        if now >= d.expires_at || !still_sends(&list, &me, d) {
            return Check::Keep;
        }
        let sent = self
            .work
            .store
            .as_ref()
            .and_then(|store| collab::sent(&store.db, &d.task_id).ok().flatten());
        // One the owner's terminal sent has no session to deliver into.
        match sent.map(|row| row.sent) {
            Some(sent) => match sent.origin.clone() {
                Some(origin) if self.collab_origin_live(&origin, sessions) => {
                    Check::Go(Box::new(sent), origin.target)
                }
                _ => Check::Keep,
            },
            None => Check::Keep,
        }
    }

    /// `d`'s answer delivered as `check` says: a local task carrying it into
    /// the session that sent the item, or kept, as one that can't be carried
    /// is; a full queue only delays it.
    fn answer_deliver(&self, d: &Delivering, check: Check) -> anyhow::Result<()> {
        let store = self.work.store.as_ref().unwrap();
        let task = match check {
            Check::Wait => return Ok(()),
            Check::Keep => None,
            Check::Go(sent, to) => results_back::answer(&store.db, &d.task_id)?
                .map(|reply| {
                    let task = results::delivery_task(
                        &sent.workflow_id,
                        &to,
                        d.expires_at,
                        &reply.text,
                        reply.context.clone(),
                    )?;
                    anyhow::Ok((task, reply))
                })
                .transpose()?
                .filter(|(task, _)| collab::task_problem(task).is_none()),
        };
        let Some((task, reply)) = task else {
            let tx = store.immediate()?;
            results_back::keep(&tx, d)?;
            return Ok(tx.commit()?);
        };
        if !store.work_room()? {
            return Ok(());
        }
        let Ok(admission) = self.admission(&Sender::Local) else {
            return Ok(());
        };
        let digest = hw::digest(&serde_json::to_vec(&(&reply.result_id, &reply.digest))?);
        let record = self.new_work_record(&Sender::Local, admission, digest, &task);
        let tx = store.immediate()?;
        // Named first: the task is known for a delivery as it is inserted.
        results_back::delivered(&tx, d, &task.task_id)?;
        store.enqueue(&record)?;
        Ok(tx.commit()?)
    }
}
