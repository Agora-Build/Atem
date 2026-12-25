//! (`impl HostBridge`) The sending host's results back (the delegated
//! host-work design II.4.4; host-work-v1 §11.5, "On the sending host"); its
//! store is [`results_back`].
//!
//! - **The drain** ([`HostBridge::results_drain`]): every status and result
//!   the mailbox kept (`mailbox_results`) is judged with the shared core's
//!   `accept_result_among` against this host's rows to its sender, before
//!   anything reads it; then, in one `BEGIN IMMEDIATE` transaction, its
//!   effect and its removal from the mailbox's results. A status moves its
//!   row and its task's state, a refusal refuses its row, a result records
//!   its reply (kept as data when its sender is removed, or may no longer
//!   message this host). One signed beyond this host's list and one a local
//!   fault left undecided wait; what `accept_result` refuses for good is
//!   dropped, with a runtime.log line. Run on the pass after the mailbox
//!   kept an object, and once a minute for those that wait.
//! - **The delivery** ([`HostBridge::remote_deliveries`]): a reply `due` is
//!   delivered once, as data, into the session that sent the item, by
//!   stage 1's result delivery (a local task carrying it, its prompt framed
//!   as another host's result), only while its return grant is live (the
//!   same process of the session, the item unexpired, its task not
//!   cancelled, failed or expired) and its sender is still a host this one
//!   takes work from (not removed, a live project with `messaging` holding
//!   both: designs/projects.md §6). Otherwise it is kept as data, with why.
//!   A delivery queued but not started is looked at again each pass: one
//!   whose grant or sender no longer qualifies is cancelled and its reply
//!   kept.
use super::*;
use crate::runtime::collab::{self, results};
use crate::runtime::delegated::remote_send;
use crate::runtime::delegated::results_back::{self, Delivering};
use atem_client::host_mail::receive::reason::{
    DOES_NOT_ANSWER_OUTBOX_ROW, NOT_DELIVERED_NO_MESSAGING_PROJECT, NOT_DELIVERED_SENDER_REMOVED,
};
use atem_client::host_mail::{
    ExpectedResult, MailBody, ResultPlain, ResultVerdict, accept_result_among, parse_object,
};
use atem_client::host_principal::host_principal;
use atem_client::membership::Membership;
use std::collections::HashMap;
use std::sync::atomic::AtomicU64;

/// Kept results judged per drain, at most (the mailbox keeps 256).
const RESULTS_PER_DRAIN: usize = 256;
/// Replies looked at for delivery per pass, at most.
const DELIVERIES_PER_PASS: usize = 64;
/// Results that wait (a list advance) are judged again at most this often.
const RESULTS_AGAIN_EVERY: Duration = Duration::from_secs(60);

static DROPPED: AtomicU64 = AtomicU64::new(0);
static UNAPPLIED: AtomicU64 = AtomicU64::new(0);

/// What a reply's delivery check found.
enum Check {
    /// Delivered now, into the session that sent the item.
    Go(Box<results::Origin>),
    /// Not now, maybe later (no list read yet, the queue full).
    Wait,
    /// Never: kept as data, with why.
    Keep(&'static str),
}

/// Why `d`'s reply isn't delivered while `list` says so
/// (designs/projects.md §6): its sender removed, or no longer at the
/// `add_host` generation and membership epoch it was accepted under
/// (review M1: verified again, or removed and added again; `removed`, the
/// key it came under being gone), or no live project whose `messaging` is
/// `true` holds both it and this host (`me`).
fn not_delivered(list: &Membership, me: &str, d: &Delivering) -> Option<&'static str> {
    let host_id = d.host_id.as_str();
    if list
        .host(host_id)
        .is_none_or(|h| h.host_trust_gen != d.sender_gen)
        || list.host_membership_epoch(host_id) != Some(d.sender_epoch)
    {
        return Some(NOT_DELIVERED_SENDER_REMOVED);
    }
    (!list.may_message(host_id, me)).then_some(NOT_DELIVERED_NO_MESSAGING_PROJECT)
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
        self.remote_deliveries(sessions);
    }

    /// Every result the mailbox kept judged and applied (the module docs).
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
                    format!("atem runtime: host senders' results not read ({error:#})")
                });
                return;
            }
        };
        // The rows a sender's results may answer, read once a drain per
        // sender and generation (review L7).
        let mut rows_of: HashMap<(String, u64), Vec<ExpectedResult>> = HashMap::new();
        for (hash, bytes) in kept {
            if let Err(error) =
                self.result_judged(store, &list, &receiver, now_d, &mut rows_of, &hash, &bytes)
            {
                super::delegated_mail_pass::log_limited(&UNAPPLIED, || {
                    format!("atem runtime: a host's result not applied ({error:#}); tried again")
                });
            }
        }
        self.work.results_drained_at = Some(Instant::now());
        self.mail_observe();
    }

    /// One kept result judged with the shared core against the rows to its
    /// sender (`rows_of`, read once), then, in one `BEGIN IMMEDIATE`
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
                format!("atem runtime: a host's result refused ({reason}); dropped")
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
        let (plain, kept, c) = match (judged.verdict, judged.row) {
            (ResultVerdict::Accepted { plain, .. }, Some(i)) => (plain, None, &rows[i]),
            (ResultVerdict::NotDelivered { plain, reason, .. }, Some(i)) => {
                (plain, Some(reason), &rows[i])
            }
            (ResultVerdict::Pending { .. } | ResultVerdict::Unavailable { .. }, _) => {
                return Ok(());
            }
            (ResultVerdict::Refused { reason, .. }, _)
            | (ResultVerdict::RefusedAuthenticated { reason, .. }, _) => return drop(reason),
            (_, None) => return drop(DOES_NOT_ANSWER_OUTBOX_ROW),
        };
        // The sender's `add_host` generation (the row's, which the check
        // held it to) and membership epoch now (review M1).
        let sender = &c.recipient;
        let epoch = list.membership.host_membership_epoch(&sender.host_id);
        let standing = (sender.host_trust_gen, epoch.unwrap_or(0));
        let tx = store.immediate()?;
        match &plain {
            // The one recipient is the item (`receipt_valid`).
            ResultPlain::Status { recipients, .. } => {
                for receipt in recipients {
                    results_back::apply_status(&tx, c, receipt, body.created_at)?;
                }
            }
            ResultPlain::Refusal { object_id, refused } => {
                let host = &c.recipient.host_id;
                remote_send::refused_by_receiver(&tx, object_id, host, refused)?;
            }
            ResultPlain::Result { reply, .. } => {
                results_back::record_reply(&tx, c, reply, kept, body.created_at, standing)?;
            }
        }
        results_back::judged(&tx, hash)?;
        Ok(tx.commit()?)
    }

    /// The replies due delivered or kept, and the deliveries queued but not
    /// started looked at again (the module docs). Wall time, as stage 1's
    /// return grants.
    pub(super) fn remote_deliveries(&mut self, sessions: &BTreeMap<SessionId, BrokerSession>) {
        let Some(store) = self.work.store.as_ref() else {
            return;
        };
        let now = host_now().wall_ms;
        let (due, queued) = match (
            results_back::due(&store.db, DELIVERIES_PER_PASS),
            results_back::queued(&store.db),
        ) {
            (Ok(due), Ok(queued)) => (due, queued),
            (Err(error), _) | (_, Err(error)) => {
                super::delegated_mail_pass::log_limited(&UNAPPLIED, || {
                    format!("atem runtime: host senders' replies not read ({error:#})")
                });
                return;
            }
        };
        for d in due {
            let check = self.remote_delivery_check(&d, sessions, now, true);
            if let Err(error) = self.remote_deliver(&d, check) {
                super::delegated_mail_pass::log_limited(&UNAPPLIED, || {
                    format!("atem runtime: a host's reply not delivered ({error:#}); tried again")
                });
            }
        }
        for d in queued {
            let Check::Keep(why) = self.remote_delivery_check(&d, sessions, now, false) else {
                continue;
            };
            let undelivered = (|| -> anyhow::Result<()> {
                let store = self.work.store.as_ref().unwrap();
                let tx = store.immediate()?;
                if let Some(mut task) = d
                    .work_id
                    .as_deref()
                    .map(|id| store.work(id))
                    .transpose()?
                    .flatten()
                    && matches!(task.status.state, WorkState::Queued | WorkState::Blocked)
                {
                    task.status.state = WorkState::Cancelled;
                    task.status.detail = format!("not delivered: {why}");
                    store.save_work(&task)?;
                }
                results_back::keep(&tx, &d, why)?;
                Ok(tx.commit()?)
            })();
            if let Err(error) = undelivered {
                super::delegated_mail_pass::log_limited(&UNAPPLIED, || {
                    format!("atem runtime: a host's reply delivery not ended ({error:#})")
                });
            }
        }
        // A delivery task that ended (or whose outcome is unknown) settles
        // its row, with why when it didn't deliver (review M2).
        let store = self.work.store.as_ref().unwrap();
        let settled = results_back::ended(&store.db).and_then(|ended| {
            for d in ended {
                let work = d.work.as_ref().map(|(s, w)| (s.as_str(), w.as_str()));
                let (_, says, Some(final_state)) =
                    results_back::delivery_says(Some("queued"), None, work)
                else {
                    continue;
                };
                let detail = (final_state != "delivered").then_some(says.as_str());
                let tx = store.immediate()?;
                results_back::settle(&tx, &d, final_state, detail)?;
                tx.commit()?;
            }
            Ok(())
        });
        if let Err(error) = settled {
            super::delegated_mail_pass::log_limited(&UNAPPLIED, || {
                format!("atem runtime: a host's reply delivery not settled ({error:#})")
            });
        }
    }

    /// Whether `d`'s reply may be delivered now (`due`: also its expiry and
    /// its task's state; a queued delivery expires and ends by itself).
    fn remote_delivery_check(
        &self,
        d: &Delivering,
        sessions: &BTreeMap<SessionId, BrokerSession>,
        now: u64,
        due: bool,
    ) -> Check {
        let Some(list) = self.send_list() else {
            return Check::Wait;
        };
        let me = self.work_host().atem_device_id;
        if let Some(why) = not_delivered(&list, &me, d) {
            return Check::Keep(why);
        }
        let sent = self
            .work
            .store
            .as_ref()
            .and_then(|store| collab::sent(&store.db, &d.task_id).ok().flatten());
        // One the owner's terminal sent has no session to deliver into:
        // kept, and shown with no detail (`collab::view`).
        let origin = sent.and_then(|(sent, ..)| sent.origin);
        let Some(origin) = origin else {
            return Check::Keep(collab_bridge::SENDER_GONE);
        };
        if due && now >= d.expires_at {
            return Check::Keep(results_back::GRANT_EXPIRED);
        }
        // A completed task's reply is its answer: delivered as any reply.
        if due && matches!(d.state.as_str(), "cancelled" | "expired" | "failed") {
            return Check::Keep(results_back::TASK_ENDED);
        }
        if !self.collab_origin_live(&origin, sessions) {
            return Check::Keep(collab_bridge::SENDER_GONE);
        }
        Check::Go(Box::new(origin))
    }

    /// `d`'s reply delivered as `check` says: a local task carrying it into
    /// the origin session (stage 1's result delivery), or kept; one that
    /// can't be carried is kept with why (`result could not be delivered:
    /// …`); a full queue only delays it.
    fn remote_deliver(&self, d: &Delivering, check: Check) -> anyhow::Result<()> {
        let store = self.work.store.as_ref().unwrap();
        let origin = match check {
            Check::Wait => return Ok(()),
            Check::Keep(why) => {
                let tx = store.immediate()?;
                results_back::keep(&tx, d, why)?;
                return Ok(tx.commit()?);
            }
            Check::Go(origin) => origin,
        };
        let Some(reply) = d.reply.as_ref() else {
            return Ok(());
        };
        let task = results::delivery_task(
            &d.workflow_id,
            &origin.target,
            d.expires_at,
            &reply.text,
            reply.context.clone(),
        )?;
        if let Some(problem) = collab::task_problem(&task) {
            let tx = store.immediate()?;
            results_back::keep(&tx, d, &format!("{}{problem}", results::UNDELIVERED))?;
            return Ok(tx.commit()?);
        }
        if !store.has_room()? {
            return Ok(());
        }
        let Ok(admission) = self.admission(&Sender::Local) else {
            return Ok(());
        };
        let tx = store.immediate()?;
        let work_id = task.task_id.clone();
        let digest = hw::digest(&serde_json::to_vec(&(&reply.result_id, &reply.digest))?);
        let mut record = self.new_work_record(&Sender::Local, admission, digest, &task);
        record.status.detail = format!(
            "a reply from {}; waiting for the originating agent",
            host_principal(&d.host_id)
        );
        store.enqueue(&record)?;
        results_back::delivered(&tx, d, &work_id)?;
        Ok(tx.commit()?)
    }
}
