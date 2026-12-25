//! (`impl HostBridge`) Admission of host senders' mail on the receiving host
//! (the delegated host-work design II.4.2 step 7, II.4.4, II.6, II.7;
//! host-work-v1 §11.5, "On the receiving host"). Each pass while hosting runs,
//! gate open or not (an inbox row holds its own sender's task starts, so
//! admission never waits for the gate): every inbox row the mailbox committed
//! becomes a decision in its own `BEGIN IMMEDIATE` transaction of the
//! host-work store, with the row's removal and the status owed to its sender
//! enqueued in the put engine (`outbox::enqueue`, until stored). Nothing
//! reaches an agent, and nothing is put, before that commits. Its store is
//! [`admit`].
//!
//! - **A request**: deduplicated against this host's own permanent records
//!   (a task record, a recorded whole refusal: never only the mailbox's
//!   claims); the sender's standing checked again on the committed list
//!   (`signed_at_head` at or after its current membership epoch); then
//!   step 7: the device list's rule for the project it was sent under
//!   (`host_sender_permits`, designs/projects.md §6: live, `messaging`
//!   `true`, holding both hosts) in place of a channel scope; the limits;
//!   the task (with its admission record, `Admission::for_host`), whose
//!   agent the dispatch finds (`target.rs`), and its early stops.
//! - **A `cancel`** (II.7): applied to the sender's own task admitted in
//!   its current membership epoch, else not reached; one whose task isn't
//!   here yet is kept as an early stop (ruling R38).
//! - **Status objects** (II.4.4): the task's current status, sealed to
//!   the sender's current `host_enc_key` with this host's
//!   `host_channel_key`, signed at the committed head; a refused
//!   authenticated object's status (`report`); and, each pass, the statuses
//!   owed for a host sender's task whose state changed ([`admit`]'s
//!   trigger). A sender with no current key, or no longer a current host,
//!   gets none: the record keeps the state for the owner.
use super::*;
use crate::runtime::delegated::admit::{self, InboxRow, Mail};
use crate::runtime::delegated::attempts::{AttemptEnd, SessionAnswer, attempt_end};
use crate::runtime::delegated::effects::Followup;
use crate::runtime::delegated::host_senders::{host_sender_permits, host_standing};
use crate::runtime::delegated::outbox::{self, Policy};
use crate::runtime::delegated::start::{CANCELLED_BEFORE_SUBMISSION, Event};
use crate::session_protocol::r9::HostKey;
use atem_client::host_mail::status::{Delivery, RecipientReceipt};
use atem_client::host_mail::{HostRef, MailFields, ResultPlain};
use atem_client::host_principal::{host_principal, host_principal_key, parse_host_principal};
use atem_client::membership::Membership;
use atem_client::session::items::Aim;
use rusqlite::Transaction;
use std::sync::atomic::AtomicU64;

/// Tries of a row, or a report, that can't be decided before it is settled
/// (review M2).
pub(super) const MAX_ADMIT_FAILURES: u32 = 8;
/// How long, at least, a row or report has kept failing before it is
/// settled, on the session host's monotonic clock (review N2).
pub(super) const SETTLE_AFTER_MS: u64 = 60_000;
/// Inbox rows decided per pass, at most (the inbox holds 128).
const ROWS_PER_PASS: usize = 128;
/// Statuses sealed per pass, at most (the rest next pass).
const STATUSES_PER_PASS: usize = 64;

static UNADMITTED: AtomicU64 = AtomicU64::new(0);
static UNSEALED: AtomicU64 = AtomicU64::new(0);

/// What signs and seals this host's status objects (design II.4.4): its
/// committed device list, itself as a current host at its own trust
/// generation, its `host_channel_key`, its account and the delegated
/// clock's `D`.
struct Signing {
    list: Arc<Membership>,
    key: Arc<HostKey>,
    me: HostRef,
    account: String,
    now_d: u64,
    /// A forward jump's anchor is pending: `D` may still come back down,
    /// so nothing is judged expired on it (review M1).
    anchored: bool,
}

impl Signing {
    /// `plain` sealed to host `to` (its current key, at its current trust
    /// generation), signed at the committed head, alive 24 h: its exact
    /// bytes and where they go. None when `to` can't receive one now (no
    /// longer a current host, or no key), or the seal failed (a line).
    fn seal(&self, to: &str, plain: &ResultPlain) -> Option<(Vec<u8>, HostRef)> {
        let host = self.list.host(to)?;
        let key = self.list.host_enc_key(to)?;
        let target = HostRef {
            host_id: to.to_owned(),
            host_trust_gen: host.host_trust_gen,
        };
        let fields = MailFields {
            account_id: self.account.clone(),
            genesis_hash: self.list.genesis_hash(),
            sender: self.me.clone(),
            recipient: target.clone(),
            enc_kid: atem_client::encoding::hex(&key.current.kid),
            id: uuid::Uuid::new_v4().to_string(),
            created_at: self.now_d,
            expires_at: self.now_d.saturating_add(hw::MAX_LIFETIME_MS),
            signed_at_head: self.list.head(),
            item: None,
        };
        match self.key.seal_result(&fields, plain, &key.current.key) {
            Ok(object) => Some((object.to_json().to_string().into_bytes(), target)),
            Err(error) => {
                super::delegated_mail_pass::log_limited(&UNSEALED, || {
                    format!("atem runtime: a status to host {to} couldn't be sealed ({error})")
                });
                None
            }
        }
    }

    /// `plain`, about the host sender's task `record`, sealed to its sender,
    /// only at the key it was admitted under (review L4, design II.2.1):
    /// re-verified since, its old outbox is gone, so the new generation gets
    /// none.
    fn seal_to_sender(
        &self,
        record: &WorkRecord,
        plain: &ResultPlain,
    ) -> Option<(Vec<u8>, HostRef)> {
        let sender = parse_host_principal(&record.principal)?;
        let key = &self.list.host(sender)?.host_key;
        (host_principal_key(key).to_hex() == record.delegated.principal_key)
            .then(|| self.seal(sender, plain))?
    }

    /// The current status of the host sender's task `record` to its sender,
    /// enqueued in `tx` (the one before it superseded), or none owed when
    /// the sender can't receive one (no key, no longer a current host, or
    /// another key than the one the task came under).
    fn status(&self, tx: &Transaction, record: &WorkRecord) -> anyhow::Result<()> {
        let id = &record.task.task_id;
        let plain = ResultPlain::Status {
            message_id: id.clone(),
            recipients: vec![RecipientReceipt {
                recipient_id: id.clone(),
                delivery: Delivery::Work {
                    work: (&record.status).into(),
                },
            }],
        };
        match self.seal_to_sender(record, &plain) {
            Some((bytes, to)) => {
                let n = outbox::enqueue(tx, &bytes, &to, Policy::UntilStored)?;
                admit::sent(tx, id, n)
            }
            None => admit::clear(tx, id),
        }
    }

    /// The result of `task_id` (a host sender's task) to its sender, its
    /// reply as `reply_query` returns it once `submitted` (design II.4.4),
    /// enqueued in `tx` and recorded sent; none owed when it can't go: the
    /// reply isn't submitted (or no longer kept), or the sender can't
    /// receive one (as [`Signing::status`]). The owner still reads the
    /// reply.
    fn result(&self, tx: &Transaction, store: &Store, task_id: &str) -> anyhow::Result<()> {
        use crate::runtime::collab::results::{self, ReplyState};
        use crate::runtime::delegated::results_back;
        let reply = results::load(tx, task_id)?
            .filter(|row| row.state == ReplyState::Submitted && !row.reply.dropped);
        let sealed = reply.zip(store.work(task_id)?).and_then(|(reply, task)| {
            let plain = ResultPlain::Result {
                task_id: task_id.to_owned(),
                reply: reply.wire(),
            };
            self.seal_to_sender(&task, &plain)
        });
        match sealed {
            Some((bytes, to)) => {
                let n = outbox::enqueue(tx, &bytes, &to, Policy::UntilStored)?;
                results_back::result_sent(tx, task_id, n)
            }
            None => results_back::clear_result(tx, task_id),
        }
    }

    /// `{"kind":"status","object_id","refused":code}` to `sender`,
    /// enqueued in `tx` (none when it can't receive one).
    fn refusal(
        &self,
        tx: &Transaction,
        sender: &str,
        object_id: &str,
        code: &str,
    ) -> anyhow::Result<()> {
        let plain = ResultPlain::Refusal {
            object_id: object_id.to_owned(),
            refused: code.to_owned(),
        };
        if let Some((bytes, to)) = self.seal(sender, &plain) {
            outbox::enqueue(tx, &bytes, &to, Policy::UntilStored)?;
        }
        Ok(())
    }
}

/// A report or an inbox row admission failed to decide (review M2).
enum Failed {
    Row(Box<InboxRow>, String),
    Report {
        evidence: String,
        sender: String,
        object_id: String,
    },
}

impl Failed {
    /// Its key in the failures' count.
    fn key(&self) -> String {
        match self {
            Failed::Row(row, _) => format!("row:{}", row.n),
            Failed::Report { evidence, .. } => format!("report:{evidence}"),
        }
    }
}

/// `sender`'s membership epoch now, when it may send on `list` an object
/// it signed at `signed_seq` (check 3 again at admission): a current host
/// in a membership epoch at or before that head. A removal and a re-add
/// since the object opened refuse it.
fn may_send(list: &Membership, sender: &str, signed_seq: u64) -> Option<u64> {
    host_standing(list, sender, None)
        .ok()
        .filter(|epoch| signed_seq >= *epoch)
}

/// Whether `error` is a fault of the whole store rather than of one row's
/// own (review R3): SQLite busy or locked, an I/O failure, a full disk or
/// database, read-only, can't open, out of memory, corrupt, a locking
/// protocol failure, not a database.
fn store_wide(error: &anyhow::Error) -> bool {
    use rusqlite::ErrorCode::*;
    error
        .downcast_ref::<rusqlite::Error>()
        .and_then(rusqlite::Error::sqlite_error_code)
        .is_some_and(|code| {
            matches!(
                code,
                DatabaseBusy
                    | DatabaseLocked
                    | SystemIoFailure
                    | DiskFull
                    | ReadOnly
                    | CannotOpen
                    | OutOfMemory
                    | DatabaseCorrupt
                    | FileLockingProtocolFailed
                    | NotADatabase
            )
        })
}

impl HostBridge {
    /// The signing of this host's status objects now, when it may sign
    /// (§11.5's sender rule: its committed list shows it a current host at
    /// its own trust generation), with its key and `D`.
    fn signing(&self) -> Option<Signing> {
        let list = self.send_list()?;
        let now_d = self.start_view().now_d_ms?;
        let key = self.host_key.clone()?;
        let host = self.work_host();
        if list
            .host(&host.atem_device_id)
            .is_none_or(|h| h.host_trust_gen != host.host_trust_gen)
        {
            return None;
        }
        Some(Signing {
            list,
            key,
            me: HostRef {
                host_id: host.atem_device_id,
                host_trust_gen: host.host_trust_gen,
            },
            account: host.account_id,
            now_d,
            anchored: self
                .work
                .clock
                .as_ref()
                .is_some_and(crate::runtime::host_clock::HostClock::anchored),
        })
    }

    /// Each pass while hosting runs, the store this identity's: the refusals
    /// to report, then every inbox row decided (the module docs). The senders whose
    /// task starts the inbox holds follow it as it now stands. Debug
    /// builds: held while a test says (`<pty faults>/hold_admission`).
    pub(super) fn admit_mail(&mut self, cx: &mut Cx) {
        if crate::runtime::test_hooks::admission_held() {
            return;
        }
        let Some(signing) = self.signing() else {
            return;
        };
        let (mut decided, failed, followups) = match self.admit_with(&signing) {
            Ok(done) => done,
            Err(error) => {
                super::delegated_mail_pass::log_limited(&UNADMITTED, || {
                    format!(
                        "atem runtime: host senders' mail not admitted ({error:#}); tried again"
                    )
                });
                return;
            }
        };
        // Review M2: one that failed is tried again on the next passes; one
        // still failing after `MAX_ADMIT_FAILURES` tries in a row and
        // `SETTLE_AFTER_MS` since its first failure on the monotonic clock
        // (review N2: a passing fault, a lock held a while, settles
        // nothing) is settled, so it never holds its sender's starts for
        // good. A count goes once its row or report no longer fails.
        let now = self.clock.now();
        let mut counts = std::mem::take(&mut self.work.admit_failures);
        for failure in failed {
            let key = failure.key();
            let (tries, first) = counts.remove(&key).unwrap_or((0, now));
            let tries = tries + 1;
            let due = tries >= MAX_ADMIT_FAILURES && now.saturating_sub(first) >= SETTLE_AFTER_MS;
            if !due || !self.settle_failure(&signing, &failure, tries) {
                self.work.admit_failures.insert(key, (tries, first));
            } else {
                decided = true;
            }
        }
        // The senders the inbox holds as it now stands, before anything of
        // this pass is dispatched.
        if decided {
            self.mail_observe();
            self.publish_mail_gate();
        }
        // A cancel's withdrawal of an attempt waiting `accepted` (ruling
        // R46), after the commit that decided it, as a revoke's; the start
        // check refuses the attempt from now on (review N1: the record's
        // mark covers a restart).
        for followup in &followups {
            if let Followup::Withdraw {
                attempt_id,
                then: Event::Cancelled,
                ..
            } = followup
            {
                self.start_view().cancel(attempt_id);
            }
        }
        if !followups.is_empty() {
            self.work.followups.extend(followups);
            self.effects_pass(cx);
        }
    }

    /// Every report and inbox row decided, each on its own: whether a row
    /// was taken, and what failed (each logged; review M2: one failing
    /// skips none of the others).
    fn admit_with(&self, signing: &Signing) -> anyhow::Result<(bool, Vec<Failed>, Vec<Followup>)> {
        let Some(store) = self.outbox_store() else {
            return Ok((false, Vec::new(), Vec::new()));
        };
        let mut followups = Vec::new();
        let mut failed = Vec::new();
        // II.4.4: an authenticated object refused at check 5 or 6 is
        // reported to its sender, `invalid_request`, its mark cleared in
        // the transaction that enqueues the status.
        for (evidence, sender, object_id) in admit::reports(&store.db, ROWS_PER_PASS)? {
            let reported = (|| -> anyhow::Result<()> {
                let tx = store.immediate()?;
                signing.refusal(&tx, &sender, &object_id, "invalid_request")?;
                admit::reported(&tx, &evidence)?;
                tx.commit()?;
                Ok(())
            })();
            if let Err(error) = reported {
                super::delegated_mail_pass::log_limited(&UNADMITTED, || {
                    format!(
                        "atem runtime: host sender {sender}'s refused object {object_id} not reported ({error:#}); tried again"
                    )
                });
                failed.push(Failed::Report {
                    evidence,
                    sender,
                    object_id,
                });
            }
        }
        let mut decided = false;
        for row in admit::inbox(&store.db, ROWS_PER_PASS)? {
            // A row that can't be decided now stays, holding its sender's
            // task starts (fail closed) until it is settled, through a
            // restart too (it is the store's); the rows after it, another
            // sender's included, are decided all the same.
            match self.admit_row(store, signing, &row) {
                Ok((taken, after)) => {
                    decided |= taken;
                    followups.extend(after);
                }
                Err(error) => {
                    super::delegated_mail_pass::log_limited(&UNADMITTED, || {
                        format!(
                            "atem runtime: host sender {}'s mailbox object {} not admitted ({error:#}); tried again",
                            row.sender_host, row.object_id
                        )
                    });
                    failed.push(Failed::Row(Box::new(row), format!("{error:#}")));
                }
            }
        }
        Ok((decided, failed, followups))
    }

    /// A row that failed `tries` times settled, as an unreadable task
    /// record is (review M2): refused `busy` to its sender by its own
    /// object id (a request's refusal recorded, as any whole refusal),
    /// removed, one runtime.log line; a report's mark cleared. Whether it
    /// was.
    fn settle_failure(&self, signing: &Signing, failure: &Failed, tries: u32) -> bool {
        let Some(store) = self.outbox_store() else {
            return false;
        };
        let settled = (|| -> anyhow::Result<()> {
            let tx = store.immediate()?;
            match failure {
                Failed::Row(row, _) => {
                    if let Some(Mail::Request { task, .. }) = &row.mail {
                        admit::refuse(
                            &tx,
                            &row.sender_host,
                            &task.task_id,
                            &row.digest,
                            "busy",
                            signing.now_d,
                            task.expires_at,
                        )?;
                    }
                    signing.refusal(&tx, &row.sender_host, &row.object_id, "busy")?;
                    admit::take_row(&tx, row.n)?;
                }
                Failed::Report { evidence, .. } => admit::reported(&tx, evidence)?,
            }
            tx.commit()?;
            Ok(())
        })();
        match (&settled, failure) {
            (Ok(()), Failed::Row(row, error)) => eprintln!(
                "atem runtime: host sender {}'s mailbox object {} couldn't be admitted after {tries} tries ({error}); refused busy",
                row.sender_host, row.object_id
            ),
            (
                Ok(()),
                Failed::Report {
                    sender, object_id, ..
                },
            ) => eprintln!(
                "atem runtime: host sender {sender}'s refused object {object_id} couldn't be reported after {tries} tries; dropped"
            ),
            (Err(error), _) => super::delegated_mail_pass::log_limited(&UNADMITTED, || {
                format!("atem runtime: a host sender's mailbox object not settled ({error:#})")
            }),
        }
        settled.is_ok()
    }

    /// One inbox row decided in its own transaction, removed with its
    /// decision (a stop waiting for room stays, held): whether the inbox
    /// changed (a row taken, or newly held).
    fn admit_row(
        &self,
        store: &Store,
        signing: &Signing,
        row: &InboxRow,
    ) -> anyhow::Result<(bool, Vec<Followup>)> {
        let tx = store.immediate()?;
        let mut followups = Vec::new();
        let decided = match &row.mail {
            Some(Mail::Request { task, from_session }) => {
                self.admit_request(&tx, store, signing, row, task, from_session.as_deref())?;
                true
            }
            Some(Mail::Cancel { id }) => {
                self.admit_stop(&tx, store, signing, row, id, &mut followups)?
            }
            // Its bytes no longer read: refused and reported (review L2).
            None => {
                admit::refuse_unreadable(&tx, row, signing.now_d)?;
                true
            }
        };
        if !decided {
            // A stop waiting for room among its sender's early stops: held
            // (ruling R47), holding that sender's task starts as every row
            // does.
            if row.held {
                return Ok((false, Vec::new()));
            }
            admit::hold_row(&tx, row.n)?;
            tx.commit()?;
            return Ok((true, Vec::new()));
        }
        admit::take_row(&tx, row.n)?;
        tx.commit()?;
        // Debug builds: the runtime is killed here, a request's admission
        // and its status committed, nothing put yet.
        #[cfg(not(test))]
        if matches!(row.mail, Some(Mail::Request { .. })) {
            crate::runtime::test_hooks::crash_point(
                "crash_after_admission_commit",
                "after a host sender's request was admitted, before its status was put",
            );
        }
        Ok((true, followups))
    }

    /// The statuses owed (a host sender's task changed state: [`admit`]'s
    /// trigger), each sealed with its current state and enqueued,
    /// the mark cleared, in one transaction; at most
    /// [`STATUSES_PER_PASS`] a pass; then the whole refusals a resend asked
    /// again. While hosting runs or is paused (a
    /// device-list entry's effects change tasks then too). Kept owed while
    /// this host can't sign.
    pub(super) fn mail_statuses(&mut self) {
        if crate::runtime::test_hooks::admission_held() {
            return;
        }
        let Some(signing) = self.signing() else {
            return;
        };
        let Some(store) = self.outbox_store() else {
            return;
        };
        let owed = match admit::owed(&store.db, STATUSES_PER_PASS) {
            Ok(owed) => owed,
            Err(error) => {
                super::delegated_mail_pass::log_limited(&UNSEALED, || {
                    format!("atem runtime: host senders' statuses not read ({error:#})")
                });
                return;
            }
        };
        for task_id in owed {
            let sealed = (|| -> anyhow::Result<()> {
                let tx = store.immediate()?;
                match store.work(&task_id)? {
                    Some(record) => signing.status(&tx, &record)?,
                    None => admit::clear(&tx, &task_id)?,
                }
                tx.commit()?;
                Ok(())
            })();
            // One that can't be built (its record doesn't read) is dropped, never blocking the others: the record keeps the
            // state for the owner.
            if let Err(error) = sealed {
                super::delegated_mail_pass::log_limited(&UNSEALED, || {
                    format!(
                        "atem runtime: task {task_id}'s status not sent to its host sender ({error:#})"
                    )
                });
                let dropped = store.immediate().and_then(|tx| {
                    admit::clear(&tx, &task_id)?;
                    Ok(tx.commit()?)
                });
                if dropped.is_err() {
                    return;
                }
            }
        }
        // The results owed (design II.4.4), each on its own (review N4).
        self.mail_results_owed(&signing);
        let Some(store) = self.outbox_store() else {
            return;
        };
        // Whole refusals a resend asked again (ruling R45's, for a refused
        // request): each sent again in its own transaction.
        let Ok(refusals) = admit::owed_refusals(&store.db, STATUSES_PER_PASS) else {
            return;
        };
        for (sender, item_id, code) in refusals {
            let sent = store.immediate().and_then(|tx| {
                signing.refusal(&tx, &sender, &item_id, &code)?;
                admit::refusal_sent(&tx, &sender, &item_id)?;
                Ok(tx.commit()?)
            });
            if let Err(error) = sent {
                super::delegated_mail_pass::log_limited(&UNSEALED, || {
                    format!(
                        "atem runtime: item {item_id}'s refusal not sent again to its host sender ({error:#})"
                    )
                });
                let dropped = store.immediate().and_then(|tx| {
                    admit::refusal_sent(&tx, &sender, &item_id)?;
                    Ok(tx.commit()?)
                });
                if dropped.is_err() {
                    return;
                }
            }
        }
    }

    /// The results owed (design II.4.4): each reply sealed for its sender
    /// in its own transaction, at most [`STATUSES_PER_PASS`] a pass. A fault
    /// of the whole store (busy, locked, I/O, full; review R3) leaves every
    /// one owed and is never counted: no result is lost to a fault that
    /// isn't its own. A store error of its own (a constraint its rows hit, a
    /// column that doesn't read) keeps it owed and tried again, one that
    /// keeps failing never holding the later ones (review N4), and settled
    /// (its mark cleared, a runtime.log line) after [`MAX_ADMIT_FAILURES`]
    /// tries in a row and [`SETTLE_AFTER_MS`] since its first failure on the
    /// monotonic clock, as admission's rows are. One that can't be built (a
    /// record that doesn't read) is dropped at once. Either way the owner
    /// still reads the reply.
    fn mail_results_owed(&mut self, signing: &Signing) {
        use crate::runtime::delegated::results_back;
        let now = self.clock.now();
        let mut failures = std::mem::take(&mut self.work.result_failures);
        if let Some(store) = self.outbox_store() {
            let owed = results_back::owed_results(&store.db, STATUSES_PER_PASS).unwrap_or_default();
            for task_id in owed {
                let sealed = store.immediate().and_then(|tx| {
                    signing.result(&tx, store, &task_id)?;
                    Ok(tx.commit()?)
                });
                let Err(error) = sealed else {
                    failures.remove(&task_id);
                    continue;
                };
                // A fault of the whole store (review R3) isn't this
                // result's: it stays owed, uncounted, and the pass stops
                // (every result would meet it).
                if store_wide(&error) {
                    super::delegated_mail_pass::log_limited(&UNSEALED, || {
                        format!(
                            "atem runtime: host senders' results not sent yet ({error:#}); tried again"
                        )
                    });
                    break;
                }
                if error.downcast_ref::<rusqlite::Error>().is_some() {
                    let (tries, first) = failures.get(&task_id).copied().unwrap_or((0, now));
                    let tries = tries + 1;
                    if tries < MAX_ADMIT_FAILURES || now.saturating_sub(first) < SETTLE_AFTER_MS {
                        failures.insert(task_id.clone(), (tries, first));
                        super::delegated_mail_pass::log_limited(&UNSEALED, || {
                            format!(
                                "atem runtime: task {task_id}'s result not sent to its host sender yet ({error:#}); tried again"
                            )
                        });
                        continue;
                    }
                    eprintln!(
                        "atem runtime: task {task_id}'s result not sent to its host sender after {tries} tries ({error:#}); the owner still reads the reply"
                    );
                } else {
                    super::delegated_mail_pass::log_limited(&UNSEALED, || {
                        format!(
                            "atem runtime: task {task_id}'s result not sent to its host sender ({error:#})"
                        )
                    });
                }
                failures.remove(&task_id);
                let dropped = store.immediate().and_then(|tx| {
                    results_back::clear_result(&tx, &task_id)?;
                    Ok(tx.commit()?)
                });
                if dropped.is_err() {
                    break;
                }
            }
        }
        self.work.result_failures = failures;
    }

    /// A host sender's request (design II.4.2 step 7, "Duplicates"; the
    /// module docs), decided in `tx`: its `task`, or a refusal, and the
    /// status to its sender.
    fn admit_request(
        &self,
        tx: &Transaction,
        store: &Store,
        signing: &Signing,
        row: &InboxRow,
        task: &hw::WorkTask,
        from_session: Option<&str>,
    ) -> anyhow::Result<()> {
        let sender = row.sender_host.as_str();
        let principal = host_principal(sender);
        let id = &task.task_id;
        let digest = &row.digest;
        // A refusal of the item, recorded for good when `record` (a resend is
        // answered the same), reported to its sender.
        let refuse = |code: &str, record: bool| -> anyhow::Result<()> {
            if record {
                let until = task.expires_at;
                admit::refuse(tx, sender, id, digest, code, signing.now_d, until)?;
            }
            signing.refusal(tx, sender, id, code)
        };
        // Duplicates: this host's own permanent records. The same content
        // again is its current status; other content, or an id another
        // principal or a send of this host's used here, `request_id_reused`
        // (host-work v1's rule).
        if let Some(old) = store.work(id)? {
            if old.principal != principal || old.digest != *digest {
                return refuse("request_id_reused", false);
            }
            return signing.status(tx, &old);
        }
        if crate::runtime::collab::sent(tx, id)?.is_some() {
            return refuse("request_id_reused", false);
        }
        if let Some((recorded, code)) = admit::refusal(tx, sender, id)? {
            return if recorded == *digest {
                refuse(&code, false)
            } else {
                refuse("request_id_reused", false)
            };
        }
        // Expired before admission took it (a long pause, an outage; review
        // L6): no task past its deadline. Not judged under a clock anchor.
        if task.expires_at <= signing.now_d && !signing.anchored {
            return refuse("busy", true);
        }
        let list = &signing.list;
        // The sender's standing now, against the head it signed at, and
        // whether it may send here under the item's project.
        let host = self.work_host();
        let me = host.atem_device_id.as_str();
        let Aim::Project { project_id, .. } = task.target.aim() else {
            return refuse("invalid_request", true);
        };
        let admission = may_send(list, sender, row.signed_seq)
            .filter(|_| host_sender_permits(list, me, sender, project_id, None).is_ok())
            .and_then(|epoch| Some((epoch, Admission::for_host(list, sender, epoch)?)));
        let Some((standing, admission)) = admission else {
            return refuse("forbidden", true);
        };
        // Sealed to this host at another trust generation.
        if task.target.host() != &host {
            return refuse("stale_target", true);
        }
        // The limits (II.9), as a channel member's task meets them, and a
        // workflow's.
        if store.over_capacity(&principal)? || !store.has_room()? {
            return refuse("busy", true);
        }
        let limits = &crate::runtime::collab::LIMITS;
        if let Err(error) =
            crate::runtime::collab::count_received(tx, limits, &task.workflow_id, signing.now_d)
        {
            if error.to_string().starts_with("limit:") {
                return refuse("busy", true);
            }
            return Err(error);
        }
        let mut record = WorkRecord::new(
            admission,
            String::new(),
            from_session.map(str::to_owned),
            task.clone(),
            digest.clone(),
            "waiting for a ready agent",
        );
        // Its early stops (ruling R38): a cancel cancels it now; one kept
        // before a removal and a re-add no longer applies, `forbidden`,
        // answered by its own id (ruling R48, review N3).
        for stop in admit::take_stops(tx, sender, id, standing)? {
            if stop.current {
                record.status.state = WorkState::Cancelled;
                record.status.detail = CANCELLED_BEFORE_SUBMISSION.into();
            } else {
                signing.refusal(tx, sender, &stop.object_id, "forbidden")?;
            }
        }
        store.enqueue(&record)?;
        signing.status(tx, &record)
    }

    /// A host sender's `cancel` of `task_id` (design II.7), decided in
    /// `tx`; false when it waits in the inbox (its sender's early stops
    /// full, ruling R38).
    ///
    /// - Its own task, admitted in its current membership epoch, from
    ///   a sender that may send now: it finds it `queued` or `blocked` (no
    ///   live attempt) and cancels it (`cancelled before submission`).
    ///   Otherwise it isn't reached, and is refused by its own object id
    ///   (ruling R48): `busy` for the task's state, `forbidden` when the
    ///   sender has no authority over it now. Either way the task's current
    ///   status goes to the sender.
    /// - No such task yet: an early stop until its expiry (dropped once
    ///   expired, or when its sender may not send now).
    /// - Another sender's task: nothing, and no status.
    #[allow(clippy::too_many_arguments)]
    fn admit_stop(
        &self,
        tx: &Transaction,
        store: &Store,
        signing: &Signing,
        row: &InboxRow,
        task_id: &str,
        followups: &mut Vec<Followup>,
    ) -> anyhow::Result<bool> {
        let sender = row.sender_host.as_str();
        let list = &signing.list;
        let standing = may_send(list, sender, row.signed_seq);
        let sends = standing.is_some();
        let Some(mut task) = store.work(task_id)? else {
            let Some(standing) = standing else {
                return Ok(true);
            };
            if row.expires_at <= signing.now_d && !signing.anchored {
                return Ok(true);
            }
            return admit::keep_stop(tx, row, task_id, standing);
        };
        if task.principal != host_principal(sender) {
            return Ok(true);
        }
        let current = task
            .delegated
            .host_admitted()
            .filter(|(host_id, epoch)| sends && host_standing(list, host_id, Some(*epoch)).is_ok());
        // What isn't reached is answered by its own id too (ruling R48), so
        // the sending host stops resending it: `busy` when the task's state
        // doesn't allow it, `forbidden` when the sender has no authority
        // over the task now.
        let unreached = match current {
            None => Some("forbidden"),
            // Ruling R46, review N1: `work_cancel`'s rule, the
            // cancel durable on the task first when its attempt hasn't
            // started (`mailbox_cancel`, shared with natives' admission).
            Some(_) => (!self.mailbox_cancel(store, &mut task, &row.object_id, followups)?)
                .then_some("busy"),
        };
        signing.status(tx, &task)?;
        if let Some(code) = unreached {
            signing.refusal(tx, sender, &row.object_id, code)?;
        }
        Ok(true)
    }
}

impl HostBridge {
    /// Host sender `principal`'s cancel `cancel_id` of a task whose attempt
    /// was found started (reviews N1, N3): answered `busy` by its own id
    /// (ruling R48), enqueued in `tx`. None while this host can't sign, or
    /// for another principal's.
    pub(super) fn cancel_unreached(
        &self,
        tx: &Transaction,
        principal: &str,
        cancel_id: &str,
    ) -> anyhow::Result<()> {
        let Some(sender) = parse_host_principal(principal) else {
            return Ok(());
        };
        let Some(signing) = self.signing() else {
            return Ok(());
        };
        signing.refusal(tx, sender, cancel_id, "busy")
    }

    /// An `outcome_unknown` task reconciled from its receipt first, as the
    /// channel's `work_cancel` reconciles one, written when that changed
    /// it: a mailbox stop then finds the state a channel's would (row 6
    /// review, M5).
    pub(super) fn mailbox_reconcile(
        &self,
        store: &Store,
        task: &mut WorkRecord,
    ) -> anyhow::Result<()> {
        if task.status.state == WorkState::OutcomeUnknown {
            let before = task.status.clone();
            self.reconcile_work(task)?;
            if task.status != before {
                store.save_work(task)?;
            }
        }
        Ok(())
    }

    /// A mailbox `cancel` (its object id `cancel_id`) of `task`, its
    /// sender's own and with current authority, in the admission's
    /// transaction: `work_cancel`'s delegated rule, shared by host senders'
    /// and natives' admission. The task reconciled first
    /// ([`HostBridge::mailbox_reconcile`]). An attempt that hasn't started
    /// (waiting `accepted`, or never admitted: ruling R46) gets the cancel
    /// durable on the task first (`cancel_id`, review N1), so the start
    /// check refuses it and whoever withdraws it (the followup pushed to
    /// `followups`, the dispatch, the start's recovery) settles the task
    /// `cancelled`; with no live attempt, `queued` or `blocked` becomes
    /// `cancelled before submission`. Whether it reached the task (false:
    /// an attempt that started, or a task past `queued` and `blocked`).
    pub(super) fn mailbox_cancel(
        &self,
        store: &Store,
        task: &mut WorkRecord,
        cancel_id: &str,
        followups: &mut Vec<Followup>,
    ) -> anyhow::Result<bool> {
        self.mailbox_reconcile(store, task)?;
        let task_id = task.task.task_id.clone();
        Ok(match store.live_attempt(&task_id)? {
            Some(attempt) if !self.attempt_started(&attempt.attempt_id, &task_id) => {
                task.cancel_id = Some(cancel_id.to_owned());
                store.save_work(task)?;
                followups.push(Followup::Withdraw {
                    task_id,
                    attempt_id: attempt.attempt_id,
                    then: Event::Cancelled,
                });
                true
            }
            Some(_) => false,
            None if matches!(task.status.state, WorkState::Queued | WorkState::Blocked) => {
                task.status.state = WorkState::Cancelled;
                task.status.detail = CANCELLED_BEFORE_SUBMISSION.into();
                store.save_work(task)?;
                true
            }
            None => false,
        })
    }

    /// Whether attempt `attempt_id` of `task_id` started: its receipt
    /// `executing` or past it (design I.6.4).
    pub(super) fn attempt_started(&self, attempt_id: &str, task_id: &str) -> bool {
        self.host
            .attempt_receipt(attempt_id, task_id)
            .is_some_and(|rc| {
                attempt_end(
                    SessionAnswer::Receipt(rc.state, rc.detail.as_deref()),
                    false,
                ) == Some(AttemptEnd::Started)
            })
    }
}
