//! (`impl HostBridge`) Admission of host senders' mail on the receiving host
//! (designs/messages-and-tasks.md §4.1; host-work-v1 §11.5, "On the
//! receiving host"). Each pass while hosting runs, gate open or not (an
//! inbox row holds its own sender's task starts, so admission never waits
//! for the gate): every inbox row the mailbox committed becomes a decision
//! in its own `BEGIN IMMEDIATE` transaction of the host-work store, with
//! the row's removal. Nothing reaches an agent before that commits. Its
//! store is [`admit`].
//!
//! - **A request**: deduplicated against this host's own permanent records
//!   (never only the mailbox's claims); its deadline; the sender's standing
//!   on the committed list (`signed_at_head` at or after its current
//!   membership epoch) and the device list's rule for the project it was
//!   sent under (`host_sender_permits`, designs/projects.md §6: live,
//!   `messaging` `true`, holding both hosts); its early stops; the limits.
//!   Taken, it is a Delivered task or message (`Admission::for_host`),
//!   whose agents the dispatch finds (`target.rs`); not taken, a Cancelled
//!   one with the reason. With no room among the unfinished items (§13) it
//!   waits in the inbox, holding no start.
//! - **A decision** (§9; [`decisions`]): a cancel of its sender's own item, a
//!   Resume or a Done of its own task, admitted in its current membership
//!   epoch (`Store::decide`, under the envelope's own id). A cancel whose item
//!   isn't here yet is kept as an early stop (ruling R38); a Resume or a Done
//!   that can't hold yet waits in the inbox, holding no start, until its
//!   envelope expires; any other changes nothing. None has a receipt of its
//!   own: its item's goes again.
//! - **Receipts** (§7): the write of a host sender's item's status owes one
//!   ([`admit`]). Each pass, once the dispatch has looked at the items, the
//!   status as it is then is sealed to the sender's current `host_enc_key`
//!   with this host's `host_channel_key`, signed at the committed head, and
//!   enqueued in the put engine (`outbox::enqueue`, until stored). A sender
//!   with no current key, or no longer a current host, gets none. An
//!   envelope refused before its content was read gets a Cancelled one
//!   under its own id.
use super::*;
use crate::runtime::delegated::admit::{self, InboxRow, Mail};
use crate::runtime::delegated::decisions::{Decided, Decision};
use crate::runtime::delegated::effects::Followup;
use crate::runtime::delegated::host_senders::{host_sender_permits, host_standing};
use crate::runtime::delegated::outbox::{self, Policy};
use crate::session_protocol::r9::HostKey;
use atem_client::host_mail::receive::cancelled;
use atem_client::host_mail::{HostRef, MailFields};
use atem_client::host_principal::{host_principal, host_principal_key, parse_host_principal};
use atem_client::membership::Membership;
use atem_client::session::items::{Aim, Receipt};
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
/// Receipts sealed per pass, at most (the rest next pass).
const RECEIPTS_PER_PASS: usize = 64;

static UNADMITTED: AtomicU64 = AtomicU64::new(0);
static UNSEALED: AtomicU64 = AtomicU64::new(0);

/// What signs and seals this host's receipts (designs/messages-and-tasks.md §7): its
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
    /// `receipt` sealed to host `to` (its current key, at its current trust
    /// generation), signed at the committed head, alive 24 h: its exact
    /// bytes and where they go. None when `to` can't receive one now (no
    /// longer a current host, or no key), or the seal failed (a line).
    fn seal(&self, to: &str, receipt: &Receipt) -> Option<(Vec<u8>, HostRef)> {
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
        match self.key.seal_result(&fields, receipt, &key.current.key) {
            Ok(object) => Some((object.to_json().to_string().into_bytes(), target)),
            Err(error) => {
                super::delegated_mail_pass::log_limited(&UNSEALED, || {
                    format!("atem runtime: a receipt to host {to} couldn't be sealed ({error})")
                });
                None
            }
        }
    }

    /// The receipt of the host sender's item `record` (its status as it is
    /// now, with its answer once Completed) enqueued in `tx`, the one before
    /// it superseded; none owed any more when its sender can't receive one:
    /// no longer a current host, no key, or another host key than the one
    /// the task was admitted under (re-verified since, its old outbox is
    /// gone).
    fn receipt(&self, tx: &Transaction, record: &WorkRecord) -> anyhow::Result<()> {
        use crate::runtime::collab::results::{self, ReplyState};
        let id = &record.task.task_id;
        let state = &record.state;
        let answer = match state.status {
            Status::Completed => results::load(tx, id)?
                .filter(|row| row.state == ReplyState::Submitted && !row.reply.dropped)
                .map(|row| row.wire()),
            _ => None,
        };
        let (status, reason) = (state.status, state.reason.clone());
        let receipt = Receipt::new(id, status, reason, state.at, state.n, answer)
            .map_err(|part| anyhow::anyhow!("no receipt ({part})"))?;
        let sealed = parse_host_principal(&record.principal)
            .filter(|sender| {
                self.list.host(sender).is_some_and(|host| {
                    host_principal_key(&host.host_key).to_hex() == record.delegated.principal_key
                })
            })
            .and_then(|sender| self.seal(sender, &receipt));
        match sealed {
            Some((bytes, to)) => {
                let n = outbox::enqueue(tx, &bytes, &to, Policy::UntilStored)?;
                admit::sent(tx, id, n)
            }
            None => admit::clear(tx, id),
        }
    }

    /// The one receipt of an envelope `id` of `sender` this host keeps no
    /// task of, Cancelled for `reason`, enqueued in `tx` (none when it can't
    /// receive one).
    fn cancelled(
        &self,
        tx: &Transaction,
        sender: &str,
        id: &str,
        reason: Reason,
    ) -> anyhow::Result<()> {
        let at = self.now_d;
        let receipt = Receipt::new(id, Status::Cancelled, Some(reason), at, 1, None)
            .map_err(|part| anyhow::anyhow!("no receipt ({part})"))?;
        if let Some((bytes, to)) = self.seal(sender, &receipt) {
            outbox::enqueue(tx, &bytes, &to, Policy::UntilStored)?;
        }
        Ok(())
    }
}

/// A report or an inbox row admission failed to decide (review M2).
enum Failed {
    Row(Box<InboxRow>, String),
    Report(admit::Report),
}

impl Failed {
    /// Its key in the failures' count.
    fn key(&self) -> String {
        match self {
            Failed::Row(row, _) => format!("row:{}", row.n),
            Failed::Report(report) => format!("report:{}", report.evidence),
        }
    }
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
    /// The signing of this host's receipts now, when it may sign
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
        // What a cancel stops, once the commit that decided it is durable.
        if !followups.is_empty() {
            self.follow_up(followups);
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
        // An authentic envelope refused before its content was read: a
        // Cancelled receipt under its id, its mark cleared in the
        // transaction that enqueues it.
        for report in admit::reports(&store.db, ROWS_PER_PASS)? {
            let reported = (|| -> anyhow::Result<()> {
                let tx = store.immediate()?;
                let reason = cancelled(&report.refused);
                signing.cancelled(&tx, &report.sender_host, &report.object_id, reason)?;
                admit::reported(&tx, &report.evidence)?;
                tx.commit()?;
                Ok(())
            })();
            if let Err(error) = reported {
                super::delegated_mail_pass::log_limited(&UNADMITTED, || {
                    format!(
                        "atem runtime: host sender {}'s refused object {} not answered ({error:#}); tried again",
                        report.sender_host, report.object_id
                    )
                });
                failed.push(Failed::Report(report));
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

    /// A row that failed `tries` times settled: a request's sender told
    /// Cancelled, `not accepted`, the row removed, one runtime.log line; a
    /// report's mark cleared. Whether it was.
    fn settle_failure(&self, signing: &Signing, failure: &Failed, tries: u32) -> bool {
        let Some(store) = self.outbox_store() else {
            return false;
        };
        let settled = (|| -> anyhow::Result<()> {
            let tx = store.immediate()?;
            match failure {
                Failed::Row(row, _) => {
                    if !matches!(row.mail, Some(Mail::Decision { .. })) {
                        let (sender, id) = (&row.sender_host, &row.object_id);
                        signing.cancelled(&tx, sender, id, Reason::NotAccepted)?;
                    }
                    admit::take_row(&tx, row.n)?;
                }
                Failed::Report(report) => admit::reported(&tx, &report.evidence)?,
            }
            tx.commit()?;
            Ok(())
        })();
        match (&settled, failure) {
            (Ok(()), Failed::Row(row, error)) => eprintln!(
                "atem runtime: host sender {}'s mailbox object {} couldn't be admitted after {tries} tries ({error}); not accepted",
                row.sender_host, row.object_id
            ),
            (Ok(()), Failed::Report(report)) => eprintln!(
                "atem runtime: host sender {}'s refused object {} couldn't be answered after {tries} tries; dropped",
                report.sender_host, report.object_id
            ),
            (Err(error), _) => super::delegated_mail_pass::log_limited(&UNADMITTED, || {
                format!("atem runtime: a host sender's mailbox object not settled ({error:#})")
            }),
        }
        settled.is_ok()
    }

    /// One inbox row decided in its own transaction, removed with its
    /// decision (one waiting for room stays, held): whether the inbox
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
            Some(Mail::Request {
                kind,
                task,
                from_session,
                reply_to,
            }) => {
                let from = (from_session.as_deref(), reply_to.as_deref());
                self.admit_request(&tx, store, signing, row, *kind, task, from)?
            }
            Some(Mail::Decision { decision, id }) => {
                let row = (row, *decision, id.as_str());
                admit_decision(&tx, store, signing, row, &mut followups)?
            }
            // Its bytes no longer read: refused and reported (review L2).
            None => {
                admit::refuse_unreadable(&tx, row, signing.now_d)?;
                true
            }
        };
        if !decided {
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
        // committed, its receipt owed.
        #[cfg(not(test))]
        if matches!(row.mail, Some(Mail::Request { .. })) {
            crate::runtime::test_hooks::crash_point(
                "crash_after_admission_commit",
                "after a host sender's request was admitted, before its receipt was put",
            );
        }
        Ok((true, followups))
    }

    /// The receipts owed (a host sender's task's status changed, or its
    /// sender asked again: [`admit`]), each sealed with the status as it is
    /// and enqueued, the mark cleared, in one transaction; at most
    /// [`RECEIPTS_PER_PASS`] a pass. While hosting runs or is paused (a
    /// device-list entry's effects change tasks then too). Kept owed while
    /// this host can't sign, and through a store fault.
    pub(super) fn mail_receipts(&mut self) {
        if crate::runtime::test_hooks::admission_held() {
            return;
        }
        let Some(signing) = self.signing() else {
            return;
        };
        let Some(store) = self.outbox_store() else {
            return;
        };
        let owed = match admit::owed(&store.db, RECEIPTS_PER_PASS) {
            Ok(owed) => owed,
            Err(error) => {
                super::delegated_mail_pass::log_limited(&UNSEALED, || {
                    format!("atem runtime: host senders' receipts not read ({error:#})")
                });
                return;
            }
        };
        for task_id in owed {
            let sealed = store.immediate().and_then(|tx| {
                match store.work(&task_id)? {
                    Some(record) => signing.receipt(&tx, &record)?,
                    None => admit::clear(&tx, &task_id)?,
                }
                Ok(tx.commit()?)
            });
            let Err(error) = sealed else {
                continue;
            };
            super::delegated_mail_pass::log_limited(&UNSEALED, || {
                format!(
                    "atem runtime: task {task_id}'s receipt not sent to its host sender ({error:#})"
                )
            });
            // A fault of the whole store: every one would meet it.
            if store_wide(&error) {
                return;
            }
            // One that can't be built never blocks the others; a store error
            // of its own leaves it owed.
            if error.downcast_ref::<rusqlite::Error>().is_none() {
                let dropped = store.immediate().and_then(|tx| {
                    admit::clear(&tx, &task_id)?;
                    Ok(tx.commit()?)
                });
                if dropped.is_err() {
                    return;
                }
            }
        }
    }

    /// A host sender's request (the module docs), decided in `tx`: taken as
    /// an item of `kind`, Delivered or Cancelled; false while it waits for
    /// room among the unfinished items. An id this host already has for other
    /// content is no new item: its sender's envelope is not accepted. `from`:
    /// the session that sent it and the message it answers, if any; such a
    /// reply counts nothing (§13).
    #[allow(clippy::too_many_arguments)]
    fn admit_request(
        &self,
        tx: &Transaction,
        store: &Store,
        signing: &Signing,
        row: &InboxRow,
        kind: Kind,
        task: &hw::WorkTask,
        from: (Option<&str>, Option<&str>),
    ) -> anyhow::Result<bool> {
        let sender = row.sender_host.as_str();
        let id = &task.task_id;
        // Duplicates: this host's own permanent records. The same content
        // again gets the task's receipt again.
        if let Some(old) = store.work(id)? {
            if old.principal == host_principal(sender) && old.digest == row.digest {
                admit::owe_again(tx, sender, id)?;
            } else {
                signing.cancelled(tx, sender, id, Reason::NotAccepted)?;
            }
            return Ok(true);
        }
        if crate::runtime::collab::sent(tx, id)?.is_some() {
            signing.cancelled(tx, sender, id, Reason::NotAccepted)?;
            return Ok(true);
        }
        let list = &signing.list;
        // Removed since the envelope opened: nobody to answer.
        let Some((epoch, admission)) = host_standing(list, sender, None)
            .and_then(|epoch| Some((epoch, Admission::for_host(list, sender, epoch)?)))
        else {
            return Ok(true);
        };
        let mut record = WorkRecord::new(
            admission,
            String::new(),
            from.0.map(str::to_owned),
            task.clone(),
            row.digest.clone(),
        )
        .of_kind(kind);
        record.reply_to = from.1.map(str::to_owned);
        record.created_at = row.created_at;
        // No item past its deadline (a long pause, an outage); not judged
        // under a clock anchor.
        let host = self.work_host();
        let refused = if task.expires_at <= signing.now_d && !signing.anchored {
            Some(Reason::Expired)
        } else if row.signed_seq < epoch {
            // Signed before a removal and a re-add.
            Some(Reason::SenderRemoved)
        } else {
            match task.target.aim() {
                // Sealed to this host at another trust generation.
                Aim::Project { project_id, .. } if task.target.host() == &host => {
                    let me = &host.atem_device_id;
                    host_sender_permits(list, me, sender, project_id, None).err()
                }
                _ => Some(Reason::NotAccepted),
            }
        };
        let refused = match refused {
            Some(reason) => Some(reason),
            // Its early stop (ruling R38), kept in this membership epoch.
            None => admit::take_stops(tx, sender, id, epoch)?.then_some(Reason::BySender),
        };
        if let Some(reason) = refused {
            record.state.set(reason);
            store.insert_closed(&record)?;
            return Ok(true);
        }
        if !store.work_room()? {
            return Ok(false);
        }
        let limits = &crate::runtime::collab::LIMITS;
        if record.reply_to.is_none()
            && let Err(error) =
                crate::runtime::collab::count_received(tx, limits, &task.workflow_id, signing.now_d)
        {
            if !error.to_string().starts_with("limit:") {
                return Err(error);
            }
            record.state.set(Reason::NotAccepted);
            store.insert_closed(&record)?;
            return Ok(true);
        }
        store.enqueue(&record)?;
        Ok(true)
    }
}

/// A host sender's `decision` about the item `task_id` (the module docs), in
/// the inbox row `row`, decided in `tx`; false while it waits in the inbox.
fn admit_decision(
    tx: &Transaction,
    store: &Store,
    signing: &Signing,
    (row, decision, task_id): (&InboxRow, Decision, &str),
    followups: &mut Vec<Followup>,
) -> anyhow::Result<bool> {
    let sender = row.sender_host.as_str();
    // Its sender's membership epoch now, when it may still decide: a current
    // host that signed in it.
    let epoch = host_standing(&signing.list, sender, None).filter(|epoch| row.signed_seq >= *epoch);
    let live = row.expires_at > signing.now_d || signing.anchored;
    let Some(mut task) = store.work(task_id)? else {
        return match epoch.filter(|_| live && decision == Decision::Cancel) {
            Some(epoch) => admit::keep_stop(tx, row, task_id, epoch),
            None => Ok(true),
        };
    };
    if let Some((host_id, admitted)) = task.delegated.host_admitted()
        && host_id == sender
        && epoch == Some(admitted)
        && (live || decision == Decision::Cancel)
    {
        let (by, now) = (Reason::BySender, signing.now_d);
        match store.decide(tx, &mut task, decision, by, &row.object_id, now)? {
            Decided::Taken(followup) => followups.extend(followup),
            Decided::NotPaused => {}
            Decided::NotYet => return Ok(false),
        }
    }
    admit::owe_again(tx, sender, task_id)?;
    Ok(true)
}
