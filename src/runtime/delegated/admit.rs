//! Admission of host senders' mail on the receiving host, its store (the
//! delegated host-work design II.4.2 step 7, II.4.4, II.7; host-work-v1
//! §11.5, "On the receiving host"): its tables ([`TABLES`]). The decisions
//! themselves are the bridge's (`admit_pass.rs`); here is what they keep.
//!
//! - **Early stops** (`mail_stops`, ruling R38): a `cancel` opened before
//!   its request (a free between two pages can open a later object of a
//!   sender first) is kept, bound to its sender, its own object
//!   id, the task it names and its sender's membership epoch, until its
//!   object's expiry (the mailbox's minute prune drops it, never under a
//!   clock anchor: [`prune_stops`]); at most [`MAX_EARLY_STOPS`] per sender
//!   (one more stays in the inbox, held, back-pressure as ruling R31's,
//!   holding its sender's task starts only, as every inbox row does,
//!   ruling R47). Its request's
//!   admission takes it ([`take_stops`]) in its own transaction.
//! - **Receipts owed** (`receipts_owed`; designs/messages-and-tasks.md §7):
//!   the host senders' tasks whose receipt is to go to them. The store's one
//!   write of a status marks it ([`Store::owe_receipt`]), whoever makes it, a
//!   refused item's closed record included; so does a copy of an envelope
//!   the mailbox reads as a duplicate ([`owe_again`]). The bridge seals the
//!   task's status as it is then, enqueues it and clears the mark in one
//!   transaction ([`sent`], [`clear`]).
//! - **The latest receipt** (`receipts_sent`): per task, the put engine's
//!   row of the receipt sent last. A newer one supersedes it while the
//!   Station hasn't stored it (the engine settles it: never put again):
//!   each is its own object with its own id.
use super::decisions::Decision;
use super::outbox;
use crate::runtime::host_work::{Store, WorkRecord};
use anyhow::Result;
use atem_client::host_mail::{EnvelopePlain, MailBody};
use atem_client::session::host_work::{WorkTask, digest};
use atem_client::session::items::Kind;
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};

/// Early stops kept per sender host, at most (ruling R38).
pub const MAX_EARLY_STOPS: u64 = 32;

/// Admission's tables.
pub(crate) const TABLES: &str = "
    CREATE TABLE IF NOT EXISTS mail_stops (
        sender_host TEXT NOT NULL, object_id TEXT NOT NULL, task_id TEXT NOT NULL,
        expires_at INTEGER NOT NULL, epoch INTEGER NOT NULL,
        PRIMARY KEY(sender_host, object_id)) WITHOUT ROWID;
    CREATE INDEX IF NOT EXISTS mail_stops_task ON mail_stops(sender_host, task_id);
    CREATE TABLE IF NOT EXISTS receipts_owed (task_id TEXT PRIMARY KEY) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS receipts_sent (
        task_id TEXT PRIMARY KEY, outbox_n INTEGER NOT NULL) WITHOUT ROWID;
    CREATE INDEX IF NOT EXISTS mailbox_refused_report ON mailbox_refused(n) WHERE report=1;";

/// What an inbox row holds of an opened envelope: its item, or its sender's
/// decision about the item `id`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mail {
    Request {
        kind: Kind,
        /// What it asks: a message's id and text are its `task_id` and
        /// `prompt`.
        task: Box<WorkTask>,
        from_session: Option<String>,
        /// The message it answers.
        reply_to: Option<String>,
    },
    Decision {
        decision: Decision,
        id: String,
    },
}

impl Mail {
    /// What `plain`, opened under `body`, asks; none when it names no item.
    pub fn of(plain: EnvelopePlain, body: &MailBody) -> Option<Mail> {
        let (decision, id) = match plain {
            EnvelopePlain::Request(request) => {
                return Some(Mail::Request {
                    kind: body.item.as_ref()?.kind,
                    task: Box::new(request.task(body)?),
                    from_session: request.from_session,
                    reply_to: request.reply_to,
                });
            }
            EnvelopePlain::Cancel { id } => (Decision::Cancel, id),
            EnvelopePlain::Resume { id } => (Decision::Resume, id),
            EnvelopePlain::Done { id } => (Decision::Done, id),
        };
        Some(Mail::Decision { decision, id })
    }

    /// Its row's `kind`.
    pub fn kind(&self) -> &'static str {
        match self {
            Mail::Request { .. } => "request",
            Mail::Decision { decision, .. } => decision.as_str(),
        }
    }
}

/// One inbox row as admission reads it (`mailbox_store`'s seam).
#[derive(Debug, Clone)]
pub struct InboxRow {
    pub n: i64,
    pub sender_host: String,
    pub object_id: String,
    /// The object's `object_hash` (hex): its evidence.
    pub object_hash: String,
    /// None when its bytes no longer read.
    pub mail: Option<Mail>,
    /// The digest of those bytes: a request's.
    pub digest: String,
    /// Its object's created time, its expiry and `signed_at_head.seq`.
    pub created_at: u64,
    pub expires_at: u64,
    pub signed_seq: u64,
    /// Held (ruling R47): one that couldn't be decided yet (a stop waits for
    /// room among its sender's early stops; a request, a Resume or a Done,
    /// for what [`Decided::NotYet`](super::decisions::Decided) says).
    pub held: bool,
}

/// The inbox's first `limit` rows, in mailbox order.
pub fn inbox(db: &Connection, limit: usize) -> Result<Vec<InboxRow>> {
    let mut q = db.prepare(
        "SELECT n, sender_host, object_id, plain, coalesce(expires_at, 0),
            coalesce(signed_seq, 0), held, object_hash, coalesce(created_at, 0)
        FROM mailbox_inbox ORDER BY n LIMIT ?1",
    )?;
    let rows = q.query_map([limit as i64], |r| {
        let bytes: Vec<u8> = r.get(3)?;
        Ok(InboxRow {
            n: r.get(0)?,
            sender_host: r.get(1)?,
            object_id: r.get(2)?,
            mail: serde_json::from_slice(&bytes).ok(),
            digest: digest(&bytes),
            expires_at: r.get(4)?,
            signed_seq: r.get(5)?,
            held: r.get(6)?,
            object_hash: r.get(7)?,
            created_at: r.get(8)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Inbox row `n` taken: decided. Whether it was still there.
pub fn take_row(tx: &Transaction, n: i64) -> Result<bool> {
    Ok(tx.execute("DELETE FROM mailbox_inbox WHERE n=?1", [n])? == 1)
}

/// Inbox row `row`, whose bytes no longer read, refused `malformed` with its
/// evidence, marked for its sender (the copy was authenticated when it
/// opened; review L2): never a removal without a decision. Kept as the mailbox keeps a
/// refusal, a margin past its object's expiry (`now_ms` at least).
pub fn refuse_unreadable(tx: &Transaction, row: &InboxRow, now_ms: u64) -> Result<()> {
    use super::mailbox_store::KEEP_MARGIN_MS;
    tx.execute(
        "INSERT OR IGNORE INTO mailbox_refused(evidence, reason, sender_host, object_id, report,
            bytes, keep_until, at_ms) VALUES(?1, 'malformed', ?2, ?3, 1, NULL, ?4, ?5)",
        params![
            row.object_hash,
            row.sender_host,
            row.object_id,
            row.expires_at.max(now_ms).saturating_add(KEEP_MARGIN_MS),
            now_ms
        ],
    )?;
    Ok(())
}

/// Inbox row `n` held (ruling R47): it waits. A stop holds its own sender's
/// task starts, as every row not looked at yet does; anything else, none.
pub fn hold_row(tx: &Transaction, n: i64) -> Result<()> {
    tx.execute("UPDATE mailbox_inbox SET held=1 WHERE n=?1", [n])?;
    Ok(())
}

/// `row`, a `cancel` of `task_id` opened before its request, kept as an early
/// stop until its expiry, bound to its sender's membership epoch now (`epoch`: after a removal and a re-add it no
/// longer applies); false when its sender has [`MAX_EARLY_STOPS`] already
/// (it stays in the inbox).
pub fn keep_stop(tx: &Transaction, row: &InboxRow, task_id: &str, epoch: u64) -> Result<bool> {
    let kept: u64 = tx.query_row(
        "SELECT count(*) FROM mail_stops WHERE sender_host=?1",
        [&row.sender_host],
        |r| r.get(0),
    )?;
    if kept >= MAX_EARLY_STOPS {
        return Ok(false);
    }
    tx.execute(
        "INSERT OR IGNORE INTO mail_stops(sender_host, object_id, task_id, expires_at, epoch)
        VALUES(?1, ?2, ?3, ?4, ?5)",
        params![
            row.sender_host,
            row.object_id,
            task_id,
            row.expires_at,
            epoch
        ],
    )?;
    Ok(true)
}

/// The early stops of `sender_host` naming `task_id`, taken: whether one kept
/// in its sender's membership epoch `epoch` is among them (another no longer
/// applies).
pub fn take_stops(tx: &Transaction, sender_host: &str, task_id: &str, epoch: u64) -> Result<bool> {
    let mut q = tx
        .prepare("DELETE FROM mail_stops WHERE sender_host=?1 AND task_id=?2 RETURNING epoch=?3")?;
    let stops: Vec<bool> = q
        .query_map(params![sender_host, task_id, epoch], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(stops.contains(&true))
}

/// Early stops whose object expired by `now_ms` (the delegated clock's
/// `D`) dropped: their request can no longer come.
pub fn prune_stops(db: &Connection, now_ms: u64) -> Result<usize> {
    Ok(db.execute("DELETE FROM mail_stops WHERE expires_at <= ?1", [now_ms])?)
}

/// The early stops kept now: `(sender host, task id)` (tests).
#[cfg(test)]
pub fn stops(db: &Connection) -> Result<Vec<(String, String)>> {
    let mut q =
        db.prepare("SELECT sender_host, task_id FROM mail_stops ORDER BY sender_host, task_id")?;
    let rows = q.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

impl Store {
    /// `record`'s status was just written (its row made, or its status or
    /// reason changed): a host sender's item owes it a receipt, in the
    /// caller's transaction. None for one agent of a message: the message's
    /// receipt tells of them all.
    pub(crate) fn owe_receipt(&self, record: &WorkRecord) -> Result<()> {
        if record.delegated.host_admitted().is_some() && record.message.is_none() {
            self.db.execute(
                "INSERT OR IGNORE INTO receipts_owed(task_id) VALUES(?1)",
                [&record.task.task_id],
            )?;
        }
        Ok(())
    }
}

/// The host senders' tasks whose receipt is owed, at most `limit`.
pub fn owed(db: &Connection, limit: usize) -> Result<Vec<String>> {
    let mut q = db.prepare("SELECT task_id FROM receipts_owed LIMIT ?1")?;
    let rows = q.query_map([limit as i64], |r| r.get(0))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// No receipt of `task_id` is owed any more (none can go: its sender can't
/// receive one now; the task keeps its status).
pub fn clear(tx: &Transaction, task_id: &str) -> Result<()> {
    tx.execute("DELETE FROM receipts_owed WHERE task_id=?1", [task_id])?;
    Ok(())
}

/// The receipt of `task_id` enqueued as the engine's row `n`, in the
/// transaction that enqueued it: the one before it superseded (settled,
/// never put, while the Station hasn't stored it), and none owed.
pub fn sent(tx: &Transaction, task_id: &str, n: i64) -> Result<()> {
    let before: Option<i64> = tx
        .query_row(
            "SELECT outbox_n FROM receipts_sent WHERE task_id=?1",
            [task_id],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(before) = before.filter(|b| *b != n) {
        outbox::settle(tx, before)?;
    }
    tx.execute(
        "INSERT INTO receipts_sent(task_id, outbox_n) VALUES(?1, ?2)
        ON CONFLICT(task_id) DO UPDATE SET outbox_n=excluded.outbox_n",
        params![task_id, n],
    )?;
    clear(tx, task_id)
}

/// `sender_host` puts its item `item_id`, or a decision about it, again: it
/// may not have the item's receipt (ruling R45), which is owed again, but only
/// once the latest was stored (review L7): one still waiting to be stored is
/// put again anyway, the same object, never superseded by a copy of itself
/// (whose first might be stored already, its answer lost). Nothing for an
/// item that isn't that sender's.
pub fn owe_again(tx: &Transaction, sender_host: &str, item_id: &str) -> Result<()> {
    tx.execute(
        "INSERT OR IGNORE INTO receipts_owed(task_id)
        SELECT id FROM work WHERE id=?1
            AND CASE WHEN json_valid(record) THEN json_extract(record, '$.principal') END=?2
            AND NOT EXISTS(SELECT 1 FROM receipts_sent s
                JOIN mail_outbox o ON o.n=s.outbox_n
                WHERE s.task_id=?1 AND o.state='queued')",
        params![
            item_id,
            atem_client::host_principal::host_principal(sender_host)
        ],
    )?;
    Ok(())
}

/// An envelope the mailbox refused before its content was read, though it is
/// authentic: its sender gets a Cancelled receipt.
#[derive(Debug, Clone)]
pub struct Report {
    pub evidence: String,
    pub sender_host: String,
    pub object_id: String,
    /// Why, as `host_mail::receive` says it.
    pub refused: String,
}

/// The reports not made yet, at most `limit`, oldest first.
pub fn reports(db: &Connection, limit: usize) -> Result<Vec<Report>> {
    let mut q = db.prepare(
        "SELECT evidence, sender_host, object_id, reason FROM mailbox_refused
        WHERE report=1 AND sender_host IS NOT NULL AND object_id IS NOT NULL
        ORDER BY n LIMIT ?1",
    )?;
    let rows = q.query_map([limit as i64], |r| {
        Ok(Report {
            evidence: r.get(0)?,
            sender_host: r.get(1)?,
            object_id: r.get(2)?,
            refused: r.get(3)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// The refusal `evidence` reported (its receipt enqueued), in that
/// transaction: never reported again.
pub fn reported(tx: &Transaction, evidence: &str) -> Result<()> {
    tx.execute(
        "UPDATE mailbox_refused SET report=0 WHERE evidence=?1",
        [evidence],
    )?;
    Ok(())
}
