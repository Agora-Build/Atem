//! Admission of host senders' mail on the receiving host, its store (the
//! delegated host-work design II.4.2 step 7, II.4.4, II.7; host-work-v1
//! §11.5, "On the receiving host"): its tables ([`TABLES`]). The decisions themselves are the bridge's (`admit_pass.rs`);
//! here is what they keep.
//!
//! - **Early stops** (`mail_stops`, ruling R38): a `cancel`
//!   opened before its request (a free between two pages can open a later
//!   object of a sender first) is kept, bound to its sender, its own object
//!   id, the task it names and its sender's membership epoch, until its
//!   object's expiry (the mailbox's minute prune drops it, never under a
//!   clock anchor: [`prune_stops`]); at most [`MAX_EARLY_STOPS`] per sender
//!   (one more stays in the inbox, held, back-pressure as ruling R31's,
//!   holding its sender's task starts only, as every inbox row does,
//!   ruling R47). Its request's
//!   admission takes it ([`take_stops`]) in its own transaction.
//! - **Whole refusals** (`mail_refusals`): a request admission refused as a
//!   whole (the sender, the item id, its digest and the code), kept
//!   beside the host-work task records, which are never deleted: a
//!   resend is judged against both ([`refusal`]), never only against the
//!   mailbox's claims, which are pruned. Kept a margin past the item's
//!   expiry, at most [`MAX_REFUSALS_PER_SENDER`] per sender (review L11).
//!   A copy the mailbox reads as a duplicate marks it owed again
//!   ([`resend_status`]), as an admitted item's status is.
//! - **Status owed** (`mail_status_owed`): a host sender's task whose
//!   status is to go to it. A trigger on `work` marks it in the statement
//!   that changes its state (its principal `host:…`), whoever writes it;
//!   the bridge seals its current status, enqueues it and clears the mark
//!   in one transaction ([`sent`], [`clear`]).
//! - **The latest status** (`mail_status_sent`): per task, the put
//!   engine's row of the status sent last. A newer one supersedes it while
//!   the Station hasn't stored it (the engine settles it: never put again):
//!   each status is its own object with its own id, and carries the task's
//!   current state.
use super::outbox;
use anyhow::Result;
use atem_client::host_mail::{EnvelopePlain, MailBody};
use atem_client::session::host_work::{WorkTask, digest};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};

/// Recorded whole refusals kept per sender host, at most (review L11).
pub const MAX_REFUSALS_PER_SENDER: u64 = 1024;
/// Early stops kept per sender host, at most (ruling R38).
pub const MAX_EARLY_STOPS: u64 = 32;

/// Admission's tables and the trigger that marks a status owed.
pub(crate) const TABLES: &str = "
    CREATE TABLE IF NOT EXISTS mail_stops (
        sender_host TEXT NOT NULL, object_id TEXT NOT NULL, task_id TEXT NOT NULL,
        expires_at INTEGER NOT NULL, epoch INTEGER NOT NULL,
        PRIMARY KEY(sender_host, object_id)) WITHOUT ROWID;
    CREATE INDEX IF NOT EXISTS mail_stops_task ON mail_stops(sender_host, task_id);
    CREATE TABLE IF NOT EXISTS mail_refusals (
        sender_host TEXT NOT NULL, item_id TEXT NOT NULL, digest TEXT NOT NULL,
        code TEXT NOT NULL, at_ms INTEGER NOT NULL, keep_until INTEGER NOT NULL,
        owed INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY(sender_host, item_id)) WITHOUT ROWID;
    CREATE INDEX IF NOT EXISTS mail_refusals_owed ON mail_refusals(sender_host) WHERE owed=1;
    CREATE INDEX IF NOT EXISTS mail_refusals_keep ON mail_refusals(keep_until);
    CREATE INDEX IF NOT EXISTS mail_refusals_sender ON mail_refusals(sender_host, at_ms);
    CREATE TABLE IF NOT EXISTS mail_status_owed (task_id TEXT PRIMARY KEY) WITHOUT ROWID;
    CREATE INDEX IF NOT EXISTS mailbox_refused_report ON mailbox_refused(n) WHERE report=1;
    CREATE TABLE IF NOT EXISTS mail_status_sent (
        task_id TEXT PRIMARY KEY, outbox_n INTEGER NOT NULL) WITHOUT ROWID;
    CREATE TRIGGER IF NOT EXISTS mail_status_changed AFTER UPDATE OF state ON work
    WHEN NEW.state IS NOT OLD.state AND CASE WHEN json_valid(NEW.record)
        THEN json_extract(NEW.record, '$.principal') GLOB 'host:*' ELSE 0 END
    BEGIN
        INSERT OR IGNORE INTO mail_status_owed(task_id) VALUES(NEW.id);
    END;";

/// What an inbox row holds of an opened envelope: the task its item is, or
/// the id of the item it cancels.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mail {
    Request {
        task: Box<WorkTask>,
        from_session: Option<String>,
    },
    Cancel {
        id: String,
    },
}

impl Mail {
    /// What `plain`, opened under `body`, asks; none when it names no task.
    pub fn of(plain: EnvelopePlain, body: &MailBody) -> Option<Mail> {
        Some(match plain {
            EnvelopePlain::Request(request) => Mail::Request {
                task: Box::new(request.task(body)?),
                from_session: request.from_session,
            },
            EnvelopePlain::Cancel { id } => Mail::Cancel { id },
        })
    }

    /// Its row's `kind`.
    pub fn kind(&self) -> &'static str {
        match self {
            Mail::Request { .. } => "request",
            Mail::Cancel { .. } => "cancel",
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
    /// Its object's expiry and `signed_at_head.seq`.
    pub expires_at: u64,
    pub signed_seq: u64,
    /// Held (ruling R47): a stop waiting for room among its sender's early
    /// stops.
    pub held: bool,
}

/// The inbox's first `limit` rows, in mailbox order.
pub fn inbox(db: &Connection, limit: usize) -> Result<Vec<InboxRow>> {
    let mut q = db.prepare(
        "SELECT n, sender_host, object_id, plain, coalesce(expires_at, 0),
            coalesce(signed_seq, 0), held, object_hash FROM mailbox_inbox ORDER BY n LIMIT ?1",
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
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Inbox row `n` taken: decided. Whether it was still there.
pub fn take_row(tx: &Transaction, n: i64) -> Result<bool> {
    Ok(tx.execute("DELETE FROM mailbox_inbox WHERE n=?1", [n])? == 1)
}

/// Inbox row `row`, whose bytes no longer read, refused `malformed` with its evidence, marked
/// for its sender (the copy was authenticated when it opened; review L2):
/// never a removal without a decision. Kept as the mailbox keeps a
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

/// Inbox row `n` held (ruling R47): a stop waiting for room, holding its
/// own sender's task starts only, as every inbox row does.
pub fn hold_row(tx: &Transaction, n: i64) -> Result<()> {
    tx.execute("UPDATE mailbox_inbox SET held=1 WHERE n=?1", [n])?;
    Ok(())
}

/// `row`, a `cancel` of `task_id` opened before its
/// request, kept as an early stop until its expiry, bound to its sender's
/// membership epoch now (`epoch`: after a removal and a re-add it no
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

/// An early stop taken at its request's admission ([`take_stops`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TakenStop {
    /// Its own object id: what answers it when it isn't reached.
    pub object_id: String,
    /// Kept in its sender's membership epoch now; else it no longer
    /// applies.
    pub current: bool,
}

/// The early stops of `sender_host` naming `task_id`, taken (all of them,
/// by object id): each with whether it still applies, so the ones that
/// don't are answered (review N3).
pub fn take_stops(
    tx: &Transaction,
    sender_host: &str,
    task_id: &str,
    epoch: u64,
) -> Result<Vec<TakenStop>> {
    let stops: Vec<TakenStop> = {
        let mut q = tx.prepare(
            "SELECT object_id, epoch=?3 FROM mail_stops
            WHERE sender_host=?1 AND task_id=?2 ORDER BY object_id",
        )?;
        q.query_map(params![sender_host, task_id, epoch], |r| {
            Ok(TakenStop {
                object_id: r.get(0)?,
                current: r.get(1)?,
            })
        })?
        .collect::<rusqlite::Result<_>>()?
    };
    tx.execute(
        "DELETE FROM mail_stops WHERE sender_host=?1 AND task_id=?2",
        [sender_host, task_id],
    )?;
    Ok(stops)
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

/// The recorded whole refusal of `sender_host`'s item `item_id`: its digest
/// and code.
pub fn refusal(
    db: &Connection,
    sender_host: &str,
    item_id: &str,
) -> Result<Option<(String, String)>> {
    Ok(db
        .query_row(
            "SELECT digest, code FROM mail_refusals WHERE sender_host=?1 AND item_id=?2",
            [sender_host, item_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?)
}

/// How long past its item's expiry a whole refusal is kept: beyond the
/// mailbox's own margin, so no copy of the item can still reach
/// admission once it goes (a copy a day past its expiry is refused
/// `expired` by the mailbox itself, and nothing is pruned under a clock
/// anchor).
const REFUSAL_MARGIN_MS: u64 = 2 * super::mailbox_store::KEEP_MARGIN_MS;

/// Records the whole refusal of `sender_host`'s item `item_id`
/// (`digest`, expiring at `expires_at`) with `code` (review L11: kept until
/// [`REFUSAL_MARGIN_MS`] past its expiry, at most
/// [`MAX_REFUSALS_PER_SENDER`] per sender, the oldest dropped).
pub fn refuse(
    tx: &Transaction,
    sender_host: &str,
    item_id: &str,
    digest: &str,
    code: &str,
    at_ms: u64,
    expires_at: u64,
) -> Result<()> {
    tx.execute(
        "INSERT OR IGNORE INTO mail_refusals(sender_host, item_id, digest, code, at_ms,
            keep_until) VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            sender_host,
            item_id,
            digest,
            code,
            at_ms,
            expires_at.max(at_ms).saturating_add(REFUSAL_MARGIN_MS)
        ],
    )?;
    tx.execute(
        "DELETE FROM mail_refusals WHERE sender_host=?1 AND item_id NOT IN
        (SELECT item_id FROM mail_refusals WHERE sender_host=?1
            ORDER BY at_ms DESC LIMIT ?2)",
        params![sender_host, MAX_REFUSALS_PER_SENDER],
    )?;
    Ok(())
}

/// Whole refusals past their time (on `D`), dropped: the mailbox's minute
/// prune, never under a clock anchor.
pub fn prune_refusals(db: &Connection, now_ms: u64) -> Result<usize> {
    Ok(db.execute("DELETE FROM mail_refusals WHERE keep_until <= ?1", [now_ms])?)
}

/// The host senders' tasks whose status is owed, at most `limit`.
pub fn owed(db: &Connection, limit: usize) -> Result<Vec<String>> {
    let mut q = db.prepare("SELECT task_id FROM mail_status_owed LIMIT ?1")?;
    let rows = q.query_map([limit as i64], |r| r.get(0))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// No status of `task_id` is owed any more (none can go: its sender can't
/// receive one now; the record keeps the state).
pub fn clear(tx: &Transaction, task_id: &str) -> Result<()> {
    tx.execute("DELETE FROM mail_status_owed WHERE task_id=?1", [task_id])?;
    Ok(())
}

/// The status of `task_id` enqueued as the engine's row `n`, in the
/// transaction that enqueued it: the one before it superseded (settled,
/// never put, while the Station hasn't stored it), and none owed.
pub fn sent(tx: &Transaction, task_id: &str, n: i64) -> Result<()> {
    let before: Option<i64> = tx
        .query_row(
            "SELECT outbox_n FROM mail_status_sent WHERE task_id=?1",
            [task_id],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(before) = before.filter(|b| *b != n) {
        outbox::settle(tx, before)?;
    }
    tx.execute(
        "INSERT INTO mail_status_sent(task_id, outbox_n) VALUES(?1, ?2)
        ON CONFLICT(task_id) DO UPDATE SET outbox_n=excluded.outbox_n",
        params![task_id, n],
    )?;
    clear(tx, task_id)
}

/// `sender_host`'s resend of its request `item_id`, read as a duplicate
/// by the mailbox (ruling R45): the admitted task's status is owed
/// again, so one the Station lost goes again, but only once the latest
/// status was stored (review L7): one still waiting to be stored is put
/// again anyway, the same object, never superseded by a copy of itself
/// (whose first might be stored already, its answer lost). A whole refusal
/// recorded for it is owed again on every such resend
/// ([`owed_refusals`]): each goes as an object of its own, none superseding
/// another, and a repeat changes nothing at the sender. Nothing for an
/// item neither admitted nor refused from that sender.
pub fn resend_status(tx: &Transaction, sender_host: &str, item_id: &str) -> Result<()> {
    tx.execute(
        "INSERT OR IGNORE INTO mail_status_owed(task_id)
        SELECT id FROM work WHERE id=?1
            AND CASE WHEN json_valid(record) THEN json_extract(record, '$.principal') END=?2
            AND NOT EXISTS(SELECT 1 FROM mail_status_sent s
                JOIN mail_outbox o ON o.n=s.outbox_n
                WHERE s.task_id=?1 AND o.state='queued')",
        params![
            item_id,
            atem_client::host_principal::host_principal(sender_host)
        ],
    )?;
    tx.execute(
        "UPDATE mail_refusals SET owed=1 WHERE sender_host=?1 AND item_id=?2",
        [sender_host, item_id],
    )?;
    Ok(())
}

/// The whole refusals owed again to their sender (a resend read as a
/// duplicate): `(sender host, item id, code)`, at most `limit`.
pub fn owed_refusals(db: &Connection, limit: usize) -> Result<Vec<(String, String, String)>> {
    let mut q =
        db.prepare("SELECT sender_host, item_id, code FROM mail_refusals WHERE owed=1 LIMIT ?1")?;
    let rows = q.query_map([limit as i64], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// The whole refusal of `sender_host`'s `item_id` no longer owed (sent
/// again, or it can't go), in `tx`.
pub fn refusal_sent(tx: &Transaction, sender_host: &str, item_id: &str) -> Result<()> {
    tx.execute(
        "UPDATE mail_refusals SET owed=0 WHERE sender_host=?1 AND item_id=?2",
        [sender_host, item_id],
    )?;
    Ok(())
}

/// The refusals the mailbox marked for a status to their sender (`report`,
/// an authenticated object refused at II.4.2's checks 5 or 6): `(evidence,
/// sender host, object id)`, at most `limit`, oldest first.
pub fn reports(db: &Connection, limit: usize) -> Result<Vec<(String, String, String)>> {
    let mut q = db.prepare(
        "SELECT evidence, sender_host, object_id FROM mailbox_refused
        WHERE report=1 AND sender_host IS NOT NULL AND object_id IS NOT NULL
        ORDER BY n LIMIT ?1",
    )?;
    let rows = q.query_map([limit as i64], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// The refusal `evidence` reported (its status enqueued), in that
/// transaction: never reported again.
pub fn reported(tx: &Transaction, evidence: &str) -> Result<()> {
    tx.execute(
        "UPDATE mailbox_refused SET report=0 WHERE evidence=?1",
        [evidence],
    )?;
    Ok(())
}
