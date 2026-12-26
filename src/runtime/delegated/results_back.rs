//! Answers back between hosts, the sending host's store (the delegated
//! host-work design II.4.4; host-work-v1 §11.5, "On the sending host"): its
//! table ([`TABLES`]).
//!
//! An item's receipts move its row in the outbox (`collab::received`). The
//! answer a Completed one carries is kept here ([`record`]: once, its delivery
//! `due`, or `kept`, with the `add_host` generation and membership epoch its
//! sender held). An answer `due` is delivered by the bridge into the session
//! that sent the item (`queued`, with the delivery task's id), or `kept`:
//! either way `atem message status` shows it. Each receipt is judged first
//! (`accept_result_among`, in the bridge) against [`candidates`]: the items a
//! receipt from that host may be about.
use anyhow::Result;
use atem_client::host_mail::{ExpectedResult, HostRef};
use atem_client::session::host_work::{MAX_LIFETIME_MS, ResultReply};
use rusqlite::{Connection, OptionalExtension, Transaction, params};

/// The table.
pub(crate) const TABLES: &str = "
    CREATE TABLE IF NOT EXISTS remote_answers (
        task_id TEXT PRIMARY KEY, host_id TEXT NOT NULL, expires_at INTEGER NOT NULL,
        reply TEXT NOT NULL, reply_at INTEGER NOT NULL, delivery TEXT NOT NULL, work_id TEXT,
        sender_gen INTEGER NOT NULL, sender_epoch INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS remote_answers_delivery ON remote_answers(delivery)
        WHERE delivery IN ('due', 'queued');
    CREATE INDEX IF NOT EXISTS remote_answers_work ON remote_answers(work_id)
        WHERE work_id IS NOT NULL;
    CREATE INDEX IF NOT EXISTS remote_answers_expiry ON remote_answers(expires_at);";

/// The items a receipt from `sender` (a host at its generation) may be about:
/// those this host sent it that aren't finished (one Paused with its turn
/// over is not, long past its expiry), and those sent since `since_ms`.
pub fn candidates(db: &Connection, sender: &HostRef, since_ms: u64) -> Result<Vec<ExpectedResult>> {
    let mut q = db.prepare(
        "SELECT id FROM outbox WHERE (created_ms>=?3
            OR status IN ('sent','relayed','delivered','consumed','working','paused'))
        AND NOT publishing AND json_extract(record, '$.host_id')=?1
        AND json_extract(record, '$.host_trust_gen')=?2 ORDER BY created_ms",
    )?;
    let rows = q.query_map(
        params![sender.host_id, sender.host_trust_gen, since_ms],
        |r| {
            Ok(ExpectedResult {
                recipient: sender.clone(),
                item_id: r.get(0)?,
            })
        },
    )?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// How far back a finished item may have been sent for a receipt of it still
/// to count: it lives at most 24 h, and a receipt made at its end 24 h more.
pub const CANDIDATES_SINCE_MS: u64 = 2 * MAX_LIFETIME_MS;

/// The receipts the mailbox kept for this host's check, oldest first, at
/// most `limit`: `(object_hash, bytes)` (`mailbox_store`'s seam).
pub fn kept(db: &Connection, limit: usize) -> Result<Vec<(String, Vec<u8>)>> {
    let mut q = db.prepare(
        "SELECT object_hash, bytes FROM mailbox_results ORDER BY at_ms, position LIMIT ?1",
    )?;
    let rows = q.query_map([limit as i64], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// The kept receipt `object_hash` judged: gone, in the transaction that
/// applied it.
pub fn judged(tx: &Transaction, object_hash: &str) -> Result<()> {
    tx.execute(
        "DELETE FROM mailbox_results WHERE object_hash=?1",
        [object_hash],
    )?;
    Ok(())
}

/// The answer to the item `expected` names, recorded once: `due` for delivery
/// until `expires_at` (the item's own expiry may be long past: a person may
/// have resumed it at its host, §9), or with `kept` never delivered.
/// `sender`: the `add_host` generation and the membership epoch its sender
/// held when it was accepted (review M1: it is delivered only while its
/// sender still holds both).
pub fn record(
    tx: &Transaction,
    expected: &ExpectedResult,
    expires_at: u64,
    reply: &ResultReply,
    kept: bool,
    at: u64,
    sender: (u64, u64),
) -> Result<()> {
    tx.execute(
        "INSERT OR IGNORE INTO remote_answers(task_id, host_id, expires_at, reply, reply_at,
            delivery, sender_gen, sender_epoch) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            expected.item_id,
            expected.recipient.host_id,
            expires_at,
            serde_json::to_string(reply)?,
            at,
            if kept { "kept" } else { "due" },
            sender.0,
            sender.1
        ],
    )?;
    Ok(())
}

/// The answer to the item `task_id` another host ran, if it came.
pub fn answer(db: &Connection, task_id: &str) -> Result<Option<ResultReply>> {
    db.query_row(
        "SELECT reply FROM remote_answers WHERE task_id=?1",
        [task_id],
        |r| r.get::<_, String>(0),
    )
    .optional()?
    .map(|reply| Ok(serde_json::from_str(&reply)?))
    .transpose()
}

/// Another host's answer waiting for its delivery, or being delivered.
#[derive(Debug, Clone)]
pub struct Delivering {
    pub task_id: String,
    pub host_id: String,
    /// When its delivery expires.
    pub expires_at: u64,
    /// The delivery task, once queued.
    pub work_id: Option<String>,
    /// The `add_host` generation and membership epoch its sender held when
    /// the answer was accepted.
    pub sender_gen: u64,
    pub sender_epoch: u64,
}

const DELIVERING: &str = "SELECT t.task_id, t.host_id, t.expires_at, t.work_id, t.sender_gen,
    t.sender_epoch FROM remote_answers t";

fn delivering(db: &Connection, tail: &str) -> Result<Vec<Delivering>> {
    let mut q = db.prepare(&format!("{DELIVERING} {tail}"))?;
    let rows = q.query_map([], |r| {
        Ok(Delivering {
            task_id: r.get(0)?,
            host_id: r.get(1)?,
            expires_at: r.get(2)?,
            work_id: r.get(3)?,
            sender_gen: r.get(4)?,
            sender_epoch: r.get(5)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// The answers due for delivery, oldest first, at most 64.
pub fn due(db: &Connection) -> Result<Vec<Delivering>> {
    delivering(db, "WHERE t.delivery='due' ORDER BY t.reply_at LIMIT 64")
}

/// The answers whose delivery task waits.
pub fn queued(db: &Connection) -> Result<Vec<Delivering>> {
    delivering(
        db,
        "JOIN work w ON w.id=t.work_id WHERE t.delivery='queued' AND w.status='delivered'",
    )
}

/// `d`'s answer queued for delivery as the task `work_id`, in `tx`.
pub fn delivered(tx: &Transaction, d: &Delivering, work_id: &str) -> Result<()> {
    tx.execute(
        "UPDATE remote_answers SET delivery='queued', work_id=?2 WHERE task_id=?1",
        params![d.task_id, work_id],
    )?;
    Ok(())
}

/// `d`'s answer kept as data, never delivered, in `tx`.
pub fn keep(tx: &Transaction, d: &Delivering) -> Result<()> {
    tx.execute(
        "UPDATE remote_answers SET delivery='kept' WHERE task_id=?1",
        [&d.task_id],
    )?;
    Ok(())
}

/// The answer the local task `work_id` delivers, if it delivers another
/// host's: its item's id and the host.
pub fn delivery_of(db: &Connection, work_id: &str) -> Result<Option<(String, String)>> {
    Ok(db
        .query_row(
            "SELECT task_id, host_id FROM remote_answers WHERE work_id=?1",
            [work_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?)
}

/// How long past its delivery's expiry another host's answer keeps its text
/// and context here (as a finished task's payload, a day).
const KEEP_REPLY_MS: u64 = 24 * 60 * 60 * 1000;

/// Answers whose delivery expired [`KEEP_REPLY_MS`] or more before `now_ms`
/// (the delegated clock's `D`) dropped to their ids and digest (the
/// mailbox's minute prune, never under a clock anchor); their rows stay.
pub fn prune_replies(db: &Connection, now_ms: u64) -> Result<usize> {
    Ok(db.execute(
        "UPDATE remote_answers SET reply=json_set(reply, '$.text', '', '$.context', json('[]'),
            '$.dropped', json('true'))
        WHERE expires_at + ?2 <= ?1 AND json_extract(reply, '$.dropped') = 0",
        params![now_ms, KEEP_REPLY_MS],
    )?)
}
