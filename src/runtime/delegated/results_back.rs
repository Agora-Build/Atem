//! Results back between hosts, their store (the delegated host-work design
//! II.4.4; host-work-v1 §11.5, "On the receiving host" and "On the sending
//! host"): its tables ([`TABLES`]).
//!
//! - **On the receiving host: a result owed** (`mail_result_owed`). A
//!   trigger on `results` marks a host sender's task's reply owed in the
//!   statement that makes it `submitted` (`atem message reply`, its
//!   context's publication, or the turn's answer stored at the turn's
//!   end), whoever writes it: the mark commits with the
//!   reply. The bridge seals `{"kind":"result","task_id","reply"}` to the
//!   sender, enqueues it in the put engine (until stored) and records it
//!   sent (`mail_result_sent`), in one transaction ([`result_sent`]), or
//!   clears the mark when the sender can't receive one ([`clear_result`]).
//!   One result per task: a task with one sent is never owed again.
//! - **On the sending host: what came back** (`remote_tasks`), a row per item
//!   sent to another host, made with its envelope: its task's state as the
//!   newest status says (a status applies only when made after the one
//!   recorded, [`apply_status`]), and its reply once its result came
//!   ([`record_reply`]: once, its delivery `due`, or `kept` with why, with
//!   the `add_host` generation and membership epoch its sender held). A
//!   reply `due` is delivered by the bridge into the session that sent the
//!   item (`queued`, with the delivery task's id) or kept with why; once
//!   that task ends the row settles ([`settle`], [`delivery_says`]):
//!   `delivered`, `kept` with why, or `unknown`. Each status and result is
//!   judged first (`accept_result_among`, in the bridge) against
//!   [`candidates`]: the rows a result from that host may answer.
use super::remote_send;
use crate::runtime::collab::{CancelView, ItemView, ReplyView, Sent, references, state_name};
use anyhow::Result;
use atem_client::host_mail::status::{Delivery, RecipientReceipt};
use atem_client::host_mail::{ExpectedResult, HostRef};
use atem_client::session::host_work::{
    ContextKind, ContextSnapshot, MAX_LIFETIME_MS, ReplyState, ResultReply, digest,
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use std::collections::HashMap;

/// A reply kept: its return grant ran out (the item's expiry) first.
pub const GRANT_EXPIRED: &str = "reply kept, not delivered: its return grant expired";
/// A reply kept: its task ended at the host that ran it.
pub const TASK_ENDED: &str = "reply kept, not delivered: its task ended";

/// The tables and the triggers.
pub(crate) const TABLES: &str = "
    CREATE TABLE IF NOT EXISTS mail_result_owed (task_id TEXT PRIMARY KEY) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS mail_result_sent (
        task_id TEXT PRIMARY KEY, outbox_n INTEGER NOT NULL) WITHOUT ROWID;
    CREATE TRIGGER IF NOT EXISTS mail_result_inserted AFTER INSERT ON results
    WHEN NEW.state='submitted' BEGIN
        INSERT OR IGNORE INTO mail_result_owed(task_id)
        SELECT NEW.task_id FROM work WHERE id=NEW.task_id AND CASE WHEN json_valid(record)
            THEN json_extract(record, '$.principal') GLOB 'host:*' ELSE 0 END
            AND NOT EXISTS(SELECT 1 FROM mail_result_sent WHERE task_id=NEW.task_id);
    END;
    CREATE TABLE IF NOT EXISTS remote_tasks (
        task_id TEXT PRIMARY KEY, host_id TEXT NOT NULL, state TEXT NOT NULL DEFAULT '',
        detail TEXT NOT NULL DEFAULT '', at_ms INTEGER NOT NULL DEFAULT 0,
        expires_at INTEGER NOT NULL,
        reply TEXT, reply_at INTEGER, delivery TEXT, delivery_detail TEXT, work_id TEXT,
        sender_gen INTEGER, sender_epoch INTEGER);
    CREATE INDEX IF NOT EXISTS remote_tasks_delivery ON remote_tasks(delivery)
        WHERE delivery IN ('due', 'queued');
    CREATE INDEX IF NOT EXISTS remote_tasks_work ON remote_tasks(work_id)
        WHERE work_id IS NOT NULL;
    CREATE INDEX IF NOT EXISTS remote_tasks_replies ON remote_tasks(expires_at)
        WHERE reply IS NOT NULL;
    CREATE INDEX IF NOT EXISTS remote_deliveries_host
        ON remote_deliveries(host_id, host_trust_gen, created_ms);
    CREATE TRIGGER IF NOT EXISTS mail_result_submitted AFTER UPDATE OF state ON results
    WHEN NEW.state='submitted' AND OLD.state IS NOT 'submitted' BEGIN
        INSERT OR IGNORE INTO mail_result_owed(task_id)
        SELECT NEW.task_id FROM work WHERE id=NEW.task_id AND CASE WHEN json_valid(record)
            THEN json_extract(record, '$.principal') GLOB 'host:*' ELSE 0 END
            AND NOT EXISTS(SELECT 1 FROM mail_result_sent WHERE task_id=NEW.task_id);
    END;";

/// The tasks whose result is owed, at most `limit`.
pub fn owed_results(db: &Connection, limit: usize) -> Result<Vec<String>> {
    let mut q = db.prepare("SELECT task_id FROM mail_result_owed LIMIT ?1")?;
    let rows = q.query_map([limit as i64], |r| r.get(0))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// No result of `task_id` is owed any more: none can go (its sender can't
/// receive one, or the reply isn't submitted); the owner still reads it.
pub fn clear_result(tx: &Transaction, task_id: &str) -> Result<()> {
    tx.execute("DELETE FROM mail_result_owed WHERE task_id=?1", [task_id])?;
    Ok(())
}

/// The result of `task_id` enqueued as the engine's row `n`, in the
/// transaction that enqueued it: never owed again.
pub fn result_sent(tx: &Transaction, task_id: &str, n: i64) -> Result<()> {
    tx.execute(
        "INSERT OR IGNORE INTO mail_result_sent(task_id, outbox_n) VALUES(?1, ?2)",
        params![task_id, n],
    )?;
    clear_result(tx, task_id)
}

/// What came back of `sent`, awaited from now on: nothing yet.
pub fn await_status(tx: &Transaction, sent: &Sent) -> Result<()> {
    tx.execute(
        "INSERT INTO remote_tasks(task_id, host_id, expires_at) VALUES(?1, ?2, ?3)",
        params![sent.task_id, sent.host_id, sent.expires_at],
    )?;
    Ok(())
}

/// The items this host sent to `sender` (its host at its generation) since
/// `since_ms`, each with what it expects back: its own id and its cancel
/// envelopes'.
pub fn candidates(db: &Connection, sender: &HostRef, since_ms: u64) -> Result<Vec<ExpectedResult>> {
    let mut q = db.prepare(
        "SELECT task_id, kind, object_id FROM remote_deliveries
        WHERE host_id=?1 AND host_trust_gen=?2 AND created_ms>=?3 ORDER BY kind DESC, created_ms",
    )?;
    let rows = q.query_map(
        params![sender.host_id, sender.host_trust_gen, since_ms],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let mut found: Vec<ExpectedResult> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    for row in rows {
        let (item_id, kind, object_id): (String, String, String) = row?;
        // The requests come first.
        if kind == "request" {
            at.insert(item_id.clone(), found.len());
            found.push(ExpectedResult {
                recipient: sender.clone(),
                item_id,
                cancel_ids: Vec::new(),
            });
        } else if let Some(i) = at.get(&item_id) {
            found[*i].cancel_ids.push(object_id);
        }
    }
    Ok(found)
}

/// How far back a result's row may have been made: an item lives at
/// most 24 h, and a result made at its end 24 h more.
pub const CANDIDATES_SINCE_MS: u64 = 2 * MAX_LIFETIME_MS;

/// The results the mailbox kept for this host's check, oldest first, at
/// most `limit`: `(object_hash, bytes)` (`mailbox_store`'s seam).
pub fn kept(db: &Connection, limit: usize) -> Result<Vec<(String, Vec<u8>)>> {
    let mut q = db.prepare(
        "SELECT object_hash, bytes FROM mailbox_results ORDER BY at_ms, position LIMIT ?1",
    )?;
    let rows = q.query_map([limit as i64], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// The kept result `object_hash` judged: gone, in the transaction that
/// applied it.
pub fn judged(tx: &Transaction, object_hash: &str) -> Result<()> {
    tx.execute(
        "DELETE FROM mailbox_results WHERE object_hash=?1",
        [object_hash],
    )?;
    Ok(())
}

/// The status of the item `expected` names, made at `at`: applied when made
/// after the one recorded (statuses arrive in any order). Its row moves:
/// `refused` with the code for a refused item, else `accepted`, its task's
/// state recorded.
pub fn apply_status(
    tx: &Transaction,
    expected: &ExpectedResult,
    receipt: &RecipientReceipt,
    at: u64,
) -> Result<()> {
    let (id, host) = (&expected.item_id, &expected.recipient.host_id);
    let (state, detail) = match &receipt.delivery {
        Delivery::Work { work } => (state_name(work.state), work.detail.as_str()),
        Delivery::Refused { .. } => (String::new(), ""),
    };
    let newer = tx.execute(
        "UPDATE remote_tasks SET state=?3, detail=?4, at_ms=?5
        WHERE task_id=?1 AND host_id=?2 AND at_ms<?5",
        params![id, host, state, detail, at],
    )?;
    if newer == 0 {
        return Ok(());
    }
    match &receipt.delivery {
        Delivery::Refused { code } => remote_send::refused_by_receiver(tx, id, host, code)?,
        Delivery::Work { .. } => remote_send::accepted(tx, id, host)?,
    };
    // A cancel whose effect this status shows is done: put until a status
    // shows it.
    remote_send::status_shown(tx, host, id, &state)
}

/// The state of the task `task_id` on its host, as the newest status has it;
/// `""` while none came.
pub fn remote_state(db: &Connection, task_id: &str) -> Result<String> {
    Ok(db.query_row(
        "SELECT state FROM remote_tasks WHERE task_id=?1",
        [task_id],
        |r| r.get(0),
    )?)
}

/// The reply to the item `expected` names, recorded once (another copy, or
/// another reply, changes nothing): `due` for delivery, or with `kept`
/// never delivered, with why. `sender`: the `add_host` generation and the
/// membership epoch its sender held when it was accepted (review M1: it is
/// delivered only while its sender still holds both). Whether it was
/// recorded now.
pub fn record_reply(
    tx: &Transaction,
    expected: &ExpectedResult,
    reply: &ResultReply,
    kept: Option<&str>,
    at: u64,
    sender: (u64, u64),
) -> Result<bool> {
    Ok(tx.execute(
        "UPDATE remote_tasks SET reply=?3, reply_at=?4, delivery=?5, delivery_detail=?6,
            sender_gen=?7, sender_epoch=?8
        WHERE task_id=?1 AND host_id=?2 AND reply IS NULL",
        params![
            expected.item_id,
            expected.recipient.host_id,
            serde_json::to_string(reply)?,
            at,
            if kept.is_some() { "kept" } else { "due" },
            kept,
            sender.0,
            sender.1
        ],
    )? == 1)
}

/// A remote task's reply waiting for its delivery, or delivered: its key,
/// the state its host last said, the reply, the item's workflow and expiry.
#[derive(Debug, Clone)]
pub struct Delivering {
    pub task_id: String,
    pub host_id: String,
    pub state: String,
    /// Always read (a row whose reply doesn't read is never listed).
    pub reply: Option<ResultReply>,
    pub workflow_id: String,
    pub expires_at: u64,
    /// The delivery task, once queued.
    pub work_id: Option<String>,
    /// The `add_host` generation and membership epoch its sender held when
    /// the reply was accepted.
    pub sender_gen: u64,
    pub sender_epoch: u64,
    /// The delivery task's state and detail, once queued.
    pub work: Option<(String, String)>,
}

const DELIVERING: &str = "SELECT t.task_id, t.host_id, t.state, t.reply,
    coalesce(json_extract(o.record, '$.workflow_id'), ''), t.expires_at, t.work_id,
    coalesce(t.sender_gen, 0), coalesce(t.sender_epoch, 0), w.state,
    CASE WHEN json_valid(w.record) THEN json_extract(w.record, '$.status.detail') END
    FROM remote_tasks t LEFT JOIN outbox o ON o.id=t.task_id
    LEFT JOIN work w ON w.id=t.work_id";

fn delivering(r: &rusqlite::Row<'_>) -> rusqlite::Result<(Delivering, String)> {
    let reply = r.get(3)?;
    Ok((
        Delivering {
            task_id: r.get(0)?,
            host_id: r.get(1)?,
            state: r.get(2)?,
            reply: None,
            workflow_id: r.get(4)?,
            expires_at: r.get(5)?,
            work_id: r.get(6)?,
            sender_gen: r.get(7)?,
            sender_epoch: r.get(8)?,
            work: r
                .get::<_, Option<String>>(9)?
                .map(|state| {
                    Ok::<_, rusqlite::Error>((
                        state,
                        r.get::<_, Option<String>>(10)?.unwrap_or_default(),
                    ))
                })
                .transpose()?,
        },
        reply,
    ))
}

/// Each row with its reply read (a row whose reply doesn't read is left
/// out: nothing can be delivered of it).
fn read_delivering(rows: Vec<(Delivering, String)>) -> Vec<Delivering> {
    rows.into_iter()
        .filter_map(|(d, reply)| {
            Some(Delivering {
                reply: Some(serde_json::from_str(&reply).ok()?),
                ..d
            })
        })
        .collect()
}

/// The replies due for delivery, at most `limit`.
pub fn due(db: &Connection, limit: usize) -> Result<Vec<Delivering>> {
    let mut q = db.prepare(&format!(
        "{DELIVERING} WHERE t.delivery='due' ORDER BY t.reply_at LIMIT ?1"
    ))?;
    let rows = q
        .query_map([limit as i64], delivering)?
        .collect::<rusqlite::Result<_>>()?;
    Ok(read_delivering(rows))
}

/// The replies whose delivery task is queued and hasn't started.
pub fn queued(db: &Connection) -> Result<Vec<Delivering>> {
    let mut q = db.prepare(&format!(
        "{DELIVERING} WHERE t.delivery='queued' AND w.state IN ('queued', 'blocked')"
    ))?;
    let rows = q
        .query_map([], delivering)?
        .collect::<rusqlite::Result<_>>()?;
    Ok(read_delivering(rows))
}

/// The replies whose delivery task ended (or whose outcome is unknown): to
/// be settled ([`settle`]).
pub fn ended(db: &Connection) -> Result<Vec<Delivering>> {
    let mut q = db.prepare(&format!(
        "{DELIVERING} WHERE t.delivery='queued'
        AND w.state NOT IN ('queued', 'blocked', 'submitting', 'submitted')"
    ))?;
    let rows = q
        .query_map([], delivering)?
        .collect::<rusqlite::Result<_>>()?;
    Ok(read_delivering(rows))
}

/// How a reply's delivery stands, from its row (`delivery`, its detail)
/// and its delivery task's state and detail: whether it was delivered,
/// what `atem message status` says, and the row's final state (none while
/// it can still change). A delivery task that ended without its turn
/// completing, or whose outcome is unknown, says so with its detail
/// (review M2).
pub fn delivery_says(
    delivery: Option<&str>,
    detail: Option<&str>,
    work: Option<(&str, &str)>,
) -> (bool, String, Option<&'static str>) {
    match (delivery, work) {
        (Some("kept" | "unknown"), _) => (false, detail.unwrap_or_default().into(), None),
        (Some("delivered"), _) | (Some("queued"), Some(("completed" | "awaiting_result", _))) => {
            (true, "delivered".into(), Some("delivered"))
        }
        (Some("queued"), Some(("outcome_unknown", why))) => (
            false,
            format!("delivery outcome unknown: {why}"),
            Some("unknown"),
        ),
        (Some("queued"), Some(("failed" | "cancelled" | "expired", why))) => {
            (false, format!("not delivered: {why}"), Some("kept"))
        }
        (Some("queued"), _) => (
            false,
            "being delivered to the session that sent it".into(),
            None,
        ),
        _ => (false, "delivery pending".into(), None),
    }
}

/// `d`'s delivery ended: its row moved to the final state `delivery`
/// (`delivered`, `kept` or `unknown`) with `detail`, in `tx`.
pub fn settle(
    tx: &Transaction,
    d: &Delivering,
    delivery: &str,
    detail: Option<&str>,
) -> Result<()> {
    tx.execute(
        "UPDATE remote_tasks SET delivery=?2, delivery_detail=?3
        WHERE task_id=?1 AND delivery='queued'",
        params![d.task_id, delivery, detail],
    )?;
    Ok(())
}

/// `d`'s reply queued for delivery as the task `work_id`, in `tx`.
pub fn delivered(tx: &Transaction, d: &Delivering, work_id: &str) -> Result<()> {
    tx.execute(
        "UPDATE remote_tasks SET delivery='queued', delivery_detail=NULL, work_id=?2
        WHERE task_id=?1",
        params![d.task_id, work_id],
    )?;
    Ok(())
}

/// `d`'s reply kept as data, never delivered, with why, in `tx`.
pub fn keep(tx: &Transaction, d: &Delivering, why: &str) -> Result<()> {
    tx.execute(
        "UPDATE remote_tasks SET delivery='kept', delivery_detail=?2 WHERE task_id=?1",
        params![d.task_id, why],
    )?;
    Ok(())
}

/// The remote reply the local task `work_id` delivers, if it delivers one:
/// its item's id, the host, and the reply.
pub fn delivery_of(
    db: &Connection,
    work_id: &str,
) -> Result<Option<(String, String, ResultReply)>> {
    db.query_row(
        "SELECT task_id, host_id, reply FROM remote_tasks WHERE work_id=?1",
        [work_id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, String>(2)?)),
    )
    .optional()?
    .map(|(task_id, host_id, reply)| Ok((task_id, host_id, serde_json::from_str(&reply)?)))
    .transpose()
}

/// Another host's reply as a delivery task's result: the reply, the task
/// it answers and the host that ran it.
pub fn snapshot(task_id: &str, host_id: &str, reply: &ResultReply) -> ContextSnapshot {
    let text = serde_json::json!({
        "result_id": reply.result_id,
        "task_id": task_id,
        "host": host_id,
        "text": reply.text,
        "context": reply.context,
    })
    .to_string();
    ContextSnapshot {
        kind: ContextKind::Result,
        id: format!("result:{}", reply.result_id),
        version: 1,
        digest: digest(text.as_bytes()),
        text,
    }
}

/// How long past its item's expiry another host's reply keeps its text
/// and context here (as a settled task's payload, a day).
const KEEP_REPLY_MS: u64 = 24 * 60 * 60 * 1000;

/// Replies whose item expired [`KEEP_REPLY_MS`] or more before `now_ms`
/// (the delegated clock's `D`) dropped to their ids and digest (the
/// mailbox's minute prune, never under a clock anchor); their rows stay.
pub fn prune_replies(db: &Connection, now_ms: u64) -> Result<usize> {
    Ok(db.execute(
        "UPDATE remote_tasks SET reply=json_set(reply, '$.text', '', '$.context', json('[]'),
            '$.dropped', json('true'))
        WHERE reply IS NOT NULL AND expires_at + ?2 <= ?1
            AND json_extract(reply, '$.dropped') = 0",
        params![now_ms, KEEP_REPLY_MS],
    )?)
}

/// A `ready` row's detail while the link's latest `heads` hasn't announced
/// this host's mailbox: nothing is put before it (host-work-v1 §11.5, rule
/// 1).
pub const WAITING_FOR_MAILBOX: &str = "waiting for the Station to announce this host's mailbox";

/// `item`, sent to another host and accepted here, as what came back shows
/// it: its task's state once a status came, else its delivery row's, its
/// reply and its cancels. `announced`: puts may go now (else a `ready` row
/// waits for the Station's announcement).
pub fn view(db: &Connection, item: ItemView, announced: bool) -> Result<ItemView> {
    let says = |row: &remote_send::Row| {
        if row.state == "ready" && !announced {
            WAITING_FOR_MAILBOX.into()
        } else {
            row.detail.clone()
        }
    };
    let rows = remote_send::rows(db, &item.task_id)?;
    let mut item = ItemView {
        cancels: rows
            .iter()
            .filter(|row| row.kind == "cancel")
            .map(|row| CancelView {
                state: row.state.clone(),
                detail: says(row),
            })
            .collect(),
        ..item
    };
    if let Some(row) = rows.iter().find(|row| row.kind == "request") {
        (item.state, item.detail) = (row.state.clone(), says(row));
    }
    let came = db
        .query_row(
            "SELECT t.state, t.detail, t.reply, t.delivery, t.delivery_detail, w.state,
                CASE WHEN json_valid(w.record) THEN json_extract(w.record, '$.status.detail') END
            FROM remote_tasks t LEFT JOIN work w ON w.id=t.work_id WHERE t.task_id=?1",
            [&item.task_id],
            |r| {
                let text = |i| r.get::<_, Option<String>>(i);
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    [text(2)?, text(3)?, text(4)?, text(5)?, text(6)?],
                ))
            },
        )
        .optional()?;
    let Some((state, detail, [reply, delivery, why, work, work_detail])) = came else {
        return Ok(item);
    };
    if !state.is_empty() {
        (item.state, item.detail) = (state, detail);
    }
    let work = work.as_deref().zip(work_detail.as_deref());
    // A reply that doesn't read shows as none.
    item.reply = reply
        .and_then(|text| serde_json::from_str::<ResultReply>(&text).ok())
        .map(|reply| ReplyView {
            detail: delivery_says(delivery.as_deref(), why.as_deref(), work).1,
            context: references(&reply.context),
            result_id: reply.result_id,
            state: ReplyState::Submitted,
            text: reply.text,
            dropped: reply.dropped,
        });
    Ok(item)
}
