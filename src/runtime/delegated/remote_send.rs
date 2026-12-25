//! The sending host's delivery rows (host-work-v1 §11.5, "On the sending
//! host"): one row per envelope to another host, put by the engine
//! ([`super::outbox`]).
//!
//! - **States:** `ready` → `sent` → `accepted` | `refused` | `expired`.
//! - **Sealing, once** ([`commit_request`]): the item sealed to its host's
//!   current `enc_key` in this host's committed device list, signed with this
//!   host's `host_channel_key`, `signed_at_head` the committed head; its exact
//!   bytes enqueued ([`outbox::enqueue`], [`Policy::Repeat`]) in the
//!   transaction that accepts the item, with the row `ready`.
//! - **The engine moves the rows** (a trigger, in the engine's own
//!   statement), each state with its detail: a `ready` row stored is
//!   `sent`, refused is `refused` with the Station's code; a `sent` row
//!   stays `sent` when the Station refuses a later copy (the first was
//!   stored and may be running on the receiver), its code recorded, but a
//!   Station `expired` is its expiry; an expired object's row `expired`.
//! - **Acceptance** is the receiver's status of the item, which the sending
//!   host reads with the results back (`results_back.rs`): [`accepted`] and
//!   [`refused_by_receiver`], each settling the engine row too.
//! - **Cancels** (`atem message cancel` of a task on another host,
//!   `remote_stops.rs`): a `cancel` envelope's own row ([`stop_row`]), put by
//!   the same engine ([`Policy::Repeat`]) until a status shows its effect
//!   ([`status_shown`]: `accepted`), the host refuses it by its own id
//!   ([`refused_by_receiver`]), or it expires.
use super::outbox::{self, Policy};
use super::send_plan::{Me, signs};
use crate::runtime::collab::{ForGood, Sent};
use crate::session_protocol::r9::HostKey;
use anyhow::Result;
use atem_client::host_mail::{EnvelopePlain, HostRef, MailFields, MailItem};
use atem_client::membership::Membership;
use atem_client::session::items::Kind;
use rusqlite::{OptionalExtension, Transaction, params};

/// The rows' table and the triggers that move them.
pub(crate) const TABLES: &str = "
    CREATE TABLE IF NOT EXISTS remote_deliveries (
        object_id TEXT NOT NULL, host_id TEXT NOT NULL, host_trust_gen INTEGER NOT NULL,
        kind TEXT NOT NULL, task_id TEXT NOT NULL, outbox_n INTEGER NOT NULL,
        state TEXT NOT NULL, code TEXT, detail TEXT NOT NULL, created_ms INTEGER NOT NULL,
        PRIMARY KEY(object_id, host_id)) WITHOUT ROWID;
    CREATE INDEX IF NOT EXISTS remote_deliveries_task ON remote_deliveries(task_id);
    CREATE INDEX IF NOT EXISTS remote_deliveries_outbox ON remote_deliveries(outbox_n);
    CREATE TRIGGER IF NOT EXISTS remote_deliveries_put AFTER UPDATE ON mail_outbox
    WHEN NEW.state IS NOT OLD.state OR NEW.code IS NOT OLD.code BEGIN
        UPDATE remote_deliveries SET
            state=CASE
                WHEN NEW.state='expired' THEN 'expired'
                WHEN state='sent' AND NEW.state='refused' AND NEW.code='expired' THEN 'expired'
                WHEN state='ready' AND NEW.state='refused' THEN 'refused'
                WHEN state='ready' AND NEW.state IN ('stored', 'done') THEN 'sent'
                ELSE state END,
            code=NEW.code,
            detail=CASE
                WHEN NEW.state='expired'
                    OR state='sent' AND NEW.state='refused' AND NEW.code='expired'
                    THEN 'expired before it was accepted'
                WHEN NEW.code='malformed' AND NEW.state='refused'
                    THEN 'its sealed bytes no longer read; not put'
                WHEN NEW.code='malformed'
                    THEN 'stored in the host''s mailbox; its sealed bytes no longer read, not put again'
                WHEN state='ready' AND NEW.state='refused'
                    THEN 'the Station refused it (' || NEW.code || ')'
                WHEN (state='sent' OR NEW.state IN ('stored', 'done')) AND NEW.code IS NULL
                    THEN 'stored in the host''s mailbox; put again every 10 minutes until accepted'
                WHEN state='sent' OR NEW.state IN ('stored', 'done')
                    THEN 'stored in the host''s mailbox; the Station refused a later copy ('
                        || NEW.code || ')'
                WHEN NEW.code='quota'
                    THEN 'the Station''s quota is full; put again after a backoff'
                WHEN NEW.code='forbidden'
                    THEN 'the Station refused it (forbidden); put again on a later link or once the device list moves'
                ELSE 'waiting to be put in the host''s mailbox' END
        WHERE outbox_n=NEW.n AND state IN ('ready', 'sent');
    END;";

/// What signs and seals: this host's committed device list, this host,
/// its account and its `host_channel_key`.
pub struct Sealer<'a> {
    pub list: &'a Membership,
    pub me: Me<'a>,
    pub account: &'a str,
    pub key: &'a HostKey,
}

/// The envelope of `sent`, its context frozen, in the accepting transaction
/// `tx`: sealed once, its bytes enqueued, its row `ready`, and what comes back
/// awaited ([`super::results_back::await_status`]). [`ForGood`] when it can't
/// be sealed.
pub fn commit_request(tx: &Transaction, sealer: &Sealer, sent: &Sent) -> Result<()> {
    let plain = EnvelopePlain::Request(sent.request());
    let id = &sent.task_id;
    let bytes = seal(sealer, sent, id, sent.created_at, &plain).map_err(ForGood)?;
    let n = outbox::enqueue(tx, &bytes, &sent.to(), Policy::Repeat)?;
    row(tx, "request", id, sent, n, sent.created_at)?;
    super::results_back::await_status(tx, sent)
}

/// `plain`, about the item `sent`, sealed to its host (its current key in the
/// committed list) as the object `id`, made at `created_at` and alive while
/// the item is, signed at the committed head: its exact bytes, or why it
/// can't be sealed.
pub fn seal(
    sealer: &Sealer,
    sent: &Sent,
    id: &str,
    created_at: u64,
    plain: &EnvelopePlain,
) -> std::result::Result<Vec<u8>, String> {
    let list = sealer.list;
    signs(list, sealer.me)?;
    let to = sent.to();
    if list
        .host(&to.host_id)
        .is_none_or(|h| h.host_trust_gen != to.host_trust_gen)
    {
        return Err(format!(
            "host {} is no longer a current host at trust generation {}",
            to.host_id, to.host_trust_gen
        ));
    }
    let key = list.host_enc_key(&to.host_id).ok_or_else(|| {
        format!(
            "host {} has no encryption key in the device list now",
            to.host_id
        )
    })?;
    let fields = MailFields {
        account_id: sealer.account.to_owned(),
        genesis_hash: list.genesis_hash(),
        sender: HostRef {
            host_id: sealer.me.host_id.to_owned(),
            host_trust_gen: sealer.me.host_trust_gen,
        },
        recipient: to,
        enc_kid: atem_client::encoding::hex(&key.current.kid),
        id: id.to_owned(),
        created_at,
        expires_at: sent.expires_at,
        signed_at_head: list.head(),
        item: Some(MailItem {
            kind: Kind::Task,
            project_id: sent.project_id.clone(),
        }),
    };
    let object = sealer
        .key
        .seal_envelope(&fields, plain, &key.current.key)
        .map_err(|e| format!("the envelope couldn't be sealed ({e})"))?;
    Ok(object.to_json().to_string().into_bytes())
}

/// The delivery row of the envelope `object_id` about `sent`, enqueued as the
/// engine's row `n`, in `tx`: `ready`.
fn row(
    tx: &Transaction,
    kind: &str,
    object_id: &str,
    sent: &Sent,
    n: i64,
    now_ms: u64,
) -> Result<()> {
    tx.execute(
        "INSERT INTO remote_deliveries(object_id, host_id, host_trust_gen, kind, task_id,
            outbox_n, state, detail, created_ms)
        VALUES(?1, ?2, ?3, ?4, ?5, ?6, 'ready', 'waiting to be put in the host''s mailbox', ?7)",
        params![
            object_id,
            sent.host_id,
            sent.host_trust_gen,
            kind,
            sent.task_id,
            n,
            now_ms
        ],
    )?;
    Ok(())
}

/// The receiver's status named the envelope `object_id`'s effect at
/// `host_id` (the results back feed it): the row `accepted`, its engine
/// row settled (put no more). Whether a `ready` or `sent` row moved.
pub fn accepted(tx: &Transaction, object_id: &str, host_id: &str) -> Result<bool> {
    settle_row(
        tx,
        object_id,
        host_id,
        "accepted",
        None,
        "accepted by the host",
    )
}

/// The receiver's status refused the envelope `object_id` at `host_id`
/// (the results back feed it): the row `refused` with `code`, its engine row
/// settled. Whether a `ready` or `sent` row moved.
pub fn refused_by_receiver(
    tx: &Transaction,
    object_id: &str,
    host_id: &str,
    code: &str,
) -> Result<bool> {
    let detail = format!("refused by the host ({code})");
    settle_row(tx, object_id, host_id, "refused", Some(code), &detail)
}

/// A `ready` or `sent` row's final state from the receiver, its engine
/// row settled (the row moves first: the engine's trigger then finds it
/// final and leaves it).
fn settle_row(
    tx: &Transaction,
    object_id: &str,
    host_id: &str,
    state: &str,
    code: Option<&str>,
    detail: &str,
) -> Result<bool> {
    let n: Option<i64> = tx
        .query_row(
            "SELECT outbox_n FROM remote_deliveries WHERE object_id=?1 AND host_id=?2
            AND state IN ('ready', 'sent')",
            params![object_id, host_id],
            |r| r.get(0),
        )
        .optional()?;
    let Some(n) = n else {
        return Ok(false);
    };
    tx.execute(
        "UPDATE remote_deliveries SET state=?3, code=?4, detail=?5
        WHERE object_id=?1 AND host_id=?2",
        params![object_id, host_id, state, code, detail],
    )?;
    outbox::settle(tx, n)?;
    Ok(true)
}

/// The `cancel` envelope `object_id` of `sent`, enqueued as the engine's row
/// `n`, in `tx`: its own delivery row (put every 10 minutes until a status
/// shows its effect, the host answers it by its own id, or it expires).
pub fn stop_row(tx: &Transaction, sent: &Sent, object_id: &str, n: i64, now_ms: u64) -> Result<()> {
    row(tx, "cancel", object_id, sent, n, now_ms)
}

/// How an earlier cancel of a task stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// None stands (none made, or one refused or expired).
    None,
    /// One is on its way: another would add nothing.
    Pending,
    /// The host's status showed its effect.
    Done,
}

/// How a cancel of the task `task_id` stands now.
pub fn stop_standing(db: &rusqlite::Connection, task_id: &str) -> Result<Standing> {
    let states: Vec<String> = db
        .prepare("SELECT state FROM remote_deliveries WHERE task_id=?1 AND kind='cancel'")?
        .query_map([task_id], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(if states.iter().any(|s| s == "accepted") {
        Standing::Done
    } else if states
        .iter()
        .any(|s| matches!(s.as_str(), "ready" | "sent"))
    {
        Standing::Pending
    } else {
        Standing::None
    })
}

/// A status of `host_id` shows the task `task_id` `state`, in `tx`: a cancel
/// of a task shown `cancelled` is `accepted`, its engine row settled.
pub fn status_shown(tx: &Transaction, host_id: &str, task_id: &str, state: &str) -> Result<()> {
    if state != "cancelled" {
        return Ok(());
    }
    let ids: Vec<String> = tx
        .prepare(
            "SELECT object_id FROM remote_deliveries WHERE task_id=?1 AND host_id=?2
            AND kind='cancel' AND state IN ('ready', 'sent')",
        )?
        .query_map(params![task_id, host_id], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    for id in ids {
        settle_row(
            tx,
            &id,
            host_id,
            "accepted",
            None,
            "the host's status shows the task cancelled",
        )?;
    }
    Ok(())
}

/// One delivery row, as `atem message status` shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub kind: String,
    pub state: String,
    pub detail: String,
}

/// The rows of the task `task_id`: its request's, then its cancels' in the
/// order they were made.
pub fn rows(db: &rusqlite::Connection, task_id: &str) -> Result<Vec<Row>> {
    let mut q = db.prepare(
        "SELECT kind, state, detail FROM remote_deliveries
        WHERE task_id=?1 ORDER BY kind DESC, created_ms",
    )?;
    let rows = q.query_map([task_id], |r| {
        Ok(Row {
            kind: r.get(0)?,
            state: r.get(1)?,
            detail: r.get(2)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

#[cfg(test)]
#[path = "remote_send_tests.rs"]
mod tests;
