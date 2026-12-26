//! The sending host's envelopes (host-work-v1 §11.5, "On the sending
//! host"), put by the engine ([`super::outbox`]).
//!
//! - **Sealing, once** ([`commit_request`]): the item sealed to each of its
//!   hosts' current `enc_key` in this host's committed device list, signed
//!   with this host's `host_channel_key`, `signed_at_head` the committed head;
//!   its exact bytes enqueued ([`outbox::enqueue`], [`Policy::Repeat`]) in the
//!   transaction that accepts the item. A person's decision about it
//!   (`remote_stops.rs`) is an envelope of its own.
//! - **Until** a receipt of the item comes from that host ([`settle`]); a
//!   cancel until one shows it finished there; or its expiry. The item's
//!   status there is its row's of `outbox_hosts` (`collab.rs`): [`item_of`]
//!   tells which one a put is about.
use super::decisions::Decision;
use super::outbox::{self, Policy};
use super::send_plan::{Me, signs};
use crate::runtime::collab::{ForGood, Sent};
use crate::session_protocol::r9::HostKey;
use anyhow::Result;
use atem_client::host_mail::{EnvelopePlain, HostRef, MailFields, MailItem};
use atem_client::membership::Membership;
use atem_client::session::items::Reason;
use rusqlite::{OptionalExtension, Transaction, params};

/// Which item each envelope of the put engine is about, and the decision
/// about it that it carries (null: its request).
pub(crate) const TABLES: &str = "
    CREATE TABLE IF NOT EXISTS item_envelopes (
        outbox_n INTEGER PRIMARY KEY, task_id TEXT NOT NULL, decision TEXT);
    CREATE INDEX IF NOT EXISTS item_envelopes_task ON item_envelopes(task_id);";

/// What signs and seals: this host's committed device list, this host,
/// its account and its `host_channel_key`.
pub struct Sealer<'a> {
    pub list: &'a Membership,
    pub me: Me<'a>,
    pub account: &'a str,
    pub key: &'a HostKey,
}

/// The envelope of `sent` to its host `to`, its context frozen, in the
/// accepting transaction `tx`: sealed once, its bytes enqueued. [`ForGood`]
/// when it can't be sealed.
pub fn commit_request(tx: &Transaction, sealer: &Sealer, sent: &Sent, to: &HostRef) -> Result<()> {
    let refused = |why| ForGood(why, Reason::NotAccepted);
    let request = sent
        .request()
        .ok_or_else(|| refused("it is for the people in Astation".into()))?;
    let plain = EnvelopePlain::Request(request);
    let id = &sent.task_id;
    let lives = (sent.created_at, sent.expires_at);
    let bytes = seal(sealer, sent, to, id, lives, &plain).map_err(refused)?;
    enqueue(tx, id, &bytes, to, None)
}

/// The sealed envelope `bytes` about the item `task_id`, to `to`, for the put
/// engine, in `tx`: its request, or a `decision` about it.
pub fn enqueue(
    tx: &Transaction,
    task_id: &str,
    bytes: &[u8],
    to: &HostRef,
    decision: Option<Decision>,
) -> Result<()> {
    let n = outbox::enqueue(tx, bytes, to, Policy::Repeat)?;
    tx.execute(
        "INSERT INTO item_envelopes(outbox_n, task_id, decision) VALUES(?1, ?2, ?3)",
        params![n, task_id, decision.map(Decision::as_str)],
    )?;
    Ok(())
}

/// `plain`, about the item `sent`, sealed to its host `to` (its current key
/// in the committed list) as the object `id`, its `created_at` and
/// `expires_at` those of `lives`, signed at the committed head: its exact
/// bytes, or why it can't be sealed.
pub fn seal(
    sealer: &Sealer,
    sent: &Sent,
    to: &HostRef,
    id: &str,
    lives: (u64, u64),
    plain: &EnvelopePlain,
) -> std::result::Result<Vec<u8>, String> {
    let list = sealer.list;
    signs(list, sealer.me)?;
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
        recipient: to.clone(),
        enc_kid: atem_client::encoding::hex(&key.current.kid),
        id: id.to_owned(),
        created_at: lives.0,
        expires_at: lives.1,
        signed_at_head: list.head(),
        item: sent.project_id().map(|project_id| MailItem {
            kind: sent.kind,
            project_id: project_id.to_owned(),
        }),
    };
    let object = sealer
        .key
        .seal_envelope(&fields, plain, &key.current.key)
        .map_err(|e| format!("the envelope couldn't be sealed ({e})"))?;
    Ok(object.to_json().to_string().into_bytes())
}

/// The item whose request the engine's row `n` is, and the host it goes to;
/// none for a decision, and for a receipt of this host's.
pub fn item_of(tx: &Transaction, n: i64) -> Result<Option<(String, String)>> {
    Ok(tx
        .query_row(
            "SELECT e.task_id, o.target_host FROM item_envelopes e
            JOIN mail_outbox o ON o.n=e.outbox_n
            WHERE e.outbox_n=?1 AND e.decision IS NULL",
            [n],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?)
}

/// A receipt of `task_id` from `host` newer than the one held came,
/// `finished` there or not: its envelopes to it are put no more, but a cancel
/// of one that isn't finished.
pub fn settle(tx: &Transaction, task_id: &str, host: &str, finished: bool) -> Result<()> {
    let mut q = tx.prepare(
        "SELECT e.outbox_n FROM item_envelopes e JOIN mail_outbox o ON o.n=e.outbox_n
        WHERE e.task_id=?1 AND o.target_host=?2 AND (?3 OR e.decision IS NOT 'cancel')
        AND o.state IN ('queued', 'stored')",
    )?;
    let rows = q
        .query_map(params![task_id, host, finished], |r| r.get(0))?
        .collect::<rusqlite::Result<Vec<i64>>>()?;
    for n in rows {
        outbox::settle(tx, n)?;
    }
    Ok(())
}

/// Whether `decision` about `task_id` is on its way to `host` (another would
/// add nothing), or was sent there under `request_id`, its envelope's id,
/// before.
pub fn decided(
    db: &rusqlite::Connection,
    task_id: &str,
    host: &str,
    decision: Decision,
    request_id: &str,
) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM item_envelopes e JOIN mail_outbox o ON o.n=e.outbox_n
        WHERE e.task_id=?1 AND o.target_host=?2 AND e.decision=?3
        AND (o.object_id=?4 OR o.state IN ('queued', 'stored')))",
        params![task_id, host, decision.as_str(), request_id],
        |r| r.get(0),
    )?)
}

#[cfg(test)]
#[path = "remote_send_tests.rs"]
mod tests;
