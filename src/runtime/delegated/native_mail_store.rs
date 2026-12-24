//! The receiving host's native mailbox in its host-work store
//! (designs/offline-tasks.md §3.2, §1.8, §1.9; host-work-v1 §11.5, "Native
//! envelopes").
//!
//! Its tables are host senders' mailbox's shape ([`super::mailbox_store`])
//! under a `native_mailbox_` prefix, each row's sender a native's
//! `device_id`: the cursor bound to the host identity, the dones owed, the
//! claims `(device_id, id)` with their `sealed_hash`, the inbox, the
//! refusals with their evidence, and the waiting objects. No results:
//! natives get none by mail (§4). The cursor, the dones, resets, rewinds,
//! back-pressure, the pending limits and pruning are host senders'
//! functions run on these tables (`mailbox_store::*_in`,
//! [`MailboxKind::Native`]); what differs is how an object is decided
//! ([`NativeCx`]):
//!
//! - **Each object's verdict** is the shared core's
//!   [`open_native_envelope`], with this host's identity and keys (the
//!   receiver's view, as host senders' mail is opened), its committed device
//!   list and the delegated clock's `D`. Bytes that don't read as a native
//!   envelope are refused `malformed` under the SHA-256 of the bytes as
//!   fetched, unless they read as one of a host's own objects (a Station
//!   that misroutes): `wrong_kind`, under its `object_hash`.
//! - **Opened** (`task`, `cancel`, `interrupt`): an inbox row waiting for
//!   admission (§3.3), its plaintext, the body's `expires_at` and
//!   `signed_at_head.seq`, and its claim. An opened `complete` (nobody
//!   completes a task from the sender's side) is refused as a plaintext
//!   that doesn't read, `plaintext_malformed`: its claim and a refusal row,
//!   no inbox row.
//! - **Refused after the copy proved its sender's** (§1.9): its claim and
//!   a refusal row with the sender and id. When the refusal carries what a
//!   closed record needs ([`NativeClosed`]: a task refused
//!   `attachments_not_allowed` or `invalid_task`, §3.4) it is also an inbox
//!   row of kind `closed` ([`ClosedRow`]), so admission (§8 row 6) can make
//!   that record after its dedup and the sender's standing; a crash between
//!   the read and admission loses nothing (§5).
//! - **Refused before** (a forgery, another host's, a wrong head): a refusal
//!   row under its evidence hash only, claiming nothing.
//! - **Waiting** (signed beyond this host's head): held once, at most 64
//!   per claimed device and 256 in all (an overflow is marked done with no
//!   verdict), judged again as the list moves.
//! - **Claims and duplicates** (§1.9): the same `sealed_hash` again is a
//!   duplicate with the first verdict, another one `id_reused` evidence.
//!   Nothing is reported to anyone (a native has no mailbox, §4): every
//!   refusal row's `report` is 0.
//! - **Back-pressure** (§3.2): the inbox holds 32 per sending native and
//!   128 in all ([`Limits`]); an object that doesn't fit is left on the
//!   Station, charged to its sender's quota, unclaimed and not done, and
//!   read again once room frees. Every such object holds the native
//!   mailbox's gate part: each would start or stop a native's work.
//! - **Admission's side** (designs/offline-tasks.md §3.3 to §3.5; the
//!   bridge's `admit_native.rs`): the inbox rows read back as their objects
//!   ([`inbox`]), taken with their decision ([`take_row`]) or held
//!   ([`hold_row`]); a refusal at admission recorded as a refusal row
//!   ([`refuse_row`]); and natives' early stops (`native_stops`, made with
//!   these tables: [`keep_stop`], at most [`MAX_EARLY_STOPS`] per native,
//!   [`take_stops`] by their task, [`prune_stops`] at their expiry).
use super::mailbox::MailboxKind;
use super::mailbox_store::{
    Book, Claimed, Decision, Judge, KEEP_MARGIN_MS, Limits, Sender, Tables, claim, claimed,
    inbox_room, inbox_row, pend, refuse,
};
use crate::runtime::host_work::Store;
use anyhow::Result;
use atem_client::KeyProvider;
use atem_client::SignedObject;
use atem_client::encoding::Hash32;
use atem_client::host_mail::mailbox::MailboxEntry;
use atem_client::host_mail::receive::reason::{EXPIRED, MALFORMED, PLAINTEXT_MALFORMED};
use atem_client::host_mail::{
    NativeBody, NativeClosed, NativePlain, NativeVerdict, Recipient, object_hash,
    open_native_envelope, parse_native_object, parse_object,
};
use atem_client::membership::Membership;
use rusqlite::{Connection, Transaction, params};
use serde::{Deserialize, Serialize};

/// The kinds of an inbox row of the native mailbox: an opened object's,
/// or `closed` (a refused task a closed record is made of, §3.4).
pub mod kind {
    pub const TASK: &str = "task";
    pub const CANCEL: &str = "cancel";
    pub const INTERRUPT: &str = "interrupt";
    pub const CLOSED: &str = "closed";
}

/// The native mailbox's tables, made by [`prepare`] (only with
/// `host.native_mail`): host senders' mailbox's shape
/// (`mailbox_store::TABLES`) under the `native_mailbox_` prefix, each
/// row's sender a `device_id`, the waiting objects counted per claimed
/// device; no results table. `native_mailbox_kept` is the refusals' kept
/// bytes, kept by triggers; `freed` counts the inbox rows gone (admission's
/// removals), which a rewind waits for.
const TABLES: &str = "
    CREATE TABLE IF NOT EXISTS native_mailbox_cursor (
        one INTEGER PRIMARY KEY CHECK (one = 1), identity TEXT NOT NULL,
        mailbox_id TEXT NOT NULL, cursor INTEGER NOT NULL, skip_at INTEGER,
        skip_freed INTEGER NOT NULL DEFAULT 0, freed INTEGER NOT NULL DEFAULT 0,
        skip_expires INTEGER, skip_inbox INTEGER, read_to INTEGER NOT NULL DEFAULT 0,
        skip_inbox_now INTEGER, seen_to INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS native_mailbox_dones (
        mailbox_id TEXT NOT NULL, position INTEGER NOT NULL,
        PRIMARY KEY(mailbox_id, position)) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS native_mailbox_claims (
        device_id TEXT NOT NULL, object_id TEXT NOT NULL, sealed_hash TEXT NOT NULL,
        keep_until INTEGER NOT NULL, PRIMARY KEY(device_id, object_id)) WITHOUT ROWID;
    CREATE INDEX IF NOT EXISTS native_mailbox_claims_keep ON native_mailbox_claims(keep_until);
    CREATE TABLE IF NOT EXISTS native_mailbox_inbox (
        n INTEGER PRIMARY KEY, device_id TEXT NOT NULL, object_id TEXT NOT NULL,
        kind TEXT NOT NULL, plain BLOB NOT NULL, object_hash TEXT NOT NULL,
        at_ms INTEGER NOT NULL, expires_at INTEGER, signed_seq INTEGER,
        held INTEGER NOT NULL DEFAULT 0);
    CREATE INDEX IF NOT EXISTS native_mailbox_inbox_sender ON native_mailbox_inbox(device_id);
    CREATE TABLE IF NOT EXISTS native_mailbox_refused (
        n INTEGER PRIMARY KEY, evidence TEXT NOT NULL UNIQUE, reason TEXT NOT NULL,
        device_id TEXT, object_id TEXT, report INTEGER NOT NULL, bytes BLOB,
        keep_until INTEGER NOT NULL, at_ms INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS native_mailbox_refused_keep ON native_mailbox_refused(keep_until);
    CREATE INDEX IF NOT EXISTS native_mailbox_refused_bytes
        ON native_mailbox_refused((device_id IS NOT NULL), report, n) WHERE bytes IS NOT NULL;
    CREATE INDEX IF NOT EXISTS native_mailbox_refused_unauthenticated
        ON native_mailbox_refused(n) WHERE device_id IS NULL;
    CREATE TRIGGER IF NOT EXISTS native_mailbox_inbox_freed AFTER DELETE ON native_mailbox_inbox
    BEGIN
        UPDATE native_mailbox_cursor SET freed=freed+1 WHERE one=1;
    END;
    CREATE TABLE IF NOT EXISTS native_mailbox_kept (
        one INTEGER PRIMARY KEY CHECK (one = 1), bytes INTEGER NOT NULL) WITHOUT ROWID;
    INSERT OR IGNORE INTO native_mailbox_kept(one, bytes) VALUES(1, 0);
    CREATE TRIGGER IF NOT EXISTS native_mailbox_kept_insert AFTER INSERT ON native_mailbox_refused
    BEGIN
        UPDATE native_mailbox_kept SET bytes=bytes+coalesce(length(NEW.bytes),0) WHERE one=1;
    END;
    CREATE TRIGGER IF NOT EXISTS native_mailbox_kept_update
        AFTER UPDATE OF bytes ON native_mailbox_refused
    BEGIN
        UPDATE native_mailbox_kept SET bytes=bytes-coalesce(length(OLD.bytes),0)
            +coalesce(length(NEW.bytes),0) WHERE one=1;
    END;
    CREATE TRIGGER IF NOT EXISTS native_mailbox_kept_delete AFTER DELETE ON native_mailbox_refused
    BEGIN
        UPDATE native_mailbox_kept SET bytes=bytes-coalesce(length(OLD.bytes),0) WHERE one=1;
    END;
    CREATE TABLE IF NOT EXISTS native_mailbox_pending (
        object_hash TEXT PRIMARY KEY, device_id TEXT NOT NULL,
        mailbox_id TEXT NOT NULL, position INTEGER NOT NULL, expires_at INTEGER NOT NULL,
        bytes BLOB NOT NULL, no_room INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID;";

/// Admission's table beside the native mailbox's (made by [`prepare`],
/// outside the `native_mailbox_` prefix as host senders' `mail_stops` is
/// outside `mailbox_`): natives' early stops (designs/offline-tasks.md
/// §3.5), each its sender's device, its own object id, the task it names,
/// its kind, its object's expiry and the head it was signed at. No
/// plaintext: applying one reads nothing more (a `cancel` cancels its
/// task; an `interrupt` finds a task just admitted not running; row 6
/// review, M2).
const ADMISSION: &str = "
    CREATE TABLE IF NOT EXISTS native_stops (
        device_id TEXT NOT NULL, object_id TEXT NOT NULL, task_id TEXT NOT NULL,
        kind TEXT NOT NULL, expires_at INTEGER NOT NULL, signed_seq INTEGER NOT NULL,
        PRIMARY KEY(device_id, object_id)) WITHOUT ROWID;
    CREATE INDEX IF NOT EXISTS native_stops_task ON native_stops(device_id, task_id);
    CREATE INDEX IF NOT EXISTS native_stops_expiry ON native_stops(expires_at);";

/// The native mailbox's tables in `store`, and admission's, made if
/// missing.
pub fn prepare(store: &Store) -> Result<()> {
    let tx = store.immediate()?;
    tx.execute_batch(TABLES)?;
    tx.execute_batch(ADMISSION)?;
    tx.commit()?;
    Ok(())
}

/// Whether `store` has any of the native mailbox's tables (only a host that
/// ran `host.native_mail` does).
#[cfg(test)]
pub fn made_in(store: &Store) -> bool {
    store
        .db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name GLOB 'native_mailbox_*')",
            [],
            |r| r.get(0),
        )
        .unwrap_or(false)
}

/// An inbox row of kind `closed` ([`kind::CLOSED`]), its `plain`: what a
/// closed record of a refused task needs (§3.4, for admission, §8 row 6):
/// the task's ids as read and the body's `expires_at` ([`NativeClosed`]),
/// and the refusal's reason (its `detail` is `not admitted: <reason>`).
/// The row's `device_id` and `signed_seq` are its sender's and the head it
/// signed at, for the sender's standing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClosedRow {
    pub task_id: String,
    pub workflow_id: String,
    pub expires_at: u64,
    pub reason: String,
}

impl ClosedRow {
    fn of(closed: &NativeClosed, reason: &str) -> ClosedRow {
        ClosedRow {
            task_id: closed.task_id.clone(),
            workflow_id: closed.workflow_id.clone(),
            expires_at: closed.expires_at,
            reason: reason.to_string(),
        }
    }

    /// A `closed` row's plaintext, read back.
    pub fn read(plain: &[u8]) -> Result<ClosedRow> {
        Ok(serde_json::from_slice(plain)?)
    }
}

/// What natives' objects are decided with: this host's committed device
/// list, its identity and keys as the receiver (`host_enc::recipient_at`,
/// as for host senders' mail), the delegated clock's `D` (design I.6.5),
/// and what the mailbox keeps at most.
pub struct NativeCx<'a> {
    pub list: &'a Membership,
    pub recipient: &'a Recipient,
    pub provider: &'a dyn KeyProvider,
    pub now_ms: u64,
    pub limits: Limits,
}

impl Judge for NativeCx<'_> {
    fn book(&self) -> Book {
        Book {
            t: Tables::of(MailboxKind::Native),
            now_ms: self.now_ms,
            limits: self.limits,
        }
    }

    fn decide(
        &self,
        tx: &Transaction,
        entry: &MailboxEntry,
        mailbox_id: &str,
        _seen_to: u64,
    ) -> Result<Option<Decision>> {
        let bytes = entry.bytes();
        let object = match entry.parse_native_object() {
            Ok(object) => object,
            // One of a host's own objects (a Station that misroutes): the
            // core's check 1, `wrong_kind`, under its `object_hash`.
            Err(_) => match parse_object(bytes) {
                Ok(other) => other,
                // Not an object at all: refused under the SHA-256 of the
                // bytes as fetched.
                Err(_) => {
                    return refuse(
                        tx,
                        &self.book(),
                        &Hash32::of(bytes),
                        MALFORMED,
                        None,
                        false,
                        bytes,
                        None,
                    )
                    .map(Some);
                }
            },
        };
        if let Some(decision) = self.too_late(tx, &object, bytes)? {
            return Ok(Some(decision));
        }
        let verdict = open_native_envelope(
            &object,
            self.list,
            self.recipient,
            self.provider,
            self.now_ms,
        );
        self.record(tx, &object, bytes, verdict, mailbox_id, entry.position)
    }

    /// Every object a native's mailbox leaves on the Station would start or
    /// stop a native's work: each holds the gate's part.
    fn skipped(&self, entry: &MailboxEntry) -> (Option<u64>, bool) {
        let expires = entry
            .parse_native_object()
            .ok()
            .and_then(|o| NativeBody::from_object(&o).ok())
            .map(|body| body.fields.expires_at);
        (expires, true)
    }

    fn rejudge(
        &self,
        tx: &Transaction,
        bytes: &[u8],
        mailbox_id: &str,
        position: u64,
    ) -> Result<Option<Decision>> {
        let object = match parse_native_object(bytes) {
            Ok(object) => object,
            Err(_) => {
                return refuse(
                    tx,
                    &self.book(),
                    &Hash32::of(bytes),
                    MALFORMED,
                    None,
                    false,
                    bytes,
                    None,
                )
                .map(Some);
            }
        };
        if let Some(decision) = self.too_late(tx, &object, bytes)? {
            return Ok(Some(decision));
        }
        let verdict = open_native_envelope(
            &object,
            self.list,
            self.recipient,
            self.provider,
            self.now_ms,
        );
        if matches!(
            verdict,
            NativeVerdict::Pending { .. } | NativeVerdict::Unavailable { .. }
        ) {
            return Ok(None);
        }
        self.record(tx, &object, bytes, verdict, mailbox_id, position)
    }
}

impl NativeCx<'_> {
    /// A copy arriving [`KEEP_MARGIN_MS`] or more after its object's expiry
    /// (as for host senders' mail): done as expired, not judged, evidence
    /// only (its claim may have been pruned). Admission dedups a task by
    /// its `task_id` against its own permanent records all the same.
    fn too_late(
        &self,
        tx: &Transaction,
        object: &SignedObject,
        bytes: &[u8],
    ) -> Result<Option<Decision>> {
        let Ok(body) = NativeBody::from_object(object) else {
            return Ok(None);
        };
        let expires_at = body.fields.expires_at;
        if expires_at.saturating_add(KEEP_MARGIN_MS) > self.now_ms {
            return Ok(None);
        }
        refuse(
            tx,
            &self.book(),
            &object_hash(object),
            EXPIRED,
            None,
            false,
            bytes,
            Some(expires_at),
        )
        .map(Some)
    }

    /// A verdict's rows (the module docs); none for `Unavailable`.
    fn record(
        &self,
        tx: &Transaction,
        object: &SignedObject,
        bytes: &[u8],
        verdict: NativeVerdict,
        mailbox_id: &str,
        position: u64,
    ) -> Result<Option<Decision>> {
        let book = self.book();
        let body = NativeBody::from_object(object).ok();
        // Every verdict but `Refused` is about a body that read.
        let (verdict, body) = match (verdict, body) {
            (NativeVerdict::Unavailable { .. }, _) => return Ok(None),
            (NativeVerdict::Refused { reason, evidence }, body) => {
                let expires = body.map(|b| b.fields.expires_at);
                return refuse(tx, &book, &evidence, reason, None, false, bytes, expires).map(Some);
            }
            (verdict, Some(body)) => (verdict, body),
            (_, None) => anyhow::bail!("a native verdict about a body that doesn't read"),
        };
        let f = &body.fields;
        // Nobody completes a task from the sender's side
        // (designs/messages-and-tasks.md §8): a `complete` is a plaintext
        // this host doesn't read, refused as one that doesn't parse. No
        // inbox row, no early stop.
        let verdict = match verdict {
            NativeVerdict::Open {
                plain: NativePlain::Complete { .. },
                ..
            } => NativeVerdict::RefusedAuthenticated {
                object_id: f.id.clone(),
                reason: PLAINTEXT_MALFORMED,
                device_id: f.device_id.clone(),
                closed: None,
            },
            other => other,
        };
        let hash = object_hash(object);
        let sender = Sender {
            id: &f.device_id,
            object_id: &f.id,
            sealed_hash: &body.sealed_hash,
            expires_at: f.expires_at,
        };
        Ok(Some(match verdict {
            NativeVerdict::Unavailable { .. } | NativeVerdict::Refused { .. } => {
                unreachable!("decided above")
            }
            NativeVerdict::Pending { device_id } => pend(
                tx,
                &book,
                &hash,
                Claimed::Native(&device_id),
                f.expires_at,
                mailbox_id,
                position,
                bytes,
            )?,
            NativeVerdict::Open { plain, .. } => match claimed(tx, &book, &sender, &hash, bytes)? {
                // The first verdict stands; nothing is reported to a native.
                Some(decision) => decision,
                // No room in its sender's share or in all: left on the
                // Station, unclaimed (ruling R31, §3.2).
                None if !inbox_room(tx, &book, sender.id)? => Decision::Skipped,
                None => {
                    claim(tx, &book, &sender)?;
                    let kind = match &plain {
                        NativePlain::Task { .. } => kind::TASK,
                        NativePlain::Cancel { .. } => kind::CANCEL,
                        NativePlain::Interrupt { .. } => kind::INTERRUPT,
                        NativePlain::Complete { .. } => {
                            anyhow::bail!("a complete is refused before any inbox row")
                        }
                    };
                    inbox_row(
                        tx,
                        &book,
                        &sender,
                        kind,
                        plain.to_bytes()?.as_slice(),
                        &hash,
                        f.signed_at_head.seq,
                    )?;
                    Decision::Opened
                }
            },
            NativeVerdict::RefusedAuthenticated { reason, closed, .. } => {
                match claimed(tx, &book, &sender, &hash, bytes)? {
                    Some(decision) => decision,
                    // A refused task a closed record is made of needs its
                    // inbox row: no room, left on the Station, unclaimed.
                    None if closed.is_some() && !inbox_room(tx, &book, sender.id)? => {
                        Decision::Skipped
                    }
                    None => {
                        claim(tx, &book, &sender)?;
                        let decision = refuse(
                            tx,
                            &book,
                            &hash,
                            reason,
                            Some(&sender),
                            false,
                            bytes,
                            Some(f.expires_at),
                        )?;
                        if let Some(closed) = &closed {
                            let row = serde_json::to_vec(&ClosedRow::of(closed, reason))?;
                            inbox_row(
                                tx,
                                &book,
                                &sender,
                                kind::CLOSED,
                                &row,
                                &hash,
                                f.signed_at_head.seq,
                            )?;
                        }
                        decision
                    }
                }
            }
        }))
    }
}

// ── Admission's side (designs/offline-tasks.md §3.3 to §3.5): what the
// bridge's admission (`admit_native.rs`) reads and writes, each in the
// row's own transaction. ──

/// Early stops kept per native, at most (designs/offline-tasks.md §3.5;
/// host senders' figure, `admit::MAX_EARLY_STOPS`): one more stays in the
/// inbox, held, holding its sender's starts as every inbox row does.
pub const MAX_EARLY_STOPS: u64 = super::admit::MAX_EARLY_STOPS;

/// What an inbox row holds, read again from its bytes.
// A task carries a whole `WorkTask`: a row lives only while it is decided.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone)]
pub enum RowObject {
    /// An opened object (`task`, `cancel`, `interrupt`).
    Plain(NativePlain),
    /// A refused task a closed record is made of ([`kind::CLOSED`]).
    Closed(ClosedRow),
}

/// One inbox row of the native mailbox as admission reads it.
#[derive(Debug, Clone)]
pub struct NativeRow {
    pub n: i64,
    pub device_id: String,
    pub object_id: String,
    /// The object's `object_hash` (hex): its evidence.
    pub object_hash: String,
    /// None when its bytes no longer read as its kind (a stricter reader
    /// than the one that wrote it).
    pub object: Option<RowObject>,
    /// Its object's `expires_at` (the body's) and `signed_at_head.seq`.
    pub expires_at: u64,
    pub signed_seq: u64,
    /// Held: a stop waiting for room among its sender's early stops.
    pub held: bool,
}

/// The inbox's first `limit` rows, in mailbox order (the Station's
/// positions: the order the phone's puts were stored, §3.8).
pub fn inbox(db: &Connection, limit: usize) -> Result<Vec<NativeRow>> {
    let mut q = db.prepare(
        "SELECT n, device_id, object_id, kind, plain, coalesce(expires_at, 0),
            coalesce(signed_seq, 0), held, object_hash
        FROM native_mailbox_inbox ORDER BY n LIMIT ?1",
    )?;
    let rows = q.query_map([limit as i64], |r| {
        let kind: String = r.get(3)?;
        let plain: Vec<u8> = r.get(4)?;
        Ok(NativeRow {
            n: r.get(0)?,
            device_id: r.get(1)?,
            object_id: r.get(2)?,
            object: read_object(&kind, &plain),
            expires_at: r.get(5)?,
            signed_seq: r.get(6)?,
            held: r.get(7)?,
            object_hash: r.get(8)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// A row's object, its kind and its plaintext agreeing; else none.
fn read_object(kind: &str, plain: &[u8]) -> Option<RowObject> {
    if kind == kind::CLOSED {
        return ClosedRow::read(plain).ok().map(RowObject::Closed);
    }
    let plain = NativePlain::parse(plain).ok()?;
    let agrees = match &plain {
        NativePlain::Task { .. } => kind == kind::TASK,
        NativePlain::Cancel { .. } => kind == kind::CANCEL,
        NativePlain::Interrupt { .. } => kind == kind::INTERRUPT,
        // No row holds one: a `complete` is refused before any inbox row.
        NativePlain::Complete { .. } => false,
    };
    agrees.then_some(RowObject::Plain(plain))
}

/// Inbox row `n` taken: decided. Whether it was still there.
pub fn take_row(tx: &Transaction, n: i64) -> Result<bool> {
    Ok(tx.execute("DELETE FROM native_mailbox_inbox WHERE n=?1", [n])? == 1)
}

/// Inbox row `n` held: a stop waiting for room among its sender's early
/// stops, holding that sender's starts as every row does.
pub fn hold_row(tx: &Transaction, n: i64) -> Result<()> {
    tx.execute("UPDATE native_mailbox_inbox SET held=1 WHERE n=?1", [n])?;
    Ok(())
}

/// Inbox row `row` refused at admission for `reason` (a reused task id, the
/// sender's standing, a stop refused whole, a row whose bytes no longer
/// read): a refusal row of the native mailbox under the object's
/// `object_hash`, with its sender and id, reported to no one (§1.9), kept a
/// margin past its object's expiry (`now_ms` at least), as the mailbox
/// keeps one. A refused task's `closed` row has its refusal row already
/// (the mailbox's, its first reason): kept as it is.
pub fn refuse_row(tx: &Transaction, row: &NativeRow, reason: &str, now_ms: u64) -> Result<()> {
    tx.execute(
        "INSERT OR IGNORE INTO native_mailbox_refused(evidence, reason, device_id, object_id,
            report, bytes, keep_until, at_ms) VALUES(?1, ?2, ?3, ?4, 0, NULL, ?5, ?6)",
        params![
            row.object_hash,
            reason,
            row.device_id,
            row.object_id,
            row.expires_at.max(now_ms).saturating_add(KEEP_MARGIN_MS),
            now_ms
        ],
    )?;
    Ok(())
}

/// The refusal reason the native mailbox recorded for `evidence` (tests).
#[cfg(test)]
pub fn refusal_of(db: &Connection, evidence: &str) -> Result<Option<String>> {
    use rusqlite::OptionalExtension;
    Ok(db
        .query_row(
            "SELECT reason FROM native_mailbox_refused WHERE evidence=?1",
            [evidence],
            |r| r.get(0),
        )
        .optional()?)
}

/// `row`, a stop of kind `kind` of `task_id` opened before its task, kept
/// as an early stop until its object's expiry, bound to its sender (no
/// plaintext: nothing applying it reads one); false when its sender has
/// [`MAX_EARLY_STOPS`] already (it stays in the inbox).
pub fn keep_stop(tx: &Transaction, row: &NativeRow, task_id: &str, kind: &str) -> Result<bool> {
    let kept: u64 = tx.query_row(
        "SELECT count(*) FROM native_stops WHERE device_id=?1",
        [&row.device_id],
        |r| r.get(0),
    )?;
    if kept >= MAX_EARLY_STOPS {
        return Ok(false);
    }
    tx.execute(
        "INSERT OR IGNORE INTO native_stops(device_id, object_id, task_id, kind,
            expires_at, signed_seq) VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            row.device_id,
            row.object_id,
            task_id,
            kind,
            row.expires_at,
            row.signed_seq
        ],
    )?;
    Ok(true)
}

/// Whether native `device_id` has [`MAX_EARLY_STOPS`] kept: a held stop of
/// its still finds no room (read only, no transaction).
pub fn stops_full(db: &Connection, device_id: &str) -> Result<bool> {
    let kept: u64 = db.query_row(
        "SELECT count(*) FROM native_stops WHERE device_id=?1",
        [device_id],
        |r| r.get(0),
    )?;
    Ok(kept >= MAX_EARLY_STOPS)
}

/// An early stop taken by its task's admission ([`take_stops`]).
#[derive(Debug, Clone)]
pub struct NativeStop {
    /// `cancel` or `interrupt`.
    pub kind: String,
    /// Its object's expiry and the head it was signed at: whether it still
    /// applies is the taker's (`native_standing` at that head, `D`).
    pub expires_at: u64,
    pub signed_seq: u64,
}

/// Whether `db` has the native early stops' table (only a host that ran
/// `host.native_mail` made it).
pub fn stops_made(db: &Connection) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='native_stops')",
        [],
        |r| r.get(0),
    )?)
}

/// The early stops native `device_id` kept for `task_id`, taken (all of
/// them, in object id order), in `tx`.
pub fn take_stops(tx: &Transaction, device_id: &str, task_id: &str) -> Result<Vec<NativeStop>> {
    let stops: Vec<NativeStop> = {
        let mut q = tx.prepare(
            "SELECT kind, expires_at, signed_seq FROM native_stops
            WHERE device_id=?1 AND task_id=?2 ORDER BY object_id",
        )?;
        q.query_map([device_id, task_id], |r| {
            Ok(NativeStop {
                kind: r.get(0)?,
                expires_at: r.get(1)?,
                signed_seq: r.get(2)?,
            })
        })?
        .collect::<rusqlite::Result<_>>()?
    };
    tx.execute(
        "DELETE FROM native_stops WHERE device_id=?1 AND task_id=?2",
        [device_id, task_id],
    )?;
    Ok(stops)
}

/// Early stops whose object expired by `now_ms` (the delegated clock's
/// `D`) dropped: their task can no longer come by mail, and a channel
/// `work_enqueue` after them is a new request of the phone's. The mailbox's
/// minute prune, never under a clock anchor.
pub fn prune_stops(db: &Connection, now_ms: u64) -> Result<usize> {
    Ok(db.execute("DELETE FROM native_stops WHERE expires_at <= ?1", [now_ms])?)
}

/// The early stops kept now: `(device id, task id, kind)` (tests).
#[cfg(test)]
pub fn stops(db: &Connection) -> Result<Vec<(String, String, String)>> {
    let mut q = db
        .prepare("SELECT device_id, task_id, kind FROM native_stops ORDER BY device_id, task_id")?;
    let rows = q.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

#[cfg(test)]
#[path = "native_mail_store_tests.rs"]
mod tests;
