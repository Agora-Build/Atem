//! A retired store's owed mailbox dones (Astation's answer (b) to the owed
//! dones at a re-verify, #120 7808168877; designs/offline-tasks.md §5;
//! host-work-v1 §11.5). A new host identity (a re-verify, a re-pair) moves
//! `runtime/host-work.sqlite` aside as `host-work.sqlite.retired-<ms>`
//! (`Store::retire`, `Store::replace`), and with it the dones its mailboxes
//! still owed (host senders' `mailbox_dones`, the native mailbox's
//! `native_mailbox_dones`): the Station would keep those objects until
//! their expiry, and a phone would get no picked-up notice. Astation's
//! Station accepts a `mailbox_done` (never a `mailbox_sync`) for the same
//! host's mailbox at an earlier generation, in the same account and
//! recovery generation, so the host sends a retired store's owed dones on
//! its new link, as the mailbox client sends its own (the same limits,
//! within rule 8's link budget: `MailboxClient::set_retired_owed`).
//!
//! - **Where** (review I2): only a host running the native mailbox sends
//!   them, and only on a link that announced `host.native_mail` and whose
//!   `heads` carry the native mailbox, the one kind of link where
//!   Astation's Station echoes a refusal's `mailbox_id`. There a refusal
//!   of them (echoed, or with no echo while one is live) holds only them,
//!   never the current mailbox's dones. A host without the native mailbox
//!   (host senders' alone) sends none: those objects expire on the
//!   Station.
//!
//! - **What is read** ([`scan`]), each retired file read-only, and of it
//!   only each mailbox's cursor row (the identity it was bound to and its
//!   `mailbox_id`) and the dones it owed in that mailbox: never its
//!   objects, inbox, claims or anything else.
//! - **Whose** ([`eligible`]): a retired mailbox's dones go only when it
//!   was bound to this host (`atem_device_id`) at an earlier trust
//!   generation, in the same account and under the same device-list
//!   genesis (the recovery generation, as Atem knows it: a lost-everything
//!   account re-pairs onto a new genesis). Never across an account change.
//! - **Bounded**: every object a retired store owes a done for was put
//!   before the store was retired, and a mailbox object lives at most
//!   `MAX_LIFETIME_MS` past its `created_at`, which is at most
//!   `MAX_CREATED_AHEAD_MS` past its put. [`RETIRED_DONES_FOR_MS`] after
//!   the retirement (the file's `<ms>`, on the host's wall clock, with an
//!   hour's margin for the Station's clock) every one has expired: its
//!   dones are dropped and the store is done with. The same bound runs on
//!   the delegated clock's `D` from the store's first read, recorded
//!   (`retired_stores_seen`; review M3), so a wall clock set back can't
//!   stretch it. So is a store whose owed dones are all answered. Each
//!   done is sent freely a few times, then at most every 10 minutes (the
//!   client's backoff).
//! - **Recorded** in the current store, never the retired file (which stays
//!   as it was moved aside): each answered done (`retired_dones_answered`)
//!   and each store done with (`retired_stores_done`: answered, expired,
//!   none owed, not this host's), so a restart sends only what is still
//!   owed and never reads a finished store again. A new identity's store
//!   starts these records afresh: a store retired before it is read again
//!   and what it still owes sent again, within the same bound (the
//!   Station answers a done the same when nothing is there).
//! - **A file that can't be read** is skipped, with one runtime.log line
//!   (per file and run); a file retired with a hot journal is one
//!   ([`read_owed`]: read-only can't roll it back, and `immutable=1` would
//!   read the uncommitted pages). Each mailbox's tables are read on their
//!   own: one that can't be read skips only its own dones, with a line of
//!   its own (review M5).
use crate::runtime::delegated::mailbox::MailboxKind;
use crate::runtime::delegated::mailbox_store::Tables;
use crate::runtime::delegated::sync::HostIdentity;
use crate::runtime::host_work::Store;
use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::Path;

/// The retired files' prefix (`Store::retire`, `Store::replace`): the
/// file is `<prefix><ms>`, its hot journal, if any, `<prefix><ms>-journal`.
const RETIRED_PREFIX: &str = "host-work.sqlite.retired-";

/// How long after a store's retirement its owed dones can still name an
/// object the Station holds: a mailbox object lives at most 24 hours past
/// its `created_at` (`MAX_LIFETIME_MS`), its `created_at` at most 60
/// seconds past its put (`MAX_CREATED_AHEAD_MS`), its put before the
/// retirement; and an hour's margin for the Station's clock against the
/// host's.
pub const RETIRED_DONES_FOR_MS: u64 = atem_client::host_mail::reference::MAX_LIFETIME_MS
    + atem_client::host_mail::receive::MAX_CREATED_AHEAD_MS
    + 60 * 60 * 1000;

/// Both mailboxes' tables a retired store may hold.
const KINDS: [MailboxKind; 2] = [MailboxKind::Host, MailboxKind::Native];

/// The record's tables, in the current store. Additive, as every
/// host-work table.
const TABLES: &str = "
    CREATE TABLE IF NOT EXISTS retired_dones_answered (
        file TEXT NOT NULL, mailbox_id TEXT NOT NULL, position INTEGER NOT NULL,
        PRIMARY KEY(file, mailbox_id, position)) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS retired_stores_done (
        file TEXT PRIMARY KEY, why TEXT NOT NULL) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS retired_stores_seen (
        file TEXT PRIMARY KEY, first_d INTEGER NOT NULL) WITHOUT ROWID;
";

/// One owed done of a retired store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetiredDone {
    pub kind: MailboxKind,
    pub mailbox_id: String,
    pub position: u64,
}

/// A retired store with dones still owed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetiredStore {
    /// Its file's name (`host-work.sqlite.retired-<ms>`).
    pub file: String,
    /// When its dones are dropped, on the host's wall clock (ms): its
    /// retirement plus [`RETIRED_DONES_FOR_MS`].
    pub until_ms: u64,
    /// And on the delegated clock's `D` (review M3): when it was first
    /// read, plus [`RETIRED_DONES_FOR_MS`] (none: `D` couldn't be read
    /// then); a wall clock set back can't stretch the bound past it.
    pub until_d: Option<u64>,
    pub owed: Vec<RetiredDone>,
}

impl RetiredStore {
    /// Whether its bound passed: on the wall clock (`wall_ms`), or on `D`
    /// (`now_d`), whichever comes first.
    pub fn expired(&self, wall_ms: u64, now_d: Option<u64>) -> bool {
        wall_ms >= self.until_ms || self.until_d.zip(now_d).is_some_and(|(until, d)| d >= until)
    }
}

/// Why a retired store is done with.
pub mod why {
    /// Every owed done answered.
    pub const ANSWERED: &str = "answered";
    /// Past [`super::RETIRED_DONES_FOR_MS`]: every object it owed a done
    /// for has expired.
    pub const EXPIRED: &str = "expired";
    /// It owed no done (or none of this host's mailboxes).
    pub const NONE_OWED: &str = "none owed";
}

/// The record's tables made in `store` (the current identity's).
pub fn prepare(store: &Store) -> Result<()> {
    store.db.execute_batch(TABLES)?;
    Ok(())
}

/// The done `done` of `file` answered: recorded, never sent again.
pub fn answered(store: &Store, file: &str, mailbox_id: &str, position: u64) -> Result<()> {
    store.db.execute(
        "INSERT OR IGNORE INTO retired_dones_answered(file, mailbox_id, position)
        VALUES(?1, ?2, ?3)",
        params![file, mailbox_id, position],
    )?;
    Ok(())
}

/// `file` done with (`why`): never read again by this store's host.
pub fn finish(store: &Store, file: &str, why: &str) -> Result<()> {
    store.db.execute(
        "INSERT OR IGNORE INTO retired_stores_done(file, why) VALUES(?1, ?2)",
        params![file, why],
    )?;
    Ok(())
}

/// When `file` was first read, on `D` (recorded at the first read that
/// had a reading of `D`, `now_d`): none without one.
fn first_seen(store: &Store, file: &str, now_d: Option<u64>) -> Result<Option<u64>> {
    if let Some(d) = now_d {
        store.db.execute(
            "INSERT OR IGNORE INTO retired_stores_seen(file, first_d) VALUES(?1, ?2)",
            params![file, d],
        )?;
    }
    Ok(store
        .db
        .query_row(
            "SELECT first_d FROM retired_stores_seen WHERE file=?1",
            [file],
            |r| r.get(0),
        )
        .optional()?)
}

/// Whether `file` is done with.
fn finished(store: &Store, file: &str) -> Result<bool> {
    Ok(store
        .db
        .query_row(
            "SELECT 1 FROM retired_stores_done WHERE file=?1",
            [file],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

/// The dones of `file` recorded answered, `(mailbox_id, position)`.
fn answered_of(store: &Store, file: &str) -> Result<BTreeSet<(String, u64)>> {
    let mut q = store
        .db
        .prepare("SELECT mailbox_id, position FROM retired_dones_answered WHERE file=?1")?;
    let rows = q
        .query_map([file], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<BTreeSet<(String, u64)>>>()?;
    Ok(rows)
}

/// The retired files in `state`, oldest first: `(file name, retired at
/// ms)`.
fn retired_files(state: &Path) -> Result<Vec<(String, u64)>> {
    let mut found: Vec<(String, u64)> = std::fs::read_dir(state)?
        .filter_map(|entry| {
            let name = entry.ok()?.file_name().into_string().ok()?;
            let ms = name.strip_prefix(RETIRED_PREFIX)?;
            if ms.is_empty() || !ms.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let at_ms = ms.parse().ok()?;
            Some((name, at_ms))
        })
        .collect();
    found.sort_by(|a, b| (a.1, &a.0).cmp(&(b.1, &b.0)));
    Ok(found)
}

/// Whether a retired mailbox bound to `stored` (its cursor row's identity,
/// as `mailbox_store` writes it) is this host's at an earlier trust
/// generation, in the same account and under the same device-list genesis
/// as `now` (the module docs).
pub fn eligible(stored: &Value, now: &HostIdentity) -> bool {
    let genesis = now.genesis.map(|g| g.to_hex());
    genesis.is_some()
        && stored["account_id"].as_str() == Some(now.host.account_id.as_str())
        && stored["atem_device_id"].as_str() == Some(now.host.atem_device_id.as_str())
        && stored["genesis"].as_str() == genesis.as_deref()
        && stored["host_trust_gen"]
            .as_u64()
            .is_some_and(|generation| generation < now.host.host_trust_gen)
}

/// The owed dones of the retired store at `path`, read-only: of each
/// mailbox whose cursor row is [`eligible`] for `now`, the dones owed in
/// that cursor's mailbox. Nothing else of the file is read. Each mailbox's
/// tables are read on their own (review M5): one that can't be read is
/// among the failures, the other's dones read all the same. An error: the
/// file itself can't be read.
///
/// Opened read-only (`SQLITE_OPEN_READ_ONLY`), which can't roll back a hot
/// journal: a file retired with one is refused whole ("attempt to write a
/// readonly database") and skipped. `immutable=1` would open it, but it
/// skips the journal and reads the pages of the transaction the journal
/// would roll back (review M5, tried: the uncommitted rows read back), so
/// it could owe dones the store never committed; it isn't used. A store is
/// retired closed, its earlier hot journals rolled back when it was
/// opened, so this is a crash's rare residual.
fn read_owed(path: &Path, now: &HostIdentity) -> Result<(Vec<RetiredDone>, Vec<KindFailed>)> {
    let db = Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    // The file read at all (a hot journal, or bytes that aren't a
    // database, fail here).
    db.query_row("SELECT count(*) FROM sqlite_master", [], |r| {
        r.get::<_, i64>(0)
    })?;
    let mut owed = Vec::new();
    let mut failed = Vec::new();
    for kind in KINDS {
        match read_kind(&db, kind, now) {
            Ok(dones) => owed.extend(dones),
            Err(error) => failed.push((kind, error)),
        }
    }
    Ok((owed, failed))
}

/// A mailbox's tables that couldn't be read, and why.
type KindFailed = (MailboxKind, anyhow::Error);

/// [`read_owed`] of the mailbox `kind`'s tables.
fn read_kind(db: &Connection, kind: MailboxKind, now: &HostIdentity) -> Result<Vec<RetiredDone>> {
    let t = Tables::of(kind);
    let made: bool = db.query_row(
        &t.sql(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table'
            AND name='{p}cursor')",
        ),
        [],
        |r| r.get(0),
    )?;
    if !made {
        return Ok(Vec::new());
    }
    let cursor: Option<(String, String)> = db
        .query_row(
            &t.sql("SELECT identity, mailbox_id FROM {p}cursor WHERE one=1"),
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((identity, mailbox_id)) = cursor else {
        return Ok(Vec::new());
    };
    let identity: Value = serde_json::from_str(&identity).context("its mailbox identity")?;
    if !eligible(&identity, now) {
        return Ok(Vec::new());
    }
    let mut q =
        db.prepare(&t.sql("SELECT position FROM {p}dones WHERE mailbox_id=?1 ORDER BY position"))?;
    let positions = q
        .query_map([&mailbox_id], |r| r.get(0))?
        .collect::<rusqlite::Result<Vec<u64>>>()?;
    Ok(positions
        .into_iter()
        .map(|position| RetiredDone {
            kind,
            mailbox_id: mailbox_id.clone(),
            position,
        })
        .collect())
}

/// The name a mailbox's tables go by in a line.
fn noun(kind: MailboxKind) -> &'static str {
    match kind {
        MailboxKind::Host => "host senders' mailbox",
        MailboxKind::Native => "the native mailbox",
    }
}

/// The retired stores beside `store` with dones still owed to this host's
/// mailboxes (`now`, its identity), at `wall_ms` on the host's wall clock
/// and `now_d` on the delegated clock (the module docs): a store past its
/// bound, or owing none, is recorded done with; one that can't be read is
/// skipped, and one mailbox's tables that can't be read are, with one
/// runtime.log line each the first time in this run (`logged`); a store
/// with such a mailbox is never done with for owing none. An error: the
/// record can't be read or written, or the directory listed (nothing
/// returned).
pub fn scan(
    store: &Store,
    now: &HostIdentity,
    wall_ms: u64,
    now_d: Option<u64>,
    logged: &mut BTreeSet<String>,
) -> Result<Vec<RetiredStore>> {
    prepare(store)?;
    let mut stores = Vec::new();
    for (file, at_ms) in retired_files(&store.state)? {
        if finished(store, &file)? {
            continue;
        }
        let until_ms = at_ms.saturating_add(RETIRED_DONES_FOR_MS);
        let until_d =
            first_seen(store, &file, now_d)?.map(|d| d.saturating_add(RETIRED_DONES_FOR_MS));
        let bound = RetiredStore {
            file: file.clone(),
            until_ms,
            until_d,
            owed: Vec::new(),
        };
        if bound.expired(wall_ms, now_d) {
            finish(store, &file, why::EXPIRED)?;
            continue;
        }
        let (owed, failed) = match read_owed(&store.state.join(&file), now) {
            Ok(read) => read,
            Err(error) => {
                if logged.insert(file.clone()) {
                    eprintln!(
                        "atem runtime: the retired store {file} can't be read ({error:#}); its owed mailbox dones are skipped"
                    );
                }
                continue;
            }
        };
        for (kind, error) in &failed {
            if logged.insert(format!("{file} {kind:?}")) {
                eprintln!(
                    "atem runtime: {} of the retired store {file} can't be read ({error:#}); its owed dones are skipped",
                    noun(*kind)
                );
            }
        }
        let answered = answered_of(store, &file)?;
        let owed: Vec<RetiredDone> = owed
            .into_iter()
            .filter(|d| !answered.contains(&(d.mailbox_id.clone(), d.position)))
            .collect();
        if owed.is_empty() {
            if failed.is_empty() {
                let why = if answered.is_empty() {
                    why::NONE_OWED
                } else {
                    why::ANSWERED
                };
                finish(store, &file, why)?;
            }
            continue;
        }
        stores.push(RetiredStore { owed, ..bound });
    }
    Ok(stores)
}

#[cfg(test)]
#[path = "retired_dones_tests.rs"]
mod tests;
