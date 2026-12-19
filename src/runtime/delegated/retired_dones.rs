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
//!   dones are dropped and the store is done with. So is a store whose
//!   owed dones are all answered.
//! - **Recorded** in the current store, never the retired file (which stays
//!   as it was moved aside): each answered done (`retired_dones_answered`)
//!   and each store done with (`retired_stores_done`: answered, expired,
//!   none owed, not this host's), so a restart sends only what is still
//!   owed and never reads a finished store again. A new identity's store
//!   starts these records afresh: a store retired before it is read again
//!   and what it still owes sent again, within the same bound (the
//!   Station answers a done the same when nothing is there).
//! - **A file that can't be read** is skipped, with one runtime.log line
//!   (per file and run).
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
    pub owed: Vec<RetiredDone>,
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
/// that cursor's mailbox. Nothing else of the file is read.
fn read_owed(path: &Path, now: &HostIdentity) -> Result<Vec<RetiredDone>> {
    let db = Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let mut owed = Vec::new();
    for kind in KINDS {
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
            continue;
        }
        let cursor: Option<(String, String)> = db
            .query_row(
                &t.sql("SELECT identity, mailbox_id FROM {p}cursor WHERE one=1"),
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((identity, mailbox_id)) = cursor else {
            continue;
        };
        let identity: Value = serde_json::from_str(&identity).context("its mailbox identity")?;
        if !eligible(&identity, now) {
            continue;
        }
        let mut q = db.prepare(
            &t.sql("SELECT position FROM {p}dones WHERE mailbox_id=?1 ORDER BY position"),
        )?;
        let positions = q
            .query_map([&mailbox_id], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<u64>>>()?;
        owed.extend(positions.into_iter().map(|position| RetiredDone {
            kind,
            mailbox_id: mailbox_id.clone(),
            position,
        }));
    }
    Ok(owed)
}

/// The retired stores beside `store` with dones still owed to this host's
/// mailboxes (`now`, its identity), at `wall_ms` on the host's wall clock
/// (the module docs): a store past its bound, or owing none, is recorded
/// done with; one that can't be read is skipped, with one runtime.log line
/// the first time in this run (`logged`, by file). An error: the record
/// can't be read or written, or the directory listed (nothing returned).
pub fn scan(
    store: &Store,
    now: &HostIdentity,
    wall_ms: u64,
    logged: &mut BTreeSet<String>,
) -> Result<Vec<RetiredStore>> {
    prepare(store)?;
    let mut stores = Vec::new();
    for (file, at_ms) in retired_files(&store.state)? {
        if finished(store, &file)? {
            continue;
        }
        let until_ms = at_ms.saturating_add(RETIRED_DONES_FOR_MS);
        if wall_ms >= until_ms {
            finish(store, &file, why::EXPIRED)?;
            continue;
        }
        let owed = match read_owed(&store.state.join(&file), now) {
            Ok(owed) => owed,
            Err(error) => {
                if logged.insert(file.clone()) {
                    eprintln!(
                        "atem runtime: the retired store {file} can't be read ({error:#}); its owed mailbox dones are skipped"
                    );
                }
                continue;
            }
        };
        let answered = answered_of(store, &file)?;
        let owed: Vec<RetiredDone> = owed
            .into_iter()
            .filter(|d| !answered.contains(&(d.mailbox_id.clone(), d.position)))
            .collect();
        if owed.is_empty() {
            let why = if answered.is_empty() {
                why::NONE_OWED
            } else {
                why::ANSWERED
            };
            finish(store, &file, why)?;
            continue;
        }
        stores.push(RetiredStore {
            file,
            until_ms,
            owed,
        });
    }
    Ok(stores)
}

#[cfg(test)]
#[path = "retired_dones_tests.rs"]
mod tests;
