//! The activity list in the store (designs/messages-and-tasks.md §12): every
//! item this host sent and received, with its status.
//!
//! - **An entry is its item's own row:** of `work` for an item this host has,
//!   of `outbox_hosts` for one it sent, one for each host it went to. The
//!   row's `seq` places it in the list, `project_id` is what a read is limited
//!   by, and `changed_ms` says when the entry last changed here. A row
//!   without a `seq` is in no list: a message's agent, which is part of the
//!   message's `to`; what only hands a session something to read
//!   ([`Store::delivers`]); an item finished 30 days ago ([`Store::unlist`]).
//! - **The number** is the host's own, 1, 2, …: each change of an entry takes
//!   the next. Triggers take it, in the statement that makes the change,
//!   whatever that is: one for each row that changed, and none for a
//!   statement that changed nothing or was rolled back.
//!   `activity_seq` holds the last one: no entry may, once it is unlisted.
use super::wire_sender;
use crate::runtime::collab;
use crate::runtime::host_work::{PAYLOAD_RETENTION_MS, Store};
use anyhow::Result;
use atem_client::host_principal::host_principal;
use atem_client::session::items::{Activity, Entry, EntryFrom, EntryTo, MAX_ACTIVITY_ENTRIES};
use rusqlite::{Connection, params};

/// How long a finished item stays listed after its last change (§12).
const LISTED_MS: u64 = 30 * PAYLOAD_RETENTION_MS;

/// The tables whose rows are entries.
const LISTED: [&str; 2] = ["work", "outbox_hosts"];

/// Whether an entry's item is finished (`Status::finished`).
const FINISHED: &str = "(status IN ('completed','cancelled')
    OR (kind='message' AND status='consumed'))";

/// One page: the entries after `?1`, of the project `?2`, one more than a
/// page holds; the row of `work` or, with a host, of `outbox_hosts`.
const PAGE_OF: &str = "SELECT seq,id,NULL,changed_ms FROM work
        WHERE seq>?1 AND project_id=?2
    UNION ALL SELECT seq,id,host,changed_ms FROM outbox_hosts
        WHERE seq>?1 AND project_id=?2
    ORDER BY 1 LIMIT ?3";

/// The same, of every project and none.
const PAGE: &str = "SELECT seq,id,NULL,changed_ms FROM work WHERE seq>?1
    UNION ALL SELECT seq,id,host,changed_ms FROM outbox_hosts WHERE seq>?1
    ORDER BY 1 LIMIT ?2";

const LAST: &str = "SELECT seq FROM activity_seq";

/// The sessions the item `?1` of this host reached: a task's own, a
/// message's agents', in the order they were found.
const REACHED: &str = "SELECT session FROM work WHERE (message=?1 OR (id=?1 AND kind='task'))
    AND session IS NOT NULL ORDER BY rowid";

/// The items finished in `table` before `?1` leave the list.
fn unlist(table: &str) -> String {
    format!(
        "UPDATE {table} INDEXED BY {table}_unlisted SET seq=NULL
        WHERE seq IS NOT NULL AND {FINISHED} AND changed_ms<=?1"
    )
}

/// The last number, the indexes a page and [`Store::unlist`] read by, and the
/// triggers that number a change.
pub(crate) fn make_tables(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS activity_seq (
            id INTEGER PRIMARY KEY CHECK (id = 1), seq INTEGER NOT NULL);
        INSERT OR IGNORE INTO activity_seq(id,seq) VALUES(1,0);",
    )?;
    for table in LISTED {
        db.execute_batch(&format!(
            "CREATE INDEX IF NOT EXISTS {table}_seq ON {table}(seq) WHERE seq IS NOT NULL;
            CREATE INDEX IF NOT EXISTS {table}_project ON {table}(project_id,seq)
                WHERE seq IS NOT NULL;
            CREATE INDEX IF NOT EXISTS {table}_unlisted ON {table}(changed_ms)
                WHERE seq IS NOT NULL AND {FINISHED};"
        ))?;
    }
    // The change of the entry `key` names, numbered.
    let number = |table: &str, key: &str| {
        format!(
            "BEGIN
                UPDATE activity_seq SET seq=seq+1;
                UPDATE {table} SET seq=(SELECT seq FROM activity_seq),
                    changed_ms=CAST(round(unixepoch('subsec')*1000) AS INTEGER) WHERE {key};
            END;"
        )
    };
    let changed = "NEW.status IS NOT OLD.status OR NEW.reason IS NOT OLD.reason
        OR NEW.n IS NOT OLD.n";
    let own = number("work", "id=NEW.id");
    let sent = number("outbox_hosts", "id=NEW.id AND host=NEW.host");
    let message = |row: &str| number("work", &format!("id={row}.message AND seq IS NOT NULL"));
    let (found, gone) = (message("NEW"), message("OLD"));
    // An item of `work` is listed as it is inserted (`Store::insert`), each
    // agent a message gets or loses changes the message's entry, and every
    // row of `outbox_hosts` is one.
    db.execute_batch(&format!(
        "CREATE TRIGGER IF NOT EXISTS work_listed AFTER INSERT ON work
            WHEN NEW.seq IS NOT NULL {own}
        CREATE TRIGGER IF NOT EXISTS work_changed AFTER UPDATE OF status,reason,n,session ON work
            WHEN NEW.seq IS NOT NULL AND ({changed} OR NEW.session IS NOT OLD.session) {own}
        CREATE TRIGGER IF NOT EXISTS work_agent_found AFTER INSERT ON work
            WHEN NEW.message IS NOT NULL {found}
        CREATE TRIGGER IF NOT EXISTS work_agent_gone AFTER DELETE ON work
            WHEN OLD.message IS NOT NULL {gone}
        CREATE TRIGGER IF NOT EXISTS outbox_hosts_listed AFTER INSERT ON outbox_hosts {sent}
        CREATE TRIGGER IF NOT EXISTS outbox_hosts_changed
            AFTER UPDATE OF status,reason,n ON outbox_hosts WHEN {changed} {sent}"
    ))?;
    Ok(())
}

impl Store {
    /// The number of the latest change of an entry; 0 before the first.
    pub fn activity_seq(&self) -> Result<u64> {
        Ok(self.db.prepare_cached(LAST)?.query_row([], |r| r.get(0))?)
    }

    /// The page of the list after `after` ([`Activity`]), of the project
    /// `project_id` when one is named; `me` is this host's id. An entry that
    /// can't be made (its record doesn't read: damage) is left out, and
    /// `next` is past it.
    pub fn activity(&self, me: &str, project_id: Option<&str>, after: u64) -> Result<Activity> {
        type Row = (u64, String, Option<String>, u64);
        let limit = MAX_ACTIVITY_ENTRIES + 1;
        let read = |r: &rusqlite::Row| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?));
        let mut rows: Vec<Row> = match project_id {
            Some(project) => self
                .db
                .prepare_cached(PAGE_OF)?
                .query_map(params![after, project, limit], read)?
                .collect::<rusqlite::Result<_>>()?,
            None => self
                .db
                .prepare_cached(PAGE)?
                .query_map(params![after, limit], read)?
                .collect::<rusqlite::Result<_>>()?,
        };
        let more = rows.len() == limit;
        rows.truncate(MAX_ACTIVITY_ENTRIES);
        let next = rows.last().map_or(after, |row| row.0);
        let mut entries = Vec::with_capacity(rows.len());
        for (seq, id, host, changed_ms) in rows {
            entries.extend(match host {
                Some(host) => self.sent_entry(me, seq, &id, &host, changed_ms)?,
                None => self.own_entry(me, seq, &id, changed_ms)?,
            });
        }
        Activity::new(entries, next, more).map_err(|part| anyhow::anyhow!("activity page: {part}"))
    }

    /// The entry of the item `id` this host has.
    fn own_entry(&self, me: &str, seq: u64, id: &str, changed_ms: u64) -> Result<Option<Entry>> {
        let Some(r) = self.work(id)? else {
            return Ok(None);
        };
        let sessions = self
            .db
            .prepare_cached(REACHED)?
            .query_map([id], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(built(
            id,
            Entry::new(
                seq,
                id,
                r.state.kind,
                r.project_id.as_deref(),
                EntryFrom {
                    sender: wire_sender(&r.principal, me),
                    session: r.from_session.clone(),
                },
                EntryTo::Host {
                    host_id: me.to_owned(),
                    sessions,
                },
                r.state.status,
                r.state.reason.clone(),
                r.state.n,
                r.created_at,
                changed_ms,
            ),
        ))
    }

    /// The entry of the item `id` this host sent, on `host` (`""`: the people
    /// in Astation).
    fn sent_entry(
        &self,
        me: &str,
        seq: u64,
        id: &str,
        host: &str,
        changed_ms: u64,
    ) -> Result<Option<Entry>> {
        let row = match collab::sent(&self.db, id) {
            Err(e) if e.is::<serde_json::Error>() => None,
            row => row?,
        };
        let Some(row) = row else {
            return Ok(None);
        };
        let Some((_, state)) = row.hosts.iter().find(|(there, _)| there.host_id == host) else {
            return Ok(None);
        };
        let to = match host {
            "" => EntryTo::Astation,
            _ => EntryTo::Host {
                host_id: host.to_owned(),
                sessions: vec![],
            },
        };
        Ok(built(
            id,
            Entry::new(
                seq,
                id,
                state.kind,
                row.sent.entry_project(),
                EntryFrom {
                    sender: host_principal(me),
                    session: row.sent.sender_session().map(str::to_owned),
                },
                to,
                state.status,
                state.reason.clone(),
                state.n,
                row.sent.created_at,
                changed_ms,
            ),
        ))
    }

    /// The items finished 30 days before `now` leave the list. Their rows
    /// stay, as a repeated request and an ID need them.
    pub fn unlist(&self, now: u64) -> Result<()> {
        for table in LISTED {
            self.db
                .execute(&unlist(table), [now.saturating_sub(LISTED_MS)])?;
        }
        Ok(())
    }
}

/// `entry`, or none with a runtime.log line saying what of the item `id` no
/// entry can carry.
fn built(id: &str, entry: Result<Entry, &'static str>) -> Option<Entry> {
    entry
        .inspect_err(|part| {
            eprintln!(
                "atem runtime: host work: item {id}: no activity entry can be made of it ({part})"
            );
        })
        .ok()
}

#[cfg(test)]
#[path = "activity_tests.rs"]
mod tests;
