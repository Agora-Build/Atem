//! Each machine's local copy (offline-first) plus the outbound queue.
//! `~/.config/atem/knowledge.db`, mode 0600. Holds no secrets by construction.
use anyhow::{bail, Context, Result};
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::path::Path;
use crate::memory::model::{HeldSkill, Memory, Scope, Skill};

/// Legacy, unkeyed cursor names. Only the per-account keys below are read;
/// a cursor stored under these bare names is ignored.
pub const MEMORY_CURSOR: &str = "memory_cursor";
pub const SKILL_CURSOR: &str = "skill_cursor";
pub const LAST_SYNC_AT: &str = "last_sync_at";

/// The memory pull cursor for `account` (the paired Astation id). Cursors are
/// per account: a relay seq means nothing under another account, so switching
/// Astations starts that account's pull from 0.
pub fn memory_cursor_key(account: &str) -> String {
    format!("{}:{}", MEMORY_CURSOR, account)
}

/// Set once `knowledge.db` dropped what earlier builds pulled
/// (`Store::reset_relay_rows`).
pub const RELAY_ROWS_RESET: &str = "relay_rows_reset_v2";

/// The `sync_state` key recording that the committed list named `kid` at a
/// pull for `account` (`Store::cursors_for_kids`).
fn listed_kid_key(account: &str, kid: &str) -> String {
    format!("listed_kid:{account}:{kid}")
}

/// The skill pull cursor for `account`; see `memory_cursor_key`.
pub fn skill_cursor_key(account: &str) -> String {
    format!("{}:{}", SKILL_CURSOR, account)
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum PendingOp {
    AddMemory { memory: Memory },
    DeleteMemory { id: String },
    InvalidateMemory { id: String, invalid_at: i64, superseded_by: Option<String> },
    PushSkill { skill: Skill, base_version: i64 },
    DeleteSkill { scope: Scope, project: String, name: String },
    PurgeSkill { scope: Scope, project: String, name: String, versions: Option<Vec<i64>> },
}

impl PendingOp {
    pub fn is_memory(&self) -> bool {
        matches!(self, PendingOp::AddMemory { .. } | PendingOp::DeleteMemory { .. } | PendingOp::InvalidateMemory { .. })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HarvestStatus {
    Synced,
    HeldBack,
    Excluded,
}

impl HarvestStatus {
    fn as_str(&self) -> &'static str {
        match self {
            HarvestStatus::Synced => "synced",
            HarvestStatus::HeldBack => "held_back",
            HarvestStatus::Excluded => "excluded",
        }
    }
    fn parse(s: &str) -> HarvestStatus {
        match s {
            "held_back" => HarvestStatus::HeldBack,
            "excluded" => HarvestStatus::Excluded,
            _ => HarvestStatus::Synced,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct HarvestEntry {
    pub origin: String,
    pub memory_id: String,
    pub content_hash: String,
    pub status: HarvestStatus,
}

/// `atem memory search`. `scope`/`project` = `None` means any; valid facts
/// only unless `history`.
#[derive(Debug, Clone, Default)]
pub struct SearchQuery {
    pub text: String,
    pub scope: Option<Scope>,
    pub project: Option<String>,
    pub history: bool,
    pub limit: usize,
}

/// The whole query as one FTS5 phrase (internal `"` doubled), so FTS5
/// syntax (`OR`, `NOT`, `*`, `:`…) in user text is matched literally.
pub fn fts_phrase(text: &str) -> String {
    format!("\"{}\"", text.replace('"', "\"\""))
}

/// A LIKE substring pattern with `\` as the escape character.
pub fn like_pattern(text: &str) -> String {
    format!("%{}%", text.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"))
}

fn prefixed_mem_cols(prefix: &str) -> String {
    MEM_COLS.split(", ").map(|c| format!("{}{}", prefix, c)).collect::<Vec<_>>().join(", ")
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS memories (
  id TEXT PRIMARY KEY, scope TEXT NOT NULL, project TEXT NOT NULL, machine TEXT NOT NULL,
  content TEXT NOT NULL, content_hash TEXT NOT NULL, confidence TEXT NOT NULL,
  source_agent TEXT NOT NULL, source_machine TEXT NOT NULL, created_at INTEGER NOT NULL,
  deleted_at INTEGER, valid_at INTEGER, invalid_at INTEGER, superseded_by TEXT,
  seq INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS skills (
  scope TEXT NOT NULL, project TEXT NOT NULL, name TEXT NOT NULL,
  version INTEGER NOT NULL, deleted INTEGER NOT NULL DEFAULT 0, data TEXT NOT NULL,
  PRIMARY KEY (scope, project, name));
CREATE TABLE IF NOT EXISTS pending_ops (n INTEGER PRIMARY KEY AUTOINCREMENT, payload TEXT NOT NULL,
  refused_for_now INTEGER NOT NULL DEFAULT 0, refused_since INTEGER, refused_run INTEGER, refused_state TEXT);
CREATE TABLE IF NOT EXISTS sync_state (key TEXT PRIMARY KEY, value INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS harvest_map (
  origin TEXT PRIMARY KEY, memory_id TEXT NOT NULL, content_hash TEXT NOT NULL, status TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS replacements (new_id TEXT NOT NULL, old_id TEXT NOT NULL, PRIMARY KEY (new_id, old_id));
CREATE TABLE IF NOT EXISTS held_skills (
  scope TEXT NOT NULL, project TEXT NOT NULL, name TEXT NOT NULL, version INTEGER NOT NULL,
  seq INTEGER NOT NULL, reason TEXT NOT NULL, noted INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (scope, project, name, version));
";

/// Full-text index over `memories.content`: external content, and trigram
/// so it matches inside CJK text too. Kept in step by triggers. `memories` is
/// a rowid table (TEXT PRIMARY KEY, not WITHOUT ROWID). Never VACUUM this
/// database without `INSERT INTO memories_fts(memories_fts) VALUES ('rebuild')`
/// afterwards: VACUUM may renumber those rowids.
const FTS_SCHEMA: &str = "
CREATE VIRTUAL TABLE IF NOT EXISTS memories_fts USING fts5(
  content, content='memories', content_rowid='rowid', tokenize='trigram');
CREATE TRIGGER IF NOT EXISTS memories_fts_ai AFTER INSERT ON memories BEGIN
  INSERT INTO memories_fts(rowid, content) VALUES (new.rowid, new.content);
END;
CREATE TRIGGER IF NOT EXISTS memories_fts_ad AFTER DELETE ON memories BEGIN
  INSERT INTO memories_fts(memories_fts, rowid, content) VALUES ('delete', old.rowid, old.content);
END;
CREATE TRIGGER IF NOT EXISTS memories_fts_au AFTER UPDATE OF content ON memories BEGIN
  INSERT INTO memories_fts(memories_fts, rowid, content) VALUES ('delete', old.rowid, old.content);
  INSERT INTO memories_fts(rowid, content) VALUES (new.rowid, new.content);
END;
";

fn memory_columns(conn: &Connection) -> Result<Vec<String>> {
    let mut stmt = conn.prepare("PRAGMA table_info(memories)")?;
    let cols = stmt.query_map([], |r| r.get::<_, String>(1))?;
    Ok(cols.collect::<rusqlite::Result<Vec<_>>>()?)
}

fn memories_current(cols: &[String]) -> bool {
    let has = |c: &str| cols.iter().any(|x| x == c);
    !has("deleted") && ["deleted_at", "valid_at", "invalid_at", "superseded_by"].iter().all(|c| has(c))
}

/// Bring a pre-1.1 `memories` table to the current shape: `deleted` →
/// `deleted_at` (deleted rows get "now"; the real time was never stored),
/// plus the validity columns. Idempotent; one IMMEDIATE transaction that
/// re-reads the columns, so a second atem opening the same legacy DB waits
/// for the first and then finds nothing to do.
fn migrate_memories(conn: &Connection) -> Result<()> {
    if memories_current(&memory_columns(conn)?) {
        return Ok(());
    }
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
    let cols = memory_columns(&tx)?;
    if memories_current(&cols) {
        return Ok(());
    }
    let has = |c: &str| cols.iter().any(|x| x == c);
    if !has("deleted_at") {
        tx.execute_batch("ALTER TABLE memories ADD COLUMN deleted_at INTEGER")?;
        if has("deleted") {
            tx.execute("UPDATE memories SET deleted_at = ?1 WHERE deleted != 0", params![crate::memory::model::now_secs()])?;
        }
    }
    for (c, ty) in [("valid_at", "INTEGER"), ("invalid_at", "INTEGER"), ("superseded_by", "TEXT")] {
        if !has(c) {
            tx.execute_batch(&format!("ALTER TABLE memories ADD COLUMN {} {}", c, ty))?;
        }
    }
    if has("deleted") {
        tx.execute_batch("ALTER TABLE memories DROP COLUMN deleted")?;
    }
    tx.commit()?;
    Ok(())
}

/// The columns of a run of refusals for now (`Store::refused_for_now`).
const REFUSED_COLUMNS: [(&str, &str); 4] = [
    ("refused_for_now", "INTEGER NOT NULL DEFAULT 0"),
    ("refused_since", "INTEGER"),
    ("refused_run", "INTEGER"),
    ("refused_state", "TEXT"),
];

fn pending_ops_columns(conn: &Connection) -> Result<Vec<String>> {
    let mut stmt = conn.prepare("PRAGMA table_info(pending_ops)")?;
    let cols = stmt.query_map([], |r| r.get::<_, String>(1))?.collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(cols)
}

fn pending_ops_current(conn: &Connection) -> Result<bool> {
    let cols = pending_ops_columns(conn)?;
    Ok(REFUSED_COLUMNS.iter().all(|(c, _)| cols.iter().any(|x| x == c)))
}

/// Add the columns of a run of refusals for now (`Store::refused_for_now`)
/// to an older `pending_ops`. Same IMMEDIATE pattern as `migrate_memories`.
/// An older atem still reads and writes the table (it names its columns).
fn migrate_pending_ops(conn: &Connection) -> Result<()> {
    if pending_ops_current(conn)? {
        return Ok(());
    }
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
    let cols = pending_ops_columns(&tx)?;
    for (c, ty) in REFUSED_COLUMNS {
        if !cols.iter().any(|x| x == c) {
            tx.execute_batch(&format!("ALTER TABLE pending_ops ADD COLUMN {c} {ty}"))?;
        }
    }
    tx.commit()?;
    Ok(())
}

/// Whether `replacements` is keyed on (new_id, old_id). The first 1.1 build
/// keyed it on new_id alone, which dropped a link when a successor was reused.
fn replacements_current(conn: &Connection) -> Result<bool> {
    let mut stmt = conn.prepare("PRAGMA table_info(replacements)")?;
    let pk = stmt.query_map([], |r| Ok((r.get::<_, String>(1)?, r.get::<_, i64>(5)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(pk.iter().any(|(c, k)| c == "old_id" && *k > 0))
}

/// Re-key an old `replacements` table on (new_id, old_id). Same IMMEDIATE
/// pattern as `migrate_memories`.
fn migrate_replacements(conn: &Connection) -> Result<()> {
    if replacements_current(conn)? {
        return Ok(());
    }
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
    if replacements_current(&tx)? {
        return Ok(());
    }
    tx.execute_batch(
        "CREATE TABLE replacements_new (new_id TEXT NOT NULL, old_id TEXT NOT NULL, PRIMARY KEY (new_id, old_id));
         INSERT OR IGNORE INTO replacements_new (new_id, old_id) SELECT new_id, old_id FROM replacements;
         DROP TABLE replacements;
         ALTER TABLE replacements_new RENAME TO replacements;",
    )?;
    tx.commit()?;
    Ok(())
}

/// (index exists, update trigger is the current content-only one)
fn fts_state(conn: &Connection) -> Result<(bool, bool)> {
    let had_fts: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name = 'memories_fts')", [], |r| r.get(0))?;
    let au: Option<String> = conn.query_row(
        "SELECT sql FROM sqlite_master WHERE type = 'trigger' AND name = 'memories_fts_au'", [], |r| r.get(0)).optional()?;
    Ok((had_fts, au.is_some_and(|s| s.contains("UPDATE OF content"))))
}

/// Create the FTS index and triggers, indexing existing rows the first
/// time. An update trigger from an earlier build (fired on every update) is
/// replaced by the content-only one. Same IMMEDIATE pattern as
/// `migrate_memories`.
fn setup_fts(conn: &Connection) -> Result<()> {
    if fts_state(conn)? == (true, true) {
        return Ok(());
    }
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
    let (had_fts, trigger_current) = fts_state(&tx)?;
    if !trigger_current {
        tx.execute_batch("DROP TRIGGER IF EXISTS memories_fts_au")?;
    }
    tx.execute_batch(FTS_SCHEMA)?;
    if !had_fts {
        // Index the rows that existed before the index did.
        tx.execute_batch("INSERT INTO memories_fts(memories_fts) VALUES ('rebuild')")?;
    }
    tx.commit()?;
    Ok(())
}

const MEM_COLS: &str = "id, scope, project, machine, content, content_hash, confidence, source_agent, source_machine, created_at, deleted_at, valid_at, invalid_at, superseded_by, seq";

fn row_to_memory(r: &rusqlite::Row) -> rusqlite::Result<Memory> {
    let scope: String = r.get(1)?;
    Ok(Memory {
        id: r.get(0)?,
        scope: Scope::parse(&scope).unwrap_or(Scope::Global),
        project: r.get(2)?,
        machine: r.get(3)?,
        content: r.get(4)?,
        content_hash: r.get(5)?,
        confidence: r.get(6)?,
        source_agent: r.get(7)?,
        source_machine: r.get(8)?,
        created_at: r.get(9)?,
        deleted_at: r.get(10)?,
        valid_at: r.get(11)?,
        invalid_at: r.get(12)?,
        superseded_by: r.get(13)?,
        seq: r.get(14)?,
    })
}

fn row_to_harvest(r: &rusqlite::Row) -> rusqlite::Result<HarvestEntry> {
    let status: String = r.get(3)?;
    Ok(HarvestEntry { origin: r.get(0)?, memory_id: r.get(1)?, content_hash: r.get(2)?, status: HarvestStatus::parse(&status) })
}

pub struct Store {
    conn: Connection,
}

/// The `sync_state` key counting syncs (`sync::run_sync`, one per run): a
/// run of refusals for now is only "in a row" across consecutive runs.
pub const SYNC_RUNS: &str = "sync_runs";

/// A queued op's run of refusals for now (`Store::refused_for_now`): how
/// many syncs in a row refused it, since when (unix seconds), at which sync
/// (`SYNC_RUNS`) the last one was, and the state it was sealed under then
/// (`api::SealState::fingerprint`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RefusedRun {
    pub count: i64,
    pub since: Option<i64>,
    pub run: Option<i64>,
    pub state: Option<String>,
}

impl Store {
    pub fn open(path: &Path) -> Result<Store> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // Create the file with 0600 up front so there's no window where a
            // default umask (e.g. 0644) leaves it world/group readable before
            // we chmod it below. create_new: no exists-then-create race.
            match std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path) {
                Ok(f) => drop(f),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e).with_context(|| format!("creating {}", path.display())),
            }
        }
        let conn = Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
        // Another atem (e.g. a background sync) may hold the write lock.
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        Self::init(conn)
    }

    /// The store as it is, for a reader that must write nothing (`atem
    /// status`): never made, migrated or repaired. `None` without a file.
    pub fn open_read_only(path: &Path) -> Result<Option<Store>> {
        if !path.exists() {
            return Ok(None);
        }
        let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(path, flags).with_context(|| format!("opening {}", path.display()))?;
        conn.busy_timeout(std::time::Duration::from_millis(500))?;
        Ok(Some(Store { conn }))
    }

    #[cfg(test)]
    pub fn open_in_memory() -> Result<Store> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Store> {
        conn.execute_batch(SCHEMA)?;
        migrate_memories(&conn)?;
        migrate_replacements(&conn)?;
        migrate_pending_ops(&conn)?;
        setup_fts(&conn)?;
        let store = Store { conn };
        // Read before the write lock, and again inside it: after the reset a
        // read-only open never waits for a writer.
        if store.get_state(RELAY_ROWS_RESET)? == 0
            && let Some((memories, skills)) = store.reset_relay_rows()?
        {
            eprintln!(
                "atem: dropped what earlier builds pulled from the relay ({memories} memory rows, {skills} skill versions) and reset the pull cursors, once: encryption is the only mode, so everything is pulled again and plain text is never read (what exists only on this machine is kept)"
            );
        }
        Ok(store)
    }

    /// What earlier builds pulled, dropped once (K rotation v2, owner
    /// decision 2026-12-21: a host never reads plain text, so nothing an
    /// earlier build pulled in plain text stays applied). Dropped: a memory
    /// row or skill version with a relay `seq` that no queued change names,
    /// the held skills and the pull cursors; the next sync pulls everything
    /// again under the new rules. Kept: everything only this machine has,
    /// the relay never stored (`seq` 0: a fact refused for good, one added
    /// with `--force`, a skill version this machine wrote), the unsent queue
    /// and every row it names, and a harvested fact whose text is still
    /// exactly what this machine took from its Claude memory file (local
    /// data, which harvest needs to replace when the file changes). A
    /// harvest link whose fact is dropped is removed, so harvest takes its
    /// file again. A dropped skill is left as a tombstone (version 0, no
    /// files), so the next apply removes the directory Atem wrote for it
    /// unless the user edited it (the `.atem-skill` marker), and any version
    /// pulled again replaces it. A relay-served row an earlier build stored
    /// with `seq` 0 is kept (a pull didn't check that a row's `seq` moved):
    /// a small residual. Once per store (`RELAY_ROWS_RESET`), in one
    /// transaction. `Some((memory rows, skill versions))` dropped when
    /// anything was (the caller's one log line), `None` when the store was
    /// reset already or had nothing to drop.
    pub(crate) fn reset_relay_rows(&self) -> Result<Option<(usize, usize)>> {
        use std::collections::HashSet;
        self.in_transaction(|| {
            if self.get_state(RELAY_ROWS_RESET)? != 0 {
                return Ok(None);
            }
            let mut memory_ids: HashSet<String> = HashSet::new();
            let mut skill_keys: HashSet<(String, String, String)> = HashSet::new();
            let mut skill = |scope: &Scope, project: &str, name: &str| {
                skill_keys.insert((scope.as_str().to_string(), project.to_string(), name.to_string()))
            };
            let pending = self.pending().context(
                "knowledge.db's queue of unsent changes doesn't read (a change that doesn't decode), so the one-time reset of what earlier builds pulled can't run",
            )?;
            for (_, op) in pending {
                match op {
                    PendingOp::AddMemory { memory } => {
                        memory_ids.insert(memory.id);
                    }
                    PendingOp::DeleteMemory { id } => {
                        memory_ids.insert(id);
                    }
                    PendingOp::InvalidateMemory { id, superseded_by, .. } => {
                        memory_ids.insert(id);
                        memory_ids.extend(superseded_by);
                    }
                    PendingOp::PushSkill { skill: pushed, .. } => {
                        skill(&pushed.scope, &pushed.project, &pushed.name);
                    }
                    PendingOp::DeleteSkill { scope, project, name }
                    | PendingOp::PurgeSkill { scope, project, name, .. } => {
                        skill(&scope, &project, &name);
                    }
                }
            }
            // Harvested facts this machine still has its own text for.
            let harvested: Vec<(String, String, String)> = {
                let mut stmt = self.conn.prepare(
                    "SELECT origin, memory_id, content_hash FROM harvest_map WHERE status = 'synced' AND memory_id != ''",
                )?;
                let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
                rows.collect::<rusqlite::Result<_>>()?
            };
            for (_, id, hash) in &harvested {
                if self
                    .get_memory(id)?
                    .is_some_and(|row| crate::memory::model::content_hash(&row.content) == *hash)
                {
                    memory_ids.insert(id.clone());
                }
            }
            let ids: Vec<String> = {
                let mut stmt = self.conn.prepare("SELECT id FROM memories WHERE seq != 0")?;
                let ids = stmt.query_map([], |r| r.get::<_, String>(0))?;
                ids.collect::<rusqlite::Result<_>>()?
            };
            let mut memories = 0;
            for id in ids.iter().filter(|id| !memory_ids.contains(*id)) {
                memories += self.conn.execute("DELETE FROM memories WHERE id = ?1", params![id])?;
            }
            for (origin, id, _) in &harvested {
                if self.get_memory(id)?.is_none() {
                    self.harvest_remove(origin)?;
                }
            }
            let mut skills = 0;
            for row in self.all_skills()? {
                let key = (row.scope.as_str().to_string(), row.project.clone(), row.name.clone());
                if row.seq == 0 || skill_keys.contains(&key) {
                    continue;
                }
                self.put_skill(&Skill {
                    version: 0,
                    deleted: true,
                    files: Default::default(),
                    content_hash: String::new(),
                    seq: 0,
                    ..row
                })?;
                skills += 1;
            }
            let held = self.conn.execute("DELETE FROM held_skills", [])?;
            let cursors = self.conn.execute(
                "DELETE FROM sync_state WHERE key LIKE 'memory_cursor%' OR key LIKE 'skill_cursor%' OR key LIKE 'listed_kid:%'",
                [],
            )?;
            self.set_state(RELAY_ROWS_RESET, 1)?;
            Ok((memories + skills + held + cursors > 0).then_some((memories, skills)))
        })
    }

    /// A pull's start for `account` (owner decision 2026-12-21): a row
    /// sealed under a kid the committed list doesn't name is dropped unread
    /// and the cursor passes it, so a host whose list lagged behind a
    /// rotation drops the new kid's rows too. When `listed` (the kids the
    /// list names now) holds one no earlier pull saw, both pull cursors
    /// start over, and what was dropped is read again. Returns whether they
    /// did. Nothing with no kid listed (no key yet, or the tests' plain
    /// baseline).
    pub fn cursors_for_kids(&self, account: &str, listed: &[String]) -> Result<bool> {
        if listed.is_empty() {
            return Ok(false);
        }
        self.in_transaction(|| {
            let mut new = false;
            for kid in listed {
                let key = listed_kid_key(account, kid);
                if self.get_state(&key)? == 0 {
                    self.set_state(&key, 1)?;
                    new = true;
                }
            }
            if new {
                self.conn.execute(
                    "DELETE FROM sync_state WHERE key IN (?1, ?2)",
                    params![memory_cursor_key(account), skill_cursor_key(account)],
                )?;
            }
            Ok(new)
        })
    }

    /// Run `f` in one IMMEDIATE transaction on this store: everything it
    /// writes commits together, or (on an error) not at all. Not nestable.
    pub fn in_transaction<T>(&self, f: impl FnOnce() -> Result<T>) -> Result<T> {
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        let out = f()?; // an error drops `tx`, which rolls back
        tx.commit()?;
        Ok(out)
    }

    /// Tests only: the connection itself, for fault-injection triggers.
    #[cfg(test)]
    pub(crate) fn test_conn(&self) -> &Connection {
        &self.conn
    }

    // ── memories ────────────────────────────────────────────────────────
    /// Insert or overwrite (the relay is authoritative), except that a local
    /// invalidation the incoming row doesn't have yet is kept. Invalidation
    /// is final, so it can only be "not yet pulled", never undone. `valid_at`
    /// is set once at add, so a row without it (an older relay) keeps ours.
    pub fn upsert_memory(&self, m: &Memory) -> Result<()> {
        self.conn.execute(
            "INSERT INTO memories (id, scope, project, machine, content, content_hash, confidence, source_agent, source_machine, created_at, deleted_at, valid_at, invalid_at, superseded_by, seq)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
             ON CONFLICT(id) DO UPDATE SET scope=excluded.scope, project=excluded.project, machine=excluded.machine,
               content=excluded.content, content_hash=excluded.content_hash, confidence=excluded.confidence,
               source_agent=excluded.source_agent, source_machine=excluded.source_machine,
               created_at=excluded.created_at, deleted_at=excluded.deleted_at, valid_at=COALESCE(excluded.valid_at, memories.valid_at),
               invalid_at=COALESCE(excluded.invalid_at, memories.invalid_at),
               superseded_by=CASE WHEN excluded.invalid_at IS NOT NULL THEN excluded.superseded_by ELSE memories.superseded_by END,
               seq=excluded.seq",
            params![m.id, m.scope.as_str(), m.project, m.machine, m.content, m.content_hash, m.confidence,
                    m.source_agent, m.source_machine, m.created_at, m.deleted_at, m.valid_at, m.invalid_at,
                    m.superseded_by, m.seq],
        )?;
        Ok(())
    }

    pub fn get_memory(&self, id: &str) -> Result<Option<Memory>> {
        Ok(self.conn
            .query_row(&format!("SELECT {} FROM memories WHERE id = ?1", MEM_COLS), params![id], row_to_memory)
            .optional()?)
    }

    /// Valid facts: not deleted and not invalidated (what gets injected).
    pub fn live_memories(&self) -> Result<Vec<Memory>> {
        let mut stmt = self.conn.prepare(&format!("SELECT {} FROM memories WHERE deleted_at IS NULL AND invalid_at IS NULL ORDER BY created_at, id", MEM_COLS))?;
        let rows = stmt.query_map([], row_to_memory)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Everything not deleted, including invalidated facts (the history).
    pub fn history_memories(&self) -> Result<Vec<Memory>> {
        let mut stmt = self.conn.prepare(&format!("SELECT {} FROM memories WHERE deleted_at IS NULL ORDER BY created_at, id", MEM_COLS))?;
        let rows = stmt.query_map([], row_to_memory)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Local search. Three or more characters: FTS5 trigram phrase match,
    /// ranked by BM25 (works for CJK). Shorter (trigram can't index it):
    /// case-insensitive substring match, newest first.
    pub fn search_memories(&self, q: &SearchQuery) -> Result<Vec<Memory>> {
        let text = q.text.trim();
        if text.is_empty() || q.limit == 0 {
            return Ok(Vec::new());
        }
        let validity = if q.history { "" } else { " AND m.invalid_at IS NULL" };
        let filters = format!("m.deleted_at IS NULL{} AND (?2 IS NULL OR m.scope = ?2) AND (?3 IS NULL OR m.project = ?3)", validity);
        let cols = prefixed_mem_cols("m.");
        let short = text.chars().count() < 3;
        let (sql, arg) = if short {
            (format!("SELECT {cols} FROM memories m WHERE m.content LIKE ?1 ESCAPE '\\' AND {filters} ORDER BY m.created_at DESC, m.id LIMIT ?4"),
             like_pattern(text))
        } else {
            (format!("SELECT {cols} FROM memories_fts JOIN memories m ON m.rowid = memories_fts.rowid WHERE memories_fts MATCH ?1 AND {filters} ORDER BY bm25(memories_fts), m.created_at DESC, m.id LIMIT ?4"),
             fts_phrase(text))
        };
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params![arg, q.scope.map(|s| s.as_str()), q.project, q.limit as i64], row_to_memory)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// A valid fact with this dedup key. Invalid facts never match, so a fact
    /// that becomes true again is added as a new memory.
    pub fn find_live_by_hash(&self, scope: Scope, project: &str, machine: &str, hash: &str) -> Result<Option<Memory>> {
        Ok(self.conn
            .query_row(
                &format!("SELECT {} FROM memories WHERE deleted_at IS NULL AND invalid_at IS NULL AND scope = ?1 AND project = ?2 AND machine = ?3 AND content_hash = ?4 LIMIT 1", MEM_COLS),
                params![scope.as_str(), project, machine, hash],
                row_to_memory,
            )
            .optional()?)
    }

    /// Tombstone: also clears the text so it doesn't linger locally. The
    /// first deletion time is kept.
    pub fn mark_memory_deleted(&self, id: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE memories SET deleted_at = COALESCE(deleted_at, ?2), content = '', content_hash = '' WHERE id = ?1",
            params![id, crate::memory::model::now_secs()],
        )?;
        Ok(())
    }

    /// Set `invalid_at` (and `superseded_by`) on a memory that is neither
    /// deleted nor already invalid. Returns false when nothing changed:
    /// invalidation is final.
    pub fn invalidate_memory(&self, id: &str, invalid_at: i64, superseded_by: Option<&str>) -> Result<bool> {
        let n = self.conn.execute(
            "UPDATE memories SET invalid_at = ?2, superseded_by = ?3 WHERE id = ?1 AND deleted_at IS NULL AND invalid_at IS NULL",
            params![id, invalid_at, superseded_by],
        )?;
        Ok(n > 0)
    }

    /// Local-only note that `new_id` was written to replace `old_id`. The
    /// relay keeps only the first replacement of a fact (invalidation is
    /// final), so this is how a second, concurrent replacement is noticed.
    /// One successor may replace several facts; every link is kept.
    pub fn record_replacement(&self, new_id: &str, old_id: &str) -> Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO replacements (new_id, old_id) VALUES (?1, ?2)",
            params![new_id, old_id],
        )?;
        Ok(())
    }

    /// A full id, or a unique prefix of one. Without `mem_`, the prefix is of
    /// the part after it (the short id shown in the Codex block). The listing
    /// form `<head>…<tail>` (or `<head>..<tail>`) matches ids that start with
    /// head and end with tail. Deleted memories never match.
    pub fn resolve_memory_id(&self, input: &str) -> Result<String> {
        let input = input.trim();
        if input.is_empty() {
            bail!("Pass a memory id");
        }
        let (head, tail) = match input.split_once('…').or_else(|| input.split_once("..")) {
            Some((h, t)) => (h, t.trim_start_matches('.')),
            None => (input, ""),
        };
        let prefix = if head.starts_with("mem_") { head.to_string() } else { format!("mem_{}", head) };
        let mut stmt = self.conn.prepare(
            "SELECT id FROM memories WHERE deleted_at IS NULL AND (id = ?1 OR substr(id, 1, length(?2)) = ?2) ORDER BY id",
        )?;
        let ids: Vec<String> = stmt.query_map(params![input, prefix], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<String>>>()?
            .into_iter()
            .filter(|id| id == input || (id.len() >= prefix.len() + tail.len() && id.ends_with(tail)))
            .collect();
        if let Some(exact) = ids.iter().find(|i| i.as_str() == input) {
            return Ok(exact.clone());
        }
        match ids.len() {
            0 => bail!("No memory {}", input),
            1 => Ok(ids[0].clone()),
            n => bail!("{} matches {} memories — use more characters of the id (more than one match)", input, n),
        }
    }

    /// Facts (not deleted) with more than one valid successor: `(old id,
    /// [successor ids])`. Links come from `superseded_by` and from this
    /// machine's `replacements`.
    pub fn multi_successors(&self) -> Result<Vec<(String, Vec<String>)>> {
        let mut stmt = self.conn.prepare(
            "SELECT l.old_id, l.new_id FROM (
                 SELECT id AS old_id, superseded_by AS new_id FROM memories WHERE superseded_by IS NOT NULL
                 UNION SELECT old_id, new_id FROM replacements
             ) l
             JOIN memories o ON o.id = l.old_id
             JOIN memories s ON s.id = l.new_id
             WHERE o.deleted_at IS NULL AND s.deleted_at IS NULL AND s.invalid_at IS NULL
             ORDER BY l.old_id, l.new_id",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        let mut out: Vec<(String, Vec<String>)> = Vec::new();
        for row in rows {
            let (old, new) = row?;
            match out.last_mut() {
                Some((o, v)) if *o == old => v.push(new),
                _ => out.push((old, vec![new])),
            }
        }
        Ok(out.into_iter().filter(|(_, v)| v.len() > 1).collect())
    }

    pub fn set_memory_seq(&self, id: &str, seq: i64) -> Result<()> {
        self.conn.execute("UPDATE memories SET seq = ?2 WHERE id = ?1", params![id, seq])?;
        Ok(())
    }

    /// The relay deduped our add to an existing id.
    pub fn rewrite_memory_id(&self, old: &str, new: &str) -> Result<()> {
        if old == new {
            return Ok(());
        }
        let exists: bool = self.conn.query_row("SELECT EXISTS(SELECT 1 FROM memories WHERE id = ?1)", params![new], |r| r.get(0))?;
        if exists {
            self.conn.execute("DELETE FROM memories WHERE id = ?1", params![old])?;
        } else {
            self.conn.execute("UPDATE memories SET id = ?2 WHERE id = ?1", params![old, new])?;
        }
        self.conn.execute("UPDATE harvest_map SET memory_id = ?2 WHERE memory_id = ?1", params![old, new])?;
        self.conn.execute("UPDATE memories SET superseded_by = ?2 WHERE superseded_by = ?1", params![old, new])?;
        // A link that already exists under the new id is kept once; the
        // leftover under the old id is dropped.
        self.conn.execute("UPDATE OR IGNORE replacements SET new_id = ?2 WHERE new_id = ?1", params![old, new])?;
        self.conn.execute("DELETE FROM replacements WHERE new_id = ?1", params![old])?;
        self.conn.execute("UPDATE OR IGNORE replacements SET old_id = ?2 WHERE old_id = ?1", params![old, new])?;
        self.conn.execute("DELETE FROM replacements WHERE old_id = ?1", params![old])?;
        // Queued ops that still name the old id (e.g. replace's invalidate,
        // when a chunk boundary fell after its add).
        for (n, op) in self.pending_naming(old)? {
            let fixed = match op {
                PendingOp::InvalidateMemory { id, invalid_at, superseded_by }
                    if id == old || superseded_by.as_deref() == Some(old) =>
                {
                    PendingOp::InvalidateMemory {
                        id: if id == old { new.to_string() } else { id },
                        invalid_at,
                        superseded_by: superseded_by.map(|s| if s == old { new.to_string() } else { s }),
                    }
                }
                PendingOp::DeleteMemory { id } if id == old => PendingOp::DeleteMemory { id: new.to_string() },
                _ => continue,
            };
            self.replace_pending(n, &fixed)?;
        }
        Ok(())
    }

    // ── skills (latest version per scope/project/name) ─────────────────
    pub fn put_skill(&self, s: &Skill) -> Result<()> {
        let data = serde_json::to_string(s)?;
        self.conn.execute(
            "INSERT INTO skills (scope, project, name, version, deleted, data) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(scope, project, name) DO UPDATE SET version=excluded.version, deleted=excluded.deleted, data=excluded.data",
            params![s.scope.as_str(), s.project, s.name, s.version, s.deleted as i64, data],
        )?;
        Ok(())
    }

    pub fn get_skill(&self, scope: Scope, project: &str, name: &str) -> Result<Option<Skill>> {
        let data: Option<String> = self.conn
            .query_row("SELECT data FROM skills WHERE scope = ?1 AND project = ?2 AND name = ?3",
                       params![scope.as_str(), project, name], |r| r.get(0))
            .optional()?;
        data.map(|d| serde_json::from_str(&d).map_err(anyhow::Error::from)).transpose()
    }

    /// Includes deleted skills (apply uses them to remove directories).
    pub fn all_skills(&self) -> Result<Vec<Skill>> {
        let mut stmt = self.conn.prepare("SELECT data FROM skills ORDER BY scope, project, name")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(serde_json::from_str(&row?)?);
        }
        Ok(out)
    }

    pub fn live_skills(&self) -> Result<Vec<Skill>> {
        Ok(self.all_skills()?.into_iter().filter(|s| !s.deleted).collect())
    }

    // ── projects not known here yet (`model::is_unresolved_project`) ──────
    /// The project hashes memories and skills are stored under because this
    /// Atem had no name for them when they were pulled.
    pub fn unresolved_projects(&self) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare(
            "SELECT project FROM memories WHERE project LIKE 'h1.%' UNION SELECT project FROM skills WHERE project LIKE 'h1.%' ORDER BY 1",
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let projects = rows.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(projects.into_iter().filter(|p| crate::memory::model::is_unresolved_project(p)).collect())
    }

    /// Applies what `EncryptionContext::learn_project_names` found, in one
    /// transaction. Each named hash's memories and skills move to its name,
    /// like rows pulled with it. A skill already stored under the name stays
    /// unless the moved one is later: a higher version, or the same version
    /// with a higher seq (a purge rewrites its version in place). A local
    /// unpushed edit (seq 0) always has the higher version. Skills under a
    /// `stale` hash are dropped: it can never be named here, and a migration
    /// delivers what is still live again. Memories are kept: the migration
    /// rewrites each one by id. But those the relay gave it (seq > 0) under a
    /// `dropped` hash go too (a kid this host drops: no migration of its own
    /// moves them, and a pull drops them, so they would stay unresolved for
    /// good and keep `unresolved_projects` asking the directory hourly); a
    /// host that names the project migrates them under a fresh seq, and the
    /// pull brings them back. A local write still queued (seq 0) stays until
    /// it is pushed. Held skill versions move and go the same way.
    pub fn resolve_projects(&self, named: &[(String, String)], stale: &[String], dropped: &[String]) -> Result<()> {
        self.in_transaction(|| {
            for (hash, name) in named {
                self.conn.execute("UPDATE memories SET project = ?2 WHERE project = ?1", params![hash, name])?;
                for mut s in self.skills_under(hash)? {
                    match self.get_skill(s.scope, name, &s.name)? {
                        Some(cur) if (s.version, s.seq) <= (cur.version, cur.seq) => {}
                        _ => {
                            s.project = name.clone();
                            self.put_skill(&s)?;
                        }
                    }
                }
                self.conn.execute("DELETE FROM skills WHERE project = ?1", params![hash])?;
                self.conn.execute("UPDATE OR REPLACE held_skills SET project = ?2 WHERE project = ?1", params![hash, name])?;
            }
            for hash in stale {
                self.conn.execute("DELETE FROM skills WHERE project = ?1", params![hash])?;
                self.conn.execute("DELETE FROM held_skills WHERE project = ?1", params![hash])?;
            }
            for hash in dropped {
                self.conn.execute("DELETE FROM memories WHERE project = ?1 AND seq > 0", params![hash])?;
            }
            Ok(())
        })
    }

    fn skills_under(&self, project: &str) -> Result<Vec<Skill>> {
        let mut stmt = self.conn.prepare("SELECT data FROM skills WHERE project = ?1")?;
        let rows = stmt.query_map(params![project], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(serde_json::from_str(&row?)?);
        }
        Ok(out)
    }

    // ── pending ops ─────────────────────────────────────────────────────
    pub fn enqueue(&self, op: &PendingOp) -> Result<()> {
        self.conn.execute("INSERT INTO pending_ops (payload) VALUES (?1)", params![serde_json::to_string(op)?])?;
        Ok(())
    }

    pub fn pending(&self) -> Result<Vec<(i64, PendingOp)>> {
        let mut stmt = self.conn.prepare("SELECT n, payload FROM pending_ops ORDER BY n")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
        let mut out = Vec::new();
        for row in rows {
            let (n, p) = row?;
            out.push((n, serde_json::from_str(&p)?));
        }
        Ok(out)
    }

    /// Up to `limit` queued ops of one kind (memory ops when `memory`, else
    /// skill ops) after op `after`, in queue order. `n` only grows
    /// (AUTOINCREMENT), so a caller that walks the queue from the last `n` it
    /// sent reads each op once, and still sees what changed since its last
    /// read: ops queued meanwhile, and queued ops an earlier batch's results
    /// rewrote. Rows are decoded only until `limit` ops are found.
    pub fn pending_after(&self, after: i64, memory: bool, limit: usize) -> Result<Vec<(i64, PendingOp)>> {
        let mut stmt = self.conn.prepare("SELECT n, payload FROM pending_ops WHERE n > ?1 ORDER BY n")?;
        let mut rows = stmt.query(params![after])?;
        let mut out = Vec::new();
        while out.len() < limit {
            let Some(row) = rows.next()? else { break };
            let op: PendingOp = serde_json::from_str(&row.get::<_, String>(1)?)?;
            if op.is_memory() == memory {
                out.push((row.get(0)?, op));
            }
        }
        Ok(out)
    }

    /// Queued op `n`, or `None` once it was acked.
    pub fn pending_op(&self, n: i64) -> Result<Option<PendingOp>> {
        let payload: Option<String> = self.conn
            .query_row("SELECT payload FROM pending_ops WHERE n = ?1", params![n], |r| r.get(0))
            .optional()?;
        payload.map(|p| serde_json::from_str(&p).map_err(anyhow::Error::from)).transpose()
    }

    /// Queued ops whose payload contains `id` as a JSON string, in queue
    /// order: every op with a field equal to `id` (serde_json writes a string
    /// the same way each time), and possibly others that mention it, so
    /// callers still compare the fields. Skips decoding the rest of the queue.
    fn pending_naming(&self, id: &str) -> Result<Vec<(i64, PendingOp)>> {
        let needle = serde_json::to_string(id)?;
        let mut stmt = self.conn.prepare("SELECT n, payload FROM pending_ops WHERE instr(payload, ?1) > 0 ORDER BY n")?;
        let rows = stmt.query_map(params![needle], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
        let mut out = Vec::new();
        for row in rows {
            let (n, p) = row?;
            out.push((n, serde_json::from_str(&p)?));
        }
        Ok(out)
    }

    pub fn ack(&self, n: i64) -> Result<()> {
        self.conn.execute("DELETE FROM pending_ops WHERE n = ?1", params![n])?;
        Ok(())
    }

    /// Queued op `n`'s run of refusals for now (`sync::apply_batch`); the
    /// default before any. It goes with the op when it is acked.
    pub fn refused_for_now(&self, n: i64) -> Result<RefusedRun> {
        Ok(self.conn
            .query_row(
                "SELECT refused_for_now, refused_since, refused_run, refused_state FROM pending_ops WHERE n = ?1",
                params![n],
                |r| Ok(RefusedRun { count: r.get(0)?, since: r.get(1)?, run: r.get(2)?, state: r.get(3)? }),
            )
            .optional()?
            .unwrap_or_default())
    }

    /// Records queued op `n`'s run of refusals for now.
    pub fn set_refused_for_now(&self, n: i64, run: &RefusedRun) -> Result<()> {
        self.conn.execute(
            "UPDATE pending_ops SET refused_for_now = ?2, refused_since = ?3, refused_run = ?4, refused_state = ?5 WHERE n = ?1",
            params![n, run.count, run.since, run.run, run.state],
        )?;
        Ok(())
    }

    pub fn replace_pending(&self, n: i64, op: &PendingOp) -> Result<()> {
        self.conn.execute("UPDATE pending_ops SET payload = ?2 WHERE n = ?1", params![n, serde_json::to_string(op)?])?;
        Ok(())
    }

    pub fn pending_count(&self) -> Result<usize> {
        let n: i64 = self.conn.query_row("SELECT COUNT(*) FROM pending_ops", [], |r| r.get(0))?;
        Ok(n as usize)
    }

    // ── sync state ──────────────────────────────────────────────────────
    pub fn get_state(&self, key: &str) -> Result<i64> {
        Ok(self.conn
            .query_row("SELECT value FROM sync_state WHERE key = ?1", params![key], |r| r.get(0))
            .optional()?
            .unwrap_or(0))
    }

    pub fn set_state(&self, key: &str, value: i64) -> Result<()> {
        self.conn.execute(
            "INSERT INTO sync_state (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    // ── harvest map ─────────────────────────────────────────────────────
    pub fn harvest_get(&self, origin: &str) -> Result<Option<HarvestEntry>> {
        Ok(self.conn
            .query_row("SELECT origin, memory_id, content_hash, status FROM harvest_map WHERE origin = ?1", params![origin], row_to_harvest)
            .optional()?)
    }

    pub fn harvest_put(&self, e: &HarvestEntry) -> Result<()> {
        self.conn.execute(
            "INSERT INTO harvest_map (origin, memory_id, content_hash, status) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(origin) DO UPDATE SET memory_id=excluded.memory_id, content_hash=excluded.content_hash, status=excluded.status",
            params![e.origin, e.memory_id, e.content_hash, e.status.as_str()],
        )?;
        Ok(())
    }

    /// Exact prefix match (no LIKE wildcards).
    pub fn harvest_with_prefix(&self, prefix: &str) -> Result<Vec<HarvestEntry>> {
        let mut stmt = self.conn.prepare(
            "SELECT origin, memory_id, content_hash, status FROM harvest_map WHERE substr(origin, 1, length(?1)) = ?1 ORDER BY origin",
        )?;
        let rows = stmt.query_map(params![prefix], row_to_harvest)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Every harvested file linked to this memory (several files, or files on
    /// several machines' map, can dedupe to one memory).
    pub fn harvest_entries_for_memory(&self, memory_id: &str) -> Result<Vec<HarvestEntry>> {
        let mut stmt = self.conn.prepare(
            "SELECT origin, memory_id, content_hash, status FROM harvest_map WHERE memory_id = ?1 ORDER BY origin",
        )?;
        let rows = stmt.query_map(params![memory_id], row_to_harvest)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn harvest_remove(&self, origin: &str) -> Result<()> {
        self.conn.execute("DELETE FROM harvest_map WHERE origin = ?1", params![origin])?;
        Ok(())
    }

    pub fn held_back_count(&self) -> Result<usize> {
        let n: i64 = self.conn.query_row("SELECT COUNT(*) FROM harvest_map WHERE status = 'held_back'", [], |r| r.get(0))?;
        Ok(n as usize)
    }

    /// Valid memories on this machine only: never synced (no relay seq) and
    /// not queued to be (refused by the relay for good, or added with
    /// `--force` over a credential finding). Reads only the queued adds' ids.
    pub fn local_only_count(&self) -> Result<usize> {
        let n: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM memories m WHERE m.seq = 0 AND m.deleted_at IS NULL AND m.invalid_at IS NULL
               AND NOT EXISTS (SELECT 1 FROM pending_ops p WHERE json_extract(p.payload, '$.op') = 'add_memory'
                 AND json_extract(p.payload, '$.memory.id') = m.id)",
            [],
            |r| r.get(0),
        )?;
        Ok(n as usize)
    }

    /// Whether a push of the skill (scope, project, name) is queued. Reads
    /// only the queued pushes' keys (`json_extract`), never their files.
    pub fn has_queued_push(&self, scope: Scope, project: &str, name: &str) -> Result<bool> {
        let found: Option<i64> = self.conn.query_row(
            "SELECT 1 FROM pending_ops WHERE json_extract(payload, '$.op') = 'push_skill'
               AND json_extract(payload, '$.skill.scope') = ?1
               AND json_extract(payload, '$.skill.project') = ?2
               AND json_extract(payload, '$.skill.name') = ?3 LIMIT 1",
            params![scope.as_str(), project, name],
            |r| r.get(0),
        ).optional()?;
        Ok(found.is_some())
    }

    // ── held skill versions (`model::HeldSkill`) ────────────────────────
    /// Records a pulled version that doesn't open here. Pulled again (a page
    /// fetched twice), it stays reported once.
    pub fn hold_skill(&self, held: &HeldSkill) -> Result<()> {
        self.conn.execute(
            "INSERT INTO held_skills (scope, project, name, version, seq, reason) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(scope, project, name, version) DO UPDATE SET seq = excluded.seq, reason = excluded.reason",
            params![held.scope.as_str(), held.project, held.name, held.version, held.seq, held.reason],
        )?;
        Ok(())
    }

    /// A readable version `through` of the skill arrived (a later version, a
    /// tombstone, or the held version itself purged or rewritten): the holds
    /// it replaces go.
    pub fn clear_held_skills(&self, scope: Scope, project: &str, name: &str, through: i64) -> Result<()> {
        self.conn.execute(
            "DELETE FROM held_skills WHERE scope = ?1 AND project = ?2 AND name = ?3 AND version <= ?4",
            params![scope.as_str(), project, name, through],
        )?;
        Ok(())
    }

    pub fn held_skills(&self) -> Result<Vec<HeldSkill>> {
        self.select_held("SELECT scope, project, name, version, seq, reason FROM held_skills ORDER BY scope, project, name, version")
    }

    /// The holds not reported yet, now marked reported (one sync note each).
    pub fn take_new_held_skills(&self) -> Result<Vec<HeldSkill>> {
        let held = self.select_held(
            "SELECT scope, project, name, version, seq, reason FROM held_skills WHERE noted = 0 ORDER BY scope, project, name, version",
        )?;
        self.conn.execute("UPDATE held_skills SET noted = 1 WHERE noted = 0", [])?;
        Ok(held)
    }

    fn select_held(&self, sql: &str) -> Result<Vec<HeldSkill>> {
        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
        })?;
        rows.map(|row| {
            let (scope, project, name, version, seq, reason) = row?;
            Ok(HeldSkill { scope: Scope::parse(&scope)?, project, name, version, seq, reason })
        })
        .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn held_skill_versions_are_reported_once_and_cleared_by_a_later_one() {
        let s = Store::open_in_memory().unwrap();
        let held = |name: &str, project: &str, version| HeldSkill {
            scope: Scope::Project, project: project.into(), name: name.into(), version, seq: version * 10,
            reason: "encrypted field authentication failed".into(),
        };
        s.hold_skill(&held("deploy", "github.com/a/b", 2)).unwrap();
        s.hold_skill(&held("deploy", "github.com/a/b", 4)).unwrap();
        s.hold_skill(&held("lint", "h1.0123abcd.ff", 1)).unwrap();
        assert_eq!(s.take_new_held_skills().unwrap().len(), 3);
        // Pulled again: still held, not reported again.
        s.hold_skill(&held("deploy", "github.com/a/b", 2)).unwrap();
        assert!(s.take_new_held_skills().unwrap().is_empty());
        assert_eq!(s.held_skills().unwrap().len(), 3);
        // A readable v3 replaces v2 only; another scope or project replaces nothing.
        s.clear_held_skills(Scope::Project, "github.com/a/b", "deploy", 3).unwrap();
        s.clear_held_skills(Scope::Global, "github.com/a/b", "deploy", 9).unwrap();
        let left: Vec<(String, i64)> = s.held_skills().unwrap().into_iter().map(|h| (h.name, h.version)).collect();
        assert_eq!(left, vec![("deploy".to_string(), 4), ("lint".to_string(), 1)]);
        // A hash named since moves with its skills; a stale one goes.
        s.resolve_projects(&[("h1.0123abcd.ff".into(), "github.com/c/d".into())], &[], &[]).unwrap();
        assert!(s.held_skills().unwrap().iter().any(|h| h.name == "lint" && h.project == "github.com/c/d"));
        s.hold_skill(&held("old", "h1.89abcdef.ee", 1)).unwrap();
        s.resolve_projects(&[], &["h1.89abcdef.ee".into()], &[]).unwrap();
        assert!(s.held_skills().unwrap().iter().all(|h| h.name != "old"));
    }
    use crate::memory::model::{content_hash, skill_hash};
    use std::collections::BTreeMap;

    #[test]
    fn resolve_accepts_full_ids_and_unique_prefixes() {
        let s = Store::open_in_memory().unwrap();
        s.upsert_memory(&mem("mem_1a2b3c4d5e", "A")).unwrap();
        s.upsert_memory(&mem("mem_1a2bffff", "B")).unwrap();
        s.upsert_memory(&mem("mem_9999", "C")).unwrap();
        s.mark_memory_deleted("mem_9999").unwrap();
        assert_eq!(s.resolve_memory_id("mem_1a2b3c4d5e").unwrap(), "mem_1a2b3c4d5e");
        assert_eq!(s.resolve_memory_id("1a2b3c4d").unwrap(), "mem_1a2b3c4d5e");
        assert_eq!(s.resolve_memory_id("mem_1a2bf").unwrap(), "mem_1a2bffff");
        assert!(s.resolve_memory_id("1a2b").unwrap_err().to_string().contains("more than one"));
        assert!(s.resolve_memory_id("9999").unwrap_err().to_string().contains("No memory"));
        assert!(s.resolve_memory_id("zz").is_err());
    }

    #[test]
    fn resolve_accepts_the_listing_form() {
        let s = Store::open_in_memory().unwrap();
        s.upsert_memory(&mem("mem_8245ecf61c944756afcca86b8c16e6fe", "A")).unwrap();
        s.upsert_memory(&mem("mem_8245ecf6ffff0000aaaa1111bbbb2222", "B")).unwrap();
        let want = "mem_8245ecf61c944756afcca86b8c16e6fe";
        assert_eq!(s.resolve_memory_id("8245ecf6…e6fe").unwrap(), want);
        assert_eq!(s.resolve_memory_id("8245ecf6..e6fe").unwrap(), want);
        assert_eq!(s.resolve_memory_id("mem_8245ecf6...e6fe").unwrap(), want);
        assert!(s.resolve_memory_id("8245ecf6…0000").unwrap_err().to_string().contains("No memory"));
        assert!(s.resolve_memory_id("8245ecf6").unwrap_err().to_string().contains("more than one"));
    }

    #[test]
    fn pull_without_valid_at_keeps_the_local_one() {
        let s = Store::open_in_memory().unwrap();
        let mut m = mem("mem_a", "A");
        m.valid_at = Some(1_700_000_000);
        s.upsert_memory(&m).unwrap();
        let mut pulled = m.clone();
        pulled.valid_at = None; // a relay that dropped the field
        pulled.seq = 7;
        s.upsert_memory(&pulled).unwrap();
        let got = s.get_memory("mem_a").unwrap().unwrap();
        assert_eq!((got.valid_at, got.seq), (Some(1_700_000_000), 7));
    }

    #[test]
    fn invalidate_is_final_locally() {
        let s = Store::open_in_memory().unwrap();
        s.upsert_memory(&mem("mem_a", "A")).unwrap();
        assert!(s.invalidate_memory("mem_a", 10, Some("mem_b")).unwrap());
        assert!(!s.invalidate_memory("mem_a", 20, None).unwrap());
        s.upsert_memory(&mem("mem_d", "D")).unwrap();
        s.mark_memory_deleted("mem_d").unwrap();
        assert!(!s.invalidate_memory("mem_d", 20, None).unwrap());
        let a = s.get_memory("mem_a").unwrap().unwrap();
        assert_eq!((a.invalid_at, a.superseded_by.as_deref(), a.content.as_str()), (Some(10), Some("mem_b"), "A"));
    }

    #[test]
    fn two_valid_successors_are_reported() {
        let s = Store::open_in_memory().unwrap();
        let mut x = mem("mem_x", "X");
        x.invalid_at = Some(5);
        x.superseded_by = Some("mem_a".into());
        s.upsert_memory(&x).unwrap();
        s.upsert_memory(&mem("mem_a", "A")).unwrap();
        s.upsert_memory(&mem("mem_b", "B")).unwrap();
        assert!(s.multi_successors().unwrap().is_empty());
        // This machine's replacement lost the race on the relay: only the local table knows.
        s.record_replacement("mem_b", "mem_x").unwrap();
        assert_eq!(s.multi_successors().unwrap(), vec![("mem_x".to_string(), vec!["mem_a".to_string(), "mem_b".to_string()])]);
        s.invalidate_memory("mem_b", 6, None).unwrap();
        assert!(s.multi_successors().unwrap().is_empty());
    }

    #[test]
    fn a_reused_successor_keeps_every_replacement_link() {
        let s = Store::open_in_memory().unwrap();
        for (id, c) in [("mem_x", "X"), ("mem_y", "Y"), ("mem_e", "E"), ("mem_f", "F")] {
            s.upsert_memory(&mem(id, c)).unwrap();
        }
        s.record_replacement("mem_e", "mem_x").unwrap();
        s.record_replacement("mem_e", "mem_y").unwrap();
        s.record_replacement("mem_e", "mem_y").unwrap(); // a repeat is ignored
        let n: i64 = s.conn.query_row("SELECT COUNT(*) FROM replacements WHERE new_id = 'mem_e'", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 2);
        // X was also replaced by F elsewhere: still a fork.
        s.record_replacement("mem_f", "mem_x").unwrap();
        assert_eq!(s.multi_successors().unwrap(), vec![("mem_x".to_string(), vec!["mem_e".to_string(), "mem_f".to_string()])]);
        // The relay dedups F onto E: the links merge, and nothing is left under F.
        s.rewrite_memory_id("mem_f", "mem_e").unwrap();
        let mut st = s.conn.prepare("SELECT new_id, old_id FROM replacements ORDER BY old_id").unwrap();
        let rows: Vec<(String, String)> = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().map(|x| x.unwrap()).collect();
        assert_eq!(rows, vec![("mem_e".to_string(), "mem_x".to_string()), ("mem_e".to_string(), "mem_y".to_string())]);
        assert!(s.multi_successors().unwrap().is_empty());
    }

    #[test]
    fn replacements_table_keyed_on_new_id_is_migrated() {
        let td = tempfile::tempdir().unwrap();
        let p = td.path().join("knowledge.db");
        {
            let s = Store::open(&p).unwrap();
            s.conn.execute_batch("DROP TABLE replacements;
                CREATE TABLE replacements (new_id TEXT PRIMARY KEY, old_id TEXT NOT NULL);
                INSERT INTO replacements VALUES ('mem_e', 'mem_x');").unwrap();
        }
        let s = Store::open(&p).unwrap();
        s.record_replacement("mem_e", "mem_y").unwrap();
        let n: i64 = s.conn.query_row("SELECT COUNT(*) FROM replacements", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 2);
        drop(s);
        let s = Store::open(&p).unwrap(); // idempotent
        let n: i64 = s.conn.query_row("SELECT COUNT(*) FROM replacements", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 2);
    }

    #[test]
    fn invalidate_op_is_a_memory_op() {
        let op = PendingOp::InvalidateMemory { id: "mem_a".into(), invalid_at: 5, superseded_by: None };
        assert!(op.is_memory());
        let s = Store::open_in_memory().unwrap();
        s.enqueue(&op).unwrap();
        assert_eq!(s.pending().unwrap()[0].1, op);
    }

    fn ids(ms: Vec<Memory>) -> Vec<String> {
        ms.into_iter().map(|m| m.id).collect()
    }

    fn fts_hits(s: &Store, q: &str) -> Vec<String> {
        let mut st = s.conn.prepare(
            "SELECT m.id FROM memories_fts JOIN memories m ON m.rowid = memories_fts.rowid WHERE memories_fts MATCH ?1 ORDER BY m.id",
        ).unwrap();
        st.query_map(params![q], |r| r.get(0)).unwrap().map(|x| x.unwrap()).collect()
    }

    #[test]
    fn legacy_db_is_migrated_once() {
        let td = tempfile::tempdir().unwrap();
        let p = td.path().join("knowledge.db");
        {
            let c = Connection::open(&p).unwrap();
            c.execute_batch("CREATE TABLE memories (
              id TEXT PRIMARY KEY, scope TEXT NOT NULL, project TEXT NOT NULL, machine TEXT NOT NULL,
              content TEXT NOT NULL, content_hash TEXT NOT NULL, confidence TEXT NOT NULL,
              source_agent TEXT NOT NULL, source_machine TEXT NOT NULL, created_at INTEGER NOT NULL,
              deleted INTEGER NOT NULL DEFAULT 0, seq INTEGER NOT NULL DEFAULT 0);
            INSERT INTO memories VALUES ('mem_live','global','','','DialF uses TCP 8765','h1','medium','cli','m',1,0,4);
            INSERT INTO memories VALUES ('mem_gone','global','','','','','medium','cli','m',1,1,5);").unwrap();
            already_reset(&c);
        }
        let before = crate::memory::model::now_secs();
        let s = Store::open(&p).unwrap();
        let cols = memory_columns(&s.conn).unwrap();
        for c in ["deleted_at", "valid_at", "invalid_at", "superseded_by"] {
            assert!(cols.iter().any(|x| x == c), "{c}");
        }
        assert!(!cols.iter().any(|x| x == "deleted"));
        let gone = s.get_memory("mem_gone").unwrap().unwrap();
        assert!(gone.deleted_at.unwrap() >= before);
        let live = s.get_memory("mem_live").unwrap().unwrap();
        assert_eq!((live.deleted_at, live.valid_at, live.invalid_at, live.superseded_by.clone(), live.seq), (None, None, None, None, 4));
        assert_eq!(fts_hits(&s, "\"tcp 876\""), vec!["mem_live"]); // rebuilt over existing rows
        drop(s);
        let s = Store::open(&p).unwrap(); // idempotent
        assert_eq!(s.get_memory("mem_gone").unwrap().unwrap().deleted_at, gone.deleted_at);
        assert_eq!(ids(s.live_memories().unwrap()), vec!["mem_live"]);
        assert_eq!(fts_hits(&s, "\"tcp 876\""), vec!["mem_live"]);
    }

    /// An older queue (no run columns) gets them in place, its ops kept; a
    /// run is kept with the op and goes when it is acked.
    #[test]
    fn refusals_for_now_are_counted_per_queued_op() {
        let td = tempfile::tempdir().unwrap();
        let p = td.path().join("knowledge.db");
        {
            let c = Connection::open(&p).unwrap();
            c.execute_batch(r#"CREATE TABLE pending_ops (n INTEGER PRIMARY KEY AUTOINCREMENT, payload TEXT NOT NULL);
                INSERT INTO pending_ops (payload) VALUES ('{"op":"delete_memory","id":"mem_a"}');"#).unwrap();
        }
        let s = Store::open(&p).unwrap();
        assert!(pending_ops_current(&s.conn).unwrap());
        let n = s.pending().unwrap()[0].0;
        assert_eq!(s.refused_for_now(n).unwrap(), RefusedRun::default());
        let run = RefusedRun { count: 2, since: Some(100), run: Some(7), state: Some("on:0123abcd".into()) };
        s.set_refused_for_now(n, &run).unwrap();
        assert_eq!(s.refused_for_now(n).unwrap(), run);
        drop(s);
        let s = Store::open(&p).unwrap(); // idempotent
        assert_eq!(s.refused_for_now(n).unwrap(), run);
        s.ack(n).unwrap();
        assert_eq!(s.refused_for_now(n).unwrap(), RefusedRun::default());
    }

    fn write_legacy_db(p: &Path) {
        let c = Connection::open(p).unwrap();
        c.execute_batch("CREATE TABLE memories (
          id TEXT PRIMARY KEY, scope TEXT NOT NULL, project TEXT NOT NULL, machine TEXT NOT NULL,
          content TEXT NOT NULL, content_hash TEXT NOT NULL, confidence TEXT NOT NULL,
          source_agent TEXT NOT NULL, source_machine TEXT NOT NULL, created_at INTEGER NOT NULL,
          deleted INTEGER NOT NULL DEFAULT 0, seq INTEGER NOT NULL DEFAULT 0);
        INSERT INTO memories VALUES ('mem_live','global','','','DialF uses TCP 8765','h1','medium','cli','m',1,0,4);").unwrap();
        already_reset(&c);
    }

    /// A legacy DB whose relay rows were already dropped once
    /// (`RELAY_ROWS_RESET`), so a schema migration test keeps its rows.
    fn already_reset(c: &Connection) {
        c.execute_batch(&format!(
            "CREATE TABLE IF NOT EXISTS sync_state (key TEXT PRIMARY KEY, value INTEGER NOT NULL);
             INSERT INTO sync_state VALUES ('{RELAY_ROWS_RESET}', 1);"
        ))
        .unwrap();
    }

    /// The first open by this build drops what earlier builds pulled (K
    /// rotation v2, owner decision 2026-12-21; review of the last round of
    /// PR B, I-2, M-1, M-2): the memory rows and skill versions with a relay
    /// `seq` that no queued change names, the held skills and the pull
    /// cursors. What exists only here stays: a row the relay never stored
    /// (`seq` 0, queued or not), the queue and what it names, a harvested
    /// fact still holding its file's text. A harvest link whose fact goes is
    /// removed, and a dropped skill is a tombstone (version 0) the next
    /// apply removes. Once: a row pulled afterwards survives later opens.
    #[test]
    fn the_first_open_drops_the_relay_rows_once_and_keeps_the_unsent_queue() {
        let td = tempfile::tempdir().unwrap();
        let p = td.path().join("knowledge.db");
        let harvested = |origin: &str, id: &str, content: &str| HarvestEntry {
            origin: origin.into(),
            memory_id: id.into(),
            content_hash: content_hash(content),
            status: HarvestStatus::Synced,
        };
        {
            let s = Store::open(&p).unwrap();
            // As an earlier build left it: no reset mark.
            s.conn
                .execute(
                    "DELETE FROM sync_state WHERE key = ?1",
                    params![RELAY_ROWS_RESET],
                )
                .unwrap();
            s.upsert_memory(&Memory {
                seq: 7,
                ..mem("mem_pulled", "planted in plain text")
            })
            .unwrap();
            s.upsert_memory(&Memory {
                seq: 8,
                ..mem("mem_pushed", "pushed, then acked")
            })
            .unwrap();
            let local = mem("mem_local", "not sent yet");
            s.upsert_memory(&local).unwrap();
            s.enqueue(&PendingOp::AddMemory { memory: local }).unwrap();
            // Refused for good, or added with --force: never on the relay.
            s.upsert_memory(&mem("mem_only_here", "refused by the relay for good"))
                .unwrap();
            s.upsert_memory(&Memory {
                seq: 9,
                ..mem("mem_invalidated", "pulled, invalidated here")
            })
            .unwrap();
            s.enqueue(&PendingOp::InvalidateMemory {
                id: "mem_invalidated".into(),
                invalid_at: 5,
                superseded_by: None,
            })
            .unwrap();
            // Harvested here and acked: kept while it holds the file's text.
            s.upsert_memory(&Memory {
                seq: 10,
                ..mem("mem_harvested", "prefers ripgrep")
            })
            .unwrap();
            s.harvest_put(&harvested(
                "claude:a.md",
                "mem_harvested",
                "prefers ripgrep",
            ))
            .unwrap();
            // Its text replaced by a pull since: dropped, its link removed.
            s.upsert_memory(&Memory {
                seq: 11,
                ..mem("mem_rewritten", "the relay's text")
            })
            .unwrap();
            s.harvest_put(&harvested(
                "claude:b.md",
                "mem_rewritten",
                "what the file said",
            ))
            .unwrap();
            s.harvest_put(&HarvestEntry {
                origin: "claude:c.md".into(),
                memory_id: String::new(),
                content_hash: "h".into(),
                status: HarvestStatus::HeldBack,
            })
            .unwrap();
            s.put_skill(&Skill {
                seq: 3,
                ..skill("pulled", 1)
            })
            .unwrap();
            s.put_skill(&skill("written_here", 1)).unwrap();
            let edited = Skill {
                seq: 4,
                ..skill("edited", 2)
            };
            s.put_skill(&edited).unwrap();
            s.enqueue(&PendingOp::PushSkill {
                skill: edited,
                base_version: 1,
            })
            .unwrap();
            s.hold_skill(&HeldSkill {
                scope: Scope::Global,
                project: String::new(),
                name: "held".into(),
                version: 1,
                seq: 4,
                reason: "encrypted field authentication failed".into(),
            })
            .unwrap();
            s.set_state(&memory_cursor_key("ast-a"), 9).unwrap();
            s.set_state(&skill_cursor_key("ast-a"), 4).unwrap();
            assert!(s.cursors_for_kids("ast-a", &["0123abcd".into()]).unwrap());
            s.set_state(&memory_cursor_key("ast-a"), 9).unwrap();
            s.set_state(SYNC_RUNS, 3).unwrap();
        }
        let queued = |s: &Store| {
            s.pending()
                .unwrap()
                .into_iter()
                .map(|(_, op)| op)
                .collect::<Vec<_>>()
        };
        let s = Store::open(&p).unwrap();
        let mut left: Vec<String> = s
            .history_memories()
            .unwrap()
            .into_iter()
            .map(|m| m.id)
            .collect();
        left.sort();
        assert_eq!(
            left,
            [
                "mem_harvested",
                "mem_invalidated",
                "mem_local",
                "mem_only_here"
            ]
        );
        assert_eq!(
            s.local_only_count().unwrap(),
            1,
            "the fact only here stays local only"
        );
        assert!(s.harvest_get("claude:a.md").unwrap().is_some());
        assert!(
            s.harvest_get("claude:b.md").unwrap().is_none(),
            "harvested again as new"
        );
        assert!(s.harvest_get("claude:c.md").unwrap().is_some());
        let skills: Vec<(String, i64, bool)> = s
            .all_skills()
            .unwrap()
            .into_iter()
            .map(|k| (k.name, k.version, k.deleted))
            .collect();
        assert_eq!(
            skills,
            [
                ("edited".to_string(), 2, false),
                ("pulled".to_string(), 0, true),
                ("written_here".to_string(), 1, false),
            ]
        );
        assert!(s.held_skills().unwrap().is_empty());
        assert_eq!(queued(&s).len(), 3, "the unsent queue is kept");
        assert_eq!(s.get_state(&memory_cursor_key("ast-a")).unwrap(), 0);
        assert_eq!(s.get_state(&skill_cursor_key("ast-a")).unwrap(), 0);
        assert_eq!(s.get_state(SYNC_RUNS).unwrap(), 3, "other state kept");
        // The kids seen are forgotten too.
        assert!(s.cursors_for_kids("ast-a", &["0123abcd".into()]).unwrap());
        assert_eq!(s.get_state(RELAY_ROWS_RESET).unwrap(), 1);
        // A pulled version replaces the tombstone.
        crate::memory::sync::apply_pulled_skills(
            &s,
            &[Skill {
                seq: 12,
                ..skill("pulled", 1)
            }],
        )
        .unwrap();
        assert!(
            !s.get_skill(Scope::Global, "", "pulled")
                .unwrap()
                .unwrap()
                .deleted
        );
        // Once: a row pulled afterwards stays across opens.
        s.upsert_memory(&Memory {
            seq: 10,
            ..mem("mem_repulled", "pulled again, sealed")
        })
        .unwrap();
        drop(s);
        let s = Store::open(&p).unwrap();
        assert!(s.get_memory("mem_repulled").unwrap().is_some());
        assert_eq!(s.reset_relay_rows().unwrap(), None);
    }

    /// A queue the reset can't read fails the open with the cause named, and
    /// leaves the store as it was (no mark set).
    #[test]
    fn a_queue_that_doesnt_read_names_why_the_reset_cant_run() {
        let td = tempfile::tempdir().unwrap();
        let p = td.path().join("knowledge.db");
        {
            let s = Store::open(&p).unwrap();
            s.conn
                .execute(
                    "DELETE FROM sync_state WHERE key = ?1",
                    params![RELAY_ROWS_RESET],
                )
                .unwrap();
            s.conn
                .execute("INSERT INTO pending_ops (payload) VALUES ('not an op')", [])
                .unwrap();
        }
        let error = format!("{:#}", Store::open(&p).err().unwrap());
        assert!(
            error.contains("queue of unsent changes doesn't read"),
            "{error}"
        );
    }

    /// A pull's start: a kid the list names for the first time for an
    /// account starts both its cursors over; one seen before, another
    /// account's, or no kid at all changes nothing.
    #[test]
    fn a_newly_listed_kid_starts_the_pull_cursors_over() {
        let s = Store::open_in_memory().unwrap();
        let set = |account: &str| {
            s.set_state(&memory_cursor_key(account), 50).unwrap();
            s.set_state(&skill_cursor_key(account), 20).unwrap();
        };
        let cursors = |account: &str| {
            (
                s.get_state(&memory_cursor_key(account)).unwrap(),
                s.get_state(&skill_cursor_key(account)).unwrap(),
            )
        };
        set("ast-a");
        set("ast-b");
        assert!(!s.cursors_for_kids("ast-a", &[]).unwrap());
        assert_eq!(cursors("ast-a"), (50, 20));
        assert!(s.cursors_for_kids("ast-a", &["0123abcd".into()]).unwrap());
        assert_eq!(cursors("ast-a"), (0, 0));
        set("ast-a");
        assert!(!s.cursors_for_kids("ast-a", &["0123abcd".into()]).unwrap());
        assert_eq!(cursors("ast-a"), (50, 20));
        assert!(
            s.cursors_for_kids("ast-a", &["89abcdef".into(), "0123abcd".into()])
                .unwrap()
        );
        assert_eq!(cursors("ast-a"), (0, 0));
        assert_eq!(cursors("ast-b"), (50, 20), "another account's cursors stay");
    }

    #[test]
    fn concurrent_opens_of_a_legacy_db_all_succeed() {
        // Two atem processes opening a pre-1.1 DB at once: one migrates, the
        // other waits for it and then sees the migrated table.
        for round in 0..5 {
            let td = tempfile::tempdir().unwrap();
            let p = td.path().join("knowledge.db");
            write_legacy_db(&p);
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(4));
            let handles: Vec<_> = (0..4).map(|_| {
                let (p, b) = (p.clone(), barrier.clone());
                std::thread::spawn(move || {
                    b.wait();
                    Store::open(&p).map(|_| ()).map_err(|e| format!("{e:#}"))
                })
            }).collect();
            for h in handles {
                h.join().unwrap().unwrap_or_else(|e| panic!("round {round}: {e}"));
            }
            let s = Store::open(&p).unwrap();
            assert!(!memory_columns(&s.conn).unwrap().iter().any(|x| x == "deleted"));
            assert_eq!(fts_hits(&s, "\"tcp 876\""), vec!["mem_live"]);
        }
    }

    #[test]
    fn fts_update_trigger_is_content_only_and_replaced_on_old_dbs() {
        let td = tempfile::tempdir().unwrap();
        let p = td.path().join("knowledge.db");
        {
            let s = Store::open(&p).unwrap();
            s.upsert_memory(&mem("mem_a", "DialF uses TCP 8765")).unwrap();
            // Simulate a DB made by the first 1.1 build: a trigger on any update.
            s.conn.execute_batch("DROP TRIGGER memories_fts_au;
                CREATE TRIGGER memories_fts_au AFTER UPDATE ON memories BEGIN
                  INSERT INTO memories_fts(memories_fts, rowid, content) VALUES ('delete', old.rowid, old.content);
                  INSERT INTO memories_fts(rowid, content) VALUES (new.rowid, new.content);
                END;").unwrap();
        }
        let s = Store::open(&p).unwrap();
        let sql: String = s.conn.query_row("SELECT sql FROM sqlite_master WHERE type = 'trigger' AND name = 'memories_fts_au'", [], |r| r.get(0)).unwrap();
        assert!(sql.contains("UPDATE OF content"), "{sql}");
        s.set_memory_seq("mem_a", 3).unwrap();
        s.invalidate_memory("mem_a", 5, None).unwrap();
        assert_eq!(fts_hits(&s, "\"8765\""), vec!["mem_a"]);
        s.upsert_memory(&mem("mem_a", "DialF uses TCP 9000")).unwrap();
        assert!(fts_hits(&s, "\"8765\"").is_empty());
        assert_eq!(fts_hits(&s, "\"9000\""), vec!["mem_a"]);
    }

    #[test]
    fn fts_index_follows_inserts_updates_and_deletes() {
        let s = Store::open_in_memory().unwrap();
        s.upsert_memory(&mem("mem_a", "DialF uses TCP 8765")).unwrap();
        assert_eq!(fts_hits(&s, "\"8765\""), vec!["mem_a"]);
        s.upsert_memory(&mem("mem_a", "DialF uses TCP 9000")).unwrap();
        assert!(fts_hits(&s, "\"8765\"").is_empty());
        assert_eq!(fts_hits(&s, "\"9000\""), vec!["mem_a"]);
        s.rewrite_memory_id("mem_a", "mem_b").unwrap();
        assert_eq!(fts_hits(&s, "\"9000\""), vec!["mem_b"]);
        s.mark_memory_deleted("mem_b").unwrap();
        assert!(fts_hits(&s, "\"9000\"").is_empty());
    }

    #[test]
    fn live_means_valid_and_history_keeps_invalid() {
        let s = Store::open_in_memory().unwrap();
        s.upsert_memory(&mem("mem_a", "A")).unwrap();
        let mut b = mem("mem_b", "B");
        b.invalid_at = Some(10);
        b.superseded_by = Some("mem_a".into());
        s.upsert_memory(&b).unwrap();
        s.upsert_memory(&mem("mem_c", "C")).unwrap();
        s.mark_memory_deleted("mem_c").unwrap();
        assert_eq!(ids(s.live_memories().unwrap()), vec!["mem_a"]);
        assert_eq!(ids(s.history_memories().unwrap()), vec!["mem_a", "mem_b"]);
        // An invalid fact is not a dedup target: re-adding it makes a new memory.
        assert!(s.find_live_by_hash(Scope::Global, "", "", &content_hash("B")).unwrap().is_none());
        let c = s.get_memory("mem_c").unwrap().unwrap();
        assert!(c.is_deleted() && c.content.is_empty());
    }

    #[test]
    fn pulled_row_without_invalidation_keeps_a_local_one() {
        let s = Store::open_in_memory().unwrap();
        let mut a = mem("mem_a", "A");
        a.invalid_at = Some(10);
        a.superseded_by = Some("mem_b".into());
        s.upsert_memory(&a).unwrap();
        // The relay hasn't seen the invalidation yet.
        let mut stale = mem("mem_a", "A");
        stale.seq = 9;
        s.upsert_memory(&stale).unwrap();
        let got = s.get_memory("mem_a").unwrap().unwrap();
        assert_eq!((got.invalid_at, got.superseded_by.as_deref(), got.seq), (Some(10), Some("mem_b"), 9));
        // The relay's invalidation wins when it has one.
        let mut server = mem("mem_a", "A");
        server.invalid_at = Some(7);
        server.superseded_by = Some("mem_c".into());
        s.upsert_memory(&server).unwrap();
        let got = s.get_memory("mem_a").unwrap().unwrap();
        assert_eq!((got.invalid_at, got.superseded_by.as_deref()), (Some(7), Some("mem_c")));
    }

    fn mem(id: &str, content: &str) -> Memory {
        Memory {
            id: id.into(), scope: Scope::Global, project: String::new(), machine: String::new(),
            content: content.into(), content_hash: content_hash(content), confidence: "medium".into(),
            source_agent: "cli".into(), source_machine: "m".into(), created_at: 1, seq: 0, ..Default::default()
        }
    }

    fn skill(name: &str, version: i64) -> Skill {
        let mut files = BTreeMap::new();
        files.insert("SKILL.md".to_string(), b"# s".to_vec());
        Skill {
            scope: Scope::Global, project: String::new(), name: name.into(), version,
            content_hash: skill_hash(&files), files,
            source_agent: "cli".into(), source_machine: "m".into(), created_at: 1, deleted: false, seq: 0,
        }
    }

    #[test]
    fn memory_roundtrip_and_live_filter() {
        let s = Store::open_in_memory().unwrap();
        s.upsert_memory(&mem("mem_a", "A")).unwrap();
        s.upsert_memory(&mem("mem_b", "B")).unwrap();
        assert_eq!(s.get_memory("mem_a").unwrap().unwrap().content, "A");
        s.mark_memory_deleted("mem_b").unwrap();
        let b = s.get_memory("mem_b").unwrap().unwrap();
        assert!(b.is_deleted() && b.content.is_empty() && b.content_hash.is_empty());
        assert_eq!(s.live_memories().unwrap().len(), 1);
    }

    #[test]
    fn find_live_by_hash_matches_scope_key() {
        let s = Store::open_in_memory().unwrap();
        s.upsert_memory(&mem("mem_a", "Same Fact")).unwrap();
        let h = content_hash("same  fact");
        assert!(s.find_live_by_hash(Scope::Global, "", "", &h).unwrap().is_some());
        assert!(s.find_live_by_hash(Scope::Project, "", "", &h).unwrap().is_none());
    }

    #[test]
    fn rewrite_id_moves_row_and_harvest_link() {
        let s = Store::open_in_memory().unwrap();
        s.upsert_memory(&mem("mem_a", "A")).unwrap();
        s.harvest_put(&HarvestEntry { origin: "o".into(), memory_id: "mem_a".into(), content_hash: "h".into(), status: HarvestStatus::Synced }).unwrap();
        s.rewrite_memory_id("mem_a", "mem_z").unwrap();
        assert!(s.get_memory("mem_a").unwrap().is_none());
        assert!(s.get_memory("mem_z").unwrap().is_some());
        assert_eq!(s.harvest_get("o").unwrap().unwrap().memory_id, "mem_z");
        s.upsert_memory(&mem("mem_q", "Q")).unwrap();
        s.rewrite_memory_id("mem_q", "mem_z").unwrap(); // target exists → old row dropped
        assert!(s.get_memory("mem_q").unwrap().is_none());
    }

    #[test]
    fn skill_roundtrip() {
        let s = Store::open_in_memory().unwrap();
        s.put_skill(&skill("demo", 1)).unwrap();
        s.put_skill(&skill("demo", 2)).unwrap();
        assert_eq!(s.get_skill(Scope::Global, "", "demo").unwrap().unwrap().version, 2);
        let mut d = skill("gone", 1);
        d.deleted = true;
        s.put_skill(&d).unwrap();
        assert_eq!(s.all_skills().unwrap().len(), 2);
        assert_eq!(s.live_skills().unwrap().len(), 1);
    }

    /// A hash this Atem can't name (well-formed `h1.<kid>.<64 hex>`).
    const UNNAMED: &str = "h1.0123abcd.abababababababababababababababababababababababababababababababab";

    /// Another key's hash, never nameable here.
    const STALE: &str = "h1.89abcdef.cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";

    #[test]
    fn rows_of_an_unnamed_project_move_to_its_name_once_known() {
        let s = Store::open_in_memory().unwrap();
        let fact = Memory { scope: Scope::Project, project: UNNAMED.into(), ..mem("mem_a", "A") };
        s.upsert_memory(&fact).unwrap();
        s.upsert_memory(&Memory { scope: Scope::Project, project: "h1.not-a-hash".into(), ..mem("mem_b", "B") }).unwrap();
        s.upsert_memory(&Memory { scope: Scope::Project, project: STALE.into(), ..mem("mem_c", "C") }).unwrap();
        let at = |version, seq, project: &str| Skill { scope: Scope::Project, project: project.into(), seq, ..skill("ship", version) };
        s.put_skill(&at(3, 9, UNNAMED)).unwrap();
        s.put_skill(&Skill { name: "lint".into(), ..at(2, 4, UNNAMED) }).unwrap();
        // Pushed here meanwhile under the name, at a later version: it stays.
        s.put_skill(&Skill { name: "lint".into(), ..at(5, 0, "github.com/a/b") }).unwrap();
        // Purged since and pulled under the name: the same version, a later seq.
        let purged = Skill { name: "deploy".into(), deleted: true, files: BTreeMap::new(), content_hash: String::new(), ..at(1, 12, "github.com/a/b") };
        s.put_skill(&Skill { name: "deploy".into(), ..at(1, 6, UNNAMED) }).unwrap();
        s.put_skill(&purged).unwrap();
        s.put_skill(&Skill { name: "old".into(), ..at(1, 2, STALE) }).unwrap();
        assert_eq!(s.unresolved_projects().unwrap(), vec![UNNAMED.to_string(), STALE.to_string()], "well-formed hashes only");

        s.resolve_projects(&[(UNNAMED.to_string(), "github.com/a/b".to_string())], &[STALE.to_string()], &[]).unwrap();
        assert_eq!(s.get_memory("mem_a").unwrap().unwrap().project, "github.com/a/b");
        assert_eq!(s.get_memory("mem_c").unwrap().unwrap().project, STALE, "a fact is kept: a migration rewrites it by id");
        assert_eq!(s.get_skill(Scope::Project, "github.com/a/b", "ship").unwrap().unwrap().version, 3);
        assert_eq!(s.get_skill(Scope::Project, "github.com/a/b", "lint").unwrap().unwrap().version, 5);
        assert_eq!(s.get_skill(Scope::Project, "github.com/a/b", "deploy").unwrap().unwrap(), purged, "the purge stays");
        assert!(s.get_skill(Scope::Project, STALE, "old").unwrap().is_none(), "a stale hash's skill is dropped");
        assert!(s.all_skills().unwrap().iter().all(|skill| skill.project == "github.com/a/b"));
        assert_eq!(s.unresolved_projects().unwrap(), vec![STALE.to_string()]);
    }

    /// A hash under a kid this host drops (`ProjectNaming::dropped`): the
    /// facts the relay gave it go too, so the hash leaves
    /// `unresolved_projects` (no hourly directory read for it for good); a
    /// local write still queued stays until it is pushed, and a stale hash
    /// that isn't dropped keeps its facts.
    #[test]
    fn facts_under_a_dropped_hash_go() {
        const DROPPED: &str = "h1.00112233.efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef";
        let s = Store::open_in_memory().unwrap();
        let at = |id: &str, project: &str, seq| Memory { scope: Scope::Project, project: project.into(), seq, ..mem(id, id) };
        s.upsert_memory(&at("mem_pulled", DROPPED, 7)).unwrap();
        s.upsert_memory(&at("mem_queued", DROPPED, 0)).unwrap();
        s.upsert_memory(&at("mem_stale", STALE, 8)).unwrap();
        s.put_skill(&Skill { scope: Scope::Project, project: DROPPED.into(), seq: 9, ..skill("ship", 1) }).unwrap();
        assert_eq!(s.unresolved_projects().unwrap(), vec![DROPPED.to_string(), STALE.to_string()]);
        s.resolve_projects(&[], &[DROPPED.to_string(), STALE.to_string()], &[DROPPED.to_string()]).unwrap();
        assert!(s.get_memory("mem_pulled").unwrap().is_none(), "the relay's fact goes");
        assert!(s.get_memory("mem_queued").unwrap().is_some(), "a queued local write stays until pushed");
        assert!(s.get_memory("mem_stale").unwrap().is_some(), "a stale hash's fact is kept: a migration rewrites it");
        assert!(s.all_skills().unwrap().is_empty());
        s.set_memory_seq("mem_queued", 10).unwrap();
        s.resolve_projects(&[], &[DROPPED.to_string()], &[DROPPED.to_string()]).unwrap();
        assert!(s.get_memory("mem_queued").unwrap().is_none(), "once pushed");
        assert_eq!(s.unresolved_projects().unwrap(), vec![STALE.to_string()]);
    }

    #[test]
    fn pending_queue_is_fifo_and_ackable() {
        let s = Store::open_in_memory().unwrap();
        s.enqueue(&PendingOp::AddMemory { memory: mem("mem_a", "A") }).unwrap();
        s.enqueue(&PendingOp::DeleteMemory { id: "mem_a".into() }).unwrap();
        s.enqueue(&PendingOp::PurgeSkill { scope: Scope::Global, project: String::new(), name: "demo".into(), versions: None }).unwrap();
        let p = s.pending().unwrap();
        assert_eq!(p.len(), 3);
        assert!(p[0].1.is_memory() && p[1].1.is_memory() && !p[2].1.is_memory());
        s.ack(p[0].0).unwrap();
        assert_eq!(s.pending_count().unwrap(), 2);
    }

    fn op_names(ops: &[(i64, PendingOp)]) -> Vec<String> {
        ops.iter().map(|(_, op)| match op {
            PendingOp::AddMemory { memory } => memory.id.clone(),
            PendingOp::DeleteSkill { name, .. } => name.clone(),
            other => panic!("{other:?}"),
        }).collect()
    }

    #[test]
    fn pending_after_reads_one_kind_after_the_cursor() {
        let s = Store::open_in_memory().unwrap();
        let add = |id: &str| PendingOp::AddMemory { memory: mem(id, id) };
        let del = |name: &str| PendingOp::DeleteSkill { scope: Scope::Global, project: String::new(), name: name.into() };
        for op in [add("mem_1"), del("s1"), add("mem_2"), add("mem_3"), del("s2"), add("mem_4")] {
            s.enqueue(&op).unwrap();
        }
        let first = s.pending_after(i64::MIN, true, 2).unwrap();
        assert_eq!(op_names(&first), ["mem_1", "mem_2"]);
        // The next read sees what changed since: a queued op rewritten, one queued.
        let n3 = s.pending().unwrap()[3].0;
        s.replace_pending(n3, &add("mem_3b")).unwrap();
        s.enqueue(&add("mem_5")).unwrap();
        assert_eq!(op_names(&s.pending_after(first[1].0, true, 10).unwrap()), ["mem_3b", "mem_4", "mem_5"]);
        assert_eq!(op_names(&s.pending_after(i64::MIN, false, 10).unwrap()), ["s1", "s2"]);
        assert!(s.pending_after(s.pending().unwrap().last().unwrap().0, true, 10).unwrap().is_empty());
        // By `n`, until it is acked.
        let (n, op) = first[0].clone();
        assert_eq!(s.pending_op(n).unwrap(), Some(op));
        s.ack(n).unwrap();
        assert_eq!(s.pending_op(n).unwrap(), None);
    }

    #[test]
    fn a_rewrite_finds_queued_ops_whose_ids_need_escaping() {
        let s = Store::open_in_memory().unwrap();
        let old = "mem_\"q\\\u{1}é"; // a quote, a backslash, a control character, non-ASCII
        s.upsert_memory(&mem(old, "A")).unwrap();
        let other = mem("mem_z", old); // names `old` in its text only: left alone
        for op in [
            PendingOp::InvalidateMemory { id: old.into(), invalid_at: 5, superseded_by: Some("mem_x".into()) },
            PendingOp::InvalidateMemory { id: "mem_y".into(), invalid_at: 6, superseded_by: Some(old.into()) },
            PendingOp::DeleteMemory { id: old.into() },
            PendingOp::AddMemory { memory: other.clone() },
        ] {
            s.enqueue(&op).unwrap();
        }
        s.rewrite_memory_id(old, "mem_new").unwrap();
        let ops: Vec<PendingOp> = s.pending().unwrap().into_iter().map(|(_, op)| op).collect();
        assert_eq!(ops, vec![
            PendingOp::InvalidateMemory { id: "mem_new".into(), invalid_at: 5, superseded_by: Some("mem_x".into()) },
            PendingOp::InvalidateMemory { id: "mem_y".into(), invalid_at: 6, superseded_by: Some("mem_new".into()) },
            PendingOp::DeleteMemory { id: "mem_new".into() },
            PendingOp::AddMemory { memory: other },
        ]);
    }

    #[test]
    fn cursor_keys_are_per_account() {
        assert_eq!(memory_cursor_key("astation-a"), "memory_cursor:astation-a");
        assert_eq!(skill_cursor_key("astation-a"), "skill_cursor:astation-a");
        let s = Store::open_in_memory().unwrap();
        s.set_state(&memory_cursor_key("astation-a"), 42).unwrap();
        s.set_state(MEMORY_CURSOR, 99).unwrap(); // legacy, unkeyed
        assert_eq!(s.get_state(&memory_cursor_key("astation-b")).unwrap(), 0);
        assert_eq!(s.get_state(&memory_cursor_key("astation-a")).unwrap(), 42);
    }

    #[test]
    fn state_defaults_to_zero() {
        let s = Store::open_in_memory().unwrap();
        assert_eq!(s.get_state(MEMORY_CURSOR).unwrap(), 0);
        s.set_state(MEMORY_CURSOR, 42).unwrap();
        s.set_state(MEMORY_CURSOR, 43).unwrap();
        assert_eq!(s.get_state(MEMORY_CURSOR).unwrap(), 43);
    }

    #[test]
    fn harvest_map_prefix_and_counts() {
        let s = Store::open_in_memory().unwrap();
        for (o, st) in [("m:/d/a.md", HarvestStatus::Synced), ("m:/d/b.md", HarvestStatus::HeldBack), ("m:/d2/c.md", HarvestStatus::Synced)] {
            s.harvest_put(&HarvestEntry { origin: o.into(), memory_id: "x".into(), content_hash: "h".into(), status: st }).unwrap();
        }
        assert_eq!(s.harvest_with_prefix("m:/d/").unwrap().len(), 2);
        assert_eq!(s.held_back_count().unwrap(), 1);
        let linked: Vec<String> = s.harvest_entries_for_memory("x").unwrap().into_iter().map(|e| e.origin).collect();
        assert_eq!(linked, vec!["m:/d/a.md", "m:/d/b.md", "m:/d2/c.md"]);
        assert!(s.harvest_entries_for_memory("nope").unwrap().is_empty());
        s.harvest_remove("m:/d/a.md").unwrap();
        assert!(s.harvest_get("m:/d/a.md").unwrap().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn db_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let td = tempfile::tempdir().unwrap();
        let p = td.path().join("sub/knowledge.db");
        Store::open(&p).unwrap();
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn db_file_created_private_even_with_permissive_umask() {
        use std::os::unix::fs::PermissionsExt;

        // Fresh path: the file doesn't exist yet, so open() must create it
        // 0600 from the start (no window at a default/permissive umask).
        let td = tempfile::tempdir().unwrap();
        let fresh = td.path().join("fresh/knowledge.db");
        Store::open(&fresh).unwrap();
        assert_eq!(std::fs::metadata(&fresh).unwrap().permissions().mode() & 0o777, 0o600);

        // Pre-existing file created with a permissive mode (simulating an
        // older atem version or a permissive umask): open() must still
        // tighten it to 0600.
        let td2 = tempfile::tempdir().unwrap();
        let existing = td2.path().join("knowledge.db");
        std::fs::write(&existing, b"").unwrap();
        std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o644)).unwrap();
        Store::open(&existing).unwrap();
        assert_eq!(std::fs::metadata(&existing).unwrap().permissions().mode() & 0o777, 0o600);
    }

    fn q(text: &str) -> SearchQuery {
        SearchQuery { text: text.into(), limit: 20, ..Default::default() }
    }

    fn search_ids(s: &Store, query: &SearchQuery) -> Vec<String> {
        s.search_memories(query).unwrap().into_iter().map(|m| m.id).collect()
    }

    #[test]
    fn search_ranks_with_bm25_and_matches_cjk() {
        let s = Store::open_in_memory().unwrap();
        s.upsert_memory(&mem("mem_once", "DialF listens on TCP 8765")).unwrap();
        s.upsert_memory(&mem("mem_many", "tcp tcp tcp port notes")).unwrap();
        s.upsert_memory(&mem("mem_cjk", "服务器端口是八七六五")).unwrap();
        s.upsert_memory(&mem("mem_pnpm", "Use pnpm not npm")).unwrap();
        assert_eq!(search_ids(&s, &q("tcp")), vec!["mem_many", "mem_once"]);
        assert_eq!(search_ids(&s, &q("TCP 87")), vec!["mem_once"]);
        assert_eq!(search_ids(&s, &q("端口是")), vec!["mem_cjk"]);
        // Shorter than a trigram: substring fallback.
        assert_eq!(search_ids(&s, &q("端口")), vec!["mem_cjk"]);
        assert_eq!(search_ids(&s, &q("pn")), vec!["mem_pnpm"]);
        // FTS5 syntax in the query is just text.
        assert!(search_ids(&s, &q("a\"b OR c*")).is_empty());
        // An FTS5 operator word is matched as text (case-insensitive), not parsed.
        // ("notes" in mem_many also contains the trigram text "not".)
        let mut not = search_ids(&s, &q("NOT"));
        not.sort();
        assert_eq!(not, vec!["mem_many", "mem_pnpm"]);
        assert!(search_ids(&s, &q("  ")).is_empty());
        let mut one = q("tcp");
        one.limit = 1;
        assert_eq!(search_ids(&s, &one), vec!["mem_many"]);
    }

    #[test]
    fn search_filters_validity_scope_and_project() {
        let s = Store::open_in_memory().unwrap();
        let mut old = mem("mem_old", "port 8765");
        old.invalid_at = Some(5);
        s.upsert_memory(&old).unwrap();
        let mut proj = mem("mem_proj", "port 9000");
        proj.scope = Scope::Project;
        proj.project = "github.com/acme/dialf".into();
        s.upsert_memory(&proj).unwrap();
        s.upsert_memory(&mem("mem_gone", "port 1234")).unwrap();
        s.mark_memory_deleted("mem_gone").unwrap();
        assert_eq!(search_ids(&s, &q("port")), vec!["mem_proj"]);
        let mut hist = q("port");
        hist.history = true;
        let mut got = search_ids(&s, &hist);
        got.sort();
        assert_eq!(got, vec!["mem_old", "mem_proj"]);
        let mut scoped = q("port");
        scoped.scope = Some(Scope::Global);
        assert!(search_ids(&s, &scoped).is_empty());
        let mut other = q("port");
        other.project = Some("github.com/acme/other".into());
        assert!(search_ids(&s, &other).is_empty());
        let mut mine = q("po");
        mine.project = Some("github.com/acme/dialf".into());
        assert_eq!(search_ids(&s, &mine), vec!["mem_proj"]);
    }

    #[test]
    fn like_fallback_escapes_wildcards() {
        let s = Store::open_in_memory().unwrap();
        s.upsert_memory(&mem("mem_pct", "5% off")).unwrap();
        s.upsert_memory(&mem("mem_num", "50 users")).unwrap();
        s.upsert_memory(&mem("mem_us", "a_b")).unwrap();
        assert_eq!(search_ids(&s, &q("5%")), vec!["mem_pct"]);
        assert_eq!(search_ids(&s, &q("_")), vec!["mem_us"]);
        assert_eq!(like_pattern("a%b_c\\"), "%a\\%b\\_c\\\\%");
        assert_eq!(fts_phrase("say \"hi\""), "\"say \"\"hi\"\"\"");
    }

}
