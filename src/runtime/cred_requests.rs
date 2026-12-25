//! The requests for access to a credential (designs/credentials.md
//! "Requests") as the runtime's store keeps them: one while it is open, with
//! who had its hint, and what the owner denied a session while it runs.
//! `cred_requests_pass.rs` says when each comes and goes.
use anyhow::{Result, anyhow};
use atem_client::credentials::CredRequest;
use rusqlite::{Connection, params};

pub(crate) const TABLES: &str = "
    CREATE TABLE IF NOT EXISTS cred_requests(
        id TEXT PRIMARY KEY, request TEXT NOT NULL, hinted TEXT NOT NULL DEFAULT '[]'
    ) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS cred_denials(
        session_id TEXT NOT NULL, ref TEXT NOT NULL COLLATE NOCASE,
        PRIMARY KEY(session_id, ref)
    ) WITHOUT ROWID;";

/// One open request.
pub struct Open {
    pub request: CredRequest,
    /// The custodians whose hint of it the relay acknowledged.
    pub hinted: Vec<String>,
}

/// The open requests, oldest first.
pub fn open(db: &Connection) -> Result<Vec<Open>> {
    let mut q = db.prepare_cached("SELECT request, hinted FROM cred_requests")?;
    let rows = q.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
    let mut open = Vec::new();
    for row in rows {
        let (request, hinted) = row?;
        let request = CredRequest::from_json(&serde_json::from_str(&request)?)
            .map_err(|refusal| anyhow!("a kept access request: {refusal}"))?;
        let hinted = serde_json::from_str(&hinted)?;
        open.push(Open { request, hinted });
    }
    open.sort_by_key(|open| open.request.created_at);
    Ok(open)
}

pub fn add(db: &Connection, request: &CredRequest) -> Result<()> {
    db.execute(
        "INSERT INTO cred_requests(id, request) VALUES(?1, ?2)",
        params![request.request_id, request.to_json().to_string()],
    )?;
    Ok(())
}

pub fn set_hinted(db: &Connection, id: &str, custodians: &[String]) -> Result<()> {
    db.execute(
        "UPDATE cred_requests SET hinted=?2 WHERE id=?1",
        params![id, serde_json::to_string(custodians)?],
    )?;
    Ok(())
}

pub fn remove(db: &Connection, id: &str) -> Result<()> {
    db.execute("DELETE FROM cred_requests WHERE id=?1", [id])?;
    Ok(())
}

/// The owner denied session `sid` `reference`.
pub fn deny(db: &Connection, sid: &str, reference: &str) -> Result<()> {
    db.execute(
        "INSERT OR IGNORE INTO cred_denials(session_id, ref) VALUES(?1, ?2)",
        params![sid, reference],
    )?;
    Ok(())
}

/// What the owner denied session `sid`.
pub fn denied(db: &Connection, sid: &str) -> Result<Vec<String>> {
    let mut q = db.prepare_cached("SELECT ref FROM cred_denials WHERE session_id=?1")?;
    let refs = q.query_map([sid], |r| r.get(0))?;
    Ok(refs.collect::<Result<_, _>>()?)
}

/// Forgets what was denied to the sessions that don't run any more.
pub fn forget_denied(db: &Connection, runs: impl Fn(&str) -> bool) -> Result<()> {
    let mut q = db.prepare_cached("SELECT DISTINCT session_id FROM cred_denials")?;
    let sessions: Vec<String> = q.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
    for sid in sessions.iter().filter(|sid| !runs(sid)) {
        db.execute("DELETE FROM cred_denials WHERE session_id=?1", [sid])?;
    }
    Ok(())
}
