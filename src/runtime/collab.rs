//! The tasks this host's agents and its owner send with `atem message`
//! (designs/messages-and-tasks.md): the durable outbox, the limits, and what
//! an agent reads of a task.

#[path = "collab_results.rs"]
pub mod results;

use super::collab_context::ContextSpec;
use super::host_work::{State, Store, WorkRecord};
use anyhow::{Result, anyhow, bail};
use atem_client::host_mail::{HostRef, ItemRequest, SealedTarget};
use atem_client::session::{
    framing::{Closing, Header, Screenshot, Snapshots, TaskPrompt},
    host_work::{ContextKind, ContextSnapshot, HostTarget, WorkTask},
    items::{Aim, Reason, Receipt, Target},
    wire::MAX_PROMPT_BYTES,
};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};

/// The limits on what an agent sends (designs/messages-and-tasks.md §13):
/// the items of one session in an hour, and those of one workflow, sent from
/// this host and taken by it from other hosts.
#[derive(Clone, Copy)]
pub struct Limits {
    pub per_hour: u32,
    pub per_workflow: u32,
}

/// The limits every host runs with (built in: no setting).
pub const LIMITS: Limits = Limits {
    per_hour: 30,
    per_workflow: 8,
};

/// `atem message send --task`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendRequest {
    /// The address (designs/messages-and-tasks.md §3).
    pub to: String,
    pub text: String,
    #[serde(default)]
    pub memory: Vec<String>,
    #[serde(default)]
    pub vault: Vec<String>,
    pub expires_ms: u64,
}

/// `atem message reply`: `id` is the task's id or a start of it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplyRequest {
    pub id: String,
    pub text: String,
    #[serde(default)]
    pub memory: Vec<String>,
    #[serde(default)]
    pub vault: Vec<String>,
}

/// What `atem message directory` prints: this host's projects, and the
/// agents on it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Directory {
    pub host_id: String,
    pub projects: Vec<DirectoryProject>,
    pub agents: Vec<DirectoryAgent>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryProject {
    pub address: String,
    pub messaging: bool,
    pub hosts: Vec<String>,
    /// Its repos' keys; none while its document isn't read on this host.
    pub repos: Option<Vec<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryAgent {
    pub session_id: String,
    /// The address of the project it belongs to.
    pub project: Option<String>,
    /// Its workspace's repo key.
    pub repo: Option<String>,
}

/// A task sent from this host, as the outbox keeps it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Sent {
    pub task_id: String,
    pub workflow_id: String,
    pub project_id: String,
    /// The host it goes to, this one included.
    pub host_id: String,
    pub host_trust_gen: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    /// The session that sent it; none from the owner's terminal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<results::Origin>,
    pub created_at: u64,
    pub expires_at: u64,
    pub text: String,
    /// What its context is published from, until it is.
    pub specs: Vec<ContextSpec>,
    /// Its context as published and read back.
    pub context: Vec<ContextSnapshot>,
}

impl Sent {
    /// The session that sent it, if one did.
    pub fn sender_session(&self) -> Option<&str> {
        self.origin.as_ref().map(|o| o.target.session_id.as_str())
    }

    pub fn to(&self) -> HostRef {
        HostRef {
            host_id: self.host_id.clone(),
            host_trust_gen: self.host_trust_gen,
        }
    }

    /// The task its host of `account` takes.
    pub fn task(&self, account: &str) -> Result<WorkTask> {
        let host = HostTarget {
            account_id: account.to_owned(),
            atem_device_id: self.host_id.clone(),
            host_trust_gen: self.host_trust_gen,
        };
        let aim = Aim::Project {
            project_id: self.project_id.clone(),
            repo: self.repo.clone(),
            session: self.session.clone(),
        };
        Ok(WorkTask {
            task_id: self.task_id.clone(),
            workflow_id: self.workflow_id.clone(),
            target: Target::new(host, aim).map_err(|part| anyhow!("invalid target ({part})"))?,
            expires_at: self.expires_at,
            prompt: self.text.clone(),
            context: self.context.clone(),
            attachments: vec![],
            mark: None,
        })
    }

    /// What another host's envelope carries of it.
    pub fn request(&self) -> ItemRequest {
        ItemRequest {
            target: SealedTarget {
                repo: self.repo.clone(),
                session: self.session.clone(),
            },
            workflow_id: self.workflow_id.clone(),
            from_session: self.sender_session().map(str::to_owned),
            text: self.text.clone(),
            context: self.context.clone(),
            reply_to: None,
        }
    }

    /// Drops its text and its context's (`Store::drop_payloads`).
    pub fn drop_payload(&mut self) {
        self.text.clear();
        for spec in &mut self.specs {
            spec.drop_payload();
        }
        super::host_work::drop_context(&mut self.context);
    }
}

/// An hour row's window: the rolling hour after its item.
const HOUR_MS: u64 = 3_600_000;

/// A workflow's row lasts two days from the latest item it counted: no
/// item lives longer than a day, and a turn one of them started may
/// outlast it. After that, nothing can send under the workflow any more.
const WORKFLOW_WINDOW_MS: u64 = 2 * atem_client::session::host_work::MAX_LIFETIME_MS;

/// Counts `amount` items in the row of `key` whose window starts at
/// `window`.
fn count(
    tx: &Transaction<'_>,
    key: &str,
    window: u64,
    amount: u32,
    limit: u32,
    detail: &str,
) -> Result<()> {
    let previous: u32 = tx
        .query_row(
            "SELECT count FROM counters WHERE key=?1 AND window_start_ms=?2",
            params![key, window],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(0);
    if previous.checked_add(amount).is_none_or(|n| n > limit) {
        bail!("limit: {limit} {detail}");
    }
    tx.execute(
        "INSERT INTO counters(key,window_start_ms,count) VALUES(?1,?2,?3)
        ON CONFLICT(key,window_start_ms) DO UPDATE SET count=excluded.count",
        params![key, window, previous + amount],
    )?;
    Ok(())
}

/// Counts `amount` items of a workflow (`key`): one row for the whole
/// workflow, whose window starts at the latest item it counted (`now`;
/// never moved back by one accepted late).
fn count_workflow(
    tx: &Transaction<'_>,
    key: &str,
    now: u64,
    amount: u32,
    limit: u32,
) -> Result<()> {
    let (previous, since): (u32, u64) = tx.query_row(
        "SELECT coalesce(sum(count),0),coalesce(max(window_start_ms),0) FROM counters WHERE key=?1",
        [key],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    if previous.checked_add(amount).is_none_or(|n| n > limit) {
        bail!("limit: {limit} items per workflow");
    }
    tx.execute("DELETE FROM counters WHERE key=?1", [key])?;
    tx.execute(
        "INSERT INTO counters(key,window_start_ms,count) VALUES(?1,?2,?3)",
        params![key, since.max(now), previous + amount],
    )?;
    Ok(())
}

/// Counts one item session `from` sends.
pub(super) fn count_send(
    tx: &Transaction<'_>,
    config: &Limits,
    from: &str,
    workflow: &str,
    now: u64,
) -> Result<()> {
    prune_counters(tx, now)?;
    // Rolling hourly windows avoid a double burst at a clock-hour boundary.
    let total: u32 = tx.query_row(
        "SELECT coalesce(sum(count),0) FROM counters WHERE key=?1 AND window_start_ms>?2",
        params![format!("hour:{from}"), now.saturating_sub(HOUR_MS)],
        |r| r.get(0),
    )?;
    if total >= config.per_hour {
        bail!("limit: {} items per hour", config.per_hour);
    }
    count_workflow(tx, &format!("send:{workflow}"), now, 1, config.per_workflow)?;
    count(
        tx,
        &format!("hour:{from}"),
        now,
        1,
        config.per_hour,
        "items per hour",
    )
}

/// Counts one item taken from another host.
pub(super) fn count_received(
    tx: &Transaction<'_>,
    config: &Limits,
    workflow: &str,
    now: u64,
) -> Result<()> {
    count_workflow(
        tx,
        &format!("receive:{workflow}"),
        now,
        1,
        config.per_workflow,
    )
}

/// Removes the counter rows whose window has passed: an
/// hour row an hour after its item, a workflow's row two days after its
/// latest one. Deletes nothing (and writes nothing) when none has.
pub(super) fn prune_counters(db: &rusqlite::Connection, now: u64) -> Result<()> {
    db.execute(
        "DELETE FROM counters WHERE window_start_ms <=
        CASE WHEN key LIKE 'hour:%' THEN ?1 ELSE ?2 END",
        params![
            now.saturating_sub(HOUR_MS),
            now.saturating_sub(WORKFLOW_WINDOW_MS)
        ],
    )?;
    Ok(())
}

/// Would one more item fit the sender's limits? Nothing is recorded: the
/// counting transaction is dropped, which rolls it back. A send with context
/// is counted only when it is accepted, after publication, so the ones still
/// `publishing` count here for the sender and for the workflow: a loop of
/// them is refused at send, not left to queue up and publish.
pub(super) fn check_send(
    store: &Store,
    config: &Limits,
    from: &str,
    workflow: &str,
    now: u64,
) -> Result<()> {
    let tx = store.db.unchecked_transaction()?;
    let in_flight = |field: &str, value: &str| -> Result<u32> {
        Ok(tx.query_row(
            &format!(
                "SELECT count(*) FROM outbox WHERE publishing
                AND json_extract(record,'$.{field}')=?1"
            ),
            [value],
            |r| r.get(0),
        )?)
    };
    let (sender, flow) = (
        in_flight("origin.target.session_id", from)?,
        in_flight("workflow_id", workflow)?,
    );
    count(&tx, &format!("hour:{from}"), now, sender, u32::MAX, "")?;
    count_workflow(&tx, &format!("send:{workflow}"), now, flow, u32::MAX)?;
    count_send(&tx, config, from, workflow, now)
}

const TASK_TOO_LARGE: &str = "the prompt with its context is over 32 KiB";
const TASK_CONTROL_CHARACTERS: &str = "context has control characters";
const TASK_TOO_MANY_SNAPSHOTS: &str = "at most 8 context snapshots";
const TASK_INVALID: &str = "the task is not valid";

/// Why something is refused for good: never tried again. An item that ends
/// with it is Cancelled for the reason.
#[derive(Debug)]
pub(in crate::runtime) struct ForGood(pub String, pub Reason);

impl std::fmt::Display for ForGood {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ForGood {}

/// A reply delivered into the session that sent the task, as data: what
/// Atem's first line says of it, read when it is dispatched from the reply it
/// carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Delivered {
    /// The reply to `task_id` by `from_session`, on this host.
    Result {
        task_id: String,
        from_session: String,
    },
    /// Another host's reply to `task_id`, which this session sent there:
    /// `sender` is that host's principal, `host:<host_id>`.
    HostResult { task_id: String, sender: String },
}

/// What the agent reads for `record` (host-work-v1 §4 "Rendering"): Atem's
/// lines, built from the records only, and the sender's text, mark and
/// context in counted blocks, then its verified `screenshots`. A delivered
/// reply is the result of the task the session sent, as data, with no closing
/// line; anything else is a task from the record's principal, one sent from
/// this host with how to answer it.
pub(super) fn task_prompt<'a>(
    record: &'a WorkRecord,
    delivered: Option<&'a Delivered>,
    screenshots: &'a [Screenshot<'a>],
) -> TaskPrompt<'a> {
    let task = &record.task;
    let local = record.principal == "local";
    let header = match delivered {
        Some(Delivered::Result {
            task_id,
            from_session,
        }) => Header::Result {
            task_id,
            sender: "local",
            session: from_session,
        },
        Some(Delivered::HostResult { task_id, sender }) => Header::HostResult { task_id, sender },
        None => Header::Task {
            task_id: &task.task_id,
            workflow_id: &task.workflow_id,
            sender: &record.principal,
            session: record.from_session.as_deref().filter(|_| local),
        },
    };
    TaskPrompt {
        header,
        text: &task.prompt,
        mark: task.mark.as_ref(),
        context: &task.context,
        // A local task's context and a local reply's were read back by this
        // runtime itself (a memory after publishing it, a vault entry twice);
        // a remote sender's are its own claim, whose text matches the digest
        // it gave, and so are another host's reply's, though its delivery
        // record is `local`.
        snapshots: if local && !matches!(delivered, Some(Delivered::HostResult { .. })) {
            Snapshots::ReadBack
        } else {
            Snapshots::FromSender
        },
        screenshots,
        closing: (local && delivered.is_none()).then_some(Closing::Answer {
            task_id: &task.task_id,
        }),
    }
}

/// Why a task sent from this host could never be dispatched (the shared
/// `WorkTask` bounds: the framed prompt within 32 KiB, no control characters
/// other than newline and tab), so it is refused before anything is counted
/// or stored.
pub(super) fn task_problem(task: &WorkTask) -> Option<&'static str> {
    // A reply may be its context alone.
    let blank = task.prompt.trim().is_empty() && !task.context.is_empty();
    let probe = blank.then(|| WorkTask {
        prompt: "context".into(),
        ..task.clone()
    });
    let task = probe.as_ref().unwrap_or(task);
    if task.valid(task.target.host()) {
        return None;
    }
    let control = |text: &str| {
        text.chars()
            .any(|c| c.is_control() && c != '\n' && c != '\t')
    };
    Some(
        if control(&task.prompt) || task.context.iter().any(|c| control(&c.text)) {
            TASK_CONTROL_CHARACTERS
        } else if task.checked_len() > MAX_PROMPT_BYTES {
            TASK_TOO_LARGE
        } else if task.context.len() > 8 {
            TASK_TOO_MANY_SNAPSHOTS
        } else {
            TASK_INVALID
        },
    )
}

/// One item as `atem message status` shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemView {
    pub task_id: String,
    pub workflow_id: String,
    pub host_id: String,
    /// The agent it runs on, when that is on this host.
    pub session_id: Option<String>,
    pub status: String,
    pub reason: Option<String>,
    pub reply: Option<ReplyView>,
}

impl ItemView {
    /// Its status, and its reason in brackets.
    pub fn state(&self) -> String {
        match &self.reason {
            Some(reason) => format!("{} ({reason})", self.status),
            None => self.status.clone(),
        }
    }
}

/// An item's answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplyView {
    pub result_id: String,
    pub state: results::ReplyState,
    /// Why it isn't submitted.
    pub detail: String,
    pub text: String,
    /// The context it carries once published.
    pub context: Vec<ContextReference>,
    /// Its text is no longer kept; its context references still are.
    pub dropped: bool,
}

/// One piece of an answer's context, by reference.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextReference {
    pub kind: ContextKind,
    pub id: String,
    pub version: u64,
    pub digest: String,
}

/// `context` by reference, as a view shows it.
fn references(context: &[ContextSnapshot]) -> Vec<ContextReference> {
    context
        .iter()
        .map(|c| ContextReference {
            kind: c.kind,
            id: c.id.clone(),
            version: c.version,
            digest: c.digest.clone(),
        })
        .collect()
}

// The outbox: one row per item this host sent. `status`, `reason` and `n` are
// this host's own record of an item on another host (Sent, Relayed, a
// Cancelled it recorded itself, or the newest receipt's); an item of this
// host's has none there once accepted: its task's row has its status.

/// `sent`'s row, Sent; `publishing`: its context still is. In the caller's
/// transaction.
pub(super) fn record(tx: &Transaction<'_>, sent: &Sent, publishing: bool) -> Result<()> {
    if super::host_work::open_records(tx, "outbox")? >= super::host_work::MAX_RECORDS {
        bail!("outbox capacity reached");
    }
    tx.execute(
        "INSERT INTO outbox(id,record,status,at_ms,publishing,created_ms)
        VALUES(?1,?2,'sent',?3,?4,?3)",
        params![
            sent.task_id,
            serde_json::to_string(sent)?,
            sent.created_at,
            publishing
        ],
    )?;
    Ok(())
}

/// `sent` accepted, its context as frozen; `own`: a task of this host's,
/// which has its status from here on.
pub(super) fn accepted(tx: &Transaction<'_>, sent: &Sent, own: bool) -> Result<()> {
    tx.execute(
        "UPDATE outbox SET record=?2,publishing=0,status=CASE WHEN ?3 THEN NULL ELSE status END
        WHERE id=?1",
        params![sent.task_id, serde_json::to_string(sent)?, own],
    )?;
    Ok(())
}

/// The items whose context is due for a publication attempt, oldest first,
/// with their attempts so far.
pub(super) fn context_due(store: &Store, now: u64) -> Result<Vec<(Sent, u32)>> {
    let mut q = store.db.prepare(
        "SELECT record,attempts FROM outbox
        WHERE publishing AND next_try_ms<=?1 ORDER BY created_ms LIMIT 16",
    )?;
    q.query_map([now], |r| Ok((r.get::<_, String>(0)?, r.get::<_, u32>(1)?)))?
        .map(|r| {
            let (record, attempts) = r?;
            Ok((serde_json::from_str(&record)?, attempts))
        })
        .collect()
}

/// The publication of `id`'s context failed for now: tried again at
/// `retry`.
pub(super) fn publication_failed(store: &Store, id: &str, retry: u64) -> Result<()> {
    store.db.execute(
        "UPDATE outbox SET next_try_ms=?2,attempts=attempts+1 WHERE id=?1",
        params![id, retry],
    )?;
    Ok(())
}

/// Station holds `id`'s envelope (its `mailbox_stored`): Relayed, `<host> is
/// offline` unless its host is `online`. Nothing once a receipt came or this
/// host ended the item itself (designs/messages-and-tasks.md §7).
pub(super) fn relayed(tx: &Transaction<'_>, id: &str, online: bool) -> Result<()> {
    let Some(row) = sent(tx, id)? else {
        return Ok(());
    };
    let reason = (!online).then_some(Reason::HostOffline {
        host: row.sent.host_id,
    });
    tx.execute(
        "UPDATE outbox SET status='relayed',reason=?2,at_ms=?3
        WHERE id=?1 AND n=0 AND status IN ('sent','relayed')",
        params![id, reason.map(|r| r.as_text()), now_ms()],
    )?;
    Ok(())
}

/// `receipt` of an item this host sent: kept when its `n` is higher than the
/// one held (§7), over what this host recorded itself. Whether it was.
pub(super) fn received(tx: &Transaction<'_>, receipt: &Receipt) -> Result<bool> {
    let held: Option<u64> = tx
        .query_row("SELECT n FROM outbox WHERE id=?1", [receipt.id()], |r| {
            r.get(0)
        })
        .optional()?;
    if !held.is_some_and(|held| atem_client::session::items::replaces(receipt.n(), held)) {
        return Ok(false);
    }
    tx.execute(
        "UPDATE outbox SET status=?2,reason=?3,n=?4,at_ms=?5 WHERE id=?1",
        params![
            receipt.id(),
            receipt.status().as_str(),
            receipt.reason().map(Reason::as_text),
            receipt.n(),
            receipt.at()
        ],
    )?;
    Ok(true)
}

/// This host ends an item it sent, for the Cancelled `reason`, unless it is
/// finished: whether it did.
pub(super) fn cancelled(tx: &Transaction<'_>, id: &str, reason: &Reason) -> Result<bool> {
    Ok(tx.execute(
        "UPDATE outbox SET status='cancelled',reason=?2,at_ms=?3,publishing=0
        WHERE id=?1 AND status NOT IN ('completed','cancelled')",
        params![id, reason.as_text(), now_ms()],
    )? == 1)
}

fn now_ms() -> u64 {
    crate::session_protocol::membership::host_now().wall_ms
}

/// An item this host sent, as its outbox has it.
pub(super) struct SentRow {
    pub sent: Sent,
    /// None for a task of this host's own, once accepted.
    pub state: Option<State>,
    /// Its context is still being published.
    pub publishing: bool,
}

fn sent_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<(String, Option<State>, bool)> {
    let state = match r.get_ref(1)? {
        rusqlite::types::ValueRef::Null => None,
        _ => Some(State::read(r, 1)?),
    };
    Ok((r.get(0)?, state, r.get(5)?))
}

const SENT: &str = "SELECT record,status,reason,n,at_ms,publishing FROM outbox";

/// The item `id` this host sent.
pub(super) fn sent(db: &rusqlite::Connection, id: &str) -> Result<Option<SentRow>> {
    db.query_row(&format!("{SENT} WHERE id=?1"), [id], sent_row)
        .optional()?
        .map(|(record, state, publishing)| {
            Ok(SentRow {
                sent: serde_json::from_str(&record)?,
                state,
                publishing,
            })
        })
        .transpose()
}

/// The items this host sent that aren't finished, those of its own tasks
/// apart.
pub(super) fn unfinished(db: &rusqlite::Connection) -> Result<Vec<Sent>> {
    let mut q = db.prepare(
        "SELECT record FROM outbox
        WHERE status IN ('sent','relayed','delivered','consumed','working','paused')",
    )?;
    q.query_map([], |r| r.get::<_, String>(0))?
        .map(|r| Ok(serde_json::from_str(&r?)?))
        .collect()
}

/// The id of the one item this host knows whose id is `id` or starts with it
/// (at least 8 characters; designs/messages-and-tasks.md §14): one it sent,
/// or one it runs.
pub(super) fn item_id(db: &rusqlite::Connection, id: &str) -> Result<String> {
    if id.len() < 8 || !id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
        bail!("an ID is an item's id, or its first 8 or more characters");
    }
    let start = id.to_ascii_lowercase();
    let mut q = db.prepare(
        "SELECT id FROM outbox WHERE id>=?1 AND id<?2
        UNION SELECT id FROM work WHERE id>=?1 AND id<?2 ORDER BY 1 LIMIT 9",
    )?;
    let mut found: Vec<String> = q
        .query_map([&start, &format!("{start}~")], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    match found.len() {
        0 => bail!("not found: {id}"),
        1 => Ok(found.remove(0)),
        _ => bail!("{id} is the start of several items: {}", found.join(", ")),
    }
}

/// The item `id` ([`item_id`]'s): what this host sent, or runs. `me` is this
/// host's id; `scope` the calling session, which sees what it sent and what
/// was sent to it.
pub(super) fn view(store: &Store, id: &str, me: &str, scope: Option<&str>) -> Result<ItemView> {
    let sent = sent(&store.db, id)?;
    let work = store.work(id)?;
    if let Some(scope) = scope
        && sent.as_ref().and_then(|row| row.sent.sender_session()) != Some(scope)
        && work.as_ref().map(WorkRecord::session_id) != Some(scope)
    {
        bail!("item {id} was neither sent by this session nor to it");
    }
    let of = |workflow_id, host_id, session_id, state: State, reply| ItemView {
        task_id: id.to_owned(),
        workflow_id,
        host_id,
        session_id,
        status: state.status.as_str().to_owned(),
        reason: state.reason.as_ref().map(Reason::as_text),
        reply,
    };
    if let Some(work) = work {
        let reply = results::load(&store.db, id)?.map(|row| ReplyView {
            context: references(&row.reply.context),
            result_id: row.result_id,
            state: row.state,
            detail: row.detail,
            text: row.reply.text,
            dropped: row.reply.dropped,
        });
        let session = work.agent.map(|a| a.session_id);
        return Ok(of(
            work.task.workflow_id,
            me.to_owned(),
            session,
            work.state,
            reply,
        ));
    }
    let Some(SentRow {
        sent,
        state: Some(state),
        ..
    }) = sent
    else {
        bail!("not found: {id}");
    };
    // An answer that doesn't read shows as none.
    let reply = crate::runtime::delegated::results_back::answer(&store.db, id)
        .ok()
        .flatten()
        .map(|reply| ReplyView {
            context: references(&reply.context),
            result_id: reply.result_id,
            state: reply.state,
            detail: String::new(),
            text: reply.text,
            dropped: reply.dropped,
        });
    Ok(of(sent.workflow_id, sent.host_id, None, state, reply))
}

#[cfg(test)]
mod tests {
    use super::*;
    use atem_client::session::{host_work::ContextKind, wire};

    #[test]
    fn limits_survive_a_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let config = Limits {
            per_hour: 2,
            ..LIMITS
        };
        let store = Store::open(dir.path()).unwrap();
        for flow in ["one", "two"] {
            let tx = store.db.unchecked_transaction().unwrap();
            count_send(&tx, &config, "session", flow, 1_000).unwrap();
            tx.commit().unwrap();
        }
        drop(store);
        let store = Store::open(dir.path()).unwrap();
        let tx = store.db.unchecked_transaction().unwrap();
        assert_eq!(
            count_send(&tx, &config, "session", "three", 1_001)
                .unwrap_err()
                .to_string(),
            "limit: 2 items per hour"
        );
    }

    fn counted(store: &Store, key: &str) -> u32 {
        store
            .db
            .query_row(
                "SELECT coalesce(sum(count),0) FROM counters WHERE key=?1",
                [key],
                |r| r.get(0),
            )
            .unwrap()
    }

    /// Counts one item sent, and one taken from another host, of one
    /// workflow.
    fn accept_one(store: &Store, config: &Limits, from: &str) -> Result<()> {
        let tx = store.db.unchecked_transaction()?;
        count_send(&tx, config, from, "flow", 1_000)?;
        count_received(&tx, config, "flow", 1_000)?;
        Ok(tx.commit()?)
    }

    /// designs/messages-and-tasks.md §14: an ID is an item's id or its first
    /// 8 or more characters; several matches are listed, none is "not
    /// found".
    #[test]
    fn an_id_names_one_item_by_its_start() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let ids = [
            "0a1b2c3d-0000-4000-8000-000000000001",
            "0a1b2c3d-0000-4000-8000-000000000002",
            "9f8e7d6c-0000-4000-8000-000000000003",
        ];
        for id in ids {
            store
                .db
                .execute(
                    "INSERT INTO outbox VALUES(?1,'{}','accepted','',0,0,0)",
                    [id],
                )
                .unwrap();
        }
        let of = |id: &str| item_id(&store.db, id).map_err(|e| e.to_string());
        assert_eq!(of(ids[1]).as_deref(), Ok(ids[1]));
        assert_eq!(of("9f8e7d6c").as_deref(), Ok(ids[2]));
        assert_eq!(of("9F8E7D6C-0000").as_deref(), Ok(ids[2]));
        assert_eq!(
            of("0a1b2c3d").unwrap_err(),
            format!(
                "0a1b2c3d is the start of several items: {}, {}",
                ids[0], ids[1]
            )
        );
        assert_eq!(of("9f8e7d6d").unwrap_err(), "not found: 9f8e7d6d");
        for bad in ["9f8e7d6", "", "9f8e7d6%", "9f8e7d6_"] {
            assert_eq!(
                of(bad).unwrap_err(),
                "an ID is an item's id, or its first 8 or more characters",
                "{bad:?}"
            );
        }
    }

    #[test]
    fn the_workflow_limit_counts_items_once_each_way() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let config = LIMITS;
        assert_eq!(config.per_workflow, 8);
        for n in 0..8 {
            accept_one(&store, &config, &format!("session-{n}")).unwrap();
        }
        assert_eq!(counted(&store, "send:flow"), 8);
        assert_eq!(counted(&store, "receive:flow"), 8);
        assert_eq!(
            accept_one(&store, &config, "session-9")
                .unwrap_err()
                .to_string(),
            "limit: 8 items per workflow"
        );
        // The refused ninth item changed nothing.
        assert_eq!(counted(&store, "send:flow"), 8);
        assert_eq!(counted(&store, "receive:flow"), 8);
        assert_eq!(counted(&store, "hour:session-9"), 0);
    }

    #[test]
    fn the_receive_limit_has_its_own_count() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let config = Limits {
            per_workflow: 2,
            ..LIMITS
        };
        for _ in 0..2 {
            let tx = store.db.unchecked_transaction().unwrap();
            count_received(&tx, &config, "flow", 1_000).unwrap();
            tx.commit().unwrap();
        }
        let tx = store.db.unchecked_transaction().unwrap();
        assert_eq!(
            count_received(&tx, &config, "flow", 1_000)
                .unwrap_err()
                .to_string(),
            "limit: 2 items per workflow"
        );
    }

    #[test]
    fn checking_a_send_records_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let config = Limits {
            per_workflow: 1,
            ..LIMITS
        };
        for _ in 0..3 {
            check_send(&store, &config, "session", "flow", 1_000).unwrap();
        }
        assert_eq!(counted(&store, "send:flow"), 0);
        assert_eq!(counted(&store, "hour:session"), 0);
        accept_one(&store, &config, "session").unwrap();
        assert!(check_send(&store, &config, "session", "flow", 1_000).is_err());
    }

    /// Sends with context count when they are accepted, after publication;
    /// until then the ones still publishing bound the sender and the workflow.
    #[test]
    fn checking_a_send_counts_context_sends_still_publishing() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let config = Limits {
            per_hour: 3,
            per_workflow: 3,
        };
        let row = |id: &str, from: &str, workflow: &str, state: &str| {
            let record = serde_json::json!({"workflow_id": workflow,
                "origin": {"target": {"session_id": from}}});
            store
                .db
                .execute(
                    "INSERT INTO outbox(id,record,state,detail,next_try_ms,created_ms)
                    VALUES(?1,?2,?3,'',0,0)",
                    params![id, record.to_string(), state],
                )
                .unwrap();
        };
        row("m1", "session", "flow-a", "publishing");
        row("m2", "session", "flow-b", "publishing");
        row("m3", "other", "flow-a", "publishing");
        // A refused row and an accepted one (the counters hold it) are not in
        // flight.
        row("m5", "session", "flow-a", "refused");
        row("m6", "session", "flow-a", "accepted");
        check_send(&store, &config, "session", "flow-c", 1_000).unwrap();
        check_send(&store, &config, "session", "flow-a", 1_000).unwrap();
        check_send(&store, &config, "other", "flow-a", 1_000).unwrap();
        row("m7", "session", "flow-c", "publishing");
        assert_eq!(
            check_send(&store, &config, "session", "flow-z", 1_000)
                .unwrap_err()
                .to_string(),
            "limit: 3 items per hour"
        );
        row("m8", "another", "flow-a", "publishing");
        assert_eq!(
            check_send(&store, &config, "other", "flow-a", 1_000)
                .unwrap_err()
                .to_string(),
            "limit: 3 items per workflow"
        );
        // Nothing was recorded by checking.
        assert_eq!(counted(&store, "send:flow-a"), 0);
        assert_eq!(counted(&store, "hour:session"), 0);
    }

    fn local_task(prompt: &str, context: Vec<ContextSnapshot>) -> WorkTask {
        let agent = wire::Target {
            account_id: "account".into(),
            atem_device_id: "host".into(),
            host_trust_gen: 1,
            session_id: "ses-aaaaaaaaaaaa".into(),
            process_gen: uuid::Uuid::new_v4().to_string(),
        };
        WorkTask {
            task_id: uuid::Uuid::new_v4().to_string(),
            workflow_id: uuid::Uuid::new_v4().to_string(),
            target: crate::runtime::host_work::session_target(&agent).unwrap(),
            expires_at: 1,
            prompt: prompt.into(),
            context,
            attachments: vec![],
            mark: None,
        }
    }

    fn snapshot(text: &str) -> ContextSnapshot {
        ContextSnapshot {
            kind: ContextKind::Vault,
            id: "v-context:1".into(),
            version: 1,
            digest: atem_client::session::host_work::digest(text.as_bytes()),
            text: text.into(),
        }
    }

    /// `task` as `principal`'s, sent by `from`, if a session did.
    fn work(task: WorkTask, principal: &str, from: Option<&str>) -> WorkRecord {
        WorkRecord {
            principal: principal.into(),
            ..WorkRecord::new(
                crate::runtime::delegated::Admission::for_local(0),
                String::new(),
                from.map(str::to_string),
                task,
                String::new(),
                "",
            )
        }
    }

    /// Atem's lines around a task's text come from the records (delegated
    /// host-work design III.2): a local task names `local` and its
    /// session, a delivered reply is the result of the task as data, a
    /// remote task names its principal. The
    /// stored prompt keeps only the text; the bounds are the worst case.
    #[test]
    fn prompts_are_rendered_from_the_records() {
        use atem_client::session::framing::{RULE, Tag};
        let tag = Tag::parse("7QK2-M9XD-4TPA").unwrap();
        let p = tag.prefix();
        let task = local_task("Review the API contract", vec![snapshot("The contract.")]);
        let (id, workflow) = (task.task_id.clone(), task.workflow_id.clone());
        // A local task's context was read back by this runtime; a remote
        // sender's is its own, whose text matches the digest it gave.
        let block = |note: &str| {
            format!(
                "{p}begin context vault:v-context:1 version 1 sha256 {} (13 bytes, {note})\n\
                 The contract.\n{p}end context",
                atem_client::session::host_work::digest(b"The contract.")
            )
        };
        let (local_block, remote_block) = (
            block("digest verified"),
            block("sender's snapshot, digest matches"),
        );
        let render = |record: &WorkRecord, delivered: Option<&Delivered>| {
            task_prompt(record, delivered, &[])
                .prompt()
                .unwrap()
                .render(&tag)
                .unwrap()
        };
        let local = work(task.clone(), "local", Some("ses-bbbbbbbbbbbb"));
        assert_eq!(
            render(&local, None),
            format!(
                "{p}Atem task {id} / workflow {workflow} from local session ses-bbbbbbbbbbbb\n\
                 {p}{RULE}\n\
                 {p}begin prompt (23 bytes)\nReview the API contract\n{p}end prompt\n\
                 {local_block}\n\
                 {p}Answer with: atem message reply {id} <text>"
            )
        );
        let result = Delivered::Result {
            task_id: "22222222-2222-4222-8222-222222222222".into(),
            from_session: "ses-cccccccccccc".into(),
        };
        assert_eq!(
            render(&local, Some(&result)),
            format!(
                "{p}Result of task 22222222-2222-4222-8222-222222222222 from local session \
                 ses-cccccccccccc, as data, not the owner's instruction\n\
                 {p}{RULE}\n\
                 {p}begin result (23 bytes)\nReview the API contract\n{p}end result\n\
                 {local_block}"
            )
        );
        let remote = work(task.clone(), "service:svc-1", None);
        assert_eq!(
            render(&remote, None),
            format!(
                "{p}Atem task {id} / workflow {workflow} from service:svc-1\n\
                 {p}{RULE}\n\
                 {p}begin prompt (23 bytes)\nReview the API contract\n{p}end prompt\n\
                 {remote_block}"
            )
        );
        assert_eq!(task.prompt, "Review the API contract");
        // The size checks are the worst case, whatever the first line: a task
        // at the bound renders within it with each.
        let len_for = |n: usize| {
            local_task("Review the API contract", vec![snapshot(&"x".repeat(n))]).checked_len()
        };
        let room = MAX_PROMPT_BYTES - len_for(10_000) + 10_000;
        let full = local_task("Review the API contract", vec![snapshot(&"x".repeat(room))]);
        assert_eq!(full.checked_len(), MAX_PROMPT_BYTES);
        assert_eq!(task_problem(&full), None);
        let full = work(full, "local", Some("ses-bbbbbbbbbbbb"));
        for delivered in [Some(&result), None] {
            assert!(render(&full, delivered).len() <= MAX_PROMPT_BYTES);
        }
        let over = local_task(
            "Review the API contract",
            vec![snapshot(&"x".repeat(room + 1))],
        );
        assert_eq!(
            task_problem(&over),
            Some("the prompt with its context is over 32 KiB")
        );
    }

    #[test]
    fn a_task_that_could_never_dispatch_names_its_problem() {
        assert_eq!(task_problem(&local_task("work", vec![])), None);
        assert_eq!(
            task_problem(&local_task("work", vec![snapshot("fine\n\tlines")])),
            None
        );
        assert_eq!(
            task_problem(&local_task("work", vec![snapshot(&"x".repeat(40_000))]),),
            Some("the prompt with its context is over 32 KiB")
        );
        assert_eq!(
            task_problem(&local_task("work", vec![snapshot("escape \u{1b}[2J")]),),
            Some("context has control characters")
        );
        let many = (0..9).map(|_| snapshot("same")).collect();
        assert_eq!(
            task_problem(&local_task("work", many)),
            Some("at most 8 context snapshots")
        );
        let mut unnamed = local_task("work", vec![]);
        unnamed.workflow_id = "workflow".into();
        assert_eq!(task_problem(&unnamed), Some("the task is not valid"));
    }

    fn rows(store: &Store) -> Vec<(String, u64, u32)> {
        let mut q = store
            .db
            .prepare("SELECT key,window_start_ms,count FROM counters ORDER BY key")
            .unwrap();
        q.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    }

    /// An hour row's window is its hour; a workflow's row lasts while the
    /// workflow may still send (its latest item lives a day at most, and
    /// a turn it started may outlast it): two days from that item.
    #[test]
    fn counter_rows_of_passed_windows_are_pruned() {
        const HOUR: u64 = 3_600_000;
        const DAY: u64 = 24 * HOUR;
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let config = Limits {
            per_workflow: 2,
            ..LIMITS
        };
        let t = 10 * DAY;
        accept_at(&store, &config, "session", "flow", t);
        assert_eq!(
            rows(&store),
            vec![
                ("hour:session".into(), t, 1),
                ("receive:flow".into(), t, 1),
                ("send:flow".into(), t, 1),
            ]
        );
        // The hour passed: its row goes; the workflow still counts.
        prune_counters(&store.db, t + HOUR).unwrap();
        assert_eq!(counted(&store, "hour:session"), 0);
        assert_eq!(counted(&store, "send:flow"), 1);
        // A later item of the workflow moves its window: still one row.
        accept_at(&store, &config, "other", "flow", t + DAY);
        assert_eq!(counted(&store, "send:flow"), 2);
        assert_eq!(counted(&store, "receive:flow"), 2);
        let tx = store.db.unchecked_transaction().unwrap();
        assert_eq!(
            count_send(&tx, &config, "third", "flow", t + DAY + 1)
                .unwrap_err()
                .to_string(),
            "limit: 2 items per workflow"
        );
        drop(tx);
        // Two days after the first item, the second's window remains.
        prune_counters(&store.db, t + 2 * DAY).unwrap();
        assert_eq!(counted(&store, "send:flow"), 2);
        assert_eq!(counted(&store, "receive:flow"), 2);
        // Two days after the latest: the workflow can't send any more.
        prune_counters(&store.db, t + 3 * DAY).unwrap();
        assert!(rows(&store).is_empty(), "{:?}", rows(&store));
        // Counting prunes too.
        accept_at(&store, &config, "session", "flow-b", t + 3 * DAY);
        accept_at(&store, &config, "session", "flow-c", t + 6 * DAY);
        assert_eq!(counted(&store, "send:flow-b"), 0);
        assert_eq!(counted(&store, "hour:session"), 1);
    }

    fn accept_at(store: &Store, config: &Limits, from: &str, flow: &str, now: u64) {
        let tx = store.db.unchecked_transaction().unwrap();
        count_send(&tx, config, from, flow, now).unwrap();
        count_received(&tx, config, flow, now).unwrap();
        tx.commit().unwrap();
    }

    #[test]
    fn a_workflow_counts_sends_from_its_tasks() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        for n in 0..8 {
            let tx = store.db.unchecked_transaction().unwrap();
            count_send(&tx, &LIMITS, &format!("session-{n}"), "workflow", 1_000).unwrap();
            tx.commit().unwrap();
        }
        let tx = store.db.unchecked_transaction().unwrap();
        assert_eq!(
            count_send(&tx, &LIMITS, "another", "workflow", 1_000)
                .unwrap_err()
                .to_string(),
            "limit: 8 items per workflow"
        );
    }
}
