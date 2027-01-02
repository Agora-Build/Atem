//! `atem agent launch|attach|list|stop`: clients of the runtime (started on
//! demand). Launch and attach open the frontend (src/tui/frontend.rs);
//! list and stop print and exit. So do `atem message` and `atem schedule`.

use super::client::RuntimeClient;
use super::collab::results::ReplyState;
use super::delegated::decisions::Decision;
use super::protocol::{ClientMsg, LaunchEnv, RuntimeMsg, SessionSummary};
use super::session_group::Caller;
use anyhow::{Context, Result, anyhow, bail};
use atem_client::session::items::{EndedBy, Entry, EntryTo, Kind, Reason, Schedule, ScheduleState};
use std::collections::BTreeMap;
use std::io::IsTerminal;
use std::path::Path;
use std::time::Duration;

/// How long a command waits for the runtime's answer.
const REPLY_WAIT: Duration = Duration::from_secs(10);

/// How long a launch waits: the runtime reads the MCP servers for 5 seconds
/// at most (`creds::cmd::SERVERS_WAIT`), and its worker writes the agents'
/// files for 5 more (`worker::MEMORY_WAIT`).
const LAUNCH_WAIT: Duration = Duration::from_secs(20);

/// The next message `pick` accepts; an error answering `op` fails.
async fn reply<T>(
    client: &mut RuntimeClient,
    op: &str,
    pick: impl FnMut(RuntimeMsg) -> Option<T>,
) -> Result<T> {
    reply_within(REPLY_WAIT, client, op, pick).await
}

async fn reply_within<T>(
    wait: Duration,
    client: &mut RuntimeClient,
    op: &str,
    mut pick: impl FnMut(RuntimeMsg) -> Option<T>,
) -> Result<T> {
    tokio::time::timeout(wait, async {
        loop {
            match client.recv().await? {
                None => bail!("the atem runtime closed the connection"),
                Some(RuntimeMsg::Error { text, op: re }) if re.as_deref() == Some(op) => {
                    bail!(text)
                }
                Some(message) => {
                    if let Some(value) = pick(message) {
                        return Ok(value);
                    }
                }
            }
        }
    })
    .await
    .map_err(|_| anyhow!("the atem runtime didn't answer"))?
}

/// The runtime's sessions.
pub async fn sessions(client: &mut RuntimeClient) -> Result<Vec<SessionSummary>> {
    client.send(&ClientMsg::List).await?;
    reply(client, "list", |m| match m {
        RuntimeMsg::Sessions { sessions } => Some(sessions),
        _ => None,
    })
    .await
}

/// Which of the runtime's sessions this process runs in, and where that is.
pub async fn caller(client: &mut RuntimeClient) -> Result<Caller> {
    client.send(&ClientMsg::Caller).await?;
    reply(client, "caller", |m| match m {
        RuntimeMsg::Caller(caller) => Some(caller),
        _ => None,
    })
    .await
}

/// Asks the managers for access to `reference`: the open request's id, none
/// when the owner denied this session one.
pub async fn cred_request(
    client: &mut RuntimeClient,
    reference: String,
    why: String,
) -> Result<Option<String>> {
    let request = ClientMsg::CredRequest { reference, why };
    client.send(&request).await?;
    reply(client, request.op(), |m| match m {
        RuntimeMsg::CredRequested { request_id } => Some(request_id),
        _ => None,
    })
    .await
}

pub async fn message(command: crate::cli::MessageCommands) -> Result<()> {
    use crate::cli::MessageCommands;
    crate::auth::require_pairing("agent collaboration")?;
    let mut client = RuntimeClient::connect_existing().await?;
    let decide = |id, decision| ClientMsg::MessageDecide { id, decision };
    let request = match command {
        MessageCommands::Send {
            task,
            to,
            text,
            memory,
            vault,
            expires,
        } => ClientMsg::MessageSend {
            request: super::collab::SendRequest {
                kind: if task { Kind::Task } else { Kind::Message },
                to,
                text,
                memory,
                vault,
                expires_ms: super::host_work::duration_ms(&expires)
                    .ok_or_else(|| anyhow!("expiry must be 1s to 24h"))?,
            },
        },
        MessageCommands::Reply {
            id,
            text,
            memory,
            vault,
        } => ClientMsg::MessageReply {
            request: super::collab::ReplyRequest {
                id,
                text,
                memory,
                vault,
            },
        },
        MessageCommands::List => return message_list(&mut client).await,
        MessageCommands::Status { id } => ClientMsg::MessageStatus { id },
        MessageCommands::Cancel { id } => decide(id, Decision::Cancel),
        MessageCommands::Resume { id } => decide(id, Decision::Resume),
        MessageCommands::Done { id } => decide(id, Decision::Done),
        MessageCommands::Directory => ClientMsg::MessageDirectory,
    };
    let op = request.op();
    client.send(&request).await?;
    let response = reply(&mut client, op, |m| match m {
        RuntimeMsg::MessageSent { .. }
        | RuntimeMsg::MessageReplied { .. }
        | RuntimeMsg::MessageStatus { .. }
        | RuntimeMsg::MessageDecided { .. }
        | RuntimeMsg::MessageDirectory { .. } => Some(m),
        _ => None,
    })
    .await?;
    match response {
        RuntimeMsg::MessageSent { id, left_out } => {
            for host in left_out {
                eprintln!(
                    "not sent to host {host}: it has no encryption key in the device list yet"
                );
            }
            println!("{id}");
        }
        RuntimeMsg::MessageReplied {
            task_id,
            result_id,
            state,
            detail,
        } => match state {
            ReplyState::Publishing => {
                println!("{task_id}: reply publishing its context; result {result_id}")
            }
            ReplyState::Submitted => println!("{task_id}: reply submitted; result {result_id}"),
            ReplyState::Refused => bail!(
                "{task_id}: reply refused: {detail}; send a corrected reply (result {result_id})"
            ),
        },
        RuntimeMsg::MessageDecided { item } => {
            if let ClientMsg::MessageDecide { decision, .. } = request {
                for line in decision_said(decision, &item) {
                    println!("{line}");
                }
            }
        }
        RuntimeMsg::MessageDirectory { directory } => {
            let here = crate::memory::place::Here::current(false);
            let labels = here.map(|here| here.ctx.labels).unwrap_or_default();
            for line in directory_lines(directory, &labels) {
                println!("{line}");
            }
        }
        RuntimeMsg::MessageStatus { item } => {
            for line in status_lines(item) {
                println!("{line}");
            }
        }
        _ => unreachable!(),
    }
    Ok(())
}

/// `atem message list`: the host's activity list, page by page, the latest
/// change last. An item that changed while it was read shows once, as it was
/// read last.
async fn message_list(client: &mut RuntimeClient) -> Result<()> {
    let mut entries: std::collections::HashMap<(String, String), Entry> = Default::default();
    let mut after = 0;
    let (host_id, session) = loop {
        let request = ClientMsg::MessageList { after };
        client.send(&request).await?;
        let (host_id, session, page) = reply(client, request.op(), |m| match m {
            RuntimeMsg::MessageItems {
                host_id,
                session,
                page,
            } => Some((host_id, session, page)),
            _ => None,
        })
        .await?;
        for entry in page.entries() {
            let to = match entry.to() {
                EntryTo::Host { host_id, .. } => host_id.clone(),
                EntryTo::Astation => String::new(),
            };
            entries.insert((entry.id().to_owned(), to), entry.clone());
        }
        if !page.more() {
            break (host_id, session);
        }
        after = page.next();
    };
    let mut entries: Vec<Entry> = entries.into_values().collect();
    entries.sort_by_key(Entry::seq);
    for line in entries
        .iter()
        .flat_map(|entry| entry_lines(entry, &host_id, session.as_deref()))
    {
        println!("{line}");
    }
    Ok(())
}

/// What `atem message list` prints for `entry` of the host `me`'s list: inside
/// a session (`caller`), whether that session sent it or received it.
fn entry_lines(entry: &Entry, me: &str, caller: Option<&str>) -> Vec<String> {
    let from = entry.from();
    let sent = from.sender == atem_client::host_principal::host_principal(me)
        && (caller.is_none() || from.session.as_deref() == caller);
    let (host_id, sessions) = match entry.to() {
        EntryTo::Host { host_id, sessions } => (Some(host_id.clone()), sessions.clone()),
        EntryTo::Astation => (None, vec![]),
    };
    let host = super::collab::HostView {
        host_id,
        sessions,
        status: entry.status().as_str().to_owned(),
        reason: entry.reason().map(Reason::as_text),
    };
    let mut lines = vec![item_line(entry.id(), entry.kind(), sent)];
    lines.extend(host_lines(&host));
    lines
}

/// The line that names an item.
fn item_line(id: &str, kind: Kind, sent: bool) -> String {
    let way = if sent { "sent" } else { "received" };
    format!("{id}  {} {way}", kind.as_str())
}

/// An item's status and reason on one host, and the sessions it reached
/// there.
fn host_lines(host: &super::collab::HostView) -> Vec<String> {
    let place = match &host.host_id {
        Some(id) => format!("host {id}"),
        None => "astation".into(),
    };
    let mut lines = vec![format!("  {place}: {}", host.state())];
    lines.extend(host.sessions.iter().map(|s| format!("    {s}")));
    lines
}

/// `atem schedule`: this host's schedules (designs/messages-and-tasks.md
/// §16), at the owner's terminal.
pub async fn schedule(command: crate::cli::ScheduleCommands) -> Result<()> {
    let crate::cli::ScheduleCommands::List = command;
    crate::auth::require_pairing("schedules")?;
    let mut client = RuntimeClient::connect_existing().await?;
    let request = ClientMsg::ScheduleList;
    client.send(&request).await?;
    let lines = reply(&mut client, request.op(), |m| match m {
        RuntimeMsg::Schedules { schedules } if schedules.is_empty() => {
            Some(vec!["No schedules on this host.".into()])
        }
        RuntimeMsg::Schedules { schedules } => {
            Some(schedules.iter().flat_map(schedule_lines).collect())
        }
        _ => None,
    })
    .await?;
    for line in lines {
        println!("{line}");
    }
    Ok(())
}

/// What `atem schedule list` prints for `s`. Its text and its folder's name
/// reach the terminal with their controls escaped.
fn schedule_lines(s: &Schedule) -> Vec<String> {
    let time = |ms: u64| crate::token::format_local_timestamp(ms / 1000).unwrap_or_default();
    let state = match &s.state {
        ScheduleState::Active => "active".to_owned(),
        ScheduleState::Paused(why) => format!("paused ({})", why.as_text()),
        ScheduleState::Ended { at, by } => {
            let by = match by {
                EndedBy::Time => "its time",
                EndedBy::Member(device_id) => device_id,
            };
            format!("ended {} by {by}", time(*at))
        }
    };
    let asks = if s.asks_renewal {
        ", asks to be renewed"
    } else {
        ""
    };
    let mut lines = vec![
        format!("{}  {state}{asks}", s.schedule_id),
        format!(
            "  {}",
            escaped(s.text.trim().lines().next().unwrap_or_default())
        ),
        format!(
            "  {} in {}, every {} until {}",
            s.agent.provider,
            escaped(&s.agent.cwd_label),
            interval(s.every_ms),
            time(s.ends_at)
        ),
    ];
    if let Some(run) = s.waits {
        let due = time(run.due_at);
        lines.push(format!("  run due {due} waits: {}", run.reason.as_text()));
    }
    if let Some(at) = s.next_at {
        lines.push(format!("  next run {}", time(at)));
    }
    let (done, failed, missed) = (s.done, s.failed, s.missed);
    lines.push(format!("  {done} done, {failed} failed, {missed} missed"));
    lines
}

/// A schedule's interval, an hour or more: `6h`, `1d 12h`.
fn interval(ms: u64) -> String {
    let (days, hours, minutes) = (ms / 86_400_000, ms / 3_600_000 % 24, ms / 60_000 % 60);
    let parts = [(days, "d"), (hours, "h"), (minutes, "m")];
    let parts = parts.iter().filter(|(n, _)| *n > 0);
    let parts: Vec<String> = parts.map(|(n, unit)| format!("{n}{unit}")).collect();
    parts.join(" ")
}

/// What `atem message directory` prints: each group with its hosts and
/// repos, then the agents on this host.
fn directory_lines(
    directory: super::collab::Directory,
    labels: &BTreeMap<String, String>,
) -> Vec<String> {
    let label = |repo: &str| {
        let shown = labels.get(&repo.to_ascii_lowercase());
        shown.map_or(repo, String::as_str).to_string()
    };
    let mut lines = Vec::new();
    for group in directory.groups {
        let messaging = if group.messaging { "on" } else { "off" };
        lines.push(format!("group {}  messaging {messaging}", group.address));
        for host in group.hosts {
            let own = if host == directory.host_id {
                " (this host)"
            } else {
                ""
            };
            lines.push(format!("  host {host}{own}"));
        }
        match group.repos {
            Some(repos) => lines.extend(repos.iter().map(|repo| format!("  repo {}", label(repo)))),
            None => lines.push("  repos not read yet; see `atem status`".into()),
        }
    }
    for agent in directory.agents {
        lines.push(format!(
            "agent {}  {}  {}",
            agent.session_id,
            agent.group.as_deref().unwrap_or("(no group)"),
            agent
                .repo
                .as_deref()
                .map_or_else(|| "(no repo)".to_string(), label)
        ));
    }
    lines
}

/// What `atem message status` prints for `item`: its status and reason on
/// each host, with the sessions it reached here, and its answer with its
/// context's references. An answer another host sent reaches the terminal
/// with its controls escaped (review L6).
fn status_lines(item: super::collab::ItemView) -> Vec<String> {
    let mut lines = vec![
        item_line(&item.id, item.kind, item.sent),
        format!("  workflow {}", item.workflow_id),
    ];
    if let Some(message) = &item.reply_to {
        lines.push(format!("  reply to {message}"));
    }
    lines.extend(item.hosts.iter().flat_map(host_lines));
    if let Some(reply) = item.reply {
        let text = if reply.dropped {
            "(text no longer kept)".to_string()
        } else {
            escaped(&reply.text)
        };
        lines.push(format!(
            "  reply {} ({}): {text}",
            reply.result_id,
            reply.state.as_str()
        ));
        if !reply.detail.is_empty() {
            lines.push(format!("    {}", reply.detail));
        }
        for reference in reply.context {
            lines.push(format!(
                "    {:?}:{}@{} sha256 {}",
                reference.kind, reference.id, reference.version, reference.digest
            ));
        }
    }
    lines
}

/// What `atem message cancel`, `resume` and `done` print for `item`, as the
/// `decision` left it on each host: a running task stays what it is until its
/// turn has stopped, and an item on another host until that host says so.
fn decision_said(decision: Decision, item: &super::collab::ItemView) -> Vec<String> {
    let said = |host: &super::collab::HostView| {
        let state = host.state();
        let of = match &host.host_id {
            Some(host) if item.hosts.len() > 1 => format!("{} on host {host}", item.id),
            _ => item.id.clone(),
        };
        let decided = match (decision, host.status.as_str()) {
            (Decision::Resume, status) => status != "paused",
            (_, "cancelled" | "completed") => true,
            (_, status) => status == "consumed" && item.kind == Kind::Message,
        };
        match decided {
            true => format!("{of}: {state}"),
            false => format!(
                "{of}: {} asked; {state} until it takes effect",
                decision.as_str()
            ),
        }
    };
    item.hosts.iter().map(said).collect()
}

/// `text` another host sent, its control characters (C0 other than
/// newline and tab, DEL, C1) escaped (`\u{1b}`), so none reaches the
/// terminal as a sequence.
fn escaped(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_control() && c != '\n' && c != '\t' {
                c.escape_unicode().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// A provider name `atem agent launch` accepts.
pub fn check_provider(agent: &str) -> Result<()> {
    match agent {
        "claude" | "claude-code" | "codex" => Ok(()),
        other => bail!("Expected claude, claude-code or codex, not {other:?}"),
    }
}

fn require_terminal(what: &str) -> Result<()> {
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        bail!("`atem agent {what}` needs a terminal");
    }
    Ok(())
}

/// Launches a session in the runtime at `size` (rows, cols).
pub async fn launch_session(
    client: &mut RuntimeClient,
    agent: &str,
    args: Vec<String>,
    group: Option<String>,
    size: (u16, u16),
) -> Result<SessionSummary> {
    let cwd = std::env::current_dir().context("no current directory")?;
    client
        .send(&ClientMsg::Launch {
            provider: agent.to_string(),
            args,
            cwd,
            env: LaunchEnv::current(),
            rows: size.0,
            cols: size.1,
            group,
        })
        .await?;
    reply_within(LAUNCH_WAIT, client, "launch", |m| match m {
        RuntimeMsg::Launched { session } => Some(session),
        _ => None,
    })
    .await
}

/// The size a session gets on this terminal (24x80 when unknown).
fn terminal_size() -> (u16, u16) {
    crossterm::terminal::size()
        .map(|(cols, rows)| {
            crate::tui::frontend::viewport_size(ratatui::layout::Size {
                width: cols,
                height: rows,
            })
        })
        .unwrap_or((24, 80))
}

/// Whether `args` make `agent` continue an earlier conversation.
fn continues(agent: &str, args: &[String]) -> bool {
    match agent {
        "codex" => args.iter().any(|a| a == "resume"),
        _ => crate::chat::claude::resumes(args),
    }
}

/// What `atem agent launch` says before it continues a conversation that a
/// session of `sessions` may already have open: one of the same agent running
/// in `cwd` (the runtime doesn't know which conversation it is in). `None`:
/// there is none.
fn already_running(agent: &str, cwd: &Path, sessions: &[SessionSummary]) -> Option<String> {
    let provider = if agent == "codex" { "codex" } else { "claude" };
    let mut text = String::new();
    for s in sessions
        .iter()
        .filter(|s| s.state == "running" && s.provider == provider && s.cwd == cwd)
    {
        let window = if s.attached {
            "open in a window"
        } else {
            "no window open"
        };
        text.push_str(&format!(
            "This conversation may already be running: {id} ({provider}, {status}, {window}).\n\
             Open it instead: atem agent attach {id}\n",
            id = s.id,
            status = s.status,
        ));
    }
    (!text.is_empty()).then_some(text)
}

/// `atem agent launch [--group <address>] <provider> [args…]`.
pub async fn launch(agent: &str, args: Vec<String>, group: Option<String>) -> Result<()> {
    check_provider(agent)?;
    require_terminal("launch")?;
    if agent == "codex" {
        // Asks once whether Astation may answer Codex's approvals, and keeps
        // Atem's hook in ~/.codex/hooks.json (never blocks the launch).
        crate::chat::codex::setup_on_launch();
    }
    if continues(agent, &args) {
        let cwd = std::env::current_dir().context("no current directory")?;
        let running = sessions(&mut RuntimeClient::connect_or_start().await?).await?;
        if let Some(text) = already_running(agent, &cwd, &running) {
            print!("{text}");
            if !crate::cli::prompt_yes_no("Start a second copy anyway? [y/N]: ") {
                println!("Nothing started.");
                return Ok(());
            }
        }
    }
    let mut client = RuntimeClient::connect_or_start().await?;
    let session = launch_session(&mut client, agent, args, group, terminal_size()).await?;
    crate::tui::frontend::run_frontend(client, &session.id).await?;
    Ok(())
}

/// `atem agent attach <session-id>`.
pub async fn attach(sid: &str) -> Result<()> {
    let mut client = RuntimeClient::connect_or_start().await?;
    if !sessions(&mut client).await?.iter().any(|s| s.id == sid) {
        bail!("Unknown session {sid}; `atem agent list` shows the sessions");
    }
    require_terminal("attach")?;
    crate::tui::frontend::run_frontend(client, sid).await?;
    Ok(())
}

/// The table `atem agent list` prints.
pub fn format_list(client: &super::client::Welcome, sessions: &[SessionSummary]) -> String {
    let link = if client.station { "✓" } else { "✗" };
    let mut text = format!(
        "Runtime pid {} \u{b7} protocol {} \u{b7} build {} \u{b7} Station {link}\n",
        client.pid, client.protocol, client.build
    );
    if let Some(error) = &client.host_error {
        text.push_str(&format!("{error}\n"));
    }
    // r9: a device list that isn't plainly open says so (Failed included:
    // `host_error` doesn't report it).
    if let Some(list) = client
        .device_list
        .as_ref()
        .filter(|l| l.state != "open" || !l.pending_recovery.is_empty())
    {
        text.push_str(&format!("Device list: {}\n", list.text));
        for p in &list.pending_recovery {
            text.push_str(&format!(
                "Device list: recovery pending: {} ({}); see atem status\n",
                p.subject, p.action
            ));
        }
    }
    if sessions.is_empty() {
        text.push_str("No sessions. Start one: atem agent launch claude|codex\n");
        return text;
    }
    text.push_str(&format!(
        "{:<16}  {:<8}  {:<17}  {:<12}  {:<8}  CWD\n",
        "ID", "PROVIDER", "STATE", "STATUS", "ATTACHED"
    ));
    for s in sessions {
        text.push_str(&format!(
            "{:<16}  {:<8}  {:<17}  {:<12}  {:<8}  {}\n",
            s.id,
            s.provider,
            s.state,
            s.status,
            if s.attached { "yes" } else { "no" },
            s.cwd.display()
        ));
        // Why a session isn't running, on its own line.
        if let Some(status) = s.exited.as_ref().filter(|_| s.state != "running") {
            text.push_str(&format!("{:<16}  ({status})\n", ""));
        }
    }
    text
}

/// `atem agent list`.
pub async fn list() -> Result<()> {
    let mut client = RuntimeClient::connect_or_start().await?;
    let sessions = sessions(&mut client).await?;
    print!("{}", format_list(&client.welcome, &sessions));
    Ok(())
}

/// `atem agent stop <session-id>`.
pub async fn stop(sid: &str) -> Result<()> {
    let mut client = RuntimeClient::connect_or_start().await?;
    client
        .send(&ClientMsg::Stop {
            session_id: sid.to_string(),
        })
        .await?;
    let removed = reply(&mut client, "stop", |m| match m {
        RuntimeMsg::Stopped {
            session_id,
            removed,
        } if session_id == sid => Some(removed),
        _ => None,
    })
    .await?;
    if removed {
        println!("Removed {sid}");
    } else {
        println!("Stopping {sid}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use super::super::collab::HostView;

    /// An item on `host`.
    fn there(host: Option<&str>, status: &str, reason: Option<&str>) -> HostView {
        HostView {
            host_id: host.map(Into::into),
            sessions: vec![],
            status: status.into(),
            reason: reason.map(Into::into),
        }
    }

    /// A task to `host-b`, as `atem message status` gets it.
    fn item(status: &str, reason: Option<&str>) -> super::super::collab::ItemView {
        super::super::collab::ItemView {
            id: "t-1".into(),
            kind: Kind::Task,
            sent: true,
            workflow_id: "w-1".into(),
            reply_to: None,
            hosts: vec![there(Some("host-b"), status, reason)],
            reply: None,
        }
    }

    /// `atem schedule list`: a schedule's state, the start of its text, its
    /// agent and its times, and what became of its runs.
    #[test]
    fn a_schedule_is_shown_with_its_state_and_its_counts() {
        use atem_client::session::items::{
            PauseReason, RunReason, ScheduleAgent, ScheduleFields, Unmade,
        };
        const HOUR: u64 = 3_600_000;
        let id = "0a1b2c3d-0000-4000-8000-000000000001";
        let active = ScheduleFields {
            schedule_id: id.into(),
            rev: 1,
            sender: "phone".into(),
            agent: ScheduleAgent {
                provider: "claude".into(),
                cwd_label: "a\x1bpp".into(),
                session: None,
            },
            text: "\nCheck the build\nand say what failed".into(),
            every_ms: 36 * HOUR,
            length_ms: 72 * HOUR,
            run_ms: HOUR,
            starts_at: 0,
            ends_at: 72 * HOUR,
            state: ScheduleState::Active,
            asks_renewal: true,
            may_renew: true,
            next_at: Some(36 * HOUR),
            waits: Some(Unmade {
                due_at: 0,
                reason: RunReason::AgentWorking,
            }),
            done: 2,
            failed: 1,
            missed: 0,
            failures: 1,
            last: None,
            last_missed: None,
        };
        let time = |hours: u64| crate::token::format_local_timestamp(hours * 3_600).unwrap();
        let shown = |fields: ScheduleFields| schedule_lines(&Schedule::new(fields).unwrap());
        let agent = format!("  claude in a\\u{{1b}}pp, every 1d 12h until {}", time(72));
        assert_eq!(
            shown(active.clone()),
            [
                format!("{id}  active, asks to be renewed"),
                "  Check the build".into(),
                agent.clone(),
                format!("  run due {} waits: agent working", time(0)),
                format!("  next run {}", time(36)),
                "  2 done, 1 failed, 0 missed".into(),
            ]
        );
        let paused = ScheduleFields {
            state: ScheduleState::Paused(PauseReason::SenderRemoved),
            asks_renewal: false,
            may_renew: false,
            next_at: None,
            waits: None,
            ..active
        };
        assert_eq!(
            shown(paused.clone()),
            [
                format!("{id}  paused (sender removed)"),
                "  Check the build".into(),
                agent,
                "  2 done, 1 failed, 0 missed".into(),
            ]
        );
        for (by, name) in [
            (EndedBy::Time, "its time"),
            (EndedBy::Member("dev-phone".into()), "dev-phone"),
        ] {
            let at = 72 * HOUR;
            let ended = ScheduleFields {
                state: ScheduleState::Ended { at, by },
                ..paused.clone()
            };
            let state = format!("{id}  ended {} by {name}", time(72));
            assert_eq!(shown(ended)[0], state);
        }
        assert_eq!(interval(61 * 60_000), "1h 1m");
    }

    /// `atem message list`: each item with its status on the host its entry is
    /// for, and the sessions it reached there.
    #[test]
    fn the_list_shows_each_entry_with_its_host() {
        use atem_client::session::items::{EntryFrom, Status};
        let id = "0a1b2c3d-0000-4000-8000-000000000001";
        let lines = |sender: &str, to: EntryTo, status, reason, n| {
            let from = EntryFrom {
                sender: sender.into(),
                session: None,
            };
            let kind = Kind::Message;
            let entry = Entry::new(1, id, kind, None, from, to, status, reason, n, 1, 2);
            entry_lines(&entry.unwrap(), "host-a", None)
        };
        let to = |host: &str, sessions: &[&str]| EntryTo::Host {
            host_id: host.into(),
            sessions: sessions.iter().map(|s| s.to_string()).collect(),
        };
        let offline = Reason::HostOffline {
            host: "host-b".into(),
        };
        let taken = Reason::TakenBy { k: 1, n: 2 };
        let agents = ["ses-aaaaaaaaaaaa", "ses-bbbbbbbbbbbb"];
        assert_eq!(
            lines(
                "host:host-a",
                to("host-b", &[]),
                Status::Relayed,
                Some(offline),
                0
            ),
            [
                format!("{id}  message sent"),
                "  host host-b: relayed (host-b is offline)".into(),
            ]
        );
        assert_eq!(
            lines("host:host-a", EntryTo::Astation, Status::Consumed, None, 1),
            [format!("{id}  message sent"), "  astation: consumed".into()]
        );
        assert_eq!(
            lines(
                "member:phone",
                to("host-a", &agents),
                Status::Delivered,
                Some(taken),
                3
            ),
            [
                format!("{id}  message received"),
                "  host host-a: delivered (taken by 1 of 2 agents)".into(),
                "    ses-aaaaaaaaaaaa".into(),
                "    ses-bbbbbbbbbbbb".into(),
            ]
        );
    }

    /// `atem message status`: the item with its status and reason on its
    /// host (and its session once one is known) and its answer (a dropped text
    /// says so), with why it isn't submitted.
    #[test]
    fn status_shows_an_item_and_its_answer() {
        use super::super::collab::ReplyView;
        let mut view = item("relayed", Some("host-b is offline"));
        assert_eq!(
            status_lines(view.clone()),
            [
                "t-1  task sent",
                "  workflow w-1",
                "  host host-b: relayed (host-b is offline)",
            ]
        );
        view.sent = false;
        view.hosts = vec![there(Some("host-b"), "completed", None)];
        view.hosts[0].sessions = vec!["ses-aaaaaaaaaaaa".into()];
        view.reply = Some(ReplyView {
            result_id: "res-1".into(),
            state: ReplyState::Refused,
            detail: "context changed".into(),
            text: "done there".into(),
            context: vec![],
            dropped: false,
        });
        assert_eq!(
            status_lines(view.clone()),
            [
                "t-1  task received",
                "  workflow w-1",
                "  host host-b: completed",
                "    ses-aaaaaaaaaaaa",
                "  reply res-1 (refused): done there",
                "    context changed",
            ]
        );
        let reply = view.reply.as_mut().unwrap();
        reply.state = ReplyState::Submitted;
        reply.text.clear();
        reply.dropped = true;
        assert_eq!(
            status_lines(view)[4],
            "  reply res-1 (submitted): (text no longer kept)"
        );
    }

    /// A message has one status on each host, or the one of the people in
    /// Astation, and names the message it answers; a cancel says what became
    /// of it on each.
    #[test]
    fn a_message_shows_its_status_on_each_host() {
        let mut view = item("", None);
        view.kind = Kind::Message;
        view.reply_to = Some("m-1".into());
        let some = Some("taken by 1 of 2 agents");
        view.hosts = vec![
            there(Some("host-b"), "delivered", some),
            there(Some("host-c"), "consumed", None),
        ];
        assert_eq!(
            decision_said(Decision::Cancel, &view),
            [
                "t-1 on host host-b: cancel asked; delivered (taken by 1 of 2 agents) until it takes effect",
                "t-1 on host host-c: consumed",
            ]
        );
        assert_eq!(
            status_lines(view.clone()),
            [
                "t-1  message sent",
                "  workflow w-1",
                "  reply to m-1",
                "  host host-b: delivered (taken by 1 of 2 agents)",
                "  host host-c: consumed",
            ]
        );
        view.hosts = vec![there(None, "sent", None)];
        assert_eq!(status_lines(view)[3], "  astation: sent");
    }

    /// `atem message directory`: each group with its hosts (this one
    /// marked) and its repos as Git spells them, then the agents on this host.
    #[test]
    fn the_directory_shows_groups_and_this_hosts_agents() {
        use super::super::collab::{Directory, DirectoryAgent, DirectoryGroup};
        let group = |address: &str, messaging, repos| DirectoryGroup {
            address: address.into(),
            messaging,
            hosts: vec!["host-a".into(), "host-b".into()],
            repos,
        };
        let agent = |id: &str, group: Option<&str>, repo: Option<&str>| DirectoryAgent {
            session_id: id.into(),
            group: group.map(str::to_string),
            repo: repo.map(str::to_string),
        };
        let labels = [(
            "example.com/a/app".to_string(),
            "example.com/A/App".to_string(),
        )];
        let directory = Directory {
            host_id: "host-a".into(),
            groups: vec![
                group("build", true, Some(vec!["example.com/a/App".into()])),
                group("docs", false, None),
            ],
            agents: vec![
                agent("ses-aaaaaaaaaaaa", Some("build"), Some("example.com/a/app")),
                agent("ses-bbbbbbbbbbbb", None, None),
            ],
        };
        let lines = directory_lines(directory, &labels.into());
        assert_eq!(
            lines,
            [
                "group build  messaging on",
                "  host host-a (this host)",
                "  host host-b",
                "  repo example.com/A/App",
                "group docs  messaging off",
                "  host host-a (this host)",
                "  host host-b",
                "  repos not read yet; see `atem status`",
                "agent ses-aaaaaaaaaaaa  build  example.com/A/App",
                "agent ses-bbbbbbbbbbbb  (no group)  (no repo)",
            ]
        );
    }

    /// A decision prints the item as it left it: one that doesn't show yet
    /// takes effect later (its turn's end, its host's receipt).
    #[test]
    fn a_decision_says_what_became_of_the_item() {
        let cancel_said = |item: &_| decision_said(Decision::Cancel, item);
        let cancelled = item("cancelled", Some("by sender"));
        assert_eq!(cancel_said(&cancelled), ["t-1: cancelled (by sender)"]);
        assert_eq!(
            cancel_said(&item("working", None)),
            ["t-1: cancel asked; working until it takes effect"]
        );
        assert_eq!(
            cancel_said(&item("relayed", Some("host-b is offline"))),
            ["t-1: cancel asked; relayed (host-b is offline) until it takes effect"]
        );
        let paused = item("paused", Some("interrupted"));
        for (decision, item, said) in [
            (Decision::Resume, item("delivered", None), "delivered"),
            (
                Decision::Resume,
                paused.clone(),
                "resume asked; paused (interrupted) until it takes effect",
            ),
            (Decision::Done, item("completed", None), "completed"),
            (
                Decision::Done,
                paused,
                "done asked; paused (interrupted) until it takes effect",
            ),
        ] {
            assert_eq!(decision_said(decision, &item), [format!("t-1: {said}")]);
        }
    }

    /// Review L6: text another host sent (its answer)
    /// reaches the owner's terminal with its control characters escaped
    /// (C0, DEL and C1), never as terminal sequences; newlines and tabs in
    /// a reply stay.
    #[test]
    fn another_hosts_text_is_printed_with_its_controls_escaped() {
        let mut view = item("completed", None);
        view.reply = Some(super::super::collab::ReplyView {
            result_id: "res-1".into(),
            state: ReplyState::Submitted,
            detail: String::new(),
            text: "line one\n\tline \u{1b}]0;title\u{7}two".into(),
            context: vec![],
            dropped: false,
        });
        let lines = status_lines(view);
        assert_eq!(
            lines[3],
            "  reply res-1 (submitted): line one\n\tline \\u{1b}]0;title\\u{7}two"
        );
        assert!(
            lines
                .iter()
                .all(|l| !l.chars().any(|c| c.is_control() && c != '\n' && c != '\t'))
        );
    }

    fn summary(id: &str, state: &str, exited: Option<&str>) -> SessionSummary {
        SessionSummary {
            id: id.into(),
            provider: "claude".into(),
            cwd: "/work/app".into(),
            created_at_ms: 1,
            state: state.into(),
            status: "ready".into(),
            attached: state == "running",
            remote_control: None,
            waiting: 0,
            exited: exited.map(str::to_string),
            rows: 24,
            cols: 80,
            generation: "g".into(),
            worker_build: None,
        }
    }

    #[test]
    fn a_launch_knows_when_it_continues_a_conversation() {
        for (agent, args, continued) in [
            ("claude", &["--continue"][..], true),
            ("claude-code", &["--model", "opus", "-c"], true),
            ("claude", &["--resume", "5f1c"], true),
            ("claude", &["--resume=5f1c"], true),
            ("claude", &["-r"], true),
            ("claude", &["--session-id", "5f1c"], false),
            ("claude", &["resume"], false),
            ("claude", &[], false),
            ("codex", &["resume", "--last"], true),
            ("codex", &["--profile", "oss", "resume"], true),
            ("codex", &["--profile", "oss"], false),
            // Codex's `-c` sets a configuration value.
            ("codex", &["-c", "model=x"], false),
        ] {
            let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
            assert_eq!(continues(agent, &args), continued, "{agent} {args:?}");
        }
    }

    #[test]
    fn only_the_same_agent_running_in_this_directory_may_have_the_conversation() {
        let hidden = SessionSummary {
            attached: false,
            ..summary("ses-aaaa", "running", None)
        };
        let shown = summary("ses-bbbb", "running", None);
        let others = [
            summary("ses-cccc", "exited", Some("Success")),
            SessionSummary {
                provider: "codex".into(),
                ..summary("ses-dddd", "running", None)
            },
            SessionSummary {
                cwd: "/work/other".into(),
                ..summary("ses-eeee", "running", None)
            },
        ];
        let here = Path::new("/work/app");
        assert_eq!(already_running("claude", here, &others), None);
        let all = [&[hidden, shown][..], &others].concat();
        assert_eq!(
            already_running("claude-code", here, &all).unwrap(),
            "This conversation may already be running: ses-aaaa (claude, ready, no window open).\n\
             Open it instead: atem agent attach ses-aaaa\n\
             This conversation may already be running: ses-bbbb (claude, ready, open in a window).\n\
             Open it instead: atem agent attach ses-bbbb\n"
        );
    }

    /// r9: a device list that isn't plainly open (failed included, which
    /// `host_error` doesn't report) and a pending recovery head the list.
    #[test]
    fn the_list_says_when_the_device_list_needs_attention() {
        use crate::runtime::protocol::{DeviceListStatus, PendingRecoveryStatus};
        let mut welcome = super::super::client::Welcome {
            protocol: 1,
            build: "b".into(),
            pid: 42,
            station: true,
            host_error: None,
            worker_protocol: 1,
            device_list: Some(DeviceListStatus {
                state: "failed".into(),
                text: "failed (x is damaged; re-pair this host (atem unpair, then atem pair)); remote access is off".into(),
                label: Some("Remote off".into()),
                ..Default::default()
            }),
        };
        let text = format_list(&welcome, &[]);
        assert!(
            text.contains("Device list: failed (x is damaged; re-pair"),
            "{text}"
        );
        welcome.device_list = Some(DeviceListStatus {
            state: "open".into(),
            text: "pinned at seq 5 (1 remote client)".into(),
            pending_recovery: vec![PendingRecoveryStatus {
                subject: "dev-new".into(),
                action: "recovery_add".into(),
                effective_at: 1,
            }],
            ..Default::default()
        });
        let text = format_list(&welcome, &[]);
        assert!(
            text.contains("recovery pending: dev-new (recovery_add)"),
            "{text}"
        );
        welcome
            .device_list
            .as_mut()
            .unwrap()
            .pending_recovery
            .clear();
        assert!(!format_list(&welcome, &[]).contains("Device list"));
    }

    #[test]
    fn the_list_shows_the_runtime_and_one_row_per_session() {
        let welcome = super::super::client::Welcome {
            protocol: 1,
            build: "0.7.0+1".into(),
            pid: 42,
            station: false,
            host_error: None,
            worker_protocol: 1,
            device_list: None,
        };
        let text = format_list(&welcome, &[]);
        assert!(text.starts_with("Runtime pid 42 \u{b7} protocol 1 \u{b7} build 0.7.0+1"));
        assert!(text.contains("No sessions"));
        let text = format_list(
            &welcome,
            &[
                summary("ses-aaaaaaaaaaaa", "running", None),
                summary("ses-bbbbbbbbbbbb", "exited", Some("exit status 0")),
            ],
        );
        let lines: Vec<&str> = text.lines().collect();
        let header: Vec<&str> = lines[1].split_whitespace().collect();
        assert_eq!(
            header,
            ["ID", "PROVIDER", "STATE", "STATUS", "ATTACHED", "CWD"]
        );
        let row: Vec<&str> = lines[2].split_whitespace().collect();
        assert_eq!(
            row,
            [
                "ses-aaaaaaaaaaaa",
                "claude",
                "running",
                "ready",
                "yes",
                "/work/app"
            ]
        );
        let row: Vec<&str> = lines[3].split_whitespace().collect();
        assert_eq!(
            row,
            [
                "ses-bbbbbbbbbbbb",
                "claude",
                "exited",
                "ready",
                "no",
                "/work/app"
            ]
        );
        assert_eq!(lines[4].trim(), "(exit status 0)");
    }

    #[test]
    fn only_the_three_providers_launch() {
        for agent in ["claude", "claude-code", "codex"] {
            assert!(check_provider(agent).is_ok());
        }
        assert!(check_provider("gemini").is_err());
    }
}
