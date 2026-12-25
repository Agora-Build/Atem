//! `atem agent launch|attach|list|stop`: clients of the runtime (started on
//! demand). Launch and attach open the frontend (src/tui/frontend.rs);
//! list and stop print and exit.

use super::client::RuntimeClient;
use super::collab::results::ReplyState;
use super::protocol::{ClientMsg, LaunchEnv, RuntimeMsg, SessionSummary};
use super::session_project::Caller;
use anyhow::{Context, Result, anyhow, bail};
use std::io::IsTerminal;
use std::time::Duration;

/// How long a command waits for the runtime's answer.
const REPLY_WAIT: Duration = Duration::from_secs(10);

/// The next message `pick` accepts; an error answering `op` fails.
async fn reply<T>(
    client: &mut RuntimeClient,
    op: &str,
    pick: impl FnMut(RuntimeMsg) -> Option<T>,
) -> Result<T> {
    reply_within(client, op, REPLY_WAIT, pick).await
}

/// [`reply`], waiting at most `wait`.
async fn reply_within<T>(
    client: &mut RuntimeClient,
    op: &str,
    wait: Duration,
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
    let request = match command {
        MessageCommands::Send {
            task: _,
            to,
            text,
            memory,
            vault,
            expires,
        } => ClientMsg::MessageSend {
            request: super::collab::SendRequest {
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
        MessageCommands::Status { id } => ClientMsg::MessageStatus { id },
        MessageCommands::Cancel { id } => ClientMsg::MessageCancel { id },
        MessageCommands::Directory => ClientMsg::MessageDirectory,
    };
    let op = request.op();
    client.send(&request).await?;
    let response = reply(&mut client, op, |m| match m {
        RuntimeMsg::MessageSent { .. }
        | RuntimeMsg::MessageReplied { .. }
        | RuntimeMsg::MessageStatus { .. }
        | RuntimeMsg::MessageCancelled { .. }
        | RuntimeMsg::MessageDirectory { .. } => Some(m),
        _ => None,
    })
    .await?;
    match response {
        RuntimeMsg::MessageSent { task_id } => println!("{task_id}"),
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
        RuntimeMsg::MessageCancelled { task_id, remote } => match remote {
            None => println!("{task_id}: cancelled"),
            Some(stop) => println!("{task_id}: {}", cancel_said(&stop)),
        },
        RuntimeMsg::MessageDirectory { directory } => {
            for line in directory_lines(directory) {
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

/// How long `atem task resolve` waits: a `done` publishes its snapshot and
/// reads it back first (at most 10 s, as a reply's).
const RESOLVE_WAIT: Duration = Duration::from_secs(30);

/// `atem task list --unknown` and `atem task resolve` (host-work-v1 §11.6
/// "On the host"): the owner's, from a terminal outside any agent session.
/// Like `atem message …` they only connect to a running runtime: never
/// started, never replaced.
pub async fn task(command: crate::cli::TaskCommands) -> Result<()> {
    use super::protocol::LocalResolution;
    use crate::cli::{ResolveCommands, TaskCommands};
    crate::auth::require_pairing("tasks")?;
    let mut client = RuntimeClient::connect_existing_with(NO_RUNTIME_FOR_TASKS).await?;
    match command {
        TaskCommands::List { unknown } => {
            client.send(&ClientMsg::TaskList { unknown }).await?;
            let tasks = reply(&mut client, "task_list", |m| match m {
                RuntimeMsg::TaskList { tasks } => Some(tasks),
                _ => None,
            })
            .await?;
            for task in &tasks {
                println!("{}", unknown_line(task, crate::status::local_datetime));
            }
        }
        TaskCommands::Resolve {
            task_id,
            resolution,
        } => {
            let resolution = match resolution {
                ResolveCommands::Failed { detail } => LocalResolution::Failed { detail },
                ResolveCommands::Done { memory, vault } => LocalResolution::Done { memory, vault },
            };
            client
                .send(&ClientMsg::TaskResolve {
                    task_id,
                    resolution,
                })
                .await?;
            let (task_id, state, by) =
                reply_within(&mut client, "task_resolve", RESOLVE_WAIT, |m| match m {
                    RuntimeMsg::TaskResolved {
                        task_id, state, by, ..
                    } => Some((task_id, state, by)),
                    _ => None,
                })
                .await?;
            println!("{}", resolved_line(&task_id, &state, &by));
        }
    }
    Ok(())
}

/// Why `atem task` found nothing to talk to.
const NO_RUNTIME_FOR_TASKS: &str =
    "no Atem runtime is running; tasks are listed and resolved through it";

/// One line of `atem task list --unknown`: the task, its session, its
/// sender, the reason and when (`when` formats the host's Unix ms).
pub fn unknown_line(task: &super::protocol::UnknownTask, when: impl Fn(u64) -> String) -> String {
    format!(
        "{}  {}  {}  {}  {}",
        task.task_id,
        task.session_id,
        task.sender,
        task.reason,
        when(task.at_ms)
    )
}

/// What `atem task resolve` prints: `<task>: resolved as failed|done`, and
/// who resolved it when the same resolution came first from someone else.
pub fn resolved_line(task_id: &str, state: &str, by: &str) -> String {
    let how = if state == "completed" { "done" } else { state };
    if by == "local" {
        format!("{task_id}: resolved as {how}")
    } else {
        format!("{task_id}: resolved as {how} (by {by})")
    }
}

/// What `atem message directory` prints: each project with its hosts and
/// repos, then the agents on this host.
fn directory_lines(directory: super::collab::Directory) -> Vec<String> {
    let mut lines = Vec::new();
    for project in directory.projects {
        let messaging = if project.messaging { "on" } else { "off" };
        lines.push(format!(
            "project {}  messaging {messaging}",
            project.address
        ));
        for host in project.hosts {
            let own = if host == directory.host_id {
                " (this host)"
            } else {
                ""
            };
            lines.push(format!("  host {host}{own}"));
        }
        match project.repos {
            Some(repos) => lines.extend(repos.iter().map(|key| format!("  repo {key}"))),
            None => lines.push("  repos not read yet; see `atem status`".into()),
        }
    }
    for agent in directory.agents {
        lines.push(format!(
            "agent {}  {}  {}",
            agent.session_id,
            agent.project.as_deref().unwrap_or("(no project)"),
            agent.repo.as_deref().unwrap_or("(no repo)")
        ));
    }
    lines
}

/// What `atem message status` prints for `item`: its state, its reply with
/// its context's references, and the cancels sent for it. What another host
/// sent reaches the terminal with its controls escaped (review L6).
fn status_lines(item: super::collab::ItemView) -> Vec<String> {
    let mut lines = vec![
        format!(
            "{}  {}  {}",
            item.task_id,
            escaped(&item.state),
            escaped(&item.detail)
        ),
        format!("  workflow {}", item.workflow_id),
        match &item.session_id {
            Some(session) => format!("  host {}  {session}", item.host_id),
            None => format!("  host {}", item.host_id),
        },
    ];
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
    for cancel in item.cancels {
        lines.push(format!("  cancel  {}  {}", cancel.state, cancel.detail));
    }
    lines
}

/// What `atem message cancel` of a task on another host says became of
/// it: never "sent" when nothing was.
fn cancel_said(stop: &super::protocol::RemoteStop) -> String {
    use super::protocol::StopOutcome;
    let host = &stop.host;
    match stop.outcome {
        StopOutcome::Sent => {
            format!("cancel sent to host {host}; `atem message status` shows its effect")
        }
        StopOutcome::Pending => {
            format!("an earlier cancel for it is still on its way to host {host}; nothing new sent")
        }
        StopOutcome::Done => format!("already cancelled on host {host}; nothing sent"),
    }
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
    project: Option<String>,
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
            project,
        })
        .await?;
    reply(client, "launch", |m| match m {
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

/// `atem agent launch [--project <address>] <provider> [args…]`.
pub async fn launch(agent: &str, args: Vec<String>, project: Option<String>) -> Result<()> {
    check_provider(agent)?;
    require_terminal("launch")?;
    if agent == "codex" {
        // Asks once whether Astation may answer Codex's approvals, and keeps
        // Atem's hook in ~/.codex/hooks.json (never blocks the launch).
        crate::chat::codex::setup_on_launch();
    }
    let mut client = RuntimeClient::connect_or_start().await?;
    let session = launch_session(&mut client, agent, args, project, terminal_size()).await?;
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
    let link = if client.astation { "✓" } else { "✗" };
    let mut text = format!(
        "Runtime pid {} \u{b7} protocol {} \u{b7} build {} \u{b7} Astation {link}\n",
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
        "{:<16}  {:<8}  {:<17}  {:<7}  {:<8}  CWD\n",
        "ID", "PROVIDER", "STATE", "STATUS", "ATTACHED"
    ));
    for s in sessions {
        text.push_str(&format!(
            "{:<16}  {:<8}  {:<17}  {:<7}  {:<8}  {}\n",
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

    /// An item to `host-b`, as `atem message status` gets it.
    fn item(state: &str, detail: &str) -> super::super::collab::ItemView {
        super::super::collab::ItemView {
            task_id: "t-1".into(),
            workflow_id: "w-1".into(),
            host_id: "host-b".into(),
            session_id: None,
            state: state.into(),
            detail: detail.into(),
            reply: None,
            cancels: vec![],
        }
    }

    /// `atem message status`: the item with its state, its host (and its
    /// session once one is known), its reply (a dropped text says so) with
    /// what became of it, and the cancels sent for it.
    #[test]
    fn status_shows_an_item_its_reply_and_its_cancels() {
        use super::super::collab::{CancelView, ReplyView};
        let mut view = item("ready", "waiting for the Station");
        assert_eq!(
            status_lines(view.clone()),
            [
                "t-1  ready  waiting for the Station",
                "  workflow w-1",
                "  host host-b",
            ]
        );
        view.session_id = Some("ses-aaaaaaaaaaaa".into());
        view.reply = Some(ReplyView {
            result_id: "res-1".into(),
            state: ReplyState::Submitted,
            detail: "result not delivered: sender revoked".into(),
            text: "done there".into(),
            context: vec![],
            dropped: false,
        });
        view.cancels = vec![CancelView {
            state: "refused".into(),
            detail: "refused by the host (busy)".into(),
        }];
        assert_eq!(
            status_lines(view.clone())[2..],
            [
                "  host host-b  ses-aaaaaaaaaaaa",
                "  reply res-1 (submitted): done there",
                "    result not delivered: sender revoked",
                "  cancel  refused  refused by the host (busy)",
            ]
        );
        let reply = view.reply.as_mut().unwrap();
        reply.text.clear();
        reply.dropped = true;
        assert_eq!(
            status_lines(view)[3],
            "  reply res-1 (submitted): (text no longer kept)"
        );
    }

    /// `atem message directory`: each project with its hosts (this one
    /// marked) and its repos, then the agents on this host.
    #[test]
    fn the_directory_shows_projects_and_this_hosts_agents() {
        use super::super::collab::{Directory, DirectoryAgent, DirectoryProject};
        let project = |address: &str, messaging, repos| DirectoryProject {
            address: address.into(),
            messaging,
            hosts: vec!["host-a".into(), "host-b".into()],
            repos,
        };
        let agent = |id: &str, project: Option<&str>, repo: Option<&str>| DirectoryAgent {
            session_id: id.into(),
            project: project.map(str::to_string),
            repo: repo.map(str::to_string),
        };
        let lines = directory_lines(Directory {
            host_id: "host-a".into(),
            projects: vec![
                project("build", true, Some(vec!["example.com/a/app".into()])),
                project("docs", false, None),
            ],
            agents: vec![
                agent("ses-aaaaaaaaaaaa", Some("build"), Some("example.com/a/app")),
                agent("ses-bbbbbbbbbbbb", None, None),
            ],
        });
        assert_eq!(
            lines,
            [
                "project build  messaging on",
                "  host host-a (this host)",
                "  host host-b",
                "  repo example.com/a/app",
                "project docs  messaging off",
                "  host host-a (this host)",
                "  host host-b",
                "  repos not read yet; see `atem status`",
                "agent ses-aaaaaaaaaaaa  build  example.com/a/app",
                "agent ses-bbbbbbbbbbbb  (no project)  (no repo)",
            ]
        );
    }

    /// Review L4: `atem message cancel` of a task on another host says
    /// what became of the cancel, never "sent" when nothing was.
    #[test]
    fn a_cancel_of_a_task_on_another_host_says_what_became_of_it() {
        use super::super::protocol::{RemoteStop, StopOutcome};
        let said = |outcome| {
            cancel_said(&RemoteStop {
                host: "host-b".into(),
                outcome,
            })
        };
        assert_eq!(
            said(StopOutcome::Sent),
            "cancel sent to host host-b; `atem message status` shows its effect"
        );
        assert_eq!(
            said(StopOutcome::Pending),
            "an earlier cancel for it is still on its way to host host-b; nothing new sent"
        );
        assert_eq!(
            said(StopOutcome::Done),
            "already cancelled on host host-b; nothing sent"
        );
    }

    /// Review L6: text another host sent (its status's detail, its reply)
    /// reaches the owner's terminal with its control characters escaped
    /// (C0, DEL and C1), never as terminal sequences; newlines and tabs in
    /// a reply stay.
    #[test]
    fn another_hosts_text_is_printed_with_its_controls_escaped() {
        let mut view = item("awaiting_result", "on B \u{1b}[2J\u{7f}\u{9b}31m");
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
            lines[0],
            "t-1  awaiting_result  on B \\u{1b}[2J\\u{7f}\\u{9b}31m"
        );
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
            remote_controlled: false,
            exited: exited.map(str::to_string),
            rows: 24,
            cols: 80,
            generation: "g".into(),
            worker_build: None,
        }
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
            astation: true,
            host_error: None,
            worker_protocol: None,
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
            astation: false,
            host_error: None,
            worker_protocol: None,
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
