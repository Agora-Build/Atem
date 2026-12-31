//! `BrokerSession` over a worker served in this process (a `/bin/sh` agent).

use super::*;
use crate::session::Provider;
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

struct Setup {
    _dir: tempfile::TempDir,
    session: BrokerSession,
}

/// A launched session running `body` as its agent.
async fn launch(body: &str) -> Setup {
    let dir = tempfile::Builder::new()
        .prefix("atem-b")
        .tempdir_in("/tmp")
        .unwrap();
    let agent = dir.path().join("agent");
    std::fs::write(&agent, format!("#!/bin/sh\n{body}\n")).unwrap();
    std::fs::set_permissions(&agent, std::fs::Permissions::from_mode(0o755)).unwrap();
    let launcher = Launcher::InProcess(InProcess {
        state: dir.path().join("state"),
        socket_dir: dir.path().join("ws"),
        chat_root: dir.path().join("chat"),
    });
    let request = SpawnRequest {
        group_id: None,
        model: None,
        models: Vec::new(),
        session_id: SessionId::new(),
        process_gen: uuid::Uuid::new_v4().to_string(),
        provider: Provider::Codex,
        args: vec![],
        cwd: dir.path().to_path_buf(),
        rows: 24,
        cols: 80,
        repo_key: None,
        workspace: None,
        no_repo_config: false,
        cred_rows: Default::default(),
        credentials: false,
        profile_id: None,
    };
    let env = LaunchEnv(vec![
        ("PATH".into(), "/usr/bin:/bin".into()),
        ("CODEX_CLI_BIN".into(), agent.display().to_string()),
    ]);
    let (handle, created_at_ms) = launcher.spawn(request.clone(), env).await.unwrap();
    let mut session = BrokerSession::launched(handle, &request, created_at_ms);
    session.tap.open();
    Setup { _dir: dir, session }
}

/// Pumps `session` until `done` holds (10 s at most), collecting tap output.
async fn pump_until(
    session: &mut BrokerSession,
    output: &mut Vec<u8>,
    mut done: impl FnMut(&BrokerSession, &[u8]) -> bool,
) {
    let found = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            session.pump();
            output.extend_from_slice(&session.tap.take().bytes);
            if done(session, output) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(
        found.is_ok(),
        "not reached; output {:?}",
        String::from_utf8_lossy(output)
    );
}

fn contains(output: &[u8], text: &str) -> bool {
    String::from_utf8_lossy(output).contains(text)
}

#[tokio::test]
async fn input_reaches_the_agent_through_the_worker_under_the_current_epoch() {
    let Setup { mut session, _dir } =
        launch("echo ready; while read l; do echo got:$l; done").await;
    let mut output = Vec::new();
    pump_until(&mut session, &mut output, |_, o| contains(o, "ready")).await;
    assert_eq!(session.input_epoch(), 0, "the worker's epoch at start");
    session.write(b"one\r").unwrap();
    pump_until(&mut session, &mut output, |s, o| {
        contains(o, "got:one") && s.in_flight.is_empty()
    })
    .await;
    // Control changes: a new epoch, and writes go on under it.
    assert_eq!(session.raise_input_epoch().unwrap(), 1);
    session.write(b"two\r").unwrap();
    pump_until(&mut session, &mut output, |s, o| {
        contains(o, "got:two") && s.in_flight.is_empty()
    })
    .await;
    assert_eq!(session.dropped_writes, 0);
    // The mirror follows the output.
    assert!(session.screen.screen().contents().contains("got:two"));
    session.stop().unwrap();
    pump_until(&mut session, &mut output, |s, _| {
        s.state == SessionState::Exited
    })
    .await;
    assert!(session.write(b"late\r").is_err());
}

#[tokio::test]
async fn a_raised_epoch_drops_writes_still_queued_under_the_old_one() {
    // Reads nothing for two seconds, then echoes everything raw.
    let Setup { mut session, _dir } =
        launch("stty raw -echo\nprintf 'SLEEPING\\r\\n'\nsleep 2\nexec cat").await;
    let mut output = Vec::new();
    pump_until(&mut session, &mut output, |_, o| contains(o, "SLEEPING")).await;
    // Far more than the PTY buffer holds: most of it waits in the worker's queue.
    for _ in 0..20 {
        session.write(&[b'a'; 16 * 1024]).unwrap();
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    session.raise_input_epoch().unwrap();
    session.write(b"AFTER").unwrap();
    pump_until(&mut session, &mut output, |s, o| {
        contains(o, "AFTER") && s.in_flight.is_empty()
    })
    .await;
    assert!(
        session.dropped_writes > 0 && session.in_flight.is_empty(),
        "nothing queued under the old epoch was dropped"
    );
    let written = output.iter().filter(|b| **b == b'a').count();
    assert!(written < 20 * 16 * 1024, "every stale byte was written");
    session.stop().unwrap();
}

#[tokio::test]
async fn too_many_writes_in_flight_hold_further_input() {
    let Setup { mut session, _dir } =
        launch("stty raw -echo\nprintf 'SLEEPING\\r\\n'\nsleep 2\nexec cat").await;
    let mut output = Vec::new();
    pump_until(&mut session, &mut output, |_, o| contains(o, "SLEEPING")).await;
    for _ in 0..MAX_IN_FLIGHT {
        assert!(session.can_write());
        session.write(b"x").unwrap();
    }
    assert!(!session.can_write());
    pump_until(&mut session, &mut output, |s, _| s.can_write()).await;
    session.stop().unwrap();
}

/// A Codex worker with Atem's hooks on says what its chat offers from its
/// first `chat_snapshot` on (chat-v1 open, the unavailable list).
#[tokio::test]
async fn the_first_chat_snapshot_names_the_chat_capabilities() {
    let dir = tempfile::Builder::new()
        .prefix("atem-b")
        .tempdir_in("/tmp")
        .unwrap();
    let agent = dir.path().join("agent");
    std::fs::write(&agent, "#!/bin/sh\nexec cat\n").unwrap();
    std::fs::set_permissions(&agent, std::fs::Permissions::from_mode(0o755)).unwrap();
    let launcher = Launcher::InProcess(InProcess {
        state: dir.path().join("state"),
        socket_dir: dir.path().join("ws"),
        chat_root: dir.path().join("chat"),
    });
    let request = SpawnRequest {
        group_id: None,
        model: None,
        models: Vec::new(),
        session_id: SessionId::new(),
        process_gen: uuid::Uuid::new_v4().to_string(),
        provider: Provider::Codex,
        args: vec![],
        cwd: dir.path().to_path_buf(),
        rows: 24,
        cols: 80,
        repo_key: None,
        workspace: None,
        no_repo_config: false,
        cred_rows: Default::default(),
        credentials: false,
        profile_id: None,
    };
    let env = LaunchEnv(vec![
        ("PATH".into(), "/usr/bin:/bin".into()),
        ("CODEX_CLI_BIN".into(), agent.display().to_string()),
    ]);
    let (mut handle, _) = launcher.spawn(request, env).await.unwrap();
    assert!(handle.info.chat, "hello says the session has chat");
    let snapshot = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match handle.recv().await.expect("the worker closed") {
                WorkerMsg::ChatSnapshot {
                    chat_v1,
                    unavailable,
                    ..
                } => return (chat_v1, unavailable),
                WorkerMsg::Chat { .. } => panic!("a chat batch before the snapshot"),
                _ => {}
            }
        }
    })
    .await
    .expect("no chat_snapshot");
    assert_eq!(
        snapshot,
        (
            true,
            vec![
                "streaming".to_string(),
                "reasoning".into(),
                "error_details".into()
            ]
        )
    );
    let _ = handle.stop();
}

fn card(
    approval_id: &str,
    state: crate::chat::adapter::ApprovalCardState,
) -> crate::chat::adapter::ApprovalCard {
    crate::chat::adapter::ApprovalCard {
        id: "approval".into(),
        approval_id: approval_id.into(),
        tool: "Bash".into(),
        summary: "npm test".into(),
        always_rules: Vec::new(),
        state,
        rule_id: None,
        note: None,
        reason: None,
        questions: None,
        plan: None,
        answers: None,
    }
}

/// Pumps until `done` holds (10 s at most).
async fn pump_while(session: &mut BrokerSession, mut done: impl FnMut(&mut BrokerSession) -> bool) {
    let reached = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            session.pump();
            if done(session) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(reached.is_ok(), "not reached");
}

/// Lets the launched worker's first messages (its own snapshot) arrive.
async fn settle(session: &mut BrokerSession) {
    tokio::time::sleep(Duration::from_millis(300)).await;
    session.pump();
}

/// The worker's whole retained history (500 messages / 8 MiB) reaches a new
/// broker in lines under the bound, approval cards included; a pending one is
/// closed unless its approval still waits.
#[tokio::test]
async fn the_chat_snapshot_carries_the_whole_history_and_the_cards() {
    use crate::chat::adapter::{ApprovalCardState, LogItem};
    use crate::chat::session::{MAX_HISTORY_BYTES, MAX_HISTORY_MESSAGES};
    let mut chat = ChatSession::new("g".into(), 0);
    chat.on_event(
        AgentEvent::SessionStarted {
            session_id: "s".into(),
            log_path: PathBuf::from("/x"),
            source: "startup".into(),
            same_log: false,
        },
        1,
        0,
    );
    for i in 0..MAX_HISTORY_MESSAGES - 3 {
        chat.on_log(
            LogItem::UserMessage {
                id: format!("u{i}"),
                turn_id: format!("t{i}"),
                text: format!("{i:05}{}", "x".repeat(16_000)),
                created_at_ms: 5,
            },
            2,
            0,
        );
    }
    chat.approval_card(card("a-done", ApprovalCardState::Denied), 6);
    chat.approval_card(card("a-ended", ApprovalCardState::Pending), 7);
    chat.approval_card(card("a-open", ApprovalCardState::Pending), 8);
    let retained = chat.history(None, MAX_HISTORY_MESSAGES, MAX_HISTORY_BYTES);
    assert_eq!(retained.len(), MAX_HISTORY_MESSAGES);
    let waiting = vec!["a-open".to_string()];
    let lines = super::super::worker::snapshot_messages(&chat, 0, true, None, Vec::new(), waiting);
    assert!(lines.len() > 1, "more than one line's worth");
    for line in &lines {
        assert!(
            super::super::worker_protocol::encode_worker(line).len()
                < super::super::worker_protocol::MAX_LINE
        );
    }
    assert!(matches!(lines.last(), Some(WorkerMsg::ChatSnapshot { .. })));

    let Setup { mut session, _dir } = launch("exec cat").await;
    // The launched worker's own (empty) snapshot first.
    settle(&mut session).await;
    let mut pumped = Pumped::default();
    for line in lines {
        session.apply(line, &mut pumped);
    }
    let history = session.chat.history(None, usize::MAX, usize::MAX);
    assert_eq!(history.len(), MAX_HISTORY_MESSAGES);
    assert_eq!(history[0].message_id, "u0");
    let state = |id: &str| {
        history
            .iter()
            .find(|m| m.message_id == id)
            .and_then(|m| match m.parts.as_slice() {
                [crate::chat::adapter::Part::Approval(c)] => Some((c.state, c.note.clone())),
                _ => None,
            })
    };
    assert_eq!(
        state("approval-a-done"),
        Some((ApprovalCardState::Denied, None))
    );
    // One still waits in its worker; the other ended while no broker ran.
    assert_eq!(
        state("approval-a-open"),
        Some((ApprovalCardState::Pending, None))
    );
    assert_eq!(
        state("approval-a-ended"),
        Some((ApprovalCardState::Closed, Some(CARD_ENDED.to_string())))
    );
    session.stop().unwrap();
}

/// A `chat` batch with a gap (the worker dropped items before they reached
/// the broker): the broker reloads the whole history from the worker, which
/// brings back what the broker missed (sent as recovered messages after
/// their retained neighbour, r8 §C); the broker's own card states win over
/// the worker's copies; nothing reopens and nothing is a hole.
#[tokio::test]
async fn a_chat_gap_reloads_the_history_from_the_worker() {
    use crate::chat::adapter::{ApprovalCardState, Part};
    let Setup { mut session, _dir } = launch("exec cat").await;
    settle(&mut session).await;
    let _ = session.take_chat_reset();
    // a1 goes to both; the broker then denies it (the copy to the worker
    // is "in flight", i.e. never sent here).
    session.approval_card(card("a1", ApprovalCardState::Pending), 5);
    session
        .chat
        .approval_card(card("a1", ApprovalCardState::Denied), 6);
    // What the broker missed: in the worker's history only.
    let mut missed = ChatSession::new("x".into(), 0);
    let Out::Message(missed) = missed.approval_card(card("a0", ApprovalCardState::Expired), 4)
    else {
        panic!("a message");
    };
    session.worker.as_ref().unwrap().chat_card(missed).unwrap();
    let mut pumped = Pumped::default();
    session.apply(
        WorkerMsg::Chat {
            events: Vec::new(),
            log: Vec::new(),
            input_count: 0,
            chat_v1: true,
            reason: None,
            unavailable: Vec::new(),
            gap: 3,
        },
        &mut pumped,
    );
    assert!(session.history_requested);
    let _ = session.take_chat();
    pump_while(&mut session, |s| !s.history_requested).await;
    assert_eq!(session.take_chat_reset(), None, "conversations go on");
    let outs = session.take_chat();
    let recovered: Vec<(String, Option<String>)> = outs
        .iter()
        .filter_map(|o| match o {
            Out::Recovered { message, after } => Some((message.message_id.clone(), after.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(
        recovered,
        [("approval-a0".to_string(), Some("approval-a1".to_string()))]
    );
    assert!(!outs.iter().any(|o| matches!(o, Out::Coverage(_))));
    assert!(session.chat.holes().is_empty() && session.pending_gap.is_none());
    let history = session.chat.history(None, usize::MAX, usize::MAX);
    let states: Vec<(String, ApprovalCardState)> = history
        .iter()
        .map(|m| match m.parts.as_slice() {
            [Part::Approval(c)] => (m.message_id.clone(), c.state),
            _ => panic!("{m:?}"),
        })
        .collect();
    assert_eq!(
        states,
        [
            ("approval-a1".to_string(), ApprovalCardState::Denied),
            ("approval-a0".to_string(), ApprovalCardState::Expired)
        ],
        "the missed card is back; the broker's a1 state wins"
    );
    session.stop().unwrap();
}

/// A worker that goes away while a reload is pending: what its backlog
/// dropped stays missing, a hole after the message before the gap reported
/// by a `coverage` event (r8 §C); conversations go on, nothing waits.
#[tokio::test]
async fn a_worker_lost_during_a_reload_leaves_a_hole() {
    use crate::chat::session::Hole;
    let Setup { mut session, _dir } = launch("sleep 1; exit 0").await;
    // The worker's own snapshot first (it replaces the chat).
    settle(&mut session).await;
    let _ = session.take_chat_reset();
    session.chat.approval_card(
        card("a8", crate::chat::adapter::ApprovalCardState::Expired),
        1,
    );
    let Out::Message(part) = ChatSession::new("x".into(), 0).approval_card(
        card("a9", crate::chat::adapter::ApprovalCardState::Expired),
        1,
    ) else {
        panic!("a message");
    };
    session.history_requested = true;
    session.pending_gap = Some((Some("approval-a8".into()), None));
    session.history_parts.push(part);
    // The agent exits, the worker is released and its connection closes.
    pump_while(&mut session, |s| s.worker.is_none()).await;
    assert!(!session.history_requested && session.history_parts.is_empty());
    assert_eq!(session.take_chat_reset(), None);
    let hole = Hole {
        after: "approval-a8".into(),
        before: None,
        count: None,
    };
    assert_eq!(session.chat.holes(), std::slice::from_ref(&hole));
    assert!(
        session
            .take_chat()
            .iter()
            .any(|o| matches!(o, Out::Coverage(c) if c.holes == [hole.clone()]))
    );
}

/// Parts beyond their bound are all dropped, and the history stays as it
/// is: what the backlog dropped is a hole (r8 §C); the state still catches
/// up.
#[tokio::test]
async fn an_oversized_reload_keeps_the_history_and_reports_a_hole() {
    use crate::chat::adapter::ApprovalCardState;
    let Setup { mut session, _dir } = launch("exec cat").await;
    settle(&mut session).await;
    let _ = session.take_chat_reset();
    session.approval_card(card("keep", ApprovalCardState::Denied), 1);
    let mut source = ChatSession::new("x".into(), 0);
    let mut many = Vec::new();
    for i in 0..(2 * crate::chat::session::MAX_HISTORY_MESSAGES + 1) {
        if let Out::Message(m) =
            source.approval_card(card(&format!("p{i}"), ApprovalCardState::Expired), 1)
        {
            many.push(m);
        }
    }
    let mut pumped = Pumped::default();
    session.history_requested = true;
    session.pending_gap = Some((Some("approval-keep".into()), None));
    for chunk in many.chunks(100) {
        session.apply(
            WorkerMsg::ChatHistoryPart {
                history: chunk.to_vec(),
            },
            &mut pumped,
        );
    }
    let mut snapshot = source.snapshot(0, 0);
    snapshot.history = Vec::new();
    session.apply(WorkerMsg::ChatHistory { snapshot }, &mut pumped);
    assert_eq!(session.take_chat_reset(), None);
    assert!(session.history_parts.is_empty() && !session.history_overflow);
    assert_eq!(session.chat.holes().len(), 1);
    assert!(
        session
            .take_chat()
            .iter()
            .any(|o| matches!(o, Out::Coverage(_)))
    );
    let ids: Vec<String> = session
        .chat
        .history(None, usize::MAX, usize::MAX)
        .into_iter()
        .map(|m| m.message_id)
        .collect();
    assert_eq!(ids, ["approval-keep"]);
    session.stop().unwrap();
}

fn text_message(id: &str, turn: &str) -> crate::chat::session::ChatMessage {
    crate::chat::session::ChatMessage {
        message_id: id.into(),
        role: crate::chat::session::Role::Assistant,
        origin: None,
        turn_id: turn.into(),
        request_id: None,
        created_at_ms: 0,
        parts: vec![crate::chat::adapter::Part::Text {
            id: "p1".into(),
            markdown: id.into(),
        }],
        task: None,
        files: Vec::new(),
        error: false,
        command: false,
    }
}

/// r8 §C: a snapshot too large to take whole keeps its newest part; the
/// cut is truncation and the turn of the newest message cut is partial
/// (it goes on into what was kept).
#[tokio::test]
async fn an_oversized_snapshot_cut_makes_the_cut_turn_partial() {
    use crate::chat::history::turn_coverage;
    use crate::session_protocol::wire::Coverage;
    let Setup { mut session, _dir } = launch("exec cat").await;
    settle(&mut session).await;
    let mut pumped = Pumped::default();
    let n = 2 * crate::chat::session::MAX_HISTORY_MESSAGES + 1;
    let older: Vec<_> = (0..n)
        .map(|i| text_message(&format!("o{i}"), if i + 1 == n { "t-cut" } else { "t-old" }))
        .collect();
    for chunk in older.chunks(100) {
        session.apply(
            WorkerMsg::ChatHistoryPart {
                history: chunk.to_vec(),
            },
            &mut pumped,
        );
    }
    let mut snapshot = ChatSession::new("x".into(), 0).snapshot(0, 0);
    snapshot.history = vec![text_message("k1", "t-cut"), text_message("k2", "t-new")];
    session.apply(
        WorkerMsg::ChatSnapshot {
            snapshot,
            input_count: 0,
            chat_v1: true,
            reason: None,
            unavailable: Vec::new(),
            waiting: Vec::new(),
        },
        &mut pumped,
    );
    assert!(session.chat.truncated());
    assert_eq!(session.chat.oldest_retained(), Some("k1"));
    assert_eq!(turn_coverage(&session.chat, "t-cut"), Coverage::Partial);
    assert_eq!(turn_coverage(&session.chat, "t-new"), Coverage::Complete);
    session.stop().unwrap();
}

/// r8 §C: a reload takes the worker's eviction, which may have gone
/// further than this broker's: truncation and its cut turn, partial.
#[tokio::test]
async fn a_reload_takes_the_workers_cut_turn() {
    use crate::chat::history::turn_coverage;
    use crate::session_protocol::wire::Coverage;
    let Setup { mut session, _dir } = launch("exec cat").await;
    settle(&mut session).await;
    session.chat.reload(vec![
        text_message("a1", "t1"),
        text_message("a2", "t1"),
        text_message("b1", "t2"),
    ]);
    assert!(!session.chat.truncated());
    let mut pumped = Pumped::default();
    session.history_requested = true;
    session.pending_gap = Some((Some("b1".into()), None));
    let mut snapshot = ChatSession::new("x".into(), 0).snapshot(0, 0);
    snapshot.history = vec![
        text_message("a2", "t1"),
        text_message("b1", "t2"),
        text_message("b2", "t2"),
    ];
    snapshot.truncated = true;
    snapshot.last_evicted_turn = Some("t1".into());
    session.apply(WorkerMsg::ChatHistory { snapshot }, &mut pumped);
    assert!(session.chat.truncated());
    assert_eq!(turn_coverage(&session.chat, "t1"), Coverage::Partial);
    assert_eq!(turn_coverage(&session.chat, "t2"), Coverage::Complete);
    session.stop().unwrap();
}

/// designs/task-results.md §3.2: a worker's history never carries task
/// marks, so whenever it replaces the broker's (a worker's
/// `chat_snapshot`, a reload) the session host is asked to mark the task
/// turns again from the store; a reload too large to take, which keeps
/// the history as it is, asks nothing.
#[tokio::test]
async fn a_replaced_history_asks_for_its_task_marks_again() {
    let Setup { mut session, _dir } = launch("exec cat").await;
    settle(&mut session).await;
    session.task_marks_due = false;
    let empty = || ChatSession::new("x".into(), 0).snapshot(0, 0);
    let mut pumped = Pumped::default();
    session.apply(
        WorkerMsg::ChatSnapshot {
            snapshot: empty(),
            input_count: 0,
            chat_v1: true,
            reason: None,
            unavailable: Vec::new(),
            waiting: Vec::new(),
        },
        &mut pumped,
    );
    assert!(session.task_marks_due, "a snapshot");
    session.task_marks_due = false;
    session.history_requested = true;
    session.pending_gap = Some((None, None));
    let mut snapshot = empty();
    snapshot.history = vec![text_message("a1", "t1")];
    session.apply(WorkerMsg::ChatHistory { snapshot }, &mut pumped);
    assert!(session.task_marks_due, "a reload");
    session.task_marks_due = false;
    session.history_requested = true;
    session.history_overflow = true;
    session.apply(WorkerMsg::ChatHistory { snapshot: empty() }, &mut pumped);
    assert!(!session.task_marks_due, "a reload too large to take");
    session.stop().unwrap();
}

/// A launched session's chat is the worker's from the start; an adopted
/// one's only once its worker's `chat_snapshot` arrived (the line a
/// host-work prompt's reconciliation at a start waits for, session-v1
/// R9.14 items 5, 6; Task 16a's review, M1).
#[tokio::test]
async fn the_workers_chat_snapshot_marks_the_chat_synced() {
    let Setup { mut session, _dir } = launch("exec cat").await;
    assert!(session.chat_synced, "launched");
    settle(&mut session).await;
    // As a new broker adopts it.
    session.chat_synced = false;
    let mut pumped = Pumped::default();
    let mut snapshot = ChatSession::new("x".into(), 0).snapshot(0, 0);
    snapshot.current_turn = Some("turn-1".into());
    session.apply(
        WorkerMsg::ChatSnapshot {
            snapshot,
            input_count: 0,
            chat_v1: true,
            reason: None,
            unavailable: Vec::new(),
            waiting: Vec::new(),
        },
        &mut pumped,
    );
    assert!(session.chat_synced);
    assert_eq!(session.chat.current_turn_id(), Some("turn-1"));
    session.stop().unwrap();
}

/// #126 with #125's race: a broker that adopts a worker mid-race decides as
/// the worker does. The worker's Claude chat read turn 1's transcript end
/// and not yet its Stop; the next pass reads that Stop with turn 2's prompt
/// hook and entry, all in one second (a filesystem keeping whole seconds),
/// so only the owed Stop tells it is turn 1's. That mark goes with the
/// worker's `chat_snapshot`: turn 2 neither completes nor shows ready here.
#[tokio::test]
async fn an_adopted_workers_owed_stop_goes_with_its_chat_snapshot() {
    use crate::chat::adapter::Outcome;
    use crate::chat::session::State;
    let Setup { mut session, _dir } = launch("exec cat").await;
    settle(&mut session).await;
    let user = |id: &str, turn: &str, text: &str, at: i64| LogItem::UserMessage {
        id: id.into(),
        turn_id: turn.into(),
        text: text.into(),
        created_at_ms: at,
    };
    let hook = |text: &str, at: i64| AgentEvent::PromptSubmitted {
        text: text.into(),
        turn_id: None,
        at_ms: Some(at),
    };
    let stop = AgentEvent::TurnEnded { at_ms: Some(1_999) };
    // The worker's chat: turn 1 typed in the terminal, then its transcript
    // end (its Stop not read yet).
    let mut worker = ChatSession::new(session.process_gen.clone(), 0);
    worker.on_event(
        AgentEvent::SessionStarted {
            session_id: "s".into(),
            log_path: "/x/s.jsonl".into(),
            source: "startup".into(),
            same_log: false,
        },
        1,
        0,
    );
    worker.on_event(hook("first", 1_999), 2, 0);
    worker.on_log(user("u1", "t1", "first", 1_020), 2, 0);
    worker.on_log(
        LogItem::TurnEnded {
            turn_id: "t1".into(),
            outcome: Outcome::Done,
            at_ms: 1_500,
        },
        3,
        0,
    );
    assert_eq!(worker.status().state, State::Ready);
    // A new broker adopts the worker: its snapshot arrives.
    let mut pumped = Pumped::default();
    session.apply(
        WorkerMsg::ChatSnapshot {
            snapshot: worker.snapshot(500, 1 << 20),
            input_count: 0,
            chat_v1: true,
            reason: None,
            unavailable: Vec::new(),
            waiting: Vec::new(),
        },
        &mut pumped,
    );
    let _ = session.take_chat();
    // The next pass, in the worker's order (events, the log, turn ends).
    worker.on_event(hook("second", 1_999), 4, 0);
    worker.on_log(user("u2", "t2", "second", 1_700), 4, 0);
    worker.on_event(stop.clone(), 4, 0);
    session.apply(
        WorkerMsg::Chat {
            events: vec![hook("second", 1_999), stop],
            log: vec![user("u2", "t2", "second", 1_700)],
            input_count: 0,
            chat_v1: true,
            reason: None,
            unavailable: Vec::new(),
            gap: 0,
        },
        &mut pumped,
    );
    let outs = session.take_chat();
    assert!(
        !outs.iter().any(|o| matches!(o, Out::Complete { .. })),
        "{outs:?}"
    );
    assert_eq!(worker.status().state, State::Working);
    assert_eq!(session.chat.status().state, State::Working);
    assert_eq!(session.chat.current_turn_id(), Some("t2"));
    session.stop().unwrap();
}

/// A `model` switch's keys count as a draft until their Enter is written
/// (designs/agent-auth.md §5): written, the model is the session's and
/// nothing stays typed; typed without their Enter (`KEYS_WITHOUT_ENTER`),
/// they are terminal input from then on, so the next prompt is held.
#[tokio::test]
async fn model_keys_are_a_draft_until_their_enter_is_written() {
    let Setup { mut session, _dir } = launch("exec cat").await;
    settle(&mut session).await;
    let result = |seq: u64, ok: bool, error: Option<&str>| WorkerMsg::WriteResult {
        seq,
        ok,
        bytes_written: 0,
        dropped: false,
        no_effect: false,
        consumed: false,
        error: error.map(str::to_owned),
    };
    let typed = session.input_count;
    for (seq, model) in [(900, "opus"), (901, "haiku")] {
        session.model_writes.insert(seq, model.into());
        session.in_flight.insert(seq, (model.len(), WriteTag::Host));
    }
    assert_eq!(session.draft_count(), typed + 2);
    let mut pumped = Pumped::default();
    session.apply(result(900, true, None), &mut pumped);
    assert_eq!(session.model.as_deref(), Some("opus"));
    assert_eq!(
        (session.input_count, session.draft_count()),
        (typed, typed + 1)
    );
    session.apply(
        result(901, false, Some(crate::pty_session::KEYS_WITHOUT_ENTER)),
        &mut pumped,
    );
    assert_eq!(session.model.as_deref(), Some("opus"));
    assert_eq!(
        (session.input_count, session.draft_count()),
        (typed + 1, typed + 1)
    );
    assert!(session.chat.has_unsent_input(session.draft_count()));
}
