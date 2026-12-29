// A task at its turn's end (designs/messages-and-tasks.md §5, §8,
// designs/task-results.md §1), in the bridge: Completed with the turn's final
// answer as its reply, read from its session's chat history, or with the
// explicit reply its agent sent; Paused when the turn was interrupted or its
// answer couldn't be read; Working while that history settles or the reply's
// context publishes. The host's own tasks and the phone's, the fake agent
// ending each turn. Included beside the dispatch's, lifecycle's and recovery's
// tests, whose helpers and imports it shares.

use crate::runtime::collab::results as tr_results;

/// The turn the fake agent runs ends, its last assistant message `content`
/// (Claude's content blocks), the file written whole before the agent can
/// read it.
fn tr_finish(rig: &LocalRig, content: Value) {
    let tmp = rig.fake.join("complete.tmp");
    std::fs::write(&tmp, content.to_string()).unwrap();
    std::fs::rename(&tmp, rig.fake.join("complete")).unwrap();
}

/// One text block.
fn tr_text(text: &str) -> Value {
    json!([{"type": "text", "text": text}])
}

/// A tool call only: a turn without assistant text.
fn tr_tool_only() -> Value {
    json!([{"type": "tool_use", "id": "toolu-tr", "name": "Bash", "input": {"command": "ls"}}])
}

/// The one transcript the fake agent writes under `root`.
fn tr_transcript(root: &Path) -> PathBuf {
    let mut dirs = vec![root.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            if entry.file_type().unwrap().is_dir() {
                dirs.push(path);
            } else if path.parent().unwrap().ends_with("transcripts") {
                return path;
            }
        }
    }
    panic!("no transcript under {}", root.display());
}

/// The reply stored for `task`, if any.
fn tr_reply(rig: &LocalRig, task: &str) -> Option<tr_results::ResultRow> {
    tr_results::load(&rig.bridge.work.store.as_ref().unwrap().db, task).unwrap()
}

/// A task of this host's own to the rig's session, due in ten minutes: its
/// id, once the agent has `prompt` and its turn is known.
async fn tr_task(rig: &mut LocalRig, prompt: &str) -> String {
    let mut sent = rig.task();
    sent.prompt = prompt.into();
    sent.expires_at = host_now().wall_ms + 600_000;
    rig.enqueue(&sent);
    let id = sent.task_id.clone();
    rig.until(|r| input(r).contains(prompt) && stored_record(r, &id).turn_id.is_some())
        .await;
    id
}

/// `task` reaches `status` (its reason in brackets).
async fn tr_said(rig: &mut LocalRig, task: &str, status: &str) -> WorkRecord {
    rig.until(|r| said(r, task) == status).await;
    stored_record(rig, task)
}

/// `task`'s turn ended: its prompt's receipt is `completed`.
fn tr_turn_ended(rig: &LocalRig, task: &str) -> bool {
    let receipt = rig.bridge.task_receipt(&stored_record(rig, task));
    receipt.is_some_and(|rc| rc.state == wire::ReceiptState::Completed)
}

/// The rig's session has a reload of its history in flight, or not.
fn tr_reloading(rig: &mut LocalRig, on: bool) {
    let sid = rig.sid.clone();
    let session = rig.sessions.get_mut(&sid).unwrap();
    session.set_history_requested(on);
}

/// §8: a task's turn done completes it with its last assistant text as its
/// one reply (`submitted` at once, no context, marked `turn`, bound to the
/// turn the receipt names); its user message is stored with its turn. A reply
/// after it is refused, and nothing more is written.
#[test]
fn a_tasks_turn_done_completes_it_with_its_final_answer() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let task = tr_task(&mut rig, "TR_DONE").await;
        tr_finish(&rig, tr_text("The answer is 42.\nIt was found."));
        let record = tr_said(&mut rig, &task, "completed").await;
        let row = tr_reply(&rig, &task).expect("its answer");
        assert_eq!(
            (row.state, row.reply.text.as_str(), row.reply.turn),
            (
                ReplyState::Submitted,
                "The answer is 42.\nIt was found.",
                true
            )
        );
        let receipt = rig.bridge.task_receipt(&record).unwrap();
        let turn = receipt.result.expect("the turn's ids");
        assert_eq!(row.reply.binding.turn_id, turn.turn_id);
        assert_eq!(record.turn_id.as_deref(), Some(turn.turn_id.as_str()));
        assert_eq!(
            record.user_message_id.as_deref(),
            Some(turn.user_message_id.as_str())
        );
        // What `reply_query` answers: submitted, no context, its time.
        let wire = row.wire();
        assert_eq!(wire.result_id, tr_results::result_id(&task));
        assert!(wire.context.is_empty() && !wire.dropped);
        assert_eq!(wire.submitted_at, Some(row.created_ms));
        assert_eq!(wire.digest, row.digest);
        // A completed task takes no reply.
        let refused = reply(&mut rig, &task, "late", &[]).unwrap_err();
        assert!(refused.contains("is completed"), "{refused}");
        // Nothing more is written, pass after pass.
        count_writes(&rig);
        idle(&mut rig, 300).await;
        assert_eq!((writes(&rig, "work"), writes(&rig, "results")), (0, 0));
    });
}

/// §8: a turn done with no assistant text (a tool call only) completes its
/// task without an answer: no reply is stored (`reply_query` answers `null`).
#[test]
fn a_silent_turn_completes_without_an_answer() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let task = tr_task(&mut rig, "TR_SILENT").await;
        tr_finish(&rig, tr_tool_only());
        tr_said(&mut rig, &task, "completed").await;
        assert!(tr_reply(&rig, &task).is_none());
    });
}

/// §8: an answer over 16 KiB is stored cut at a character boundary, no
/// marker in it.
#[test]
fn an_answer_over_16_kib_is_cut() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let task = tr_task(&mut rig, "TR_CUT").await;
        tr_finish(&rig, tr_text(&"é".repeat(9_000)));
        tr_said(&mut rig, &task, "completed").await;
        let row = tr_reply(&rig, &task).unwrap();
        assert_eq!(row.reply.text, "é".repeat(8_192));
    });
}

/// §5: a turn someone interrupted (Esc, its `[Request interrupted by user]`
/// entry) leaves its task Paused, `interrupted`, with no automatic reply; its
/// agent is free, and takes the task queued behind it.
#[test]
fn an_interrupted_turn_pauses_its_task_and_frees_its_agent() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let task = tr_task(&mut rig, "TR_INTERRUPTED").await;
        let mut next = rig.task();
        next.prompt = "TR_NEXT".into();
        rig.enqueue(&next);
        tr_said(&mut rig, &next.task_id, "delivered (agent working)").await;
        std::fs::write(rig.fake.join("interrupt"), "").unwrap();
        tr_said(&mut rig, &task, "paused (interrupted)").await;
        assert!(tr_reply(&rig, &task).is_none());
        rig.until(|r| input(r).contains("TR_NEXT")).await;
        assert_eq!(said(&rig, &task), "paused (interrupted)");
    });
}

/// §6: a turn that ended in an error (Claude Code's own message, marked so
/// in its transcript) leaves its task Paused, `failed`, its text no answer;
/// its agent is free, and the next task's answer is its own.
#[test]
fn a_turn_that_ended_in_an_error_pauses_its_task() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let task = tr_task(&mut rig, "TR_ERROR").await;
        tr_finish(&rig, json!("API Error: 529 Overloaded"));
        tr_said(&mut rig, &task, "paused (failed)").await;
        assert!(tr_reply(&rig, &task).is_none());
        let next = tr_task(&mut rig, "TR_AFTER_ERROR").await;
        tr_finish(&rig, tr_text("Fine."));
        tr_said(&mut rig, &next, "completed").await;
        assert_eq!(tr_reply(&rig, &next).unwrap().reply.text, "Fine.");
        assert_eq!(said(&rig, &task), "paused (failed)");
    });
}

/// §5: while its turn waits for a person its task is Paused, `waiting for
/// approval` or `waiting for an answer`, and still holds its agent; Working
/// again once that is over, and Completed when the turn ends.
#[test]
fn a_turn_that_waits_for_a_person_pauses_its_task_and_keeps_its_agent() {
    use crate::runtime::worker_protocol::Held;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let task = tr_task(&mut rig, "TR_ASKS").await;
        let mut next = rig.task();
        next.prompt = "TR_BEHIND".into();
        rig.enqueue(&next);
        for (held, status) in [
            (Some(Held::Approval), "paused (waiting for approval)"),
            (None, "working"),
            (Some(Held::Question), "paused (waiting for an answer)"),
        ] {
            let sid = rig.sid.clone();
            rig.sessions.get_mut(&sid).unwrap().held = held;
            tr_said(&mut rig, &task, status).await;
            assert_eq!(said(&rig, &next.task_id), "delivered (agent working)");
        }
        assert!(!input(&rig).contains("TR_BEHIND"));
        tr_finish(&rig, tr_text("Answered."));
        tr_said(&mut rig, &task, "completed").await;
    });
}

/// While its session's history reload is in flight, a task whose turn ended
/// stays Working (its receipt completed); once the reload is answered, the
/// next pass completes it with the answer.
#[test]
fn the_answer_waits_while_the_history_reloads() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let task = tr_task(&mut rig, "TR_RELOAD").await;
        tr_reloading(&mut rig, true);
        tr_finish(&rig, tr_text("read after the reload"));
        rig.until(|r| tr_turn_ended(r, &task)).await;
        idle(&mut rig, 300).await;
        assert_eq!(said(&rig, &task), "working");
        assert!(tr_reply(&rig, &task).is_none());
        tr_reloading(&mut rig, false);
        tr_said(&mut rig, &task, "completed").await;
        assert_eq!(
            tr_reply(&rig, &task).unwrap().reply.text,
            "read after the reload"
        );
    });
}

/// A crash after the receipt completed, before the answer was read: the next
/// run's pass reads it from the history as it is then.
#[test]
fn a_crash_between_the_receipt_and_the_answer_reads_it_at_the_next_pass() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        // A pinned list (the restart opens it again).
        pin_phone(&mut rig, root);
        let task = tr_task(&mut rig, "TR_CRASH").await;
        tr_reloading(&mut rig, true);
        tr_finish(&rig, tr_text("captured after the crash"));
        rig.until(|r| tr_turn_ended(r, &task)).await;
        let os = ManualOs::at(host_now().wall_ms);
        restart(&mut rig, root, &os, false, false);
        // The next run's session has no reload in flight.
        tr_reloading(&mut rig, false);
        tr_said(&mut rig, &task, "completed").await;
        let row = tr_reply(&rig, &task).unwrap();
        assert_eq!(row.reply.text, "captured after the crash");
    });
}

/// §8: an explicit reply submitted in the turn is the answer at its end (the
/// turn's own last text isn't stored); until then the task is Working.
#[test]
fn an_explicit_reply_is_the_answer_of_its_turn() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let task = tr_task(&mut rig, "TR_EXPLICIT").await;
        reply(&mut rig, &task, "the agent's reply", &[]).unwrap();
        assert_eq!(said(&rig, &task), "working");
        tr_finish(&rig, tr_text("the turn's last text"));
        tr_said(&mut rig, &task, "completed").await;
        let row = tr_reply(&rig, &task).unwrap();
        assert_eq!(
            (row.reply.text.as_str(), row.reply.turn),
            ("the agent's reply", false)
        );
    });
}

/// `task`'s reply goes back to publishing its context, its next try far
/// off (a context that hasn't published yet), or is due now (`due`).
fn tr_publishing(rig: &LocalRig, task: &str, due: bool) {
    rig.bridge
        .work
        .store
        .as_ref()
        .unwrap()
        .db
        .execute(
            "UPDATE results SET state='publishing',detail=?2,submitted_at=NULL,next_try_ms=?3
            WHERE task_id=?1",
            rusqlite::params![task, tr_results::PUBLISHING, if due { 0 } else { i64::MAX }],
        )
        .unwrap();
}

/// A turn that ends while its explicit reply's context publishes leaves its
/// task Working, its agent free: the task queued behind it runs. Once the
/// reply is published, the task completes with it.
#[test]
fn a_reply_still_publishing_completes_its_task_once_published() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let task = tr_task(&mut rig, "TR_PUBLISHING").await;
        reply(&mut rig, &task, "the agent's reply", &[]).unwrap();
        tr_publishing(&rig, &task, false);
        let mut next = rig.task();
        next.prompt = "TR_BEHIND".into();
        rig.enqueue(&next);
        tr_finish(&rig, tr_text("the turn's last text"));
        rig.until(|r| input(r).contains("TR_BEHIND")).await;
        assert_eq!(said(&rig, &task), "working");
        tr_publishing(&rig, &task, true);
        tr_said(&mut rig, &task, "completed").await;
        let row = tr_reply(&rig, &task).unwrap();
        assert_eq!(
            (row.state, row.reply.text.as_str()),
            (ReplyState::Submitted, "the agent's reply")
        );
    });
}

/// A reply refused for good, in its turn or while its context publishes past
/// the turn's end, is replaced by the turn's final answer, cut to 16 KiB as
/// any; with no answer to replace it, it goes, so the task completed without
/// one has no reply (`reply_query` answers `null`).
#[test]
fn a_reply_refused_for_good_is_replaced_by_the_turns_answer() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let long = "x".repeat(20_000);
        for (past_the_end, content, answer) in [
            (
                true,
                tr_text("the turn's final answer"),
                Some("the turn's final answer"),
            ),
            (true, tr_text(&long), Some(&long[..16 * 1024])),
            (false, tr_tool_only(), None),
        ] {
            let prompt = format!("TR_REFUSED_{}", uuid::Uuid::new_v4());
            let task = tr_task(&mut rig, &prompt).await;
            reply(&mut rig, &task, "the agent's reply", &[]).unwrap();
            tr_publishing(&rig, &task, false);
            if past_the_end {
                tr_finish(&rig, content.clone());
                rig.until(|r| tr_turn_ended(r, &task)).await;
                idle(&mut rig, 300).await;
            }
            assert_eq!(said(&rig, &task), "working");
            rig.bridge
                .collab_reply_refused(&task, "context changed")
                .unwrap();
            if !past_the_end {
                idle(&mut rig, 300).await;
                assert_eq!(said(&rig, &task), "working", "in its turn");
                tr_finish(&rig, content);
            }
            tr_said(&mut rig, &task, "completed").await;
            let row = tr_reply(&rig, &task);
            assert_eq!(
                row.as_ref()
                    .map(|r| (r.state, r.reply.text.as_str(), r.reply.turn)),
                answer.map(|text| (ReplyState::Submitted, text, true))
            );
        }
    });
}

/// A task takes no reply past its expiry, compared on the delegated clock
/// (the wall clock is an hour short of it here): one still publishing its
/// context then is refused, though its publication is done, and its task,
/// whose turn is over, is Cancelled, `expired`, not Completed with it. A new
/// one for a task whose turn still runs is refused too, before any pass ends
/// that task, and nothing is stored.
#[test]
fn a_reply_past_its_tasks_expiry_is_refused() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let publishing = phone_task(&mut rig, &phone, "TR_LATE_PUBLISHED", start + HOUR);
        run_awaiting(&mut rig, &publishing, "TR_LATE_PUBLISHED", "the reply").await;
        let running = phone_task(&mut rig, &phone, "TR_LATE_REPLY", start + HOUR);
        turn_journaled(&mut rig, &running, "TR_LATE_REPLY").await;
        // Its publication is done, handed over at the next pass.
        let row = tr_reply(&rig, &publishing).unwrap();
        let (done, published) = tokio::sync::oneshot::channel();
        done.send(Ok(vec![snapshot("the published context")]))
            .unwrap();
        rig.bridge
            .work
            .context_jobs
            .insert(row.result_id, published);
        tr_publishing(&rig, &publishing, true);
        os.pass(HOUR);
        assert_eq!(
            reply(&mut rig, &running, "too late", &[]).unwrap_err(),
            format!("task {running} expired")
        );
        assert!(tr_reply(&rig, &running).is_none());
        passes(&mut rig, 3);
        assert!(host_now().wall_ms < start + HOUR);
        assert_eq!(said(&rig, &publishing), "cancelled (expired)");
        let row = tr_reply(&rig, &publishing).unwrap();
        assert_eq!(
            (row.state, row.detail.as_str(), row.reply.text.as_str()),
            (ReplyState::Refused, tr_results::EXPIRED, "the reply")
        );
    });
}

/// For a remote sender: the phone's task completes at its turn's end with
/// its answer, `work_query` and `reply_query` read it, and its reply is kept
/// 30 days from its settling.
#[test]
fn a_remote_tasks_answer_is_read_with_reply_query_and_kept_30_days() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let task = enqueue(&mut rig, &phone, "TR_DELEGATED");
        rig.until(|r| input(r).contains("TR_DELEGATED")).await;
        tr_finish(&rig, tr_text("the delegated answer"));
        let n = tr_said(&mut rig, &task, "completed").await.state.n;
        let request = query(&rig, &task);
        let work = as_phone(&mut rig, &phone, &request).unwrap();
        assert_eq!(answered(&work), format!("completed n {n}"));
        let request = hw::Request::ReplyQuery {
            v: 1,
            id: uuid::Uuid::new_v4().to_string(),
            host: rig.bridge.work_host(),
            task_id: task.clone(),
        };
        let Ok(ResultBody::Reply { reply: Some(read) }) = as_phone(&mut rig, &phone, &request)
        else {
            panic!("a reply");
        };
        assert_eq!(
            (read.state, read.text.as_str()),
            (ReplyState::Submitted, "the delegated answer")
        );
        let kept: Option<u64> = rig
            .bridge
            .work
            .store
            .as_ref()
            .unwrap()
            .db
            .query_row(
                "SELECT retain_until_ms FROM results WHERE task_id=?1",
                [&task],
                |r| r.get(0),
            )
            .unwrap();
        let kept = kept.expect("kept from its settling");
        let now = host_now().wall_ms;
        assert!(
            kept > now + crate::runtime::host_work::KEPT_REPLY_MS - 60_000
                && kept <= now + crate::runtime::host_work::KEPT_REPLY_MS,
            "{kept}"
        );
    });
}

/// A task whose turn ended, its answer not read yet, is still Working, and
/// its sender's `work_interrupt` finds no turn: nothing is written; then it
/// completes.
#[test]
fn a_work_interrupt_after_the_turns_end_writes_nothing() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let task = enqueue(&mut rig, &phone, "TR_DELEGATED_WAIT");
        rig.until(|r| input(r).contains("TR_DELEGATED_WAIT")).await;
        tr_reloading(&mut rig, true);
        tr_finish(&rig, tr_text("read once settled"));
        rig.until(|r| tr_turn_ended(r, &task) && said(r, &task) == "working")
            .await;
        let interrupt = hw::Request::Item(items::Request::WorkInterrupt {
            v: 1,
            id: uuid::Uuid::new_v4().to_string(),
            host: rig.bridge.work_host(),
            task_id: task.clone(),
            rollback: None,
        });
        let before = stored(&rig, &task);
        let reply = as_phone(&mut rig, &phone, &interrupt).unwrap();
        assert_eq!(answered(&reply), format!("working n {}", before.n));
        assert_eq!(stored(&rig, &task), before);
        assert_eq!(escs(&rig), 0);
        tr_reloading(&mut rig, false);
        tr_said(&mut rig, &task, "completed").await;
        assert_eq!(
            tr_reply(&rig, &task).unwrap().reply.text,
            "read once settled"
        );
    });
}

/// A broker restart mid-turn: the turn ends while the runtime is down; the
/// next broker reconciles the adopted chat (the turn ended: its receipt
/// completes with its outcome and turn ids), and the task completes with the
/// answer the restored history holds, its prompt written once.
#[test]
fn a_restart_mid_turn_reconciled_to_done_completes_from_the_history() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        passes(&mut rig, 2);
        let task = phone_task(&mut rig, &phone, "TR_RESTART", start + 3 * HOUR);
        hold_host_work(&mut rig);
        let attempt = submitted_attempt(&mut rig, &task, "TR_RESTART");
        rig.until(|r| r.bridge.host.recorded_turn(&attempt).is_some())
            .await;
        // The turn ends while no broker reads it: the worker's chat has it.
        tr_finish(&rig, tr_text("finished while the runtime was down"));
        let sid = rig.sid.clone();
        let deadline = Instant::now() + Duration::from_secs(60);
        while rig.sessions[&sid].chat.status().state != ChatState::Ready {
            assert!(Instant::now() < deadline, "the turn never ended");
            rig.sessions.get_mut(&sid).unwrap().pump();
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        restart(&mut rig, root, &os, false, true);
        tr_said(&mut rig, &task, "completed").await;
        let row = tr_reply(&rig, &task).unwrap();
        assert_eq!(row.reply.text, "finished while the runtime was down");
        assert_eq!(input(&rig).matches("TR_RESTART").count(), 1);
        assert_eq!(attempts(&rig, &task), [(attempt, Some("started".into()))]);
    });
}

/// The person at the terminal pressed Esc before the agent said a word and
/// sent the prompt again with a word added: no record ends the task's turn.
/// The task completes with the turn that follows, and the session takes the
/// next one (before, it never did).
#[test]
fn a_task_whose_turn_never_ends_completes_with_the_next_turn() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let task = tr_task(&mut rig, "TR_AGAIN").await;
        let log = tr_transcript(root);
        let line = json!({"type": "user", "uuid": "u-again", "promptId": "turn-again",
            "timestamp": "2027-01-01T00:00:00.000Z",
            "message": {"role": "user", "content": "TR_AGAIN please"}});
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new().append(true).open(log).unwrap();
        file.write_all(format!("{line}\n").as_bytes()).unwrap();
        let sid = rig.sid.clone();
        rig.until(|r| r.sessions[&sid].chat.current_turn_id() == Some("turn-again"))
            .await;
        assert_eq!(said(&rig, &task), "working");
        tr_finish(&rig, tr_text("the answer to both"));
        tr_said(&mut rig, &task, "completed").await;
        assert_eq!(
            tr_reply(&rig, &task).unwrap().reply.text,
            "the answer to both"
        );
        tr_task(&mut rig, "TR_AFTER").await;
    });
}

/// While a live worker that offers chat hasn't sent its `chat_snapshot` (an
/// adopted worker's, after a restart), the task stays Working, holding its
/// session; once the snapshot arrived it completes with the answer.
#[test]
fn the_answer_waits_for_an_adopted_workers_chat() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let task = tr_task(&mut rig, "TR_SNAPSHOT").await;
        let sid = rig.sid.clone();
        assert!(rig.sessions[&sid].chat_offered && rig.sessions[&sid].is_live());
        // Its chat not the worker's yet, as an adopted worker's is until
        // its snapshot comes.
        rig.sessions.get_mut(&sid).unwrap().chat_synced = false;
        tr_finish(&rig, tr_text("read from the snapshot"));
        rig.until(|r| tr_turn_ended(r, &task)).await;
        idle(&mut rig, 300).await;
        assert_eq!(said(&rig, &task), "working");
        assert!(tr_reply(&rig, &task).is_none());
        // The snapshot arrives.
        rig.sessions.get_mut(&sid).unwrap().chat_synced = true;
        tr_said(&mut rig, &task, "completed").await;
        assert_eq!(
            tr_reply(&rig, &task).unwrap().reply.text,
            "read from the snapshot"
        );
    });
}

/// The wait for the history is bounded by the task's expiry, on the
/// delegated clock: past it, one still settling isn't read and the task is
/// Cancelled, `expired`, with no reply and no Esc (its turn had ended). A
/// worker that never answers holds neither the task nor its session.
#[test]
fn the_wait_for_the_answer_ends_at_the_expiry() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let task = phone_task(&mut rig, &phone, "TR_DELEGATED_DEADLINE", start + HOUR);
        rig.until(|r| input(r).contains("TR_DELEGATED_DEADLINE"))
            .await;
        tr_reloading(&mut rig, true);
        tr_finish(&rig, tr_text("never read"));
        rig.until(|r| tr_turn_ended(r, &task)).await;
        passes(&mut rig, 3);
        assert_eq!(said(&rig, &task), "working");
        os.pass(HOUR + 1_000);
        tr_said(&mut rig, &task, "cancelled (expired)").await;
        assert!(tr_reply(&rig, &task).is_none());
        assert_eq!(escs(&rig), 0, "no Esc: its turn had ended");
    });
}

/// A task whose session is gone by the time its answer is read (its worker
/// stopped while its history settled) has no history to read it from:
/// Paused, `answer not read`, with no reply.
#[test]
fn an_answer_whose_session_is_gone_is_not_read() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let task = tr_task(&mut rig, "TR_GONE").await;
        tr_reloading(&mut rig, true);
        tr_finish(&rig, tr_text("lost with its session"));
        rig.until(|r| tr_turn_ended(r, &task)).await;
        let session = rig.sessions.remove(&rig.sid.clone()).unwrap();
        let _ = session.stop();
        tr_said(&mut rig, &task, "paused (answer not read)").await;
        assert!(tr_reply(&rig, &task).is_none());
    });
}
