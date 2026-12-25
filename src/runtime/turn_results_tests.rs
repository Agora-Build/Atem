// Results at the turn's end (designs/messages-and-tasks.md §8,
// designs/task-results.md §1, the bridge's tests of §1.12), in the bridge:
// a task completes at its turn's end with the turn's final answer as its
// reply, read from its session's chat history; an interrupted turn fails
// it; the capture waits while that history settles; an explicit reply
// wins; the publishing window. v1 tasks
// on the rig's session (a channel sender attached as its channel attaches
// it), delegated ones with the phone, the fake agent ending each turn.
// Included beside the delegated dispatch's, lifecycle's and recovery's tests,
// whose helpers and imports it shares.

use crate::runtime::collab::results as tr_results;
use crate::runtime::turn_results as turn_end;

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

/// The reply stored for `task`, if any.
fn tr_reply(rig: &LocalRig, task: &str) -> Option<tr_results::ResultRow> {
    tr_results::load(&rig.bridge.work.store.as_ref().unwrap().db, task).unwrap()
}

/// A v1 `work_enqueue` task of `service:holder`, a channel sender holding
/// `control` attached to the session host as its channel attaches it,
/// through route `r` (which consents to it): its record as the v1 enqueue
/// writes it (no message frame), `submitted`, and `prompt` submitted on that
/// attachment as the v1 dispatch submits it. Its id, once the agent has the
/// prompt and its turn is known.
async fn tr_v1_task(rig: &mut LocalRig, prompt: &str) -> String {
    let att = controller(rig);
    let consents = &mut rig.bridge.work.config.routes[0].principals;
    if !consents.iter().any(|p| p == "service:holder") {
        consents.push("service:holder".into());
    }
    tr_v1_task_on(rig, &att, "service:holder", "r", prompt).await
}

/// The phone's v1 `work_enqueue` task (the device list pinned with the
/// phone and its route `rm`), its prompt submitted on the phone's attachment
/// as [`tr_v1_task`] does: its id and the phone's authority, as its channel
/// resolves it (what its requests carry).
async fn tr_v1_phone_task(rig: &mut LocalRig, root: &Path, prompt: &str) -> (String, Authority) {
    let (_, phone) = pin_phone(rig, root);
    let att = uuid::Uuid::new_v4().to_string();
    rig.bridge
        .host
        .connect(Attach {
            client: "test-phone".into(),
            principal: PHONE.into(),
            attachment_gen: att.clone(),
            permissions: vec![Permission::View, Permission::Control],
            client_kind: ClientKind::Native,
            authorization_ms: 60_000,
        })
        .unwrap();
    rig.bridge
        .host
        .welcome_r9(&att, rig.bridge.clock.now())
        .unwrap();
    let id = tr_v1_task_on(rig, &att, PHONE, "rm", prompt).await;
    (id, phone)
}

/// `principal`'s v1 task through `route` (`submitted`, as the v1 enqueue
/// writes it), its prompt submitted on `att` as the v1 dispatch submits
/// it: its id, once the agent has the prompt and its turn is known.
async fn tr_v1_task_on(
    rig: &mut LocalRig,
    att: &str,
    principal: &str,
    route: &str,
    prompt: &str,
) -> String {
    let control_gen = rig.bridge.host.control_gen(principal);
    let id = insert_task(
        rig,
        principal,
        control_gen,
        WorkState::Submitted,
        host_now().wall_ms + 600_000,
    );
    let mut record = stored_record(rig, &id);
    record.route = Some(accepted_route(route));
    rig.bridge
        .work
        .store
        .as_ref()
        .unwrap()
        .save_work(&record)
        .unwrap();
    let att = att.to_string();
    let (binding, _) = rig
        .bridge
        .host
        .binding_for_work(&att, &record.task.target)
        .unwrap();
    let submit = json!({"type": "session", "data": {"v": 1, "op": "submit",
        "id": uuid::Uuid::new_v4().to_string(), "binding": binding,
        "request_id": record.status.receipt_id, "kind": "prompt",
        "payload": {"text": prompt}, "acquire": true}});
    let effects =
        rig.bridge
            .host
            .receive(&att, submit.to_string().as_bytes(), rig.bridge.clock.now());
    rig.bridge.exec(
        effects,
        &mut Cx {
            client: &rig.app.astation_client,
            sessions: &mut rig.sessions,
        },
    );
    rig.bridge.host.mark_task(&record.status.receipt_id);
    rig.until(|r| input(r).contains(prompt) && stored_record(r, &id).turn_id.is_some())
        .await;
    id
}

/// `task` reaches `state`.
async fn tr_state(rig: &mut LocalRig, task: &str, state: WorkState) -> WorkRecord {
    rig.until(|r| stored_record(r, task).status.state == state)
        .await;
    stored_record(rig, task)
}

/// `status` as the client core reads it: valid, and the answer to its
/// task's `work_query`.
fn tr_reads(rig: &LocalRig, status: &WorkStatus) {
    assert!(status.valid(), "{status:?}");
    let host = rig.bridge.work_host();
    let query = hw::Request::WorkQuery {
        v: 1,
        id: uuid::Uuid::new_v4().to_string(),
        host: host.clone(),
        task_id: status.task_id.clone(),
    };
    let json = hw::result(
        &uuid::Uuid::new_v4().to_string(),
        query.id(),
        &host,
        &uuid::Uuid::new_v4().to_string(),
        "channel",
        ResultBody::Work {
            work: status.clone(),
        },
    );
    let answer = hw::Response::from_data(&json["data"]).unwrap();
    assert!(answer.answers(&query), "{status:?}");
}

/// The snapshot naming `task`'s own reply (`digest`; none: it has none).
fn tr_naming(task: &str, digest: Option<&str>) -> Option<hw::ContextSnapshot> {
    Some(hw::ContextSnapshot::naming_reply(task, digest))
}

/// §1.4, §1.6, §1.8: a v1 task's turn done completes it with its last
/// assistant text as its one reply (`submitted` at once, no context, marked
/// `turn`, bound to the turn the receipt names), its result the snapshot
/// naming that reply, read by the client core as the answer to its
/// `work_query`; its user message is stored with its turn. A reply after it
/// is refused.
#[test]
fn a_v1_tasks_turn_done_completes_it_with_its_final_answer() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let task = tr_v1_task(&mut rig, "TR_V1_DONE").await;
        tr_finish(&rig, tr_text("The answer is 42.\nIt was found."));
        let record = tr_state(&mut rig, &task, WorkState::Completed).await;
        let row = tr_reply(&rig, &task).expect("its answer");
        assert_eq!(
            (row.state, row.reply.text.as_str(), row.reply.turn),
            (
                ReplyState::Submitted,
                "The answer is 42.\nIt was found.",
                true
            )
        );
        assert_eq!(record.status.detail, turn_end::ANSWER_IS_THE_REPLY);
        assert_eq!(record.status.result, tr_naming(&task, Some(&row.digest)));
        tr_reads(&rig, &record.status);
        let receipt = rig.bridge.host.receipt(&record.status.receipt_id).unwrap();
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

/// §1.3 rule 3, §1.4: a turn done with no assistant text (a tool call
/// only) completes its task without an answer: its result names no reply,
/// and none is stored (`reply_query` answers `null`).
#[test]
fn a_silent_v1_turn_completes_without_an_answer() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let task = tr_v1_task(&mut rig, "TR_V1_SILENT").await;
        tr_finish(&rig, tr_tool_only());
        let record = tr_state(&mut rig, &task, WorkState::Completed).await;
        assert_eq!(record.status.detail, turn_end::WITHOUT_AN_ANSWER);
        assert_eq!(record.status.result, tr_naming(&task, None));
        assert!(tr_reply(&rig, &task).is_none());
        tr_reads(&rig, &record.status);
    });
}

/// §1.7: an answer over 16 KiB is stored cut at a character boundary, no
/// marker in it; the detail says so (the text Astation matches).
#[test]
fn a_v1_answer_over_16_kib_is_cut() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let task = tr_v1_task(&mut rig, "TR_V1_CUT").await;
        tr_finish(&rig, tr_text(&"é".repeat(9_000)));
        let record = tr_state(&mut rig, &task, WorkState::Completed).await;
        assert_eq!(record.status.detail, turn_end::ANSWER_CUT);
        let row = tr_reply(&rig, &task).unwrap();
        assert_eq!(row.reply.text, "é".repeat(8_192));
        assert_eq!(record.status.result, tr_naming(&task, Some(&row.digest)));
        tr_reads(&rig, &record.status);
    });
}

/// §1.4: a turn that ended interrupted (Esc, its `[Request interrupted by
/// user]` entry) fails its task, `turn interrupted`, with no result and no
/// automatic reply.
#[test]
fn an_interrupted_v1_turn_fails_its_task() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let task = tr_v1_task(&mut rig, "TR_V1_INTERRUPTED").await;
        std::fs::write(rig.fake.join("interrupt"), "").unwrap();
        let record = tr_state(&mut rig, &task, WorkState::Failed).await;
        assert_eq!(record.status.detail, turn_end::TURN_INTERRUPTED);
        assert_eq!(record.status.result, None);
        assert!(tr_reply(&rig, &task).is_none());
        tr_reads(&rig, &record.status);
    });
}

/// §1.3 "A reload in flight", §1.4: while its session's history reload is
/// in flight, a task whose turn ended stays `submitted`, `turn ended;
/// reading its answer` (its receipt completed); once the reload is
/// answered, the next pass completes it with the answer.
#[test]
fn the_capture_waits_while_the_history_reloads() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let task = tr_v1_task(&mut rig, "TR_V1_RELOAD").await;
        let sid = rig.sid.clone();
        rig.sessions
            .get_mut(&sid)
            .unwrap()
            .set_history_requested(true);
        tr_finish(&rig, tr_text("read after the reload"));
        let receipt = stored_record(&rig, &task).status.receipt_id;
        rig.until(|r| {
            r.bridge.host.receipt(&receipt).unwrap().state == wire::ReceiptState::Completed
                && stored_record(r, &task).status.detail == turn_end::READING_ITS_ANSWER
        })
        .await;
        idle(&mut rig, 300).await;
        let waiting = stored_record(&rig, &task);
        assert_eq!(
            (waiting.status.state, waiting.status.detail.as_str()),
            (WorkState::Submitted, turn_end::READING_ITS_ANSWER)
        );
        assert!(tr_reply(&rig, &task).is_none());
        tr_reads(&rig, &waiting.status);
        rig.sessions
            .get_mut(&sid)
            .unwrap()
            .set_history_requested(false);
        let record = tr_state(&mut rig, &task, WorkState::Completed).await;
        assert_eq!(record.status.detail, turn_end::ANSWER_IS_THE_REPLY);
        assert_eq!(
            tr_reply(&rig, &task).unwrap().reply.text,
            "read after the reload"
        );
    });
}

/// §1.4 "A crash after the receipt completed, before the capture": the
/// next run's pass captures from the history as it is then.
#[test]
fn a_crash_between_the_receipt_and_the_capture_captures_at_the_next_pass() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        // A pinned list (the restart opens it again).
        pin_phone(&mut rig, root);
        let task = tr_v1_task(&mut rig, "TR_V1_CRASH").await;
        let sid = rig.sid.clone();
        rig.sessions
            .get_mut(&sid)
            .unwrap()
            .set_history_requested(true);
        tr_finish(&rig, tr_text("captured after the crash"));
        rig.until(|r| stored_record(r, &task).status.detail == turn_end::READING_ITS_ANSWER)
            .await;
        let os = ManualOs::at(host_now().wall_ms);
        restart(&mut rig, root, &os, false, false);
        // The next run's session has no reload in flight.
        rig.sessions
            .get_mut(&sid)
            .unwrap()
            .set_history_requested(false);
        let record = tr_state(&mut rig, &task, WorkState::Completed).await;
        assert_eq!(record.status.detail, turn_end::ANSWER_IS_THE_REPLY);
        let row = tr_reply(&rig, &task).unwrap();
        assert_eq!(row.reply.text, "captured after the crash");
        assert_eq!(record.status.result, tr_naming(&task, Some(&row.digest)));
    });
}

/// §1.8: an explicit reply submitted in the turn is the result at its end
/// (the turn's own last text isn't stored); the task's detail says how the
/// reply stands until then.
#[test]
fn an_explicit_reply_is_the_result_of_its_turn() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let task = tr_v1_task(&mut rig, "TR_V1_EXPLICIT").await;
        reply(&mut rig, &task, "the agent's reply", &[]).unwrap();
        let record = stored_record(&rig, &task);
        assert_eq!(
            (record.status.state, record.status.detail.as_str()),
            (WorkState::Submitted, "reply submitted")
        );
        tr_finish(&rig, tr_text("the turn's last text"));
        let record = tr_state(&mut rig, &task, WorkState::Completed).await;
        assert_eq!(record.status.detail, turn_end::REPLY_IS_THE_RESULT);
        let row = tr_reply(&rig, &task).unwrap();
        assert_eq!(
            (row.reply.text.as_str(), row.reply.turn),
            ("the agent's reply", false)
        );
        assert_eq!(record.status.result, tr_naming(&task, Some(&row.digest)));
        tr_reads(&rig, &record.status);
    });
}

/// A v1 task whose turn ends after its route approval changed fails as any
/// v1 task does once its turn ends (`route changed`): its answer isn't
/// kept.
#[test]
fn a_v1_turn_ended_under_a_changed_route_fails_and_keeps_no_answer() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let task = tr_v1_task(&mut rig, "TR_V1_ROUTE_CHANGED").await;
        rig.bridge.work.config.routes[0].revision = 2;
        idle(&mut rig, 300).await;
        assert_eq!(
            stored_record(&rig, &task).status.state,
            WorkState::Submitted,
            "a running turn is left to its end"
        );
        tr_finish(&rig, tr_text("not kept"));
        let record = tr_state(&mut rig, &task, WorkState::Failed).await;
        assert_eq!(record.status.detail, "route changed");
        assert_eq!(record.status.result, None);
        assert!(tr_reply(&rig, &task).is_none());
        tr_reads(&rig, &record.status);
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

/// §1.5, §1.8: a turn that ends while its explicit reply's context
/// publishes leaves its task `awaiting_result` (`reply received; publishing
/// its context`), holding no session's queue; once the reply is published,
/// the task completes with it.
#[test]
fn the_publishing_window_completes_with_the_published_reply() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let task = tr_v1_task(&mut rig, "TR_V1_PUBLISHING").await;
        reply(&mut rig, &task, "the agent's reply", &[]).unwrap();
        tr_publishing(&rig, &task, false);
        tr_finish(&rig, tr_text("the turn's last text"));
        let record = tr_state(&mut rig, &task, WorkState::AwaitingResult).await;
        assert_eq!(
            record.status.detail,
            "reply received; publishing its context"
        );
        assert_eq!(record.status.result, None);
        tr_reads(&rig, &record.status);
        tr_publishing(&rig, &task, true);
        let record = tr_state(&mut rig, &task, WorkState::Completed).await;
        assert_eq!(record.status.detail, turn_end::REPLY_IS_THE_RESULT);
        let row = tr_reply(&rig, &task).unwrap();
        assert_eq!(
            (row.state, row.reply.text.as_str()),
            (ReplyState::Submitted, "the agent's reply")
        );
        assert_eq!(record.status.result, tr_naming(&task, Some(&row.digest)));
    });
}

/// §1.8: a reply refused for good in the publishing window is replaced by
/// the turn's final answer, read from the history then, and the task
/// completes, its detail naming the refusal; a reply refused at the task's
/// deadline replaces nothing (the task expires as any awaiting its result).
#[test]
fn a_reply_refused_in_the_publishing_window_is_replaced_by_the_answer() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let task = tr_v1_task(&mut rig, "TR_V1_REFUSED").await;
        reply(&mut rig, &task, "the agent's reply", &[]).unwrap();
        tr_publishing(&rig, &task, false);
        tr_finish(&rig, tr_text("the turn's final answer"));
        tr_state(&mut rig, &task, WorkState::AwaitingResult).await;
        // Refused at its deadline: nothing replaces it.
        rig.bridge
            .collab_reply_refused(&task, tr_results::EXPIRED, &rig.sessions)
            .unwrap();
        let record = stored_record(&rig, &task);
        assert_eq!(
            (record.status.state, record.status.detail.as_str()),
            (
                WorkState::AwaitingResult,
                "reply refused (expired before context publication)"
            )
        );
        // Refused for good otherwise: the answer replaces it.
        tr_publishing(&rig, &task, false);
        rig.bridge
            .collab_reply_refused(&task, "context changed", &rig.sessions)
            .unwrap();
        let record = stored_record(&rig, &task);
        assert_eq!(record.status.state, WorkState::Completed);
        assert_eq!(
            record.status.detail,
            turn_end::answer_replacing("context changed")
        );
        let row = tr_reply(&rig, &task).unwrap();
        assert_eq!(
            (row.state, row.reply.text.as_str(), row.reply.turn),
            (ReplyState::Submitted, "the turn's final answer", true)
        );
        assert_eq!(record.status.result, tr_naming(&task, Some(&row.digest)));
        tr_reads(&rig, &record.status);
    });
}

/// §1.8: a reply refused in the turn is replaced at its end; with no
/// answer to replace it, it goes, so the task completed without one has no
/// reply (`reply_query` answers `null`).
#[test]
fn a_reply_refused_in_a_silent_turn_leaves_no_reply() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let task = tr_v1_task(&mut rig, "TR_V1_REFUSED_SILENT").await;
        reply(&mut rig, &task, "the agent's reply", &[]).unwrap();
        tr_publishing(&rig, &task, false);
        rig.bridge
            .collab_reply_refused(&task, "context changed", &rig.sessions)
            .unwrap();
        assert_eq!(
            stored_record(&rig, &task).status.state,
            WorkState::Submitted,
            "in its turn"
        );
        tr_finish(&rig, tr_tool_only());
        let record = tr_state(&mut rig, &task, WorkState::Completed).await;
        assert_eq!(record.status.detail, turn_end::WITHOUT_AN_ANSWER);
        assert_eq!(record.status.result, tr_naming(&task, None));
        assert!(tr_reply(&rig, &task).is_none());
    });
}

/// designs/messages-and-tasks.md §8: a message's agent recipient follows
/// the one rule: its turn's end completes it with the turn's last text as
/// its one reply, nobody completing it from the sender's side; a silent
/// turn completes it with no answer.
#[test]
fn a_message_tasks_turn_done_completes_it_with_its_final_answer() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let (publish, task) = phone_message(&rig, "TR_MESSAGE_TASK", None);
        as_phone(&mut rig, &phone, &publish).unwrap();
        assert!(stored_record(&rig, &task).message.is_some(), "a message's");
        rig.until(|r| input(r).contains("TR_MESSAGE_TASK")).await;
        tr_finish(&rig, tr_text("a message's answer"));
        let record = tr_state(&mut rig, &task, WorkState::Completed).await;
        assert_eq!(record.status.detail, turn_end::ANSWER_IS_THE_REPLY);
        let row = tr_reply(&rig, &task).unwrap();
        assert_eq!(
            (row.state, row.reply.text.as_str(), row.reply.turn),
            (ReplyState::Submitted, "a message's answer", true)
        );
        assert_eq!(record.status.result, tr_naming(&task, Some(&row.digest)));
        tr_reads(&rig, &record.status);
        // A silent turn: completed, no answer.
        let (publish, silent) = phone_message(&rig, "TR_MESSAGE_SILENT", None);
        as_phone(&mut rig, &phone, &publish).unwrap();
        rig.until(|r| input(r).contains("TR_MESSAGE_SILENT")).await;
        tr_finish(&rig, tr_tool_only());
        let record = tr_state(&mut rig, &silent, WorkState::Completed).await;
        assert_eq!(record.status.detail, turn_end::WITHOUT_AN_ANSWER);
        assert_eq!(record.status.result, tr_naming(&silent, None));
        assert!(tr_reply(&rig, &silent).is_none());
    });
}

/// §1.4, §1.6, §1.8 for a delegated sender: the phone's task completes at
/// its turn's end with its answer, `work_query` and `reply_query` read it
/// (the naming snapshot's digest the reply's), and its reply is kept 30
/// days from its settling.
#[test]
fn a_delegated_tasks_answer_is_read_with_reply_query_and_kept_30_days() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let task = enqueue(&mut rig, &phone, "TR_DELEGATED");
        rig.until(|r| input(r).contains("TR_DELEGATED")).await;
        tr_finish(&rig, tr_text("the delegated answer"));
        tr_state(&mut rig, &task, WorkState::Completed).await;
        let host = rig.bridge.work_host();
        let ask = |rig: &mut LocalRig, req: hw::Request| as_phone(rig, &phone, &req);
        let id = || uuid::Uuid::new_v4().to_string();
        let Ok(ResultBody::Work { work }) = ask(
            &mut rig,
            hw::Request::WorkQuery {
                v: 1,
                id: id(),
                host: host.clone(),
                task_id: task.clone(),
            },
        ) else {
            panic!("a work result");
        };
        let Ok(ResultBody::Reply { reply: Some(read) }) = ask(
            &mut rig,
            hw::Request::ReplyQuery {
                v: 1,
                id: id(),
                host: host.clone(),
                task_id: task.clone(),
            },
        ) else {
            panic!("a reply");
        };
        assert_eq!(
            (work.state, work.detail.as_str()),
            (WorkState::Completed, turn_end::ANSWER_IS_THE_REPLY)
        );
        assert_eq!(
            (read.state, read.text.as_str()),
            (ReplyState::Submitted, "the delegated answer")
        );
        assert_eq!(work.result, tr_naming(&task, Some(&read.digest)));
        tr_reads(&rig, &work);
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

/// §1.3, §1.4: a delegated task in the capture wait reads `turn ended;
/// reading its answer`, and its sender's `work_interrupt` is answered `not
/// running` (no turn runs), nothing written; then it completes.
#[test]
fn the_capture_wait_answers_work_interrupt_not_running() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let task = enqueue(&mut rig, &phone, "TR_DELEGATED_WAIT");
        rig.until(|r| input(r).contains("TR_DELEGATED_WAIT")).await;
        let sid = rig.sid.clone();
        rig.sessions
            .get_mut(&sid)
            .unwrap()
            .set_history_requested(true);
        tr_finish(&rig, tr_text("read once settled"));
        rig.until(|r| stored_record(r, &task).status.detail == turn_end::READING_ITS_ANSWER)
            .await;
        let interrupt = hw::Request::WorkInterrupt {
            v: 1,
            id: uuid::Uuid::new_v4().to_string(),
            host: rig.bridge.work_host(),
            task_id: task.clone(),
            rollback: None,
        };
        let escs = std::fs::read(rig.fake.join("input")).unwrap().len();
        let Ok(ResultBody::Work { work }) = as_phone(&mut rig, &phone, &interrupt) else {
            panic!("a work result");
        };
        assert_eq!(
            (work.state, work.detail.as_str()),
            (WorkState::Submitted, details::NOT_RUNNING)
        );
        assert_eq!(
            stored_record(&rig, &task).status.detail,
            turn_end::READING_ITS_ANSWER,
            "never stored"
        );
        assert_eq!(std::fs::read(rig.fake.join("input")).unwrap().len(), escs);
        rig.sessions
            .get_mut(&sid)
            .unwrap()
            .set_history_requested(false);
        let record = tr_state(&mut rig, &task, WorkState::Completed).await;
        assert_eq!(
            tr_reply(&rig, &task).unwrap().reply.text,
            "read once settled"
        );
        assert_eq!(record.status.detail, turn_end::ANSWER_IS_THE_REPLY);
    });
}

/// §1.4 "A broker restart mid-turn, delegated": the turn ends while the
/// runtime is down; the next broker reconciles the adopted chat (the turn
/// ended: its receipt completes with its outcome and turn ids), and the
/// task completes with the answer the restored history holds, its prompt
/// written once.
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
        let record = tr_state(&mut rig, &task, WorkState::Completed).await;
        assert_eq!(record.status.detail, turn_end::ANSWER_IS_THE_REPLY);
        let row = tr_reply(&rig, &task).unwrap();
        assert_eq!(row.reply.text, "finished while the runtime was down");
        assert_eq!(record.status.result, tr_naming(&task, Some(&row.digest)));
        assert_eq!(input(&rig).matches("TR_RESTART").count(), 1);
        assert_eq!(
            attempts(&rig, &task),
            [(attempt, Some("started".into()), true)]
        );
    });
}

/// Decision 8 (§1.4's crash row: the history "restored from the worker's
/// snapshot"): while a live worker that offers chat hasn't sent its
/// `chat_snapshot` (an adopted worker's, after a restart), the capture
/// waits, `turn ended; reading its answer`, holding its session; once the
/// snapshot arrived it completes with the answer.
#[test]
fn the_capture_waits_for_an_adopted_workers_chat() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let task = tr_v1_task(&mut rig, "TR_V1_SNAPSHOT").await;
        let sid = rig.sid.clone();
        assert!(rig.sessions[&sid].chat_offered && rig.sessions[&sid].is_live());
        // Its chat not the worker's yet, as an adopted worker's is until
        // its snapshot comes.
        rig.sessions.get_mut(&sid).unwrap().chat_synced = false;
        tr_finish(&rig, tr_text("read from the snapshot"));
        rig.until(|r| stored_record(r, &task).status.detail == turn_end::READING_ITS_ANSWER)
            .await;
        idle(&mut rig, 300).await;
        let waiting = stored_record(&rig, &task);
        assert_eq!(waiting.status.state, WorkState::Submitted);
        assert!(tr_reply(&rig, &task).is_none());
        // The snapshot arrives.
        rig.sessions.get_mut(&sid).unwrap().chat_synced = true;
        let record = tr_state(&mut rig, &task, WorkState::Completed).await;
        assert_eq!(record.status.detail, turn_end::ANSWER_IS_THE_REPLY);
        assert_eq!(
            tr_reply(&rig, &task).unwrap().reply.text,
            "read from the snapshot"
        );
    });
}

/// The capture wait is bounded by the task's deadline: past it, a history
/// still settling isn't read and the task completes, `turn done; its
/// answer could not be read`, with no reply (`reply_query` answers `null`),
/// so a worker that never answers holds neither the task nor its session.
/// A v1 task's deadline on the wall clock.
#[test]
fn the_capture_wait_ends_at_the_deadline() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let task = tr_v1_task(&mut rig, "TR_V1_WAIT_DEADLINE").await;
        let sid = rig.sid.clone();
        rig.sessions
            .get_mut(&sid)
            .unwrap()
            .set_history_requested(true);
        tr_finish(&rig, tr_text("never read"));
        rig.until(|r| stored_record(r, &task).status.detail == turn_end::READING_ITS_ANSWER)
            .await;
        // Its deadline passes, the reload still in flight.
        let mut record = stored_record(&rig, &task);
        record.task.expires_at = host_now().wall_ms - 1;
        rig.bridge
            .work
            .store
            .as_ref()
            .unwrap()
            .save_work(&record)
            .unwrap();
        let record = tr_state(&mut rig, &task, WorkState::Completed).await;
        assert_eq!(record.status.detail, turn_end::ANSWER_UNREADABLE);
        assert_eq!(record.status.result, tr_naming(&task, None));
        assert!(tr_reply(&rig, &task).is_none());
        tr_reads(&rig, &record.status);
    });
}

/// The same for a delegated task, its deadline on the delegated clock `D`:
/// the deadline's intent finds the turn ended (nothing written), and the
/// capture decides.
#[test]
fn the_capture_wait_ends_at_a_delegated_tasks_deadline_on_d() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let task = phone_task(&mut rig, &phone, "TR_DELEGATED_DEADLINE", start + HOUR);
        rig.until(|r| input(r).contains("TR_DELEGATED_DEADLINE"))
            .await;
        let sid = rig.sid.clone();
        rig.sessions
            .get_mut(&sid)
            .unwrap()
            .set_history_requested(true);
        tr_finish(&rig, tr_text("never read"));
        rig.until(|r| stored_record(r, &task).status.detail == turn_end::READING_ITS_ANSWER)
            .await;
        passes(&mut rig, 3);
        assert_eq!(
            stored_record(&rig, &task).status.state,
            WorkState::Submitted
        );
        os.pass(HOUR + 1_000);
        let record = tr_state(&mut rig, &task, WorkState::Completed).await;
        assert_eq!(record.status.detail, turn_end::ANSWER_UNREADABLE);
        assert!(tr_reply(&rig, &task).is_none());
        assert_eq!(escs(&rig), 0, "no Esc: its turn had ended");
    });
}

/// §1.3: a task whose session is gone by the time its answer is read (its
/// worker stopped while the capture waited) has no history to read it
/// from: `turn done; its answer could not be read`, `reply_query` `null`.
#[test]
fn an_answer_whose_session_is_gone_could_not_be_read() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let task = tr_v1_task(&mut rig, "TR_V1_GONE").await;
        let sid = rig.sid.clone();
        rig.sessions
            .get_mut(&sid)
            .unwrap()
            .set_history_requested(true);
        tr_finish(&rig, tr_text("lost with its session"));
        rig.until(|r| stored_record(r, &task).status.detail == turn_end::READING_ITS_ANSWER)
            .await;
        let session = rig.sessions.remove(&sid).unwrap();
        let _ = session.stop();
        let record = tr_state(&mut rig, &task, WorkState::Completed).await;
        assert_eq!(record.status.detail, turn_end::ANSWER_UNREADABLE);
        assert_eq!(record.status.result, tr_naming(&task, None));
        assert!(tr_reply(&rig, &task).is_none());
    });
}

/// Decision 1: an answer over 16 KiB replacing a reply refused for good
/// reads the matchable cut text, not the refusal's.
#[test]
fn a_cut_answer_replacing_a_refused_reply_reads_the_cut_text() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let task = tr_v1_task(&mut rig, "TR_V1_CUT_REFUSED").await;
        reply(&mut rig, &task, "the agent's reply", &[]).unwrap();
        tr_publishing(&rig, &task, false);
        tr_finish(&rig, tr_text(&"x".repeat(20_000)));
        tr_state(&mut rig, &task, WorkState::AwaitingResult).await;
        rig.bridge
            .collab_reply_refused(&task, "context changed", &rig.sessions)
            .unwrap();
        let record = stored_record(&rig, &task);
        assert_eq!(
            (record.status.state, record.status.detail.as_str()),
            (WorkState::Completed, turn_end::ANSWER_CUT)
        );
        let row = tr_reply(&rig, &task).unwrap();
        assert_eq!((row.reply.text.len(), row.reply.turn), (16 * 1024, true));
        assert_eq!(record.status.result, tr_naming(&task, Some(&row.digest)));
    });
}

/// §1.5 for a v1 task: its sender reads it completed (`work_query`) and
/// its answer (`reply_query`). Nobody completes a task from the sender's
/// side (designs/messages-and-tasks.md §8): a `work_complete` that reached
/// the bridge (the channel refuses it first, as an unknown op) is
/// `invalid_request`, nothing recorded.
#[test]
fn a_v1_tasks_sender_reads_it_completed_and_work_complete_is_invalid() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let (task, phone) = tr_v1_phone_task(&mut rig, root, "TR_V1_PHONE").await;
        tr_finish(&rig, tr_text("the phone's answer"));
        let record = tr_state(&mut rig, &task, WorkState::Completed).await;
        assert_eq!(record.delegated, None, "a v1 task");
        let host = rig.bridge.work_host();
        let id = || uuid::Uuid::new_v4().to_string();
        let query = hw::Request::WorkQuery {
            v: 1,
            id: id(),
            host: host.clone(),
            task_id: task.clone(),
        };
        let Ok(ResultBody::Work { work }) = as_phone(&mut rig, &phone, &query) else {
            panic!("a work result");
        };
        assert_eq!(work, record.status);
        let read = hw::Request::ReplyQuery {
            v: 1,
            id: id(),
            host: host.clone(),
            task_id: task.clone(),
        };
        let Ok(ResultBody::Reply { reply: Some(reply) }) = as_phone(&mut rig, &phone, &read) else {
            panic!("a reply");
        };
        assert_eq!(reply.text, "the phone's answer");
        let complete = hw::Request::Complete {
            v: 1,
            id: id(),
            host,
            task_id: task.clone(),
            result: hw::ContextSnapshot {
                kind: hw::ContextKind::Memory,
                id: "m".into(),
                version: 1,
                digest: hw::digest(b"done"),
                text: "done".into(),
            },
        };
        assert_eq!(
            as_phone(&mut rig, &phone, &complete).unwrap_err().code,
            "invalid_request"
        );
        assert_eq!(stored_record(&rig, &task).status, record.status);
    });
}
