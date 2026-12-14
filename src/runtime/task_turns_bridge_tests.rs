// Task turns in the chat history (`chat.task_turns`,
// designs/task-results.md §3): the rig's session and its fake agent, a
// local task (v1, as every channel sender's) and a delegated one. Included
// into the delegated tests (`include!`), beside the rig and the delegated
// helpers they share.

use crate::chat::session::{ChatMessage, ChatSession, Role as ChatRole, TaskMark};
use crate::runtime::host_work::TaskTurn;

/// The retained user message that carries the prompt `request_id`.
fn prompt_message(rig: &LocalRig, request_id: &str) -> Option<ChatMessage> {
    rig.sessions[&rig.sid]
        .chat
        .retained()
        .find(|m| m.role == ChatRole::User && m.request_id.as_deref() == Some(request_id))
        .cloned()
}

/// The retained message `id`'s task mark.
fn mark_of(rig: &LocalRig, id: &str) -> Option<TaskMark> {
    rig.sessions[&rig.sid].chat.task_mark(id).cloned()
}

/// A local message to the rig's session, published: the message, its
/// task's id and the receipt id of its prompt (fixed at its enqueue).
fn local_task(rig: &mut LocalRig) -> (Message, String, String) {
    let message = rig.message();
    rig.publish(&message);
    let task = message.recipients[0].recipient_id.clone();
    let receipt = rig.work(&message).status.receipt_id.clone();
    (message, task, receipt)
}

/// The mark of the rig's local task `task` (its text as `rig.message`
/// sets it).
fn local_mark(task: &str) -> TaskMark {
    TaskMark {
        task_id: task.into(),
        prompt: Some("COLLAB_TEST_PROMPT".into()),
    }
}

/// §3.1, §3.2: the user message a local task's prompt became carries the
/// task's id and the sender's text (Atem's framing is in the message, not
/// in the mark), from the moment the chat pairs it, the noted prompt spent;
/// the work pass stores it, so the store finds it again by the session's
/// process. A copy of it going out (a reload's recovered message, which the
/// worker's history brings unmarked) is marked as the retained one; an
/// assistant message never is, nor a prompt typed in the terminal.
#[test]
fn a_tasks_user_message_carries_its_task_and_a_typed_one_none() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let (message, task, receipt) = local_task(&mut rig);
        rig.until(|r| prompt_message(r, &receipt).is_some()).await;
        let user = prompt_message(&rig, &receipt).unwrap();
        assert_eq!(user.task, Some(local_mark(&task)), "marked as it came");
        let text = match &user.parts[0] {
            crate::chat::adapter::Part::Text { markdown, .. } => markdown.clone(),
            other => panic!("{other:?}"),
        };
        assert!(
            text.contains("[atem ") && text.contains("COLLAB_TEST_PROMPT"),
            "{text}"
        );
        assert!(rig.bridge.task_prompts.is_empty(), "spent once marked");
        rig.until(|r| r.work(&message).user_message_id.as_ref() == Some(&user.message_id))
            .await;
        let pg = rig.sessions[&rig.sid].process_gen.clone();
        let store = rig.bridge.work.store.as_ref().unwrap();
        assert_eq!(
            store.task_turns(rig.sid.as_str(), &pg).unwrap(),
            [TaskTurn {
                user_message_id: user.message_id.clone(),
                task_id: task.clone(),
                prompt: Some("COLLAB_TEST_PROMPT".into()),
            }]
        );
        let mut copy = user.clone();
        copy.task = None;
        copy.request_id = None;
        let mut reply = copy.clone();
        reply.role = ChatRole::Assistant;
        reply.message_id = "assistant-1".into();
        let sid = rig.sid.to_string();
        for (out, marked) in [
            (
                Out::Recovered {
                    message: copy.clone(),
                    after: None,
                },
                true,
            ),
            (Out::Message(copy), true),
            (Out::Message(reply), false),
        ] {
            let mut out = out;
            let mut cx = Cx {
                client: &rig.app.astation_client,
                sessions: &mut rig.sessions,
            };
            rig.bridge.mark_out(&sid, &mut out, &mut cx);
            let (Out::Message(m) | Out::Recovered { message: m, .. }) = out else {
                unreachable!()
            };
            assert_eq!(m.task.is_some(), marked, "{}", m.message_id);
            if marked {
                assert_eq!(m.task, Some(local_mark(&task)));
            }
        }
        std::fs::write(rig.fake.join("complete"), "").unwrap();
        rig.until(|r| r.work(&message).status.state == WorkState::AwaitingResult)
            .await;
        // Typed in the terminal: no task's.
        rig.bridge
            .local_input(
                &rig.sid,
                b"\x1b[200~typed here\x1b[201~\r".to_vec(),
                &rig.app.astation_client,
                &mut rig.sessions,
            )
            .unwrap();
        let typed = |r: &LocalRig| {
            r.sessions[&r.sid]
                .chat
                .retained()
                .find(|m| {
                    m.role == ChatRole::User
                        && matches!(&m.parts[0],
                            crate::chat::adapter::Part::Text { markdown, .. } if markdown == "typed here")
                })
                .cloned()
        };
        rig.until(|r| typed(r).is_some()).await;
        let typed = typed(&rig).unwrap();
        assert_eq!((typed.request_id, typed.task), (None, None));
        assert_eq!(mark_of(&rig, &user.message_id), Some(local_mark(&task)));
    });
}

/// §3.2, §3.4: a worker's history never carries marks. When it replaces
/// the broker's (here an adopted worker's snapshot, as after a broker
/// restart), the next pass marks the task turns again from the store; the
/// task's payloads dropped, the mark keeps its id only.
#[test]
fn a_replaced_history_is_marked_again_and_a_drop_keeps_the_id() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let (message, task, receipt) = local_task(&mut rig);
        rig.until(|r| {
            prompt_message(r, &receipt)
                .is_some_and(|u| r.work(&message).user_message_id.as_ref() == Some(&u.message_id))
        })
        .await;
        let user = prompt_message(&rig, &receipt).unwrap().message_id;
        std::fs::write(rig.fake.join("complete"), "").unwrap();
        rig.until(|r| r.work(&message).status.state == WorkState::AwaitingResult)
            .await;
        // The worker's snapshot, as a new broker takes it.
        let session = rig.sessions.get_mut(&rig.sid).unwrap();
        let mut snapshot = session.chat.snapshot(usize::MAX, usize::MAX);
        for m in &mut snapshot.history {
            m.task = None;
        }
        session.chat = ChatSession::restore(session.process_gen.clone(), snapshot);
        session.task_marks_due = true;
        assert_eq!(mark_of(&rig, &user), None);
        one_pass(&mut rig);
        assert_eq!(mark_of(&rig, &user), Some(local_mark(&task)));
        assert!(!rig.sessions[&rig.sid].task_marks_due);
        // Settled a day past its deadline: its payloads go at the next
        // cleanup, and with them its mark's prompt.
        let store = rig.bridge.work.store.as_ref().unwrap();
        let mut record = rig.work(&message);
        record.status.state = WorkState::Completed;
        record.task.expires_at = 1;
        store.save_work(&record).unwrap();
        rig.bridge.work.cleanup = Instant::now();
        rig.bridge.work_cleanup().unwrap();
        assert!(rig.bridge.task_marks_stale);
        one_pass(&mut rig);
        assert!(!rig.bridge.task_marks_stale);
        assert_eq!(
            mark_of(&rig, &user),
            Some(TaskMark {
                task_id: task.clone(),
                prompt: None
            })
        );
    });
}

/// §3.2: a prompt whose receipt wasn't noted (a v1 prompt dispatched
/// after a broker restart, the noted receipts lost with it) goes out
/// unmarked; once the work pass stores its user message, it is marked.
#[test]
fn a_task_turn_seen_unnoted_is_marked_once_stored() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let (message, task, receipt) = local_task(&mut rig);
        let deadline = Instant::now() + Duration::from_secs(60);
        while prompt_message(&rig, &receipt).is_none() {
            assert!(Instant::now() < deadline, "the prompt's user message");
            for s in rig.sessions.values_mut() {
                s.pump();
            }
            rig.bridge.task_prompts.clear();
            rig.bridge.tick(&mut rig.app, &mut rig.sessions, false);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let user = prompt_message(&rig, &receipt).unwrap();
        assert_eq!(user.task, None, "unnoted, unmarked as it came");
        rig.until(|r| mark_of(r, &user.message_id).is_some()).await;
        assert_eq!(mark_of(&rig, &user.message_id), Some(local_mark(&task)));
        assert_eq!(
            rig.work(&message).user_message_id.as_ref(),
            Some(&user.message_id)
        );
    });
}

/// §3.1, §3.2: a delegated task's prompt is its current attempt's: the
/// user message it became carries the task's id (never the attempt's) and
/// the sender's text, and its record stores it.
#[test]
fn a_delegated_tasks_user_message_carries_its_task() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let task = enqueue(&mut rig, &phone, "DELEGATED_TASK_PROMPT");
        rig.until(|r| input(r).contains("DELEGATED_TASK_PROMPT"))
            .await;
        let attempt = stored_record(&rig, &task).status.receipt_id;
        assert_ne!(attempt, task);
        rig.until(|r| prompt_message(r, &attempt).is_some()).await;
        let user = prompt_message(&rig, &attempt).unwrap();
        assert_eq!(
            user.task,
            Some(TaskMark {
                task_id: task.clone(),
                prompt: Some("DELEGATED_TASK_PROMPT".into()),
            })
        );
        rig.until(|r| stored_record(r, &task).user_message_id.as_ref() == Some(&user.message_id))
            .await;
        complete(&mut rig, &task).await;
    });
}
