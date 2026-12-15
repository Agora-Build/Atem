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

/// The retained user message whose text holds `text`.
fn user_with(rig: &LocalRig, text: &str) -> Option<ChatMessage> {
    rig.sessions[&rig.sid]
        .chat
        .retained()
        .find(|m| {
            m.role == ChatRole::User
                && matches!(&m.parts[0],
                    crate::chat::adapter::Part::Text { markdown, .. } if markdown.contains(text))
        })
        .cloned()
}

/// The chat-v1 messages the phone's client `ch` got on `handle` since the
/// last call (its other frames read too).
fn chat_seen(
    rig: &mut LocalRig,
    ch: &mut atem_client::connect::Attached,
    handle: &str,
) -> Vec<Value> {
    use atem_client::connect::Event;
    let mut out = Vec::new();
    for frame in frames_for(rig, handle) {
        for event in ch.on_frame(&frame, 3).unwrap() {
            if let Event::Family(f) = event
                && f.family == "agentChat"
                && let Some(data) = f.data
            {
                out.push(data);
            }
        }
    }
    out
}

/// The phone (a native member, `log`'s) on its channel `handle`, its chat
/// open on the rig's session (the rig's link up for r9 first): its client.
fn phone_chat(rig: &mut LocalRig, log: &TestLog, handle: &str) -> atem_client::connect::Attached {
    r9_link_up(rig);
    let mut ch = channel(rig, log, handle, "dev-phone");
    let (_, frame) = ch.list(2).unwrap();
    envelope_in(rig, &envelope::frame(handle, &frame));
    for f in frames_for(rig, handle) {
        ch.on_frame(&f, 3).unwrap();
    }
    let target = ch.target(rig.sid.as_str()).expect("listed");
    let open = json!({"type": "agentChat", "data": {"v": 1, "op": "open",
        "conversationId": "c-1", "agentId": rig.sid.to_string(),
        "binding": {"target": target, "attachment_gen": ch.welcome().attachment_gen}}});
    let frame = ch.send(&open, 2).unwrap();
    envelope_in(rig, &envelope::frame(handle, &frame));
    one_pass(rig);
    let opened = chat_seen(rig, &mut ch, handle);
    assert!(opened.iter().any(|v| v["op"] == "opened"), "{opened:?}");
    ch
}

/// The `message`s of `id` in `seen`.
fn messages_of<'a>(seen: &'a [Value], id: &str) -> Vec<&'a Value> {
    seen.iter()
        .filter(|v| v["op"] == "message" && v["messageId"] == id)
        .collect()
}

/// §3.1, §3.2: the user message a local task's prompt became carries the
/// task's id and the sender's text (Atem's framing is in the message, not
/// in the mark), from the moment the chat pairs it, the noted prompt spent
/// and the task's `user_message_id` stored with it, so the store finds it
/// again by the session's process. A copy of it going out (a reload's recovered message, which the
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
        assert!(rig.bridge.task_turns.nothing_noted(), "spent once marked");
        assert_eq!(
            rig.work(&message).user_message_id.as_ref(),
            Some(&user.message_id),
            "stored as it was marked"
        );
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
/// restart), the next pass marks the task turns again from the store; one
/// whose turns can't be read keeps its marks as they are and is tried again
/// at the next pass. The task's payloads dropped, its session's marks are
/// made again and keep the task's id only.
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
        // The store's turns can't be read: nothing marked, tried again.
        let aside = |rig: &LocalRig, sql: &str| {
            rig.bridge
                .work
                .store
                .as_ref()
                .unwrap()
                .db
                .execute_batch(sql)
                .unwrap()
        };
        aside(&rig, "ALTER TABLE task_turns RENAME TO task_turns_aside");
        one_pass(&mut rig);
        assert_eq!(mark_of(&rig, &user), None);
        assert!(rig.sessions[&rig.sid].task_marks_due, "tried again");
        aside(&rig, "ALTER TABLE task_turns_aside RENAME TO task_turns");
        one_pass(&mut rig);
        assert_eq!(mark_of(&rig, &user), Some(local_mark(&task)));
        assert!(!rig.sessions[&rig.sid].task_marks_due);
        // Settled a day past its deadline: its payloads go at the next
        // cleanup, and with them its mark's prompt, in its session.
        let store = rig.bridge.work.store.as_ref().unwrap();
        let mut record = rig.work(&message);
        record.status.state = WorkState::Completed;
        record.task.expires_at = 1;
        store.save_work(&record).unwrap();
        rig.bridge.work.cleanup = Instant::now();
        rig.bridge.work_cleanup().unwrap();
        assert_eq!(
            rig.bridge.task_turns.dropped(),
            &BTreeSet::from([rig.sid.to_string()])
        );
        one_pass(&mut rig);
        assert!(rig.bridge.task_turns.dropped().is_empty());
        assert_eq!(
            mark_of(&rig, &user),
            Some(TaskMark {
                task_id: task.clone(),
                prompt: None
            })
        );
    });
}

/// Passes while the prompt `receipt` hasn't been pasted (the work pass
/// dispatches it on its own cadence): what the phone's conversation got
/// meanwhile. None reads the agent's answer to the paste: the loop ends
/// with the pass that pasted.
async fn until_pasted(
    rig: &mut LocalRig,
    ch: &mut atem_client::connect::Attached,
    receipt: &str,
) -> Vec<Value> {
    let mut seen = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(60);
    while !rig.bridge.prompts.contains_key(receipt) {
        assert!(Instant::now() < deadline, "the prompt pasted");
        for s in rig.sessions.values_mut() {
            s.pump();
        }
        rig.bridge.tick(&mut rig.app, &mut rig.sessions, false);
        seen.extend(chat_seen(rig, ch, "ph-1"));
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    seen
}

/// Passes until the prompt `receipt`'s user message is retained, the work
/// pass held (`held`: its next run an hour away) or run in every pass
/// (`!held`: as on a host whose passes take over 100 ms): what the
/// phone's conversation got meanwhile. A tick runs the work pass after it
/// sends the chat's output, so one that ran in the pass the message
/// arrived in has stored and marked it by the time this looks.
async fn until_its_message(
    rig: &mut LocalRig,
    ch: &mut atem_client::connect::Attached,
    receipt: &str,
    held: bool,
) -> Vec<Value> {
    let mut seen = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(60);
    while prompt_message(rig, receipt).is_none() {
        assert!(Instant::now() < deadline, "the prompt's user message");
        for s in rig.sessions.values_mut() {
            s.pump();
        }
        rig.bridge.work.scheduled = match held {
            true => Instant::now() + Duration::from_secs(3600),
            false => Instant::now(),
        };
        rig.bridge.tick(&mut rig.app, &mut rig.sessions, false);
        seen.extend(chat_seen(rig, ch, "ph-1"));
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    seen
}

/// The phone's conversation got `user`'s message twice: first unmarked,
/// then whole again with its task's mark, at a later sequence.
fn sent_unmarked_then_marked(seen: &[Value], user: &str, task: &str) {
    let sent = messages_of(seen, user);
    assert_eq!(sent.len(), 2, "{sent:?}");
    assert!(sent[0].get("task").is_none(), "{}", sent[0]);
    assert_eq!(
        sent[1]["task"],
        json!({"task_id": task, "prompt": "COLLAB_TEST_PROMPT"})
    );
    assert!(sent[1]["sequence"].as_u64() > sent[0]["sequence"].as_u64());
}

/// §3.2: a prompt whose receipt wasn't noted (a v1 prompt dispatched
/// after a broker restart, the noted receipts lost with it) goes out
/// unmarked; once the work pass stores its user message, it is marked and
/// goes again, whole, to the open conversations (here the phone's). The
/// prompt pasted, its note is dropped and the work pass held until the
/// message arrives, so it goes out, and stays, unmarked until the pass runs.
#[test]
fn a_task_turn_seen_unnoted_is_marked_once_stored_and_sent_again() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let (_, log) = delegated(&mut rig, root, &os, true);
        let mut ch = phone_chat(&mut rig, &log, "ph-1");
        let (message, task, receipt) = local_task(&mut rig);
        let mut seen = until_pasted(&mut rig, &mut ch, &receipt).await;
        // As a restart loses it: the prompt's receipt isn't noted.
        rig.bridge.task_turns.forget();
        seen.extend(until_its_message(&mut rig, &mut ch, &receipt, true).await);
        let user = prompt_message(&rig, &receipt).unwrap();
        assert_eq!(user.task, None, "unnoted, unmarked as it came");
        // The work pass runs again: it stores the message and marks it.
        rig.bridge.work.scheduled = Instant::now();
        rig.until(|r| mark_of(r, &user.message_id).is_some()).await;
        assert_eq!(mark_of(&rig, &user.message_id), Some(local_mark(&task)));
        assert_eq!(
            rig.work(&message).user_message_id.as_ref(),
            Some(&user.message_id)
        );
        seen.extend(chat_seen(&mut rig, &mut ch, "ph-1"));
        sent_unmarked_then_marked(&seen, &user.message_id, &task);
    });
}

/// §3.2, on a slow host (the CI race of #258's test): the work pass runs
/// in the very pass the unnoted prompt's message arrives in. The message
/// still goes out unmarked first (the pass sends the chat's output before
/// it runs the work pass), then whole again with its mark.
#[test]
fn a_task_turn_seen_unnoted_goes_unmarked_first_when_the_pass_runs_with_it() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let (_, log) = delegated(&mut rig, root, &os, true);
        let mut ch = phone_chat(&mut rig, &log, "ph-1");
        let (message, task, receipt) = local_task(&mut rig);
        let mut seen = until_pasted(&mut rig, &mut ch, &receipt).await;
        rig.bridge.task_turns.forget();
        seen.extend(until_its_message(&mut rig, &mut ch, &receipt, false).await);
        let user = prompt_message(&rig, &receipt).unwrap();
        assert_eq!(user.task, Some(local_mark(&task)), "marked in that pass");
        assert_eq!(
            rig.work(&message).user_message_id.as_ref(),
            Some(&user.message_id)
        );
        seen.extend(chat_seen(&mut rig, &mut ch, "ph-1"));
        sent_unmarked_then_marked(&seen, &user.message_id, &task);
    });
}

/// §3.2 (review M1): the chat accepts a task prompt only after its 10 s
/// timeout (the receipt `outcome_unknown`, the work pass no longer reading
/// the task): the late entry the chat pairs with the prompt is marked, and
/// the task's `user_message_id` stored.
#[test]
fn a_prompt_paired_after_the_chats_timeout_is_marked_and_stored() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let (message, task, receipt) = local_task(&mut rig);
        // Passes that read nothing from the worker: the prompt is pasted,
        // the agent's record of it waits unread.
        let deadline = Instant::now() + Duration::from_secs(60);
        while !rig.bridge.prompts.contains_key(&receipt) {
            assert!(Instant::now() < deadline, "the prompt pasted");
            rig.bridge.work.scheduled = Instant::now();
            rig.bridge.tick(&mut rig.app, &mut rig.sessions, false);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // The chat's 10 s go by without its acceptance.
        let late = Instant::now() + Duration::from_secs(11);
        let outs = rig.sessions.get_mut(&rig.sid).unwrap().chat.tick(late);
        assert!(
            outs.iter()
                .any(|o| matches!(o, Out::Error { request_id: Some(r), .. } if *r == receipt)),
            "{outs:?}"
        );
        let sid = rig.sid.to_string();
        rig.bridge.chat_outs(
            &sid,
            outs,
            &mut Cx {
                client: &rig.app.astation_client,
                sessions: &mut rig.sessions,
            },
        );
        rig.until(|r| r.work(&message).status.state == WorkState::OutcomeUnknown)
            .await;
        // The agent's record of it, read now: the chat pairs it with the
        // prompt.
        rig.until(|r| prompt_message(r, &receipt).is_some()).await;
        let user = prompt_message(&rig, &receipt).unwrap();
        assert_eq!(user.task, Some(local_mark(&task)));
        let record = rig.work(&message);
        assert_eq!(record.status.state, WorkState::OutcomeUnknown);
        assert_eq!(record.user_message_id.as_ref(), Some(&user.message_id));
        assert!(rig.bridge.task_turns.nothing_noted());
    });
}

/// The coordinator's ruling on review M2: a result delivery's prompt
/// (`Frame::Result`) is a reply as data, never a task turn: its user
/// message carries no mark, live, marked again from the store, or by the
/// work pass, while the task it answers keeps its own.
#[test]
fn a_result_delivery_carries_no_mark() {
    use crate::runtime::collab::results::{self, Origin, OriginRoute, ReturnGrant};
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        // The rig's session sends to itself, through a route that takes
        // results.
        rig.bridge.work.config.routes[0].results = true;
        let (message, task, receipt) = local_task(&mut rig);
        let record = rig.work(&message);
        {
            let store = rig.bridge.work.store.as_ref().unwrap();
            let tx = store.db.unchecked_transaction().unwrap();
            results::save_grant(
                &tx,
                &ReturnGrant {
                    task_id: task.clone(),
                    message_id: message.message_id.clone(),
                    workflow_id: message.workflow_id.clone(),
                    origin: Origin {
                        target: record.task.target.clone(),
                        control_gen: rig.bridge.host.control_gen("local"),
                        route: Some(OriginRoute {
                            id: "r".into(),
                            revision: 1,
                            profile_id: "p".into(),
                            profile_revision: 1,
                            project: "local:project".into(),
                            results: true,
                        }),
                    },
                    recipient: record.task.target.clone(),
                    expires_at: message.expires_at,
                    ended: None,
                },
            )
            .unwrap();
            tx.commit().unwrap();
        }
        rig.until(|r| r.work(&message).turn_id.is_some()).await;
        assert!(reply(&mut rig, &task, "DELIVERED_REPLY", &[]).is_ok());
        // The lease the task took given back before its turn ends (local
        // input wins), so the delivery that follows takes a fresh one.
        rig.bridge
            .local_input(
                &rig.sid,
                vec![],
                &rig.app.astation_client,
                &mut rig.sessions,
            )
            .unwrap();
        std::fs::write(rig.fake.join("complete"), "").unwrap();
        rig.until(|r| r.work(&message).status.state == WorkState::AwaitingResult)
            .await;
        let delivery = |r: &LocalRig| {
            results::load(&r.bridge.work.store.as_ref().unwrap().db, &task)
                .unwrap()
                .and_then(|row| row.work_id)
        };
        rig.until(|r| delivery(r).is_some()).await;
        let delivery = delivery(&rig).unwrap();
        rig.until(|r| user_with(r, "DELIVERED_REPLY").is_some())
            .await;
        let delivered = user_with(&rig, "DELIVERED_REPLY").unwrap();
        assert_eq!(
            delivered.request_id.as_ref(),
            Some(&stored_record(&rig, &delivery).status.receipt_id)
        );
        assert_eq!(delivered.task, None, "a reply as data");
        rig.until(|r| {
            stored_record(r, &delivery).user_message_id.as_ref() == Some(&delivered.message_id)
        })
        .await;
        rig.sessions.get_mut(&rig.sid).unwrap().task_marks_due = true;
        one_pass(&mut rig);
        one_pass(&mut rig);
        assert_eq!(mark_of(&rig, &delivered.message_id), None);
        assert_eq!(
            prompt_message(&rig, &receipt).unwrap().task,
            Some(local_mark(&task))
        );
    });
}

/// §3.2: a gap reload's recovered user message (one the broker had
/// missed: the worker's copy, unmarked) goes to the open conversations
/// marked from the store, as a recovered message.
#[test]
fn a_gap_reloads_recovered_message_is_marked_from_the_store() {
    use crate::runtime::worker_protocol::WorkerMsg;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let (_, log) = delegated(&mut rig, root, &os, true);
        let mut ch = phone_chat(&mut rig, &log, "ph-1");
        let (message, task, receipt) = local_task(&mut rig);
        rig.until(|r| {
            prompt_message(r, &receipt)
                .is_some_and(|u| r.work(&message).user_message_id.as_ref() == Some(&u.message_id))
        })
        .await;
        let user = prompt_message(&rig, &receipt).unwrap().message_id;
        chat_seen(&mut rig, &mut ch, "ph-1");
        // The broker missed the prompt's message (a backlog gap); the
        // worker's history has it, as the worker keeps it: unmarked.
        let session = rig.sessions.get_mut(&rig.sid).unwrap();
        let worker: Vec<ChatMessage> = session
            .chat
            .retained()
            .cloned()
            .map(|mut m| {
                m.task = None;
                m.request_id = None;
                m
            })
            .collect();
        let mut snapshot = session.chat.snapshot(usize::MAX, usize::MAX);
        snapshot.history.retain(|m| m.message_id != user);
        session.chat = ChatSession::restore(session.process_gen.clone(), snapshot);
        let mut reloaded = ChatSession::new("x".into(), 0).snapshot(0, 0);
        reloaded.history = worker;
        session.take_worker_message(WorkerMsg::ChatHistory { snapshot: reloaded });
        assert!(session.task_marks_due);
        one_pass(&mut rig);
        let seen = chat_seen(&mut rig, &mut ch, "ph-1");
        let recovered = messages_of(&seen, &user);
        assert_eq!(recovered.len(), 1, "{seen:?}");
        assert_eq!(recovered[0]["history"], true);
        assert!(recovered[0].get("after_message_id").is_some());
        assert_eq!(
            recovered[0]["task"],
            json!({"task_id": task, "prompt": "COLLAB_TEST_PROMPT"})
        );
        assert_eq!(mark_of(&rig, &user), Some(local_mark(&task)));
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
