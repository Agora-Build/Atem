// A person's decision about a task Paused with its turn over
// (designs/messages-and-tasks.md §9; host-work-v1 §4 "Paused", §11.5 "A
// decision across hosts"), in the bridge: by its sender, a member device and
// the owner's terminal, as another host's envelope, and about a task on
// another host. Included beside the dispatch's, the lifecycle's, the intents',
// the admission's and the results' tests, whose rigs, helpers and imports it
// shares; every name here starts with `pd_`.

/// `who`'s `decision` about `task`, asked under `request_id`.
fn pd_ask(
    rig: &mut LocalRig,
    who: &Authority,
    task: &str,
    decision: Decision,
    request_id: &str,
) -> Result<ResultBody, HostWorkError> {
    let (id, host) = (uuid::Uuid::new_v4().to_string(), rig.bridge.work_host());
    let request = match decision {
        Decision::Cancel => items::Request::work_cancel(&id, &host, task),
        Decision::Resume => items::Request::work_resume(&id, &host, task, request_id),
        Decision::Done => items::Request::work_done(&id, &host, task, request_id),
    };
    ask_req(rig, who, &hw::Request::Item(request))
}

fn pd_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// The turn of `task` (its prompt `prompt`) starts, and ends interrupted:
/// Paused, for a person to decide.
async fn pd_interrupted(rig: &mut LocalRig, task: &str, prompt: &str) {
    turn_journaled(rig, task, prompt).await;
    turn_interrupted(rig, task).await;
    rig.until(|r| said(r, task) == "paused (interrupted)").await;
}

/// The resumed `task`'s second turn runs.
async fn pd_second_turn(rig: &mut LocalRig, task: &str, prompt: &str) {
    rig.until(|r| input(r).matches(prompt).count() == 2 && said(r, task) == "working")
        .await;
}

/// The owner's terminal resumes `task`, a session's of this host.
fn pd_resume(rig: &mut LocalRig, task: &str) {
    let resumed = rig.bridge.collab_decide(None, task, Decision::Resume);
    assert_eq!(resumed.unwrap().hosts[0].state(), "delivered");
}

/// A task of this host's own, Paused `interrupted` after its agent replied
/// `PD_FIRST` in its turn. Its id, and the turn that reply is of.
async fn pd_replied_and_interrupted(rig: &mut LocalRig, prompt: &str) -> (String, String) {
    let task = tr_task(rig, prompt).await;
    reply(rig, &task, "PD_FIRST", &[]).unwrap();
    turn_interrupted(rig, &task).await;
    tr_said(rig, &task, "paused (interrupted)").await;
    let first = tr_reply(rig, &task).unwrap().reply.binding.turn_id;
    (task, first)
}

fn pd_store(rig: &LocalRig) -> &Store {
    rig.bridge.work.store.as_ref().unwrap()
}

/// `task` moved by hand to `state`'s columns.
fn pd_state(rig: &LocalRig, task: &str, status: &str, reason: Option<&str>) {
    let db = &rig.bridge.work.store.as_ref().unwrap().db;
    let params = rusqlite::params![task, status, reason];
    let changed = db.execute("UPDATE work SET status=?2, reason=?3 WHERE id=?1", params);
    assert_eq!(changed.unwrap(), 1);
}

/// §9 "Resume": the task is Delivered again, for 24 hours from the resume, and
/// its agent gets the request once more, after Atem's line that says so. The
/// same `request_id` again, whatever the task became, answers its status and
/// does nothing more; another decision is `busy` until the task is Paused with
/// its turn over again. Its turn done, it completes as any task.
#[test]
fn a_resumed_task_gets_the_request_once_more_for_24_hours() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let task = phone_task(&mut rig, &phone, "PD_RESUME", start + HOUR);
        pd_interrupted(&mut rig, &task, "PD_RESUME").await;
        os.pass(2 * HOUR);
        passes(&mut rig, 2);
        let paused = stored(&rig, &task);
        assert_eq!(
            paused.to_string(),
            "paused (interrupted)",
            "past its expiry"
        );
        let resume = pd_id();
        hold_host_work(&mut rig);
        let ask = |rig: &mut LocalRig, id: &str| pd_ask(rig, &phone, &task, Decision::Resume, id);
        let resumed = status(ask(&mut rig, &resume));
        assert_eq!(
            (resumed.to_string(), resumed.n),
            ("delivered".into(), paused.n + 1)
        );
        assert_eq!(resumed, stored(&rig, &task));
        let record = stored_record(&rig, &task);
        assert_eq!(
            record.task.expires_at,
            start + 26 * HOUR,
            "on the delegated clock"
        );
        // Again, before anything came of it: nothing more.
        assert_eq!(status(ask(&mut rig, &resume)), resumed);
        assert_eq!(ask(&mut rig, &pd_id()), busy(), "it isn't Paused");
        rig.bridge.work.scheduled = Instant::now();
        pd_second_turn(&mut rig, &task, "PD_RESUME").await;
        let line = format!("Resume task {task}; its request follows as data");
        let written = input(&rig);
        assert_eq!(written.matches(&line).count(), 1);
        let second = written.rfind(&line).unwrap();
        assert!(written[second..].contains("PD_RESUME"), "the request again");
        let after = stored_record(&rig, &task);
        assert_eq!(after.agent, record.agent, "the same agent");
        let ends: Vec<Option<String>> = attempts(&rig, &task).into_iter().map(|a| a.1).collect();
        assert_eq!(ends, vec![Some("started".to_string()); 2]);
        assert_eq!(status(ask(&mut rig, &resume)).to_string(), "working");
        assert_eq!(ask(&mut rig, &pd_id()), busy());
        complete(&mut rig, &task).await;
        assert_eq!(status(ask(&mut rig, &resume)).to_string(), "completed");
        assert_eq!(ask(&mut rig, &pd_id()), busy());
        passes(&mut rig, 3);
        assert_eq!(attempts(&rig, &task).len(), 2);
    });
}

/// §9 "Done": Completed as it stands, its answer the reply its agent made,
/// else none. The same `request_id` again answers the status.
#[test]
fn a_task_done_as_it_stands_completes_with_its_agents_reply_if_any() {
    for text in [Some("half of it"), None] {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let start = host_now().wall_ms;
            let os = ManualOs::at(start);
            let (phone, _) = delegated(&mut rig, root, &os, true);
            let task = phone_task(&mut rig, &phone, "PD_DONE", start + HOUR);
            turn_journaled(&mut rig, &task, "PD_DONE").await;
            if let Some(text) = text {
                reply(&mut rig, &task, text, &[]).unwrap();
            }
            turn_interrupted(&mut rig, &task).await;
            rig.until(|r| said(r, &task) == "paused (interrupted)")
                .await;
            let done = pd_id();
            for _ in 0..2 {
                let state = status(pd_ask(&mut rig, &phone, &task, Decision::Done, &done));
                assert_eq!(state.to_string(), "completed");
            }
            let again = pd_ask(&mut rig, &phone, &task, Decision::Done, &pd_id());
            assert_eq!(again, busy());
            let answer = ask(&mut rig, &phone, Q::Reply(&task));
            match text {
                Some(text) => assert_eq!(reply_text(answer), text),
                None => assert_eq!(answer, Ok(ResultBody::Reply { reply: None })),
            }
            passes(&mut rig, 3);
            assert_eq!(attempts(&rig, &task).len(), 1);
        });
    }
}

/// §9: every `request_id` that held is kept: any of them again, whatever was
/// decided since, answers the status the task has and does nothing more.
#[test]
fn every_request_id_that_held_answers_the_status_again() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        hold_host_work(&mut rig);
        let task = phone_task(&mut rig, &phone, "PD_AGAIN", start + HOUR);
        let held: Vec<(Decision, String)> = [Decision::Resume, Decision::Resume, Decision::Done]
            .into_iter()
            .map(|decision| (decision, pd_id()))
            .collect();
        for (i, (decision, id)) in held.iter().enumerate() {
            pd_state(&rig, &task, "paused", Some("interrupted"));
            for (earlier, id) in &held[..i] {
                let again = pd_ask(&mut rig, &phone, &task, *earlier, id);
                assert_eq!(status(again).to_string(), "paused (interrupted)");
            }
            status(pd_ask(&mut rig, &phone, &task, *decision, id));
        }
        let done = stored(&rig, &task);
        assert_eq!(done.to_string(), "completed");
        for (decision, id) in &held {
            let again = pd_ask(&mut rig, &phone, &task, *decision, id);
            assert_eq!(status(again), done);
        }
        let ids: Vec<String> = held.into_iter().map(|(_, id)| id).collect();
        assert_eq!(stored_record(&rig, &task).decided, ids);
    });
}

/// §8, §9: a Resume removes the reply an earlier turn made, one still
/// publishing with its job: the resumed turn's answer is its own last text.
#[test]
fn a_resumed_turns_answer_is_its_own() {
    for publishing in [false, true] {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let (task, first) = pd_replied_and_interrupted(&mut rig, "PD_OWN").await;
            let result_id = tr_results::result_id(&task);
            // Its job never answers (kept open).
            let (_job, answer) = tokio::sync::oneshot::channel();
            if publishing {
                tr_publishing(&rig, &task, false);
                rig.bridge
                    .work
                    .context_jobs
                    .insert(result_id.clone(), answer);
            }
            pd_resume(&mut rig, &task);
            assert!(tr_reply(&rig, &task).is_none());
            pd_second_turn(&mut rig, &task, "PD_OWN").await;
            assert!(!rig.bridge.work.context_jobs.contains_key(&result_id));
            tr_finish(&rig, tr_text("PD_SECOND"));
            tr_said(&mut rig, &task, "completed").await;
            let row = tr_reply(&rig, &task).unwrap();
            assert_eq!(
                (row.state, row.reply.text.as_str(), row.reply.turn),
                (ReplyState::Submitted, "PD_SECOND", true)
            );
            assert_ne!(row.reply.binding.turn_id, first);
        });
    }
}

/// §8, §9: the reply of an earlier turn made again, word for word, in the
/// resumed one is that turn's reply, and its answer.
#[test]
fn the_same_reply_again_after_a_resume_is_the_resumed_turns() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let (task, first) = pd_replied_and_interrupted(&mut rig, "PD_SAME").await;
        pd_resume(&mut rig, &task);
        pd_second_turn(&mut rig, &task, "PD_SAME").await;
        rig.until(|r| stored_record(r, &task).turn_id.is_some())
            .await;
        reply(&mut rig, &task, "PD_FIRST", &[]).unwrap();
        tr_finish(&rig, tr_text("the turn's last text"));
        let record = tr_said(&mut rig, &task, "completed").await;
        let row = tr_reply(&rig, &task).unwrap();
        assert_eq!(
            (row.reply.text.as_str(), row.reply.turn),
            ("PD_FIRST", false)
        );
        assert_ne!(row.reply.binding.turn_id, first);
        assert_eq!(Some(row.reply.binding.turn_id), record.turn_id);
    });
}

/// §9: the expiry of a task Paused with its turn over doesn't count for its
/// agent's reply either, made or published after it: a Done completes the
/// task with it.
#[test]
fn a_paused_task_takes_its_agents_reply_past_its_expiry() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let task = phone_task(&mut rig, &phone, "PD_LATE_REPLY", start + HOUR);
        pd_interrupted(&mut rig, &task, "PD_LATE_REPLY").await;
        os.pass(2 * HOUR);
        passes(&mut rig, 2);
        reply(&mut rig, &task, "after its expiry", &[]).unwrap();
        tr_publishing(&rig, &task, true);
        rig.until(|r| tr_reply(r, &task).unwrap().state != ReplyState::Publishing)
            .await;
        let row = tr_reply(&rig, &task).unwrap();
        assert_eq!(row.state, ReplyState::Submitted, "{:?}", row.detail);
        assert_eq!(said(&rig, &task), "paused (interrupted)");
        let done = pd_ask(&mut rig, &phone, &task, Decision::Done, &pd_id());
        assert_eq!(status(done).to_string(), "completed");
        let answer = ask(&mut rig, &phone, Q::Reply(&task));
        assert_eq!(reply_text(answer), "after its expiry");
    });
}

/// §9, §11: a resumed task has the place its arrival gives it among its
/// agent's tasks: behind the turn that runs, ahead of what came after it.
#[test]
fn a_resumed_task_runs_before_the_tasks_that_came_after_it() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let first = phone_task(&mut rig, &phone, "PD_PLACE_A", start + HOUR);
        pd_interrupted(&mut rig, &first, "PD_PLACE_A").await;
        let second = phone_task(&mut rig, &phone, "PD_PLACE_B", start + HOUR);
        turn_journaled(&mut rig, &second, "PD_PLACE_B").await;
        let third = phone_task(&mut rig, &phone, "PD_PLACE_C", start + HOUR);
        waits(&mut rig, &third, "agent working").await;
        let resumed = pd_ask(&mut rig, &phone, &first, Decision::Resume, &pd_id());
        assert_eq!(status(resumed).to_string(), "delivered");
        complete(&mut rig, &second).await;
        pd_second_turn(&mut rig, &first, "PD_PLACE_A").await;
        assert_eq!(said(&rig, &third), "delivered (agent working)");
        complete(&mut rig, &first).await;
        turn_journaled(&mut rig, &third, "PD_PLACE_C").await;
    });
}

/// Designs/task-delete.md §3: stop with rollback of a resumed task that waits,
/// with no attempt since or with one behind another turn, is answered as for
/// any task that waits: its status, nothing stored, and it runs.
#[test]
fn a_resumed_task_that_waits_gets_no_rollback() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let task = phone_task(&mut rig, &phone, "PD_WAITING", start + HOUR);
        pd_interrupted(&mut rig, &task, "PD_WAITING").await;
        let other = phone_task(&mut rig, &phone, "PD_AHEAD", start + HOUR);
        turn_journaled(&mut rig, &other, "PD_AHEAD").await;
        hold_host_work(&mut rig);
        let resumed = pd_ask(&mut rig, &phone, &task, Decision::Resume, &pd_id());
        let resumed = status(resumed);
        let tasks = task_count(&rig);
        for accepted in [false, true] {
            if accepted {
                attempt_behind_the_turn(&mut rig, &task, "PD_WAITING");
            }
            let rb = rollback_id();
            let answer = ask(&mut rig, &phone, Q::InterruptRollback(&task, &rb));
            assert_eq!(status(answer), resumed, "accepted: {accepted}");
            assert_eq!(task_count(&rig), tasks, "accepted: {accepted}");
            assert_eq!(intent(&rig, &task), None);
        }
        rig.bridge.work.scheduled = Instant::now();
        complete(&mut rig, &other).await;
        pd_second_turn(&mut rig, &task, "PD_WAITING").await;
        complete(&mut rig, &task).await;
        assert_eq!(attempts(&rig, &task).len(), 2);
    });
}

/// §9 (host-work-v1, "Hints"): a Resume owes the native that sent the task a
/// hint, as its admission did: Delivered again.
#[test]
fn a_resumed_natives_task_is_hinted_again() {
    use crate::session_protocol::membership::r9log::enc;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let s = with_bot(&mut rig, root, &os, start + 3 * HOUR);
        task_hints_on(&mut rig);
        relay_up(&mut rig);
        let task = phone_task(&mut rig, &s.phone, "PD_HINTED", start + HOUR);
        pd_interrupted(&mut rig, &task, "PD_HINTED").await;
        passes(&mut rig, 1);
        let paused = task_hints_in(&s.log, &relay_out(&mut rig));
        assert!(!paused.is_empty(), "the admission's and the pause's");
        for hint in &paused {
            let ack = atem_client::push::push_ack(&[hint.identity()]);
            rig.bridge.r9.relay_message(&ack.to_string());
        }
        hold_host_work(&mut rig);
        let resumed = pd_ask(&mut rig, &s.phone, &task, Decision::Resume, &pd_id());
        assert_eq!(status(resumed).to_string(), "delivered");
        passes(&mut rig, 1);
        let hints = task_hints_in(&s.log, &relay_out(&mut rig));
        assert_eq!(hints.len(), 1);
        let opened = hints[0]
            .open(&s.log.keys, &enc("dev-phone"), "dev-phone")
            .unwrap();
        assert_eq!((opened.task_id, opened.status), (task, Status::Delivered));
    });
}

/// §9: a Resume and a Done are `busy` for a task in any state but Paused with
/// its turn over, and change nothing.
#[test]
fn a_task_in_any_other_state_is_neither_resumed_nor_done() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        hold_host_work(&mut rig);
        let task = phone_task(&mut rig, &phone, "PD_STATES", start + HOUR);
        for (status, reason, decides) in [
            ("delivered", None, false),
            ("delivered", Some("agent working"), false),
            ("consumed", None, false),
            ("working", None, false),
            ("paused", Some("waiting for approval"), false),
            ("paused", Some("waiting for an answer"), false),
            ("completed", None, false),
            ("cancelled", Some("expired"), false),
            ("paused", Some("interrupted"), true),
            ("paused", Some("failed"), true),
            ("paused", Some("answer not read"), true),
            ("paused", Some("needs a decision"), true),
        ] {
            for (decision, after) in [
                (Decision::Resume, "delivered"),
                (Decision::Done, "completed"),
            ] {
                pd_state(&rig, &task, status, reason);
                let before = stored(&rig, &task);
                let got = pd_ask(&mut rig, &phone, &task, decision, &pd_id());
                let case = format!("{decision:?} of {before}");
                if decides {
                    assert_eq!(
                        got.map(|body| item_state(&body).to_string()),
                        Ok(after.into()),
                        "{case}"
                    );
                } else {
                    assert_eq!(got, busy(), "{case}");
                    assert_eq!(stored(&rig, &task), before, "{case}");
                }
            }
        }
    });
}

/// §9 "Who may decide": the task's sender, or a member device holding
/// `control`; a member without it and an unknown task are `forbidden`. A bot's
/// task here: the bot resumes it, the Mac completes it.
#[test]
fn a_tasks_sender_and_a_member_device_with_control_decide_it() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let s = with_bot(&mut rig, root, &os, start + 3 * HOUR);
        hold_host_work(&mut rig);
        let task = bot_task(&mut rig, &s, "PD_WHO", start + HOUR);
        let paused = |rig: &LocalRig| pd_state(rig, &task, "paused", Some("failed"));
        paused(&rig);
        for decision in [Decision::Resume, Decision::Done] {
            let refused = pd_ask(&mut rig, &s.viewer, &task, decision, &pd_id());
            assert_eq!(refused, forbidden(), "{decision:?}");
            let unknown = pd_ask(&mut rig, &s.phone, &pd_id(), decision, &pd_id());
            assert_eq!(unknown, forbidden(), "{decision:?}");
        }
        let by_the_bot = pd_ask(&mut rig, &s.bot, &task, Decision::Resume, &pd_id());
        assert_eq!(status(by_the_bot).to_string(), "delivered");
        paused(&rig);
        let by_the_mac = pd_ask(&mut rig, &s.mac, &task, Decision::Done, &pd_id());
        assert_eq!(status(by_the_mac).to_string(), "completed");
    });
}

/// §9, §13: a Resume waits for room among the 256 unfinished tasks, and a Done
/// for the reply its agent still publishes: `busy` until then.
#[test]
fn a_decision_that_cant_hold_yet_is_busy() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let task = phone_task(&mut rig, &phone, "PD_NOT_YET", start + HOUR);
        turn_journaled(&mut rig, &task, "PD_NOT_YET").await;
        reply(&mut rig, &task, "with its context", &[]).unwrap();
        turn_interrupted(&mut rig, &task).await;
        rig.until(|r| said(r, &task) == "paused (interrupted)")
            .await;
        hold_host_work(&mut rig);
        for i in 0..256 {
            ad_sql(
                &rig,
                &format!(
                    "INSERT INTO work(id,record,kind,status,n,at_ms)
                    VALUES('pd-filler-{i}','{{}}','task','delivered',1,0)"
                ),
            );
        }
        ad_sql(&rig, "UPDATE results SET state='publishing'");
        for decision in [Decision::Resume, Decision::Done] {
            let got = pd_ask(&mut rig, &phone, &task, decision, &pd_id());
            assert_eq!(got, busy(), "{decision:?}");
        }
        assert_eq!(said(&rig, &task), "paused (interrupted)");
        ad_sql(&rig, "UPDATE results SET state='submitted'");
        let done = pd_ask(&mut rig, &phone, &task, Decision::Done, &pd_id());
        assert_eq!(
            status(done).to_string(),
            "completed",
            "a Done needs no room"
        );
        pd_state(&rig, &task, "paused", Some("interrupted"));
        ad_sql(&rig, "DELETE FROM work WHERE id GLOB 'pd-filler-*'");
        let resumed = pd_ask(&mut rig, &phone, &task, Decision::Resume, &pd_id());
        assert_eq!(status(resumed).to_string(), "delivered");
    });
}

/// §2: a browser grant's task never outlives its grant, resumed or not.
#[test]
fn a_browsers_resumed_task_ends_with_its_grant() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        hold_host_work(&mut rig);
        let task = phone_task(&mut rig, &phone, "PD_BROWSER", start + HOUR);
        let store = rig.bridge.work.store.as_ref().unwrap();
        let mut r = store.work(&task).unwrap().unwrap();
        r.delegated.sender = DelegatedSender::Browser {
            issuer: "dev-phone".into(),
            issuer_key: "key".into(),
        };
        r.delegated.grant_expires_at = Some(start + 2 * HOUR);
        r.state.set(Reason::Interrupted);
        store.save_work(&mut r).unwrap();
        let resumed = pd_ask(&mut rig, &phone, &task, Decision::Resume, &pd_id());
        assert_eq!(status(resumed).to_string(), "delivered");
        let ends = stored_record(&rig, &task).task.expires_at;
        assert_eq!(ends, start + 2 * HOUR);
    });
}

/// §9: 7 days after its last change a task no one decided is Cancelled, `no
/// decision`, on the delegated clock, by the minute's cleanup, which reads the
/// undecided tasks through an index.
#[test]
fn a_task_no_one_decides_is_cancelled_after_seven_days() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let task = phone_task(&mut rig, &phone, "PD_NEVER", start + HOUR);
        pd_interrupted(&mut rig, &task, "PD_NEVER").await;
        let cleaned = |rig: &mut LocalRig| {
            rig.bridge.work.cleanup = Instant::now();
            passes(rig, 1);
            said(rig, &task)
        };
        os.pass(7 * 24 * HOUR - HOUR);
        assert_eq!(cleaned(&mut rig), "paused (interrupted)");
        os.pass(2 * HOUR);
        passes(&mut rig, 1);
        assert_eq!(cleaned(&mut rig), "cancelled (no decision)");
        let late = pd_ask(&mut rig, &phone, &task, Decision::Resume, &pd_id());
        assert_eq!(late, busy());
        let db = &rig.bridge.work.store.as_ref().unwrap().db;
        let undecided = crate::runtime::host_work::UNDECIDED;
        let sql = format!("SELECT id FROM work WHERE {undecided} AND at_ms<=?1");
        let (steps, scans) = crate::runtime::host_work::kept_table_scans(db, &sql);
        assert!(scans.is_empty(), "{steps:?}");
    });
}

/// §9: a resumed task whose agent is gone waits, `no agent running`: another
/// agent the task's address matches doesn't get it.
#[test]
fn a_resumed_task_never_goes_to_another_agent() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let s = host_senders_host(&mut rig, root, &os);
        let sid = rig.sid.clone();
        rig.joins(&sid).await;
        let request = build_enqueue(&rig, None, "PD_GONE", start + HOUR);
        as_phone(&mut rig, &s.phone, &request).unwrap();
        let task = enqueued(&request);
        pd_interrupted(&mut rig, &task, "PD_GONE").await;
        let agent = stored_record(&rig, &task).agent;
        let other = start_session(&mut rig, &root.join("project")).await;
        rig.joins(&other).await;
        rig.sessions[&sid].stop().unwrap();
        rig.until(|r| r.sessions[&sid].exited_at.is_some()).await;
        let resumed = pd_ask(&mut rig, &s.phone, &task, Decision::Resume, &pd_id());
        assert_eq!(status(resumed).status, Status::Delivered);
        waits(&mut rig, &task, "no agent running").await;
        passes(&mut rig, 3);
        assert_eq!(stored_record(&rig, &task).agent, agent);
        assert_eq!(attempts(&rig, &task).len(), 1);
        let theirs = std::fs::read_to_string(root.join("fake-added/input"));
        assert!(!theirs.unwrap_or_default().contains("PD_GONE"));
    });
}

/// §8: a session of this host's always gets its task's answer, of a task
/// resumed long past the expiry it was sent with too: the reply made in the
/// turn it completed in, never an earlier turn's.
#[test]
fn a_resumed_local_tasks_answer_still_reaches_its_sender() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let task = queued_with_grant(&rig);
        turn_journaled(&mut rig, &task, "COLLAB_TEST_PROMPT").await;
        reply(&mut rig, &task, "PD_FIRST", &[]).unwrap();
        assert!(
            reply(&mut rig, &task, "PD_OTHER", &[]).is_err(),
            "one a turn"
        );
        turn_interrupted(&mut rig, &task).await;
        rig.until(|r| said(r, &task) == "paused (interrupted)")
            .await;
        // Sent 30 hours ago, for 24.
        let expired = host_now().wall_ms - 6 * HOUR;
        ad_sql(
            &rig,
            &format!(
                "UPDATE work SET record=json_set(record,'$.task.expires_at',{expired})
                WHERE id='{task}'"
            ),
        );
        passes(&mut rig, 2);
        assert_eq!(said(&rig, &task), "paused (interrupted)");
        assert_eq!(grant_state(&rig, &task), "open");
        let item = rig
            .bridge
            .collab_decide(None, &task, Decision::Resume)
            .unwrap();
        assert_eq!(item.hosts[0].state(), "delivered");
        pd_second_turn(&mut rig, &task, "COLLAB_TEST_PROMPT").await;
        rig.until(|r| stored_record(r, &task).turn_id.is_some())
            .await;
        reply(&mut rig, &task, "PD_SECOND", &[]).unwrap();
        complete(&mut rig, &task).await;
        rig.until(|r| input(r).contains("PD_SECOND")).await;
        let given = input(&rig);
        assert!(given.contains(&format!("Result of task {task}")), "{given}");
        assert!(!given.contains("PD_FIRST"), "{given}");
        assert_eq!(grant_state(&rig, &task), "consumed");
    });
}

/// `atem message done` and `resume` of an item here: refused, with why, for one
/// that isn't Paused with its turn over; and for another session than the one
/// that sent it.
#[test]
fn a_command_that_cant_decide_says_why() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let task = queued_with_grant(&rig);
        hold_host_work(&mut rig);
        let decide = |rig: &mut LocalRig, caller: Option<&SessionId>, decision| {
            let decided = rig.bridge.collab_decide(caller, &task, decision);
            decided
                .map(|item| item.hosts[0].state())
                .map_err(|e| e.to_string())
        };
        for decision in [Decision::Resume, Decision::Done] {
            assert_eq!(
                decide(&mut rig, None, decision),
                Err(format!(
                    "item {task} is delivered; only a task that is Paused with its turn over is resumed or done"
                ))
            );
        }
        pd_state(&rig, &task, "paused", Some("interrupted"));
        let stranger = SessionId::new();
        let refused = decide(&mut rig, Some(&stranger), Decision::Done).unwrap_err();
        assert!(refused.contains("wasn't sent by this session"), "{refused}");
        let sid = rig.sid.clone();
        let done = decide(&mut rig, Some(&sid), Decision::Done);
        assert_eq!(done, Ok("completed".into()));
    });
}

// ------------------------------------------ another host's decisions here

/// §4.1, §9: a host sender's `resume` and `done` decide its own task as any
/// sender's do, its envelope's id the `request_id`, its expiry 24 hours from
/// here on `D`; the item's receipt goes again either way. A task in another
/// state, an envelope past its expiry and another sender's change nothing.
#[test]
fn another_hosts_resume_and_done_decide_its_own_task() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let _host = sp_host(&mut rig, root, &os);
        let now = host_now().wall_ms;
        let until = now + HOUR;
        sp_d(&rig, now);
        let item = ad_item(&rig);
        let id = &item.task_id;
        ad_inbox_request(&rig, &item);
        ad_admit(&mut rig);
        ad_stored_all(&rig);
        ad_inbox_decision(&rig, id, Decision::Resume, until);
        ad_admit(&mut rig);
        assert_eq!(ad_told(&rig, id), ["delivered n 1"; 2], "it isn't Paused");
        ad_stored_all(&rig);
        ad_move(&rig, &item, |state| state.set(Reason::Interrupted));
        rig.bridge.mail_receipts();
        ad_stored_all(&rig);
        let paused = |rig: &LocalRig| said(rig, id) == "paused (interrupted)";
        // Expired, then another sender's.
        ad_inbox_decision(&rig, id, Decision::Done, now - 1);
        let mail = admit::Mail::Decision {
            decision: Decision::Done,
            id: id.clone(),
        };
        ad_inbox_from(&rig, "host-c", &pd_id(), until, None, &mail);
        ad_admit(&mut rig);
        assert!(paused(&rig) && ad_inbox_rows(&rig) == 0);
        ad_stored_all(&rig);
        let resume = ad_inbox_decision(&rig, id, Decision::Resume, until);
        ad_admit(&mut rig);
        assert_eq!(ad_told(&rig, id).last().unwrap(), "delivered n 3");
        let record = ad_work(&rig, &item).unwrap();
        assert_eq!(record.decided, [resume]);
        assert_eq!(record.task.expires_at, now + 24 * HOUR);
        ad_stored_all(&rig);
        ad_move(&rig, &item, |state| state.set(Reason::Failed));
        ad_inbox_decision(&rig, id, Decision::Done, until);
        ad_admit(&mut rig);
        assert_eq!(ad_told(&rig, id).last().unwrap(), "completed n 5");
        // One about a task that isn't here is dropped, not kept as a stop is.
        ad_inbox_decision(&rig, &pd_id(), Decision::Resume, until);
        ad_admit(&mut rig);
        assert_eq!((ad_inbox_rows(&rig), rows(&rig, "mail_stops")), (0, 0));
    });
}

/// §13: another host's `resume` with no room among the unfinished tasks waits
/// in the inbox, holding none of its sender's starts, and holds once there is
/// room, or goes with its envelope's expiry.
#[test]
fn another_hosts_resume_waits_for_room_in_the_inbox() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = sp_host(&mut rig, root, &os);
        let now = host_now().wall_ms;
        sp_d(&rig, now);
        let (item, late) = (ad_item(&rig), ad_item(&rig));
        for item in [&item, &late] {
            ad_inbox_request(&rig, item);
            ad_admit(&mut rig);
            ad_move(&rig, item, |state| state.set(Reason::Interrupted));
        }
        ad_deliver(&mut rig, &mut host, &[]);
        for i in 0..256 {
            ad_sql(
                &rig,
                &format!(
                    "INSERT INTO work(id,record,kind,status,n,at_ms)
                    VALUES('pd-filler-{i}','{{}}','task','delivered',1,0)"
                ),
            );
        }
        ad_inbox_decision(&rig, &item.task_id, Decision::Resume, now + HOUR);
        ad_inbox_decision(&rig, &late.task_id, Decision::Resume, now + 1_000);
        ad_admit(&mut rig);
        ad_admit(&mut rig);
        assert_eq!(ad_inbox_rows(&rig), 2, "waiting");
        assert_eq!(said(&rig, &item.task_id), "paused (interrupted)");
        mb_tick(&mut rig, &mut host, 0);
        assert!(mb_gate(&rig), "B's tasks may start and make room");
        ad_sql(&rig, "DELETE FROM work WHERE id GLOB 'pd-filler-*'");
        sp_d(&rig, now + 1_000);
        ad_admit(&mut rig);
        assert_eq!(ad_inbox_rows(&rig), 0);
        assert_eq!(said(&rig, &item.task_id), "delivered");
        assert_eq!(said(&rig, &late.task_id), "paused (interrupted)");
    });
}

// ------------------------------------------ a task on another host

/// §9: a decision about a task at B goes as its own envelope (`resume`,
/// `done`), only while its status here is Paused with its turn over; the
/// status here changes with B's next receipt, which ends the envelope's puts.
/// One of the same kind still on its way isn't sent again.
#[test]
fn a_decision_about_a_task_at_another_host_goes_as_its_own_envelope() {
    use atem_client::host_mail::EnvelopePlain;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = sp_host(&mut rig, root, &os);
        sp_d(&rig, host_now().wall_ms);
        let task = rs_task(&mut rig, &mut host, |id| rb_is(id, Status::Working, 2));
        let refused = rig.bridge.collab_decide(None, &task, Decision::Resume);
        assert_eq!(
            refused.unwrap_err().to_string(),
            format!(
                "item {task} is working; only a task that is Paused with its turn over is resumed or done"
            )
        );
        assert!(rs_decisions(&rig, &task).is_empty());
        let paused = rb_for(&task, Reason::Interrupted, 3);
        rb_receive(&mut rig, &mut host, &[paused]);
        for _ in 0..2 {
            let decided = rig.bridge.collab_decide(None, &task, Decision::Resume);
            assert_eq!(decided.unwrap().hosts[0].state(), "paused (interrupted)");
        }
        let sent = rs_decisions(&rig, &task);
        assert_eq!(sent.len(), 1);
        let (_, state, policy, bytes) = &sent[0];
        assert_eq!((state.as_str(), policy.as_str()), ("queued", "repeat"));
        let id = task.clone();
        assert_eq!(sp_open(&rig, bytes), EnvelopePlain::Resume { id });
        let puts = sp_out(&mut rig);
        assert_eq!(puts.len(), 1);
        sp_stored(&mut rig, &puts[0]);
        assert_eq!(sent_state(&rig, &task), "paused (interrupted)");
        // B resumed it, and its turn failed.
        let after = [
            rb_is(&task, Status::Delivered, 4),
            rb_for(&task, Reason::Failed, 6),
        ];
        rb_receive(&mut rig, &mut host, &after);
        assert_eq!(rs_decisions(&rig, &task)[0].1, "done", "put no more");
        let decided = rig.bridge.collab_decide(None, &task, Decision::Done);
        assert_eq!(decided.unwrap().hosts[0].state(), "paused (failed)");
        let sent = rs_decisions(&rig, &task);
        assert_eq!(sent.len(), 2);
        let id = task.clone();
        assert_eq!(sp_open(&rig, &sent[1].3), EnvelopePlain::Done { id });
    });
}

/// §9: a member device holding `control` asks the sending host, which does
/// what its owner's terminal would: its request's `request_id` is the
/// envelope's id, so the same request again, while the envelope is on its way
/// and after B's receipt settled it, sends nothing more and answers the status
/// this host has. `busy` for a task that isn't Paused with its turn over.
#[test]
fn a_member_device_decides_a_task_at_another_host_through_the_sending_host() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = sp_host(&mut rig, root, &os);
        sp_d(&rig, host_now().wall_ms);
        let phone = host.s.phone.clone();
        let task = rs_task(&mut rig, &mut host, |id| rb_is(id, Status::Working, 2));
        let resume = pd_id();
        let ask = |rig: &mut LocalRig, id: &str| {
            pd_ask(rig, &phone, &task, Decision::Resume, id)
                .map(|body| item_state(&body).to_string())
        };
        let refused = Err(HostWorkError {
            code: "busy",
            detail: None,
        });
        assert_eq!(ask(&mut rig, &resume), refused);
        let paused = rb_for(&task, Reason::Interrupted, 3);
        rb_receive(&mut rig, &mut host, &[paused]);
        for _ in 0..2 {
            assert_eq!(ask(&mut rig, &resume), Ok("paused (interrupted)".into()));
        }
        let sent = rs_decisions(&rig, &task);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0, resume);
        let delivered = rb_is(&task, Status::Delivered, 4);
        rb_receive(&mut rig, &mut host, &[delivered]);
        assert_eq!(ask(&mut rig, &resume), Ok("delivered".into()));
        assert_eq!(ask(&mut rig, &pd_id()), refused);
        assert_eq!(rs_decisions(&rig, &task).len(), 1);
    });
}

/// §8, §9: a task resumed at B ends long past the expiry this host sent it
/// with; its answer is delivered to the session that sent it all the same.
#[test]
fn a_resumed_tasks_answer_is_delivered_past_the_expiry_it_was_sent_with() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = sp_host(&mut rig, root, &os);
        let now = host_now().wall_ms;
        let task = rs_task(&mut rig, &mut host, |id| rb_for(id, Reason::Interrupted, 3));
        ad_sql(
            &rig,
            &format!(
                "UPDATE outbox SET created_ms=created_ms-{0},
                    record=json_set(record,'$.created_at',{1}-{0},'$.expires_at',{1}-{2})",
                72 * HOUR,
                now,
                48 * HOUR
            ),
        );
        rb_pass(&mut rig);
        assert_eq!(sent_state(&rig, &task), "paused (interrupted)");
        rig.bridge
            .collab_decide(None, &task, Decision::Resume)
            .unwrap();
        rb_receive(&mut rig, &mut host, &[rb_answer(&task, "PD_LATE")]);
        assert_eq!(sent_state(&rig, &task), "completed");
        let delivery = rb_delivery(&rig, &task);
        rig.until(|r| input(r).contains("PD_LATE")).await;
        complete(&mut rig, &delivery).await;
    });
}

// ------------------------------------------ messages

/// §9: only a task is resumed or done. A message's id is `forbidden`, as in
/// `work_query`, whether the message is here, at another host or for the
/// people in Astation, and `atem message resume` and `done` say that it is a
/// message. Nothing of it changes, and nothing is sent.
#[test]
fn a_message_is_neither_resumed_nor_done() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let host = sp_host(&mut rig, root, &os);
        let phone = host.s.phone.clone();
        hold_host_work(&mut rig);
        let here = ms_message(&rig, &phone, "PD_HERE");
        ms_publish(&mut rig, &phone, &here).unwrap();
        let mut sent = |to: &str| ms_send(&mut rig, None, to, "PD_SENT").unwrap().0;
        let (away, people) = (sent("build/host-b"), sent("astation"));
        for id in [&here.message_id, &away, &people] {
            let before = ms_hosts(&mut rig, id);
            for decision in [Decision::Resume, Decision::Done] {
                let asked = pd_ask(&mut rig, &phone, id, decision, &pd_id());
                assert_eq!(asked, forbidden(), "{decision:?} of {before:?}");
                let said = rig.bridge.collab_decide(None, id, decision).unwrap_err();
                assert_eq!(
                    said.to_string(),
                    format!("item {id} is a message; only a task is resumed or done")
                );
            }
            assert_eq!(ms_hosts(&mut rig, id), before);
            assert!(rs_decisions(&rig, id).is_empty());
        }
    });
}

/// §4.1, §9: another host's `resume` or `done` of its own message changes
/// nothing: the message's receipt goes again, as for any decision.
#[test]
fn another_hosts_resume_or_done_of_its_message_changes_nothing() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = ms_mail_host(&mut rig, root, &os);
        let item = ms_from_b(&mut rig, &mut host, "PD_FROM_B", None);
        let id = &item.task_id;
        waits(&mut rig, id, "no agent running").await;
        hold_host_work(&mut rig);
        let before = stored(&rig, id);
        for decision in [Decision::Resume, Decision::Done] {
            rig.bridge.mail_receipts();
            ad_stored_all(&rig);
            let told = ad_told(&rig, id).len();
            ad_inbox_decision(&rig, id, decision, host_now().wall_ms + HOUR);
            ad_admit(&mut rig);
            assert_eq!(ad_inbox_rows(&rig), 0, "{decision:?}");
            assert_eq!(stored(&rig, id), before, "{decision:?}");
            assert_eq!(ad_told(&rig, id).len(), told + 1, "{decision:?}");
        }
        assert!(stored_record(&rig, id).decided.is_empty());
    });
}

/// §5, §9, §13: a message's agents are no tasks. One whose turn on the message
/// was interrupted took it: Consumed, no one's to decide, now or in 7 days,
/// and no prompt says that it is resumed; the message ends Consumed. Among the
/// unfinished items the message counts once, whatever number of agents it has.
#[test]
fn a_messages_agents_are_never_undecided_nor_counted_as_tasks() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let s = host_senders_host(&mut rig, root, &os);
        let agents = ms_agents(&mut rig, root, 2).await;
        for agent in &agents[1..] {
            ms_busy(&mut rig, agent, "PD_BUSY").await;
        }
        let message = ms_message(&rig, &s.phone, "PD_TAKEN");
        let id = message.message_id.clone();
        ms_publish(&mut rig, &s.phone, &message).unwrap();
        waits(&mut rig, &id, "taken by 1 of 3 agents").await;
        let first = |r: &LocalRig| {
            let rows = pd_store(r).agents_of(&id).unwrap();
            rows.into_iter()
                .find(|row| row.session_id() == agents[0].sid.as_str())
                .unwrap()
        };
        let taker = first(&rig);
        let turn = |r: &LocalRig| r.bridge.task_receipt(&taker).map(|rc| rc.state);
        rig.until(|r| {
            turn(r) == Some(wire::ReceiptState::Executing) && {
                let chat = &r.sessions[&agents[0].sid].chat;
                chat.current_turn_id().is_some()
            }
        })
        .await;
        std::fs::write(agents[0].fake.join("interrupt"), "").unwrap();
        rig.until(|r| turn(r) == Some(wire::ReceiptState::Completed))
            .await;
        passes(&mut rig, 3);
        assert_eq!(said(&rig, &id), "delivered (taken by 1 of 3 agents)");
        assert_eq!(first(&rig).state.to_string(), "consumed");
        assert_eq!(pd_store(&rig).undecided_tasks().unwrap(), 0);
        let later = host_now().wall_ms + 30 * 24 * HOUR;
        assert!(pd_store(&rig).never_decided(later).unwrap().is_empty());
        // The message and the two tasks: 3 of 256.
        for (more, room) in [(252, true), (1, false)] {
            for _ in 0..more {
                ad_sql(
                    &rig,
                    &format!(
                        "INSERT INTO work(id,record,kind,status,n,at_ms)
                        VALUES('pd-filler-{}','{{}}','task','delivered',1,0)",
                        pd_id()
                    ),
                );
            }
            assert_eq!(pd_store(&rig).queue_room().unwrap(), room, "{more} more");
        }
        ad_sql(&rig, "DELETE FROM work WHERE id GLOB 'pd-filler-*'");
        for agent in &agents[1..] {
            agent.completes();
        }
        rig.until(|r| said(r, &id) == "consumed").await;
        for agent in &agents {
            // Consumed is said once it is written to the terminal, before the
            // agent has read it.
            rig.until(|_| agent.input().contains("PD_TAKEN")).await;
            let given = agent.input();
            assert_eq!(given.matches("PD_TAKEN").count(), 1, "{given}");
            assert!(!given.contains("Resume task"), "{given}");
        }
    });
}
