// Alerts, `alert_list` and the capacity limits on unknown outcomes (design
// I.4.6; host-work-v1 §11.3, §11.6 "Unknown outcomes" and "Capacity"), in
// the bridge: the rig's host with a pinned device list, `host.delegated`
// and `host.alerts` on, the phone (a native member holding `control`), and
// for the authority and limits the bot (a service a feed covers), the Mac
// and a viewer. Included beside the dispatch's and the lifecycle's tests,
// whose helpers and imports it shares.

/// The host's unresolved alerts, in its order.
fn listed(rig: &LocalRig) -> Vec<atem_client::session::alerts::Alert> {
    let store = rig.bridge.work.store.as_ref().unwrap();
    store.unresolved_alerts().unwrap()
}

/// `busy`, `too many unresolved outcomes` (§11.6, "Capacity").
fn too_many() -> Result<ResultBody, HostWorkError> {
    Err(HostWorkError {
        code: "busy",
        detail: Some(details::TOO_MANY_UNRESOLVED_OUTCOMES.into()),
    })
}

/// The stored task `task` written `outcome_unknown` with `detail`, as the
/// lifecycle writes a task whose outcome it can't establish.
fn make_unknown(rig: &LocalRig, task: &str, detail: &str) {
    let mut record = stored_record(rig, task);
    record.status.state = WorkState::OutcomeUnknown;
    record.status.detail = detail.into();
    rig.bridge
        .work
        .store
        .as_ref()
        .unwrap()
        .save_work(&record)
        .unwrap();
}

/// `n` delegated tasks of `sender` like `template` (a task the bridge
/// admitted), each stored and then written `outcome_unknown` (`agent
/// exited`), as tasks accepted earlier whose outcomes became unknown: their
/// ids, in order.
fn unknown_outcomes(rig: &LocalRig, template: &WorkRecord, sender: &str, n: usize) -> Vec<String> {
    let store = rig.bridge.work.store.as_ref().unwrap();
    (0..n)
        .map(|_| {
            let mut r = template.clone();
            let id = uuid::Uuid::new_v4().to_string();
            r.task.task_id = id.clone();
            r.status.task_id = id.clone();
            r.status.state = WorkState::Queued;
            r.principal = sender.into();
            r.delegated.as_mut().unwrap().principal = sender.into();
            assert!(store.enqueue(&r).unwrap());
            r.status.state = WorkState::OutcomeUnknown;
            r.status.detail = details::AGENT_EXITED.into();
            store.save_work(&r).unwrap();
            id
        })
        .collect()
}

/// Ends `task`'s alert (it had one unresolved), as a resolution does.
fn end_alert(rig: &LocalRig, task: &str) {
    let store = rig.bridge.work.store.as_ref().unwrap();
    assert!(store.end_alert(&store.db, task).unwrap());
}

/// Every alert row, ended ones too (what a read must leave as it was).
fn alert_rows(rig: &LocalRig) -> Vec<(String, u64, String, Option<u64>)> {
    let db = &rig.bridge.work.store.as_ref().unwrap().db;
    let mut q = db
        .prepare("SELECT alert_id,seq,task_id,ended_ms FROM alerts ORDER BY seq")
        .unwrap();
    q.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// Design I.4.6 ("The alert"), host-work-v1 §11.3 and §11.6 "Unknown
/// outcomes": the phone's task runs, and its agent exits mid-turn; the task
/// becomes `outcome_unknown` (`agent exited`, its receipt's reason) and the
/// host has exactly one alert for it, naming the host, the session, the
/// task, the phone and why, listed to the phone. Later passes, and the task
/// written again, raise no other. A v1 task of unknown outcome raises none.
#[test]
fn an_alert_per_unresolved_delegated_outcome() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let task = phone_task(&mut rig, &phone, "ALERT_EXITED", start + HOUR);
        rig.until(|r| input(r).contains("ALERT_EXITED")).await;
        assert!(listed(&rig).is_empty());
        // The agent exits in the task's turn.
        std::fs::write(rig.fake.join("exit"), "").unwrap();
        rig.until(|r| settled(r, &task).0 == WorkState::OutcomeUnknown)
            .await;
        assert_eq!(settled(&rig, &task).1, details::AGENT_EXITED);
        passes(&mut rig, 3);
        let alerts = listed(&rig);
        assert_eq!(alerts.len(), 1, "{alerts:?}");
        let alert = &alerts[0];
        assert_eq!(
            (
                alert.seq,
                alert.kind,
                alert.host_id.as_str(),
                alert.session_id.as_str(),
                alert.task_id.as_str(),
                alert.sender.as_str(),
                alert.reason.as_str(),
            ),
            (
                1,
                atem_client::session::alerts::AlertKind::OutcomeUnknown,
                "host",
                rig.sid.as_str(),
                task.as_str(),
                PHONE,
                details::AGENT_EXITED,
            )
        );
        assert!(alert.created_at >= start && alert.created_at <= host_now().wall_ms);
        let store = rig.bridge.work.store.as_ref().unwrap();
        assert_eq!(
            store.unresolved().unwrap(),
            (1, BTreeMap::from([(PHONE.to_string(), 1)]))
        );
        // Written again (a pass rewriting it): still its one alert.
        store.save_work(&stored_record(&rig, &task)).unwrap();
        assert_eq!(alert_rows(&rig).len(), 1);
        // A v1 task (no admission record) of unknown outcome: none.
        let mut v1 = stored_record(&rig, &task);
        v1.delegated = None;
        let id = uuid::Uuid::new_v4().to_string();
        v1.task.task_id = id.clone();
        v1.status.task_id = id;
        v1.status.state = WorkState::Queued;
        let store = rig.bridge.work.store.as_ref().unwrap();
        assert!(store.enqueue(&v1).unwrap());
        v1.status.state = WorkState::OutcomeUnknown;
        store.save_work(&v1).unwrap();
        assert_eq!(alert_rows(&rig).len(), 1);
        assert_eq!(listed(&rig), alerts);
    });
}

/// Design I.4.6 ("Ending"), host-work-v1 §11.3 ("What is listed"): the
/// phone's task runs and its outcome becomes unknown (`write
/// interrupted`); its agent then submits a reply, which proves the turn
/// ran: the task completes with it (a `work_enqueue` task,
/// designs/task-results.md §1.4), and its alert ends in the same write. It
/// is no longer listed, its id is an unknown cursor, and nothing is
/// unresolved; the row stays.
#[test]
fn an_alert_ends_when_a_reply_moves_its_task() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let task = phone_task(&mut rig, &phone, "ALERT_REPLY", start + HOUR);
        turn_journaled(&mut rig, &task, "ALERT_REPLY").await;
        hold_host_work(&mut rig);
        make_unknown(&rig, &task, details::WRITE_INTERRUPTED);
        let alerts = listed(&rig);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].reason, details::WRITE_INTERRUPTED);
        let alert = alerts[0].alert_id.clone();
        reply(&mut rig, &task, "ALERT_REPLY_TEXT", &[]).unwrap();
        assert_eq!(settled(&rig, &task).0, WorkState::Completed);
        assert!(listed(&rig).is_empty());
        let store = rig.bridge.work.store.as_ref().unwrap();
        assert_eq!(store.unresolved().unwrap(), (0, BTreeMap::new()));
        let rows = alert_rows(&rig);
        assert_eq!(rows.len(), 1);
        assert_eq!(
            (rows[0].0.as_str(), rows[0].2.as_str()),
            (alert.as_str(), task.as_str())
        );
        assert!(rows[0].3.is_some(), "ended, kept");
        // Its reply is its result.
        assert_eq!(
            status(ask(&mut rig, &phone, Q::Query(&task))).state,
            WorkState::Completed
        );
    });
}

/// Design I.4.6 ("Capacity"), host-work-v1 §11.6: at 64 unresolved
/// outcomes from the phone, its requests that would make a new task are
/// refused `busy`, `too many unresolved outcomes`, and nothing is recorded:
/// `work_enqueue`, and `message_publish` with an agent recipient. A message
/// with no task (a notice) is accepted, a retry of a task accepted before is
/// answered with its status, and another sender (the bot) isn't refused.
/// One resolved, the phone's next task is accepted.
#[test]
fn sixty_four_from_one_sender_refuse_its_new_tasks() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let s = with_bot(&mut rig, root, &os, start + 3 * HOUR);
        rig.bridge.start_view().gates = Gates::default();
        let template = phone_task(&mut rig, &s.phone, "CAP_TEMPLATE", start + HOUR);
        let template = stored_record(&rig, &template);
        let mut seeded = unknown_outcomes(&rig, &template, PHONE, 63);
        // 63: accepted.
        let below = phone_enqueue(&rig, "CAP_BELOW");
        assert!(matches!(
            ask_req(&mut rig, &s.phone, &below),
            Ok(ResultBody::Work { .. })
        ));
        seeded.extend(unknown_outcomes(&rig, &template, PHONE, 1));
        let store = rig.bridge.work.store.as_ref().unwrap();
        assert_eq!(store.unresolved().unwrap().1[PHONE], 64);
        // 64: a new task is refused, and nothing recorded.
        let refused = phone_enqueue(&rig, "CAP_REFUSED");
        assert_eq!(ask_req(&mut rig, &s.phone, &refused), too_many());
        let store = rig.bridge.work.store.as_ref().unwrap();
        assert!(store.work(&enqueued(&refused)).unwrap().is_none());
        let (publish, message_task) = phone_message(&rig, "CAP_MESSAGE", None);
        assert_eq!(ask_req(&mut rig, &s.phone, &publish), too_many());
        let hw::Request::Publish { message, .. } = &publish else {
            unreachable!()
        };
        let store = rig.bridge.work.store.as_ref().unwrap();
        assert!(store.message(&message.message_id).unwrap().is_none());
        assert!(store.work(&message_task).unwrap().is_none());
        // A notice makes no task: accepted.
        let (mut notice, _) = phone_message(&rig, "CAP_NOTICE", None);
        if let hw::Request::Publish { message, .. } = &mut notice {
            message.recipients[0].destination = Destination::Project {
                route_id: "rm".into(),
                route_revision: 1,
            };
        }
        let Ok(ResultBody::Message { message: receipt }) = ask_req(&mut rig, &s.phone, &notice)
        else {
            panic!("a message result");
        };
        assert!(matches!(
            receipt.recipients[0].delivery,
            Delivery::Stored {}
        ));
        // A retry of the task accepted before: its status.
        assert!(matches!(
            ask_req(&mut rig, &s.phone, &below),
            Ok(ResultBody::Work { .. })
        ));
        // Another sender: not refused.
        bot_task(&mut rig, &s, "CAP_BOT", start + HOUR);
        // One resolved: the phone's next task is accepted.
        end_alert(&rig, &seeded[0]);
        let next = phone_enqueue(&rig, "CAP_NEXT");
        assert!(matches!(
            ask_req(&mut rig, &s.phone, &next),
            Ok(ResultBody::Work { .. })
        ));
    });
}

/// Design I.4.6 ("Capacity"), host-work-v1 §11.6: at 256 unresolved
/// outcomes on the host (64 each from four other senders), every remote
/// sender's new tasks are refused `busy`, `too many unresolved outcomes`:
/// the phone and the bot (delegated, none of their own unresolved), and the
/// bot again once no feed covers it (a v1 sender). Local tasks never are:
/// a local `message send` is accepted and its task queued. One resolved,
/// the phone's next task is accepted.
#[test]
fn two_fifty_six_refuse_every_remote_sender_not_local() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let s = with_bot(&mut rig, root, &os, start + 3 * HOUR);
        rig.bridge.start_view().gates = Gates::default();
        let template = phone_task(&mut rig, &s.phone, "CAP_TEMPLATE", start + HOUR);
        let template = stored_record(&rig, &template);
        let mut seeded = Vec::new();
        for sender in [
            "member:dev-a",
            "member:dev-b",
            "member:dev-c",
            "service:svc-d",
        ] {
            seeded.extend(unknown_outcomes(&rig, &template, sender, 64));
        }
        let store = rig.bridge.work.store.as_ref().unwrap();
        let (host, by_sender) = store.unresolved().unwrap();
        assert_eq!((host, by_sender.len()), (256, 4));
        assert!(!by_sender.contains_key(PHONE) && !by_sender.contains_key(BOT));
        // The phone: its task and its message.
        let task = phone_enqueue(&rig, "HOST_PHONE");
        assert_eq!(ask_req(&mut rig, &s.phone, &task), too_many());
        let (publish, _) = phone_message(&rig, "HOST_MESSAGE", None);
        assert_eq!(ask_req(&mut rig, &s.phone, &publish), too_many());
        // The bot, covered (delegated), then uncovered (v1).
        let mut bot = phone_enqueue(&rig, "HOST_BOT");
        if let hw::Request::Enqueue { route_id, .. } = &mut bot {
            *route_id = "rs".into();
        }
        assert_eq!(ask_req(&mut rig, &s.bot, &bot), too_many());
        rig.bridge.work.controls = Some(Box::new(NoFeeds));
        assert_eq!(ask_req(&mut rig, &s.bot, &bot), too_many());
        let store = rig.bridge.work.store.as_ref().unwrap();
        assert!(store.work(&enqueued(&bot)).unwrap().is_none());
        // Local: never refused for unresolved outcomes.
        let local = rig.message();
        rig.publish(&local);
        let task = rig.work(&local);
        assert_eq!((task.delegated, task.principal.as_str()), (None, "local"));
        assert!(matches!(
            task.status.state,
            WorkState::Queued | WorkState::Blocked | WorkState::Submitting | WorkState::Submitted
        ));
        // One resolved: 255, and the phone's next task is accepted.
        end_alert(&rig, &seeded[0]);
        let next = phone_enqueue(&rig, "HOST_NEXT");
        assert!(matches!(
            ask_req(&mut rig, &s.phone, &next),
            Ok(ResultBody::Work { .. })
        ));
    });
}

// ── The push hints of alerts (Task 24; session-v1 R9.9) ──

/// The relay link is up on the r9 side (the rig has no Astation link, so
/// nothing is flushed to one: [`relay_out`] takes what waits).
fn relay_up(rig: &mut LocalRig) {
    rig.bridge.r9_call(|r9, parts| r9.link_up(1, parts));
}

/// What the r9 side would send the relay now.
fn relay_out(rig: &mut LocalRig) -> Vec<Value> {
    let mut out = Vec::new();
    rig.bridge.r9.flush_relay(&mut |text| {
        out.push(serde_json::from_str(&text).unwrap());
        true
    });
    out
}

/// Unacknowledged hints and seens waiting for the relay.
fn hints_pending(rig: &LocalRig) -> usize {
    rig.bridge.r9.push_status(host_now().wall_ms).pending
}

/// The phone's task runs (its turn journaled); its agent's reply, with vault
/// context, is stored and publishing (its publication never comes back),
/// or, with `refused`, its publication was then refused for good. Then the
/// agent exits.
async fn exits_with_a_reply(root: &Path, refused: bool) {
    use crate::runtime::collab::results::{self, Binding, Reply, ReplyState, ResultRow};
    use crate::runtime::collab_context::{ContextSpec, VaultRef};
    let mut rig = LocalRig::new(root).await;
    let start = host_now().wall_ms;
    let os = ManualOs::at(start);
    let (phone, _) = delegated(&mut rig, root, &os, true);
    let task = phone_task(&mut rig, &phone, "EXITS_WITH_A_REPLY", start + HOUR);
    turn_journaled(&mut rig, &task, "EXITS_WITH_A_REPLY").await;
    let mut record = stored_record(&rig, &task);
    let row = ResultRow::new(
        Reply {
            binding: Binding {
                task_id: task.clone(),
                session_id: rig.sid.to_string(),
                process_gen: record.task.target.process_gen.clone(),
                turn_id: rig
                    .bridge
                    .collab_task_turn(&record, &rig.sessions)
                    .expect("its turn"),
            },
            text: "the reply".into(),
            references: vec![ContextSpec::Vault {
                reference: VaultRef::parse("v-context:1@1").unwrap(),
            }],
            context: vec![],
            dropped: false,
            turn: false,
        },
        start,
    );
    let store = rig.bridge.work.store.as_ref().unwrap();
    let tx = store.db.unchecked_transaction().unwrap();
    results::submit(&tx, &row).unwrap();
    collab_bridge::apply_reply(&mut record, &row);
    store.save_work(&record).unwrap();
    tx.commit().unwrap();
    // Its publication never comes back.
    let (_publishing, rx) = tokio::sync::oneshot::channel();
    rig.bridge
        .work
        .context_jobs
        .insert(row.result_id.clone(), rx);
    let mut expected = ReplyState::Publishing;
    if refused {
        let store = rig.bridge.work.store.as_ref().unwrap();
        let tx = store.db.unchecked_transaction().unwrap();
        results::refuse(&tx, &task, "context changed").unwrap();
        let refused = results::load(&tx, &task).unwrap().unwrap();
        let mut record = stored_record(&rig, &task);
        collab_bridge::apply_reply(&mut record, &refused);
        store.save_work(&record).unwrap();
        tx.commit().unwrap();
        rig.bridge.work.context_jobs.remove(&row.result_id);
        expected = ReplyState::Refused;
    }
    // In its turn, the task's detail says how the reply stands (v1's rule).
    let reply = results::load(&rig.bridge.work.store.as_ref().unwrap().db, &task)
        .unwrap()
        .unwrap();
    assert_eq!(
        settled(&rig, &task),
        (WorkState::Submitted, reply.task_detail())
    );
    std::fs::write(rig.fake.join("exit"), "").unwrap();
    rig.until(|r| settled(r, &task).0 == WorkState::OutcomeUnknown)
        .await;
    passes(&mut rig, 3);
    // Its detail and its alert say why, as its receipt does.
    assert_eq!(
        settled(&rig, &task),
        (WorkState::OutcomeUnknown, details::AGENT_EXITED.into())
    );
    let alerts = listed(&rig);
    assert_eq!(
        alerts
            .iter()
            .map(|a| (a.task_id.as_str(), a.reason.as_str()))
            .collect::<Vec<_>>(),
        [(task.as_str(), details::AGENT_EXITED)]
    );
    // The reply stands as it did (`reply_query`'s to show).
    let stored = results::load(&rig.bridge.work.store.as_ref().unwrap().db, &task)
        .unwrap()
        .unwrap();
    assert_eq!(
        (stored.state, stored.reply.text.as_str()),
        (expected, "the reply")
    );
}

/// PR 7 review I1 (ruling PR7a), host-work-v1 §11.6 Details ("why, as its
/// attempt's receipt says … the reason the owner's alert names"): the
/// agent exits while its reply is still publishing. The task's outcome is
/// unknown, and its detail and its alert say `agent exited`, not how the
/// reply stands; the reply stays stored, publishing.
#[test]
fn an_agent_that_exits_while_its_reply_publishes_alerts_agent_exited() {
    local_test(async |root| exits_with_a_reply(root, false).await);
}

/// The same with the reply's publication refused for good: `agent
/// exited`, not the refusal.
#[test]
fn an_agent_that_exits_after_its_reply_was_refused_alerts_agent_exited() {
    local_test(async |root| exits_with_a_reply(root, true).await);
}

/// PR 7 review I1 (b): a delegated task in its turn whose attempt receipt
/// the session host no longer has (evicted or lost) becomes
/// `outcome_unknown` with §11.6's reason for "no turn state proves its turn
/// ran", `outcome could not be established`, and its alert says so (v1
/// keeps `receipt no longer available`).
#[test]
fn a_delegated_task_whose_receipt_is_gone_alerts_outcome_could_not_be_established() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        rig.bridge.start_view().gates = Gates::default();
        let task = phone_task(&mut rig, &phone, "RECEIPT_GONE", start + HOUR);
        // Submitted on an attempt the session host no longer has.
        let mut record = stored_record(&rig, &task);
        record.status.state = WorkState::Submitted;
        record.status.receipt_id = uuid::Uuid::new_v4().to_string();
        let store = rig.bridge.work.store.as_ref().unwrap();
        store.save_work(&record).unwrap();
        passes(&mut rig, 2);
        assert_eq!(
            settled(&rig, &task),
            (
                WorkState::OutcomeUnknown,
                details::OUTCOME_NOT_ESTABLISHED.into()
            )
        );
        let alerts = listed(&rig);
        assert_eq!(
            alerts
                .iter()
                .map(|a| (a.task_id.as_str(), a.reason.as_str()))
                .collect::<Vec<_>>(),
            [(task.as_str(), details::OUTCOME_NOT_ESTABLISHED)]
        );
    });
}

/// PR 7 review I1 (a) and (c): a reply never becomes a delegated unknown
/// outcome's detail (its reason stays, as its alert names it; the reply is
/// `reply_query`'s), while a v1 task of unknown outcome still shows how its
/// reply stands, as before. A submitted reply before the deadline still
/// moves either to `awaiting_result` when it is a message's task, and
/// completes it when it is a `work_enqueue` task (designs/task-results.md
/// §1.4). An alert raised on a detail that is no §11.6 reason names
/// `outcome could not be established`.
#[test]
fn a_reply_never_becomes_a_delegated_unknown_outcomes_detail() {
    use crate::runtime::collab::results::{Binding, Reply, ReplyState, ResultRow};
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let s = with_bot(&mut rig, root, &os, start + 3 * HOUR);
        let task = phone_unknowns(&mut rig, &s, 1, start + HOUR).remove(0);
        let delegated_record = stored_record(&rig, &task);
        let mut v1_record = delegated_record.clone();
        v1_record.delegated = None;
        let mut row = ResultRow::new(
            Reply {
                binding: Binding {
                    task_id: task.clone(),
                    session_id: rig.sid.to_string(),
                    process_gen: delegated_record.task.target.process_gen.clone(),
                    turn_id: "turn-1".into(),
                },
                text: "a reply".into(),
                references: vec![],
                context: vec![],
                dropped: false,
                turn: false,
            },
            start,
        );
        for state in [ReplyState::Publishing, ReplyState::Refused] {
            row.state = state;
            let mut delegated = delegated_record.clone();
            collab_bridge::apply_reply(&mut delegated, &row);
            assert_eq!(
                (delegated.status.state, delegated.status.detail.as_str()),
                (WorkState::OutcomeUnknown, details::AGENT_EXITED),
                "{state:?}"
            );
            let mut v1 = v1_record.clone();
            collab_bridge::apply_reply(&mut v1, &row);
            assert_eq!(
                (v1.status.state, v1.status.detail),
                (WorkState::OutcomeUnknown, row.task_detail()),
                "{state:?}"
            );
        }
        row.state = ReplyState::Submitted;
        for mut record in [delegated_record.clone(), v1_record] {
            let mut message = record.clone();
            message.message = Some(crate::runtime::host_work::MessageFrame {
                message_id: uuid::Uuid::new_v4().to_string(),
                mark: None,
            });
            collab_bridge::apply_reply(&mut message, &row);
            assert_eq!(
                (message.status.state, message.status.detail.as_str()),
                (WorkState::AwaitingResult, "reply submitted")
            );
            collab_bridge::apply_reply(&mut record, &row);
            assert_eq!(
                (record.status.state, record.status.detail.as_str()),
                (
                    WorkState::Completed,
                    crate::runtime::turn_results::REPLY_IS_THE_RESULT
                )
            );
            assert_eq!(
                record.status.result,
                Some(hw::ContextSnapshot::naming_reply(&task, Some(&row.digest)))
            );
        }
        // (c): another delegated task written `outcome_unknown` with a
        // detail that is no §11.6 reason.
        let store = rig.bridge.work.store.as_ref().unwrap();
        let mut odd = delegated_record.clone();
        let fresh = uuid::Uuid::new_v4().to_string();
        odd.task.task_id = fresh.clone();
        odd.status.task_id = fresh.clone();
        odd.status.state = WorkState::Queued;
        assert!(store.enqueue(&odd).unwrap());
        odd.status.state = WorkState::OutcomeUnknown;
        odd.status.detail = "reply received; publishing its context".into();
        store.save_work(&odd).unwrap();
        let reason: String = store
            .db
            .query_row(
                "SELECT reason FROM alerts WHERE task_id=?1",
                [&fresh],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(reason, details::OUTCOME_NOT_ESTABLISHED);
    });
}
