// `work_interrupt` in the bridge (feature `host.delegated`; design I.4.5;
// host-work-v1 §11.2; session-v1 R9.14 item 5; step 4's Decision 15): the
// rig's host with a pinned device list, the phone's and the bot's delegated
// tasks on the fake agent (which ignores an Esc: the tests end its turns),
// and the delegated clock on a manual OS. Included beside the dispatch's,
// the lifecycle's, the recovery's and the intents' tests, whose helpers and
// imports it shares.

/// The bot's ops with `interrupt`.
const BOT_OPS_INTERRUPT: [&str; 6] = ["interrupt", "message", "notify", "prompt", "stop", "view"];

/// `who`'s `work_interrupt` of `task` answers `not running`: the task's
/// status as stored, that detail in this one result only. Nothing is
/// stored (the record, and what `work_query` reads, keep their detail).
fn not_running(rig: &mut LocalRig, who: &Authority, task: &str) {
    let before = stored_record(rig, task).status;
    let got = status(ask(rig, who, Q::Interrupt(task)));
    assert_eq!(got.detail, details::NOT_RUNNING);
    assert_eq!(
        WorkStatus {
            detail: before.detail.clone(),
            ..got
        },
        before,
        "the status as it is"
    );
    assert_eq!(stored_record(rig, task).status, before, "nothing stored");
    assert_eq!(status(ask(rig, who, Q::Query(task))), before);
}

/// Design I.4.5, host-work-v1 §11.2: the task's sender, holding `interrupt`
/// in its current grant (a bot whose scope lists it), interrupts its task's
/// running turn. The result is a `work` result with the task's status, and
/// the Esc is written at once on the host's authority, once (it is no
/// submission: no receipt of its own, and no intent: a one-shot request).
/// The turn ends interrupted, and the task fails with it (a `work_enqueue`
/// task, designs/task-results.md §1.4).
#[test]
fn work_interrupt_by_the_sender_with_interrupt() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let s = with_bot_ops(&mut rig, root, &os, start + 3 * HOUR, &BOT_OPS_INTERRUPT);
        let task = bot_task(&mut rig, &s, "SENDER_INTERRUPT", start + HOUR);
        turn_journaled(&mut rig, &task, "SENDER_INTERRUPT").await;
        let attempt = stored_record(&rig, &task).status.receipt_id;
        let before = stored_record(&rig, &task).status;
        assert_eq!(status(ask(&mut rig, &s.bot, Q::Interrupt(&task))), before);
        assert!(pending_write(&rig, &attempt).is_some(), "written at once");
        settle(&mut rig).await;
        rig.until(|r| escs(r) == 1).await;
        passes(&mut rig, 5);
        settle(&mut rig).await;
        assert_eq!(escs(&rig), 1, "one-shot: nothing repeats it");
        assert!(intents(&rig, &task).is_empty(), "no intent");
        turn_interrupted(&mut rig, &task).await;
        rig.until(|r| stored_record(r, &task).status.state == WorkState::Failed)
            .await;
        assert_eq!(
            settled(&rig, &task),
            (WorkState::Failed, TURN_INTERRUPTED.into())
        );
        assert_eq!(escs(&rig), 1);
        assert_eq!(input(&rig).matches("SENDER_INTERRUPT").count(), 1);
    });
}

/// Decision 15, design I.4.5: the owner (a native member holding `control`
/// at the head: the Mac) interrupts any delegated task's running turn,
/// here the bot's, whose grant has no `interrupt`. A second owner's request
/// while the first's write waits for the worker's answer writes nothing
/// (one write in flight per attempt) and still answers the status. A viewer
/// (`view` only) is `forbidden`. A v1 task (admitted with the hook off) is
/// `forbidden` to the owner and to its own sender: only a delegated task is
/// interrupted on the host's authority.
#[test]
fn work_interrupt_by_the_owner() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let s = with_bot(&mut rig, root, &os, start + 3 * HOUR);
        let task = bot_task(&mut rig, &s, "OWNER_INTERRUPT", start + HOUR);
        turn_journaled(&mut rig, &task, "OWNER_INTERRUPT").await;
        // The phone's v1 task (the hook off): no admission.
        rig.bridge.features = HostFeatures::default();
        let v1 = phone_task(&mut rig, &s.phone, "OWNER_V1", start + HOUR);
        rig.bridge.features = HostFeatures::parse("host.delegated").unwrap();
        assert_eq!(stored_record(&rig, &v1).delegated, None);
        assert_eq!(ask(&mut rig, &s.mac, Q::Interrupt(&v1)), forbidden());
        assert_eq!(ask(&mut rig, &s.phone, Q::Interrupt(&v1)), forbidden());
        let attempt = stored_record(&rig, &task).status.receipt_id;
        let before = stored_record(&rig, &task).status;
        assert_eq!(ask(&mut rig, &s.viewer, Q::Interrupt(&task)), forbidden());
        assert_eq!(pending_write(&rig, &attempt), None);
        assert_eq!(status(ask(&mut rig, &s.mac, Q::Interrupt(&task))), before);
        let seq = pending_write(&rig, &attempt).expect("written at once");
        // The phone holds `control` too: another owner.
        assert_eq!(status(ask(&mut rig, &s.phone, Q::Interrupt(&task))), before);
        assert_eq!(pending_write(&rig, &attempt), Some(seq), "no second write");
        settle(&mut rig).await;
        rig.until(|r| escs(r) == 1).await;
        turn_interrupted(&mut rig, &task).await;
        rig.until(|r| stored_record(r, &task).status.state == WorkState::Failed)
            .await;
        assert_eq!(
            settled(&rig, &task),
            (WorkState::Failed, TURN_INTERRUPTED.into())
        );
        assert_eq!(escs(&rig), 1);
    });
}

/// Host-work-v1 §11.2: when the task's turn isn't the session's current
/// turn, nothing happens, and the result is the task's status as it is
/// with `detail` `not running`, in that one result only: the record keeps
/// its detail, and `work_query` reads it. Nothing is written, withdrawn or
/// recorded. So for a task queued behind another's turn; its attempt
/// waiting `accepted` there (not executing); a turn the start's
/// reconciliation hasn't rebound yet after a restart (its adopted chat not
/// arrived: still reconciling, which says nothing of the turn); and a task
/// whose turn ended.
#[test]
fn not_running_detail_is_not_stored() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let running = phone_task(&mut rig, &phone, "NOT_RUNNING_TURN", start + 3 * HOUR);
        turn_journaled(&mut rig, &running, "NOT_RUNNING_TURN").await;
        let waiting = phone_task(&mut rig, &phone, "NOT_RUNNING_WAITING", start + 3 * HOUR);
        blocked(
            &mut rig,
            &waiting,
            "waiting for an earlier task on this session",
        )
        .await;
        not_running(&mut rig, &phone, &waiting);
        // Its attempt waits `accepted` behind the turn: not executing.
        let attempt = attempt_behind_the_turn(&mut rig, &waiting, "NOT_RUNNING_WAITING");
        not_running(&mut rig, &phone, &waiting);
        assert_eq!(
            rig.bridge
                .host
                .attempt_receipt(&attempt, &waiting)
                .unwrap()
                .state,
            wire::ReceiptState::Accepted,
            "not withdrawn"
        );
        assert_eq!(attempts(&rig, &waiting), [(attempt.clone(), None, true)]);
        // A restart; the adopted worker's chat hasn't reached the new
        // broker yet: the running turn is still being reconciled.
        rig.sessions.get_mut(&rig.sid).unwrap().chat_synced = false;
        restart(&mut rig, root, &os, false, true);
        let turn = stored_record(&rig, &running).status.receipt_id;
        assert!(rig.bridge.host_work_reconciling(&turn));
        not_running(&mut rig, &phone, &running);
        settle(&mut rig).await;
        assert_eq!(escs(&rig), 0, "never a blind Esc");
        // The chat arrives and the turn is rebound: now it is interrupted.
        rig.sessions.get_mut(&rig.sid).unwrap().chat_synced = true;
        rig.until(|r| !r.bridge.host_work_reconciling(&turn)).await;
        let before = stored_record(&rig, &running).status;
        assert_eq!(
            status(ask(&mut rig, &phone, Q::Interrupt(&running))),
            before
        );
        settle(&mut rig).await;
        rig.until(|r| escs(r) == 1).await;
        // Its turn ended: not running.
        complete(&mut rig, &running).await;
        not_running(&mut rig, &phone, &running);
        settle(&mut rig).await;
        assert_eq!(escs(&rig), 1);
        assert!(intents(&rig, &running).is_empty());
        assert!(intents(&rig, &waiting).is_empty());
    });
}

/// Host-work-v1 §11.2: the result is the task's status as it stood when
/// the interrupt was accepted, before the interrupt is written (`submitted`,
/// in the agent's turn, its current attempt's `receipt_id`); the turn's end
/// shows in later queries (`failed`, `turn interrupted`: a `work_enqueue`
/// task, designs/task-results.md §1.4), and the same request then answers
/// that status, `not running`.
#[test]
fn the_result_is_the_status_before_the_interrupt() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let task = phone_task(&mut rig, &phone, "BEFORE_INTERRUPT", start + HOUR);
        turn_journaled(&mut rig, &task, "BEFORE_INTERRUPT").await;
        rig.until(|r| {
            let s = stored_record(r, &task).status;
            s.state == WorkState::Submitted && s.detail == collab_bridge::IN_TURN
        })
        .await;
        let before = stored_record(&rig, &task).status;
        let got = status(ask(&mut rig, &phone, Q::Interrupt(&task)));
        assert_eq!(got, before);
        assert_eq!(
            (got.state, got.detail.as_str()),
            (WorkState::Submitted, collab_bridge::IN_TURN)
        );
        assert_eq!(
            got.receipt_id,
            attempts(&rig, &task)[0].0,
            "its current attempt"
        );
        turn_interrupted(&mut rig, &task).await;
        rig.until(|r| stored_record(r, &task).status.state == WorkState::Failed)
            .await;
        let after = status(ask(&mut rig, &phone, Q::Query(&task)));
        assert_eq!(
            (after.state, after.detail.as_str()),
            (WorkState::Failed, TURN_INTERRUPTED)
        );
        let again = status(ask(&mut rig, &phone, Q::Interrupt(&task)));
        assert_eq!(
            (again.state, again.detail.as_str()),
            (WorkState::Failed, details::NOT_RUNNING)
        );
        assert_eq!(settled(&rig, &task).1, TURN_INTERRUPTED);
        settle(&mut rig).await;
        rig.until(|r| escs(r) == 1).await;
    });
}

/// Host-work-v1 §11.2 "Authority": the channel took the bot's request (it
/// holds `notify`), and the host refuses it: the bot is the task's sender
/// with current authority, but its grant has no `interrupt`. `forbidden`,
/// nothing written, and the bot still reads its task. The owner's
/// interrupt of the same turn goes through.
#[test]
fn a_sender_without_interrupt_is_forbidden() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let s = with_bot(&mut rig, root, &os, start + 3 * HOUR);
        let task = bot_task(&mut rig, &s, "NO_INTERRUPT", start + HOUR);
        turn_journaled(&mut rig, &task, "NO_INTERRUPT").await;
        let attempt = stored_record(&rig, &task).status.receipt_id;
        assert_eq!(ask(&mut rig, &s.bot, Q::Interrupt(&task)), forbidden());
        assert_eq!(pending_write(&rig, &attempt), None);
        settle(&mut rig).await;
        assert_eq!(escs(&rig), 0);
        assert_eq!(
            status(ask(&mut rig, &s.bot, Q::Query(&task))).task_id,
            task,
            "its sender still"
        );
        assert_eq!(
            status(ask(&mut rig, &s.mac, Q::Interrupt(&task))).state,
            WorkState::Submitted
        );
        settle(&mut rig).await;
        rig.until(|r| escs(r) == 1).await;
    });
}

/// Task 26 review, notes for Task 27: `work_interrupt` and a pending
/// deadline intent of the same attempt share this run's record of the
/// turn's interrupt, so a turn gets one Esc, whichever comes first.
/// - **The request first**, the intent pending and not carried out yet:
///   while the request's write waits for the worker's answer the intent's
///   passes only revoke, and once it is reported written the intent counts
///   it as delivered.
/// - **The intent's delivery first** (the next task's turn, at its own
///   deadline): the request writes nothing, and its result is still the
///   task's status (the turn is the session's current turn).
#[test]
fn a_pending_intent_and_work_interrupt_give_one_esc() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let first = running_until_deadline(&mut rig, &phone, "ONE_ESC_FIRST", start).await;
        let next = phone_task(&mut rig, &phone, "ONE_ESC_NEXT", start + 20 * MIN);
        let attempt = stored_record(&rig, &first).status.receipt_id;
        hold_host_work(&mut rig);
        os.pass(10 * MIN);
        commit_intent(&rig, &first, IntentReason::Deadline);
        assert_eq!(
            status(ask(&mut rig, &phone, Q::Interrupt(&first))).state,
            WorkState::Submitted
        );
        assert!(pending_write(&rig, &attempt).is_some());
        for _ in 0..10 {
            passes(&mut rig, 1);
        }
        settle(&mut rig).await;
        rig.until(|r| escs(r) == 1).await;
        for _ in 0..5 {
            passes(&mut rig, 1);
            assert_eq!(pending_write(&rig, &attempt), None, "one Esc per turn");
        }
        settle(&mut rig).await;
        assert_eq!(escs(&rig), 1, "one Esc per turn");
        let pending = intents(&rig, &first);
        assert_eq!(pending.len(), 1, "{pending:?}");
        assert_eq!(pending[0].done_ms, None, "pending while the turn runs");
        // The first turn ends; the next task's turn runs.
        turn_interrupted(&mut rig, &first).await;
        rig.until(|r| intents(r, &first)[0].done_ms.is_some()).await;
        turn_journaled(&mut rig, &next, "ONE_ESC_NEXT").await;
        let next_attempt = stored_record(&rig, &next).status.receipt_id;
        os.pass(10 * MIN);
        passes(&mut rig, 1);
        rig.until(|r| {
            intents(r, &next)
                .first()
                .is_some_and(|i| i.delivered_turn.is_some())
        })
        .await;
        rig.until(|r| escs(r) == 2).await;
        assert_eq!(
            status(ask(&mut rig, &phone, Q::Interrupt(&next))).state,
            WorkState::Submitted
        );
        assert_eq!(pending_write(&rig, &next_attempt), None, "nothing written");
        for _ in 0..5 {
            passes(&mut rig, 1);
            assert_eq!(pending_write(&rig, &next_attempt), None);
        }
        settle(&mut rig).await;
        assert_eq!(escs(&rig), 2, "one Esc per turn");
        hold_host_work(&mut rig);
        turn_interrupted(&mut rig, &next).await;
        passes(&mut rig, 1);
        assert_eq!(
            settled(&rig, &next),
            (WorkState::Expired, details::INTERRUPTED_AT_DEADLINE.into()),
            "the deadline's Esc ended it"
        );
    });
}

/// Task 26 review M1, notes for Task 27: a turn that `work_interrupt`'s Esc
/// ended reads `turn interrupted`, never `interrupted at deadline`, even
/// with the deadline's intent pending for it (the request's write counted
/// as that intent's delivery, so no second Esc, and stored on it as the
/// request's, ruling T27a: the turn isn't the deadline's). The task fails
/// with it (a `work_enqueue` task, designs/task-results.md §1.4), and stays
/// so past its deadline.
#[test]
fn a_turn_ended_by_work_interrupt_reads_turn_interrupted() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let task = running_until_deadline(&mut rig, &phone, "REQUEST_ENDED", start).await;
        hold_host_work(&mut rig);
        os.pass(10 * MIN);
        commit_intent(&rig, &task, IntentReason::Deadline);
        status(ask(&mut rig, &phone, Q::Interrupt(&task)));
        // Reported written while host-work's scheduling is held; the turn
        // ends interrupted.
        settle(&mut rig).await;
        turn_interrupted(&mut rig, &task).await;
        passes(&mut rig, 1);
        assert_eq!(
            settled(&rig, &task),
            (WorkState::Failed, TURN_INTERRUPTED.into())
        );
        let all = intents(&rig, &task);
        assert!(all[0].done_ms.is_some(), "the turn ended: {all:?}");
        // Ruling T27a: stored on the intent, as the request's delivery.
        assert!(all[0].delivered_turn.is_some(), "{all:?}");
        assert!(all[0].delivered_by_request, "not the deadline's Esc");
        passes(&mut rig, 1);
        assert_eq!(
            settled(&rig, &task),
            (WorkState::Failed, TURN_INTERRUPTED.into())
        );
        settle(&mut rig).await;
        rig.until(|r| escs(r) == 1).await;
    });
}

/// With the session journal halted the turn can't be interrupted (nothing
/// passes the write boundary until the restart, which settles the attempt):
/// `busy`, never `not running` (the turn may well be the current one), and
/// nothing written.
#[test]
fn a_halted_journal_is_busy() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let task = phone_task(&mut rig, &phone, "HALTED_TURN", start + HOUR);
        turn_journaled(&mut rig, &task, "HALTED_TURN").await;
        let attempt = stored_record(&rig, &task).status.receipt_id;
        rig.bridge.host.journal_mut().fail_append_of(1, false);
        let effects = rig.bridge.host.fence_principal("service:other", 0);
        rig.bridge.exec(
            effects,
            &mut Cx {
                client: &rig.app.astation_client,
                sessions: &mut rig.sessions,
            },
        );
        assert!(rig.bridge.host.journal_halted());
        let before = stored_record(&rig, &task).status;
        assert_eq!(ask(&mut rig, &phone, Q::Interrupt(&task)), busy());
        assert_eq!(pending_write(&rig, &attempt), None);
        assert_eq!(stored_record(&rig, &task).status, before);
        settle(&mut rig).await;
        assert_eq!(escs(&rig), 0);
    });
}

/// Task 27 re-review N2 (§11.2, "Still `busy`"): after a receipt-database
/// fault `work_interrupt` is `busy` whoever asks and whatever the turn,
/// with nothing written, also when the request reaches the bridge in the
/// batch the fault happened in: this run's record of the turn's Esc may
/// have lost a report then, so a write could be a second Esc.
#[test]
fn a_receipt_database_fault_makes_work_interrupt_busy() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let task = phone_task(&mut rig, &phone, "FAULT_TURN", start + HOUR);
        turn_journaled(&mut rig, &task, "FAULT_TURN").await;
        let attempt = stored_record(&rig, &task).status.receipt_id;
        rig.bridge.work_fail();
        assert_eq!(ask(&mut rig, &phone, Q::Interrupt(&task)), busy());
        assert_eq!(pending_write(&rig, &attempt), None);
        settle(&mut rig).await;
        assert_eq!(escs(&rig), 0);
    });
}

/// Ruling T27a, case 1: `work_interrupt`'s Esc reaches the turn before any
/// intent exists; the deadline then comes while the same turn still runs
/// (the agent hasn't stopped), and its intent writes nothing: the turn had
/// its interrupt (this run's record, kept with no intent). One Esc. The
/// turn the request ended reads `turn interrupted`: its task fails, and
/// stays so past its deadline (designs/task-results.md §1.4).
#[test]
fn a_request_then_the_deadline_in_one_turn_give_one_esc() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let task = running_until_deadline(&mut rig, &phone, "REQUEST_THEN_DEADLINE", start).await;
        let attempt = stored_record(&rig, &task).status.receipt_id;
        assert_eq!(
            status(ask(&mut rig, &phone, Q::Interrupt(&task))).state,
            WorkState::Submitted
        );
        assert!(intents(&rig, &task).is_empty(), "no intent yet");
        // Reported written, and taken in by a pass.
        settle(&mut rig).await;
        passes(&mut rig, 2);
        rig.until(|r| escs(r) == 1).await;
        os.pass(10 * MIN);
        for _ in 0..10 {
            passes(&mut rig, 1);
            assert_eq!(pending_write(&rig, &attempt), None, "one Esc per turn");
        }
        settle(&mut rig).await;
        assert_eq!(escs(&rig), 1, "one Esc per turn");
        let pending = intents(&rig, &task);
        assert_eq!(pending.len(), 1, "the deadline's: {pending:?}");
        assert_eq!(pending[0].done_ms, None, "pending while the turn runs");
        hold_host_work(&mut rig);
        turn_interrupted(&mut rig, &task).await;
        passes(&mut rig, 1);
        assert_eq!(
            settled(&rig, &task),
            (WorkState::Failed, TURN_INTERRUPTED.into())
        );
        passes(&mut rig, 1);
        assert_eq!(
            settled(&rig, &task),
            (WorkState::Failed, TURN_INTERRUPTED.into())
        );
        assert_eq!(escs(&rig), 1);
    });
}

/// Ruling T27a, case 2: repeated `work_interrupt`s of one turn, with no
/// intent, write one Esc. Every later request, while the first's write is
/// in flight and after it was reported written, writes nothing and
/// answers the task's status as it is (its own detail, not `not running`:
/// the turn is current). The record goes with the attempt's turn: the
/// session's next task's turn gets its own Esc.
#[test]
fn repeated_work_interrupts_of_one_turn_give_one_esc() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let task = phone_task(&mut rig, &phone, "REPEATED_INTERRUPT", start + HOUR);
        let next = phone_task(&mut rig, &phone, "REPEATED_NEXT", start + HOUR);
        turn_journaled(&mut rig, &task, "REPEATED_INTERRUPT").await;
        let attempt = stored_record(&rig, &task).status.receipt_id;
        let before = stored_record(&rig, &task).status;
        assert_eq!(status(ask(&mut rig, &phone, Q::Interrupt(&task))), before);
        let seq = pending_write(&rig, &attempt).expect("written");
        assert_eq!(status(ask(&mut rig, &phone, Q::Interrupt(&task))), before);
        assert_eq!(pending_write(&rig, &attempt), Some(seq), "in flight");
        settle(&mut rig).await;
        passes(&mut rig, 2);
        for _ in 0..3 {
            let now = stored_record(&rig, &task).status;
            assert_eq!(
                status(ask(&mut rig, &phone, Q::Interrupt(&task))),
                now,
                "the status as it is"
            );
            assert_ne!(now.detail, details::NOT_RUNNING);
            assert_eq!(pending_write(&rig, &attempt), None, "nothing written");
            passes(&mut rig, 1);
        }
        settle(&mut rig).await;
        rig.until(|r| escs(r) == 1).await;
        assert!(intents(&rig, &task).is_empty());
        // The turn ends; the next task's turn is another.
        turn_interrupted(&mut rig, &task).await;
        turn_journaled(&mut rig, &next, "REPEATED_NEXT").await;
        assert_eq!(
            status(ask(&mut rig, &phone, Q::Interrupt(&next))).state,
            WorkState::Submitted
        );
        settle(&mut rig).await;
        rig.until(|r| escs(r) == 2).await;
        assert!(
            !rig.bridge.work.intents.knows(&attempt),
            "the ended turn's record went"
        );
    });
}

/// Ruling T27a (2): a stop is served while hosting is paused when it can
/// be: `host.delegated` on, the store recovered, no receipt-database fault,
/// a paired host. Otherwise, as before, `busy`.
#[test]
fn stops_are_served_while_paused_only_when_they_can_be() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        delegated(&mut rig, root, &os, true);
        passes(&mut rig, 1);
        let identity = rig.bridge.work_host();
        // `runtime.toml` stops loading (hosting off, as `work_config`
        // leaves it).
        drop(std::mem::take(&mut rig.bridge.work.config));
        rig.bridge.work.config_problem = Some("expected a table".into());
        assert!(!rig.bridge.hosting_enabled());
        assert!(rig.bridge.stops_while_paused(&identity));
        rig.bridge.work.error = true;
        assert!(
            !rig.bridge.stops_while_paused(&identity),
            "a receipt-database fault"
        );
        rig.bridge.work.error = false;
        rig.bridge.work.recovered = false;
        assert!(!rig.bridge.stops_while_paused(&identity), "not recovered");
        rig.bridge.work.recovered = true;
        rig.bridge.features = HostFeatures::default();
        assert!(!rig.bridge.stops_while_paused(&identity), "the hook off");
    });
}

/// `client` (an attached r9 client of channel `handle`) sends the session
/// request `data` (`v` and a fresh `id` added) to the rig's engine, which
/// queues a host-work request for the next work pass: its id.
fn send_on(
    rig: &mut LocalRig,
    client: &mut atem_client::connect::Attached,
    handle: &str,
    mut data: Value,
) -> String {
    let id = uuid::Uuid::new_v4().to_string();
    data["v"] = json!(1);
    data["id"] = json!(id);
    // The client's clock as `channel` started it (1 ms), a moment on.
    let frame = client
        .send(&json!({"type": "session", "data": data}), 2)
        .unwrap();
    envelope_in(rig, &envelope::frame(handle, &frame));
    id
}

/// What `client` got on `handle` since the last call: each reply's data
/// (a result, or an error's) by the request id it answers.
fn replies_on(
    rig: &mut LocalRig,
    client: &mut atem_client::connect::Attached,
    handle: &str,
) -> BTreeMap<String, Value> {
    use atem_client::connect::Event;
    let mut out = BTreeMap::new();
    for frame in frames_for(rig, handle) {
        for event in client.on_frame(&frame, 3).unwrap() {
            let data = match event {
                Event::Family(f) => f.data,
                Event::Error(e) => {
                    Some(serde_json::from_slice::<Value>(&e.to_bytes()).unwrap()["data"].clone())
                }
                _ => None,
            };
            if let Some(data) = data
                && let Some(re) = data["re"].as_str()
            {
                out.insert(re.to_string(), data);
            }
        }
    }
    out
}

/// Task 27 review m1 (ruling T27a): requests queued while hosting was on
/// reach the work pass where the pause begins. There only the stops are
/// served: `work_interrupt`, and `work_cancel` (the coordinator's ruling of
/// 2026-12-18, Atem's reading for Astation's agreement: a stop that starts
/// nothing, as the native mailbox's `cancel` is served then; its checks
/// unchanged). Every other host-work request is `busy`, as before,
/// `work_complete` included. Through the phone's real r9 channel: a
/// `work_query`, a `work_complete`, a `work_interrupt` and `work_cancel`s
/// of a queued task, of one whose attempt waits `accepted` and of a v1 task
/// queued, `runtime.toml` stops loading, one pass; then a `work_cancel`
/// sent while paused, served too. Only a delegated task's `work_cancel` is
/// served while paused (review I1): a v1 task's reads its route, which a
/// `runtime.toml` that doesn't load can't give, so it keeps the paused
/// `busy` (a retry, never a fence) and is served once hosting is back.
#[test]
fn the_paused_pass_serves_only_the_stops() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, log) = delegated(&mut rig, root, &os, true);
        let task = phone_task(&mut rig, &phone, "PAUSED_PASS", start + HOUR);
        turn_journaled(&mut rig, &task, "PAUSED_PASS").await;
        let attempt = stored_record(&rig, &task).status.receipt_id;
        let behind = "waiting for an earlier task on this session";
        let queued = phone_task(&mut rig, &phone, "PAUSED_QUEUED", start + HOUR);
        blocked(&mut rig, &queued, behind).await;
        let later = phone_task(&mut rig, &phone, "PAUSED_LATER", start + HOUR);
        blocked(&mut rig, &later, behind).await;
        // Its attempt waits `accepted` behind the turn: it would start when
        // the turn ends, paused or not.
        let accepted = phone_task(&mut rig, &phone, "PAUSED_ACCEPTED", start + HOUR);
        blocked(&mut rig, &accepted, behind).await;
        let waiting = attempt_behind_the_turn(&mut rig, &accepted, "PAUSED_ACCEPTED");
        // A v1 task (enqueued with the hook off): its cancel reads its
        // route, which a `runtime.toml` that doesn't load can't give.
        rig.bridge.features = HostFeatures::default();
        let v1 = phone_task(&mut rig, &phone, "PAUSED_V1", start + HOUR);
        rig.bridge.features = HostFeatures::parse("host.delegated").unwrap();
        assert_eq!(stored_record(&rig, &v1).delegated, None);
        blocked(&mut rig, &v1, behind).await;
        // Another principal's delegated task (the phone, its owner, only
        // reads it): no answer may tell it from a task the host doesn't
        // have (§11.2's no-disclosure rule; re-review m2).
        let theirs = phone_task(&mut rig, &phone, "PAUSED_THEIRS", start + HOUR);
        blocked(&mut rig, &theirs, behind).await;
        {
            let mut r = stored_record(&rig, &theirs);
            r.principal = "member:dev-other".into();
            r.delegated.as_mut().unwrap().principal = "member:dev-other".into();
            rig.bridge
                .work
                .store
                .as_ref()
                .unwrap()
                .save_work(&r)
                .unwrap();
        }
        // The engine lists host work and `host.delegated` (hosting on).
        rig.bridge.r9.set_delegated_features(true, false);
        rig.bridge.r9.enable_host_work(true);
        r9_link_up(&mut rig);
        let mut client = channel(&mut rig, &log, "ph-paused", "dev-phone");
        let host = serde_json::to_value(rig.bridge.work_host()).unwrap();
        let mut send =
            |rig: &mut LocalRig, data: Value| send_on(rig, &mut client, "ph-paused", data);
        let query = send(
            &mut rig,
            json!({"op": "work_query", "host": host, "task_id": task}),
        );
        let complete = send(
            &mut rig,
            json!({"op": "work_complete", "host": host, "task_id": task,
                "result": ad_snapshot()}),
        );
        let interrupt = send(
            &mut rig,
            json!({"op": "work_interrupt", "host": host, "task_id": task}),
        );
        let cancel = send(
            &mut rig,
            json!({"op": "work_cancel", "host": host, "task_id": queued}),
        );
        let cancel_accepted = send(
            &mut rig,
            json!({"op": "work_cancel", "host": host, "task_id": accepted}),
        );
        let cancel_v1 = send(
            &mut rig,
            json!({"op": "work_cancel", "host": host, "task_id": v1}),
        );
        let cancel_theirs = send(
            &mut rig,
            json!({"op": "work_cancel", "host": host, "task_id": theirs}),
        );
        let cancel_unknown = send(
            &mut rig,
            json!({"op": "work_cancel", "host": host,
                "task_id": uuid::Uuid::new_v4().to_string()}),
        );
        // `runtime.toml` stops loading before the pass takes them.
        let config = std::mem::take(&mut rig.bridge.work.config);
        rig.bridge.work.config_problem = Some("expected a table".into());
        passes(&mut rig, 1);
        let replies = replies_on(&mut rig, &mut client, "ph-paused");
        assert_eq!(replies[&query]["code"], "busy", "{replies:?}");
        assert_eq!(replies[&complete]["code"], "busy", "{replies:?}");
        assert_eq!(
            replies[&interrupt]["result"]["work"]["state"], "submitted",
            "{replies:?}"
        );
        assert_eq!(
            replies[&cancel]["result"]["work"]["state"], "cancelled",
            "{replies:?}"
        );
        assert_eq!(
            settled(&rig, &queued),
            (WorkState::Cancelled, CANCELLED_BEFORE_SUBMISSION.into())
        );
        // The attempt waiting `accepted` withdrawn at once.
        assert_eq!(
            replies[&cancel_accepted]["result"]["work"]["state"], "cancelled",
            "{replies:?}"
        );
        assert_eq!(
            rig.bridge
                .host
                .attempt_receipt(&waiting, &accepted)
                .unwrap()
                .state,
            wire::ReceiptState::Rejected
        );
        // A v1 task's cancel keeps the paused `busy` (review I1: a final
        // `forbidden` from a route the paused file can't give would fence
        // it), the task as it was.
        assert_eq!(replies[&cancel_v1]["code"], "busy", "{replies:?}");
        assert_eq!(settled(&rig, &v1), (WorkState::Blocked, behind.into()));
        // Another principal's task and an unknown id: the same answer.
        let answer = |id: &str| {
            let mut reply = replies[id].clone();
            for key in ["id", "re"] {
                reply.as_object_mut().unwrap().remove(key);
            }
            reply
        };
        assert_eq!(
            answer(&cancel_theirs),
            answer(&cancel_unknown),
            "{replies:?}"
        );
        assert_eq!(answer(&cancel_unknown)["code"], "busy");
        assert_ne!(
            settled(&rig, &theirs).0,
            WorkState::Cancelled,
            "not cancelled"
        );
        assert!(pending_write(&rig, &attempt).is_some(), "the Esc written");
        rig.until(|r| escs(r) == 1).await;
        // Sent while paused: taken by the engine and served too.
        assert!(!rig.bridge.hosting_enabled());
        let cancel = send_on(
            &mut rig,
            &mut client,
            "ph-paused",
            json!({"op": "work_cancel", "host": host, "task_id": later}),
        );
        passes(&mut rig, 1);
        let replies = replies_on(&mut rig, &mut client, "ph-paused");
        assert_eq!(
            replies[&cancel]["result"]["work"]["state"], "cancelled",
            "{replies:?}"
        );
        assert_eq!(
            settled(&rig, &later),
            (WorkState::Cancelled, CANCELLED_BEFORE_SUBMISSION.into())
        );
        assert!(!input(&rig).contains("PAUSED_QUEUED") && !input(&rig).contains("PAUSED_LATER"));
        // Hosting resumes: the v1 task's cancel is served as before.
        rig.bridge.work.config_problem = None;
        rig.bridge.work.config = config;
        let cancel_v1 = send_on(
            &mut rig,
            &mut client,
            "ph-paused",
            json!({"op": "work_cancel", "host": host, "task_id": v1}),
        );
        passes(&mut rig, 1);
        let replies = replies_on(&mut rig, &mut client, "ph-paused");
        assert_eq!(
            replies[&cancel_v1]["result"]["work"]["state"], "cancelled",
            "{replies:?}"
        );
        assert!(!input(&rig).contains("PAUSED_ACCEPTED") && !input(&rig).contains("PAUSED_V1"));
    });
}

/// Task 27 review m3: a write the worker reported as having written nothing
/// (`consumed`, as on Codex when the Esc only handed a waiting approval to
/// its dialog) frees the turn at once: a retry before any pass took that
/// report in is written, not lost as a revoke-only answer.
#[test]
fn a_retry_after_a_write_that_wrote_nothing_is_written() {
    use crate::runtime::broker::WriteOutcome;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let task = phone_task(&mut rig, &phone, "RETRY_CONSUMED", start + HOUR);
        turn_journaled(&mut rig, &task, "RETRY_CONSUMED").await;
        let attempt = stored_record(&rig, &task).status.receipt_id;
        status(ask(&mut rig, &phone, Q::Interrupt(&task)));
        let seq = pending_write(&rig, &attempt).expect("written");
        // The worker's answer, replaced by `consumed` (no pass runs).
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut others = Vec::new();
        loop {
            let session = rig.sessions.get_mut(&rig.sid).unwrap();
            session.pump();
            let results = session.take_results();
            let found = results.iter().any(|r| r.seq == seq);
            others.extend(results.into_iter().filter(|r| r.seq != seq));
            if found {
                break;
            }
            assert!(Instant::now() < deadline, "the worker answers the write");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let sid = rig.sid.to_string();
        let consumed = WriteOutcome {
            seq,
            ok: false,
            dropped: false,
            no_effect: true,
            consumed: true,
            error: None,
        };
        let mut cx = Cx {
            client: &rig.app.astation_client,
            sessions: &mut rig.sessions,
        };
        for result in others.into_iter().chain([consumed]) {
            rig.bridge.write_result(&sid, result, &mut cx);
        }
        assert!(pending_write(&rig, &attempt).is_none());
        assert_eq!(
            status(ask(&mut rig, &phone, Q::Interrupt(&task))).state,
            WorkState::Submitted
        );
        assert!(
            pending_write(&rig, &attempt).is_some(),
            "the retry is written"
        );
    });
}

// ── `work_interrupt` with `rollback` (`host.interrupt_rollback`; owner
// decision 2026-12-15, for Astation's agreement) ──

/// A fresh rollback task id.
fn rollback_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// The rollback task `id`'s record, if the host stored one.
fn rollback_record(rig: &LocalRig, id: &str) -> Option<WorkRecord> {
    rig.bridge.work.store.as_ref().unwrap().work(id).unwrap()
}

/// How many tasks the host stores.
fn task_count(rig: &LocalRig) -> usize {
    let db = &rig.bridge.work.store.as_ref().unwrap().db;
    db.query_row("SELECT count(*) FROM work", [], |r| r.get::<_, i64>(0))
        .unwrap() as usize
}

/// A running task interrupted with `rollback`: the Esc as without it (the
/// answer the status before the interrupt, one write); in the same step a
/// rollback task of that id is stored for the same session, its sender the
/// requester (the phone, a native member holding `control`: the `direct`
/// route), delegated, `rollback_of` naming the task, its stored prompt only
/// Atem's instruction, its deadline the longest a `work_enqueue` may ask;
/// with it, a durable stop intent for the attempt (its delivery the
/// request's). It runs after the stopped turn: once that turn ends
/// interrupted, its prompt is written, Atem's line naming the task, then
/// the task's own prompt as a counted `request` block.
#[test]
fn a_running_task_interrupted_with_rollback_gets_its_rollback_after_the_turn() {
    use atem_client::session::framing;
    use atem_client::session::host_work::DIRECT_ROUTE;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let task = phone_task(&mut rig, &phone, "ROLLBACK_RUNNING", start + HOUR);
        turn_journaled(&mut rig, &task, "ROLLBACK_RUNNING").await;
        let attempt = stored_record(&rig, &task).status.receipt_id;
        let before = stored_record(&rig, &task).status;
        let rb = rollback_id();
        assert_eq!(
            status(ask(&mut rig, &phone, Q::InterruptRollback(&task, &rb))),
            before
        );
        assert!(pending_write(&rig, &attempt).is_some(), "the Esc, at once");
        let r = rollback_record(&rig, &rb).expect("the rollback task stored");
        let of = stored_record(&rig, &task);
        assert_eq!(r.principal, PHONE);
        assert_eq!(r.route_id, DIRECT_ROUTE);
        assert_eq!(r.task.target, of.task.target, "the same session");
        assert_eq!(r.task.workflow_id, of.task.workflow_id);
        assert!(r.task.context.is_empty() && r.task.attachments.is_empty());
        assert_eq!(r.task.prompt, framing::rollback_line(&task, false));
        assert!(r.delegated.is_some(), "the phone's, delegated");
        assert_eq!(r.rollback_of.clone().unwrap().task_id, task);
        assert!(r.task.expires_at >= start + hw::MAX_LIFETIME_MS);
        assert!(r.task.expires_at <= host_now().wall_ms + hw::MAX_LIFETIME_MS);
        assert!(!r.status.state.terminal());
        let stops = intents(&rig, &task);
        assert_eq!(stops.len(), 1, "{stops:?}");
        assert_eq!(
            (&stops[0].attempt_id, &stops[0].reason),
            (&attempt, &IntentReason::Stop)
        );
        // Its own status reads as any task's.
        assert_eq!(
            status(ask(&mut rig, &phone, Q::Query(&rb))).task_id,
            rb.as_str()
        );
        settle(&mut rig).await;
        rig.until(|r| escs(r) == 1).await;
        // Behind the stopped turn: nothing of it yet.
        passes(&mut rig, 3);
        assert!(!input(&rig).contains("Undo the changes"));
        turn_interrupted(&mut rig, &task).await;
        let line = framing::rollback_line(&task, true);
        turn_journaled(&mut rig, &rb, &line).await;
        let written = input(&rig);
        let esc = written.find('\x1b').unwrap();
        let undo = written.find(&line).unwrap();
        assert!(esc < undo, "the Esc first, then the rollback");
        assert!(written[undo..].contains("begin request ("));
        assert_eq!(written.matches("ROLLBACK_RUNNING").count(), 2, "{written}");
        assert_eq!(escs(&rig), 1);
        assert_eq!(
            settled(&rig, &task),
            (WorkState::Failed, TURN_INTERRUPTED.into())
        );
        rig.until(|r| intents(r, &task)[0].done_ms.is_some()).await;
        assert!(intents(&rig, &task)[0].delivered_by_request);
    });
}

/// Idempotent: the same request again (the same task, rollback id and
/// requester, a fresh exchange id) is a plain `work_interrupt`: no second
/// task, no second write while the turn had its Esc, and the task's
/// current status (`not running` once the turn ended). Another request
/// naming that id (another task's interrupt, or a `work_enqueue` of it) is
/// `request_id_reused`, nothing written; and so is another requester's
/// (the owner Mac's) same request.
#[test]
fn the_same_rollback_request_is_answered_again_and_its_id_is_kept() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let s = with_bot_ops(&mut rig, root, &os, start + 3 * HOUR, &BOT_OPS_INTERRUPT);
        let task = phone_task(&mut rig, &s.phone, "ROLLBACK_AGAIN", start + HOUR);
        let other = phone_task(&mut rig, &s.phone, "ROLLBACK_OTHER", start + HOUR);
        turn_journaled(&mut rig, &task, "ROLLBACK_AGAIN").await;
        let attempt = stored_record(&rig, &task).status.receipt_id;
        let rb = rollback_id();
        let first = status(ask(&mut rig, &s.phone, Q::InterruptRollback(&task, &rb)));
        let tasks = task_count(&rig);
        let seq = pending_write(&rig, &attempt).expect("written");
        let again = status(ask(&mut rig, &s.phone, Q::InterruptRollback(&task, &rb)));
        assert_eq!(again, first);
        assert_eq!(pending_write(&rig, &attempt), Some(seq), "no second write");
        assert_eq!(task_count(&rig), tasks, "no second task");
        let reused = Err(HostWorkError {
            code: "request_id_reused",
            detail: None,
        });
        assert_eq!(
            ask(&mut rig, &s.mac, Q::InterruptRollback(&task, &rb)),
            reused,
            "another requester"
        );
        assert_eq!(
            ask(&mut rig, &s.phone, Q::InterruptRollback(&other, &rb)),
            reused,
            "another task"
        );
        let mut enqueue = phone_enqueue(&rig, "ROLLBACK_ID_TAKEN");
        if let hw::Request::Enqueue { task, .. } = &mut enqueue {
            task.task_id = rb.clone();
        }
        assert_eq!(as_phone(&mut rig, &s.phone, &enqueue), reused);
        assert_eq!(task_count(&rig), tasks);
        settle(&mut rig).await;
        rig.until(|r| escs(r) == 1).await;
        turn_interrupted(&mut rig, &task).await;
        rig.until(|r| stored_record(r, &task).status.state == WorkState::Failed)
            .await;
        // The turn ended: the current status, `not running`, nothing
        // written.
        let now = status(ask(&mut rig, &s.phone, Q::InterruptRollback(&task, &rb)));
        assert_eq!(
            (now.state, now.detail.as_str()),
            (WorkState::Failed, details::NOT_RUNNING)
        );
        assert_eq!(task_count(&rig), tasks);
        settle(&mut rig).await;
        assert_eq!(escs(&rig), 1);
    });
}

/// A task that started and ended (a done task can't be stopped): no Esc,
/// the answer `not running` as without `rollback`, and the rollback task
/// queued the same way, its prompt written once the session is ready.
#[test]
fn a_task_that_ended_gets_its_rollback_without_an_esc() {
    use atem_client::session::framing;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let task = phone_task(&mut rig, &phone, "ROLLBACK_ENDED", start + HOUR);
        turn_journaled(&mut rig, &task, "ROLLBACK_ENDED").await;
        complete(&mut rig, &task).await;
        let rb = rollback_id();
        let got = status(ask(&mut rig, &phone, Q::InterruptRollback(&task, &rb)));
        assert_eq!(
            (got.state, got.detail.as_str()),
            (WorkState::Completed, details::NOT_RUNNING)
        );
        let r = rollback_record(&rig, &rb).expect("queued");
        assert_eq!(r.rollback_of.unwrap().task_id, task);
        assert!(intents(&rig, &task).is_empty(), "nothing to stop");
        let line = framing::rollback_line(&task, true);
        turn_journaled(&mut rig, &rb, &line).await;
        settle(&mut rig).await;
        assert_eq!(escs(&rig), 0, "never an Esc");
        assert_eq!(input(&rig).matches("ROLLBACK_ENDED").count(), 2);
    });
}

/// A task that never started (queued behind another's turn, then its
/// attempt waiting `accepted` there): nothing happens and no rollback task
/// is stored (`not running`, as without `rollback`); the client cancels it
/// with `work_cancel`. Its rollback id names no task.
#[test]
fn a_task_that_never_started_gets_no_rollback() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let running = phone_task(&mut rig, &phone, "NEVER_TURN", start + 3 * HOUR);
        turn_journaled(&mut rig, &running, "NEVER_TURN").await;
        let waiting = phone_task(&mut rig, &phone, "NEVER_WAITING", start + 3 * HOUR);
        blocked(
            &mut rig,
            &waiting,
            "waiting for an earlier task on this session",
        )
        .await;
        let tasks = task_count(&rig);
        let rb = rollback_id();
        let got = status(ask(&mut rig, &phone, Q::InterruptRollback(&waiting, &rb)));
        assert_eq!(got.detail, details::NOT_RUNNING);
        assert!(rollback_record(&rig, &rb).is_none());
        attempt_behind_the_turn(&mut rig, &waiting, "NEVER_WAITING");
        let got = status(ask(&mut rig, &phone, Q::InterruptRollback(&waiting, &rb)));
        assert_eq!(got.detail, details::NOT_RUNNING);
        assert!(rollback_record(&rig, &rb).is_none());
        assert_eq!(task_count(&rig), tasks);
        assert_eq!(ask(&mut rig, &phone, Q::Query(&rb)), forbidden());
        settle(&mut rig).await;
        assert_eq!(escs(&rig), 0);
    });
}

/// The interrupted task's prompt no longer kept (its payload dropped): the
/// rollback's prompt names only the task, with no request block.
#[test]
fn a_rollback_of_a_task_whose_prompt_was_dropped_names_only_the_task() {
    use atem_client::session::framing;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let task = phone_task(&mut rig, &phone, "ROLLBACK_DROPPED", start + HOUR);
        turn_journaled(&mut rig, &task, "ROLLBACK_DROPPED").await;
        complete(&mut rig, &task).await;
        let rb = rollback_id();
        status(ask(&mut rig, &phone, Q::InterruptRollback(&task, &rb)));
        // Dropped before the rollback is dispatched (as `drop_payloads`
        // clears a settled task's prompt).
        hold_host_work(&mut rig);
        let store = rig.bridge.work.store.as_ref().unwrap();
        let mut of = store.work(&task).unwrap().unwrap();
        of.task.prompt.clear();
        store.save_work(&of).unwrap();
        rig.bridge.work.scheduled = Instant::now();
        let line = framing::rollback_line(&task, false);
        turn_journaled(&mut rig, &rb, &line).await;
        let written = input(&rig);
        let undo = written.find(&line).unwrap();
        assert!(
            !written[undo..].contains("its request follows"),
            "{written}"
        );
        assert!(!written[undo..].contains("begin request"), "{written}");
    });
}

/// The task's sender holding `interrupt` (the bot, a service) rolls back
/// its own task: its rollback task takes the task's route (`rs`, at its
/// current revision), the bot its sender. A sender without `interrupt` is
/// `forbidden`, nothing written or stored.
#[test]
fn a_services_rollback_takes_its_tasks_route() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let s = with_bot_ops(&mut rig, root, &os, start + 3 * HOUR, &BOT_OPS_INTERRUPT);
        let task = bot_task(&mut rig, &s, "ROLLBACK_BOT", start + HOUR);
        turn_journaled(&mut rig, &task, "ROLLBACK_BOT").await;
        let rb = rollback_id();
        status(ask(&mut rig, &s.bot, Q::InterruptRollback(&task, &rb)));
        let r = rollback_record(&rig, &rb).expect("stored");
        assert_eq!((r.principal.as_str(), r.route_id.as_str()), (BOT, "rs"));
        assert!(r.delegated.is_some());
        settle(&mut rig).await;
        rig.until(|r| escs(r) == 1).await;
    });
}

/// A sender without `interrupt` is `forbidden`, with or without
/// `rollback`: nothing written or stored.
#[test]
fn a_rollback_without_interrupt_is_forbidden() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let s = with_bot(&mut rig, root, &os, start + 3 * HOUR);
        let task = bot_task(&mut rig, &s, "ROLLBACK_NO_INTERRUPT", start + HOUR);
        turn_journaled(&mut rig, &task, "ROLLBACK_NO_INTERRUPT").await;
        let rb = rollback_id();
        assert_eq!(
            ask(&mut rig, &s.bot, Q::InterruptRollback(&task, &rb)),
            forbidden()
        );
        assert!(rollback_record(&rig, &rb).is_none());
        // While hosting is paused too: the stop's own refusal comes first,
        // never `rollback task refused: hosting is paused`, which would
        // tell the client a stop alone is served.
        let config = std::mem::take(&mut rig.bridge.work.config);
        rig.bridge.work.config_problem = Some("expected a table".into());
        assert!(!rig.bridge.hosting_enabled());
        assert_eq!(
            ask(&mut rig, &s.bot, Q::InterruptRollback(&task, &rb)),
            forbidden()
        );
        assert!(rollback_record(&rig, &rb).is_none());
        rig.bridge.work.config = config;
        rig.bridge.work.config_problem = None;
        settle(&mut rig).await;
        assert_eq!(escs(&rig), 0);
    });
}

/// Refused whole, nothing written or stored: with the session journal
/// halted (`busy`, as without `rollback`), and while hosting is paused
/// (`busy`, `rollback task refused: hosting is paused`, the contract text
/// agreed with Astation, #120 7808168877: a stop alone is served then, a
/// rollback is a new task).
#[test]
fn a_rollback_is_refused_whole_when_it_cant_be_queued() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let task = phone_task(&mut rig, &phone, "ROLLBACK_REFUSED", start + HOUR);
        turn_journaled(&mut rig, &task, "ROLLBACK_REFUSED").await;
        let attempt = stored_record(&rig, &task).status.receipt_id;
        let rb = rollback_id();
        // Paused: `runtime.toml` stops loading.
        let config = std::mem::take(&mut rig.bridge.work.config);
        rig.bridge.work.config_problem = Some("expected a table".into());
        assert!(!rig.bridge.hosting_enabled());
        let paused = ask(&mut rig, &phone, Q::InterruptRollback(&task, &rb));
        assert_eq!(paused, rollback_refused("busy", "hosting is paused"));
        assert!(hw::rollback_refused(
            paused.unwrap_err().detail.as_deref().unwrap()
        ));
        assert_eq!(pending_write(&rig, &attempt), None);
        assert!(rollback_record(&rig, &rb).is_none());
        rig.bridge.work.config = config;
        rig.bridge.work.config_problem = None;
        // The journal halted.
        rig.bridge.host.journal_mut().fail_append_of(1, false);
        let effects = rig.bridge.host.fence_principal("service:other", 0);
        rig.bridge.exec(
            effects,
            &mut Cx {
                client: &rig.app.astation_client,
                sessions: &mut rig.sessions,
            },
        );
        assert!(rig.bridge.host.journal_halted());
        assert_eq!(
            ask(&mut rig, &phone, Q::InterruptRollback(&task, &rb)),
            busy()
        );
        assert_eq!(pending_write(&rig, &attempt), None);
        assert!(rollback_record(&rig, &rb).is_none());
        settle(&mut rig).await;
        assert_eq!(escs(&rig), 0);
    });
}

/// `rollback task refused: <why>`: the whole request refused for its
/// rollback task, with `code` (no Esc, nothing stored).
fn rollback_refused(code: &'static str, why: &str) -> Result<ResultBody, HostWorkError> {
    Err(HostWorkError {
        code,
        detail: Some(format!("rollback task refused: {why}").into()),
    })
}

/// Review H1: the request reaches the turn in the window where its
/// attempt executes but the chat doesn't show the turn yet (its prompt
/// just pasted). No Esc can go then; the rollback task is stored with a
/// durable stop intent, and the answer is what a plain `work_interrupt`
/// answers (`not running`). A retry then is a plain `work_interrupt`: no
/// second task, nothing written. Once the turn shows, the intent delivers
/// the Esc, once; a retry then writes nothing (the turn had its Esc); the
/// turn ends interrupted and the rollback runs.
#[test]
fn a_rollback_in_the_not_shown_window_stops_the_turn_once_it_shows() {
    use atem_client::session::framing;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let task = phone_task(&mut rig, &phone, "NOT_SHOWN", start + HOUR);
        turn_journaled(&mut rig, &task, "NOT_SHOWN").await;
        let attempt = stored_record(&rig, &task).status.receipt_id;
        // The chat shows no turn running (as before it took the prompt).
        rig.sessions.get_mut(&rig.sid).unwrap().chat_v1 = false;
        let rb = rollback_id();
        let got = status(ask(&mut rig, &phone, Q::InterruptRollback(&task, &rb)));
        assert_eq!(
            (got.state, got.detail.as_str()),
            (WorkState::Submitted, details::NOT_RUNNING)
        );
        assert_eq!(pending_write(&rig, &attempt), None, "no Esc yet");
        assert!(rollback_record(&rig, &rb).is_some());
        let stops = intents(&rig, &task);
        assert_eq!(stops.len(), 1, "{stops:?}");
        assert_eq!(
            (&stops[0].reason, stops[0].done_ms),
            (&IntentReason::Stop, None)
        );
        let tasks = task_count(&rig);
        let again = status(ask(&mut rig, &phone, Q::InterruptRollback(&task, &rb)));
        assert_eq!(again.detail, details::NOT_RUNNING);
        assert_eq!(task_count(&rig), tasks, "no second task");
        assert_eq!(pending_write(&rig, &attempt), None);
        // The turn shows: the intent delivers its Esc.
        rig.sessions.get_mut(&rig.sid).unwrap().chat_v1 = true;
        rig.until(|r| escs(r) == 1).await;
        settle(&mut rig).await;
        passes(&mut rig, 2);
        let now = status(ask(&mut rig, &phone, Q::InterruptRollback(&task, &rb)));
        assert_eq!(now.state, WorkState::Submitted, "the turn runs: its status");
        assert_eq!(pending_write(&rig, &attempt), None, "it had its Esc");
        assert_eq!(task_count(&rig), tasks);
        turn_interrupted(&mut rig, &task).await;
        turn_journaled(&mut rig, &rb, &framing::rollback_line(&task, true)).await;
        settle(&mut rig).await;
        assert_eq!(escs(&rig), 1);
        assert_eq!(
            settled(&rig, &task),
            (WorkState::Failed, TURN_INTERRUPTED.into())
        );
    });
}

/// Review H1, after a restart: the request reaches the turn while the
/// start's reconciliation hasn't rebound it (the adopted worker's chat not
/// arrived). The stop intent is stored with the rollback task; once the
/// turn is rebound it delivers the Esc, and the rollback runs after the
/// turn.
#[test]
fn a_rollback_while_the_turn_is_rebound_stops_it_after_the_restart() {
    use atem_client::session::framing;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let task = phone_task(&mut rig, &phone, "REBOUND", start + 3 * HOUR);
        turn_journaled(&mut rig, &task, "REBOUND").await;
        rig.sessions.get_mut(&rig.sid).unwrap().chat_synced = false;
        restart(&mut rig, root, &os, false, true);
        let attempt = stored_record(&rig, &task).status.receipt_id;
        assert!(rig.bridge.host_work_reconciling(&attempt));
        let rb = rollback_id();
        let got = status(ask(&mut rig, &phone, Q::InterruptRollback(&task, &rb)));
        assert_eq!(got.detail, details::NOT_RUNNING);
        assert!(rollback_record(&rig, &rb).is_some());
        assert_eq!(intents(&rig, &task)[0].reason, IntentReason::Stop);
        assert_eq!(pending_write(&rig, &attempt), None);
        passes(&mut rig, 3);
        settle(&mut rig).await;
        assert_eq!(escs(&rig), 0, "never a blind Esc");
        rig.sessions.get_mut(&rig.sid).unwrap().chat_synced = true;
        rig.until(|r| escs(r) == 1).await;
        turn_interrupted(&mut rig, &task).await;
        // The recovery closed the gates; the Station's opens again, as the
        // feed sync opens it.
        rig.bridge.start_view().gates.open_own_station(ORIGIN);
        turn_journaled(&mut rig, &rb, &framing::rollback_line(&task, true)).await;
        settle(&mut rig).await;
        assert_eq!(escs(&rig), 1);
    });
}

/// The ruling on order (owner decision 2026-12-15, for Astation's
/// agreement): a rollback task runs next on its session, after the stopped
/// turn and ahead of a task already queued there. S runs, B waits behind
/// it, S is interrupted with rollback R: R's prompt is written before B's,
/// and B runs once R's turn ended.
#[test]
fn a_rollback_task_runs_next_on_its_session() {
    use atem_client::session::framing;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let s = phone_task(&mut rig, &phone, "ORDER_S", start + 3 * HOUR);
        turn_journaled(&mut rig, &s, "ORDER_S").await;
        let b = phone_task(&mut rig, &phone, "ORDER_B", start + 3 * HOUR);
        blocked(&mut rig, &b, "waiting for an earlier task on this session").await;
        let rb = rollback_id();
        status(ask(&mut rig, &phone, Q::InterruptRollback(&s, &rb)));
        rig.until(|r| escs(r) == 1).await;
        turn_interrupted(&mut rig, &s).await;
        let line = framing::rollback_line(&s, true);
        turn_journaled(&mut rig, &rb, &line).await;
        assert!(!input(&rig).contains("ORDER_B"), "B waits behind R");
        assert_eq!(
            stored_record(&rig, &b).status.state,
            WorkState::Blocked,
            "B waits"
        );
        complete(&mut rig, &rb).await;
        rig.until(|r| input(r).contains("ORDER_B")).await;
        let written = input(&rig);
        assert!(written.find(&line).unwrap() < written.find("ORDER_B").unwrap());
    });
}

/// A rollback task can't be rolled back (it would stay ahead of its
/// session's queue): `forbidden`, `rollback task refused: a rollback task
/// can't be rolled back`, nothing stored. A plain `work_interrupt` of it is
/// served.
#[test]
fn a_rollback_task_cant_be_rolled_back() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let task = phone_task(&mut rig, &phone, "ROLLBACK_TWICE", start + HOUR);
        turn_journaled(&mut rig, &task, "ROLLBACK_TWICE").await;
        complete(&mut rig, &task).await;
        let rb = rollback_id();
        status(ask(&mut rig, &phone, Q::InterruptRollback(&task, &rb)));
        let tasks = task_count(&rig);
        let rb2 = rollback_id();
        assert_eq!(
            ask(&mut rig, &phone, Q::InterruptRollback(&rb, &rb2)),
            rollback_refused("forbidden", "a rollback task can't be rolled back")
        );
        assert!(rollback_record(&rig, &rb2).is_none());
        assert_eq!(task_count(&rig), tasks);
        assert_eq!(
            status(ask(&mut rig, &phone, Q::Interrupt(&rb))).task_id,
            rb.as_str()
        );
    });
}

/// The owner (the Mac, a native member holding `control`) rolls back the
/// bot's running task: the Esc, and a rollback task that is the owner's,
/// on the implied route `direct`; the bot's task keeps its sender.
#[test]
fn the_owner_rolls_back_a_bots_task() {
    use atem_client::session::host_work::DIRECT_ROUTE;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let s = with_bot(&mut rig, root, &os, start + 3 * HOUR);
        let task = bot_task(&mut rig, &s, "OWNER_ROLLBACK", start + HOUR);
        turn_journaled(&mut rig, &task, "OWNER_ROLLBACK").await;
        let rb = rollback_id();
        assert_eq!(
            status(ask(&mut rig, &s.mac, Q::InterruptRollback(&task, &rb))).state,
            WorkState::Submitted
        );
        let r = rollback_record(&rig, &rb).expect("stored");
        assert_eq!(
            (r.principal.as_str(), r.route_id.as_str()),
            (s.mac.name().as_str(), DIRECT_ROUTE)
        );
        assert_eq!(stored_record(&rig, &task).principal, BOT);
        settle(&mut rig).await;
        rig.until(|r| escs(r) == 1).await;
    });
}

/// The task's sender holding `interrupt` but no longer `prompt` (its grant
/// narrowed after it enqueued): it no longer has authority over the task,
/// so the request is `forbidden` as without `rollback`, nothing written or
/// stored.
#[test]
fn a_sender_without_prompt_is_refused() {
    use atem_client::membership::ServiceScope;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let mut s = with_bot_ops(&mut rig, root, &os, start + 3 * HOUR, &BOT_OPS_INTERRUPT);
        let task = bot_task(&mut rig, &s, "NO_PROMPT", start + HOUR);
        turn_journaled(&mut rig, &task, "NO_PROMPT").await;
        let sid = rig.sid.to_string();
        let narrowing = s.log.set_service(
            "svc-bot",
            &ServiceScope::new(["host"])
                .sessions(Some([sid.as_str(), OTHER_SESSION]))
                .ops(["interrupt", "message", "notify", "stop", "view"]),
            start + 3 * HOUR,
        );
        carry(&mut rig, &s.log, narrowing);
        let bot = resolve(
            &s.log,
            atem_client::channel::Principal::Service {
                device_id: "svc-bot".into(),
            },
        );
        let attempt = stored_record(&rig, &task).status.receipt_id;
        let rb = rollback_id();
        assert_eq!(
            ask(&mut rig, &bot, Q::InterruptRollback(&task, &rb)),
            forbidden()
        );
        assert_eq!(pending_write(&rig, &attempt), None);
        assert!(rollback_record(&rig, &rb).is_none());
        settle(&mut rig).await;
        assert_eq!(escs(&rig), 0);
    });
}

/// Refused whole for its rollback task, with no Esc and the detail
/// `rollback task refused: <why>` (the client then sends the stop alone):
/// the route's consent no longer names the sender (a route change leaves
/// its authority over its task, I.4.5); the sender's unresolved outcomes at
/// their limit; the session's process generation changed.
#[test]
fn a_rollback_refused_for_its_task_says_so_and_sends_no_esc() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let s = with_bot_ops(&mut rig, root, &os, start + 3 * HOUR, &BOT_OPS_INTERRUPT);
        let task = bot_task(&mut rig, &s, "REFUSED_ROLLBACK", start + 3 * HOUR);
        turn_journaled(&mut rig, &task, "REFUSED_ROLLBACK").await;
        let attempt = stored_record(&rig, &task).status.receipt_id;
        let tasks = task_count(&rig);
        // The route `rs` no longer consents to the bot.
        let route = rig
            .bridge
            .work
            .config
            .routes
            .iter_mut()
            .find(|r| r.id == "rs")
            .unwrap();
        let principals = std::mem::replace(&mut route.principals, vec![PHONE.into()]);
        let rb = rollback_id();
        assert_eq!(
            ask(&mut rig, &s.bot, Q::InterruptRollback(&task, &rb)),
            rollback_refused("forbidden", "forbidden")
        );
        assert_eq!(pending_write(&rig, &attempt), None);
        assert_eq!(task_count(&rig), tasks);
        rig.bridge
            .work
            .config
            .routes
            .iter_mut()
            .find(|r| r.id == "rs")
            .unwrap()
            .principals = principals;
        // The bot's unresolved outcomes at their limit (64).
        let template = stored_record(&rig, &task);
        let unknown = unknown_outcomes(&rig, &template, BOT, 64);
        assert_eq!(
            ask(&mut rig, &s.bot, Q::InterruptRollback(&task, &rb)),
            rollback_refused("busy", details::TOO_MANY_UNRESOLVED_OUTCOMES)
        );
        assert_eq!(pending_write(&rig, &attempt), None);
        for id in &unknown {
            end_alert(&rig, id);
        }
        // The session runs another process now.
        let process_gen = rig.sessions[&rig.sid].process_gen.clone();
        rig.sessions.get_mut(&rig.sid).unwrap().process_gen = uuid::Uuid::new_v4().to_string();
        assert_eq!(
            ask(&mut rig, &s.mac, Q::InterruptRollback(&task, &rb)),
            rollback_refused("forbidden", "forbidden")
        );
        assert_eq!(pending_write(&rig, &attempt), None);
        rig.sessions.get_mut(&rig.sid).unwrap().process_gen = process_gen;
        assert!(rollback_record(&rig, &rb).is_none());
        settle(&mut rig).await;
        assert_eq!(escs(&rig), 0);
        // Asked again with nothing refusing it: served.
        assert_eq!(
            status(ask(&mut rig, &s.bot, Q::InterruptRollback(&task, &rb))).state,
            WorkState::Submitted
        );
        assert!(rollback_record(&rig, &rb).is_some());
    });
}

/// One rollback task per task: a second request naming another rollback
/// id (a double tap) is `forbidden`, `rollback task refused: the task
/// already has a rollback task`, with no Esc and nothing stored, a running
/// task's as a done one's;
/// the first request again stays a retry (a plain `work_interrupt`).
#[test]
fn a_task_gets_one_rollback_task() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let already = rollback_refused("forbidden", "the task already has a rollback task");
        // A running task, tapped twice.
        let task = phone_task(&mut rig, &phone, "ONE_ROLLBACK", start + HOUR);
        turn_journaled(&mut rig, &task, "ONE_ROLLBACK").await;
        let attempt = stored_record(&rig, &task).status.receipt_id;
        let (r1, r2) = (rollback_id(), rollback_id());
        status(ask(&mut rig, &phone, Q::InterruptRollback(&task, &r1)));
        let seq = pending_write(&rig, &attempt).expect("the Esc");
        let tasks = task_count(&rig);
        assert_eq!(
            ask(&mut rig, &phone, Q::InterruptRollback(&task, &r2)),
            already
        );
        assert_eq!(pending_write(&rig, &attempt), Some(seq), "no second write");
        assert!(rollback_record(&rig, &r2).is_none());
        assert_eq!(task_count(&rig), tasks);
        // The first request again: a retry.
        assert_eq!(
            status(ask(&mut rig, &phone, Q::InterruptRollback(&task, &r1))).state,
            WorkState::Submitted
        );
        assert_eq!(task_count(&rig), tasks);
        settle(&mut rig).await;
        rig.until(|r| escs(r) == 1).await;
        turn_interrupted(&mut rig, &task).await;
        // Done now: still one.
        assert_eq!(
            ask(&mut rig, &phone, Q::InterruptRollback(&task, &r2)),
            already
        );
        assert!(rollback_record(&rig, &r2).is_none());
        assert_eq!(
            rig.bridge
                .work
                .store
                .as_ref()
                .unwrap()
                .rollback_task_of(&task)
                .unwrap(),
            Some(r1.clone())
        );
        settle(&mut rig).await;
        assert_eq!(escs(&rig), 1);
    });
}
