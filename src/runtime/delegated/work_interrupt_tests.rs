// `work_interrupt` in the bridge (design I.4.5; host-work-v1 §11.2; session-v1 R9.14 item 5; step 4's Decision 15): the
// rig's host with a pinned device list, the phone's and the bot's delegated
// tasks on the fake agent (which ignores an Esc: the tests end its turns),
// and the delegated clock on a manual OS. Included beside the dispatch's,
// the lifecycle's, the recovery's and the intents' tests, whose helpers and
// imports it shares.

/// The bot's ops with `interrupt`.
const BOT_OPS_INTERRUPT: [&str; 6] = ["interrupt", "message", "notify", "prompt", "stop", "view"];

/// `who`'s `work_interrupt` of `task` does nothing: the answer is the task's
/// status as it is, and nothing is stored.
fn not_running(rig: &mut LocalRig, who: &Authority, task: &str) {
    let before = stored(rig, task);
    assert_eq!(status(ask(rig, who, Q::Interrupt(task))), before);
    assert_eq!(stored(rig, task), before, "nothing stored");
}

/// An Esc that reaches the agent just after its turn ended leaves no draft
/// there: the next task starts.
#[test]
fn an_esc_after_the_turns_end_holds_no_task() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        local_task_runs(&mut rig, "ESC_FIRST").await;
        let agent = rig.sessions.get_mut(&rig.sid).unwrap();
        agent.write(b"\x1b").unwrap();
        escs_reach(&rig, 1).await;
        local_task_runs(&mut rig, "ESC_NEXT").await;
    });
}

/// Design I.4.5, host-work-v1 §11.2: the task's sender, holding `interrupt`
/// in its current grant (a bot whose scope lists it), interrupts its task's
/// running turn. The answer is the task's status, and the Esc is written at once on the host's authority, once (it is no
/// submission: no receipt of its own, and no intent: a one-shot request).
/// The turn ends interrupted, and the task is Paused, `interrupted`.
#[test]
fn work_interrupt_by_the_sender_with_interrupt() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let s = with_bot_ops(&mut rig, root, &os, start + 3 * HOUR, &BOT_OPS_INTERRUPT);
        let task = bot_task(&mut rig, &s, "SENDER_INTERRUPT", start + HOUR);
        turn_journaled(&mut rig, &task, "SENDER_INTERRUPT").await;
        let attempt = stored_record(&rig, &task).attempt_id.clone().unwrap();
        let before = stored(&rig, &task);
        assert_eq!(status(ask(&mut rig, &s.bot, Q::Interrupt(&task))), before);
        assert!(pending_write(&rig, &attempt).is_some(), "written at once");
        settle(&mut rig).await;
        rig.until(|r| escs(r) == 1).await;
        passes(&mut rig, 5);
        settle(&mut rig).await;
        assert_eq!(escs(&rig), 1, "one-shot: nothing repeats it");
        assert!(intent(&rig, &task).is_none(), "no intent");
        turn_interrupted(&mut rig, &task).await;
        rig.until(|r| said(r, &task) == "paused (interrupted)")
            .await;
        assert_eq!(escs(&rig), 1);
        assert_eq!(input(&rig).matches("SENDER_INTERRUPT").count(), 1);
    });
}

/// Decision 15, design I.4.5: the owner (a native member holding `control` at
/// the head: the Mac) interrupts any task's running turn, here the bot's, whose
/// grant has no `interrupt`. A second owner's request while the first's write
/// waits for the worker's answer writes nothing (one write in flight per
/// attempt) and still answers the status. A viewer (`view` only) is
/// `forbidden`.
#[test]
fn work_interrupt_by_the_owner() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let s = with_bot(&mut rig, root, &os, start + 3 * HOUR);
        let task = bot_task(&mut rig, &s, "OWNER_INTERRUPT", start + HOUR);
        turn_journaled(&mut rig, &task, "OWNER_INTERRUPT").await;
        let attempt = stored_record(&rig, &task).attempt_id.clone().unwrap();
        let before = stored(&rig, &task);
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
        rig.until(|r| said(r, &task) == "paused (interrupted)")
            .await;
        assert_eq!(escs(&rig), 1);
    });
}

/// Host-work-v1 §11.2: when the task's turn isn't the session's current
/// turn, nothing happens, and the answer is the task's status as it is.
/// Nothing is written, withdrawn or recorded. So for a task queued behind
/// another's turn; its attempt waiting `accepted` there (not executing); a
/// turn the start's reconciliation hasn't rebound yet after a restart (its
/// adopted chat not arrived: still reconciling, which says nothing of the
/// turn); and a task whose turn ended.
#[test]
fn a_work_interrupt_of_a_turn_that_isnt_current_does_nothing() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let running = phone_task(&mut rig, &phone, "NOT_RUNNING_TURN", start + 3 * HOUR);
        turn_journaled(&mut rig, &running, "NOT_RUNNING_TURN").await;
        let waiting = phone_task(&mut rig, &phone, "NOT_RUNNING_WAITING", start + 3 * HOUR);
        waits(&mut rig, &waiting, "agent working").await;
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
        assert_eq!(attempts(&rig, &waiting), [(attempt.clone(), None)]);
        // A restart; the adopted worker's chat hasn't reached the new
        // broker yet: the running turn is still being reconciled.
        rig.sessions.get_mut(&rig.sid).unwrap().chat_synced = false;
        restart(&mut rig, root, &os, false, true);
        let turn = stored_record(&rig, &running).attempt_id.clone().unwrap();
        assert!(rig.bridge.host_work_reconciling(&turn));
        not_running(&mut rig, &phone, &running);
        settle(&mut rig).await;
        assert_eq!(escs(&rig), 0, "never a blind Esc");
        // The chat arrives and the turn is rebound: now it is interrupted.
        rig.sessions.get_mut(&rig.sid).unwrap().chat_synced = true;
        rig.until(|r| !r.bridge.host_work_reconciling(&turn)).await;
        let before = stored(&rig, &running);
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
        assert!(intent(&rig, &running).is_none());
        assert!(intent(&rig, &waiting).is_none());
    });
}

/// Host-work-v1 §11.2: the answer is the task's status as it stood when
/// the interrupt was accepted (Working); the turn's end shows in later
/// queries (Paused, `interrupted`), and the same request then does nothing.
#[test]
fn the_result_is_the_status_before_the_interrupt() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let task = phone_task(&mut rig, &phone, "BEFORE_INTERRUPT", start + HOUR);
        rig.until(|r| said(r, &task) == "working").await;
        let before = stored(&rig, &task);
        assert_eq!(status(ask(&mut rig, &phone, Q::Interrupt(&task))), before);
        turn_interrupted(&mut rig, &task).await;
        rig.until(|r| said(r, &task) == "paused (interrupted)")
            .await;
        let after = status(ask(&mut rig, &phone, Q::Query(&task)));
        assert_eq!(after, stored(&rig, &task));
        assert_eq!(after.n, before.n + 1);
        not_running(&mut rig, &phone, &task);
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
        let attempt = stored_record(&rig, &task).attempt_id.clone().unwrap();
        assert_eq!(ask(&mut rig, &s.bot, Q::Interrupt(&task)), forbidden());
        assert_eq!(pending_write(&rig, &attempt), None);
        settle(&mut rig).await;
        assert_eq!(escs(&rig), 0);
        assert!(ask(&mut rig, &s.bot, Q::Query(&task)).is_ok(), "its sender");
        assert_eq!(
            status(ask(&mut rig, &s.mac, Q::Interrupt(&task))).to_string(),
            "working"
        );
        settle(&mut rig).await;
        rig.until(|r| escs(r) == 1).await;
    });
}

/// Task 26 review, notes for Task 27: `work_interrupt` and a pending
/// deadline intent of the same attempt share this run's record of the
/// turn's interrupt, so a turn gets one Esc, whichever comes first.
/// - **The request first**, the intent pending and not carried out yet:
///   while the request's write waits for the worker's answer, and once it is
///   reported written, the intent's passes only revoke.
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
        let attempt = stored_record(&rig, &first).attempt_id.clone().unwrap();
        hold_host_work(&mut rig);
        os.pass(10 * MIN);
        commit_expiry(&rig, &first);
        assert_eq!(
            status(ask(&mut rig, &phone, Q::Interrupt(&first))).to_string(),
            "working"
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
        assert_eq!(intent(&rig, &first), Some(false), "while the turn runs");
        // The first turn ends; the next task's turn runs.
        turn_interrupted(&mut rig, &first).await;
        rig.until(|r| intent(r, &first) == Some(true)).await;
        turn_journaled(&mut rig, &next, "ONE_ESC_NEXT").await;
        let next_attempt = stored_record(&rig, &next).attempt_id.clone().unwrap();
        os.pass(10 * MIN);
        passes(&mut rig, 1);
        rig.until(|r| had_its_esc(r, &next)).await;
        rig.until(|r| escs(r) == 2).await;
        assert_eq!(
            status(ask(&mut rig, &phone, Q::Interrupt(&next))).to_string(),
            "working"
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
        assert_eq!(said(&rig, &next), "cancelled (expired)");
    });
}

/// With the session journal halted the turn can't be interrupted (nothing
/// passes the write boundary until the restart, which settles the attempt):
/// `busy`, never a status (the turn may well be the current one), and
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
        let attempt = stored_record(&rig, &task).attempt_id.clone().unwrap();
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
        let before = stored(&rig, &task);
        assert_eq!(ask(&mut rig, &phone, Q::Interrupt(&task)), busy());
        assert_eq!(pending_write(&rig, &attempt), None);
        assert_eq!(stored(&rig, &task), before);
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
        let attempt = stored_record(&rig, &task).attempt_id.clone().unwrap();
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
/// its interrupt (this run's record, kept with no intent). One Esc. That turn
/// ended past the task's expiry, so the task is Cancelled, `expired`.
#[test]
fn a_request_then_the_deadline_in_one_turn_give_one_esc() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let task = running_until_deadline(&mut rig, &phone, "REQUEST_THEN_DEADLINE", start).await;
        let attempt = stored_record(&rig, &task).attempt_id.clone().unwrap();
        assert_eq!(
            status(ask(&mut rig, &phone, Q::Interrupt(&task))).to_string(),
            "working"
        );
        assert!(intent(&rig, &task).is_none(), "no intent yet");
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
        assert_eq!(intent(&rig, &task), Some(false), "while the turn runs");
        hold_host_work(&mut rig);
        turn_interrupted(&mut rig, &task).await;
        passes(&mut rig, 1);
        assert_eq!(said(&rig, &task), "cancelled (expired)");
        assert_eq!(escs(&rig), 1);
    });
}

/// Ruling T27a, case 2: repeated `work_interrupt`s of one turn, with no
/// intent, write one Esc. Every later request, while the first's write is
/// in flight and after it was reported written, writes nothing and
/// answers the task's status as it is. The record goes with the attempt's turn: the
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
        let attempt = stored_record(&rig, &task).attempt_id.clone().unwrap();
        let before = stored(&rig, &task);
        assert_eq!(status(ask(&mut rig, &phone, Q::Interrupt(&task))), before);
        let seq = pending_write(&rig, &attempt).expect("written");
        assert_eq!(status(ask(&mut rig, &phone, Q::Interrupt(&task))), before);
        assert_eq!(pending_write(&rig, &attempt), Some(seq), "in flight");
        settle(&mut rig).await;
        passes(&mut rig, 2);
        for _ in 0..3 {
            assert_eq!(status(ask(&mut rig, &phone, Q::Interrupt(&task))), before);
            assert_eq!(pending_write(&rig, &attempt), None, "nothing written");
            passes(&mut rig, 1);
        }
        settle(&mut rig).await;
        rig.until(|r| escs(r) == 1).await;
        assert!(intent(&rig, &task).is_none());
        // The turn ends; the next task's turn is another.
        turn_interrupted(&mut rig, &task).await;
        turn_journaled(&mut rig, &next, "REPEATED_NEXT").await;
        assert_eq!(
            status(ask(&mut rig, &phone, Q::Interrupt(&next))).to_string(),
            "working"
        );
        settle(&mut rig).await;
        rig.until(|r| escs(r) == 2).await;
        assert!(
            !rig.bridge.work.intents.knows(&attempt),
            "the ended turn's record went"
        );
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
        let attempt = stored_record(&rig, &task).attempt_id.clone().unwrap();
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
            status(ask(&mut rig, &phone, Q::Interrupt(&task))).to_string(),
            "working"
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
/// requester (the phone, a native member holding `control`), delegated, `rollback_of` naming the task, its stored prompt only
/// Atem's instruction, its deadline the longest a `work_enqueue` may ask;
/// with it, a durable stop intent for the attempt. It runs after the stopped turn: once that turn ends
/// interrupted (the task Paused, `interrupted`), its prompt is written, Atem's line naming the task, then
/// the task's own prompt as a counted `request` block.
#[test]
fn a_running_task_interrupted_with_rollback_gets_its_rollback_after_the_turn() {
    use atem_client::session::framing;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let task = phone_task(&mut rig, &phone, "ROLLBACK_RUNNING", start + HOUR);
        turn_journaled(&mut rig, &task, "ROLLBACK_RUNNING").await;
        let attempt = stored_record(&rig, &task).attempt_id.clone().unwrap();
        let before = stored(&rig, &task);
        let rb = rollback_id();
        assert_eq!(
            status(ask(&mut rig, &phone, Q::InterruptRollback(&task, &rb))),
            before
        );
        assert!(pending_write(&rig, &attempt).is_some(), "the Esc, at once");
        let r = rollback_record(&rig, &rb).expect("the rollback task stored");
        let of = stored_record(&rig, &task);
        assert_eq!(r.principal, PHONE);
        assert_eq!(r.task.target, of.task.target, "the same session");
        assert_eq!(r.task.workflow_id, of.task.workflow_id);
        assert!(r.task.context.is_empty() && r.task.attachments.is_empty());
        assert_eq!(r.task.prompt, framing::rollback_line(&task, false));
        assert_eq!(r.delegated.principal, PHONE);
        assert_eq!(r.rollback_of.clone().unwrap().task_id, task);
        assert!(r.task.expires_at >= start + hw::MAX_LIFETIME_MS);
        assert!(r.task.expires_at <= host_now().wall_ms + hw::MAX_LIFETIME_MS);
        assert_eq!(said(&rig, &rb), "delivered");
        assert_eq!(intent(&rig, &task), Some(false));
        // Its own status reads as any task's.
        let rolling = status(ask(&mut rig, &phone, Q::Query(&rb)));
        assert_eq!(rolling, stored(&rig, &rb));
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
        assert_eq!(said(&rig, &task), "paused (interrupted)");
        rig.until(|r| intent(r, &task) == Some(true)).await;
    });
}

/// Idempotent: the same request again (the same task, rollback id and
/// requester, a fresh exchange id) is a plain `work_interrupt`: no second
/// task, no second write while the turn had its Esc, and the task's
/// current status. Another request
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
        let attempt = stored_record(&rig, &task).attempt_id.clone().unwrap();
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
        rig.until(|r| said(r, &task) == "paused (interrupted)")
            .await;
        // The turn ended: the current status, nothing written.
        let now = status(ask(&mut rig, &s.phone, Q::InterruptRollback(&task, &rb)));
        assert_eq!(now, stored(&rig, &task));
        assert_eq!(task_count(&rig), tasks);
        settle(&mut rig).await;
        assert_eq!(escs(&rig), 1);
    });
}

/// A task that started and ended (a done task can't be stopped): no Esc,
/// the answer its status as without `rollback`, and the rollback task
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
        assert_eq!(got.to_string(), "completed");
        let r = rollback_record(&rig, &rb).expect("queued");
        assert_eq!(r.rollback_of.unwrap().task_id, task);
        assert!(intent(&rig, &task).is_none(), "nothing to stop");
        let line = framing::rollback_line(&task, true);
        turn_journaled(&mut rig, &rb, &line).await;
        settle(&mut rig).await;
        assert_eq!(escs(&rig), 0, "never an Esc");
        assert_eq!(input(&rig).matches("ROLLBACK_ENDED").count(), 2);
    });
}

/// A task that never started (queued behind another's turn, then its
/// attempt waiting `accepted` there): nothing happens and no rollback task
/// is stored (its status, as without `rollback`); the client cancels it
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
        waits(&mut rig, &waiting, "agent working").await;
        let tasks = task_count(&rig);
        let rb = rollback_id();
        let got = status(ask(&mut rig, &phone, Q::InterruptRollback(&waiting, &rb)));
        assert_eq!(got, stored(&rig, &waiting));
        assert!(rollback_record(&rig, &rb).is_none());
        attempt_behind_the_turn(&mut rig, &waiting, "NEVER_WAITING");
        let got = status(ask(&mut rig, &phone, Q::InterruptRollback(&waiting, &rb)));
        assert_eq!(got, stored(&rig, &waiting));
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
        store.save_work(&mut of).unwrap();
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
/// its own task: its rollback task is the bot's. A sender without
/// `interrupt` is `forbidden`, nothing written or stored.
#[test]
fn a_services_rollback_task_is_its_own() {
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
        assert_eq!(r.principal, BOT);
        assert_eq!(r.delegated.principal, BOT);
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
        settle(&mut rig).await;
        assert_eq!(escs(&rig), 0);
    });
}

/// Refused whole, nothing written or stored, with the session journal
/// halted (`busy`, as without `rollback`).
#[test]
fn a_rollback_is_refused_whole_when_it_cant_be_queued() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let task = phone_task(&mut rig, &phone, "ROLLBACK_REFUSED", start + HOUR);
        turn_journaled(&mut rig, &task, "ROLLBACK_REFUSED").await;
        let attempt = stored_record(&rig, &task).attempt_id.clone().unwrap();
        let rb = rollback_id();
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
/// durable stop intent, and the answer is the task's status, as a plain
/// `work_interrupt` answers. A retry then is a plain `work_interrupt`: no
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
        let attempt = stored_record(&rig, &task).attempt_id.clone().unwrap();
        // The chat shows no turn running (as before it took the prompt).
        rig.sessions.get_mut(&rig.sid).unwrap().chat_v1 = false;
        let rb = rollback_id();
        let got = status(ask(&mut rig, &phone, Q::InterruptRollback(&task, &rb)));
        assert_eq!(got, stored(&rig, &task));
        assert_eq!(pending_write(&rig, &attempt), None, "no Esc yet");
        assert!(rollback_record(&rig, &rb).is_some());
        assert_eq!(intent(&rig, &task), Some(false));
        let tasks = task_count(&rig);
        let again = status(ask(&mut rig, &phone, Q::InterruptRollback(&task, &rb)));
        assert_eq!(again, got);
        assert_eq!(task_count(&rig), tasks, "no second task");
        assert_eq!(pending_write(&rig, &attempt), None);
        // The turn shows: the intent delivers its Esc.
        rig.sessions.get_mut(&rig.sid).unwrap().chat_v1 = true;
        rig.until(|r| escs(r) == 1).await;
        settle(&mut rig).await;
        passes(&mut rig, 2);
        let now = status(ask(&mut rig, &phone, Q::InterruptRollback(&task, &rb)));
        assert_eq!(now.to_string(), "working", "the turn runs");
        assert_eq!(pending_write(&rig, &attempt), None, "it had its Esc");
        assert_eq!(task_count(&rig), tasks);
        turn_interrupted(&mut rig, &task).await;
        turn_journaled(&mut rig, &rb, &framing::rollback_line(&task, true)).await;
        settle(&mut rig).await;
        assert_eq!(escs(&rig), 1);
        assert_eq!(said(&rig, &task), "paused (interrupted)");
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
        let attempt = stored_record(&rig, &task).attempt_id.clone().unwrap();
        assert!(rig.bridge.host_work_reconciling(&attempt));
        let rb = rollback_id();
        let got = status(ask(&mut rig, &phone, Q::InterruptRollback(&task, &rb)));
        assert_eq!(got, stored(&rig, &task));
        assert!(rollback_record(&rig, &rb).is_some());
        assert_eq!(intent(&rig, &task), Some(false));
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
        waits(&mut rig, &b, "agent working").await;
        let rb = rollback_id();
        status(ask(&mut rig, &phone, Q::InterruptRollback(&s, &rb)));
        rig.until(|r| escs(r) == 1).await;
        turn_interrupted(&mut rig, &s).await;
        let line = framing::rollback_line(&s, true);
        turn_journaled(&mut rig, &rb, &line).await;
        assert!(!input(&rig).contains("ORDER_B"), "B waits behind R");
        assert_eq!(said(&rig, &b), "delivered (agent working)");
        complete(&mut rig, &rb).await;
        rig.until(|r| input(r).contains("ORDER_B")).await;
        let written = input(&rig);
        assert!(written.find(&line).unwrap() < written.find("ORDER_B").unwrap());
    });
}

/// A rollback goes before the chat messages that wait on its session: they wait
/// for it with the reason `task`, also over a restart, and go once its turn is
/// over.
#[test]
fn a_rollback_task_runs_before_the_chat_messages_that_wait() {
    use crate::session_protocol::host::WaitReason;
    use atem_client::session::framing;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let sid = rig.sid.to_string();
        let task = phone_task(&mut rig, &phone, "ROLLBACK_BEFORE", start + HOUR);
        turn_journaled(&mut rig, &task, "ROLLBACK_BEFORE").await;
        message_from(&mut rig, "member:dev-phone", None);
        let rb = rollback_id();
        status(ask(&mut rig, &phone, Q::InterruptRollback(&task, &rb)));
        settle(&mut rig).await;
        rig.until(|r| escs(r) == 1).await;
        // The stopped turn is over, and the rollback not on its way yet.
        hold_host_work(&mut rig);
        turn_interrupted(&mut rig, &task).await;
        rig.until(|r| !r.bridge.view_pauses.contains_key(&sid))
            .await;
        // As the next runtime starts too: it reads its store first.
        for read in [true, false] {
            if !read {
                rig.bridge.waiting.rollbacks = None;
            }
            idle(&mut rig, 300).await;
            assert_eq!(rig.bridge.host.kept(&sid).len(), 1, "{read}");
            assert_eq!(rig.bridge.host.wait_reason(&sid), Some(WaitReason::Task));
        }

        rig.bridge.work.scheduled = Instant::now();
        let line = framing::rollback_line(&task, true);
        turn_journaled(&mut rig, &rb, &line).await;
        idle(&mut rig, 300).await;
        assert_eq!(rig.bridge.host.wait_reason(&sid), Some(WaitReason::Task));
        assert!(!input(&rig).contains("FROM_THE_CHAT"));
        complete(&mut rig, &rb).await;
        rig.until(|r| input(r).contains("FROM_THE_CHAT")).await;
    });
}

/// A rollback waits while an open chat keeps control, and holds none of the
/// messages meanwhile. Where it runs next, typed text is still the reason they
/// hear of, as it is in the rollback's way too, but without Send Anyway: no
/// message would go.
#[test]
fn a_rollback_that_waits_for_control_holds_no_chat_message() {
    use crate::session_protocol::host::WaitReason;
    use atem_client::session::framing;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let task = phone_task(&mut rig, &phone, "ROLLBACK_OPEN", start + HOUR);
        turn_journaled(&mut rig, &task, "ROLLBACK_OPEN").await;
        complete(&mut rig, &task).await;
        let mac = native_controller(&mut rig);
        take_over(&mut rig, &mac);
        let rb = rollback_id();
        status(ask(&mut rig, &phone, Q::InterruptRollback(&task, &rb)));
        waits(&mut rig, &rb, "agent not ready").await;

        let types = |rig: &mut LocalRig, keys: &[u8]| {
            let session = rig.sessions.get_mut(&rig.sid).unwrap();
            session.write(keys).unwrap();
            session.can_set_aside = true;
        };
        let told = |rig: &LocalRig| {
            let sid = rig.sid.as_str();
            let anyway = rig.bridge.waiting.offered.contains(sid);
            (rig.bridge.host.wait_reason(sid), anyway)
        };
        let let_go = |rig: &mut LocalRig| {
            let client = &rig.app.astation_client;
            let sessions = &mut rig.sessions;
            (rig.bridge)
                .local_input(&rig.sid, vec![], client, sessions)
                .unwrap();
        };
        types(&mut rig, b"ab");
        rig.until(|r| told(r) == (Some(WaitReason::Typing), true))
            .await;
        chat_message(&mut rig, &mac);
        let_go(&mut rig);
        idle(&mut rig, 300).await;
        assert_eq!(told(&rig), (Some(WaitReason::Typing), false));
        take_over(&mut rig, &mac);
        types(&mut rig, b"\x7f\x7f");
        rig.until(|r| input(r).contains("FROM_THE_CHAT")).await;
        let line = framing::rollback_line(&task, true);
        assert!(!input(&rig).contains(&line));
        std::fs::write(rig.fake.join("complete"), "").unwrap();
        let_go(&mut rig);
        turn_journaled(&mut rig, &rb, &line).await;
    });
}

/// While the host isn't ready (after a start or a reconnect: its Station isn't
/// synced, its clock not read) a rollback keeps its place before the chat
/// messages. One whose sender is on hold holds none.
#[test]
fn a_rollback_that_waits_for_the_host_goes_before_the_chat_messages() {
    use crate::session_protocol::host::WaitReason;
    use atem_client::session::framing;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let sid = rig.sid.to_string();
        let task = phone_task(&mut rig, &phone, "ROLLBACK_SYNC", start + HOUR);
        turn_journaled(&mut rig, &task, "ROLLBACK_SYNC").await;
        message_from(&mut rig, "member:dev-phone", None);
        let rb = rollback_id();
        status(ask(&mut rig, &phone, Q::InterruptRollback(&task, &rb)));
        settle(&mut rig).await;
        rig.until(|r| escs(r) == 1).await;
        rig.bridge.start_view().gates.close_stations();
        turn_interrupted(&mut rig, &task).await;
        waits(&mut rig, &rb, "host not ready").await;
        for clock in [true, false] {
            if !clock {
                no_reading(&mut rig, root);
            }
            // As the next runtime starts.
            rig.bridge.waiting.rollbacks = None;
            idle(&mut rig, 300).await;
            assert_eq!(said(&rig, &rb), "delivered (host not ready)");
            assert_eq!(rig.bridge.host.kept(&sid).len(), 1, "{clock}");
            assert_eq!(rig.bridge.host.wait_reason(&sid), Some(WaitReason::Task));
        }
        manual_clock(&mut rig, &os);
        let held = SenderStanding {
            held: true,
            ..SenderStanding::default()
        };
        rig.bridge.start_view().standings.insert(PHONE.into(), held);
        waits(&mut rig, &rb, "sender on hold").await;
        rig.until(|r| input(r).contains("FROM_THE_CHAT")).await;
        assert!(!input(&rig).contains(&framing::rollback_line(&task, true)));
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
        assert!(ask(&mut rig, &phone, Q::Interrupt(&rb)).is_ok());
    });
}

/// The owner (the Mac, a native member holding `control`) rolls back the
/// bot's running task: the Esc, and a rollback task that is the owner's;
/// the bot's task keeps its sender.
#[test]
fn the_owner_rolls_back_a_bots_task() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let s = with_bot(&mut rig, root, &os, start + 3 * HOUR);
        let task = bot_task(&mut rig, &s, "OWNER_ROLLBACK", start + HOUR);
        turn_journaled(&mut rig, &task, "OWNER_ROLLBACK").await;
        let rb = rollback_id();
        assert_eq!(
            status(ask(&mut rig, &s.mac, Q::InterruptRollback(&task, &rb))).to_string(),
            "working"
        );
        let r = rollback_record(&rig, &rb).expect("stored");
        assert_eq!(r.principal, s.mac.name());
        assert_eq!(stored_record(&rig, &task).principal, BOT);
        settle(&mut rig).await;
        rig.until(|r| escs(r) == 1).await;
    });
}

/// host-work-v1 §11.2: a browser grant with `interrupt` stops its own
/// running task and rolls it back: the rollback task ends with the grant,
/// sooner than the 24 hours another sender's gets.
#[test]
fn a_browsers_rollback_task_ends_with_its_grant() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let mut s = with_bot(&mut rig, root, &os, start + 3 * HOUR);
        r9_link_up(&mut rig);
        let (_, browser) = phones_browser(&mut s, &BROWSER_OPS_INTERRUPT);
        let task = phone_task(&mut rig, &browser, "BROWSER_ROLLBACK", start + 5 * MIN);
        turn_journaled(&mut rig, &task, "BROWSER_ROLLBACK").await;
        let rb = rollback_id();
        assert_eq!(
            status(ask(&mut rig, &browser, Q::InterruptRollback(&task, &rb))).to_string(),
            "working"
        );
        let r = rollback_record(&rig, &rb).expect("the rollback task stored");
        assert_eq!(r.principal, browser.name());
        assert_eq!(Some(r.task.expires_at), browser.expires_at);
        settle(&mut rig).await;
        rig.until(|r| escs(r) == 1).await;
        turn_interrupted(&mut rig, &task).await;
        let line = atem_client::session::framing::rollback_line(&task, true);
        turn_journaled(&mut rig, &rb, &line).await;
    });
}

/// The task's sender holding `interrupt` but no longer `prompt` (its grant
/// narrowed after it enqueued): it no longer has authority over the task,
/// so the request is `forbidden` as without `rollback`, nothing of it
/// written or stored. The narrowing itself stops the task's turn, once.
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
        let attempt = stored_record(&rig, &task).attempt_id.clone().unwrap();
        let rb = rollback_id();
        assert_eq!(
            ask(&mut rig, &bot, Q::InterruptRollback(&task, &rb)),
            forbidden()
        );
        assert_eq!(pending_write(&rig, &attempt), None);
        assert!(rollback_record(&rig, &rb).is_none());
        settle(&mut rig).await;
        rig.until(|r| escs(r) == 1).await;
        assert_eq!(rows(&rig, "intents"), 1);
    });
}

/// Refused whole for its rollback task, with no Esc and the detail
/// `rollback task refused: <why>` (the client then sends the stop alone):
/// the unfinished tasks at their bound; the session's process generation
/// changed.
#[test]
fn a_rollback_refused_for_its_task_says_so_and_sends_no_esc() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let s = with_bot_ops(&mut rig, root, &os, start + 3 * HOUR, &BOT_OPS_INTERRUPT);
        let task = bot_task(&mut rig, &s, "REFUSED_ROLLBACK", start + 3 * HOUR);
        turn_journaled(&mut rig, &task, "REFUSED_ROLLBACK").await;
        let attempt = stored_record(&rig, &task).attempt_id.clone().unwrap();
        let rb = rollback_id();
        // 256 unfinished tasks with this one (their bound).
        let others: Vec<String> = (1..crate::runtime::host_work::MAX_QUEUED)
            .map(|_| insert_task(&rig, Status::Delivered, start + HOUR))
            .collect();
        assert_eq!(
            ask(&mut rig, &s.bot, Q::InterruptRollback(&task, &rb)),
            rollback_refused("busy", "the task queue is full")
        );
        assert_eq!(pending_write(&rig, &attempt), None);
        let store = rig.bridge.work.store.as_ref().unwrap();
        for id in &others {
            store
                .db
                .execute("DELETE FROM work WHERE id=?1", [id])
                .unwrap();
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
            status(ask(&mut rig, &s.bot, Q::InterruptRollback(&task, &rb))).to_string(),
            "working"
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
        let attempt = stored_record(&rig, &task).attempt_id.clone().unwrap();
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
            status(ask(&mut rig, &phone, Q::InterruptRollback(&task, &r1))).to_string(),
            "working"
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
