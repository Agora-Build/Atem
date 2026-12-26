// Interrupt intents and the deadline interrupt in the bridge (design I.4.4,
// I.5.7, I.6.2 step 3; session-v1 R9.14 item 5; host-work-v1 §11.6): the
// rig's host with a pinned device list, the phone's tasks on the
// fake agent, the delegated clock on a manual OS (deadlines move only with
// it, never with real time). Included beside the dispatch's, the
// lifecycle's and the recovery's tests, whose helpers and imports it
// shares.

/// The interrupt keys the agent was given: bare Esc bytes (a bracketed
/// paste's `ESC [` doesn't count).
fn escs(rig: &LocalRig) -> usize {
    let text = input(rig);
    text.matches('\x1b').count() - text.matches("\x1b[").count()
}

/// Waits, without a pass, until the fake agent has appended `n` Escs: it
/// appends what it read on its own poll, ordered after neither the
/// worker's answer nor the pass that records the delivery (the bound only
/// limits a failure). The exact count is asserted after.
async fn escs_reach(rig: &LocalRig, n: usize) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while escs(rig) < n {
        assert!(Instant::now() < deadline, "the agent got {n} Esc");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Waits until the fake agent has appended `n` Escs while the broker ticks
/// as the runtime does (host-work's scheduling pass when due, every
/// 100 ms; none while [`hold_host_work`] holds it). An intent's write that
/// didn't reach the agent (its turn check refused while the chat lagged,
/// or the worker answered `dropped`, `consumed` or `no_effect`) is written
/// again only by a later pass (`intents::Runs::reported`), so after a fixed
/// number of passes a wait without one can wait for ever on a loaded
/// host. The exact count is asserted after.
async fn escs_delivered(rig: &mut LocalRig, n: usize) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while escs(rig) < n {
        assert!(
            Instant::now() < deadline,
            "the agent got {} of {n} Escs; writes awaiting the worker's answer: {}",
            escs(rig),
            rig.bridge.pending.len()
        );
        for s in rig.sessions.values_mut() {
            s.pump();
        }
        rig.bridge.tick(&mut rig.app, &mut rig.sessions, false);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// The worker gets what was written and answers it (the passes alone never
/// yield to it): a write no pass should have made shows as an Esc too.
async fn settle(rig: &mut LocalRig) {
    rig.until(|r| r.bridge.pending.is_empty()).await;
}

/// Whether `task`'s attempt has an intent, and whether that is done.
fn intent(rig: &LocalRig, task: &str) -> Option<bool> {
    let attempt = stored_record(rig, task).attempt_id?;
    let store = rig.bridge.work.store.as_ref().unwrap();
    store.intent_of(&attempt).unwrap()
}

/// Whether `task`'s turn had its interrupt in this run: the worker reported
/// it written.
fn had_its_esc(rig: &LocalRig, task: &str) -> bool {
    let attempt = stored_record(rig, task).attempt_id.unwrap();
    rig.bridge.work.intents.reached(&attempt)
}

/// The running `task`'s expiry, committed as the pass commits it (a crash
/// may come before anything acts on it).
fn commit_expiry(rig: &LocalRig, task: &str) {
    let store = rig.bridge.work.store.as_ref().unwrap();
    let tx = store.immediate().unwrap();
    let mut r = stored_record(rig, task);
    let stopping = store.stop_task(&tx, &mut r, Reason::Expired).unwrap();
    assert!(!stopping.is_empty());
    tx.commit().unwrap();
}

/// The session host's receipt of `task`'s current attempt.
fn attempt_receipt(rig: &LocalRig, task: &str) -> wire::Receipt {
    let attempt = stored_record(rig, task).attempt_id.clone().unwrap();
    rig.bridge
        .host
        .attempt_receipt(&attempt, task)
        .expect("the attempt's receipt")
}

/// The agent ends its turn interrupted, as after an Esc (its
/// "[Request interrupted by user]" entry); the attempt's receipt completes
/// `interrupted` (host-work's scheduling may be held meanwhile).
async fn turn_interrupted(rig: &mut LocalRig, task: &str) {
    std::fs::write(rig.fake.join("interrupt"), "").unwrap();
    rig.until(|r| attempt_receipt(r, task).state == wire::ReceiptState::Completed)
        .await;
    assert_eq!(
        attempt_receipt(rig, task).detail.as_deref(),
        Some("interrupted")
    );
}

/// The write of the host interrupt for `attempt` on the rig's session that
/// waits for the worker's answer: its sequence.
fn pending_write(rig: &LocalRig, attempt: &str) -> Option<u64> {
    rig.bridge
        .pending
        .iter()
        .find_map(|((sid, seq), p)| match p {
            super::Pending::HostInterrupt(rid) if sid == rig.sid.as_str() && rid == attempt => {
                Some(*seq)
            }
            _ => None,
        })
}

/// A native member's attachment (`view`, `control`), welcomed as r9
/// admission welcomes one (on no link: what is sent to it goes nowhere).
fn native_controller(rig: &mut LocalRig) -> String {
    use crate::session_protocol::host::Attach;
    use crate::session_protocol::wire::{ClientKind, Permission};
    let att = uuid::Uuid::new_v4().to_string();
    rig.bridge
        .host
        .connect(Attach {
            client: "mac".into(),
            principal: "mac".into(),
            attachment_gen: att.clone(),
            permissions: vec![Permission::View, Permission::Control],
            client_kind: ClientKind::Native,
            authorization_ms: 24 * HOUR,
        })
        .unwrap();
    let now = rig.bridge.clock.now();
    rig.bridge.host.welcome_r9(&att, now).unwrap();
    let _ = rig.bridge.host.take_effects();
    att
}

/// The native `att` takes the rig's session's lease over (an explicit
/// `takeover`), and the bridge performs what it causes.
fn take_over(rig: &mut LocalRig, att: &str) {
    let ctx = rig.bridge.host.context().clone();
    let binding = json!({"target": {"account_id": ctx.account_id,
        "atem_device_id": ctx.atem_device_id, "host_trust_gen": ctx.host_trust_gen,
        "session_id": rig.sid.to_string(),
        "process_gen": rig.sessions[&rig.sid].process_gen},
        "attachment_gen": att});
    let message = json!({"type": "session", "data": {"v": 1, "op": "acquire",
        "id": uuid::Uuid::new_v4().to_string(), "binding": binding, "takeover": true}});
    let now = rig.bridge.clock.now();
    let effects = rig
        .bridge
        .host
        .receive(att, message.to_string().as_bytes(), now);
    rig.bridge.exec(
        effects,
        &mut Cx {
            client: &rig.app.astation_client,
            sessions: &mut rig.sessions,
        },
    );
    assert_eq!(rig.bridge.host.lease_holder(rig.sid.as_str()), Some(att));
}

/// The phone's task of `prompt`, due 10 minutes after `start`, whose turn
/// runs (its prompt written, its turn journaled: the chat shows it running).
async fn running_until_deadline(
    rig: &mut LocalRig,
    phone: &Authority,
    prompt: &str,
    start: u64,
) -> String {
    let task = phone_task(rig, phone, prompt, start + 10 * MIN);
    turn_journaled(rig, &task, prompt).await;
    task
}

/// Design I.4.4, I.5.7: a turn still running when the delegated clock
/// reaches its task's expiry gets an interrupt intent for its attempt,
/// committed in the pass that saw the expiry, which then carries it out: the
/// Esc is written once, on the host's authority. Nothing before the
/// expiry; the task is Working until its turn has stopped; no second Esc while the turn goes on (the fake agent ignores
/// it).
#[test]
fn an_expiry_interrupts_a_running_turn() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let task = running_until_deadline(&mut rig, &phone, "DEADLINE_RUNNING", start).await;
        let attempt = stored_record(&rig, &task).attempt_id.clone().unwrap();
        os.pass(10 * MIN - 1);
        passes(&mut rig, 3);
        assert!(intent(&rig, &task).is_none(), "not before the deadline");
        assert_eq!(escs(&rig), 0);
        os.pass(1);
        passes(&mut rig, 1);
        assert_eq!(intent(&rig, &task), Some(false), "pending while it runs");
        assert!(pending_write(&rig, &attempt).is_some(), "written this pass");
        rig.until(|r| had_its_esc(r, &task)).await;
        escs_reach(&rig, 1).await;
        assert_eq!(escs(&rig), 1);
        for _ in 0..10 {
            passes(&mut rig, 1);
            assert_eq!(pending_write(&rig, &attempt), None, "once per turn");
        }
        settle(&mut rig).await;
        assert_eq!(escs(&rig), 1, "once per turn");
        assert_eq!(intent(&rig, &task), Some(false));
        assert_eq!(said(&rig, &task), "working");
        assert_eq!(input(&rig).matches("DEADLINE_RUNNING").count(), 1);
    });
}

/// Design I.5.7 ("Attempt not yet `executing`: it is withdrawn, and the
/// task … expired"), PR 6 review n1: an attempt waiting `accepted` behind
/// another turn is withdrawn once the delegated clock reaches its task's
/// expiry, before its turn comes: the task is Cancelled, `expired`, its
/// attempt ends `not_started`, its receipt is `rejected`
/// (`withdrawn by the host`), the intent is done, and nothing is written:
/// no Esc, the running turn of the other task goes on, and the withdrawn
/// prompt never reaches the agent.
#[test]
fn an_intent_withdraws_an_unstarted_attempt_and_the_task_expires() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let running = phone_task(&mut rig, &phone, "WITHDRAW_RUNNING", start + 3 * HOUR);
        turn_journaled(&mut rig, &running, "WITHDRAW_RUNNING").await;
        let waiting = phone_task(&mut rig, &phone, "WITHDRAW_WAITING", start + 10 * MIN);
        waits(&mut rig, &waiting, "agent working").await;
        let attempt = attempt_behind_the_turn(&mut rig, &waiting, "WITHDRAW_WAITING");
        passes(&mut rig, 3);
        assert_eq!(
            attempts(&rig, &waiting),
            [(attempt.clone(), None)],
            "waits accepted before its deadline"
        );
        os.pass(10 * MIN);
        passes(&mut rig, 1);
        let receipt = rig.bridge.host.attempt_receipt(&attempt, &waiting).unwrap();
        assert_eq!(
            (receipt.state, receipt.detail.as_deref()),
            (wire::ReceiptState::Rejected, Some(DETAIL_WITHDRAWN_BY_HOST))
        );
        assert_eq!(
            attempts(&rig, &waiting),
            [(attempt.clone(), Some("not_started".into()))]
        );
        assert_eq!(said(&rig, &waiting), "cancelled (expired)");
        assert_eq!(intent(&rig, &waiting), Some(true), "it was withdrawn");
        assert_eq!(escs(&rig), 0, "nothing interrupted");
        assert!(stored(&rig, &running).in_turn());
        complete(&mut rig, &running).await;
        passes(&mut rig, 5);
        assert!(!input(&rig).contains("WITHDRAW_WAITING"));
        assert_eq!(attempts(&rig, &waiting).len(), 1);
    });
}

/// Task 26 re-review N2, PR 8 review n2: withdrawing an attempt still
/// waiting `accepted` at its task's deadline is a stop, so it is done
/// without a list too (the device list stopped opening while the runtime ran),
/// and its task is Cancelled, `expired`, at once: the one
/// record change made then. Nothing is written, and the other task's turn
/// goes on.
#[test]
fn a_host_whose_list_stopped_opening_withdraws_an_accepted_attempt_and_the_task_expires() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let running = phone_task(&mut rig, &phone, "PAUSED_W_RUNNING", start + 3 * HOUR);
        turn_journaled(&mut rig, &running, "PAUSED_W_RUNNING").await;
        let waiting = phone_task(&mut rig, &phone, "PAUSED_W_WAITING", start + 10 * MIN);
        waits(&mut rig, &waiting, "agent working").await;
        let attempt = attempt_behind_the_turn(&mut rig, &waiting, "PAUSED_W_WAITING");
        passes(&mut rig, 3);
        assert_eq!(attempts(&rig, &waiting), [(attempt.clone(), None)]);
        // The device list stops opening, then the deadline passes.
        rig.list_fails();
        os.pass(10 * MIN);
        passes(&mut rig, 1);
        let receipt = rig.bridge.host.attempt_receipt(&attempt, &waiting).unwrap();
        assert_eq!(
            (receipt.state, receipt.detail.as_deref()),
            (wire::ReceiptState::Rejected, Some(DETAIL_WITHDRAWN_BY_HOST))
        );
        assert_eq!(
            attempts(&rig, &waiting),
            [(attempt.clone(), Some("not_started".into()))]
        );
        assert_eq!(said(&rig, &waiting), "cancelled (expired)");
        assert!(intent(&rig, &waiting) == Some(true));
        assert_eq!(escs(&rig), 0, "nothing interrupted");
        assert!(stored(&rig, &running).in_turn());
        assert!(!input(&rig).contains("PAUSED_W_WAITING"));
    });
}

/// designs/messages-and-tasks.md §10: the turn interrupted at its task's
/// expiry ends `interrupted` (the attempt's prompt receipt completes so,
/// R9.14 item 5): the task is Cancelled, `expired`, with it, and stays so. The
/// intent is done once the turn ended. One Esc in all.
#[test]
fn a_turn_interrupted_at_its_expiry_ends_its_task() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let task = running_until_deadline(&mut rig, &phone, "DEADLINE_INTERRUPTED", start).await;
        os.pass(10 * MIN);
        passes(&mut rig, 1);
        rig.until(|r| had_its_esc(r, &task)).await;
        // Host-work's scheduling held while the turn ends, so each pass
        // after it is seen.
        hold_host_work(&mut rig);
        turn_interrupted(&mut rig, &task).await;
        assert_eq!(said(&rig, &task), "working");
        passes(&mut rig, 1);
        let ended = stored(&rig, &task);
        assert_eq!(ended.to_string(), "cancelled (expired)");
        assert_eq!(intent(&rig, &task), Some(true), "the turn ended");
        passes(&mut rig, 1);
        assert_eq!(stored(&rig, &task), ended);
        passes(&mut rig, 3);
        escs_reach(&rig, 1).await;
        assert_eq!(escs(&rig), 1);
        assert_eq!(input(&rig).matches("DEADLINE_INTERRUPTED").count(), 1);
    });
}

/// Design I.5.7 ("Pending intents are carried out again after a restart"),
/// I.6.2 step 3; session-v1 R9.14 item 5's restart bullet: an intent
/// committed just before a crash, nothing acted on it, is carried out at
/// the start's recovery, step 3, once the start's reconciliation rebound
/// the running turn (while the adopted worker's chat hasn't arrived, it
/// stays pending and nothing is written). A second crash after the Esc was
/// delivered, the turn still running: the next run delivers it once more
/// (delivery is per run). Its turn then ends interrupted, and the task
/// is Cancelled, `expired`, with it.
#[test]
fn an_intent_survives_a_restart_and_is_carried_out() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let task = running_until_deadline(&mut rig, &phone, "RESTART_RUNNING", start).await;
        hold_host_work(&mut rig);
        os.pass(10 * MIN);
        commit_expiry(&rig, &task);
        assert_eq!(escs(&rig), 0);
        // The adopted worker's chat hasn't reached the new broker yet.
        rig.sessions.get_mut(&rig.sid).unwrap().chat_synced = false;
        let steps = restart(&mut rig, root, &os, false, true);
        assert_eq!(steps[2], RecoveryStep::PendingIntents(vec![task.clone()]));
        let attempt = stored_record(&rig, &task).attempt_id.clone().unwrap();
        assert!(rig.bridge.host_work_reconciling(&attempt));
        passes(&mut rig, 3);
        assert_eq!(escs(&rig), 0, "pending while the turn isn't known");
        assert_eq!(intent(&rig, &task), Some(false));
        // The chat arrives: the turn is rebound, and the intent delivers.
        rig.sessions.get_mut(&rig.sid).unwrap().chat_synced = true;
        rig.until(|r| had_its_esc(r, &task)).await;
        assert!(!rig.bridge.host_work_reconciling(&attempt));
        escs_reach(&rig, 1).await;
        assert_eq!(escs(&rig), 1);
        for _ in 0..5 {
            passes(&mut rig, 1);
            assert_eq!(pending_write(&rig, &attempt), None, "once per turn");
        }
        settle(&mut rig).await;
        assert_eq!(escs(&rig), 1);

        // A crash after the delivery: the next run delivers once more,
        // at the recovery (the adopted chat already there).
        let steps = restart(&mut rig, root, &os, false, true);
        assert_eq!(steps[2], RecoveryStep::PendingIntents(vec![task.clone()]));
        rig.until(|r| had_its_esc(r, &task) && escs(r) == 2).await;
        settle(&mut rig).await;
        for _ in 0..5 {
            passes(&mut rig, 1);
            assert_eq!(pending_write(&rig, &attempt), None, "once in this run");
        }
        settle(&mut rig).await;
        assert_eq!(escs(&rig), 2, "once in this run");
        hold_host_work(&mut rig);
        turn_interrupted(&mut rig, &task).await;
        passes(&mut rig, 1);
        assert_eq!(said(&rig, &task), "cancelled (expired)");
        assert_eq!(intent(&rig, &task), Some(true));
        assert_eq!(input(&rig).matches("RESTART_RUNNING").count(), 1);
    });
}

/// Design I.5.7 ("interrupting a turn that has already ended does
/// nothing"): an intent committed just before a crash whose turn then ended
/// on its own while no broker ran (its receipt reconciled `completed` at
/// the start) is done at the recovery's step 3 with nothing written: no
/// Esc. The task follows its receipt: its turn done, it is Completed with
/// its answer, never Cancelled.
#[test]
fn an_ended_turn_makes_the_intent_do_nothing() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let task = running_until_deadline(&mut rig, &phone, "ENDED_RUNNING", start).await;
        hold_host_work(&mut rig);
        os.pass(10 * MIN);
        commit_expiry(&rig, &task);
        // The turn ends before the crash (the receipt completes `done`;
        // host-work's pass never ran again).
        std::fs::write(rig.fake.join("complete"), "").unwrap();
        rig.until(|r| attempt_receipt(r, &task).state == wire::ReceiptState::Completed)
            .await;
        assert!(stored(&rig, &task).in_turn());
        let steps = restart(&mut rig, root, &os, false, true);
        assert_eq!(steps[2], RecoveryStep::PendingIntents(vec![task.clone()]));
        assert_eq!(intent(&rig, &task), Some(true), "done at step 3");
        assert_eq!(said(&rig, &task), "completed");
        passes(&mut rig, 5);
        settle(&mut rig).await;
        assert_eq!(escs(&rig), 0);
    });
}

/// Session-v1 R9.14 item 5: an Esc the worker reports `consumed` (as on
/// Codex, when it only handed a waiting approval to Codex's own dialog)
/// wrote nothing: the intent's next pass writes it again, and that one,
/// reported written, is the turn's delivery; no third. (The worker's
/// answer to the first write is replaced by a `consumed` one before the
/// bridge reads it: the fake Claude agent has no approval dialog.)
#[test]
fn a_consumed_esc_is_written_again_next_pass() {
    use crate::runtime::broker::WriteOutcome;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let task = running_until_deadline(&mut rig, &phone, "CONSUMED_RUNNING", start).await;
        let attempt = stored_record(&rig, &task).attempt_id.clone().unwrap();
        os.pass(10 * MIN);
        passes(&mut rig, 1);
        let seq = pending_write(&rig, &attempt).expect("written, its answer awaited");
        // The worker's answer to it, taken before the bridge sees it.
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
        escs_reach(&rig, 1).await;
        assert_eq!(escs(&rig), 1, "the worker wrote it");
        // Told `consumed` (nothing written) instead.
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
        passes(&mut rig, 1);
        assert!(
            pending_write(&rig, &attempt).is_some(),
            "written again on the next pass"
        );
        assert!(!had_its_esc(&rig, &task));
        rig.until(|r| had_its_esc(r, &task)).await;
        for _ in 0..10 {
            passes(&mut rig, 1);
            assert_eq!(pending_write(&rig, &attempt), None, "no third");
        }
        settle(&mut rig).await;
        escs_reach(&rig, 2).await;
        assert_eq!(escs(&rig), 2, "the consumed write and the delivered one");
    });
}

/// Design I.5.7 ("A native takeover therefore can't silently defeat the
/// owner's choice"), R9.14 item 5 ("only the lease revocation repeats"):
/// after the deadline's interrupt was delivered, a native controller takes
/// the session's lease over; the intent's next pass revokes it again, and
/// again after a second takeover, writing nothing. Once the turn ended the
/// intent is done, and a takeover keeps its lease.
#[test]
fn an_intent_revokes_a_native_takeover_again() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let task = running_until_deadline(&mut rig, &phone, "TAKEOVER_RUNNING", start).await;
        let attempt = stored_record(&rig, &task).attempt_id.clone().unwrap();
        os.pass(10 * MIN);
        passes(&mut rig, 1);
        rig.until(|r| had_its_esc(r, &task)).await;
        let mac = native_controller(&mut rig);
        for _ in 0..2 {
            take_over(&mut rig, &mac);
            let epoch = rig.bridge.host.input_epoch(rig.sid.as_str());
            passes(&mut rig, 1);
            assert_eq!(pending_write(&rig, &attempt), None, "nothing written");
            assert_eq!(
                rig.bridge.host.lease_holder(rig.sid.as_str()),
                None,
                "revoked again"
            );
            assert!(rig.bridge.host.input_epoch(rig.sid.as_str()) > epoch);
        }
        settle(&mut rig).await;
        escs_reach(&rig, 1).await;
        assert_eq!(escs(&rig), 1, "nothing written by a revocation");
        hold_host_work(&mut rig);
        turn_interrupted(&mut rig, &task).await;
        passes(&mut rig, 2);
        assert!(intent(&rig, &task) == Some(true));
        take_over(&mut rig, &mac);
        passes(&mut rig, 3);
        assert_eq!(
            rig.bridge.host.lease_holder(rig.sid.as_str()),
            Some(mac.as_str()),
            "the intent is done: the takeover stands"
        );
        escs_reach(&rig, 1).await;
        assert_eq!(escs(&rig), 1);
    });
}

/// The device list stopped opening while the runtime ran, a delegated
/// turn runs, and the delegated clock reaches its deadline. Design I.4.4
/// still holds (ruling T26a): the deadline's intent is written and the Esc
/// delivered once, without a list. Host-work
/// dispatches nothing meanwhile: the next task of the session gets no
/// attempt, even once the interrupted turn ended. When the list opens
/// again, the task is Cancelled, `expired`, and the next task runs.
#[test]
fn a_host_whose_list_stopped_opening_still_interrupts_a_turn_at_its_deadline() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let task = running_until_deadline(&mut rig, &phone, "PAUSED_RUNNING", start).await;
        let attempt = stored_record(&rig, &task).attempt_id.clone().unwrap();
        let next = phone_task(&mut rig, &phone, "PAUSED_NEXT", start + 3 * HOUR);
        waits(&mut rig, &next, "agent working").await;
        // The device list stops opening.
        rig.list_fails();
        os.pass(10 * MIN);
        passes(&mut rig, 1);
        assert_eq!(intent(&rig, &task), Some(false));
        assert!(
            pending_write(&rig, &attempt).is_some(),
            "written without a list"
        );
        rig.until(|r| had_its_esc(r, &task)).await;
        for _ in 0..5 {
            passes(&mut rig, 1);
            assert_eq!(pending_write(&rig, &attempt), None, "once per turn");
        }
        settle(&mut rig).await;
        escs_reach(&rig, 1).await;
        assert_eq!(escs(&rig), 1);
        // The turn ends interrupted; host-work dispatches nothing without
        // a list.
        turn_interrupted(&mut rig, &task).await;
        passes(&mut rig, 5);
        settle(&mut rig).await;
        assert!(intent(&rig, &task) == Some(true), "its turn ended");
        assert!(
            attempts(&rig, &next).is_empty(),
            "no attempt without a list"
        );
        assert!(!input(&rig).contains("PAUSED_NEXT"));
        assert_eq!(said(&rig, &task), "working", "untouched");
        // The list opens again.
        rig.list_opens();
        passes(&mut rig, 1);
        assert_eq!(said(&rig, &task), "cancelled (expired)");
        rig.until(|r| input(r).contains("PAUSED_NEXT")).await;
        complete(&mut rig, &next).await;
        assert_eq!(escs(&rig), 1);
    });
}

/// host-work-v1 §11.6: a task that waits when the device list stops opening
/// ends at its expiry without a list too; one not past its expiry goes on
/// waiting.
#[test]
fn a_waiting_task_expires_at_its_deadline_without_a_list() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let running = phone_task(&mut rig, &phone, "LISTLESS_RUNNING", start + 3 * HOUR);
        turn_journaled(&mut rig, &running, "LISTLESS_RUNNING").await;
        let short = phone_task(&mut rig, &phone, "LISTLESS_SHORT", start + 10 * MIN);
        waits(&mut rig, &short, "agent working").await;
        let long = phone_task(&mut rig, &phone, "LISTLESS_LONG", start + 2 * HOUR);
        waits(&mut rig, &long, "agent working").await;
        rig.list_fails();
        passes(&mut rig, 1);
        assert_eq!(said(&rig, &short), "delivered (agent working)");
        os.pass(10 * MIN);
        passes(&mut rig, 1);
        assert_eq!(said(&rig, &short), "cancelled (expired)");
        assert_eq!(said(&rig, &long), "delivered (agent working)");
        assert!(stored(&rig, &running).in_turn());
        assert!(!input(&rig).contains("LISTLESS_SHORT"));
    });
}

/// designs/messages-and-tasks.md §9: a turn someone else interrupted (an Esc
/// at the terminal) leaves its task Paused, `interrupted`. Its expiry doesn't
/// end it, and writes nothing; its sender's cancel does, at once.
#[test]
fn a_task_paused_with_its_turn_over_outlives_its_expiry() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let task = running_until_deadline(&mut rig, &phone, "OTHER_RUNNING", start).await;
        turn_interrupted(&mut rig, &task).await;
        rig.until(|r| said(r, &task) == "paused (interrupted)")
            .await;
        let paused = stored(&rig, &task);
        os.pass(10 * MIN);
        passes(&mut rig, 3);
        assert_eq!(stored(&rig, &task), paused);
        assert_eq!(intent(&rig, &task), None);
        let cancelled = status(ask(&mut rig, &phone, Q::Cancel(&task)));
        assert_eq!(cancelled.to_string(), "cancelled (by sender)");
        assert_eq!(cancelled.n, paused.n + 1);
        settle(&mut rig).await;
        assert_eq!(escs(&rig), 0);
    });
}
