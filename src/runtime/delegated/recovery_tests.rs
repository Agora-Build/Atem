// The recovery of tasks at a start (design I.6.2, I.6.3;
// host-work-v1 §11.6 "Restart"; session-v1 R9.14 item 6), in the bridge: the
// rig's broker goes with no clean close (a crash) and the next one opens
// over the same journal, store, device list and `runtime.toml`, adopting
// the rig's session as its worker runs (or finding it gone). Included
// beside the dispatch's and the lifecycle's tests, whose helpers and
// imports it shares.

use super::delegated_recovery::RecoveryStep;

const MIN: u64 = 60_000;

/// The broker goes with no clean close (nothing of it is written: a crash)
/// and the next one opens over the same journal, store, device list and
/// `runtime.toml`, with the delegated clock on `os`;
/// its start view is new. The rig's session is adopted as its worker runs,
/// or, with `gone`, its worker is gone. With `gate`, the host's own
/// Station's gate is open in the new view before anything runs (as if a
/// gate could outlive the run: the recovery closes every one). Its first
/// pass runs the start's recovery: the recovery's steps.
fn restart(
    rig: &mut LocalRig,
    root: &Path,
    os: &ManualOs,
    gone: bool,
    gate: bool,
) -> Vec<RecoveryStep> {
    let config = rig.bridge.work.config.clone();
    // The journal is the old broker's until it goes.
    let scratch = HostBridge::open(
        &root.join("scratch/runtime/journal"),
        None,
        Clock::default(),
    )
    .unwrap();
    drop(std::mem::replace(&mut rig.bridge, scratch));
    let mut bridge =
        HostBridge::open(&root.join("runtime/journal"), None, Clock::default()).unwrap();
    bridge.list_pinned_in_test = true;
    bridge.work.config = config;
    bridge.work.store = Some(Store::open(&root.join("runtime")).unwrap());
    rig.bridge = bridge;
    if gone {
        let session = rig.sessions.remove(&rig.sid).unwrap();
        let _ = session.stop();
    }
    let mut cx = Cx {
        client: &rig.app.astation_client,
        sessions: &mut rig.sessions,
    };
    assert!(rig.bridge.adopt_identity(
        &crate::runtime::host_bridge::Identity {
            account_id: "acct".into(),
            atem_device_id: "host".into(),
            host_trust_gen: 1
        },
        &mut cx
    ));
    // The list pinned before, opened as the runtime opens its pin.
    let pairing = crate::profile::Sources::in_dir(&root.join("profile"))
        .paths
        .pairing;
    rig.bridge.pairing = Some(pairing);
    rig.bridge.reopen_list_if_changed(&mut cx);
    rig.bridge.pairing = None;
    assert!(rig.bridge.membership.is_some());
    manual_clock(rig, os);
    if gate {
        rig.bridge.start_view().gates.open_own_station(ORIGIN);
    }
    assert!(rig.bridge.work.recovery.is_empty());
    rig.bridge.tick(&mut rig.app, &mut rig.sessions, false);
    std::mem::take(&mut rig.bridge.work.recovery)
}

/// The steps' names, in order.
fn kinds(steps: &[RecoveryStep]) -> Vec<&'static str> {
    steps
        .iter()
        .map(|s| match s {
            RecoveryStep::Identity(_) => "identity",
            RecoveryStep::SessionJournal { .. } => "session journal",
            RecoveryStep::PendingIntents(_) => "pending intents",
            RecoveryStep::Reconcile(_) => "reconcile",
            RecoveryStep::GatesClosed => "gates closed",
        })
        .collect()
}

/// What the reconcile step left `task` as, if it looked at it.
fn reconciled(steps: &[RecoveryStep], task: &str) -> Option<String> {
    steps.iter().find_map(|s| match s {
        RecoveryStep::Reconcile(tasks) => tasks
            .iter()
            .find(|(id, _)| id == task)
            .map(|(_, state)| state.to_string()),
        _ => None,
    })
}

/// A new attempt of `task`, committed and registered as the
/// dispatch makes one, and not submitted: a crash between the commit and
/// the submit leaves it so. Its id.
fn committed_attempt(rig: &mut LocalRig, task: &str) -> String {
    let store = rig.bridge.work.store.as_ref().unwrap();
    let tx = store.immediate().unwrap();
    let mut record = store.work(task).unwrap().unwrap();
    let attempt = store.new_attempt(&tx, &mut record).unwrap();
    tx.commit().unwrap();
    rig.bridge.start_view().register(
        &attempt.attempt_id,
        crate::runtime::delegated::start::StartTask::of(&record),
    );
    attempt.attempt_id
}

/// [`committed_attempt`], then submitted under host-work as the dispatch
/// submits it (`acquire`, with its provenance): on a ready session it
/// starts at once (the start check passes). Its id.
fn submitted_attempt(rig: &mut LocalRig, task: &str, prompt: &str) -> String {
    let attempt = committed_attempt(rig, task);
    let record = stored_record(rig, task);
    let att = rig.bridge.host_work_attachment().unwrap().to_string();
    let (mut binding, _) = rig
        .bridge
        .host
        .binding_for_work(&att, &record.attempted_at().unwrap())
        .unwrap();
    binding.lease_epoch = None;
    let data = json!({"v": 1, "op": "submit", "id": uuid::Uuid::new_v4().to_string(),
        "binding": binding, "request_id": attempt, "kind": "prompt",
        "payload": {"text": prompt}, "acquire": true});
    let effects = rig.bridge.host.submit_host_work(
        &att,
        data,
        crate::session_protocol::host::Provenance {
            task_id: task.to_string(),
            sender: record.principal.clone(),
        },
    );
    rig.bridge.exec(
        effects,
        &mut Cx {
            client: &rig.app.astation_client,
            sessions: &mut rig.sessions,
        },
    );
    attempt
}

/// `task` is Working: its prompt was written and its turn journaled (the
/// chat accepted it), so a restart finds the turn to reconnect (before that
/// the session host can't tell it is current: Paused, `needs a decision`).
async fn turn_journaled(rig: &mut LocalRig, task: &str, prompt: &str) {
    rig.until(|r| {
        input(r).contains(prompt)
            && r.bridge
                .host
                .recorded_turn(&stored_record(r, task).attempt_id.unwrap_or_default())
                .is_some()
            && said(r, task) == "working"
    })
    .await;
}

/// Host-work's scheduling passes stop (the rest of each pass goes on): what
/// it would settle stays as it is until the crash.
fn hold_host_work(rig: &mut LocalRig) {
    rig.bridge.work.scheduled = Instant::now() + Duration::from_secs(3600);
}

/// Design I.6.2: before anything is dispatched, the recovery runs its
/// five steps in order (identity, the session journal, the pending interrupt
/// intents, the reconciliation, the gates), each settling what is its own: an
/// attempt waiting `accepted` at the crash is reconciled (withdrawn at
/// recovery, so its task waits on); every gate is closed after, so the
/// withdrawn task waits for its gate and no new attempt was made. The first
/// pass then ends a task whose expiry passed on the delegated clock (its
/// boot-time counter on, the wall clock set an hour back).
#[test]
fn recovery_runs_in_the_designs_order() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let running = phone_task(&mut rig, &phone, "ORDER_RUNNING", start + 3 * HOUR);
        turn_journaled(&mut rig, &running, "ORDER_RUNNING").await;
        let accepted = phone_task(&mut rig, &phone, "ORDER_ACCEPTED", start + 3 * HOUR);
        let late = phone_task(&mut rig, &phone, "ORDER_LATE", start + 10 * MIN);
        for task in [&accepted, &late] {
            waits(&mut rig, task, "agent working").await;
        }
        let attempt = attempt_behind_the_turn(&mut rig, &accepted, "ORDER_ACCEPTED");
        // While the runtime is down: 20 minutes pass on the boot-time
        // counter while the wall clock is set an hour back.
        os.pass(20 * MIN);
        os.0.lock().unwrap().wall_ms -= 80 * MIN;
        let steps = restart(&mut rig, root, &os, false, true);
        assert_eq!(
            kinds(&steps),
            [
                "identity",
                "session journal",
                "pending intents",
                "reconcile",
                "gates closed"
            ],
            "{steps:?}"
        );
        assert_eq!(
            steps[0],
            RecoveryStep::Identity(rig.bridge.work_host()),
            "the store's identity"
        );
        assert_eq!(steps[1], RecoveryStep::SessionJournal { halted: false });
        assert_eq!(steps[2], RecoveryStep::PendingIntents(vec![]));
        assert_eq!(
            reconciled(&steps, &accepted).as_deref(),
            Some("delivered (host not ready)")
        );
        assert_eq!(reconciled(&steps, &running).as_deref(), Some("working"));
        assert_eq!(reconciled(&steps, &late), None);
        assert_eq!(said(&rig, &late), "cancelled (expired)");
        // The gates closed: the withdrawn task waits (for its agent first),
        // and its first attempt is its only one.
        assert_eq!(said(&rig, &accepted), "delivered (agent working)");
        assert_eq!(
            attempts(&rig, &accepted),
            [(attempt.clone(), Some("withdrawn".into()))]
        );
        assert!(!rig.bridge.start_view().is_live(&attempt));
        // The gate opens: once the running turn ends, it runs, once.
        rig.bridge.start_view().gates.open_own_station(ORIGIN);
        complete(&mut rig, &running).await;
        rig.until(|r| input(r).contains("ORDER_ACCEPTED")).await;
        complete(&mut rig, &accepted).await;
        passes(&mut rig, 3);
        let text = input(&rig);
        assert_eq!(text.matches("ORDER_ACCEPTED").count(), 1);
        assert!(!text.contains("ORDER_LATE"));
    });
}

/// Design I.6.3 (a live attempt, by its receipt):
/// an attempt committed but never submitted (absent from the journal: a
/// crash between the commit and the submit) ends `not_admitted`, and one
/// the session host had `accepted` is withdrawn at recovery (R9.14 item 6)
/// and ends `withdrawn`: both tasks wait again, neither attempt is
/// live or sent again, and each task then runs once, on a new attempt. A
/// third attempt `accepted` at the crash is a tablet's, whose removal was
/// carried before it: its attempt ends `withdrawn` and the task is Cancelled,
/// `sender removed`, never a second attempt.
#[test]
fn a_task_whose_attempt_never_started_waits_again() {
    use atem_client::channel::Principal;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, mut log) = delegated(&mut rig, root, &os, true);
        // A tablet (a native member holding `control`).
        let added = log.add_native("dev-tablet", &["control", "view"]);
        carry(&mut rig, &log, added);
        let tablet = resolve(
            &log,
            Principal::Native {
                device_id: "dev-tablet".into(),
            },
        );
        let running = phone_task(&mut rig, &phone, "QUEUED_RUNNING", start + 3 * HOUR);
        turn_journaled(&mut rig, &running, "QUEUED_RUNNING").await;
        let absent = phone_task(&mut rig, &phone, "QUEUED_ABSENT", start + 3 * HOUR);
        let accepted = phone_task(&mut rig, &phone, "QUEUED_ACCEPTED", start + 3 * HOUR);
        for task in [&absent, &accepted] {
            waits(&mut rig, task, "agent working").await;
        }
        let removed = phone_task(&mut rig, &tablet, "QUEUED_REMOVED", start + 3 * HOUR);
        waits(&mut rig, &removed, "agent working").await;
        let accepted_attempt = attempt_behind_the_turn(&mut rig, &accepted, "QUEUED_ACCEPTED");
        let removed_attempt = attempt_behind_the_turn(&mut rig, &removed, "QUEUED_REMOVED");
        let absent_attempt = committed_attempt(&mut rig, &absent);
        assert!(
            rig.bridge
                .host
                .attempt_receipt(&absent_attempt, &absent)
                .is_none()
        );
        // The tablet's removal commits; host-work's pass never sees it.
        let removal = log.remove("dev-tablet");
        carry(&mut rig, &log, removal);
        let steps = restart(&mut rig, root, &os, false, false);
        let waiting = Some("delivered (host not ready)");
        assert_eq!(reconciled(&steps, &absent).as_deref(), waiting);
        assert_eq!(reconciled(&steps, &accepted).as_deref(), waiting);
        assert_eq!(said(&rig, &removed), "cancelled (sender removed)");
        assert_eq!(
            attempts(&rig, &removed),
            [(removed_attempt.clone(), Some("withdrawn".into()))]
        );
        let receipt = rig
            .bridge
            .host
            .attempt_receipt(&accepted_attempt, &accepted)
            .unwrap();
        assert_eq!(
            (receipt.state, receipt.detail.as_deref()),
            (
                wire::ReceiptState::Rejected,
                Some(DETAIL_WITHDRAWN_AT_RECOVERY)
            )
        );
        assert_eq!(
            attempts(&rig, &absent),
            [(absent_attempt.clone(), Some("not_admitted".into()))]
        );
        assert_eq!(
            attempts(&rig, &accepted),
            [(accepted_attempt.clone(), Some("withdrawn".into()))]
        );
        for attempt in [&absent_attempt, &accepted_attempt, &removed_attempt] {
            assert!(!rig.bridge.start_view().is_live(attempt));
        }
        rig.bridge.start_view().gates.open_own_station(ORIGIN);
        complete(&mut rig, &running).await;
        for (task, prompt) in [(&absent, "QUEUED_ABSENT"), (&accepted, "QUEUED_ACCEPTED")] {
            rig.until(|r| input(r).contains(prompt)).await;
            complete(&mut rig, task).await;
        }
        passes(&mut rig, 3);
        let text = input(&rig);
        for prompt in ["QUEUED_ABSENT", "QUEUED_ACCEPTED"] {
            assert_eq!(text.matches(prompt).count(), 1, "{prompt}");
        }
        for (task, first) in [(&absent, &absent_attempt), (&accepted, &accepted_attempt)] {
            let all = attempts(&rig, task);
            assert_eq!(all.len(), 2, "{all:?}");
            assert_eq!(&all[0].0, first);
            assert_eq!(all[1].1.as_deref(), Some("started"));
        }
        // The removed tablet's task: no second attempt, never written.
        assert!(!text.contains("QUEUED_REMOVED"));
        assert_eq!(said(&rig, &removed), "cancelled (sender removed)");
        assert_eq!(attempts(&rig, &removed).len(), 1);
    });
}

/// Design I.6.3 (`rejected` → no side effect): an attempt whose receipt the
/// session host rejected `session closed` before the crash (the session
/// closed while it waited `accepted`), and host-work never saw it: at the
/// recovery the attempt ends `rejected`, never sent again, and its task waits
/// for its agent, `no agent running`. That agent there again, it runs, once.
#[test]
fn a_rejected_attempt_with_its_session_closed_waits_for_its_agent() {
    use crate::session_protocol::host::DETAIL_SESSION_CLOSED;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let running = phone_task(&mut rig, &phone, "GONE_RUNNING", start + 3 * HOUR);
        turn_journaled(&mut rig, &running, "GONE_RUNNING").await;
        let waiting = phone_task(&mut rig, &phone, "GONE_WAITING", start + 3 * HOUR);
        waits(&mut rig, &waiting, "agent working").await;
        let attempt = attempt_behind_the_turn(&mut rig, &waiting, "GONE_WAITING");
        let effects = rig.bridge.host.close_session(rig.sid.as_str(), false);
        rig.bridge.exec(
            effects,
            &mut Cx {
                client: &rig.app.astation_client,
                sessions: &mut rig.sessions,
            },
        );
        let receipt = rig.bridge.host.attempt_receipt(&attempt, &waiting).unwrap();
        assert_eq!(
            (receipt.state, receipt.detail.as_deref()),
            (wire::ReceiptState::Rejected, Some(DETAIL_SESSION_CLOSED))
        );
        let steps = restart(&mut rig, root, &os, false, true);
        assert_eq!(
            reconciled(&steps, &waiting).as_deref(),
            Some("delivered (no agent running)")
        );
        assert_eq!(
            attempts(&rig, &waiting),
            [(attempt.clone(), Some("rejected".into()))]
        );
        assert!(!rig.bridge.start_view().is_live(&attempt));
        rig.bridge.start_view().gates.open_own_station(ORIGIN);
        complete(&mut rig, &running).await;
        rig.until(|r| input(r).contains("GONE_WAITING")).await;
        complete(&mut rig, &waiting).await;
        assert_eq!(input(&rig).matches("GONE_WAITING").count(), 1);
        assert_eq!(attempts(&rig, &waiting).len(), 2);
    });
}

/// Design I.6.3, consuming the session host's reconciliation of the
/// adopted chat (R9.14 item 6, Task 16a), never deciding it again: a crash
/// after an attempt's `executing` and its turn's journaling, before
/// host-work ended the attempt. With its worker adopted, the attempt ends
/// `started` and the task is in its turn, reconnected to it, whose end
/// completes it, its prompt written once. With the worker gone, the attempt
/// ends `started` and the task is Paused, `needs a decision`.
#[test]
fn an_executing_attempt_is_reconnected_or_needs_a_decision() {
    use crate::session_protocol::host::DETAIL_AGENT_EXITED;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        passes(&mut rig, 2);
        let task = phone_task(&mut rig, &phone, "EXEC_RECONNECTED", start + 3 * HOUR);
        hold_host_work(&mut rig);
        let attempt = submitted_attempt(&mut rig, &task, "EXEC_RECONNECTED");
        rig.until(|r| r.bridge.host.recorded_turn(&attempt).is_some())
            .await;
        assert_eq!(
            rig.bridge
                .host
                .attempt_receipt(&attempt, &task)
                .unwrap()
                .state,
            wire::ReceiptState::Executing
        );
        assert_eq!(
            attempts(&rig, &task),
            [(attempt.clone(), None)],
            "live at the crash"
        );
        let steps = restart(&mut rig, root, &os, false, true);
        assert_eq!(reconciled(&steps, &task).as_deref(), Some("consumed"));
        assert_eq!(
            attempts(&rig, &task),
            [(attempt.clone(), Some("started".into()))]
        );
        assert!(!rig.bridge.start_view().is_live(&attempt));
        rig.bridge.start_view().gates.open_own_station(ORIGIN);
        complete(&mut rig, &task).await;
        passes(&mut rig, 3);
        assert_eq!(input(&rig).matches("EXEC_RECONNECTED").count(), 1);
        assert_eq!(attempts(&rig, &task).len(), 1);

        // The next one's worker is gone at the restart.
        let next = phone_task(&mut rig, &phone, "EXEC_EXITED", start + 3 * HOUR);
        hold_host_work(&mut rig);
        let attempt = submitted_attempt(&mut rig, &next, "EXEC_EXITED");
        rig.until(|r| r.bridge.host.recorded_turn(&attempt).is_some())
            .await;
        let steps = restart(&mut rig, root, &os, true, true);
        let receipt = rig.bridge.host.attempt_receipt(&attempt, &next).unwrap();
        assert_eq!(
            (receipt.state, receipt.detail.as_deref()),
            (
                wire::ReceiptState::OutcomeUnknown,
                Some(DETAIL_AGENT_EXITED)
            )
        );
        let paused = "paused (needs a decision)";
        assert_eq!(reconciled(&steps, &next).as_deref(), Some(paused));
        assert_eq!(said(&rig, &next), paused);
        assert_eq!(
            attempts(&rig, &next),
            [(attempt.clone(), Some("started".into()))]
        );
    });
}

/// designs/messages-and-tasks.md §10, I.6.2: the phone's removal commits
/// while its task waits for its gate, and the runtime goes before host-work's
/// pass sees it: at the start, before any gate, the task is Cancelled,
/// `sender removed`.
#[test]
fn a_waiting_task_of_a_removed_sender_is_cancelled_at_the_start() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, mut log) = delegated(&mut rig, root, &os, false);
        let task = phone_task(&mut rig, &phone, "REMOVED_QUEUED", start + 3 * HOUR);
        waits(&mut rig, &task, "host not ready").await;
        hold_host_work(&mut rig);
        let removal = log.remove("dev-phone");
        carry(&mut rig, &log, removal);
        assert_eq!(
            said(&rig, &task),
            "delivered (host not ready)",
            "host-work's pass never saw it"
        );
        restart(&mut rig, root, &os, false, true);
        assert_eq!(said(&rig, &task), "cancelled (sender removed)");
        passes(&mut rig, 3);
        assert!(!input(&rig).contains("REMOVED_QUEUED"));
        assert!(attempts(&rig, &task).is_empty());
    });
}

/// Host-work-v1 §11.6 ("Deadline comparisons"): a start compares expiries
/// with a fresh reading of the delegated clock. While the runtime was down
/// the boot-time counter moved 20 minutes and the wall clock went an hour
/// back: a waiting task and one whose turn is over, its reply's context
/// still publishing, both due at 10 minutes, are Cancelled, `expired`, though
/// the wall clock is before their expiry; one due in three hours waits on, and
/// the running turn goes on.
#[test]
fn expiries_are_compared_with_the_delegated_clock_at_the_start() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let publishing = phone_task(&mut rig, &phone, "DUE_PUBLISHING", start + 10 * MIN);
        run_awaiting(
            &mut rig,
            &publishing,
            "DUE_PUBLISHING",
            "DUE_PUBLISHING_REPLY",
        )
        .await;
        let running = phone_task(&mut rig, &phone, "DUE_RUNNING", start + 3 * HOUR);
        turn_journaled(&mut rig, &running, "DUE_RUNNING").await;
        let waiting = phone_task(&mut rig, &phone, "DUE_WAITING", start + 10 * MIN);
        let later = phone_task(&mut rig, &phone, "DUE_LATER", start + 3 * HOUR);
        for task in [&waiting, &later] {
            waits(&mut rig, task, "agent working").await;
        }
        os.pass(20 * MIN);
        os.0.lock().unwrap().wall_ms -= 80 * MIN;
        assert!(os.0.lock().unwrap().wall_ms < start + 10 * MIN);
        restart(&mut rig, root, &os, false, true);
        assert_eq!(said(&rig, &waiting), "cancelled (expired)");
        assert_eq!(said(&rig, &publishing), "cancelled (expired)");
        assert_eq!(said(&rig, &later), "delivered (agent working)");
        assert_eq!(said(&rig, &running), "working");
        rig.bridge.start_view().gates.open_own_station(ORIGIN);
        complete(&mut rig, &running).await;
        rig.until(|r| input(r).contains("DUE_LATER")).await;
        assert!(!input(&rig).contains("DUE_WAITING"));
    });
}

/// PR 10 (Task 21 review m8; design I.6.2 step 4): the control state the
/// feeds committed before a crash is read into the start view before the
/// start's recovery: the bot, revoked by a record applied while its task
/// waited for its gate, has that task Cancelled, `sender removed`, at the
/// start, and it never runs.
#[test]
fn the_stored_control_state_is_read_before_the_recovery() {
    use atem_client::control::ControlAction;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let s = with_bot(&mut rig, root, &os, start + 3 * HOUR);
        rig.bridge.start_view().gates = Gates::default();
        let task = bot_task(&mut rig, &s, "REVOKED_BEFORE_THE_CRASH", start + 2 * HOUR);
        waits(&mut rig, &task, "host not ready").await;
        commit_bot_records(
            &rig,
            &s.log,
            &[
                ControlAction::Cover,
                ControlAction::Revoke {
                    interrupt_running: false,
                },
            ],
        );
        restart(&mut rig, root, &os, false, true);
        assert_eq!(said(&rig, &task), "cancelled (sender removed)");
        assert!(rig.bridge.start_view().standings[BOT].revoked.is_some());
        rig.bridge.start_view().gates.open_own_station(ORIGIN);
        passes(&mut rig, 3);
        assert_eq!(said(&rig, &task), "cancelled (sender removed)");
        assert!(!input(&rig).contains("REVOKED_BEFORE_THE_CRASH"));
    });
}

/// Bindings §9 step 3 (ruling PR2b), PR 10's ruling: a part of the current
/// list's control state that doesn't read stops every remote task,
/// fail closed (`host not ready`, the gate open or not), never
/// an empty state in its place; once the store is repaired, the next start
/// runs it.
#[test]
fn a_control_state_that_doesnt_read_starts_no_delegated_task() {
    use crate::runtime::delegated::feeds::Feeds;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, false);
        let task = phone_task(&mut rig, &phone, "DAMAGED_CONTROLS", start + 3 * HOUR);
        waits(&mut rig, &task, "host not ready").await;
        let db = |rig: &LocalRig, sql: &str| {
            rig.bridge
                .work
                .store
                .as_ref()
                .unwrap()
                .db
                .execute(sql, [])
                .unwrap();
        };
        db(
            &rig,
            "INSERT INTO control_principals(principal,part) VALUES('service:svc-x','{damaged')",
        );
        restart(&mut rig, root, &os, false, true);
        assert!(matches!(rig.bridge.work.feeds, Feeds::Damaged));
        assert!(rig.bridge.start_view().controls_damaged);
        rig.bridge.start_view().gates.open_own_station(ORIGIN);
        passes(&mut rig, 5);
        assert_eq!(said(&rig, &task), "delivered (host not ready)");
        assert!(attempts(&rig, &task).is_empty());
        assert!(!input(&rig).contains("DAMAGED_CONTROLS"));

        // Repaired (the row removed), the next start runs it.
        db(
            &rig,
            "DELETE FROM control_principals WHERE principal='service:svc-x'",
        );
        restart(&mut rig, root, &os, false, true);
        assert!(matches!(rig.bridge.work.feeds, Feeds::Loaded(_)));
        assert!(!rig.bridge.start_view().controls_damaged);
        rig.bridge.start_view().gates.open_own_station(ORIGIN);
        rig.until(|r| input(r).contains("DAMAGED_CONTROLS")).await;
    });
}

/// Ruling T32b (Task 32 review I1): a damaged control state never reads as
/// a service no feed covers. The bot, covered and since revoked by records the
/// feeds committed, is refused `busy` while a part of the state doesn't
/// read: its `work_enqueue` stores nothing, and its queries of its own work
/// are refused while the owner still reads; a native's
/// task is still admitted, and waits, `host not ready`. Once
/// the store is repaired, after a restart, the bot is revoked.
#[test]
fn a_damaged_control_state_never_makes_a_service_v1() {
    use crate::runtime::delegated::feeds::Feeds;
    use atem_client::control::ControlAction;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let s = with_bot(&mut rig, root, &os, start + 3 * HOUR);
        let task = bot_task(&mut rig, &s, "BOT_BEFORE_THE_DAMAGE", start + HOUR);
        run_awaiting(
            &mut rig,
            &task,
            "BOT_BEFORE_THE_DAMAGE",
            "BOT_BEFORE_THE_DAMAGE_REPLY",
        )
        .await;
        commit_bot_records(
            &rig,
            &s.log,
            &[
                ControlAction::Cover,
                ControlAction::Revoke {
                    interrupt_running: false,
                },
            ],
        );
        let db = |rig: &LocalRig, sql: &str| {
            rig.bridge
                .work
                .store
                .as_ref()
                .unwrap()
                .db
                .execute(sql, [])
                .unwrap();
        };
        db(
            &rig,
            "INSERT INTO control_principals(principal,part) VALUES('service:svc-x','{damaged')",
        );
        restart(&mut rig, root, &os, false, true);
        assert!(matches!(rig.bridge.work.feeds, Feeds::Damaged));
        assert!(rig.bridge.controls_unchecked());
        let stored = |rig: &LocalRig, id: &str| {
            rig.bridge
                .work
                .store
                .as_ref()
                .unwrap()
                .work(id)
                .unwrap()
                .is_some()
        };

        // Its enqueue: `busy`, nothing stored.
        let req = phone_enqueue(&rig, "BOT_WHILE_DAMAGED");
        assert_eq!(ask_req(&mut rig, &s.bot, &req), busy());
        assert!(!stored(&rig, &enqueued(&req)));
        // Its own work: `busy`; the owner reads it.
        assert_eq!(ask(&mut rig, &s.bot, Q::Query(&task)), busy());
        assert_eq!(ask(&mut rig, &s.bot, Q::Reply(&task)), busy());
        assert_eq!(said(&rig, &task), "working");
        assert_eq!(
            status(ask(&mut rig, &s.mac, Q::Query(&task))).to_string(),
            "working"
        );
        // A native's task is admitted, and waits.
        let phone = phone_task(&mut rig, &s.phone, "PHONE_WHILE_DAMAGED", start + 2 * HOUR);
        rig.bridge.start_view().gates.open_own_station(ORIGIN);
        waits(&mut rig, &phone, "host not ready").await;

        // Repaired, the next start: read again, and revoked.
        db(
            &rig,
            "DELETE FROM control_principals WHERE principal='service:svc-x'",
        );
        restart(&mut rig, root, &os, false, true);
        assert!(matches!(rig.bridge.work.feeds, Feeds::Loaded(_)));
        assert!(!rig.bridge.controls_unchecked());
        assert!(rig.bridge.start_view().standings[BOT].revoked.is_some());
        assert_eq!(ask(&mut rig, &s.bot, Q::Query(&task)), forbidden());
    });
}

/// `work_interrupt` takes its caller rule on the grounds every request of a
/// remote sender has, so ruling T32b's guard holds for it too. While the
/// control state doesn't read, the bot (a covered service whose grant holds
/// `interrupt`) is answered `busy`, as for its other requests: never a
/// `forbidden` that might not stand. No Esc reaches its running turn.
#[test]
fn a_damaged_control_state_answers_a_services_interrupt_busy() {
    use crate::runtime::delegated::feeds::Feeds;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let s = with_bot_ops(
            &mut rig,
            root,
            &os,
            start + 3 * HOUR,
            &["interrupt", "message", "notify", "prompt", "stop", "view"],
        );
        let running = bot_task(&mut rig, &s, "BOT_IN_ITS_TURN", start + HOUR);
        rig.until(|r| input(r).contains("BOT_IN_ITS_TURN")).await;
        rig.bridge
            .work
            .store
            .as_ref()
            .unwrap()
            .db
            .execute(
                "INSERT INTO control_principals(principal,part) VALUES('service:svc-x','{damaged')",
                [],
            )
            .unwrap();
        restart(&mut rig, root, &os, false, true);
        assert!(matches!(rig.bridge.work.feeds, Feeds::Damaged));
        let escs = |rig: &LocalRig| input(rig).matches('\x1b').count();
        let before = escs(&rig);
        assert_eq!(ask(&mut rig, &s.bot, Q::Interrupt(&running)), busy());
        passes(&mut rig, 3);
        assert_eq!(escs(&rig), before, "no Esc");
    });
}
