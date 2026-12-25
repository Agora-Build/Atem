// Host senders' tasks and the device list's entries, in the bridge
// (designs/projects.md §6; host-work-v1 §11.6): the rig's host, its list
// naming this host, host B and the phone, and a project `build` holding
// this host and B with messaging on. These tests don't go through the
// mailbox: a host sender's task is the phone's task rewritten as B's (its
// admission frozen by `Admission::for_host`), as admission stores it.
// Included beside the other delegated tests, whose helpers and imports it
// shares.

use crate::runtime::delegated::DelegatedSender;
use crate::runtime::delegated::host_senders::{self, host_sender_permits};
use atem_client::membership::entry::Action as ListAction;

const HOST_B: &str = "host:host-b";

/// The rig as a host-sender host (see the file's head): the list behind
/// it and the phone (whose tasks are rewritten as B's).
struct HostSenders {
    log: TestLog,
    phone: Authority,
}

fn host_senders_host(rig: &mut LocalRig, root: &Path, os: &ManualOs) -> HostSenders {
    use crate::session_protocol::membership::r9log::secret;
    let mut log = TestLog::genesis("acct", &secret("delegated astation"));
    log.add_host("host", 1, &secret("delegated host"));
    log.add_native("dev-phone", &["control", "view"]);
    log.add_host("host-b", 1, &secret("host b"));
    let repos = Some(project_document().repos_hash());
    log.set_project_repos("build", &["host", "host-b"], true, repos);
    rig.pin(&root.join("profile"), &log, "delegated host");
    fresh_manual_clock(rig, os);
    rig.bridge.ensure_feeds();
    rig.bridge.start_view().gates.open_own_station(ORIGIN);
    let phone = resolve(
        &log,
        atem_client::channel::Principal::Native {
            device_id: "dev-phone".into(),
        },
    );
    HostSenders { log, phone }
}

/// Host B's task of `prompt` for `build`, its deadline `expires_at`,
/// admitted on the host's committed list now, on the rig's session: its id.
fn host_task(rig: &mut LocalRig, s: &HostSenders, prompt: &str, expires_at: u64) -> String {
    host_task_for(rig, s, "build", prompt, expires_at)
}

/// [`host_task`] for `project`.
fn host_task_for(
    rig: &mut LocalRig,
    s: &HostSenders,
    project: &str,
    prompt: &str,
    expires_at: u64,
) -> String {
    use atem_client::session::items::{Aim, Target};
    let project_id = crate::session_protocol::membership::r9log::project_id(project);
    let id = phone_task(rig, &s.phone, prompt, expires_at);
    let list = rig.bridge.membership.as_ref().unwrap().membership();
    let epoch = host_sender_permits(list, "host", "host-b", &project_id, None).unwrap();
    let admission = Admission::for_host(list, "host-b", epoch).unwrap();
    let store = rig.bridge.work.store.as_ref().unwrap();
    let mut r = store.work(&id).unwrap().unwrap();
    r.principal = HOST_B.into();
    r.delegated = admission;
    let aim = Aim::Project {
        project_id,
        repo: None,
        session: None,
    };
    r.task.target = Target::new(rig.bridge.work_host(), aim).unwrap();
    store.save_work(&r).unwrap();
    id
}

/// Host B's task runs (its turn journaled): its id.
async fn host_running(rig: &mut LocalRig, s: &HostSenders, prompt: &str, start: u64) -> String {
    let task = host_task(rig, s, prompt, start + HOUR);
    turn_journaled(rig, &task, prompt).await;
    task
}

/// The phone's task runs (its turn journaled), so B's tasks wait behind it:
/// its id.
async fn hs_phone_running(rig: &mut LocalRig, s: &HostSenders, prompt: &str, start: u64) -> String {
    let task = phone_task(rig, &s.phone, prompt, start + HOUR);
    turn_journaled(rig, &task, prompt).await;
    task
}

/// `action`, signed into `s.log` by the Mac (a native manager), carried to
/// the host.
fn sign_and_carry(rig: &mut LocalRig, s: &mut HostSenders, action: ListAction) {
    let entry = s.log.append(MAC, action);
    carry(rig, &s.log, entry);
}

/// `s.log`'s newest entry, carried to the host.
fn carry_newest(rig: &mut LocalRig, s: &HostSenders) {
    let entry = s.log.entries.last().unwrap().object().to_json();
    carry(rig, &s.log, entry);
}

/// A `project_set` of the project at `address` (its id the tests'
/// `project_id(address)`) with `hosts` and `messaging`, named `name`.
fn hs_project(address: &str, name: &str, hosts: &[&str], messaging: bool) -> ListAction {
    use crate::session_protocol::membership::r9log::project_id;
    atem_client::membership::project_set(
        atem_client::membership::Project {
            id: project_id(address),
            name: name.into(),
            address: address.into(),
            hosts: hosts.iter().map(|h| h.to_string()).collect(),
            messaging,
            repos_hash: None,
        },
        0,
    )
    .unwrap()
}

/// A `project_set` of `build` with `hosts` and `messaging`, named `name`.
fn hs_build(name: &str, hosts: &[&str], messaging: bool) -> ListAction {
    hs_project("build", name, hosts, messaging)
}

/// B leaves `build`: no project with messaging holds both hosts.
fn hs_left() -> ListAction {
    hs_build("build", &["host"], true)
}

/// `build` with both hosts and messaging on again, as before [`hs_left`].
fn hs_joined() -> ListAction {
    hs_build("build", &["host", "host-b"], true)
}

/// `build` renamed: both hosts and messaging as they were.
fn hs_renamed() -> ListAction {
    hs_build("Build", &["host", "host-b"], true)
}

/// `build` with messaging turned off.
fn hs_muted() -> ListAction {
    hs_build("build", &["host", "host-b"], false)
}

/// `build` renamed, this host alone in it.
fn hs_renamed_without_b() -> ListAction {
    hs_build("Build", &["host"], true)
}

/// `build` removed.
fn hs_removed() -> ListAction {
    use crate::session_protocol::membership::r9log::project_id;
    atem_client::membership::project_remove(&project_id("build"), 0).unwrap()
}

/// B removed from the device list.
fn hs_remove_host() -> ListAction {
    ListAction::RemoveHost {
        host_id: "host-b".into(),
    }
}

/// The one interrupt intent `task` has, for the device-list entry at
/// `seq` (`IntentReason::Revoke`, the entry's `seq` in decimal).
fn intent_of_entry(rig: &LocalRig, task: &str, seq: u64) {
    use crate::runtime::delegated::intents::IntentReason;
    let stored = intents(rig, task);
    let [intent] = stored.as_slice() else {
        panic!("one intent: {stored:?}");
    };
    assert_eq!(
        (intent.attempt_id.as_str(), &intent.reason),
        (
            stored_record(rig, task).status.receipt_id.as_str(),
            &IntentReason::Revoke {
                revocation: seq.to_string()
            }
        )
    );
}

/// Host-work's applied device-list `seq`.
fn applied(rig: &LocalRig) -> u64 {
    let genesis = rig
        .bridge
        .membership
        .as_ref()
        .unwrap()
        .membership()
        .genesis_hash();
    host_senders::applied_seq(&rig.bridge.work.store.as_ref().unwrap().db, &genesis).unwrap()
}

/// designs/messages-and-tasks.md §3: the agents a task's address leads to are
/// fixed the first time there are any, also while the start check would make
/// it wait (its gate closed): with several it ends at once. A sender whose
/// standing ends the task comes first.
#[test]
fn several_agents_end_a_task_that_would_wait() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let mut s = host_senders_host(&mut rig, root, &os);
        let phone = s.phone.clone();
        let one = rig.sid.clone();
        let other = start_session(&mut rig, root, &root.join("project")).await;
        for sid in [&one, &other] {
            rig.joins(sid).await;
        }
        rig.bridge.start_view().gates = Gates::default();
        let send = |rig: &mut LocalRig| {
            let req = build_enqueue(rig, None, "SEVERAL_AGENTS", start + HOUR);
            as_phone(rig, &phone, &req).unwrap();
            enqueued(&req)
        };
        let task = send(&mut rig);
        passes(&mut rig, 1);
        let mut ids = [one.to_string(), other.to_string()];
        ids.sort();
        let several = format!("several agents match: {}", ids.join(", "));
        assert_eq!(settled(&rig, &task), (WorkState::Cancelled, several));
        let task = send(&mut rig);
        let device_id = "dev-phone".into();
        sign_and_carry(&mut rig, &mut s, ListAction::Remove { device_id });
        passes(&mut rig, 1);
        assert_eq!(settled(&rig, &task), outcome(Event::Removed));
    });
}

/// designs/messages-and-tasks.md §3: the one agent an address led to is
/// recorded before its turn may start, and kept by the runtime started again,
/// with another agent in the project by then.
#[test]
fn a_restart_before_the_start_keeps_the_agent() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let s = host_senders_host(&mut rig, root, &os);
        let one = rig.sid.clone();
        rig.joins(&one).await;
        rig.bridge.start_view().gates = Gates::default();
        let req = build_enqueue(&rig, None, "KEPT_AGENT", start + HOUR);
        as_phone(&mut rig, &s.phone, &req).unwrap();
        let task = enqueued(&req);
        blocked(&mut rig, &task, details::REVOCATIONS_NOT_YET_CHECKED).await;
        let other = start_session(&mut rig, root, &root.join("project")).await;
        rig.joins(&other).await;
        restart(&mut rig, root, &os, false, false);
        for sid in [&one, &other] {
            rig.joins(sid).await;
        }
        rig.bridge.start_view().gates.open_own_station(ORIGIN);
        turn_journaled(&mut rig, &task, "KEPT_AGENT").await;
        assert_eq!(stored_record(&rig, &task).agent, Some(rig.agent()));
    });
}

/// designs/projects.md §6: `remove_host` of B, applied while B's tasks are
/// queued, waiting `accepted` and executing. Host-work's own pass (its
/// scheduling held, so nothing else acts) cancels the queued one, `sender
/// revoked`, in the transaction that moves its applied `seq` to the entry,
/// and writes an interrupt intent for the executing one (reason `revoke`,
/// the entry's `seq`); the one waiting `accepted` is withdrawn after the
/// commit and cancelled from that; the turn is interrupted once with host
/// authority and reads `turn interrupted`. A re-add (a new epoch) doesn't
/// bring the cancelled tasks back.
#[test]
fn a_remove_host_cancels_unstarted_tasks_and_interrupts_running_turns() {
    use crate::session_protocol::membership::r9log::secret;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let mut s = host_senders_host(&mut rig, root, &os);
        let running = host_running(&mut rig, &s, "HS_REMOVE_RUNNING", start).await;
        let queued = host_task(&mut rig, &s, "HS_REMOVE_QUEUED", start + HOUR);
        let accepted = host_task(&mut rig, &s, "HS_REMOVE_ACCEPTED", start + HOUR);
        for task in [&queued, &accepted] {
            blocked(&mut rig, task, BEHIND).await;
        }
        let attempt = attempt_behind_the_turn(&mut rig, &accepted, "HS_REMOVE_ACCEPTED");
        let before = applied(&rig);
        hold_host_work(&mut rig);
        sign_and_carry(&mut rig, &mut s, hs_remove_host());
        let removal = s.log.log.head().seq;
        assert_eq!(applied(&rig), before, "the commit alone writes nothing");
        ticks(&mut rig, 1);
        assert_eq!(applied(&rig), removal);
        assert_eq!(settled(&rig, &queued), outcome(Event::Removed));
        assert!(intents(&rig, &queued).is_empty());
        intent_of_entry(&rig, &running, removal);
        ticks(&mut rig, 1);
        assert_eq!(settled(&rig, &accepted), outcome(Event::Removed));
        let receipt = rig
            .bridge
            .host
            .attempt_receipt(&attempt, &accepted)
            .unwrap();
        assert_eq!(
            (receipt.state, receipt.detail.as_deref()),
            (
                wire::ReceiptState::Rejected,
                Some(details::WITHDRAWN_BY_THE_HOST)
            )
        );
        // A re-add: a new epoch, nothing comes back.
        s.log.add_host("host-b", 2, &secret("host b again"));
        carry_newest(&mut rig, &s);
        ticks(&mut rig, 1);
        assert_eq!(applied(&rig), s.log.log.head().seq);
        for task in [&queued, &accepted] {
            assert_eq!(settled(&rig, task), outcome(Event::Removed));
        }
        rig.bridge.work.scheduled = Instant::now();
        passes(&mut rig, 2);
        escs_delivered(&mut rig, 1).await;
        settle(&mut rig).await;
        passes(&mut rig, 3);
        assert_eq!(escs(&rig), 1, "once per turn");
        turn_interrupted(&mut rig, &running).await;
        rig.until(|r| settled(r, &running).0 != WorkState::Submitted)
            .await;
        let text = input(&rig);
        assert!(!text.contains("HS_REMOVE_QUEUED") && !text.contains("HS_REMOVE_ACCEPTED"));
    });
}

/// designs/projects.md §6: B leaving `build` fails B's unstarted task
/// (`sender's authorization narrowed`), interrupts its running turn (an
/// intent for the entry's `seq`) and leaves its completed task alone; B
/// back in the project changes nothing for what failed, and a task
/// admitted then is covered; `messaging` turned off fails that one the
/// same way, and the project's removal the one after it.
#[test]
fn leaving_the_project_fails_unstarted_tasks_and_interrupts_running_turns() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let mut s = host_senders_host(&mut rig, root, &os);
        let done = host_running(&mut rig, &s, "HS_LEFT_DONE", start).await;
        complete(&mut rig, &done).await;
        let running = host_running(&mut rig, &s, "HS_LEFT_RUNNING", start).await;
        let queued = host_task(&mut rig, &s, "HS_LEFT_QUEUED", start + HOUR);
        blocked(&mut rig, &queued, BEHIND).await;
        hold_host_work(&mut rig);
        sign_and_carry(&mut rig, &mut s, hs_left());
        let left = s.log.log.head().seq;
        ticks(&mut rig, 1);
        assert_eq!(settled(&rig, &queued), outcome(Event::Narrowed));
        assert_eq!(settled(&rig, &done).0, WorkState::Completed);
        assert!(intents(&rig, &done).is_empty());
        intent_of_entry(&rig, &running, left);
        // Back in the project: what failed stays failed, a new task is
        // covered.
        sign_and_carry(&mut rig, &mut s, hs_joined());
        let next = host_task(&mut rig, &s, "HS_LEFT_NEXT", start + HOUR);
        ticks(&mut rig, 1);
        assert_eq!(settled(&rig, &queued), outcome(Event::Narrowed));
        assert_eq!(settled(&rig, &next).0, WorkState::Queued);
        sign_and_carry(&mut rig, &mut s, hs_muted());
        ticks(&mut rig, 1);
        assert_eq!(settled(&rig, &next), outcome(Event::Narrowed));
        sign_and_carry(&mut rig, &mut s, hs_joined());
        let last = host_task(&mut rig, &s, "HS_LEFT_LAST", start + HOUR);
        sign_and_carry(&mut rig, &mut s, hs_removed());
        ticks(&mut rig, 1);
        assert_eq!(settled(&rig, &last), outcome(Event::Narrowed));
        assert_eq!(settled(&rig, &done).0, WorkState::Completed);
        assert_eq!(applied(&rig), s.log.log.head().seq);
        // The running turn is interrupted once.
        rig.bridge.work.scheduled = Instant::now();
        passes(&mut rig, 2);
        escs_delivered(&mut rig, 1).await;
        settle(&mut rig).await;
        passes(&mut rig, 3);
        assert_eq!(escs(&rig), 1, "once per turn");
        turn_interrupted(&mut rig, &running).await;
        rig.until(|r| settled(r, &running).0 != WorkState::Submitted)
            .await;
    });
}

/// designs/messages-and-tasks.md §10: a task this host sent to an address on
/// itself follows the rule another host's does, also while it runs. A project
/// entry that keeps `messaging` on and this host in it changes nothing;
/// `messaging` off fails the task not started and interrupts the running turn.
#[test]
fn messaging_off_stops_this_hosts_own_tasks() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let mut s = host_senders_host(&mut rig, root, &os);
        let sid = rig.sid.clone();
        rig.joins(&sid).await;
        let [running, queued] = ["OWN_RUNNING", "OWN_QUEUED"].map(|prompt| {
            let request = crate::runtime::collab::SendRequest {
                text: prompt.into(),
                expires_ms: HOUR,
                ..send_request("build/host")
            };
            let sent = rig.bridge.collab_send(None, request, &rig.sessions);
            sent.unwrap()
        });
        turn_journaled(&mut rig, &running, "OWN_RUNNING").await;
        blocked(&mut rig, &queued, BEHIND).await;
        hold_host_work(&mut rig);
        sign_and_carry(&mut rig, &mut s, hs_renamed_without_b());
        ticks(&mut rig, 1);
        assert_eq!(settled(&rig, &queued).0, WorkState::Blocked);
        assert!(intents(&rig, &running).is_empty());
        sign_and_carry(&mut rig, &mut s, hs_muted());
        ticks(&mut rig, 1);
        assert_eq!(settled(&rig, &queued), outcome(Event::Narrowed));
        intent_of_entry(&rig, &running, s.log.log.head().seq);
        rig.bridge.work.scheduled = Instant::now();
        passes(&mut rig, 2);
        escs_delivered(&mut rig, 1).await;
        turn_interrupted(&mut rig, &running).await;
        rig.until(|r| settled(r, &running).0 == WorkState::Failed)
            .await;
        assert_eq!(settled(&rig, &running).1, "turn interrupted");
    });
}

/// A newer `add_host` of B (re-verification, no removal) changes nothing:
/// B's queued task stays queued and runs, and a task admitted after it
/// records the same membership epoch.
#[test]
fn a_new_key_changes_nothing() {
    use crate::session_protocol::membership::r9log::secret;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let mut s = host_senders_host(&mut rig, root, &os);
        let running = hs_phone_running(&mut rig, &s, "HS_NEW_KEY_RUNNING", start).await;
        let queued = host_task(&mut rig, &s, "HS_NEW_KEY_QUEUED", start + HOUR);
        blocked(&mut rig, &queued, BEHIND).await;
        let epoch = s.log.log.host_membership_epoch("host-b").unwrap();
        s.log.add_host("host-b", 2, &secret("host b re-verified"));
        carry_newest(&mut rig, &s);
        passes(&mut rig, 2);
        assert_eq!(applied(&rig), s.log.log.head().seq);
        let after = host_task(&mut rig, &s, "HS_NEW_KEY_AFTER", start + HOUR);
        assert_eq!(
            stored_record(&rig, &after).delegated.sender,
            DelegatedSender::Host {
                host_id: "host-b".into(),
                epoch,
            }
        );
        complete(&mut rig, &running).await;
        rig.until(|r| input(r).contains("HS_NEW_KEY_QUEUED")).await;
        assert!(intents(&rig, &queued).is_empty());
    });
}

/// "Crash safety": a `remove_host` of B committed in the device list, and
/// the runtime killed before host-work wrote its effects. The next start
/// replays them from host-work's applied `seq` before its recovery: the
/// queued task is cancelled, and the running one's intent is written in
/// time for the recovery's interrupt-intent step, which carries it out.
/// Nothing is written twice.
#[test]
fn a_crash_between_an_entry_and_its_effects_is_replayed_at_the_start() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let mut s = host_senders_host(&mut rig, root, &os);
        let running = host_running(&mut rig, &s, "HS_CRASH_RUNNING", start).await;
        let queued = host_task(&mut rig, &s, "HS_CRASH_QUEUED", start + HOUR);
        blocked(&mut rig, &queued, BEHIND).await;
        let before = applied(&rig);
        // Committed in the device list; no pass of host-work's runs.
        sign_and_carry(&mut rig, &mut s, hs_remove_host());
        assert_eq!(applied(&rig), before);
        assert!(intents(&rig, &running).is_empty());
        let steps = restart(&mut rig, root, &os, false, true);
        assert_eq!(applied(&rig), s.log.log.head().seq);
        assert_eq!(settled(&rig, &queued), outcome(Event::Removed));
        assert_eq!(intents(&rig, &running).len(), 1);
        let carried = steps.iter().find_map(|step| match step {
            RecoveryStep::PendingIntents(tasks) => Some(tasks.clone()),
            _ => None,
        });
        assert_eq!(carried, Some(vec![running.clone()]));
        // Applied again from the same `seq`: nothing new.
        let store = rig.bridge.work.store.as_ref().unwrap();
        let list = rig.bridge.membership.as_ref().unwrap().membership();
        let tx = store.immediate().unwrap();
        let again = host_senders::list_effects(store, &tx, list, "host", before).unwrap();
        tx.commit().unwrap();
        assert!(
            again.iter().all(|f| !matches!(
                f,
                crate::runtime::delegated::effects::Followup::Intents { .. }
            )),
            "{again:?}"
        );
        assert_eq!(intents(&rig, &running).len(), 1);
        assert_eq!(settled(&rig, &queued), outcome(Event::Removed));
    });
}

/// A transaction that doesn't commit leaves nothing: neither the effects
/// nor the applied `seq` (they commit together).
#[test]
fn the_effects_and_the_applied_seq_commit_together() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let mut s = host_senders_host(&mut rig, root, &os);
        let queued = host_task(&mut rig, &s, "HS_TX_QUEUED", start + HOUR);
        hold_host_work(&mut rig);
        ticks(&mut rig, 1);
        let before = applied(&rig);
        let genesis = s.log.log.genesis_hash();
        sign_and_carry(&mut rig, &mut s, hs_remove_host());
        {
            let store = rig.bridge.work.store.as_ref().unwrap();
            let list = rig.bridge.membership.as_ref().unwrap().membership();
            let tx = store.immediate().unwrap();
            host_senders::list_effects(store, &tx, list, "host", before).unwrap();
            host_senders::set_applied_seq(&tx, &genesis, list.head().seq).unwrap();
            drop(tx);
        }
        assert_eq!(applied(&rig), before);
        assert_ne!(settled(&rig, &queued), outcome(Event::Removed));
        ticks(&mut rig, 1);
        assert_eq!(applied(&rig), s.log.log.head().seq);
        assert_eq!(settled(&rig, &queued), outcome(Event::Removed));
    });
}

thread_local! {
    /// The statements this thread ran on a traced store.
    static HS_TRACED: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

fn hs_traced(sql: &str) {
    HS_TRACED.with(|t| t.borrow_mut().push(sql.to_string()));
}

/// A pass where the device list didn't move runs no statement on
/// host-work's applied `seq`'s row: the head its effects were written to
/// is kept in memory.
#[test]
fn a_pass_with_the_list_unmoved_reads_no_applied_seq() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let mut s = host_senders_host(&mut rig, root, &os);
        hold_host_work(&mut rig);
        sign_and_carry(&mut rig, &mut s, hs_left());
        ticks(&mut rig, 1);
        assert_eq!(applied(&rig), s.log.log.head().seq);
        rig.bridge
            .work
            .store
            .as_mut()
            .unwrap()
            .db
            .trace(Some(hs_traced));
        HS_TRACED.with(|t| t.borrow_mut().clear());
        ticks(&mut rig, 3);
        rig.bridge.work.store.as_mut().unwrap().db.trace(None);
        let reads: Vec<String> = HS_TRACED.with(|t| {
            t.borrow()
                .iter()
                .filter(|sql| sql.contains("host_senders_applied"))
                .cloned()
                .collect()
        });
        assert!(reads.is_empty(), "{reads:?}");
    });
}

// ── Project entries judged per entry; replay ──

/// The owner's decision (2026-11-22; host-work-v1 §11.6): project entries
/// are judged per entry, each on the device list as of its `seq`. B
/// leaving `build` and joining it again, reaching host-work's pass
/// together, fail B's queued task at the first entry, `sender's
/// authorization narrowed`, and it stays failed: neither the second entry
/// nor a later one revives it, and it never runs.
#[test]
fn leaving_and_joining_again_in_one_catch_up_fails_the_task() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let mut s = host_senders_host(&mut rig, root, &os);
        let queued = host_task(&mut rig, &s, "HS_RESTORED_QUEUED", start + HOUR);
        hold_host_work(&mut rig);
        ticks(&mut rig, 1);
        sign_and_carry(&mut rig, &mut s, hs_left());
        sign_and_carry(&mut rig, &mut s, hs_joined());
        ticks(&mut rig, 1);
        assert_eq!(applied(&rig), s.log.log.head().seq);
        assert_eq!(settled(&rig, &queued), outcome(Event::Narrowed));
        sign_and_carry(&mut rig, &mut s, hs_renamed());
        ticks(&mut rig, 1);
        assert_eq!(settled(&rig, &queued), outcome(Event::Narrowed));
        rig.bridge.work.scheduled = Instant::now();
        passes(&mut rig, 3);
        assert_eq!(settled(&rig, &queued), outcome(Event::Narrowed));
        assert!(!input(&rig).contains("HS_RESTORED_QUEUED"));
    });
}

/// As [`leaving_and_joining_again_in_one_catch_up_fails_the_task`], for
/// `messaging` turned off and on again, and for a `project_remove`, whose
/// project another one of both hosts doesn't stand in for.
#[test]
fn messaging_off_and_on_or_a_removal_and_a_new_project_fail_the_task() {
    type Change = fn(&mut HostSenders, &mut LocalRig);
    let cases: [(&str, &str, Change); 2] = [
        ("messaging off, then on", "build", |s, rig| {
            sign_and_carry(rig, s, hs_muted());
            sign_and_carry(rig, s, hs_joined());
        }),
        ("a removal, then a new project", "rebuild", |s, rig| {
            sign_and_carry(rig, s, hs_removed());
            s.log.set_project("rebuild", &["host", "host-b"], true);
            carry_newest(rig, s);
        }),
    ];
    for (what, covers, change) in cases {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let start = host_now().wall_ms;
            let os = ManualOs::at(start);
            let mut s = host_senders_host(&mut rig, root, &os);
            let queued = host_task(&mut rig, &s, "HS_RESET_QUEUED", start + HOUR);
            hold_host_work(&mut rig);
            ticks(&mut rig, 1);
            change(&mut s, &mut rig);
            ticks(&mut rig, 1);
            assert_eq!(applied(&rig), s.log.log.head().seq, "{what}");
            assert_eq!(settled(&rig, &queued), outcome(Event::Narrowed), "{what}");
            // Covered again at the head: a task admitted now starts.
            let next = host_task_for(&mut rig, &s, covers, "HS_RESET_NEXT", start + HOUR);
            ticks(&mut rig, 1);
            assert_eq!(settled(&rig, &queued), outcome(Event::Narrowed), "{what}");
            assert_eq!(settled(&rig, &next).0, WorkState::Queued, "{what}");
        });
    }
}

/// Per entry, a project entry that leaves both hosts in the task's project,
/// its messaging on, stops nothing: `build` renamed, another project of the
/// two made. B's task runs.
#[test]
fn an_entry_that_still_lets_the_sender_message_stops_nothing() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let mut s = host_senders_host(&mut rig, root, &os);
        let queued = host_task(&mut rig, &s, "HS_STILL_COVERED", start + HOUR);
        hold_host_work(&mut rig);
        ticks(&mut rig, 1);
        sign_and_carry(&mut rig, &mut s, hs_renamed());
        ticks(&mut rig, 1);
        assert_eq!(applied(&rig), s.log.log.head().seq);
        assert_eq!(settled(&rig, &queued).0, WorkState::Queued, "a rename");
        s.log.set_project("docs", &["host", "host-b"], true);
        carry_newest(&mut rig, &s);
        ticks(&mut rig, 1);
        assert_eq!(applied(&rig), s.log.log.head().seq);
        assert_eq!(settled(&rig, &queued).0, WorkState::Queued, "another one");
        rig.bridge.work.scheduled = Instant::now();
        rig.until(|r| input(r).contains("HS_STILL_COVERED")).await;
    });
}

/// Per entry, a task is judged only on the entries after the device list
/// it was admitted on (`Admission::device_list_seq`): one admitted after B
/// left `build` and joined it again, before host-work's pass wrote those
/// entries' effects, was judged on a list that had both, and runs.
#[test]
fn a_task_admitted_after_the_entries_is_not_judged_on_them() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let mut s = host_senders_host(&mut rig, root, &os);
        hold_host_work(&mut rig);
        ticks(&mut rig, 1);
        let before = applied(&rig);
        sign_and_carry(&mut rig, &mut s, hs_left());
        sign_and_carry(&mut rig, &mut s, hs_joined());
        assert_eq!(applied(&rig), before);
        let after = host_task(&mut rig, &s, "HS_ADMITTED_AFTER", start + HOUR);
        ticks(&mut rig, 1);
        assert_eq!(applied(&rig), s.log.log.head().seq);
        assert_eq!(settled(&rig, &after).0, WorkState::Queued);
        rig.bridge.work.scheduled = Instant::now();
        rig.until(|r| input(r).contains("HS_ADMITTED_AFTER")).await;
    });
}

/// No start crosses an entry whose effects aren't written (the owner's
/// decision, 2026-11-22: no start may cross a missing stop): once B left
/// `build` and joined it again, the start check (`may_start`,
/// which the dispatch and the session host's check at `executing` both
/// ask; the latter in `the_effects_gates_withdrawal_at_executing_is_not_counted`)
/// holds B's task, `device list update pending`, until host-work's pass
/// wrote their effects, which fail it; the committed head alone, which
/// covers it again, never lets it start.
#[test]
fn no_start_crosses_an_entry_whose_effects_arent_written() {
    use crate::runtime::delegated::start::{StartTask, may_start};
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let mut s = host_senders_host(&mut rig, root, &os);
        let queued = host_task(&mut rig, &s, "HS_NO_CROSSING", start + HOUR);
        hold_host_work(&mut rig);
        ticks(&mut rig, 1);
        // The view as a scheduling pass leaves it.
        rig.bridge.refresh_start_view();
        let check = |rig: &LocalRig| {
            let task = StartTask::of(&stored_record(rig, &queued));
            let view = rig.bridge.start_view();
            may_start(&view, &task, view.now_d_ms)
        };
        assert_eq!(check(&rig), Ok(()));
        sign_and_carry(&mut rig, &mut s, hs_left());
        sign_and_carry(&mut rig, &mut s, hs_joined());
        assert_eq!(check(&rig), Err(Event::EffectsPending));
        ticks(&mut rig, 1);
        assert_eq!(settled(&rig, &queued), outcome(Event::Narrowed));
        // Written: a task admitted now starts.
        let next = host_task(&mut rig, &s, "HS_AFTER_CROSSING", start + HOUR);
        let task = StartTask::of(&stored_record(&rig, &next));
        let view = rig.bridge.start_view();
        assert_eq!(may_start(&view, &task, view.now_d_ms), Ok(()));
    });
}

/// Per entry, a live attempt is withdrawn: B's task whose attempt waits
/// `accepted` behind the phone's turn, reached by B leaving `build` (its
/// joining again follows in the same catch-up), is withdrawn after the
/// commit and fails from that; the phone's turn goes on.
#[test]
fn a_live_attempt_is_withdrawn_when_its_sender_leaves_the_project() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let mut s = host_senders_host(&mut rig, root, &os);
        let running = hs_phone_running(&mut rig, &s, "HS_LIVE_RUNNING", start).await;
        let accepted = host_task(&mut rig, &s, "HS_LIVE_ACCEPTED", start + HOUR);
        blocked(&mut rig, &accepted, BEHIND).await;
        let attempt = attempt_behind_the_turn(&mut rig, &accepted, "HS_LIVE_ACCEPTED");
        hold_host_work(&mut rig);
        sign_and_carry(&mut rig, &mut s, hs_left());
        sign_and_carry(&mut rig, &mut s, hs_joined());
        ticks(&mut rig, 1);
        assert_eq!(applied(&rig), s.log.log.head().seq);
        ticks(&mut rig, 1);
        assert_eq!(settled(&rig, &accepted), outcome(Event::Narrowed));
        let receipt = rig
            .bridge
            .host
            .attempt_receipt(&attempt, &accepted)
            .unwrap();
        assert_eq!(
            (receipt.state, receipt.detail.as_deref()),
            (
                wire::ReceiptState::Rejected,
                Some(details::WITHDRAWN_BY_THE_HOST)
            )
        );
        assert_eq!(settled(&rig, &running).0, WorkState::Submitted);
        assert!(intents(&rig, &running).is_empty());
        rig.bridge.work.scheduled = Instant::now();
        complete(&mut rig, &running).await;
        passes(&mut rig, 3);
        assert_eq!(settled(&rig, &accepted), outcome(Event::Narrowed));
        assert!(!input(&rig).contains("HS_LIVE_ACCEPTED"));
        assert_eq!(escs(&rig), 0);
    });
}

/// B leaving the project and B's removal in one catch-up, in both orders
/// (the owner's decision, 2026-11-22): a task's first stop, in `seq`
/// order, is its outcome. B's queued task and its task whose attempt waits
/// `accepted` (withdrawn after the commit, settled from that) take the
/// first entry's; the phone's turn goes on.
#[test]
fn leaving_and_a_removal_in_one_catch_up_the_first_stop_wins() {
    let cases: [(&str, bool, Event); 2] = [
        ("leaving first", true, Event::Narrowed),
        ("the removal first", false, Event::Removed),
    ];
    for (what, leaving_first, event) in cases {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let start = host_now().wall_ms;
            let os = ManualOs::at(start);
            let mut s = host_senders_host(&mut rig, root, &os);
            let running = hs_phone_running(&mut rig, &s, "HS_BOTH_RUNNING", start).await;
            let queued = host_task(&mut rig, &s, "HS_BOTH_QUEUED", start + HOUR);
            let accepted = host_task(&mut rig, &s, "HS_BOTH_ACCEPTED", start + HOUR);
            for task in [&queued, &accepted] {
                blocked(&mut rig, task, BEHIND).await;
            }
            let attempt = attempt_behind_the_turn(&mut rig, &accepted, "HS_BOTH_ACCEPTED");
            hold_host_work(&mut rig);
            if leaving_first {
                sign_and_carry(&mut rig, &mut s, hs_left());
                sign_and_carry(&mut rig, &mut s, hs_remove_host());
            } else {
                // A removed host leaves every project with its removal.
                sign_and_carry(&mut rig, &mut s, hs_remove_host());
                sign_and_carry(&mut rig, &mut s, hs_renamed_without_b());
            }
            ticks(&mut rig, 1);
            assert_eq!(applied(&rig), s.log.log.head().seq, "{what}");
            assert_eq!(settled(&rig, &queued), outcome(event), "{what}");
            ticks(&mut rig, 1);
            assert_eq!(settled(&rig, &accepted), outcome(event), "{what}");
            let receipt = rig
                .bridge
                .host
                .attempt_receipt(&attempt, &accepted)
                .unwrap();
            assert_eq!(
                (receipt.state, receipt.detail.as_deref()),
                (
                    wire::ReceiptState::Rejected,
                    Some(details::WITHDRAWN_BY_THE_HOST)
                ),
                "{what}"
            );
            assert_eq!(settled(&rig, &running).0, WorkState::Submitted, "{what}");
        });
    }
}

/// Per entry, at a bounded cost: a catch-up of several project entries
/// reads the active tasks once (at its first project entry), the device
/// list as of each entry built on one pass over the log, nothing verified
/// again; each entry stops what the list as of it no longer covers (here
/// the first leaving, so the later ones reach nothing).
#[test]
fn a_catch_up_of_project_entries_reads_the_active_tasks_once() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let mut s = host_senders_host(&mut rig, root, &os);
        let queued = host_task(&mut rig, &s, "HS_ONE_READ", start + HOUR);
        hold_host_work(&mut rig);
        ticks(&mut rig, 1);
        let before = applied(&rig);
        for _ in 0..3 {
            sign_and_carry(&mut rig, &mut s, hs_left());
            sign_and_carry(&mut rig, &mut s, hs_joined());
        }
        rig.bridge
            .work
            .store
            .as_mut()
            .unwrap()
            .db
            .trace(Some(hs_traced));
        HS_TRACED.with(|t| t.borrow_mut().clear());
        {
            let store = rig.bridge.work.store.as_ref().unwrap();
            let list = rig.bridge.membership.as_ref().unwrap().membership();
            let tx = store.immediate().unwrap();
            host_senders::list_effects(store, &tx, list, "host", before).unwrap();
            tx.commit().unwrap();
        }
        rig.bridge.work.store.as_mut().unwrap().db.trace(None);
        let reads = HS_TRACED.with(|t| {
            t.borrow()
                .iter()
                .filter(|sql| {
                    sql.contains("SELECT id,record FROM work WHERE state IN")
                        && !sql.contains("json_extract")
                })
                .count()
        });
        assert_eq!(reads, 1);
        assert_eq!(settled(&rig, &queued), outcome(Event::Narrowed));
    });
}

/// "Crash safety", per entry: B leaving `build` and joining it again
/// committed in the device list, the runtime killed before host-work wrote
/// their effects. The next start replays them from host-work's applied
/// `seq`, entry by entry, before the recovery: B's queued task fails at
/// the first. Applied again from the same `seq`, nothing is written to it
/// and nothing is asked; a later entry doesn't revive it.
#[test]
fn leaving_and_joining_again_replayed_after_a_crash_stop_the_task_once() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let mut s = host_senders_host(&mut rig, root, &os);
        let queued = host_task(&mut rig, &s, "HS_REPLAY_RESTORED", start + HOUR);
        hold_host_work(&mut rig);
        ticks(&mut rig, 1);
        let before = applied(&rig);
        sign_and_carry(&mut rig, &mut s, hs_left());
        sign_and_carry(&mut rig, &mut s, hs_joined());
        assert_eq!(applied(&rig), before);
        let steps = restart(&mut rig, root, &os, false, true);
        assert_eq!(applied(&rig), s.log.log.head().seq);
        assert_eq!(settled(&rig, &queued), outcome(Event::Narrowed));
        assert!(
            !reconciled_at_recovery(&steps, &queued),
            "settled by the replay, before the recovery"
        );
        let stored = serde_json::to_value(stored_record(&rig, &queued)).unwrap();
        rig.bridge
            .work
            .store
            .as_mut()
            .unwrap()
            .db
            .trace(Some(hs_traced));
        HS_TRACED.with(|t| t.borrow_mut().clear());
        let again = {
            let store = rig.bridge.work.store.as_ref().unwrap();
            let list = rig.bridge.membership.as_ref().unwrap().membership();
            let tx = store.immediate().unwrap();
            let again = host_senders::list_effects(store, &tx, list, "host", before).unwrap();
            tx.commit().unwrap();
            again
        };
        rig.bridge.work.store.as_mut().unwrap().db.trace(None);
        assert!(again.is_empty(), "{again:?}");
        let writes: Vec<String> = HS_TRACED.with(|t| {
            t.borrow()
                .iter()
                .filter(|sql| sql.contains("UPDATE work") || sql.contains("INSERT INTO work"))
                .cloned()
                .collect()
        });
        assert!(writes.is_empty(), "{writes:?}");
        assert_eq!(
            serde_json::to_value(stored_record(&rig, &queued)).unwrap(),
            stored
        );
        sign_and_carry(&mut rig, &mut s, hs_renamed());
        ticks(&mut rig, 1);
        assert_eq!(applied(&rig), s.log.log.head().seq);
        assert_eq!(settled(&rig, &queued), outcome(Event::Narrowed));
    });
}

/// The recovery step a task was settled in, if any (its `Reconcile` list).
fn reconciled_at_recovery(steps: &[RecoveryStep], task: &str) -> bool {
    steps.iter().any(|step| match step {
        RecoveryStep::Reconcile(tasks) => tasks.iter().any(|t| t.task_id == task),
        _ => false,
    })
}

/// "Crash safety", for every entry that ends a sender's messaging: B
/// leaving the project, `messaging` turned off, the project's removal and
/// a `remove_host`, each committed in the device list with the runtime
/// killed before host-work wrote its effects: the next start replays them
/// from host-work's applied `seq`, before the recovery (which then finds
/// the tasks settled already).
#[test]
fn every_entry_kind_is_replayed_after_a_crash() {
    type Case = (&'static str, fn() -> ListAction, Event);
    let cases: [Case; 4] = [
        ("leaving the project", hs_left, Event::Narrowed),
        ("messaging off", hs_muted, Event::Narrowed),
        ("the project's removal", hs_removed, Event::Narrowed),
        ("a removal", hs_remove_host, Event::Removed),
    ];
    for (what, change, event) in cases {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let start = host_now().wall_ms;
            let os = ManualOs::at(start);
            let mut s = host_senders_host(&mut rig, root, &os);
            let queued = host_task(&mut rig, &s, "HS_REPLAY_QUEUED", start + HOUR);
            hold_host_work(&mut rig);
            ticks(&mut rig, 1);
            let before = applied(&rig);
            sign_and_carry(&mut rig, &mut s, change());
            assert_eq!(applied(&rig), before, "{what}");
            let steps = restart(&mut rig, root, &os, false, true);
            assert_eq!(applied(&rig), s.log.log.head().seq, "{what}");
            assert_eq!(settled(&rig, &queued), outcome(event), "{what}");
            assert!(
                !reconciled_at_recovery(&steps, &queued),
                "{what}: settled by the replay, before the recovery"
            );
        });
    }
}

/// "Admitted before": applying an older removal leaves the sender's tasks
/// admitted after its re-add alone.
#[test]
fn a_replay_leaves_tasks_admitted_after_a_re_add() {
    use crate::session_protocol::membership::r9log::secret;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let mut s = host_senders_host(&mut rig, root, &os);
        let before_removal = host_task(&mut rig, &s, "HS_BEFORE_REMOVAL", start + HOUR);
        hold_host_work(&mut rig);
        ticks(&mut rig, 1);
        // A removal and a re-add (the project holding it again) committed,
        // host-work's pass not run yet: a task admitted after the re-add,
        // then the pass.
        sign_and_carry(&mut rig, &mut s, hs_remove_host());
        s.log.add_host("host-b", 2, &secret("host b re-added"));
        carry_newest(&mut rig, &s);
        sign_and_carry(&mut rig, &mut s, hs_joined());
        let after_re_add = host_task(&mut rig, &s, "HS_AFTER_RE_ADD", start + HOUR);
        ticks(&mut rig, 1);
        assert_eq!(applied(&rig), s.log.log.head().seq);
        assert_eq!(settled(&rig, &after_re_add).0, WorkState::Queued);
        assert!(intents(&rig, &after_re_add).is_empty());
        // The earlier one, admitted before the removal, is cancelled.
        assert_eq!(settled(&rig, &before_removal), outcome(Event::Removed));
        // Host-work's scheduling back: the task admitted after the re-add
        // runs.
        rig.bridge.work.scheduled = Instant::now();
        rig.until(|r| input(r).contains("HS_AFTER_RE_ADD")).await;
        assert!(!input(&rig).contains("HS_BEFORE_REMOVAL"));
    });
}

/// A `host_senders_applied` row naming another device list is damage (a
/// store is one identity's, its list's): host senders' pass refuses it as
/// a receipt-database fault, writing nothing, never restarting the count.
#[test]
fn another_lists_applied_seq_is_a_fault() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let mut s = host_senders_host(&mut rig, root, &os);
        let queued = host_task(&mut rig, &s, "HS_OTHER_LIST", start + HOUR);
        {
            let store = rig.bridge.work.store.as_ref().unwrap();
            let tx = store.immediate().unwrap();
            let other = atem_client::encoding::Hash32([9; 32]);
            host_senders::set_applied_seq(&tx, &other, 1).unwrap();
            tx.commit().unwrap();
        }
        sign_and_carry(&mut rig, &mut s, hs_remove_host());
        hold_host_work(&mut rig);
        ticks(&mut rig, 1);
        assert!(rig.bridge.work.error, "a receipt-database fault");
        assert_ne!(settled(&rig, &queued), outcome(Event::Removed));
        let genesis = s.log.log.genesis_hash();
        assert!(
            host_senders::applied_seq(&rig.bridge.work.store.as_ref().unwrap().db, &genesis)
                .is_err()
        );
    });
}

// ── Fix round 1: a live attempt's stop is durable (review H1, L1) ──

/// What comes between host-work's device-list effects' commit and their
/// followup (the withdrawal of a live attempt), in review H1's cases.
#[derive(Clone, Copy, Debug)]
enum HsLoss {
    /// The runtime is killed: the followup was in memory only.
    Crash,
    /// The session journal halts: the withdrawal waits for the restart.
    HaltedJournal,
    /// A receipt-database fault: the followups are dropped until the
    /// restart.
    StoreFault,
}

/// Review H1 (the reviewer's probe, made a test), in each way the
/// withdrawal asked after the commit can be lost: B leaving `build` and
/// joining it again (or leaving it and being removed) reach B's task whose
/// attempt waits `accepted` behind a turn; host-work's pass commits their
/// effects, the applied `seq` at the head, and then the runtime is killed,
/// its session journal halts, or its receipt database fails, before the
/// withdrawal. The stop was written with the effects
/// (`WorkRecord::list_stop`: the first stopping entry's event and `seq`),
/// so after the restart the recovery settles the task with it, though the
/// head covers it again (or shows the later removal), and its prompt never
/// reaches the agent.
#[test]
fn a_live_attempts_stop_survives_what_comes_after_the_commit() {
    let cases: [(HsLoss, bool, Event); 4] = [
        (HsLoss::Crash, false, Event::Narrowed),
        (HsLoss::HaltedJournal, false, Event::Narrowed),
        (HsLoss::StoreFault, false, Event::Narrowed),
        (HsLoss::Crash, true, Event::Narrowed),
    ];
    for (loss, removal, event) in cases {
        local_test(async |root| {
            let what = format!("{loss:?}, removal after: {removal}");
            let mut rig = LocalRig::new(root).await;
            let start = host_now().wall_ms;
            let os = ManualOs::at(start);
            let mut s = host_senders_host(&mut rig, root, &os);
            let running = hs_phone_running(&mut rig, &s, "HS_H1_RUNNING", start).await;
            let accepted = host_task(&mut rig, &s, "HS_H1_ACCEPTED", start + HOUR);
            blocked(&mut rig, &accepted, BEHIND).await;
            attempt_behind_the_turn(&mut rig, &accepted, "HS_H1_ACCEPTED");
            hold_host_work(&mut rig);
            sign_and_carry(&mut rig, &mut s, hs_left());
            if removal {
                sign_and_carry(&mut rig, &mut s, hs_remove_host());
            } else {
                sign_and_carry(&mut rig, &mut s, hs_joined());
            }
            match loss {
                HsLoss::Crash => {}
                HsLoss::HaltedJournal => {
                    rig.bridge.host.journal_mut().fail_append_of(1, false);
                    let effects = rig.bridge.host.fence_principal("service:other", 0);
                    rig.bridge.exec(
                        effects,
                        &mut Cx {
                            client: &rig.app.astation_client,
                            sessions: &mut rig.sessions,
                        },
                    );
                    assert!(rig.bridge.host.journal_halted(), "{what}");
                }
                HsLoss::StoreFault => {}
            }
            rig.bridge.host_senders_pass();
            assert_eq!(applied(&rig), s.log.log.head().seq, "{what}");
            assert!(
                rig.bridge.work.followups.iter().any(|f| matches!(
                    f,
                    crate::runtime::delegated::effects::Followup::Withdraw {
                        then: Event::Narrowed,
                        ..
                    }
                )),
                "{what}: {:?}",
                rig.bridge.work.followups
            );
            match loss {
                HsLoss::Crash => {}
                HsLoss::HaltedJournal => ticks(&mut rig, 2),
                HsLoss::StoreFault => {
                    rig.bridge.work_fail();
                    ticks(&mut rig, 2);
                }
            }
            assert_ne!(settled(&rig, &accepted), outcome(event), "{what}: not yet");
            restart(&mut rig, root, &os, false, true);
            rig.bridge.start_view().gates.open_own_station(ORIGIN);
            complete(&mut rig, &running).await;
            passes(&mut rig, 5);
            assert_eq!(settled(&rig, &accepted), outcome(event), "{what}");
            assert!(!input(&rig).contains("HS_H1_ACCEPTED"), "{what}: never ran");
        });
    }
}

/// Review H1, the start check: once a stop is on the record, the start
/// check refuses the task with it first, whatever the head says, here
/// with host-work's effects written and the head covering the task again.
#[test]
fn the_start_check_refuses_a_task_its_list_stop_names() {
    use crate::runtime::delegated::start::{StartTask, may_start};
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let mut s = host_senders_host(&mut rig, root, &os);
        let running = hs_phone_running(&mut rig, &s, "HS_H1_TURN", start).await;
        let accepted = host_task(&mut rig, &s, "HS_H1_CHECK", start + HOUR);
        blocked(&mut rig, &accepted, BEHIND).await;
        let attempt = attempt_behind_the_turn(&mut rig, &accepted, "HS_H1_CHECK");
        hold_host_work(&mut rig);
        sign_and_carry(&mut rig, &mut s, hs_left());
        sign_and_carry(&mut rig, &mut s, hs_joined());
        rig.bridge.host_senders_pass();
        rig.bridge.refresh_start_view();
        let task = StartTask::of(&stored_record(&rig, &accepted));
        {
            let view = rig.bridge.start_view();
            assert_eq!(
                may_start(&view, &task, view.now_d_ms),
                Err(Event::Narrowed),
                "the record's stop, first"
            );
            // The attempt registered before the stop: the view's copy says
            // so too, so the session host's check at `executing` refuses it.
            let live = view.live_task(&attempt).unwrap().clone();
            assert_eq!(live.list_stop, Some(Event::Narrowed));
            assert_eq!(may_start(&view, &live, view.now_d_ms), Err(Event::Narrowed));
        }
        // The withdrawal asked after the commit lost: the dispatch settles
        // the task from the record's stop all the same.
        rig.bridge.work.followups.clear();
        rig.bridge.work.scheduled = Instant::now();
        complete(&mut rig, &running).await;
        passes(&mut rig, 3);
        assert_eq!(settled(&rig, &accepted), outcome(Event::Narrowed));
        assert_eq!(attempts(&rig, &accepted)[0].0, attempt);
        assert!(!input(&rig).contains("HS_H1_CHECK"), "never ran");
    });
}

/// Review L1: an entry committed earlier in the tick than host-work's pass
/// (the start view's applied `seq` behind its head) makes the start check
/// wait (`Event::EffectsPending`, `device list update pending`); an
/// attempt that reaches `executing` meanwhile is withdrawn, and that
/// withdrawal isn't counted toward the attempt limit (design I.6.4, as a
/// hold's): the task waits, then runs once the effects are written.
#[test]
fn the_effects_gates_withdrawal_at_executing_is_not_counted() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let s = host_senders_host(&mut rig, root, &os);
        let running = hs_phone_running(&mut rig, &s, "HS_L1_RUNNING", start).await;
        let accepted = host_task(&mut rig, &s, "HS_L1_ACCEPTED", start + HOUR);
        blocked(&mut rig, &accepted, BEHIND).await;
        let attempt = attempt_behind_the_turn(&mut rig, &accepted, "HS_L1_ACCEPTED");
        let (genesis, head) = (s.log.log.genesis_hash(), s.log.log.head().seq);
        rig.bridge.start_view().host_applied = Some((genesis, head - 1));
        complete(&mut rig, &running).await;
        rig.until(|r| {
            attempts(r, &accepted)
                .first()
                .is_some_and(|a| a.1.is_some())
        })
        .await;
        assert_eq!(
            attempts(&rig, &accepted)[0],
            (attempt, Some("withdrawn".to_string()), false),
            "withdrawn, not counted"
        );
        rig.until(|r| settled(r, &accepted) == outcome(Event::EffectsPending))
            .await;
        rig.bridge.start_view().host_applied = Some((genesis, head));
        rig.until(|r| input(r).contains("HS_L1_ACCEPTED")).await;
    });
}
