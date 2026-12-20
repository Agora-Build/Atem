// The delegated dispatch in the bridge (design I.4.2, I.4.3, I.6.4;
// host-work-v1 §11.6): the rig's host with a pinned device list, a phone
// (a native member) as the delegated sender, the fake agent, and the
// delegated clock on a manual OS. Included into the host-work bridge's
// local tests (`include!`), beside the rig they share.

use crate::runtime::delegated::SenderStanding;
use crate::runtime::delegated::attempts::MAX_ATTEMPTS;
use crate::runtime::delegated::start::Event;
use crate::runtime::host_clock::os::{OsReading, Synced};
use crate::runtime::test_hooks::HostFeatures;
use crate::session_protocol::membership::r9log::{MAC, TestLog, auth};
use crate::session_protocol::r9::envelope::{self, Event as Envelope9, Transport};
use atem_client::connect::{Connector, Identity};
use std::sync::Mutex;

const ORIGIN: &str = "https://station-dev.agora.build";
const PHONE: &str = "member:dev-phone";

/// The OS the delegated clock reads: synchronized, one boot, the wall
/// clock and boot-time counter as the test sets them.
#[derive(Clone)]
struct ManualOs(Arc<Mutex<OsReading>>);

impl ManualOs {
    fn at(wall_ms: u64) -> ManualOs {
        ManualOs(Arc::new(Mutex::new(OsReading {
            wall_ms,
            boot_ns: 1_000_000_000_000,
            boot_id: "boot-manual".into(),
            machine: [7; 16],
            timens_boot_ns: 0,
            synced: Synced::Yes,
        })))
    }

    /// Time passes on it: the wall clock and the boot-time counter.
    fn pass(&self, ms: u64) {
        let mut r = self.0.lock().unwrap();
        r.wall_ms += ms;
        r.boot_ns += ms * 1_000_000;
    }
}

/// The delegated clock on `os`'s readings, beside the rig's store.
fn manual_clock(rig: &mut LocalRig, os: &ManualOs) {
    let reading = os.0.clone();
    let store = rig.bridge.work.store.as_ref().unwrap();
    rig.bridge.work.clock = Some(crate::runtime::host_clock::HostClock::with_readings(
        store,
        move || Some(reading.lock().unwrap().clone()),
    ));
}

/// The rig as a delegated host: `host.delegated` on, the phone pinned with
/// route `rm`, the delegated clock on `os`, and with `gate` the host's own
/// Station's gate open (as its feed sync and fetch make it, stood in for
/// here; otherwise only the phone's own caught-up channel opens it). The
/// phone's authority, and the list.
fn delegated(rig: &mut LocalRig, root: &Path, os: &ManualOs, gate: bool) -> (Authority, TestLog) {
    // On before the list opens: its deferral is kept on disk then.
    rig.bridge.features = HostFeatures::parse("host.delegated").unwrap();
    let (log, phone) = pin_phone_log(rig, root);
    manual_clock(rig, os);
    // The control feeds load as at a runtime's first pass, before any
    // request: what a test sets in the view later stands for records
    // they committed.
    rig.bridge.ensure_feeds();
    if gate {
        rig.bridge.start_view().gates.open_own_station(ORIGIN);
    }
    (phone, log)
}

/// The phone enqueues `prompt`: the task's id.
fn enqueue(rig: &mut LocalRig, phone: &Authority, prompt: &str) -> String {
    let req = phone_enqueue(rig, prompt);
    as_phone(rig, phone, &req).unwrap();
    enqueued(&req)
}

/// What the fake agent was given, in order.
fn input(rig: &LocalRig) -> String {
    std::fs::read_to_string(rig.fake.join("input")).unwrap_or_default()
}

/// `n` scheduling passes (no wall-time margin: each forces one, and a
/// reading of the delegated clock with it).
fn passes(rig: &mut LocalRig, n: usize) {
    for _ in 0..n {
        for s in rig.sessions.values_mut() {
            s.pump();
        }
        rig.bridge.work.scheduled = Instant::now();
        rig.bridge.work.read_due = Instant::now();
        rig.bridge.tick(&mut rig.app, &mut rig.sessions, false);
    }
}

/// The task's attempts: (id, end, counted), in order.
fn attempts(rig: &LocalRig, task_id: &str) -> Vec<(String, Option<String>, bool)> {
    let db = &rig.bridge.work.store.as_ref().unwrap().db;
    let mut q = db
        .prepare(r#"SELECT attempt_id,"end",counted FROM attempts WHERE task_id=?1 ORDER BY n"#)
        .unwrap();
    q.query_map([task_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// The turn the fake agent runs ends: its task completes with its answer
/// (a `work_enqueue` task, designs/task-results.md §1.4), or awaits its
/// result (a message's).
async fn complete(rig: &mut LocalRig, task: &str) {
    std::fs::write(rig.fake.join("complete"), "").unwrap();
    rig.until(|r| {
        let state = stored_record(r, task).status.state;
        let ended = if stored_record(r, task).is_task() {
            WorkState::Completed
        } else {
            WorkState::AwaitingResult
        };
        state == ended
    })
    .await;
}

/// A local task (stage 1) on the rig's session, run to its turn's end, and
/// the lease it took given back (local input wins, so the next task finds
/// the session free).
async fn local_task_runs(rig: &mut LocalRig, text: &str) {
    let mut message = rig.message();
    message.text = text.into();
    rig.publish(&message);
    rig.until(|r| input(r).contains(text)).await;
    std::fs::write(rig.fake.join("complete"), "").unwrap();
    rig.until(|r| r.work(&message).status.state == WorkState::AwaitingResult)
        .await;
    rig.bridge
        .local_input(
            &rig.sid,
            vec![],
            &rig.app.astation_client,
            &mut rig.sessions,
        )
        .unwrap();
}

/// Design I.4.2, session-v1 R9.14 items 1 to 3: a delegated task is
/// submitted under the session host's `host-work` principal, on its
/// internal attachment (which takes the lease with the prompt), as a fresh
/// attempt whose id is the task's `receipt_id` now; the receipt carries the
/// task and the sender; the chat's acceptance journals the turn (the normal
/// dispatch), and the task follows the receipt to its turn's end (`completed`). The
/// attempt ended `started`: never submitted again.
#[test]
fn delegated_task_dispatches_under_host_work_with_provenance() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let req = phone_enqueue(&rig, "DELEGATED_TASK_PROMPT");
        let task = enqueued(&req);
        let ResultBody::Work { work } = as_phone(&mut rig, &phone, &req).unwrap() else {
            panic!("a work result");
        };
        rig.until(|r| input(r).contains("DELEGATED_TASK_PROMPT"))
            .await;
        let record = stored_record(&rig, &task);
        let attempt = record.status.receipt_id.clone();
        assert_ne!(attempt, work.receipt_id, "an attempt's own id");
        assert!(wire::is_uuid_v4(&attempt));
        let receipt = rig
            .bridge
            .host
            .attempt_receipt(&attempt, &task)
            .expect("host-work's receipt of the attempt");
        assert_eq!(receipt.task_id.as_deref(), Some(task.as_str()));
        assert_eq!(receipt.sender.as_deref(), Some(PHONE));
        assert_eq!(receipt.kind, wire::ReceiptKind::Prompt);
        let host_work = rig.bridge.host_work_attachment().unwrap().to_string();
        assert_eq!(
            rig.bridge.host.lease_holder(rig.sid.as_str()),
            Some(host_work.as_str()),
            "host-work holds the lease for the turn"
        );
        rig.until(|r| r.bridge.host.recorded_turn(&attempt).is_some())
            .await;
        // Framed: Atem's lines carry a tag this prompt drew.
        assert!(input(&rig).contains("[atem "), "{}", input(&rig));
        complete(&mut rig, &task).await;
        assert_eq!(
            rig.bridge
                .host
                .attempt_receipt(&attempt, &task)
                .unwrap()
                .state,
            wire::ReceiptState::Completed
        );
        assert_eq!(
            attempts(&rig, &task),
            [(attempt.clone(), Some("started".into()), true)]
        );
        passes(&mut rig, 3);
        assert_eq!(input(&rig).matches("DELEGATED_TASK_PROMPT").count(), 1);
        assert_eq!(attempts(&rig, &task).len(), 1);
        // The lease goes once the turn ended.
        assert_eq!(rig.bridge.host.lease_holder(rig.sid.as_str()), None);
    });
}

/// Design I.4.3 ("The sender's channel and online status are not
/// conditions"), VII.A test 1: the phone has no channel at all (never had
/// one in this run); its first task runs, ends, and its next one then
/// starts and ends too.
#[test]
fn sender_offline_task_runs() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        assert!(rig.bridge.r9.attachments().is_empty(), "no channel");
        let first = enqueue(&mut rig, &phone, "OFFLINE_FIRST");
        let second = enqueue(&mut rig, &phone, "OFFLINE_SECOND");
        rig.until(|r| input(r).contains("OFFLINE_FIRST")).await;
        assert_eq!(
            stored_record(&rig, &second).status.detail,
            "waiting for an earlier task on this session"
        );
        complete(&mut rig, &first).await;
        rig.until(|r| input(r).contains("OFFLINE_SECOND")).await;
        complete(&mut rig, &second).await;
        let text = input(&rig);
        assert!(text.find("OFFLINE_FIRST") < text.find("OFFLINE_SECOND"));
    });
}

/// Condition 2a (design I.4.3): a halted session journal alone (the
/// device list usable) leaves a delegated task `blocked` until the
/// restart, `journal halted; restart Atem`; it is never failed, and no
/// attempt is made.
#[test]
fn a_halted_journal_alone_blocks() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let (phone, _) = delegated(&mut rig, root, &os, true);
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
        let task = enqueue(&mut rig, &phone, "HALTED_PROMPT");
        passes(&mut rig, 5);
        let record = stored_record(&rig, &task);
        assert_eq!(
            record.status.state,
            WorkState::Blocked,
            "{}",
            record.status.detail
        );
        assert_eq!(record.status.detail, details::JOURNAL_HALTED);
        assert!(attempts(&rig, &task).is_empty());
        assert!(!input(&rig).contains("HALTED_PROMPT"));
    });
}

/// §11.6 ("Waiting doesn't hold the session"), VII.A test 5: a delegated
/// task blocked for a closed gate, a hold or a deferred device-list entry
/// lets later tasks of other senders, a local one here, run on its session;
/// once nothing stops it, it runs.
#[test]
fn paused_gate_and_deferred_blocked_tasks_dont_hold_the_session() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let (phone, _) = delegated(&mut rig, root, &os, false);
        let task = enqueue(&mut rig, &phone, "WAITING_DELEGATED");
        let blocked = |rig: &LocalRig, detail: &str| {
            let r = stored_record(rig, &task);
            r.status.state == WorkState::Blocked && r.status.detail == detail
        };
        // The gate closed (no feed, no channel of the phone).
        rig.until(|r| blocked(r, details::REVOCATIONS_NOT_YET_CHECKED))
            .await;
        local_task_runs(&mut rig, "LOCAL_PAST_THE_GATE").await;
        // Held (a `hold` record, as the feeds will apply one).
        rig.bridge.start_view().gates.open_own_station(ORIGIN);
        rig.bridge.start_view().standings.insert(
            PHONE.into(),
            SenderStanding {
                held: true,
                ..SenderStanding::default()
            },
        );
        rig.until(|r| blocked(r, details::PAUSED)).await;
        local_task_runs(&mut rig, "LOCAL_PAST_THE_HOLD").await;
        // A deferred device-list entry (its own test carries a real one).
        rig.bridge.start_view().standings.clear();
        rig.bridge.start_view().list.as_mut().unwrap().deferred =
            Some(crate::session_protocol::membership::DeferredStop {
                seq: 99,
                until_ms: u64::MAX,
                on: None,
            });
        rig.until(|r| blocked(r, details::DEVICE_LIST_UPDATE_PENDING))
            .await;
        local_task_runs(&mut rig, "LOCAL_PAST_THE_DEFERRAL").await;
        assert!(attempts(&rig, &task).is_empty(), "never attempted");
        // Nothing stops it: it runs.
        rig.bridge.start_view().list.as_mut().unwrap().deferred = None;
        rig.until(|r| input(r).contains("WAITING_DELEGATED")).await;
        complete(&mut rig, &task).await;
    });
}

/// §11.6 ("One sender's tasks keep their order"): while the phone's first
/// task waits without holding the session (its gate closed), the phone's
/// later task waits behind it with the same detail and a local task passes
/// both; once the gate opens, the first runs, then the second.
#[test]
fn one_senders_tasks_keep_their_order() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let (phone, _) = delegated(&mut rig, root, &os, false);
        let first = enqueue(&mut rig, &phone, "ORDER_FIRST");
        let second = enqueue(&mut rig, &phone, "ORDER_SECOND");
        rig.until(|r| {
            [&first, &second]
                .iter()
                .all(|t| stored_record(r, t).status.detail == details::REVOCATIONS_NOT_YET_CHECKED)
        })
        .await;
        local_task_runs(&mut rig, "LOCAL_PAST_BOTH").await;
        rig.bridge.start_view().gates.open_own_station(ORIGIN);
        rig.until(|r| input(r).contains("ORDER_FIRST")).await;
        assert!(!input(&rig).contains("ORDER_SECOND"));
        assert_eq!(
            stored_record(&rig, &second).status.detail,
            "waiting for an earlier task on this session"
        );
        complete(&mut rig, &first).await;
        rig.until(|r| input(r).contains("ORDER_SECOND")).await;
        let text = input(&rig);
        assert!(text.find("LOCAL_PAST_BOTH") < text.find("ORDER_FIRST"));
        assert!(text.find("ORDER_FIRST") < text.find("ORDER_SECOND"));
        complete(&mut rig, &second).await;
    });
}

// ── The phone's own r9 channel, through the bridge's engine ──

/// The rig's link up for r9 as a routed relay link would be (no Astation
/// session on it), so the bridge's engine admits channels. Its Station
/// tells no native mailbox ([`no_native_mailbox`]), as one that doesn't
/// announce it does: natives' gate as before native mail (a native's
/// caught-up channel opens it alone).
fn r9_link_up(rig: &mut LocalRig) {
    rig.app.astation_routed = true;
    rig.app.astation_link_gen = 7;
    passes(rig, 1);
    assert_eq!(rig.bridge.r9_link, Some(7));
    no_native_mailbox(rig);
}

/// The rig's Station link tells whether it announces this host's native
/// mailbox (designs/offline-tasks.md §3.7), as a routed link's Station
/// does: this host's announcement on the link's socket (its route proof's
/// `ok`), then the Station's `heads` after it, twice (the first may have
/// crossed the announcement), carrying `native` (`(mailbox_id, head)`), or
/// none. Only the link's reader takes them (no feed is announced).
fn station_tells_native(rig: &mut LocalRig, native: Option<(&str, u64)>) {
    use crate::session_protocol::r9::route::RouteContact;
    // No Station link without the control feeds.
    if rig.bridge.station.is_none() {
        return;
    }
    rig.app
        .astation_client
        .route_contact_for_test(RouteContact {
            station_seen: true,
            proofs: 1,
            announced: 1,
            announced_proof: 1,
            retirements: 1,
            announced_retirements: 1,
        });
    passes(rig, 1);
    station_heads(rig, native);
}

/// The Station's `heads` at the rig's device-list head, carrying `native`
/// (`(mailbox_id, head)`) or no native mailbox.
fn native_heads_text(rig: &LocalRig, native: Option<(&str, u64)>) -> String {
    let membership = rig.bridge.membership.as_ref().unwrap().head();
    atem_client::control::HeadsWithMailbox {
        heads: atem_client::control::Heads {
            feeds: Vec::new(),
            membership,
        },
        mailbox: None,
        native_mailbox: native.map(|(id, head)| atem_client::control::MailboxHead {
            mailbox_id: id.into(),
            head,
        }),
    }
    .to_json()
    .unwrap()
    .to_string()
}

/// The Station's `heads` on the rig's Station link, twice, carrying
/// `native` (`(mailbox_id, head)`) or no native mailbox, read by the link's
/// reader only; then a pass.
fn station_heads(rig: &mut LocalRig, native: Option<(&str, u64)>) {
    let heads = native_heads_text(rig, native);
    for _ in 0..2 {
        rig.bridge
            .station
            .as_mut()
            .unwrap()
            .receive(&heads, None, None);
    }
    passes(rig, 1);
}

/// [`station_tells_native`] with none.
fn no_native_mailbox(rig: &mut LocalRig) {
    station_tells_native(rig, None);
}

/// An envelope from the router (the relay) to the bridge's engine.
fn envelope_in(rig: &mut LocalRig, text: &str) {
    let text = text.to_string();
    let effects = rig.bridge.r9_call(|r9, parts| r9.on_envelope(&text, parts));
    rig.bridge.r9_exec(
        effects,
        &mut Cx {
            client: &rig.app.astation_client,
            sessions: &mut rig.sessions,
        },
    );
}

/// The engine's frames for `handle` since the last call (the link takes
/// nothing on its own here: there is no socket).
fn frames_for(rig: &mut LocalRig, handle: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    rig.bridge.r9.flush(&mut |text, _| {
        out.push(text);
        true
    });
    out.into_iter()
        .filter_map(|text| match envelope::parse(&text).unwrap() {
            Envelope9::Frame { channel, frame } if channel == handle => Some(frame),
            _ => None,
        })
        .collect()
}

/// `device`'s channel `handle`, its `hello` carrying `log`'s suffix (the
/// shared client core on its side): the attached client.
fn channel(
    rig: &mut LocalRig,
    log: &TestLog,
    handle: &str,
    device: &str,
) -> atem_client::connect::Attached {
    rig.bridge.r9.reset_init_limiter();
    envelope_in(rig, &envelope::open(handle, Transport::Relay));
    let identity = Identity::native(device, auth(device));
    let (connecting, init) = Connector::new("host").start(&log.log, 1).unwrap();
    envelope_in(rig, &envelope::frame(handle, &init));
    let accept = frames_for(rig, handle).remove(0);
    let (welcoming, finish) = connecting
        .on_accept(&accept, &log.log, &log.keys, &identity, 1)
        .unwrap();
    envelope_in(rig, &envelope::frame(handle, &finish));
    let welcome = frames_for(rig, handle).remove(0);
    welcoming.on_frame(&welcome, &log.log, 1).unwrap()
}

/// VII.A test 20, design I.5.8 ("Native senders"): with no Station gate
/// open (this version's: no feeds), the phone's task runs once the phone
/// holds a channel whose `hello` carriage brought the host up to its own
/// head; with that channel closed, its next task waits (`revocations not
/// yet checked`, the session free), and runs again once it reconnects.
#[test]
fn native_passes_the_gate_with_a_caught_up_channel() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let (phone, log) = delegated(&mut rig, root, &os, false);
        r9_link_up(&mut rig);
        let first = enqueue(&mut rig, &phone, "CAUGHT_UP_FIRST");
        rig.until(|r| {
            stored_record(r, &first).status.detail == details::REVOCATIONS_NOT_YET_CHECKED
        })
        .await;
        let _channel = channel(&mut rig, &log, "ph-1", "dev-phone");
        assert!(
            rig.bridge.r9.native_caught_up(
                PHONE,
                log.log
                    .member("dev-phone")
                    .unwrap()
                    .member
                    .auth_key
                    .as_bytes()
            )
        );
        rig.until(|r| input(r).contains("CAUGHT_UP_FIRST")).await;
        complete(&mut rig, &first).await;
        // The channel closes: the gate with it.
        envelope_in(&mut rig, &envelope::close("ph-1", None));
        let second = enqueue(&mut rig, &phone, "CAUGHT_UP_SECOND");
        rig.until(|r| {
            stored_record(r, &second).status.detail == details::REVOCATIONS_NOT_YET_CHECKED
        })
        .await;
        local_task_runs(&mut rig, "LOCAL_WHILE_THE_GATE_IS_CLOSED").await;
        assert!(attempts(&rig, &second).is_empty());
        let _again = channel(&mut rig, &log, "ph-2", "dev-phone");
        rig.until(|r| input(r).contains("CAUGHT_UP_SECOND")).await;
        complete(&mut rig, &second).await;
    });
}

/// designs/offline-tasks.md §3.7 in the dispatch: with a native mailbox
/// announced on the live link and not read to its head, the phone's
/// caught-up channel no longer opens its gate alone: its channel-sent task
/// waits `waiting for the Station's mailbox`, never attempted, and a local
/// task passes it (it doesn't hold the session); once the native mailbox
/// is read to its head, it runs.
#[test]
fn a_natives_channel_task_waits_for_the_stations_mailbox() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let (phone, log) = delegated(&mut rig, root, &os, false);
        r9_link_up(&mut rig);
        station_tells_native(&mut rig, Some((NM_MAILBOX, 0)));
        let _channel = channel(&mut rig, &log, "ph-1", "dev-phone");
        let task = enqueue(&mut rig, &phone, "MAILBOX_WAITS");
        rig.until(|r| {
            let status = stored_record(r, &task).status;
            status.state == WorkState::Blocked
                && status.detail == details::WAITING_FOR_THE_STATIONS_MAILBOX
        })
        .await;
        local_task_runs(&mut rig, "LOCAL_PAST_THE_MAILBOX").await;
        assert!(attempts(&rig, &task).is_empty(), "never attempted");
        assert!(!input(&rig).contains("MAILBOX_WAITS"));
        // The native mailbox read to its head: it runs.
        let (syncs, _) = mb_out(&mut rig);
        mb_receive(&mut rig, &mb_page(&syncs[0], 0, &[]));
        rig.until(|r| input(r).contains("MAILBOX_WAITS")).await;
        complete(&mut rig, &task).await;
    });
}

/// designs/offline-tasks.md §3.7: an attempt the start check withdraws for
/// the native mailbox's part counts toward the attempt limit, as one for a
/// closed gate does (design I.6.4); the task waits again, and runs once
/// nothing holds it.
#[test]
fn a_withdrawal_for_the_stations_mailbox_is_counted() {
    use crate::runtime::delegated::gate::NativeMail;
    use crate::runtime::delegated::start::StartTask;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let task = enqueue(&mut rig, &phone, "WITHDRAWN_FOR_THE_MAILBOX");
        rig.bridge.sync_host_work(&mut Cx {
            client: &rig.app.astation_client,
            sessions: &mut rig.sessions,
        });
        let att = rig.bridge.host_work_attachment().unwrap().to_string();
        rig.bridge.take_reading();
        rig.bridge.refresh_start_view();
        let a = {
            let store = rig.bridge.work.store.as_ref().unwrap();
            let tx = store.immediate().unwrap();
            let a = store.new_attempt(&tx, &task).unwrap();
            tx.commit().unwrap();
            a
        };
        // The native mailbox's part closes between the dispatch and the
        // start.
        rig.bridge
            .start_view()
            .gates
            .set_native_mail(NativeMail::Closed, BTreeSet::new());
        let record = stored_record(&rig, &task);
        rig.bridge
            .start_view()
            .register(&a.attempt_id, StartTask::of(&record).unwrap());
        let (binding, _) = rig
            .bridge
            .host
            .binding_for_work(&att, &record.task.target)
            .unwrap();
        let data = json!({"v": 1, "op": "submit", "id": uuid::Uuid::new_v4().to_string(),
            "binding": binding, "request_id": a.attempt_id, "kind": "prompt",
            "payload": {"text": "x"}, "acquire": true});
        let effects = rig.bridge.host.submit_host_work(
            &att,
            data,
            crate::session_protocol::host::Provenance {
                task_id: task.clone(),
                sender: PHONE.into(),
            },
        );
        rig.bridge.exec(
            effects,
            &mut Cx {
                client: &rig.app.astation_client,
                sessions: &mut rig.sessions,
            },
        );
        assert_eq!(
            rig.bridge.start_view().refused(&a.attempt_id),
            Some(Event::MailboxClosed)
        );
        // The next passes read the part again (no Station link: nothing to
        // wait for): the withdrawal counted, the task runs.
        rig.until(|r| input(r).contains("WITHDRAWN_FOR_THE_MAILBOX"))
            .await;
        assert_eq!(
            attempts(&rig, &task)[0],
            (a.attempt_id.clone(), Some("withdrawn".into()), true)
        );
        complete(&mut rig, &task).await;
    });
}

/// The rig's link up as Astation's authenticated link (`local`: its
/// `:8080` link, else the relay identity link), not routed, on socket 41,
/// with the phone's caught-up channel on it: the Station link's state as
/// a pass makes it first (the native mailbox read where the test says).
fn caught_up_on_astation(
    rig: &mut LocalRig,
    log: &TestLog,
    local: bool,
) -> atem_client::connect::Attached {
    passes(rig, 1);
    rv_astation_link(rig, 7, 41, local);
    channel(rig, log, "ph-1", "dev-phone")
}

/// The native mailbox's part as the bridge reads it now.
fn native_part(rig: &LocalRig) -> super::delegated_mail_pass::NativePart {
    rig.bridge
        .native_mail_gate()
        .expect("native mail runs")
        .part
}

/// The phone's task `task` waits `waiting for the Station's mailbox`,
/// never attempted, never run.
async fn waits_for_the_mailbox(rig: &mut LocalRig, task: &str, prompt: &str) {
    rig.until(|r| {
        let status = stored_record(r, task).status;
        status.state == WorkState::Blocked
            && status.detail == details::WAITING_FOR_THE_STATIONS_MAILBOX
    })
    .await;
    passes(rig, 2);
    assert_eq!(
        stored_record(rig, task).status.detail,
        details::WAITING_FOR_THE_STATIONS_MAILBOX
    );
    assert!(attempts(rig, task).is_empty(), "never attempted");
    assert!(!input(rig).contains(prompt));
}

/// The review's C1 on `local` (Astation's local link) or the relay link:
/// while Astation authenticates the link again over its open socket (no
/// Station link, its channels served), the Station is still on the socket
/// and a native mailbox may hold a stop: not known, so a native's task
/// behind its caught-up channel waits `waiting for the Station's mailbox`,
/// and after it on the same socket until the Station's `heads` read the
/// native mailbox again; then it runs.
async fn re_authentication_holds_a_caught_up_native(root: &Path, local: bool) {
    use super::delegated_mail_pass::NativePart;
    use crate::runtime::delegated::station::{NATIVE_NO_HEADS, NATIVE_REAUTH};
    let mut rig = LocalRig::new(root).await;
    let os = ManualOs::at(host_now().wall_ms);
    let (phone, log) = delegated(&mut rig, root, &os, false);
    let _channel = caught_up_on_astation(&mut rig, &log, local);
    // The native mailbox announced and read to its head.
    station_tells_native(&mut rig, Some((NM_MAILBOX, 0)));
    let (syncs, _) = mb_out(&mut rig);
    mb_receive(&mut rig, &mb_page(&syncs[0], 0, &[]));
    assert_eq!(native_part(&rig), NativePart::Open);
    // Astation authenticates the link again: the channel layer stays up.
    rv_reauth_starts(&mut rig);
    assert!(rig.bridge.channel_link.is_some(), "channels served");
    assert_eq!(native_part(&rig), NativePart::Closed(NATIVE_REAUTH.into()));
    let task = enqueue(&mut rig, &phone, "REAUTH_WAITS");
    waits_for_the_mailbox(&mut rig, &task, "REAUTH_WAITS").await;
    // Back on the same socket: its `heads` first.
    rig.app.astation_reauth = None;
    rig.app.astation_connected = true;
    rig.app.astation_link_gen = 8;
    passes(&mut rig, 1);
    assert_eq!(
        native_part(&rig),
        NativePart::Closed(NATIVE_NO_HEADS.into())
    );
    waits_for_the_mailbox(&mut rig, &task, "REAUTH_WAITS").await;
    // The Station's heads: the native mailbox read to its head again.
    station_tells_native(&mut rig, Some((NM_MAILBOX, 0)));
    assert_eq!(native_part(&rig), NativePart::Open);
    rig.until(|r| input(r).contains("REAUTH_WAITS")).await;
    complete(&mut rig, &task).await;
}

#[test]
fn re_authentication_of_the_relay_link_holds_a_caught_up_native() {
    local_test(async |root| re_authentication_holds_a_caught_up_native(root, false).await);
}

#[test]
#[ignore = "local link follow-up: a paired host connects only through the relay (owner decision 2026-12-20)"]
fn re_authentication_of_the_local_link_holds_a_caught_up_native() {
    local_test(async |root| re_authentication_holds_a_caught_up_native(root, true).await);
}

/// The re-review's R1 (a local link's fresh proof whose verdict comes
/// after its 35 s mark, so this host never announces again): the fresh
/// proof retires the announcement (host-work-v1 §11.5 rule 6), so the
/// Station's `heads` after it lack the native mailbox while the Station
/// still holds it. They are never read as a drop: a native's task behind
/// its caught-up channel waits `waiting for the Station's mailbox` however
/// many come, until this host's next announcement and `heads` carrying the
/// native mailbox read to its head; then it runs.
#[test]
#[ignore = "local link follow-up: a paired host connects only through the relay (owner decision 2026-12-20)"]
fn a_fresh_proof_with_no_announcement_keeps_natives_waiting() {
    use super::delegated_mail_pass::NativePart;
    use crate::runtime::delegated::station::NATIVE_RETIRED;
    use crate::session_protocol::r9::route::RouteContact;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let (phone, log) = delegated(&mut rig, root, &os, false);
        let _channel = caught_up_on_astation(&mut rig, &log, true);
        station_tells_native(&mut rig, Some((NM_MAILBOX, 0)));
        let (syncs, _) = mb_out(&mut rig);
        mb_receive(&mut rig, &mb_page(&syncs[0], 0, &[]));
        assert_eq!(native_part(&rig), NativePart::Open);
        // A fresh proof; its verdict never counted, so no announcement.
        let mut contact = RouteContact {
            station_seen: true,
            proofs: 2,
            announced: 1,
            announced_proof: 1,
            retirements: 2,
            announced_retirements: 1,
        };
        rig.app.astation_client.route_contact_for_test(contact);
        passes(&mut rig, 1);
        // F1: at once, before any `heads` after the proof.
        assert_eq!(native_part(&rig), NativePart::Closed(NATIVE_RETIRED.into()));
        station_heads(&mut rig, None);
        station_heads(&mut rig, None);
        assert_eq!(native_part(&rig), NativePart::Closed(NATIVE_RETIRED.into()));
        let task = enqueue(&mut rig, &phone, "RETIRED_WAITS");
        waits_for_the_mailbox(&mut rig, &task, "RETIRED_WAITS").await;
        station_heads(&mut rig, None);
        waits_for_the_mailbox(&mut rig, &task, "RETIRED_WAITS").await;
        // This host's next announcement, and the Station's `heads` with its
        // native mailbox (read to its head already).
        contact.announced = 2;
        contact.announced_proof = 2;
        contact.announced_retirements = 2;
        rig.app.astation_client.route_contact_for_test(contact);
        passes(&mut rig, 1);
        station_heads(&mut rig, Some((NM_MAILBOX, 0)));
        assert_eq!(native_part(&rig), NativePart::Open);
        rig.until(|r| input(r).contains("RETIRED_WAITS")).await;
        complete(&mut rig, &task).await;
    });
}

/// The re-review's F4: the Station's messages are judged by the route
/// counts on the socket when the link read them, not at the pass that
/// judges them. A phone's stop stored while a fresh proof is verified
/// (the announcement retired) gives a store `heads` without the native
/// mailbox; the proof's ok, this host's next announcement and the
/// Station's association `heads` (it hasn't read the announcement yet)
/// all come before the next pass. Only the association `heads` is after
/// the announcement: a native's task waits `waiting for the Station's
/// mailbox` (the stop still on the Station, unread), never "none", until
/// the Station's `heads` on taking the announcement.
#[test]
fn a_store_heads_read_while_retired_never_counts_after_the_next_announcement() {
    use super::delegated_mail_pass::NativePart;
    use crate::runtime::delegated::station::NATIVE_AWAITING;
    use crate::session_protocol::r9::route::RouteContact;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let (phone, log) = delegated(&mut rig, root, &os, false);
        let _channel = caught_up_on_astation(&mut rig, &log, false);
        station_tells_native(&mut rig, Some((NM_MAILBOX, 0)));
        let (syncs, _) = mb_out(&mut rig);
        mb_receive(&mut rig, &mb_page(&syncs[0], 0, &[]));
        assert_eq!(native_part(&rig), NativePart::Open);
        let task = enqueue(&mut rig, &phone, "STAMPED_WAITS");
        rig.until(|r| input(r).contains("STAMPED_WAITS")).await;
        complete(&mut rig, &task).await;
        // The fresh challenge and its proof (A1 retired), the store `heads`
        // X read then; the ok and A2, the association `heads` Y read then:
        // all handed over before one pass, as the link's reader stamped
        // them.
        let retired = RouteContact {
            station_seen: true,
            proofs: 2,
            announced: 1,
            announced_proof: 1,
            retirements: 2,
            announced_retirements: 1,
        };
        let announced = RouteContact {
            announced: 2,
            announced_proof: 2,
            announced_retirements: 2,
            ..retired
        };
        let heads = native_heads_text(&rig, None);
        let link = rig.app.astation_link_gen;
        // The App's queue to the broker (the rig drives the link by hand).
        rig.app.hosted.get_or_insert_with(Default::default);
        let relay = &mut rig.app.hosted.as_mut().expect("hosted").relay;
        relay.push_back((link, heads.clone(), retired));
        relay.push_back((link, heads.clone(), announced));
        rig.app.astation_client.route_contact_for_test(announced);
        passes(&mut rig, 1);
        assert_eq!(
            native_part(&rig),
            NativePart::Closed(NATIVE_AWAITING.into())
        );
        let task = enqueue(&mut rig, &phone, "STAMPED_HOLDS");
        waits_for_the_mailbox(&mut rig, &task, "STAMPED_HOLDS").await;
        // The Station's `heads` once it took A2, its native mailbox read to
        // its head already: open, and the task runs.
        let heads = native_heads_text(&rig, Some((NM_MAILBOX, 0)));
        let relay = &mut rig.app.hosted.as_mut().expect("hosted").relay;
        relay.push_back((link, heads, announced));
        passes(&mut rig, 1);
        assert_eq!(native_part(&rig), NativePart::Open);
        rig.until(|r| input(r).contains("STAMPED_HOLDS")).await;
        complete(&mut rig, &task).await;
    });
}

/// The re-review's R4 (the review's M4): while `host.native_mail` runs the
/// native part is never "off". The start view closes it until the bridge
/// reads it (`refresh_start_view`), and the bridge reads it closed with no
/// Station link object reading the native mailbox (before the first link
/// sync, or one that doesn't read it): a native's task waits `waiting for
/// the Station's mailbox`, its Station's gate open, never attempted.
#[test]
fn before_any_link_sync_a_natives_task_waits_for_the_mailbox() {
    use super::delegated_mail_pass::NativePart;
    use crate::runtime::delegated::station::Station;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        assert!(rig.bridge.station.is_none(), "no pass yet");
        rig.bridge.sync_host_work(&mut Cx {
            client: &rig.app.astation_client,
            sessions: &mut rig.sessions,
        });
        let task = enqueue(&mut rig, &phone, "BEFORE_ANY_LINK");
        let now_d = rig.bridge.take_reading();
        rig.bridge.refresh_start_view();
        let schedule = |rig: &mut LocalRig| {
            let mut record = stored_record(rig, &task);
            rig.bridge
                .schedule_delegated(
                    &mut record,
                    &mut HashSet::new(),
                    &mut super::delegated_dispatch::Waits::default(),
                    now_d,
                    &mut Cx {
                        client: &rig.app.astation_client,
                        sessions: &mut rig.sessions,
                    },
                )
                .unwrap();
            let status = stored_record(rig, &task).status;
            (status.state, status.detail)
        };
        let waiting = (
            WorkState::Blocked,
            details::WAITING_FOR_THE_STATIONS_MAILBOX.to_string(),
        );
        // The start view's default.
        assert_eq!(schedule(&mut rig), waiting, "closed by default");
        // The bridge's reading with no Station link object, then with one
        // that doesn't read the native mailbox.
        let closed = NativePart::Closed("the Station link isn't up yet".into());
        assert_eq!(native_part(&rig), closed);
        rig.bridge.publish_native_gate();
        assert_eq!(schedule(&mut rig), waiting, "no Station link object");
        rig.bridge.station = Some(Station::new());
        assert_eq!(native_part(&rig), closed);
        rig.bridge.publish_native_gate();
        assert_eq!(schedule(&mut rig), waiting, "a link reading none");
        assert!(attempts(&rig, &task).is_empty());
        assert!(!input(&rig).contains("BEFORE_ANY_LINK"));
    });
}

/// The review's I1, no Station behind Astation's local link (VII.A test
/// 20's host reached only on the local network): a fresh local link with
/// no sign of a Station isn't known for its first 35 s, so a native's task
/// behind its caught-up channel waits `waiting for the Station's mailbox`;
/// past them with none, there is no Station to wait for, and it runs.
#[test]
#[ignore = "local link follow-up: a paired host connects only through the relay (owner decision 2026-12-20)"]
fn a_fresh_local_link_without_a_station_opens_after_its_grace() {
    use super::delegated_mail_pass::NativePart;
    use crate::runtime::delegated::station::{NATIVE_NO_SIGN, NO_STATION_SIGN_MS};
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let (phone, log) = delegated(&mut rig, root, &os, false);
        let _channel = caught_up_on_astation(&mut rig, &log, true);
        assert_eq!(native_part(&rig), NativePart::Closed(NATIVE_NO_SIGN.into()));
        let task = enqueue(&mut rig, &phone, "LAN_GRACE");
        waits_for_the_mailbox(&mut rig, &task, "LAN_GRACE").await;
        rig.bridge
            .station
            .as_mut()
            .unwrap()
            .backdate_link_for_test(NO_STATION_SIGN_MS);
        passes(&mut rig, 1);
        assert_eq!(native_part(&rig), NativePart::NoStation);
        rig.until(|r| input(r).contains("LAN_GRACE")).await;
        complete(&mut rig, &task).await;
    });
}

/// The review's I1, a Station behind Astation's local link: once a sign of
/// it reaches the socket (here its challenge or verdict, as the link's
/// client reads it), the link is a Station's: the native mailbox isn't
/// known until its `heads` tell, however long that takes (never "no
/// Station"), and a native's task behind its caught-up channel waits; read,
/// it runs.
#[test]
#[ignore = "local link follow-up: a paired host connects only through the relay (owner decision 2026-12-20)"]
fn a_fresh_local_link_with_a_station_waits_for_its_heads() {
    use super::delegated_mail_pass::NativePart;
    use crate::runtime::delegated::station::{NATIVE_NO_HEADS, NO_STATION_SIGN_MS};
    use crate::session_protocol::r9::route::RouteContact;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let (phone, log) = delegated(&mut rig, root, &os, false);
        let _channel = caught_up_on_astation(&mut rig, &log, true);
        rig.app
            .astation_client
            .route_contact_for_test(RouteContact {
                station_seen: true,
                proofs: 0,
                announced: 0,
                announced_proof: 0,
                retirements: 0,
                announced_retirements: 0,
            });
        passes(&mut rig, 1);
        assert_eq!(
            native_part(&rig),
            NativePart::Closed(NATIVE_NO_HEADS.into())
        );
        let task = enqueue(&mut rig, &phone, "LOCAL_STATION_WAITS");
        waits_for_the_mailbox(&mut rig, &task, "LOCAL_STATION_WAITS").await;
        rig.bridge
            .station
            .as_mut()
            .unwrap()
            .backdate_link_for_test(10 * NO_STATION_SIGN_MS);
        passes(&mut rig, 1);
        assert_eq!(
            native_part(&rig),
            NativePart::Closed(NATIVE_NO_HEADS.into())
        );
        waits_for_the_mailbox(&mut rig, &task, "LOCAL_STATION_WAITS").await;
        station_tells_native(&mut rig, Some((NM_MAILBOX, 0)));
        let (syncs, _) = mb_out(&mut rig);
        mb_receive(&mut rig, &mb_page(&syncs[0], 0, &[]));
        assert_eq!(native_part(&rig), NativePart::Open);
        rig.until(|r| input(r).contains("LOCAL_STATION_WAITS"))
            .await;
        complete(&mut rig, &task).await;
    });
}

/// VII.A test 15, design I.4.3 ("Deferred entries"): the phone's channel
/// carries a pending `recovery_add` and an entry its subject signed, which
/// this host defers: every unstarted delegated remote task waits (`device
/// list update pending`) without holding its session, and a local task
/// runs. Another manager's approval, carried the same way, ends the wait,
/// and the delegated task runs.
#[test]
fn a_deferred_carriage_blocks_every_delegated_remote_task_not_local() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let (phone, mut log) = delegated(&mut rig, root, &os, false);
        r9_link_up(&mut rig);
        let mut ch = channel(&mut rig, &log, "ph-1", "dev-phone");
        let carry =
            |rig: &mut LocalRig, ch: &mut atem_client::connect::Attached, entries: Vec<Value>| {
                let message = json!({"type": "session", "data": {"v": 1, "op": "membership",
                "id": uuid::Uuid::new_v4().to_string(), "entries": entries}});
                let frame = ch.send(&message, 2).unwrap();
                envelope_in(rig, &envelope::frame("ph-1", &frame));
            };
        let recovery = log.recovery_add("dev-new");
        let recovery_hash = log.entries.last().unwrap().hash();
        let body = log.log.draft(
            "dev-new",
            host_now().wall_ms,
            &atem_client::membership::entry::Action::Remove {
                device_id: "dev-phone".into(),
            },
        );
        let deferred = atem_client::membership::sign_entry(&log.keys, &auth("dev-new"), body)
            .unwrap()
            .object()
            .to_json();
        let task = enqueue(&mut rig, &phone, "DEFERRED_DELEGATED");
        carry(&mut rig, &mut ch, vec![recovery, deferred]);
        let stop = rig.bridge.membership.as_ref().unwrap().deferred_stop();
        assert!(stop.is_some(), "the carriage stopped at the deferred entry");
        assert_eq!(
            rig.bridge.start_view().list.as_ref().unwrap().deferred,
            stop
        );
        rig.until(|r| stored_record(r, &task).status.detail == details::DEVICE_LIST_UPDATE_PENDING)
            .await;
        // Kept on disk with the hook on, beside `membership_applied`.
        assert!(root.join("runtime/journal/membership_deferred").is_file());
        local_task_runs(&mut rig, "LOCAL_DURING_THE_DEFERRAL").await;
        assert!(attempts(&rig, &task).is_empty());
        // The Mac approves: the wait ends.
        let approve = log.append(
            MAC,
            atem_client::membership::entry::Action::RecoveryApprove {
                target: recovery_hash,
            },
        );
        carry(&mut rig, &mut ch, vec![approve]);
        assert_eq!(
            rig.bridge.membership.as_ref().unwrap().deferred_stop(),
            None
        );
        rig.until(|r| input(r).contains("DEFERRED_DELEGATED")).await;
        complete(&mut rig, &task).await;
    });
}

/// §11.6 ("Deadline comparisons"): a delegated task's deadline is compared
/// with the delegated clock's `D` only, never with the wall clock v1 uses:
/// with `D` an hour behind the wall clock, a deadline the wall clock passed
/// long ago doesn't expire the task until `D` reaches it; with `D` ahead of
/// the wall clock, a deadline still ahead on the wall clock has passed.
#[test]
fn deadlines_use_the_delegated_clock() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        // The manual OS an hour behind the host's wall clock.
        let os = ManualOs::at(host_now().wall_ms - 3_600_000);
        let (phone, _) = delegated(&mut rig, root, &os, false);
        let task = enqueue(&mut rig, &phone, "DEADLINE_PROMPT");
        rig.until(|r| {
            stored_record(r, &task).status.detail == details::REVOCATIONS_NOT_YET_CHECKED
        })
        .await;
        // Its deadline 10 s ahead on `D`, long past on the wall clock.
        let deadline = os.0.lock().unwrap().wall_ms + 10_000;
        assert!(host_now().wall_ms > deadline);
        let mut record = stored_record(&rig, &task);
        record.task.expires_at = deadline;
        rig.bridge
            .work
            .store
            .as_ref()
            .unwrap()
            .save_work(&record)
            .unwrap();
        passes(&mut rig, 3);
        assert_eq!(stored_record(&rig, &task).status.state, WorkState::Blocked);
        // `D` reaches it.
        os.pass(10_000);
        rig.until(|r| stored_record(r, &task).status.state == WorkState::Expired)
            .await;
        assert_eq!(
            stored_record(&rig, &task).status.detail,
            "expired before submission"
        );
        assert!(attempts(&rig, &task).is_empty());
        // `D` two hours on, an hour ahead of the wall clock: a task whose
        // deadline is a minute ahead on the wall clock expires at once.
        os.pass(2 * 3_600_000);
        let ahead = enqueue(&mut rig, &phone, "DEADLINE_AHEAD");
        let expires_at = stored_record(&rig, &ahead).task.expires_at;
        assert!(expires_at > host_now().wall_ms);
        rig.until(|r| stored_record(r, &ahead).status.state == WorkState::Expired)
            .await;
        // The start check reads the same reading (the pass's `D`).
        assert!(
            rig.bridge
                .start_view()
                .now_d_ms
                .is_some_and(|d| d >= expires_at)
        );
    });
}

/// Step 4's Decision 10, ruling T18a: a task accepted while
/// `host.delegated` was on, not started, after a restart without the hook
/// stays `blocked`, `host.delegated is off`, never dispatched and not
/// holding its session (a local task runs), and expires at its deadline on
/// the delegated clock, which the bridge builds because the store holds a
/// delegated task.
#[test]
fn hook_off_after_acceptance_blocks_and_expires_on_the_delegated_clock() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        // Accepted with the hook on, before any pass dispatched it.
        let task = enqueue(&mut rig, &phone, "HOOK_OFF_PROMPT");
        // The hook is gone (the runtime restarted without it): the store
        // holds a delegated task, so the delegated clock is built anyway.
        rig.bridge.features = HostFeatures::default();
        rig.bridge.work.clock = None;
        rig.bridge.work.clock_checked = false;
        rig.bridge.ensure_clock();
        assert!(
            rig.bridge.work.clock.is_some(),
            "built for the delegated task"
        );
        manual_clock(&mut rig, &os);
        rig.until(|r| stored_record(r, &task).status.detail == details::HOST_DELEGATED_IS_OFF)
            .await;
        assert_eq!(stored_record(&rig, &task).status.state, WorkState::Blocked);
        local_task_runs(&mut rig, "LOCAL_WITH_THE_HOOK_OFF").await;
        assert!(attempts(&rig, &task).is_empty());
        assert!(!input(&rig).contains("HOOK_OFF_PROMPT"));
        // Its deadline, on `D`.
        let deadline = stored_record(&rig, &task).task.expires_at;
        let wall = os.0.lock().unwrap().wall_ms;
        os.pass(deadline - wall);
        rig.until(|r| stored_record(r, &task).status.state == WorkState::Expired)
            .await;
        assert_eq!(
            stored_record(&rig, &task).status.detail,
            "expired before submission"
        );
        assert!(attempts(&rig, &task).is_empty());
    });
}

/// #227 review I2 (the owner's decision, 2026-12-06): opted out with a
/// control state kept, the host runs the control feeds only (`controls`
/// without `delegated`). A task accepted while it was opted in, not
/// started, follows the agreed rule for `host.delegated` turned off
/// (host-work-v1 §11.6 "Details"): `blocked`, `host.delegated is off`,
/// never dispatched, holding no session, expired at its deadline on `D`.
/// A new task of the same native member is v1 (no admission record).
#[test]
fn opted_out_with_a_control_state_kept_old_tasks_expire_and_new_ones_are_v1() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let task = enqueue(&mut rig, &phone, "KEPT_PROMPT");
        assert!(stored_record(&rig, &task).delegated.is_some());
        assert_eq!(rig.bridge.host_senders_status(), None, "opted in");
        // Started again opted out, the store keeping a control state.
        rig.bridge.features = HostFeatures {
            controls: true,
            ..HostFeatures::default()
        };
        let kept = |rig: &LocalRig, tasks: &str| {
            let line = rig.bridge.host_senders_status().unwrap();
            let ends = if tasks.starts_with("0 ") {
                ""
            } else {
                "; the delegated tasks finished, expired or resolved (`atem task list --unknown`, `atem task resolve`)"
            };
            assert_eq!(
                line,
                format!(
                    "disabled; kept: control-feed enforcement for 0 revoked/held services (its stored control state still to be read in full), {tasks} finishing, until the stored control state read in full and its records applied{ends}; host work v1 from the first start that keeps nothing"
                )
            );
        };
        kept(&rig, "1 delegated task");
        rig.until(|r| stored_record(r, &task).status.detail == details::HOST_DELEGATED_IS_OFF)
            .await;
        assert_eq!(stored_record(&rig, &task).status.state, WorkState::Blocked);
        local_task_runs(&mut rig, "LOCAL_AFTER_OPT_OUT").await;
        assert!(attempts(&rig, &task).is_empty());
        assert!(!input(&rig).contains("KEPT_PROMPT"));
        // (Its sender offline, a v1 task waits for it, holding the session:
        // after the local task.)
        let v1 = enqueue(&mut rig, &phone, "V1_AFTER_OPT_OUT");
        assert_eq!(stored_record(&rig, &v1).delegated, None, "a v1 task");
        let deadline = stored_record(&rig, &task).task.expires_at;
        let wall = os.0.lock().unwrap().wall_ms;
        os.pass(deadline - wall);
        rig.until(|r| stored_record(r, &task).status.state == WorkState::Expired)
            .await;
        assert!(attempts(&rig, &task).is_empty());
        kept(&rig, "0 delegated tasks");
    });
}

/// Design I.6.4, I.4.3: an attempt the start check withdraws for a hold
/// isn't counted, one withdrawn for another event is; the task takes the
/// event's state, which beats `too many attempts` (here a revocation's
/// `cancelled` on the eighth counted end). The attempts are made and
/// submitted as the dispatch makes them, the view changing in between, as
/// a record applied there would.
#[test]
fn withdrawals_at_the_start_settle_from_the_event() {
    use crate::runtime::delegated::attempts::AttemptEnd;
    use crate::runtime::delegated::start::StartTask;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let held = enqueue(&mut rig, &phone, "HELD_PROMPT");
        let revoked = enqueue(&mut rig, &phone, "REVOKED_PROMPT");
        rig.bridge.sync_host_work(&mut Cx {
            client: &rig.app.astation_client,
            sessions: &mut rig.sessions,
        });
        let att = rig.bridge.host_work_attachment().unwrap().to_string();
        // The view as a pass leaves it (its routes, the clock's reading).
        rig.bridge.take_reading();
        rig.bridge.refresh_start_view();
        let attempt = |rig: &LocalRig, task: &str| {
            let store = rig.bridge.work.store.as_ref().unwrap();
            let tx = store.immediate().unwrap();
            let a = store.new_attempt(&tx, task).unwrap();
            tx.commit().unwrap();
            a
        };
        let submit =
            |rig: &mut LocalRig, task: &str, a: &crate::runtime::delegated::attempts::Attempt| {
                let record = stored_record(rig, task);
                rig.bridge
                    .start_view()
                    .register(&a.attempt_id, StartTask::of(&record).unwrap());
                let (binding, _) = rig
                    .bridge
                    .host
                    .binding_for_work(&att, &record.task.target)
                    .unwrap();
                let data = json!({"v": 1, "op": "submit", "id": uuid::Uuid::new_v4().to_string(),
                "binding": binding, "request_id": a.attempt_id, "kind": "prompt",
                "payload": {"text": "x"}, "acquire": true});
                let effects = rig.bridge.host.submit_host_work(
                    &att,
                    data,
                    crate::session_protocol::host::Provenance {
                        task_id: task.to_string(),
                        sender: PHONE.into(),
                    },
                );
                rig.bridge.exec(
                    effects,
                    &mut Cx {
                        client: &rig.app.astation_client,
                        sessions: &mut rig.sessions,
                    },
                );
            };
        // A hold between the dispatch and the start.
        rig.bridge.start_view().standings.insert(
            PHONE.into(),
            SenderStanding {
                held: true,
                ..SenderStanding::default()
            },
        );
        let h = attempt(&rig, &held);
        submit(&mut rig, &held, &h);
        assert_eq!(
            rig.bridge.start_view().refused(&h.attempt_id),
            Some(Event::Held)
        );
        // Seven counted no-effect ends of the other task, then a revocation
        // between the dispatch of its eighth and the start.
        for _ in 0..MAX_ATTEMPTS - 1 {
            let a = attempt(&rig, &revoked);
            let store = rig.bridge.work.store.as_ref().unwrap();
            let tx = store.immediate().unwrap();
            store
                .end_attempt(&tx, &revoked, &a.attempt_id, AttemptEnd::NotAdmitted)
                .unwrap();
            tx.commit().unwrap();
        }
        rig.bridge.start_view().standings.insert(
            PHONE.into(),
            SenderStanding {
                revoked: Some("rec-1".into()),
                ..SenderStanding::default()
            },
        );
        // The lease the held attempt took is given back, as the pass does
        // once host-work has no request open there.
        rig.bridge.renew_host_work_leases();
        let last = attempt(&rig, &revoked);
        submit(&mut rig, &revoked, &last);
        assert_eq!(
            rig.bridge.start_view().refused(&last.attempt_id),
            Some(Event::Revoked)
        );
        rig.until(|r| stored_record(r, &revoked).status.state == WorkState::Cancelled)
            .await;
        assert_eq!(
            stored_record(&rig, &revoked).status.detail,
            details::SENDER_REVOKED
        );
        let ends = attempts(&rig, &revoked);
        assert_eq!(ends.len(), MAX_ATTEMPTS as usize);
        assert_eq!(
            ends.last().unwrap(),
            &(last.attempt_id.clone(), Some("withdrawn".into()), true)
        );
        // The hold's withdrawal: not counted (that task is cancelled now
        // too, by the revocation, before any other attempt).
        assert_eq!(
            attempts(&rig, &held),
            [(h.attempt_id.clone(), Some("withdrawn".into()), false)]
        );
        assert_eq!(
            stored_record(&rig, &held).status.state,
            WorkState::Cancelled
        );
        let text = input(&rig);
        assert!(!text.contains("HELD_PROMPT") && !text.contains("REVOKED_PROMPT"));
    });
}

/// Task 19 review M3: the start view's reading of the delegated clock, and
/// the journal's halt, follow every pass, hosting on or off (an attempt
/// waiting `accepted` behind a turn is checked against them while hosting
/// is switched off too).
#[test]
fn the_start_views_reading_follows_the_clock_with_hosting_off() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        delegated(&mut rig, root, &os, true);
        passes(&mut rig, 2);
        let d = rig.bridge.start_view().now_d_ms.expect("a reading");
        rig.bridge.work.config.enabled = false;
        assert!(!rig.bridge.hosting_enabled());
        os.pass(3_600_000);
        rig.bridge.host.journal_mut().fail_append_of(1, false);
        let effects = rig.bridge.host.fence_principal("service:other", 0);
        rig.bridge.exec(
            effects,
            &mut Cx {
                client: &rig.app.astation_client,
                sessions: &mut rig.sessions,
            },
        );
        passes(&mut rig, 2);
        let view = rig.bridge.start_view();
        assert_eq!(view.now_d_ms, Some(d + 3_600_000));
        assert!(view.halted);
    });
}

/// Task 19 review M4: a journal that halted earlier in the same pass (the
/// view still says it didn't) makes no attempt: the task is `blocked`,
/// `journal halted; restart Atem`, and no counted attempt is spent.
#[test]
fn a_journal_halted_in_the_pass_makes_no_attempt() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        rig.bridge.sync_host_work(&mut Cx {
            client: &rig.app.astation_client,
            sessions: &mut rig.sessions,
        });
        let task = enqueue(&mut rig, &phone, "HALTED_IN_THE_PASS");
        let now_d = rig.bridge.take_reading();
        rig.bridge.refresh_start_view();
        // The native mailbox's part as a pass's link sync reads it with no
        // link (no Station: nothing to wait for; designs/offline-tasks.md
        // §3.7): this test makes no pass.
        rig.bridge.start_view().gates.set_native_mail(
            crate::runtime::delegated::gate::NativeMail::NotAnnounced,
            BTreeSet::new(),
        );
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
        assert!(!rig.bridge.start_view().halted, "as earlier in the pass");
        let mut record = stored_record(&rig, &task);
        rig.bridge
            .schedule_delegated(
                &mut record,
                &mut HashSet::new(),
                &mut super::delegated_dispatch::Waits::default(),
                now_d,
                &mut Cx {
                    client: &rig.app.astation_client,
                    sessions: &mut rig.sessions,
                },
            )
            .unwrap();
        let record = stored_record(&rig, &task);
        assert_eq!(
            (record.status.state, record.status.detail.as_str()),
            (WorkState::Blocked, details::JOURNAL_HALTED)
        );
        assert!(attempts(&rig, &task).is_empty());
    });
}

/// Task 19 review M1: with the hook off the start view is left alone (no
/// publisher on the device list, no list, routes or gates copied into it),
/// so the pass does no work main doesn't.
#[test]
fn the_start_view_is_left_alone_with_the_hook_off() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let (_, _phone) = pin_phone(&mut rig, root);
        passes(&mut rig, 3);
        assert!(!rig.bridge.membership.as_ref().unwrap().has_publisher());
        let view = rig.bridge.start_view();
        assert!(view.list.is_none());
        assert!(view.config.routes.is_empty());
        assert_eq!(view.now_d_ms, None);
    });
}

/// Task 19 review M7 (spec section 17, "Scaling", with `D` ahead): with the
/// delegated clock an hour and more ahead of the wall clock, a pass where
/// nothing changed reads no v1 task due between the wall clock and `D`:
/// beside 3,000 of them it runs exactly the VM steps it runs beside 500.
#[test]
fn a_pass_where_nothing_changed_reads_nothing_with_d_ahead() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms + 2 * 3_600_000);
        delegated(&mut rig, root, &os, true);
        // No clock record written within the measured passes.
        rig.bridge.work.clock_due = Instant::now() + Duration::from_secs(3600);
        rig.bridge.work.cleanup = Instant::now() + Duration::from_secs(3600);
        count_store_steps(&rig);
        add_awaiting(&rig, 500, 64);
        drain(&mut rig);
        let fewer: Vec<u64> = (0..3).map(|_| one_pass(&mut rig).0).collect();
        add_awaiting(&rig, 2500, 64);
        drain(&mut rig);
        let more: Vec<u64> = (0..3).map(|_| one_pass(&mut rig).0).collect();
        assert_eq!(fewer, more);
        assert_eq!(
            awaiting(&rig),
            3000,
            "none settled: v1 waits for its wall-clock deadline"
        );
    });
}

/// Condition 6's draft: a `model` switch whose Enter isn't written yet
/// counts as typed for a delegated task too (`draft_count`), as for a
/// prompt, a v1 task and another switch (designs/agent-auth.md §5).
#[test]
fn a_model_switch_going_holds_a_delegated_task() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let sid = rig.sid.clone();
        rig.until(|r| r.sessions[&sid].chat.status().state == ChatState::Ready)
            .await;
        rig.sessions
            .get_mut(&sid)
            .unwrap()
            .model_switch_going(900, "opus");
        // The pass must not dispatch it meanwhile.
        let task = {
            let req = phone_enqueue(&rig, "HELD_BY_A_SWITCH");
            as_phone(&mut rig, &phone, &req).unwrap();
            enqueued(&req)
        };
        let record = stored_record(&rig, &task);
        let blocker = |rig: &mut LocalRig| {
            let cx = Cx {
                client: &rig.app.astation_client,
                sessions: &mut rig.sessions,
            };
            rig.bridge.delegated_session_blocker(&record, &cx)
        };
        assert_eq!(blocker(&mut rig), Some("terminal has unsent input"));
        passes(&mut rig, 2);
        assert!(!input(&rig).contains("HELD_BY_A_SWITCH"));
    });
}

/// The implied route `direct` (designs/task-results.md §2.4): a native's
/// delegated task naming it is admitted with route `direct`, revision 1,
/// frozen; the start check's condition 4 passes it whatever `runtime.toml`
/// holds (no route; its one profile edited, of another provider), and
/// condition 6 asks no provider, workspace or route match: it runs in a
/// session in no workspace, of a provider no profile has. The process
/// generation and the recorded project still count.
#[test]
fn a_delegated_task_over_direct_runs_in_any_session() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        rig.bridge.work.config.routes.clear();
        rig.bridge.work.config.profiles[0].provider = "codex".into();
        rig.bridge.work.config.profiles[0].revision = 2;
        rig.bridge.work.config.validate().unwrap();
        rig.sessions.get_mut(&rig.sid).unwrap().workspace_id = None;
        // Held while its record is read (`hold_dispatch` isn't read in
        // unit tests): the gate closed, so it waits.
        rig.bridge.start_view().gates = Gates::default();
        let req = direct_enqueue(&rig, "DIRECT_DELEGATED");
        let task = enqueued(&req);
        as_phone(&mut rig, &phone, &req).unwrap();
        let record = stored_record(&rig, &task);
        let admission = record.delegated.clone().expect("a delegated task");
        assert_eq!(
            (admission.route_id.as_str(), admission.route_revision),
            ("direct", 1)
        );
        assert_eq!(
            (record.profile_id.as_str(), record.profile_revision),
            ("direct", 1)
        );
        // Condition 6: its process and its recorded project still count.
        let blocker = |rig: &mut LocalRig, record: &WorkRecord| {
            let cx = Cx {
                client: &rig.app.astation_client,
                sessions: &mut rig.sessions,
            };
            rig.bridge.delegated_session_blocker(record, &cx)
        };
        assert_eq!(blocker(&mut rig, &record), None);
        let unavailable = Some("target session unavailable");
        let mut other = record.clone();
        other.task.target.process_gen = uuid::Uuid::new_v4().to_string();
        assert_eq!(blocker(&mut rig, &other), unavailable);
        let mut other = record.clone();
        other.project = "local:elsewhere".into();
        assert_eq!(blocker(&mut rig, &other), unavailable);
        // A configured route's task to the same session is unavailable
        // there (another provider, no workspace).
        let mut configured = record.clone();
        configured.route_id = "rm".into();
        assert_eq!(blocker(&mut rig, &configured), unavailable);
        // Condition 4 passes, and it runs.
        rig.bridge.start_view().gates.open_own_station(ORIGIN);
        rig.until(|r| input(r).contains("DIRECT_DELEGATED")).await;
        complete(&mut rig, &task).await;
        assert_eq!(attempts(&rig, &task).len(), 1);
    });
}
