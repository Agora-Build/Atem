// The delegated dispatch in the bridge (design I.4.2, I.4.3, I.6.4;
// host-work-v1 §11.6): the rig's host with a pinned device list, a phone
// (a native member) as the delegated sender, the fake agent, and the
// delegated clock on a manual OS. Included into the host-work bridge's
// local tests (`include!`), beside the rig they share.

use crate::runtime::delegated::SenderStanding;
use crate::runtime::host_clock::os::{OsReading, Synced};
use crate::session_protocol::membership::r9log::{MAC, TestLog, auth};
use crate::session_protocol::r9::envelope::{self, Event as Envelope9, Transport};
use atem_client::connect::{Connector, Identity};
use std::sync::Mutex;

const ORIGIN: &str = "https://station-dev.agora.build";
const PHONE: &str = "member:dev-phone";

/// The OS the delegated clock reads: synchronized, one boot, the wall
/// clock and boot-time counter as the test sets them.
#[derive(Clone)]
pub(super) struct ManualOs(Arc<Mutex<OsReading>>);

impl ManualOs {
    pub(super) fn at(wall_ms: u64) -> ManualOs {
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

/// [`manual_clock`] on a rig just made: the record its passes on the real
/// clock wrote goes first.
pub(super) fn fresh_manual_clock(rig: &mut LocalRig, os: &ManualOs) {
    let store = rig.bridge.work.store.as_ref().unwrap();
    store.db.execute("DELETE FROM clock", []).unwrap();
    rig.bridge.work.clock_due = Instant::now();
    manual_clock(rig, os);
}

/// The rig as a delegated host: the phone pinned,
/// the delegated clock on `os`, and with `gate` the host's own
/// Station's gate open (as its feed sync and fetch make it, stood in for
/// here; otherwise only the phone's own caught-up channel opens it). The
/// phone's authority, and the list.
fn delegated(rig: &mut LocalRig, root: &Path, os: &ManualOs, gate: bool) -> (Authority, TestLog) {
    let (log, phone) = pin_phone_log(rig, root);
    fresh_manual_clock(rig, os);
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

/// The task's attempts: (id, end), in order.
fn attempts(rig: &LocalRig, task_id: &str) -> Vec<(String, Option<String>)> {
    let db = &rig.bridge.work.store.as_ref().unwrap().db;
    let mut q = db
        .prepare(r#"SELECT attempt_id,"end" FROM attempts WHERE task_id=?1 ORDER BY rowid"#)
        .unwrap();
    q.query_map([task_id], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// The turn the fake agent runs ends: its task completes with its answer
/// (designs/messages-and-tasks.md §8).
async fn complete(rig: &mut LocalRig, task: &str) {
    std::fs::write(rig.fake.join("complete"), "").unwrap();
    rig.until(|r| said(r, task) == "completed").await;
}

/// A local task (stage 1) on the rig's session, run to its turn's end, and
/// the lease it took given back (local input wins, so the next task finds
/// the session free).
async fn local_task_runs(rig: &mut LocalRig, text: &str) {
    let mut sent = rig.task();
    sent.prompt = text.into();
    rig.enqueue(&sent);
    rig.until(|r| input(r).contains(text)).await;
    std::fs::write(rig.fake.join("complete"), "").unwrap();
    rig.until(|r| r.work(&sent).state.status == Status::Completed)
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
/// attempt, whose id the task's record names; the receipt carries the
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
        let answer = as_phone(&mut rig, &phone, &req).unwrap();
        assert_eq!(answered(&answer), "delivered n 1");
        rig.until(|r| input(r).contains("DELEGATED_TASK_PROMPT"))
            .await;
        let record = stored_record(&rig, &task);
        let attempt = record.attempt_id.clone().unwrap();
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
            [(attempt.clone(), Some("started".into()))]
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
        assert_eq!(said(&rig, &second), "delivered (agent working)");
        complete(&mut rig, &first).await;
        rig.until(|r| input(r).contains("OFFLINE_SECOND")).await;
        complete(&mut rig, &second).await;
        let text = input(&rig);
        assert!(text.find("OFFLINE_FIRST") < text.find("OFFLINE_SECOND"));
    });
}

/// Condition 2a (design I.4.3): a halted session journal alone (the
/// device list usable) leaves a task waiting until the restart, `host not
/// ready`; it is never ended, and no attempt is made.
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
        assert_eq!(said(&rig, &task), "delivered (host not ready)");
        assert!(attempts(&rig, &task).is_empty());
        assert!(!input(&rig).contains("HALTED_PROMPT"));
    });
}

/// §11.6 ("Waiting doesn't hold the session"), VII.A test 5: a delegated
/// task that waits for a closed gate, a hold or a deferred device-list entry
/// lets later tasks of other senders, a local one here, run on its session;
/// once nothing stops it, it runs.
#[test]
fn a_task_that_waits_on_its_sender_or_the_host_doesnt_hold_the_session() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let (phone, _) = delegated(&mut rig, root, &os, false);
        let task = enqueue(&mut rig, &phone, "WAITING_DELEGATED");
        // The gate closed (no feed, no channel of the phone).
        rig.until(|r| said(r, &task) == "delivered (host not ready)")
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
        rig.until(|r| said(r, &task) == "delivered (sender on hold)")
            .await;
        local_task_runs(&mut rig, "LOCAL_PAST_THE_HOLD").await;
        // A deferred device-list entry (its own test carries a real one).
        rig.bridge.start_view().standings.clear();
        rig.bridge.start_view().list.as_mut().unwrap().deferred =
            Some(crate::session_protocol::membership::DeferredStop {
                seq: 99,
                until_ms: u64::MAX,
                on: None,
            });
        rig.until(|r| said(r, &task) == "delivered (host not ready)")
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
/// later task waits behind it with the same reason and a local task passes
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
                .all(|t| said(r, t) == "delivered (host not ready)")
        })
        .await;
        local_task_runs(&mut rig, "LOCAL_PAST_BOTH").await;
        rig.bridge.start_view().gates.open_own_station(ORIGIN);
        rig.until(|r| input(r).contains("ORDER_FIRST")).await;
        assert!(!input(&rig).contains("ORDER_SECOND"));
        assert_eq!(said(&rig, &second), "delivered (agent working)");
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
/// announce it does: a native's caught-up channel opens its gate alone.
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
    rig.app
        .astation_client
        .route_contact_for_test(RouteContact {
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
    rig.bridge.r9.flush(&mut |text| {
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
/// head; with that channel closed, its next task waits (`host not ready`,
/// the session free), and runs again once it reconnects.
#[test]
fn native_passes_the_gate_with_a_caught_up_channel() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let (phone, log) = delegated(&mut rig, root, &os, false);
        r9_link_up(&mut rig);
        let first = enqueue(&mut rig, &phone, "CAUGHT_UP_FIRST");
        rig.until(|r| said(r, &first) == "delivered (host not ready)")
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
        rig.until(|r| said(r, &second) == "delivered (host not ready)")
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
/// waits, `host not ready`, never attempted, and a local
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
        rig.until(|r| said(r, &task) == "delivered (host not ready)")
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

/// designs/offline-tasks.md §3.7: an attempt the start check refuses since
/// the native mailbox's part closed is withdrawn with no effect; the task
/// waits again, and runs with a fresh one once nothing holds it.
#[test]
fn an_attempt_withdrawn_for_the_stations_mailbox_is_made_again() {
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
            let a = store
                .new_attempt(&tx, &mut stored_record(&rig, &task))
                .unwrap();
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
            .register(&a.attempt_id, StartTask::of(&record));
        let (binding, _) = rig
            .bridge
            .host
            .binding_for_work(&att, &record.attempted_at().unwrap())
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
            Some(Reason::HostNotReady)
        );
        // The next passes read the part again (no Station link: nothing to
        // wait for): the task runs.
        rig.until(|r| input(r).contains("WITHDRAWN_FOR_THE_MAILBOX"))
            .await;
        assert_eq!(
            attempts(&rig, &task)[0],
            (a.attempt_id.clone(), Some("not_started".into()))
        );
        complete(&mut rig, &task).await;
    });
}

/// The rig's link up as Astation's authenticated relay identity link, not
/// routed, on socket 41, with the phone's caught-up channel on it: the
/// Station link's state as a pass makes it first (the native mailbox read
/// where the test says).
fn caught_up_on_astation(rig: &mut LocalRig, log: &TestLog) -> atem_client::connect::Attached {
    passes(rig, 1);
    rv_astation_link(rig, 7, 41);
    channel(rig, log, "ph-1", "dev-phone")
}

/// The native mailbox's part as the bridge reads it now.
fn native_part(rig: &LocalRig) -> super::delegated_mail_pass::NativePart {
    rig.bridge.native_mail_gate().part
}

/// The phone's task `task` waits, `host not ready`, never attempted, never
/// run.
async fn waits_for_the_mailbox(rig: &mut LocalRig, task: &str, prompt: &str) {
    rig.until(|r| said(r, task) == "delivered (host not ready)")
        .await;
    passes(rig, 2);
    assert_eq!(said(rig, task), "delivered (host not ready)");
    assert!(attempts(rig, task).is_empty(), "never attempted");
    assert!(!input(rig).contains(prompt));
}

/// The review's C1 on the relay link: while Astation authenticates the
/// link again over its open socket (no
/// Station link, its channels served), the Station is still on the socket
/// and a native mailbox may hold a stop: not known, so a native's task
/// behind its caught-up channel waits, `host not ready`, and after it on the same socket until the Station's `heads` read the
/// native mailbox again; then it runs.
async fn re_authentication_holds_a_caught_up_native(root: &Path) {
    use super::delegated_mail_pass::NativePart;
    use crate::runtime::delegated::station::{NATIVE_NO_HEADS, NATIVE_REAUTH};
    let mut rig = LocalRig::new(root).await;
    let os = ManualOs::at(host_now().wall_ms);
    let (phone, log) = delegated(&mut rig, root, &os, false);
    let _channel = caught_up_on_astation(&mut rig, &log);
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
    local_test(async |root| re_authentication_holds_a_caught_up_native(root).await);
}

/// The re-review's R1 (a fresh proof on the relay link whose verdict never
/// comes, so this host never announces again): the fresh proof retires the
/// announcement (host-work-v1 §11.5 rule 6), so the
/// Station's `heads` after it lack the native mailbox while the Station
/// still holds it. They are never read as a drop: a native's task behind
/// its caught-up channel waits, `host not ready`, however
/// many come, until this host's next announcement and `heads` carrying the
/// native mailbox read to its head; then it runs.
#[test]
fn a_fresh_proof_with_no_announcement_keeps_natives_waiting() {
    use super::delegated_mail_pass::NativePart;
    use crate::runtime::delegated::station::NATIVE_RETIRED;
    use crate::session_protocol::r9::route::RouteContact;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let (phone, log) = delegated(&mut rig, root, &os, false);
        let _channel = caught_up_on_astation(&mut rig, &log);
        station_tells_native(&mut rig, Some((NM_MAILBOX, 0)));
        let (syncs, _) = mb_out(&mut rig);
        mb_receive(&mut rig, &mb_page(&syncs[0], 0, &[]));
        assert_eq!(native_part(&rig), NativePart::Open);
        // A fresh proof; its verdict never counted, so no announcement.
        let mut contact = RouteContact {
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
/// the announcement: a native's task waits, `host not ready` (the stop still on the Station, unread), never "none", until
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
        let _channel = caught_up_on_astation(&mut rig, &log);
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

/// The re-review's R4 (the review's M4): the start view closes the
/// native part until the bridge reads it, and the bridge reads it closed
/// with no Station link object (before the first link sync): a native's
/// task waits, `host not ready`, its Station's gate open, never attempted.
#[test]
fn before_any_link_sync_a_natives_task_waits_for_the_mailbox() {
    use super::delegated_mail_pass::NativePart;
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
            said(rig, &task)
        };
        let waiting = "delivered (host not ready)";
        // The start view's default.
        rig.bridge
            .start_view()
            .gates
            .set_native_mail(Default::default(), Default::default());
        assert_eq!(schedule(&mut rig), waiting, "closed by default");
        // The bridge's reading with no Station link object.
        let closed = NativePart::Closed("the Station link isn't up yet".into());
        assert_eq!(native_part(&rig), closed);
        rig.bridge.publish_native_gate();
        assert_eq!(schedule(&mut rig), waiting, "no Station link object");
        assert!(attempts(&rig, &task).is_empty());
        assert!(!input(&rig).contains("BEFORE_ANY_LINK"));
    });
}

/// VII.A test 15, design I.4.3 ("Deferred entries"): the phone's channel
/// carries a pending `recovery_add` and an entry its subject signed, which
/// this host defers: every unstarted remote task waits (`host not ready`)
/// without holding its session, and a local task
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
                let sent = json!({"type": "session", "data": {"v": 1, "op": "membership",
                "id": uuid::Uuid::new_v4().to_string(), "entries": entries}});
                let frame = ch.send(&sent, 2).unwrap();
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
        rig.until(|r| said(r, &task) == "delivered (host not ready)")
            .await;
        // Kept on disk, beside `membership_applied`.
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
        rig.until(|r| said(r, &task) == "delivered (host not ready)")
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
            .save_work(&mut record)
            .unwrap();
        passes(&mut rig, 3);
        assert_eq!(said(&rig, &task), "delivered (host not ready)");
        // `D` reaches it.
        os.pass(10_000);
        rig.until(|r| said(r, &task) == "cancelled (expired)").await;
        assert!(attempts(&rig, &task).is_empty());
        // `D` two hours on, an hour ahead of the wall clock: a task whose
        // deadline is a minute ahead on the wall clock expires at once.
        os.pass(2 * 3_600_000);
        let ahead = enqueue(&mut rig, &phone, "DEADLINE_AHEAD");
        let expires_at = stored_record(&rig, &ahead).task.expires_at;
        assert!(expires_at > host_now().wall_ms);
        rig.until(|r| said(r, &ahead) == "cancelled (expired)")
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

/// Design I.6.4, I.4.3: an attempt withdrawn at its start leaves its task
/// what the start check refused it for: a hold's waits, `sender on hold`; a
/// revocation's is Cancelled, `sender removed`. The attempts are made and
/// submitted as the dispatch makes them, the view changing in between, as a
/// record applied there would.
#[test]
fn withdrawals_at_the_start_settle_from_the_event() {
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
        // The view as a pass leaves it (the clock's reading).
        rig.bridge.take_reading();
        rig.bridge.refresh_start_view();
        let attempt = |rig: &LocalRig, task: &str| {
            let store = rig.bridge.work.store.as_ref().unwrap();
            let tx = store.immediate().unwrap();
            let a = store
                .new_attempt(&tx, &mut stored_record(rig, task))
                .unwrap();
            tx.commit().unwrap();
            a
        };
        let submit =
            |rig: &mut LocalRig, task: &str, a: &crate::runtime::delegated::attempts::Attempt| {
                let record = stored_record(rig, task);
                rig.bridge
                    .start_view()
                    .register(&a.attempt_id, StartTask::of(&record));
                let (binding, _) = rig
                    .bridge
                    .host
                    .binding_for_work(&att, &record.attempted_at().unwrap())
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
            Some(Reason::SenderOnHold)
        );
        passes(&mut rig, 1);
        assert_eq!(said(&rig, &held), "delivered (sender on hold)");
        assert_eq!(
            attempts(&rig, &held),
            [(h.attempt_id.clone(), Some("not_started".into()))]
        );
        // The hold released, then a revocation between the dispatch of the
        // other task and its start.
        rig.bridge.start_view().standings.clear();
        rig.bridge.renew_host_work_leases(&Cx {
            client: &rig.app.astation_client,
            sessions: &mut rig.sessions,
        });
        let last = attempt(&rig, &revoked);
        rig.bridge.start_view().standings.insert(
            PHONE.into(),
            SenderStanding {
                revoked: Some("rec-1".into()),
                ..SenderStanding::default()
            },
        );
        submit(&mut rig, &revoked, &last);
        assert_eq!(
            rig.bridge.start_view().refused(&last.attempt_id),
            Some(Reason::SenderRemoved)
        );
        rig.until(|r| said(r, &revoked) == "cancelled (sender removed)")
            .await;
        assert_eq!(
            attempts(&rig, &revoked),
            [(last.attempt_id.clone(), Some("not_started".into()))]
        );
        // The held one too, which never got another attempt.
        assert_eq!(said(&rig, &held), "cancelled (sender removed)");
        assert_eq!(attempts(&rig, &held).len(), 1);
        let text = input(&rig);
        assert!(!text.contains("HELD_PROMPT") && !text.contains("REVOKED_PROMPT"));
    });
}

/// Task 19 review M3: the start view's reading of the delegated clock, and
/// the journal's halt, follow every pass, hosting on or off (an attempt
/// waiting `accepted` behind a turn is checked against them on a host
/// whose device list stopped opening too).
#[test]
fn the_start_views_reading_follows_the_clock_with_hosting_off() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        delegated(&mut rig, root, &os, true);
        passes(&mut rig, 2);
        let d = rig.bridge.start_view().now_d_ms.expect("a reading");
        rig.list_fails();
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
/// view still says it didn't) makes no attempt: the task waits, `host not
/// ready`.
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
        assert_eq!(said(&rig, &task), "delivered (host not ready)");
        assert!(attempts(&rig, &task).is_empty());
    });
}

/// Condition 6's draft: a `model` switch whose Enter isn't written yet
/// counts as typed for a task (`draft_count`), as for a prompt and another
/// switch (designs/agent-auth.md §5).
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
        assert_eq!(blocker(&mut rig), Some(Reason::AgentNotReady));
        passes(&mut rig, 2);
        assert!(!input(&rig).contains("HELD_BY_A_SWITCH"));
    });
}

/// A chat message that waits goes before a task, also while nothing but the
/// message is in the way.
#[test]
fn a_chat_message_that_waits_holds_a_delegated_task() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let sid = rig.sid.clone();
        rig.until(|r| r.sessions[&sid].chat.status().state == ChatState::Ready)
            .await;
        let mac = uuid::Uuid::new_v4().to_string();
        let host = &mut rig.bridge.host;
        host.connect(Attach {
            client: "mac".into(),
            principal: "mac".into(),
            attachment_gen: mac.clone(),
            permissions: vec![Permission::View, Permission::Control],
            authorization_ms: 60 * 60 * 1000,
        })
        .unwrap();
        host.welcome_r9(&mac, rig.bridge.clock.now()).unwrap();
        host.hold_dispatch(true);
        let send = |rig: &mut LocalRig, mut data: Value, lease: Option<u64>| {
            let ctx = rig.bridge.host.context();
            let session = rig.bridge.host.descriptor_of(sid.as_str()).unwrap();
            let mut binding = json!({"attachment_gen": mac,
                "target": {"account_id": ctx.account_id, "atem_device_id": ctx.atem_device_id,
                    "host_trust_gen": ctx.host_trust_gen, "session_id": sid.as_str(),
                    "process_gen": session.process_gen}});
            if let Some(epoch) = lease {
                binding["lease_epoch"] = epoch.into();
            }
            data["binding"] = binding;
            data["v"] = 1.into();
            data["id"] = json!(uuid::Uuid::new_v4().to_string());
            let message = json!({"type": "session", "data": data}).to_string();
            let now = rig.bridge.clock.now();
            let effects = rig.bridge.host.receive(&mac, message.as_bytes(), now);
            rig.bridge.exec(
                effects,
                &mut Cx {
                    client: &rig.app.astation_client,
                    sessions: &mut rig.sessions,
                },
            );
        };
        let message = json!({"op": "submit", "kind": "prompt", "acquire": true,
            "request_id": uuid::Uuid::new_v4().to_string(), "deliver": "queue",
            "payload": {"text": "BEFORE_THE_TASK"}});
        send(&mut rig, message, None);
        let lease = rig.bridge.host.lease_epoch(sid.as_str());
        send(&mut rig, json!({"op": "release"}), lease);
        assert!(rig.bridge.host.lease_holder(sid.as_str()).is_none());
        assert_eq!(rig.bridge.host.kept(sid.as_str()).len(), 1);

        let req = phone_enqueue(&rig, "HELD_BY_A_MESSAGE");
        as_phone(&mut rig, &phone, &req).unwrap();
        let record = stored_record(&rig, &enqueued(&req));
        let cx = Cx {
            client: &rig.app.astation_client,
            sessions: &mut rig.sessions,
        };
        let blocker = rig.bridge.delegated_session_blocker(&record, &cx);
        assert_eq!(blocker, Some(Reason::AgentNotReady));
        rig.bridge.host.hold_dispatch(false);
        rig.until(|r| input(r).contains("BEFORE_THE_TASK")).await;
        assert!(!input(&rig).contains("HELD_BY_A_MESSAGE"));
    });
}

/// A native's delegated task runs in any session, whatever `runtime.toml`
/// holds: a session in no workspace, whose profile is another provider's. The
/// process generation and the recorded repo still count.
#[test]
fn a_delegated_task_runs_in_any_session() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let profile = rig.bridge.work.config.profile_mut("p");
        profile.provider = "codex".into();
        profile.revision = 2;
        rig.sessions.get_mut(&rig.sid).unwrap().workspace_id = None;
        // Held while its record is read (`hold_dispatch` isn't read in
        // unit tests): the gate closed, so it waits.
        rig.bridge.start_view().gates = Gates::default();
        let req = phone_enqueue(&rig, "ANY_SESSION");
        let task = enqueued(&req);
        as_phone(&mut rig, &phone, &req).unwrap();
        let record = stored_record(&rig, &task);
        // Condition 6: its process and its recorded repo still count.
        let blocker = |rig: &mut LocalRig, record: &WorkRecord| {
            let cx = Cx {
                client: &rig.app.astation_client,
                sessions: &mut rig.sessions,
            };
            rig.bridge.delegated_session_blocker(record, &cx)
        };
        assert_eq!(blocker(&mut rig, &record), None);
        let unavailable = Some(Reason::NoAgentRunning);
        let mut other = record.clone();
        other.agent.as_mut().unwrap().process_gen = uuid::Uuid::new_v4().to_string();
        assert_eq!(blocker(&mut rig, &other), unavailable);
        let mut other = record.clone();
        other.repo = "local:elsewhere".into();
        assert_eq!(blocker(&mut rig, &other), unavailable);
        // It runs.
        rig.bridge.start_view().gates.open_own_station(ORIGIN);
        rig.until(|r| input(r).contains("ANY_SESSION")).await;
        complete(&mut rig, &task).await;
        assert_eq!(attempts(&rig, &task).len(), 1);
    });
}

/// The worker writes nothing of what the next pass sends the rig's agent
/// (another took control meanwhile: `dropped`), until [`writes_again`]: the
/// epoch it has then.
fn writes_nothing(rig: &mut LocalRig) -> u64 {
    let sid = rig.sid.clone();
    rig.sessions.get_mut(&sid).unwrap().outrun_input_epoch()
}

/// The end of [`writes_nothing`].
fn writes_again(rig: &mut LocalRig, epoch: u64) {
    let sid = rig.sid.clone();
    let session = rig.sessions.get_mut(&sid).unwrap();
    session.held = None;
    session.held_all = false;
    session.raise_input_epoch_to(epoch).unwrap();
}

/// The worker's answer to the prompt just sent it comes, that it wrote
/// nothing: `dropped` as it is, for a question that came on the screen, or
/// made the one it gives for an approval that came (`consumed`).
async fn nothing_written(rig: &mut LocalRig, consumed: bool) {
    use crate::runtime::worker_protocol::{APPROVAL_IN_DIALOG, Held};
    let sid = rig.sid.clone();
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut result = loop {
        let session = rig.sessions.get_mut(&sid).unwrap();
        session.pump();
        if let Some(result) = session.take_results().pop() {
            break result;
        }
        assert!(Instant::now() < deadline, "the worker never answered");
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert!(result.dropped, "{result:?}");
    let session = rig.sessions.get_mut(&sid).unwrap();
    if consumed {
        result.dropped = false;
        result.no_effect = true;
        result.consumed = true;
        result.error = Some(APPROVAL_IN_DIALOG.into());
        session.held = Some(Held::Approval);
    } else {
        session.held = Some(Held::Question);
        session.held_all = true;
    }
    rig.bridge.write_result(
        sid.as_str(),
        result,
        &mut Cx {
            client: &rig.app.astation_client,
            sessions: &mut rig.sessions,
        },
    );
}

/// designs/messages-and-tasks.md §6: until the worker answers the prompt's
/// write the task is Delivered, its attempt live. The worker wrote nothing
/// (someone took control, or an approval came on the screen, as the prompt
/// was on its way): the attempt ends, not started, and the task waits for
/// what its agent waits for, never Consumed, never Paused. It is tried again
/// with a new id once the agent is free, and runs once.
#[test]
fn a_prompt_that_was_never_written_is_sent_again() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        for (consumed, prompt, waits_for) in [
            (false, "DROPPED_PROMPT", "delivered (agent not ready)"),
            (true, "CONSUMED_PROMPT", "delivered (agent working)"),
        ] {
            let epoch = writes_nothing(&mut rig);
            let task = enqueue(&mut rig, &phone, prompt);
            passes(&mut rig, 1);
            let first = match &attempts(&rig, &task)[..] {
                [(first, None)] => first.clone(),
                other => panic!("{other:?}"),
            };
            assert_eq!(said(&rig, &task), "delivered", "nothing answered yet");
            assert_eq!(stored(&rig, &task).n, 1);
            nothing_written(&mut rig, consumed).await;
            passes(&mut rig, 3);
            assert_eq!(said(&rig, &task), waits_for);
            assert_eq!(stored(&rig, &task).n, 2, "one change");
            assert_eq!(
                attempts(&rig, &task),
                [(first.clone(), Some("not_started".into()))]
            );
            assert!(!rig.bridge.start_view().is_live(&first));
            writes_again(&mut rig, epoch);
            rig.until(|r| input(r).contains(prompt)).await;
            complete(&mut rig, &task).await;
            passes(&mut rig, 3);
            let all = attempts(&rig, &task);
            assert_eq!(all.len(), 2, "{all:?}");
            assert_ne!(all[1].0, first);
            assert_eq!(all[1].1.as_deref(), Some("started"));
            assert_eq!(input(&rig).matches(prompt).count(), 1);
        }
    });
}

/// A menu that a command from the chat opened (designs/agent-chat-api.md
/// §3.7): a task waits as while the agent works, and goes in once it closed.
#[test]
fn a_task_waits_while_a_menu_is_open() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let sid = rig.sid.clone();
        rig.sessions.get_mut(&sid).unwrap().chat.set_menu(true);
        let task = enqueue(&mut rig, &phone, "AFTER_THE_MENU");
        passes(&mut rig, 3);
        assert_eq!(said(&rig, &task), "delivered (agent working)");
        assert!(attempts(&rig, &task).is_empty());
        rig.sessions.get_mut(&sid).unwrap().chat.set_menu(false);
        rig.until(|r| input(r).contains("AFTER_THE_MENU")).await;
        complete(&mut rig, &task).await;
    });
}

/// The phone stops the task from its mailbox while its prompt is on its way,
/// and the worker writes nothing of it: Paused, `interrupted`, never tried
/// again.
#[test]
fn a_stopped_task_whose_prompt_was_never_written_isnt_tried_again() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let host = mb_host(&mut rig, root, &os);
        r9_link_up(&mut rig);
        let epoch = writes_nothing(&mut rig);
        let task = enqueue(&mut rig, &host.s.phone, "STOPPED_ON_ITS_WAY");
        passes(&mut rig, 1);
        assert_eq!(attempts(&rig, &task).len(), 1);
        an_inbox(&rig, &an_interrupt(&task, None), start + HOUR);
        an_admit(&mut rig);
        assert_eq!(intent(&rig, &task), Some(false), "kept");
        assert_eq!(said(&rig, &task), "delivered");
        nothing_written(&mut rig, false).await;
        writes_again(&mut rig, epoch);
        passes(&mut rig, 5);
        assert_eq!(said(&rig, &task), "paused (interrupted)");
        assert_eq!(intent(&rig, &task), Some(true));
        assert_eq!(attempts(&rig, &task).len(), 1);
        assert!(!input(&rig).contains("STOPPED_ON_ITS_WAY"));
    });
}

/// A prompt the session host refuses as invalid can never run: its task is
/// Paused, `failed`, after one attempt, for a person to decide.
#[test]
fn a_prompt_refused_as_invalid_fails_its_task() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let mut task = rig.task();
        // No receipt can name it (`Provenance::valid`).
        task.task_id = "no uuid".into();
        rig.enqueue(&task);
        rig.until(|r| said(r, "no uuid") == "paused (failed)").await;
        passes(&mut rig, 3);
        let all = attempts(&rig, "no uuid");
        assert_eq!(all.len(), 1, "{all:?}");
        assert_eq!(all[0].1.as_deref(), Some("not_started"));
        assert!(!input(&rig).contains("COLLAB_TEST_PROMPT"));
    });
}
