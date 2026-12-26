// The access requests in the bridge (`cred_requests.rs`,
// `cred_requests_pass.rs`), on the local rig with the lock state's agent and
// Station (`lock_pass_tests.rs`): included after it. The hints' own rules are
// `session_protocol/r9/cred_request_tests.rs`'s; a request from the command
// to the agent's line is `tests/custody_unlock_binary.rs`'s.

use crate::memory::cred_agent::{CredAgent, Reply, Request};
use crate::runtime::cred_requests as kept;
use atem_client::credentials::CredRequest;
use atem_client::credentials::request::REQUEST_LIFETIME_MS;
use atem_client::push::{CredRequestHint, CredRequestHintState, CredRequestReason};
use atem_client::session::creds::{
    CredAnswer, CredAnswerOutcome, CredAnswerResult, CredRequestsResult, CredsRequest,
};

const FISH: &str = "FISH_AUDIO_DEMO_KEY";
const WHY: &str = "Run the audio test";

/// `atem cred request` from the rig's session, or from a terminal.
fn ask(rig: &mut LocalRig, in_session: bool, reference: &str) -> Option<String> {
    let sid = rig.sid.clone();
    let from = in_session.then_some(&sid);
    rig.bridge
        .cred_request(from, reference.into(), WHY.into())
        .unwrap()
}

/// One of a custodian's requests, and its answer.
fn custodian(rig: &mut LocalRig, request: CredsRequest) -> Value {
    let calls = vec![("att".to_string(), request)];
    let mut replies = rig.bridge.cred_requests_pass(
        calls,
        &mut Cx {
            client: &rig.app.astation_client,
            sessions: &mut rig.sessions,
        },
    );
    let (attachment, bytes) = replies.remove(0);
    assert_eq!((attachment.as_str(), replies.len()), ("att", 0));
    serde_json::from_slice(&bytes).unwrap()
}

fn open(rig: &mut LocalRig) -> Vec<CredRequest> {
    let id = uuid::Uuid::new_v4().to_string();
    let answer = custodian(rig, CredsRequest::Requests { id: id.clone() });
    CredRequestsResult::from_data(&answer["data"])
        .unwrap()
        .requests
}

fn answered(rig: &mut LocalRig, request_id: &str, answer: CredAnswer) -> CredAnswerOutcome {
    let got = custodian(rig, answer_of(request_id, answer));
    let result = CredAnswerResult::from_data(&got["data"]).unwrap();
    assert_eq!(result.request_id, request_id);
    result.outcome
}

fn answer_of(request_id: &str, answer: CredAnswer) -> CredsRequest {
    CredsRequest::Answer {
        id: uuid::Uuid::new_v4().to_string(),
        request_id: request_id.into(),
        answer,
    }
}

/// Atem's lines waiting for or given to a session, in the store.
fn lines(rig: &LocalRig) -> Vec<WorkRecord> {
    let store = rig.bridge.work.store.as_ref().unwrap();
    let open = store.open_tasks().unwrap();
    open.into_iter().filter(|r| r.atem_line).collect()
}

fn db(rig: &LocalRig) -> &rusqlite::Connection {
    &rig.bridge.work.store.as_ref().unwrap().db
}

#[test]
fn a_request_is_open_once_for_each_reference_of_an_asker() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        rig.unpin();
        let sid = rig.sid.clone();
        let unpaired = rig.bridge.cred_request(Some(&sid), FISH.into(), WHY.into());
        assert!(unpaired.is_err(), "no list");
        lock_rig(&mut rig, root);
        rig.joins(&sid).await;

        let first = ask(&mut rig, true, FISH).unwrap();
        assert_eq!(ask(&mut rig, true, "fish_audio_demo_key").unwrap(), first);
        let agora = ask(&mut rig, true, "Agora:Playground").unwrap();
        let terminal = ask(&mut rig, false, FISH).unwrap();
        assert_eq!(ask(&mut rig, false, FISH).unwrap(), terminal);
        let blank = rig.bridge.cred_request(None, "OTHER".into(), " ".into());
        assert!(blank.unwrap_err().to_string().starts_with("why is 1 to"));

        let mut all = open(&mut rig);
        assert!(all.is_sorted_by_key(|r| r.created_at), "oldest first");
        all.sort_by_key(|r| (r.session_id.is_none(), r.reference.starts_with("Agora")));
        let ids: Vec<&str> = all.iter().map(|r| r.request_id.as_str()).collect();
        assert_eq!(ids, [&first, &agora, &terminal]);
        assert_eq!(
            (all[0].reference.as_str(), all[0].why.as_str()),
            (FISH, WHY)
        );
        assert_eq!(all[0].session_id.as_deref(), Some(sid.as_str()));
        let from_terminal = &all[2];
        assert_eq!(
            (&from_terminal.session_id, &from_terminal.repo),
            (&None, &None)
        );
    });
}

/// The first answer is recorded and the credential read again; a later one
/// changes nothing, and neither does one to a request this host never had.
#[test]
fn the_first_answer_stays() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let (_, _, station) = lock_rig(&mut rig, root);
        let id = ask(&mut rig, true, FISH).unwrap();
        let recorded = answered(&mut rig, &id, CredAnswer::Project);
        assert_eq!(recorded, CredAnswerOutcome::Recorded);
        pass_until(&mut rig, "the read after the approval", |_| {
            !station.read.lock().unwrap().is_empty()
        });
        assert!(open(&mut rig).is_empty());
        let again = answered(&mut rig, &id, CredAnswer::Denied);
        assert_eq!(again, CredAnswerOutcome::Ended);
        let unknown = uuid::Uuid::new_v4().to_string();
        let unknown = answered(&mut rig, &unknown, CredAnswer::Host);
        assert_eq!(unknown, CredAnswerOutcome::Ended);

        let id = ask(&mut rig, false, "A_KEY").unwrap();
        let recorded = answered(&mut rig, &id, CredAnswer::Denied);
        assert_eq!(recorded, CredAnswerOutcome::Recorded);
        assert_eq!(*station.read.lock().unwrap(), [FISH], "no read on a denial");
        let prompts: Vec<String> = lines(&rig).into_iter().map(|r| r.task.prompt).collect();
        let approved = format!("{FISH}: approved for this project");
        assert_eq!(prompts, [approved], "one line, and a terminal gets none");
    });
}

/// After a denial the session's requests for that reference stop, and its
/// lookups are told of it, until the session ends. A terminal may ask again.
#[test]
fn a_denial_lasts_as_long_as_its_session() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        lock_rig(&mut rig, root);
        let sid = rig.sid.clone();
        for in_session in [true, false] {
            let id = ask(&mut rig, in_session, FISH).unwrap();
            answered(&mut rig, &id, CredAnswer::Denied);
        }
        assert_eq!(ask(&mut rig, true, FISH), None);
        assert_eq!(ask(&mut rig, true, "fish_audio_demo_key"), None);
        assert!(ask(&mut rig, true, "OTHER").is_some());
        assert!(ask(&mut rig, false, FISH).is_some());
        assert_eq!(rig.bridge.caller_in(sid.as_str()).denied, [FISH]);
        let prompts: Vec<String> = lines(&rig).into_iter().map(|r| r.task.prompt).collect();
        assert_eq!(prompts, [format!("{FISH}: denied")]);

        let session = rig.sessions.remove(&sid).unwrap();
        pass(&mut rig);
        assert!(kept::denied(db(&rig), sid.as_str()).unwrap().is_empty());
        rig.sessions.insert(sid, session);
    });
}

#[test]
fn the_line_names_where_it_was_approved() {
    let line = |answer| super::super::cred_requests_pass::line(FISH, answer);
    let approved = |given| format!("{FISH}: approved for {given}");
    assert_eq!(line(CredAnswer::Session), approved("this session"));
    assert_eq!(line(CredAnswer::Repo), approved("this repo"));
    assert_eq!(line(CredAnswer::Project), approved("this project"));
    assert_eq!(line(CredAnswer::Host), approved("this host"));
    assert_eq!(line(CredAnswer::Global), approved("every host"));
    assert_eq!(line(CredAnswer::Denied), format!("{FISH}: denied"));
}

/// The agent reads the answer as one line of Atem's own when it can take it;
/// the line is no task turn of its chat and takes no reply.
#[test]
fn the_answer_comes_into_the_session_as_atems_line() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        lock_rig(&mut rig, root);
        let id = ask(&mut rig, true, FISH).unwrap();
        answered(&mut rig, &id, CredAnswer::Session);
        let [record] = &lines(&rig)[..] else {
            panic!("one line")
        };
        let task = record.task.task_id.clone();
        let input = rig.fake.join("input");
        let read = || std::fs::read_to_string(&input).unwrap_or_default();
        let line = format!("] {FISH}: approved for this session");
        rig.until(|_| read().contains(&line)).await;
        rig.until(|r| stored_record(r, &task).user_message_id.is_some())
            .await;
        let text = read();
        assert!(text.contains("] This tag changes with every prompt."));
        for other in ["Atem task", "Result of task", "] begin", &id, WHY] {
            assert!(!text.contains(other), "{other}: {text}");
        }
        let refused = reply(&mut rig, &task, "thanks", &[]).unwrap_err();
        assert!(refused.contains("takes no reply"), "{refused}");
        let message = stored_record(&rig, &task).user_message_id.unwrap();
        let chat = &rig.sessions[&rig.sid].chat;
        assert!(chat.retains(&message) && chat.task_mark(&message).is_none());
        std::fs::write(rig.fake.join("complete"), "").unwrap();
        rig.until(|r| stored_record(r, &task).state.status == Status::Completed)
            .await;
    });
}

/// The line is a task of Atem's own: with its turn's end unknown (its agent
/// exited in it) it is Completed all the same, and nobody has to decide.
#[test]
fn a_line_whose_turn_ends_unknown_is_completed() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        lock_rig(&mut rig, root);
        let id = ask(&mut rig, true, FISH).unwrap();
        answered(&mut rig, &id, CredAnswer::Session);
        let task = lines(&rig)[0].task.task_id.clone();
        let state = |r: &LocalRig| stored_record(r, &task).state;
        rig.until(|r| state(r).status == Status::Working).await;
        std::fs::write(rig.fake.join("exit"), "").unwrap();
        rig.until(|r| state(r).finished()).await;
        assert_eq!(state(&rig).status, Status::Completed);
        assert_eq!(rig.bridge.tasks_status().unwrap().undecided, 0);
    });
}

/// A request from a terminal made at `created_at`.
fn made_at(created_at: u64) -> CredRequest {
    CredRequest {
        request_id: uuid::Uuid::new_v4().to_string(),
        reference: "A_KEY".into(),
        why: WHY.into(),
        session_id: None,
        project_id: None,
        repo: None,
        created_at,
        expires_at: created_at + REQUEST_LIFETIME_MS,
    }
}

/// Unanswered, a request ends with its 24 hours or with its session.
#[test]
fn a_request_ends_with_its_day_or_its_session() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        lock_rig(&mut rig, root);
        let old = made_at(host_now().wall_ms - REQUEST_LIFETIME_MS);
        kept::add(db(&rig), &old).unwrap();
        let of_session = ask(&mut rig, true, FISH).unwrap();
        let of_terminal = ask(&mut rig, false, FISH).unwrap();
        let ids = |rig: &mut LocalRig| -> BTreeSet<String> {
            open(rig).into_iter().map(|r| r.request_id).collect()
        };
        let still = [of_session.clone(), of_terminal.clone()];
        assert_eq!(ids(&mut rig), still.into(), "its day passed");
        let ended = answered(&mut rig, &old.request_id, CredAnswer::Host);
        assert_eq!(ended, CredAnswerOutcome::Ended);

        let sid = rig.sid.clone();
        let session = rig.sessions.remove(&sid).unwrap();
        assert_eq!(ids(&mut rig), [of_terminal].into());
        let ended = answered(&mut rig, &of_session, CredAnswer::Host);
        assert_eq!(ended, CredAnswerOutcome::Ended);
        rig.sessions.insert(sid, session);
        assert!(lines(&rig).is_empty(), "nothing was said to anyone");
    });
}

/// A custodian is listed as many requests as one answer takes, the oldest.
#[test]
fn the_oldest_requests_are_listed() {
    use atem_client::session::creds::MAX_REQUESTS;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        lock_rig(&mut rig, root);
        let now = host_now().wall_ms;
        for i in 0..=MAX_REQUESTS as u64 {
            kept::add(db(&rig), &made_at(now - i)).unwrap();
        }
        let listed = open(&mut rig);
        assert_eq!(listed.len(), MAX_REQUESTS);
        assert!(listed.iter().all(|r| r.created_at < now));
    });
}

/// A kept row that doesn't read is dropped, and nothing else stops for it.
#[test]
fn a_kept_row_that_doesnt_read_is_dropped() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        lock_rig(&mut rig, root);
        let id = ask(&mut rig, true, FISH).unwrap();
        let good = made_at(host_now().wall_ms).to_json().to_string();
        for (request, hinted) in [
            ("no JSON", "[]"),
            (r#"{"request_id":"another build's"}"#, "[]"),
            (&good, "no list"),
        ] {
            let row = "INSERT INTO cred_requests(id, request, hinted) VALUES('odd', ?1, ?2)";
            db(&rig).execute(row, [request, hinted]).unwrap();
            pass(&mut rig);
            assert!(!rig.bridge.work.error && rig.bridge.hosting_enabled());
            let left: Vec<String> = open(&mut rig).into_iter().map(|r| r.request_id).collect();
            assert_eq!(left, [id.as_str()]);
            let rows = "SELECT count(*) FROM cred_requests";
            let rows: u32 = db(&rig).query_row(rows, [], |r| r.get(0)).unwrap();
            assert_eq!(rows, 1);
        }
    });
}

/// Requests and denials go with the pairing: when the host's list says it was
/// removed, and when none is pinned. A list that is there and doesn't open
/// keeps them. Passes after that write nothing.
#[test]
fn requests_and_denials_go_with_the_pairing() {
    use atem_client::membership::entry::Action;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let (mut log, _, _) = lock_rig(&mut rig, root);
        let sid = rig.sid.clone();
        let asked = |rig: &mut LocalRig| {
            kept::add(db(rig), &made_at(host_now().wall_ms)).unwrap();
            kept::deny(db(rig), sid.as_str(), FISH).unwrap();
            pass(rig);
        };
        let left = |rig: &LocalRig| {
            let denied = kept::denied(db(rig), sid.as_str()).unwrap();
            (kept::open(db(rig)).unwrap().len(), denied.len())
        };
        asked(&mut rig);
        assert_eq!(left(&rig), (1, 1));
        let host_id = "host".to_string();
        log.append(MAC, Action::RemoveHost { host_id });
        let removal = log.entries.last().unwrap().object().clone();
        rig.app.removal = vec![vec![removal]];
        pass(&mut rig);
        assert_eq!(left(&rig), (0, 0), "removed");

        let list = rig.bridge.membership.take();
        rig.bridge.membership_error = Some("it doesn't open".into());
        asked(&mut rig);
        assert_eq!(left(&rig), (1, 1));
        rig.bridge.membership_error = None;
        pass(&mut rig);
        assert_eq!(left(&rig), (0, 0), "no list");

        // Another connection's `data_version` moves with any write.
        let path = db(&rig).path().unwrap().to_string();
        let other = rusqlite::Connection::open(path).unwrap();
        let version = || -> i64 {
            let version = "PRAGMA data_version";
            other.query_row(version, [], |r| r.get(0)).unwrap()
        };
        let before = version();
        kept::forget_all(db(&rig)).unwrap();
        assert_eq!(version(), before, "nothing to forget");
        kept::deny(db(&rig), sid.as_str(), FISH).unwrap();
        assert_ne!(version(), before);
        drop(list);
    });
}

/// A command is told where it looks from only with what the owner denied its
/// session: asked before the first pass, the store opens for it; while it
/// can't be opened or read, nothing is told and nothing is looked up.
#[test]
fn a_lookup_waits_for_the_denials() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        lock_rig(&mut rig, root);
        let sid = rig.sid.clone();
        rig.joins(&sid).await;
        kept::deny(db(&rig), sid.as_str(), FISH).unwrap();
        rig.bridge.work.available = true;
        rig.bridge.work.store = None;
        let told = rig.bridge.caller_in(sid.as_str());
        assert_eq!(
            (told.denied.as_slice(), &told.untold),
            (&[FISH.to_string()][..], &None)
        );

        rig.bridge.work.store = None;
        let later = Instant::now() + Duration::from_secs(60);
        rig.bridge.work.store_retry = Some(("it is locked".into(), later));
        let untold = rig.bridge.caller_in(sid.as_str());
        assert!(untold.untold.is_some() && untold.denied.is_empty());
        rig.bridge.work.store_retry = None;
        assert_eq!(rig.bridge.caller_in(sid.as_str()), told);
        db(&rig).execute("DROP TABLE cred_denials", []).unwrap();
        assert_eq!(rig.bridge.caller_in(sid.as_str()), untold);
    });
}

/// While the store can't take an answer the custodian is told `busy` and
/// nothing is recorded: the same answer sent again is the first.
#[test]
fn an_answer_that_cant_be_kept_is_busy() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        lock_rig(&mut rig, root);
        let id = ask(&mut rig, true, FISH).unwrap();
        rig.bridge.work.error = true;
        let busy = custodian(&mut rig, answer_of(&id, CredAnswer::Host));
        assert_eq!(busy["data"]["code"], "busy", "{busy}");
        rig.bridge.work.error = false;
        // The session's queue is full: the line has no room.
        for _ in 0..crate::runtime::host_work::MAX_QUEUED {
            rig.enqueue(&rig.task());
        }
        let busy = custodian(&mut rig, answer_of(&id, CredAnswer::Host));
        assert_eq!(busy["data"]["code"], "busy", "{busy}");
        assert_eq!(open(&mut rig).len(), 1);
        let all = "DELETE FROM work";
        db(&rig).execute(all, []).unwrap();
        let recorded = answered(&mut rig, &id, CredAnswer::Host);
        assert_eq!(recorded, CredAnswerOutcome::Recorded);
    });
}

/// The access requests' hints the rig's link carried since the last look.
/// Nothing else on it says what was asked for.
fn cred_hints(
    sent: &mut crate::websocket_client::SentForTest,
    log: &TestLog,
) -> Vec<CredRequestHint> {
    let now = host_now().wall_ms;
    let mut hints = Vec::new();
    for text in sent.texts() {
        assert!(!text.contains(FISH) && !text.contains(WHY), "{text}");
        let message: Value = serde_json::from_str(&text).unwrap_or_default();
        if message["op"] != "push_hint" {
            continue;
        }
        for hint in message["hints"].as_array().unwrap() {
            let object = atem_client::SignedObject::parse(hint.to_string().as_bytes()).unwrap();
            let client = atem_client::push::Verifier::Client;
            hints.push(CredRequestHint::verify(&object, &log.log, now, client).unwrap());
        }
    }
    hints
}

fn reason(hint: &CredRequestHint) -> Option<CredRequestReason> {
    match hint.state() {
        CredRequestHintState::Open { .. } => None,
        CredRequestHintState::Resolved { reason, .. } => Some(*reason),
    }
}

/// A request is hinted to each custodian once the link is up, once over the
/// runtime's restarts too, and resolved by its answer or its end.
#[test]
fn a_request_is_hinted_once_and_resolved_at_its_end() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let (log, _, _) = lock_rig(&mut rig, root);
        let mut sent = rig.app.astation_client.capture_sent_for_test();
        let id = ask(&mut rig, true, FISH).unwrap();
        pass(&mut rig);
        assert!(cred_hints(&mut sent, &log).is_empty(), "no link");
        rig.app.astation_routed = true;
        rig.app.astation_link_gen = 7;
        pass(&mut rig);
        let hints = cred_hints(&mut sent, &log);
        let [hint] = &hints[..] else {
            panic!("one custodian: {hints:?}")
        };
        assert_eq!((hint.key().id.as_str(), reason(hint)), (id.as_str(), None));
        let ack = atem_client::push::push_ack(&[hint.identity()]).to_string();
        rig.bridge.r9.relay_message(&ack);
        pass(&mut rig);
        assert_eq!(kept::open(db(&rig)).unwrap()[0].hinted, [MAC]);

        // As a runtime that starts again has it: nothing of it tracked.
        rig.bridge.r9.reset_push();
        pass(&mut rig);
        assert!(cred_hints(&mut sent, &log).is_empty(), "no second hint");
        answered(&mut rig, &id, CredAnswer::Denied);
        pass(&mut rig);
        let hints = cred_hints(&mut sent, &log);
        let ends: Vec<_> = hints.iter().map(reason).collect();
        assert_eq!(ends, [Some(CredRequestReason::Denied)]);

        let id = ask(&mut rig, true, "OTHER").unwrap();
        pass(&mut rig);
        assert_eq!(cred_hints(&mut sent, &log).len(), 1);
        let sid = rig.sid.clone();
        let session = rig.sessions.remove(&sid).unwrap();
        pass(&mut rig);
        let hints = cred_hints(&mut sent, &log);
        let ends: Vec<_> = hints
            .iter()
            .map(|h| (h.key().id.as_str(), reason(h)))
            .collect();
        assert_eq!(ends, [(id.as_str(), Some(CredRequestReason::Ended))]);
        rig.sessions.insert(sid, session);

        let id = ask(&mut rig, false, FISH).unwrap();
        pass(&mut rig);
        let hints = cred_hints(&mut sent, &log);
        assert_eq!(hints.iter().map(reason).collect::<Vec<_>>(), [None]);
        answered(&mut rig, &id, CredAnswer::Global);
        pass(&mut rig);
        let hints = cred_hints(&mut sent, &log);
        let ends: Vec<_> = hints.iter().map(reason).collect();
        assert_eq!(ends, [Some(CredRequestReason::Approved)]);
    });
}

/// The rig's agent, and how often it was told to drop the keys it opened.
struct Forgets(
    Arc<std::sync::Mutex<CredAgent>>,
    std::sync::atomic::AtomicUsize,
);

impl crate::memory::cred_agent::CredAgentApi for Forgets {
    fn call(&self, request: Request) -> anyhow::Result<Reply> {
        if matches!(request, Request::CredForget) {
            self.1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        self.0.call(request)
    }
}

/// What a session opened, its own rows' keys among that, is dropped when it
/// ends.
#[test]
fn a_sessions_end_drops_the_opened_keys() {
    use std::sync::atomic::Ordering::SeqCst;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let (_, agent, station) = lock_rig(&mut rig, root);
        let agent = Arc::new(Forgets(agent, Default::default()));
        let source = crate::runtime::custody::jobs::Given(agent.clone(), None);
        rig.bridge.locks = Locks::new(Arc::new(source), station, None);
        // The first look since the runtime started drops them too.
        pass_until(&mut rig, "the first look", |_| agent.1.load(SeqCst) == 1);
        for _ in 0..3 {
            pass(&mut rig);
        }
        assert_eq!(agent.1.load(SeqCst), 1);
        let sid = rig.sid.clone();
        let session = rig.sessions.remove(&sid).unwrap();
        pass_until(&mut rig, "the drop", |_| agent.1.load(SeqCst) == 2);
        rig.sessions.insert(sid, session);
    });
}
