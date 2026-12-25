// The owner's channel ops on a host sender's task (host-work-v1 §11.2,
// §11.5; design I.4.5; Astation's asks, #120 comments 7028723996 and
// 7082465179, the second for `reply_query`), in the bridge: the receiving
// host of the admission tests (`sp_host`: host B with an encryption key,
// project `build` holding both hosts with messaging on), B's task admitted
// through the mailbox, and the phone (a native member holding `control`: the
// owner) asking over its channel. Every other caller is answered exactly as
// a missing task is. Every name here starts with `oo_`.

/// B's task with the text `text` admitted: the item, its id the task's.
fn oo_admitted(rig: &mut LocalRig, host: &mut MbHost, text: &str) -> WorkTask {
    let mut item = ad_item(rig);
    item.prompt = text.into();
    let object = ad_request(rig, host, &item);
    ad_deliver(rig, host, &[object]);
    ad_admit(rig);
    assert!(ad_work(rig, &item).is_some());
    item
}

/// The task `task` running on the rig's session, its turn known: the agent
/// may reply.
fn oo_runs(rig: &LocalRig, task: &str) -> WorkRecord {
    let mut record = stored_record(rig, task);
    rig.bridge.record_agent(&mut record, rig.agent());
    record.status.state = WorkState::Submitted;
    record.turn_id = Some("turn-1".into());
    let store = rig.bridge.work.store.as_ref().unwrap();
    store.save_work(&record).unwrap();
    record
}

/// `who` sends `req` as its channel hands it to the bridge: the bytes it
/// sends read first by the shared core's strict reader (what the r9 engine
/// decodes before queueing a host-work request).
fn oo_ask(
    rig: &mut LocalRig,
    who: &Authority,
    req: &hw::Request,
) -> Result<ResultBody, HostWorkError> {
    let read = hw::Request::decode(req.to_json().to_string().as_bytes())
        .unwrap_or_else(|code| panic!("{code}: {req:?}"));
    ask_req(rig, who, &read)
}

/// `who` asks `q`, through [`oo_ask`].
fn oo_q(rig: &mut LocalRig, who: &Authority, q: Q<'_>) -> Result<ResultBody, HostWorkError> {
    let req = q.request(rig.bridge.work_host());
    oo_ask(rig, who, &req)
}

/// `who`'s `work_resolve` of `task` as `failed{detail}`.
fn oo_resolve(
    rig: &mut LocalRig,
    who: &Authority,
    task: &str,
    detail: &str,
) -> (hw::Request, Result<ResultBody, HostWorkError>) {
    let req = hw::Request::WorkResolve {
        v: 1,
        id: uuid::Uuid::new_v4().to_string(),
        host: rig.bridge.work_host(),
        task_id: task.into(),
        resolution: hw::Resolution::Failed {
            detail: detail.into(),
        },
    };
    let reply = oo_ask(rig, who, &req);
    (req, reply)
}

/// `reply`, the answer to `req`, read back by the client core's strict
/// reader as a channel reads it: the status it carries (it answers `req`).
fn oo_read(req: &hw::Request, reply: Result<ResultBody, HostWorkError>) -> WorkStatus {
    let body = reply.expect("a work result");
    let json = hw::result(
        &uuid::Uuid::new_v4().to_string(),
        req.id(),
        req.host(),
        &uuid::Uuid::new_v4().to_string(),
        "channel",
        body.clone(),
    );
    let response = hw::Response::from_data(&json["data"]).expect("the reader takes it");
    assert!(response.answers(req), "it answers the request: {body:?}");
    status(Ok(body))
}

/// The host's list as these tests extend it: the viewer (`view` only), a
/// service on this host (a task's ops) and a browser grant of the Mac's for
/// this host, each carried to the host (the grant needs none), and the Mac.
struct OoCallers {
    mac: Authority,
    viewer: Authority,
    service: Authority,
    browser: Authority,
}

fn oo_callers(rig: &mut LocalRig, host: &mut MbHost) -> OoCallers {
    use crate::session_protocol::membership::r9log::host_now as now;
    use atem_client::channel::Principal;
    let expiry = host_now().wall_ms + 3 * HOUR;
    let entry = host.s.log.add_native("dev-viewer", &["view"]);
    carry(rig, &host.s.log, entry);
    let entry = host.s.log.add_service(
        "svc-oo",
        &["host"],
        None,
        &["notify", "prompt", "view"],
        expiry,
    );
    carry(rig, &host.s.log, entry);
    let (grant, _) = host.s.log.grant(
        MAC,
        "aaaaaaaa-1111-4111-8111-0000000000aa",
        "host",
        1,
        None,
        &["notify", "prompt", "view"],
        host_now().wall_ms - 1_000,
        host_now().wall_ms + HOUR - 60_000,
    );
    let browser = Authority::resolve(
        &host.s.log.log,
        &Principal::browser(&grant).unwrap(),
        Some(&grant),
        "host",
        1,
        &now(),
        &|_| false,
    )
    .unwrap();
    let native = |id: &str| Principal::Native {
        device_id: id.into(),
    };
    OoCallers {
        mac: resolve(&host.s.log, native(MAC)),
        viewer: resolve(&host.s.log, native("dev-viewer")),
        service: resolve(
            &host.s.log,
            Principal::Service {
                device_id: "svc-oo".into(),
            },
        ),
        browser,
    }
}

/// What every owner's request naming a task (`work_query`, `reply_query`,
/// `work_interrupt`, `work_resolve`) of `who` naming `task` is answered
/// with.
fn oo_answers(
    rig: &mut LocalRig,
    who: &Authority,
    task: &str,
) -> Vec<Result<ResultBody, HostWorkError>> {
    vec![
        oo_q(rig, who, Q::Query(task)),
        oo_q(rig, who, Q::Reply(task)),
        oo_q(rig, who, Q::Interrupt(task)),
        oo_resolve(rig, who, task, "agent exited").1,
    ]
}

/// The owner (the phone, a native member holding `control`) queries a host
/// sender's task over its channel, and resolves it once its
/// outcome is unknown: `failed` with the detail, `resolved{by, at}` its own
/// principal, the alert ended, durable before the answer; the same
/// resolution again returns the recorded status, another is
/// `request_id_reused`; `work_query` then shows the resolver. Each answer is
/// read by the client core's strict reader as the answer to its request. The status owed to B shows the task `failed`.
#[test]
fn the_owner_queries_and_resolves_a_host_senders_task() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = sp_host(&mut rig, root, &os);
        let item = oo_admitted(&mut rig, &mut host, "OO_RESOLVE");
        let task = item.task_id.clone();
        let owner = host.s.phone.clone();
        let req = Q::Query(&task).request(rig.bridge.work_host());
        let queued = oo_read(&req, oo_ask(&mut rig, &owner, &req));
        assert_eq!(queued, stored_record(&rig, &task).status);
        assert_eq!(queued.state, WorkState::Queued);
        // Not of unknown outcome: `forbidden`, as for any delegated task.
        assert_eq!(oo_resolve(&mut rig, &owner, &task, "x").1, forbidden());
        let record = stored_record(&rig, &task);
        ad_set_state(&rig, &record, WorkState::OutcomeUnknown);
        assert_eq!(
            rig.bridge
                .work
                .store
                .as_ref()
                .unwrap()
                .unresolved()
                .unwrap()
                .0,
            1,
            "its alert"
        );
        let (req, reply) = oo_resolve(&mut rig, &owner, &task, "agent exited");
        let resolved = oo_read(&req, reply);
        assert_eq!(
            (resolved.state, resolved.detail.as_str()),
            (WorkState::Failed, "agent exited")
        );
        assert_eq!(resolved.resolved.as_ref().unwrap().by, PHONE);
        assert_eq!(stored_record(&rig, &task).status, resolved, "durable");
        assert_eq!(
            rig.bridge
                .work
                .store
                .as_ref()
                .unwrap()
                .unresolved()
                .unwrap()
                .0,
            0,
            "its alert ended"
        );
        // The same resolution, from another owner (the Mac): the recorded
        // status, the first resolver kept; another: `request_id_reused`.
        let callers = oo_callers(&mut rig, &mut host);
        let (req, reply) = oo_resolve(&mut rig, &callers.mac, &task, "agent exited");
        assert_eq!(oo_read(&req, reply), resolved);
        assert_eq!(
            oo_resolve(&mut rig, &owner, &task, "another reason").1,
            Err("request_id_reused".into())
        );
        let req = Q::Query(&task).request(rig.bridge.work_host());
        assert_eq!(oo_read(&req, oo_ask(&mut rig, &owner, &req)), resolved);
        // B's status of the item shows the task failed.
        rig.bridge.mail_statuses();
        assert_eq!(ad_progress(&rig, &item).state, WorkState::Failed);
    });
}

/// A host sender's task completed at its turn's end is stored with the
/// result that names its reply (the reply's digest; none when the turn
/// wrote nothing), and the owner's `work_query` of it reads and answers, by
/// the client core's strict reader.
#[test]
fn the_owner_reads_a_host_senders_task_completed_with_the_reply_named() {
    use crate::runtime::turn_results::{REPLY_IS_THE_RESULT, WITHOUT_AN_ANSWER};
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = sp_host(&mut rig, root, &os);
        let first = oo_admitted(&mut rig, &mut host, "OO_NAMED").task_id;
        let second = oo_admitted(&mut rig, &mut host, "OO_SILENT").task_id;
        let owner = host.s.phone.clone();
        let reply = hw::digest(b"Done: /v2/orders is live");
        for (task, named, detail) in [
            (&first, Some(reply.as_str()), REPLY_IS_THE_RESULT),
            (&second, None, WITHOUT_AN_ANSWER),
        ] {
            let result = hw::ContextSnapshot::naming_reply(task, named);
            assert!(!result.valid(), "no memory or vault snapshot");
            let mut record = stored_record(&rig, task);
            record.status.state = WorkState::Completed;
            record.status.detail = detail.into();
            record.status.result = Some(result.clone());
            rig.bridge
                .work
                .store
                .as_ref()
                .unwrap()
                .complete_task(&record, None)
                .unwrap();
            let stored = stored_record(&rig, task).status;
            assert_eq!(
                (stored.state, stored.result.as_ref()),
                (WorkState::Completed, Some(&result)),
                "{task}"
            );
            let req = Q::Query(task).request(rig.bridge.work_host());
            let read = oo_read(&req, oo_ask(&mut rig, &owner, &req));
            assert_eq!(read, stored, "{task}");
            assert!(read.result.unwrap().names_reply_of(task), "{task}");
        }
    });
}

/// The owner interrupts a host sender's task's running turn over
/// its channel, as §11.2 says: before its dispatch the answer is the
/// status with `not running` (nothing written or stored); in its turn the
/// answer is the status as it stood, one Esc is written at once on the
/// host's authority (no intent), and the turn ends interrupted, the task
/// `failed` (`turn interrupted`).
#[test]
fn the_owner_interrupts_a_host_senders_task() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = sp_host(&mut rig, root, &os);
        let task = oo_admitted(&mut rig, &mut host, "OO_INTERRUPT").task_id;
        let owner = host.s.phone.clone();
        let before = stored_record(&rig, &task).status;
        let req = Q::Interrupt(&task).request(rig.bridge.work_host());
        let idle = oo_read(&req, oo_ask(&mut rig, &owner, &req));
        assert_eq!(idle.detail, details::NOT_RUNNING);
        assert_eq!(stored_record(&rig, &task).status, before, "nothing stored");
        let sid = rig.sid.clone();
        rig.joins(&sid).await;
        // Host senders' gate open for the start (this rig's passes keep no
        // Station link).
        rig.bridge.start_view().gates.set_mailbox(true);
        turn_journaled(&mut rig, &task, "OO_INTERRUPT").await;
        let attempt = stored_record(&rig, &task).status.receipt_id;
        let running = stored_record(&rig, &task).status;
        let req = Q::Interrupt(&task).request(rig.bridge.work_host());
        assert_eq!(oo_read(&req, oo_ask(&mut rig, &owner, &req)), running);
        assert!(pending_write(&rig, &attempt).is_some(), "written at once");
        settle(&mut rig).await;
        rig.until(|r| escs(r) == 1).await;
        assert!(intents(&rig, &task).is_empty(), "no intent");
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

/// No disclosure (Astation's asks): a host sender's task is answered to
/// every caller but the owner exactly as a task the host doesn't have (the
/// same code, no detail, nothing read or changed), for each of the owner's
/// ops, `reply_query` included: a native member without `control`, a
/// service, a browser grant.
#[test]
fn every_other_caller_is_answered_as_a_missing_task() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = sp_host(&mut rig, root, &os);
        let task = oo_admitted(&mut rig, &mut host, "OO_HIDDEN").task_id;
        let record = stored_record(&rig, &task);
        ad_set_state(&rig, &record, WorkState::OutcomeUnknown);
        let record = stored_record(&rig, &task);
        let callers = oo_callers(&mut rig, &mut host);
        let missing = uuid::Uuid::new_v4().to_string();
        // While this host's control state isn't read, a service is `busy`
        // whatever it names (ruling T32b): the missing task's answer too.
        // Once it reads, `forbidden`, as a missing task is.
        for checked in [false, true] {
            if checked {
                rig.bridge.work.controls_stood_in = true;
            }
            for (name, who) in [
                ("viewer", &callers.viewer),
                ("service", &callers.service),
                ("browser", &callers.browser),
            ] {
                let absent = oo_answers(&mut rig, who, &missing);
                if checked || name != "service" {
                    assert!(
                        absent.iter().all(|a| *a == forbidden()),
                        "{name}: {absent:?}"
                    );
                } else {
                    assert!(absent.iter().all(|a| *a == busy()), "{absent:?}");
                }
                assert_eq!(oo_answers(&mut rig, who, &task), absent, "{name}");
            }
        }
        // The owner, naming no task of this host's.
        let owner = host.s.phone.clone();
        assert_eq!(oo_answers(&mut rig, &owner, &missing), vec![forbidden(); 4]);
        // Nothing of the hidden task changed for any of them, and it is
        // still the owner's: the Mac's as the phone's.
        assert_eq!(stored_record(&rig, &task).status, record.status);
        assert_eq!(escs(&rig), 0);
        let (req, reply) = oo_resolve(&mut rig, &callers.mac, &task, "agent exited");
        let resolved = oo_read(&req, reply);
        assert_eq!(
            (resolved.state, resolved.resolved.unwrap().by.as_str()),
            (WorkState::Failed, "member:dev-mac")
        );
    });
}

/// `reply`, the answer to the `reply_query` `req`, read back by the client
/// core's strict reader as a channel reads it: the reply it carries (it
/// answers `req`: no reply yet, or one with the asked task's `result_id`).
fn oo_reply_read(
    req: &hw::Request,
    reply: Result<ResultBody, HostWorkError>,
) -> Option<atem_client::session::host_work::ResultReply> {
    let body = reply.expect("a reply result");
    let json = hw::result(
        &uuid::Uuid::new_v4().to_string(),
        req.id(),
        req.host(),
        &uuid::Uuid::new_v4().to_string(),
        "channel",
        body.clone(),
    );
    let response = hw::Response::from_data(&json["data"]).expect("the reader takes it");
    assert!(response.answers(req), "it answers the request: {body:?}");
    match body {
        ResultBody::Reply { reply } => reply,
        other => panic!("a reply result: {other:?}"),
    }
}

/// `who`'s `reply_query` of `task`, through [`oo_ask`], read back.
fn oo_reply(
    rig: &mut LocalRig,
    who: &Authority,
    task: &str,
) -> Option<atem_client::session::host_work::ResultReply> {
    let req = Q::Reply(task).request(rig.bridge.work_host());
    let reply = oo_ask(rig, who, &req);
    oo_reply_read(&req, reply)
}

/// Every row of every table of the host-work store, each table's rows
/// sorted: what a request that only reads leaves exactly as it was.
fn oo_store(rig: &LocalRig) -> std::collections::BTreeMap<String, Vec<String>> {
    let db = &rig.bridge.work.store.as_ref().unwrap().db;
    let tables: Vec<String> = db
        .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    tables
        .into_iter()
        .map(|table| {
            let mut q = db.prepare(&format!("SELECT * FROM \"{table}\"")).unwrap();
            let columns = q.column_count();
            let mut rows: Vec<String> = q
                .query_map([], |r| {
                    (0..columns)
                        .map(|i| r.get::<_, rusqlite::types::Value>(i))
                        .collect::<rusqlite::Result<Vec<_>>>()
                        .map(|row| format!("{row:?}"))
                })
                .unwrap()
                .map(Result::unwrap)
                .collect();
            rows.sort();
            (table, rows)
        })
        .collect()
}

/// Astation's ask (#120 comment 7082465179; host-work-v1 §11.2): the owner
/// (the phone, a native member holding `control`) reads a host sender's
/// task's reply over its channel with `reply_query`, in each state the reply goes through on this host: none yet
/// (`null`); `publishing` (its vault context being published: no context,
/// no time); `refused` (that publication refused); `submitted` (the agent's
/// corrected reply, through `atem message reply`'s path); and once the task
/// settled and its 30 days passed, `dropped` (no text, no context, the same
/// digest). Each answer is the reply as the store holds it (`row.wire()`),
/// its `result_id` the task's own, read by the client core's
/// strict reader as the answer to its request.
///
/// It is a read: after each query (twice, the owner and the Mac, both
/// owners) every row of the host-work store is as it was: the task, its
/// reply, the status and result owed to B, the outbox.
#[test]
fn the_owner_reads_a_host_senders_tasks_reply() {
    use crate::runtime::collab::results::{self, Binding, Reply, ResultRow};
    use atem_client::session::host_work::ReplyState;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = sp_host(&mut rig, root, &os);
        let task = oo_admitted(&mut rig, &mut host, "OO_REPLY").task_id;
        oo_runs(&rig, &task);
        rig.bridge.mail_statuses();
        let owner = host.s.phone.clone();
        let callers = oo_callers(&mut rig, &mut host);
        // Each owner reads `expected`; the store is as it was after both.
        let reads = |rig: &mut LocalRig, expected: Option<&ResultRow>| {
            let before = oo_store(rig);
            assert!(!before["work"].is_empty());
            assert_eq!(before["results"].is_empty(), expected.is_none());
            for who in [&owner, &callers.mac] {
                let read = oo_reply(rig, who, &task);
                assert_eq!(read, expected.map(ResultRow::wire));
                if let Some(reply) = &read {
                    assert_eq!(reply.result_id, hw::result_id(&task));
                }
            }
            assert_eq!(oo_store(rig), before, "a read changes nothing");
        };
        let row = |rig: &LocalRig| {
            results::load(&rig.bridge.work.store.as_ref().unwrap().db, &task)
                .unwrap()
                .unwrap()
        };

        // No reply yet.
        reads(&mut rig, None);
        // Publishing: a reply naming a vault entry, its context not yet
        // published.
        let publishing = ResultRow::new(
            Reply {
                binding: Binding {
                    task_id: task.clone(),
                    session_id: rig.sid.to_string(),
                    process_gen: rig.agent().process_gen,
                    turn_id: "turn-1".into(),
                },
                text: "OO_WITH_A_VAULT_ENTRY".into(),
                references: vec![crate::runtime::collab_context::ContextSpec::Vault {
                    reference: crate::runtime::collab_context::VaultRef::parse("v-oo:1@2").unwrap(),
                }],
                context: vec![],
                dropped: false,
                turn: false,
            },
            host_now().wall_ms,
        );
        let store = rig.bridge.work.store.as_ref().unwrap();
        let tx = store.db.unchecked_transaction().unwrap();
        results::submit(&tx, &publishing).unwrap();
        tx.commit().unwrap();
        rig.bridge.mail_statuses();
        let current = row(&rig);
        assert_eq!(current.state, ReplyState::Publishing);
        reads(&mut rig, Some(&current));
        // Refused: its publication refused for good.
        let store = rig.bridge.work.store.as_ref().unwrap();
        results::refuse(
            &store.db,
            &task,
            crate::runtime::collab_context::VAULT_CREDENTIAL,
        )
        .unwrap();
        rig.bridge.mail_statuses();
        let current = row(&rig);
        assert_eq!(current.state, ReplyState::Refused);
        reads(&mut rig, Some(&current));
        // Submitted: the agent's corrected reply, and its result owed to B,
        // sealed once.
        reply(&mut rig, &task, "OO_CORRECTED", &[]).unwrap();
        rig.bridge.mail_statuses();
        let current = row(&rig);
        assert_eq!(
            (current.state, current.reply.text.as_str()),
            (ReplyState::Submitted, "OO_CORRECTED")
        );
        reads(&mut rig, Some(&current));
        // Dropped: the task settled (`failed`), past its deadline a day,
        // then 30 days on: the reply's text and context go, its digest
        // stays.
        let store = rig.bridge.work.store.as_ref().unwrap();
        let settled = stored_record(&rig, &task);
        ad_set_state(&rig, &settled, WorkState::Failed);
        let after = settled.task.expires_at + crate::runtime::host_work::PAYLOAD_RETENTION_MS + 1;
        assert_eq!(store.drop_payloads(after).unwrap().tasks, 1);
        let kept = store
            .drop_kept_replies(
                host_now().wall_ms + crate::runtime::host_work::KEPT_REPLY_MS + 1,
                crate::runtime::host_work::KEPT_REPLY_BUDGET,
            )
            .unwrap();
        assert_eq!(kept.expired, 1);
        rig.bridge.mail_statuses();
        let current = row(&rig);
        assert!(current.reply.dropped && current.reply.text.is_empty());
        let dropped = current.wire();
        assert_eq!(
            (dropped.state, dropped.digest.as_str(), dropped.dropped),
            (ReplyState::Submitted, current.digest.as_str(), true)
        );
        reads(&mut rig, Some(&current));
    });
}

/// Review L1 (Astation's "a read, not `work_complete`, cancellation or
/// authority to resend"): the owner's `reply_query` of a host sender's
/// task of unknown outcome writes nothing. The task's agent exits
/// in its turn: its receipt ends `outcome_unknown` (`agent exited`), the
/// task becomes so with its alert raised and its status owed to B (sealed
/// by the status pass). Then, in each standing such a task has, the phone
/// and the Mac (both owners) read it, and nothing is written: no row of the
/// host-work store is written at all (not even rewritten as it was: the
/// task's record is read, reconciled from its receipt and found unchanged),
/// and every row reads as before, the task's state, detail and alert, no
/// status or result owed or put to B, also after a status pass. The
/// standings: no reply; a reply whose publication was refused (as the host
/// refuses one: its row, then the task written with it); and past the
/// task's deadline on the delegated clock (`deadline passed; outcome
/// unknown`), the refused reply still there.
#[test]
fn the_owners_reply_query_of_an_unknown_outcome_writes_nothing() {
    use crate::runtime::collab::results::{self, Binding, Reply, ResultRow};
    use atem_client::session::host_work::ReplyState;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = sp_host(&mut rig, root, &os);
        let item = oo_admitted(&mut rig, &mut host, "OO_UNKNOWN");
        let task = item.task_id.clone();
        let sid = rig.sid.clone();
        rig.joins(&sid).await;
        rig.bridge.start_view().gates.set_mailbox(true);
        turn_journaled(&mut rig, &task, "OO_UNKNOWN").await;
        // Its agent exits in its turn.
        std::fs::write(rig.fake.join("exit"), "").unwrap();
        rig.until(|r| settled(r, &task).0 == WorkState::OutcomeUnknown)
            .await;
        passes(&mut rig, 3);
        assert_eq!(
            settled(&rig, &task),
            (WorkState::OutcomeUnknown, details::AGENT_EXITED.into())
        );
        let unresolved = |rig: &LocalRig| {
            rig.bridge
                .work
                .store
                .as_ref()
                .unwrap()
                .unresolved()
                .unwrap()
                .0
        };
        assert_eq!(unresolved(&rig), 1, "its alert");
        let owner = host.s.phone.clone();
        let callers = oo_callers(&mut rig, &mut host);
        count_writes(&rig);
        let owed = |rig: &LocalRig, table: &str| -> i64 {
            rig.bridge
                .work
                .store
                .as_ref()
                .unwrap()
                .db
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
                .unwrap()
        };
        // Each owner reads `expected`: nothing written, nothing changed.
        let reads = |rig: &mut LocalRig, expected: Option<&ResultRow>, standing: &str| {
            rig.bridge.mail_statuses();
            assert_eq!(owed(rig, "mail_status_owed"), 0, "{standing}");
            assert_eq!(owed(rig, "mail_result_owed"), 0, "{standing}");
            let before = oo_store(rig);
            let record = stored_record(rig, &task);
            let alerts = unresolved(rig);
            let written = writes(rig, "work") + writes(rig, "results");
            for who in [&owner, &callers.mac] {
                assert_eq!(
                    oo_reply(rig, who, &task),
                    expected.map(ResultRow::wire),
                    "{standing}"
                );
            }
            assert_eq!(
                writes(rig, "work") + writes(rig, "results"),
                written,
                "{standing}: no write"
            );
            assert_eq!(oo_store(rig), before, "{standing}: every row as it was");
            let after = stored_record(rig, &task);
            assert_eq!(
                serde_json::to_string(&after).unwrap(),
                serde_json::to_string(&record).unwrap(),
                "{standing}"
            );
            assert_eq!(after.status.state, WorkState::OutcomeUnknown, "{standing}");
            assert_eq!(unresolved(rig), alerts, "{standing}: its alert");
            assert_eq!(owed(rig, "mail_status_owed"), 0, "{standing}");
            assert_eq!(owed(rig, "mail_result_owed"), 0, "{standing}");
            // Nothing owed shows after a status pass either.
            rig.bridge.mail_statuses();
            assert_eq!(oo_store(rig), before, "{standing}: after a status pass");
        };

        reads(&mut rig, None, "no reply");

        // A reply whose publication was refused, as the host records one.
        let record = stored_record(&rig, &task);
        let publishing = ResultRow::new(
            Reply {
                binding: Binding {
                    task_id: task.clone(),
                    session_id: rig.sid.to_string(),
                    process_gen: record.process_gen().into(),
                    turn_id: record.turn_id.clone().expect("its turn"),
                },
                text: "OO_UNKNOWN_REPLY".into(),
                references: vec![crate::runtime::collab_context::ContextSpec::Vault {
                    reference: crate::runtime::collab_context::VaultRef::parse("v-oo:1@2").unwrap(),
                }],
                context: vec![],
                dropped: false,
                turn: false,
            },
            host_now().wall_ms,
        );
        let store = rig.bridge.work.store.as_ref().unwrap();
        let tx = store.db.unchecked_transaction().unwrap();
        results::submit(&tx, &publishing).unwrap();
        results::refuse(&tx, &task, crate::runtime::collab_context::VAULT_CREDENTIAL).unwrap();
        let refused = results::load(&tx, &task).unwrap().unwrap();
        let mut record = stored_record(&rig, &task);
        collab_bridge::apply_reply(&mut record, &refused);
        store.save_work(&record).unwrap();
        tx.commit().unwrap();
        assert_eq!(refused.state, ReplyState::Refused);
        assert_eq!(
            settled(&rig, &task),
            (WorkState::OutcomeUnknown, details::AGENT_EXITED.into())
        );
        reads(&mut rig, Some(&refused), "a refused reply");

        // Past its deadline on the delegated clock.
        os.pass(2 * HOUR);
        passes(&mut rig, 3);
        assert_eq!(
            settled(&rig, &task),
            (
                WorkState::OutcomeUnknown,
                details::DEADLINE_PASSED_OUTCOME_UNKNOWN.into()
            )
        );
        assert!(stored_record(&rig, &task).deadline_passed);
        reads(&mut rig, Some(&refused), "past its deadline");
        // B was told the task's outcome is unknown, once: nothing more.
        assert_eq!(ad_progress(&rig, &item).state, WorkState::OutcomeUnknown);
    });
}
