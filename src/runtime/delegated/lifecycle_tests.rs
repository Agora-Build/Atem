// Interaction authority and the event rules of tasks (design I.2, I.3,
// I.4.5; host-work-v1 §11.6; step 4's Decisions 13 and 15), in the bridge:
// the rig's host with a pinned device list, the phone (a native member
// holding `control`), a browser grant of the phone's and a bot (a service on
// this host, covered by a feed of the host's own Station in the start view),
// the fake agent, and the delegated clock on a manual OS.
// Included beside the dispatch's tests (`dispatch_tests.rs`), whose helpers
// and imports it shares.

use crate::runtime::delegated::FeedRef;
use crate::runtime::delegated::gate::Gates;
use crate::session_protocol::host::{DETAIL_WITHDRAWN_AT_RECOVERY, DETAIL_WITHDRAWN_BY_HOST};
use atem_client::canonical::StrictValue;
use atem_client::membership::ServiceScope;

const BOT: &str = "service:svc-bot";
/// A session a bot's scope may name besides the rig's (never launched).
const OTHER_SESSION: &str = "ses-zzzzzzzzzzzz";
const HOUR: u64 = 3_600_000;

/// The phone, the bot, the Mac (a native member holding `control`: an
/// owner), a viewer (`view` only), and the list behind them.
struct Senders {
    phone: Authority,
    bot: Authority,
    mac: Authority,
    viewer: Authority,
    log: TestLog,
}

/// `principal` of `log`, as its channel resolves it now.
fn resolve(log: &TestLog, principal: atem_client::channel::Principal) -> Authority {
    use crate::session_protocol::membership::r9log::host_now as now;
    Authority::resolve(&log.log, &principal, None, "host", 1, &now(), &|_| false).unwrap()
}

/// How the bot's grant is scoped: the rig's session and [`OTHER_SESSION`],
/// the project `build` (set in the list, this host in it), or the whole
/// host (what a launch needs: no `sessions`).
enum BotScope {
    Sessions,
    Projects,
    Host,
}

/// The rig as a delegated host (the delegated clock on
/// `os`, the host's own Station's gate open): its list the Mac, this host,
/// the phone, a viewer and the bot (scoped to the rig's session and
/// [`OTHER_SESSION`], `message`, `notify`, `prompt`, `stop` and `view`,
/// expiring at `bot_expiry`), and the bot covered by a feed of the host's own Station.
fn with_bot(rig: &mut LocalRig, root: &Path, os: &ManualOs, bot_expiry: u64) -> Senders {
    delegated_host(rig, root, os, bot_expiry, BotScope::Sessions, &BOT_OPS)
}

/// The bot's ops in [`with_bot`]: no `interrupt`.
const BOT_OPS: [&str; 5] = ["message", "notify", "prompt", "stop", "view"];

/// [`with_bot`], the bot's grant holding `ops` instead.
fn with_bot_ops(
    rig: &mut LocalRig,
    root: &Path,
    os: &ManualOs,
    bot_expiry: u64,
    ops: &[&str],
) -> Senders {
    delegated_host(rig, root, os, bot_expiry, BotScope::Sessions, ops)
}

fn delegated_host(
    rig: &mut LocalRig,
    root: &Path,
    os: &ManualOs,
    bot_expiry: u64,
    scope: BotScope,
    ops: &[&str],
) -> Senders {
    use atem_client::channel::Principal;
    rig.bridge.work.controls_stood_in = true;
    let mut log = TestLog::genesis("acct", &secret("delegated astation"));
    log.add_host("host", 1, &secret("delegated host"));
    log.add_native("dev-phone", &["control", "view"]);
    log.add_native("dev-viewer", &["view"]);
    match scope {
        BotScope::Sessions => log.add_service(
            "svc-bot",
            &["host"],
            Some(&[rig.sid.as_str(), OTHER_SESSION]),
            ops,
            bot_expiry,
        ),
        BotScope::Projects => {
            let project = log.set_project("build", &["host"], false);
            log.add_service_projects(
                "svc-bot",
                &["host"],
                Some(&[project.as_str()]),
                None,
                ops,
                bot_expiry,
            )
        }
        BotScope::Host => log.add_service("svc-bot", &["host"], None, ops, bot_expiry),
    };
    rig.pin(&root.join("profile"), &log, "delegated host");
    fresh_manual_clock(rig, os);
    // The control feeds load as at a runtime's first pass (the standings
    // below stand in for them).
    rig.bridge.ensure_feeds();
    rig.bridge.start_view().gates.open_own_station(ORIGIN);
    rig.bridge.start_view().standings.insert(
        BOT.into(),
        SenderStanding {
            coverage: Some(bot_feed()),
            ..SenderStanding::default()
        },
    );
    let native = |id: &str| Principal::Native {
        device_id: id.into(),
    };
    Senders {
        phone: resolve(&log, native("dev-phone")),
        bot: resolve(
            &log,
            Principal::Service {
                device_id: "svc-bot".into(),
            },
        ),
        mac: resolve(&log, native(MAC)),
        viewer: resolve(&log, native("dev-viewer")),
        log,
    }
}

/// The feed covering the bot (its gate is the host's own Station's).
fn bot_feed() -> FeedRef {
    FeedRef {
        origin: ORIGIN.into(),
        feed_id: "feed-1".into(),
    }
}

/// A request about a task, built when it is asked.
enum Q<'a> {
    Query(&'a str),
    Reply(&'a str),
    Cancel(&'a str),
    /// `work_interrupt` (host-work-v1 §11.2).
    Interrupt(&'a str),
    /// `work_interrupt` of a task with a rollback task of this id
    /// (`host.interrupt_rollback`; owner decision 2026-12-15).
    InterruptRollback(&'a str, &'a str),
}

impl Q<'_> {
    fn request(&self, host: HostTarget) -> hw::Request {
        let id = uuid::Uuid::new_v4().to_string();
        match *self {
            Q::Query(task) => hw::Request::Item(items::Request::WorkQuery {
                v: 1,
                id,
                host,
                task_id: task.into(),
            }),
            Q::Reply(task) => hw::Request::ReplyQuery {
                v: 1,
                id,
                host,
                task_id: task.into(),
            },
            Q::Cancel(task) => hw::Request::Item(items::Request::WorkCancel {
                v: 1,
                id,
                host,
                task_id: task.into(),
            }),
            Q::Interrupt(task) => hw::Request::Item(items::Request::WorkInterrupt {
                v: 1,
                id,
                host,
                task_id: task.into(),
                rollback: None,
            }),
            Q::InterruptRollback(task, rollback) => {
                hw::Request::Item(items::Request::WorkInterrupt {
                    v: 1,
                    id,
                    host,
                    task_id: task.into(),
                    rollback: Some(hw::Rollback {
                        task_id: rollback.into(),
                    }),
                })
            }
        }
    }
}

/// `who` asks `q`, as its channel hands the request to the bridge.
fn ask(rig: &mut LocalRig, who: &Authority, q: Q<'_>) -> Result<ResultBody, HostWorkError> {
    let req = q.request(rig.bridge.work_host());
    ask_req(rig, who, &req)
}

/// `who` sends `req`.
fn ask_req(
    rig: &mut LocalRig,
    who: &Authority,
    req: &hw::Request,
) -> Result<ResultBody, HostWorkError> {
    rig.bridge.work_request_as(
        "att-asker",
        req,
        Sender::Remote(Box::new(who.clone())),
        &mut Cx {
            client: &rig.app.astation_client,
            sessions: &mut rig.sessions,
        },
    )
}

fn forbidden() -> Result<ResultBody, HostWorkError> {
    Err(HostWorkError {
        code: "forbidden",
        detail: None,
    })
}

fn busy() -> Result<ResultBody, HostWorkError> {
    Err(HostWorkError {
        code: "busy",
        detail: None,
    })
}

/// The status of the item a request was answered with.
fn status(reply: Result<ResultBody, HostWorkError>) -> host_work::State {
    item_state(&reply.expect("an item"))
}

/// The text of the reply a `reply_query` result carries.
fn reply_text(reply: Result<ResultBody, HostWorkError>) -> String {
    match reply {
        Ok(ResultBody::Reply { reply: Some(r) }) => r.text,
        other => panic!("a reply: {other:?}"),
    }
}

/// The bot enqueues `prompt`, its deadline `expires_at`: the task's id.
fn bot_task(rig: &mut LocalRig, s: &Senders, prompt: &str, expires_at: u64) -> String {
    let mut req = phone_enqueue(rig, prompt);
    if let hw::Request::Enqueue { task, .. } = &mut req {
        task.expires_at = expires_at;
    }
    ask_req(rig, &s.bot, &req).unwrap();
    enqueued(&req)
}

/// A `work_enqueue` of `prompt` to the project `build` on this host (its
/// session part `session`), its deadline `expires_at`.
fn build_enqueue(
    rig: &LocalRig,
    session: Option<&str>,
    prompt: &str,
    expires_at: u64,
) -> hw::Request {
    let aim = Aim::Project {
        project_id: crate::session_protocol::membership::r9log::project_id(PROJECT),
        repo: None,
        session: session.map(String::from),
    };
    let mut req = phone_enqueue(rig, prompt);
    if let hw::Request::Enqueue { task, .. } = &mut req {
        task.target = Target::new(rig.bridge.work_host(), aim).unwrap();
        task.expires_at = expires_at;
    }
    req
}

/// The phone enqueues `prompt` with its deadline at `expires_at`.
fn phone_task(rig: &mut LocalRig, phone: &Authority, prompt: &str, expires_at: u64) -> String {
    let mut req = phone_enqueue(rig, prompt);
    if let hw::Request::Enqueue { task, .. } = &mut req {
        task.expires_at = expires_at;
    }
    as_phone(rig, phone, &req).unwrap();
    enqueued(&req)
}

/// `entry` (signed into `log`) is carried to the host, as a route or the
/// host's own fetch carries it; the host's head is `log`'s then.
fn carry(rig: &mut LocalRig, log: &TestLog, entry: Value) {
    let entry = StrictValue::parse(entry.to_string().as_bytes(), usize::MAX).unwrap();
    rig.bridge
        .carry(
            &[entry],
            &mut Cx {
                client: &rig.app.astation_client,
                sessions: &mut rig.sessions,
            },
        )
        .unwrap();
    assert_eq!(
        rig.bridge.membership.as_ref().unwrap().head().seq,
        log.log.head().seq
    );
}

/// The task's prompt is written and its turn ends: `completed`.
async fn run(rig: &mut LocalRig, task: &str, prompt: &str) {
    rig.until(|r| input(r).contains(prompt)).await;
    complete(rig, task).await;
}

/// The task's prompt is written, its agent replies `text` in its turn, that
/// reply's context still publishing (its next try far off), and the turn
/// ends: Working, its agent free. Its reply reads with `reply_query`;
/// published, it completes the task.
async fn run_awaiting(rig: &mut LocalRig, task: &str, prompt: &str, text: &str) {
    rig.until(|r| input(r).contains(prompt)).await;
    end_awaiting(rig, task, text).await;
}

/// [`run_awaiting`] for a task whose turn runs: its agent replies `text`,
/// the reply's context still publishing, and the turn ends.
async fn end_awaiting(rig: &mut LocalRig, task: &str, text: &str) {
    rig.until(|r| stored_record(r, task).turn_id.is_some())
        .await;
    reply(rig, task, text, &[]).unwrap();
    rig.bridge
        .work
        .store
        .as_ref()
        .unwrap()
        .db
        .execute(
            "UPDATE results SET state='publishing',detail=?2,submitted_at=NULL,next_try_ms=?3
            WHERE task_id=?1",
            rusqlite::params![task, crate::runtime::collab::results::PUBLISHING, i64::MAX],
        )
        .unwrap();
    std::fs::write(rig.fake.join("complete"), "").unwrap();
    rig.until(|r| {
        let receipt = r.bridge.task_receipt(&stored_record(r, task));
        receipt.is_some_and(|rc| rc.state == wire::ReceiptState::Completed)
    })
    .await;
    passes(rig, 1);
    assert_eq!(said(rig, task), "working");
}

/// `task` waits, Delivered with `reason`.
async fn waits(rig: &mut LocalRig, task: &str, reason: &str) {
    let status = format!("delivered ({reason})");
    rig.until(|r| said(r, task) == status).await;
}

/// A new attempt of `task` is made, committed and submitted as the
/// dispatch makes one (a dispatch racing a turn would leave it so): with a
/// turn of host-work's running on the session, it waits `accepted` behind
/// it. Its id.
fn attempt_behind_the_turn(rig: &mut LocalRig, task: &str, prompt: &str) -> String {
    let store = rig.bridge.work.store.as_ref().unwrap();
    let tx = store.immediate().unwrap();
    let mut record = store.work(task).unwrap().unwrap();
    let attempt = store.new_attempt(&tx, &mut record).unwrap();
    tx.commit().unwrap();
    rig.bridge.start_view().register(
        &attempt.attempt_id,
        crate::runtime::delegated::start::StartTask::of(&record),
    );
    let att = rig.bridge.host_work_attachment().unwrap().to_string();
    let (mut binding, _) = rig
        .bridge
        .host
        .binding_for_work(&att, &record.attempted_at().unwrap())
        .unwrap();
    // Sent with `acquire` (its own lease, unchanged), as host-work submits.
    binding.lease_epoch = None;
    let data = json!({"v": 1, "op": "submit", "id": uuid::Uuid::new_v4().to_string(),
        "binding": binding, "request_id": attempt.attempt_id, "kind": "prompt",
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
    let receipt = rig
        .bridge
        .host
        .attempt_receipt(&attempt.attempt_id, task)
        .expect("admitted");
    assert_eq!(receipt.state, wire::ReceiptState::Accepted);
    attempt.attempt_id
}

/// VII.A test 2, design I.2 and I.3.3 ("Grant or integration expires"): the
/// bot's grant expires on the delegated clock with one task Working (its
/// reply's context publishing) and another waiting (behind a closed gate).
/// Neither ends: the first stays Working, and the waiting one runs after the expiry, before
/// its deadline. Nothing ran twice, and the expiry issued no control record.
#[test]
fn a_grants_expiry_neither_ends_nor_stops_accepted_tasks() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let s = with_bot(&mut rig, root, &os, start + HOUR);
        let first = bot_task(&mut rig, &s, "EXPIRY_FIRST", start + 3 * HOUR);
        run_awaiting(&mut rig, &first, "EXPIRY_FIRST", "EXPIRY_REPLY").await;
        rig.bridge.start_view().gates = Gates::default();
        let second = bot_task(&mut rig, &s, "EXPIRY_SECOND", start + 3 * HOUR);
        waits(&mut rig, &second, "host not ready").await;
        // The grant expires: `D` passes it.
        os.pass(HOUR + 1_000);
        passes(&mut rig, 5);
        assert_eq!(said(&rig, &first), "working");
        assert_eq!(said(&rig, &second), "delivered (host not ready)");
        // Its gate opens: it runs, past the grant's expiry.
        rig.bridge.start_view().gates.open_own_station(ORIGIN);
        run(&mut rig, &second, "EXPIRY_SECOND").await;
        passes(&mut rig, 3);
        assert_eq!(said(&rig, &first), "working");
        let text = input(&rig);
        assert_eq!(text.matches("EXPIRY_FIRST").count(), 1);
        assert_eq!(text.matches("EXPIRY_SECOND").count(), 1);
        assert_eq!(attempts(&rig, &second).len(), 1);
        assert_eq!(
            rig.bridge.start_view().standings[BOT].revoked,
            None,
            "an expiry is no revocation"
        );
    });
}

/// VII.A test 2 (its queries), design I.4.5: once the bot's grant expired
/// on the delegated clock, its `work_query`, `reply_query` and
/// `work_cancel` are `forbidden`; the owner still reads. A renewal (the
/// same key, a later expiry), which moves its control generation, makes
/// the task and its reply readable again; the prompt ran once.
#[test]
fn queries_refused_after_expiry_readable_after_renewal() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let mut s = with_bot(&mut rig, root, &os, start + HOUR);
        let task = bot_task(&mut rig, &s, "RENEWAL_PROMPT", start + 3 * HOUR);
        run_awaiting(&mut rig, &task, "RENEWAL_PROMPT", "RENEWAL_REPLY").await;
        let bot = s.bot.clone();
        assert_eq!(
            status(ask(&mut rig, &bot, Q::Query(&task))).to_string(),
            "working"
        );
        assert_eq!(
            reply_text(ask(&mut rig, &bot, Q::Reply(&task))),
            "RENEWAL_REPLY"
        );
        os.pass(HOUR + 1_000);
        passes(&mut rig, 2);
        for q in [Q::Query(&task), Q::Reply(&task), Q::Cancel(&task)] {
            assert_eq!(ask(&mut rig, &bot, q), forbidden());
        }
        let mac = s.mac.clone();
        assert_eq!(
            reply_text(ask(&mut rig, &mac, Q::Reply(&task))),
            "RENEWAL_REPLY",
            "the owner reads it"
        );
        // A renewal: the same key, a later expiry.
        let fenced_at = rig.bridge.host.control_gen(BOT);
        let renewal = s.log.renew_service("svc-bot", start + 4 * HOUR);
        carry(&mut rig, &s.log, renewal);
        assert!(
            rig.bridge.host.control_gen(BOT) > fenced_at,
            "the renewal fenced"
        );
        assert_eq!(
            status(ask(&mut rig, &bot, Q::Query(&task))).to_string(),
            "working"
        );
        assert_eq!(
            reply_text(ask(&mut rig, &bot, Q::Reply(&task))),
            "RENEWAL_REPLY"
        );
        assert_eq!(input(&rig).matches("RENEWAL_PROMPT").count(), 1);
    });
}

/// Design I.4.5 ("A changed `control_gen` no longer forbids these calls"),
/// I.3.3: the phone's principal is fenced (its control generation moves
/// on). Its tasks are neither ended nor hidden: the started one
/// and its reply stay readable, the waiting one runs.
#[test]
fn control_gen_change_doesnt_forbid_reads() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let s = with_bot(&mut rig, root, &os, start + 3 * HOUR);
        let phone = s.phone.clone();
        let first = phone_task(&mut rig, &phone, "GEN_FIRST", start + HOUR);
        run_awaiting(&mut rig, &first, "GEN_FIRST", "GEN_REPLY").await;
        rig.bridge.start_view().gates = Gates::default();
        let second = phone_task(&mut rig, &phone, "GEN_SECOND", start + HOUR);
        waits(&mut rig, &second, "host not ready").await;
        let effects = rig.bridge.host.fence_principal(PHONE, 0);
        rig.bridge.exec(
            effects,
            &mut Cx {
                client: &rig.app.astation_client,
                sessions: &mut rig.sessions,
            },
        );
        passes(&mut rig, 3);
        assert_eq!(said(&rig, &first), "working");
        assert_eq!(said(&rig, &second), "delivered (host not ready)");
        assert_eq!(
            status(ask(&mut rig, &phone, Q::Query(&first))).to_string(),
            "working"
        );
        assert_eq!(
            reply_text(ask(&mut rig, &phone, Q::Reply(&first))),
            "GEN_REPLY"
        );
        rig.bridge.start_view().gates.open_own_station(ORIGIN);
        run(&mut rig, &second, "GEN_SECOND").await;
        assert_eq!(
            status(ask(&mut rig, &phone, Q::Query(&second))).to_string(),
            "completed"
        );
    });
}

/// VII.A test 8, designs/messages-and-tasks.md §10: a narrowing that still
/// covers the session changes nothing; one that leaves it out ends the bot's
/// unfinished tasks there, `sender removed`, a started one too, readable by
/// the owner but no longer by the bot (outside its new grant); another
/// sender's task on the session runs.
#[test]
fn narrowing_ends_only_what_it_no_longer_covers() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let mut s = with_bot(&mut rig, root, &os, start + 3 * HOUR);
        let first = bot_task(&mut rig, &s, "NARROW_FIRST", start + HOUR);
        run_awaiting(&mut rig, &first, "NARROW_FIRST", "NARROW_REPLY").await;
        rig.bridge.start_view().gates = Gates::default();
        let second = bot_task(&mut rig, &s, "NARROW_SECOND", start + HOUR);
        let bot = s.bot.clone();
        let phone = s.phone.clone();
        let phones = phone_task(&mut rig, &phone, "NARROW_PHONE", start + HOUR);
        waits(&mut rig, &second, "host not ready").await;
        waits(&mut rig, &phones, "host not ready").await;
        let sid = rig.sid.to_string();
        let scope = |sessions: &[&str]| {
            ServiceScope::new(["host"])
                .sessions(Some(sessions.iter().copied()))
                .ops(["message", "notify", "prompt"])
        };
        // Narrowed (`stop` dropped), the session still covered.
        let kept = s
            .log
            .narrow_service("svc-bot", &scope(&[sid.as_str(), OTHER_SESSION]), None);
        carry(&mut rig, &s.log, kept);
        passes(&mut rig, 5);
        assert_eq!(said(&rig, &second), "delivered (host not ready)");
        assert_eq!(
            status(ask(&mut rig, &bot, Q::Query(&first))).to_string(),
            "working"
        );
        // The session left out.
        let out = s
            .log
            .narrow_service("svc-bot", &scope(&[OTHER_SESSION]), None);
        carry(&mut rig, &s.log, out);
        for task in [&second, &first] {
            rig.until(|r| said(r, task) == "cancelled (sender removed)")
                .await;
        }
        assert_eq!(ask(&mut rig, &bot, Q::Query(&first)), forbidden());
        let mac = s.mac.clone();
        assert_eq!(
            status(ask(&mut rig, &mac, Q::Query(&first))),
            stored(&rig, &first)
        );
        assert_eq!(said(&rig, &phones), "delivered (host not ready)");
        rig.bridge.start_view().gates.open_own_station(ORIGIN);
        run(&mut rig, &phones, "NARROW_PHONE").await;
        assert!(!input(&rig).contains("NARROW_SECOND"));
        assert!(attempts(&rig, &second).is_empty());
    });
}

/// designs/messages-and-tasks.md §2, §4.2, §10: while a service's task has no
/// agent, its scope is asked about the address, as at the enqueue: a service
/// scoped to the project, or to the session the address names, has its task
/// back for the same enqueue, queries it and its reply, interrupts it (nothing
/// runs) and cancels it. Once its grant no longer covers the address, each of
/// these is `forbidden`, and so is a new task there.
#[test]
fn a_task_with_no_agent_is_judged_by_its_address() {
    use atem_client::channel::Principal;
    const OPS: [&str; 4] = ["interrupt", "notify", "prompt", "view"];
    for (scope, session) in [
        (BotScope::Projects, None),
        (BotScope::Sessions, Some(OTHER_SESSION)),
    ] {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let start = host_now().wall_ms;
            let os = ManualOs::at(start);
            let mut s = delegated_host(&mut rig, root, &os, start + 3 * HOUR, scope, &OPS);
            let bot = s.bot.clone();
            let [first, second] = ["NO_AGENT_FIRST", "NO_AGENT_SECOND"].map(|prompt| {
                let req = build_enqueue(&rig, session, prompt, start + HOUR);
                let sent = status(ask_req(&mut rig, &bot, &req));
                assert_eq!((sent.to_string().as_str(), sent.n), ("delivered", 1));
                req
            });
            let task = enqueued(&first);
            waits(&mut rig, &task, "no agent running").await;
            let waiting = stored(&rig, &task);
            assert_eq!(status(ask_req(&mut rig, &bot, &first)), waiting);
            assert_eq!(status(ask(&mut rig, &bot, Q::Query(&task))), waiting);
            assert_eq!(
                ask(&mut rig, &bot, Q::Reply(&task)),
                Ok(ResultBody::Reply { reply: None })
            );
            assert_eq!(status(ask(&mut rig, &bot, Q::Interrupt(&task))), waiting);
            let cancelled = status(ask(&mut rig, &bot, Q::Cancel(&task)));
            assert_eq!(cancelled.to_string(), "cancelled (by sender)");
            assert_eq!(cancelled.n, waiting.n + 1);
            assert_eq!(status(ask(&mut rig, &bot, Q::Query(&task))), cancelled);
            // Its grant covers the rig's session alone.
            let scope = ServiceScope::new(["host"])
                .sessions(Some([rig.sid.as_str()]))
                .ops(OPS);
            let out = s.log.set_service("svc-bot", &scope, start + 3 * HOUR);
            carry(&mut rig, &s.log, out);
            let bot = resolve(
                &s.log,
                Principal::Service {
                    device_id: "svc-bot".into(),
                },
            );
            let task = enqueued(&second);
            assert_eq!(said(&rig, &task), "delivered (no agent running)");
            assert_eq!(ask_req(&mut rig, &bot, &second), forbidden());
            for q in [
                Q::Query(&task),
                Q::Reply(&task),
                Q::Interrupt(&task),
                Q::Cancel(&task),
            ] {
                assert_eq!(ask(&mut rig, &bot, q), forbidden());
            }
            let new = build_enqueue(&rig, session, "NO_AGENT_THIRD", start + HOUR);
            assert_eq!(ask_req(&mut rig, &bot, &new), forbidden());
            passes(&mut rig, 1);
            assert_eq!(said(&rig, &task), "cancelled (sender removed)");
        });
    }
}

/// VII.A test 8 ("A widening or a pure renewal changes nothing"), design
/// I.3.3: a widening and then a renewal of the bot's grant (each moving its
/// control generation) end none of its tasks and hide none: the started
/// one stays readable, the waiting one runs.
#[test]
fn widening_and_renewal_change_nothing() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let mut s = with_bot(&mut rig, root, &os, start + 3 * HOUR);
        let first = bot_task(&mut rig, &s, "WIDEN_FIRST", start + HOUR);
        run_awaiting(&mut rig, &first, "WIDEN_FIRST", "WIDEN_REPLY").await;
        rig.bridge.start_view().gates = Gates::default();
        let second = bot_task(&mut rig, &s, "WIDEN_SECOND", start + HOUR);
        waits(&mut rig, &second, "host not ready").await;
        let bot = s.bot.clone();
        let fenced_at = rig.bridge.host.control_gen(BOT);
        let wider = ServiceScope::new(["host"])
            .sessions(Some([rig.sid.as_str(), OTHER_SESSION]))
            .ops(["interrupt", "message", "notify", "prompt", "stop"]);
        let widening = s.log.set_service("svc-bot", &wider, start + 3 * HOUR);
        carry(&mut rig, &s.log, widening);
        let renewal = s.log.renew_service("svc-bot", start + 5 * HOUR);
        carry(&mut rig, &s.log, renewal);
        assert!(
            rig.bridge.host.control_gen(BOT) > fenced_at,
            "each one fenced"
        );
        passes(&mut rig, 5);
        assert_eq!(said(&rig, &second), "delivered (host not ready)");
        assert_eq!(
            status(ask(&mut rig, &bot, Q::Query(&first))).to_string(),
            "working"
        );
        rig.bridge.start_view().gates.open_own_station(ORIGIN);
        run(&mut rig, &second, "WIDEN_SECOND").await;
        assert_eq!(
            status(ask(&mut rig, &bot, Q::Query(&second))).to_string(),
            "completed"
        );
    });
}

/// designs/messages-and-tasks.md §10, design I.5.5, VII.A test 6: the phone
/// removed from the device list, every unfinished task of its is Cancelled,
/// `sender removed`: a queued one, and one whose attempt waits `accepted`
/// behind the running turn, which is withdrawn in the session host first
/// (`withdrawn by the host`), never written; and the running one, its turn
/// interrupted once, when that turn has stopped. The removed phone reads
/// nothing; the owner (the Mac) reads its tasks.
#[test]
fn removal_ends_every_unfinished_task_of_the_sender() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let mut s = with_bot(&mut rig, root, &os, start + 3 * HOUR);
        let phone = s.phone.clone();
        let running = phone_task(&mut rig, &phone, "REMOVAL_RUNNING", start + HOUR);
        turn_journaled(&mut rig, &running, "REMOVAL_RUNNING").await;
        let waiting = phone_task(&mut rig, &phone, "REMOVAL_WAITING", start + HOUR);
        waits(&mut rig, &waiting, "agent working").await;
        let attempt = attempt_behind_the_turn(&mut rig, &waiting, "REMOVAL_WAITING");
        let queued = phone_task(&mut rig, &phone, "REMOVAL_QUEUED", start + HOUR);
        waits(&mut rig, &queued, "agent working").await;
        let removal = s.log.remove("dev-phone");
        carry(&mut rig, &s.log, removal);
        // While the turn still runs.
        for task in [&waiting, &queued] {
            rig.until(|r| said(r, task) == "cancelled (sender removed)")
                .await;
        }
        assert_eq!(said(&rig, &running), "working");
        let receipt = rig.bridge.host.attempt_receipt(&attempt, &waiting).unwrap();
        assert_eq!(
            (receipt.state, receipt.detail.as_deref()),
            (wire::ReceiptState::Rejected, Some(DETAIL_WITHDRAWN_BY_HOST))
        );
        assert_eq!(
            attempts(&rig, &waiting),
            [(attempt.clone(), Some("not_started".into()))]
        );
        assert!(!rig.bridge.start_view().is_live(&attempt));
        escs_delivered(&mut rig, 1).await;
        turn_interrupted(&mut rig, &running).await;
        rig.until(|r| said(r, &running) == "cancelled (sender removed)")
            .await;
        passes(&mut rig, 5);
        let text = input(&rig);
        assert!(!text.contains("REMOVAL_WAITING") && !text.contains("REMOVAL_QUEUED"));
        assert_eq!(escs(&rig), 1);
        assert_eq!(ask(&mut rig, &phone, Q::Query(&running)), forbidden());
        let mac = s.mac.clone();
        for task in [&running, &waiting] {
            let read = status(ask(&mut rig, &mac, Q::Query(task)));
            assert_eq!(read, stored(&rig, task));
        }
    });
}

/// VII.A test 6 ("The same holds for … a narrowing … while an attempt waits
/// `accepted`"), design I.5.5: with the bot's turn running, another attempt
/// of its waits `accepted` behind it. The bot's grant is narrowed off the
/// session: the attempt is withdrawn (`withdrawn by the host`) and its task
/// Cancelled, `sender removed`, while the turn still runs; that turn is
/// interrupted, and its task ends with it.
#[test]
fn an_attempt_waiting_accepted_settles_from_its_withdrawal() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let mut s = with_bot(&mut rig, root, &os, start + 3 * HOUR);
        let running = bot_task(&mut rig, &s, "WAITING_RUNNING", start + HOUR);
        turn_journaled(&mut rig, &running, "WAITING_RUNNING").await;
        let narrowed = bot_task(&mut rig, &s, "WAITING_NARROWED", start + HOUR);
        waits(&mut rig, &narrowed, "agent working").await;
        let attempt = attempt_behind_the_turn(&mut rig, &narrowed, "WAITING_NARROWED");
        passes(&mut rig, 3);
        assert_eq!(said(&rig, &narrowed), "delivered (agent working)");
        assert!(rig.bridge.start_view().is_live(&attempt));
        narrowed_off(&mut rig, &mut s);
        rig.until(|r| said(r, &narrowed) == "cancelled (sender removed)")
            .await;
        assert_eq!(said(&rig, &running), "working");
        let receipt = rig
            .bridge
            .host
            .attempt_receipt(&attempt, &narrowed)
            .unwrap();
        assert_eq!(
            (receipt.state, receipt.detail.as_deref()),
            (wire::ReceiptState::Rejected, Some(DETAIL_WITHDRAWN_BY_HOST))
        );
        assert_eq!(
            attempts(&rig, &narrowed),
            [(attempt.clone(), Some("not_started".into()))]
        );
        escs_delivered(&mut rig, 1).await;
        turn_interrupted(&mut rig, &running).await;
        rig.until(|r| said(r, &running) == "cancelled (sender removed)")
            .await;
        assert!(!input(&rig).contains("WAITING_NARROWED"));
    });
}

/// The bot's grant is narrowed off the rig's session, the entry carried.
fn narrowed_off(rig: &mut LocalRig, s: &mut Senders) {
    let scope = ServiceScope::new(["host"])
        .sessions(Some([OTHER_SESSION]))
        .ops(["message", "notify", "prompt"]);
    let out = s.log.narrow_service("svc-bot", &scope, None);
    carry(rig, &s.log, out);
}

/// Step 4's Decision 15, designs/messages-and-tasks.md §4.2: a native member
/// holding `control` at the head (the owner) reads any task, another sender's
/// or this host's own, and its reply, and cancels it: Cancelled, `by owner`. A
/// native without `control` does neither with another sender's.
#[test]
fn the_owner_reads_and_cancels_any_task() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let s = with_bot(&mut rig, root, &os, start + 3 * HOUR);
        let task = bot_task(&mut rig, &s, "OWNER_DELEGATED", start + HOUR);
        run_awaiting(&mut rig, &task, "OWNER_DELEGATED", "OWNER_REPLY").await;
        let (bot, phone, mac, viewer) = (
            s.bot.clone(),
            s.phone.clone(),
            s.mac.clone(),
            s.viewer.clone(),
        );
        // A task of this host's own.
        let own = rig.task();
        rig.enqueue(&own);
        let own = own.task_id;
        for owner in [&phone, &mac] {
            assert_eq!(
                status(ask(&mut rig, owner, Q::Query(&task))).to_string(),
                "working"
            );
            assert_eq!(
                reply_text(ask(&mut rig, owner, Q::Reply(&task))),
                "OWNER_REPLY"
            );
            assert_eq!(
                status(ask(&mut rig, owner, Q::Query(&own))),
                stored(&rig, &own)
            );
        }
        for q in [Q::Query(&task), Q::Cancel(&task)] {
            assert_eq!(ask(&mut rig, &viewer, q), forbidden());
        }
        // Its sender reads its own, and none of another's.
        assert!(ask(&mut rig, &bot, Q::Query(&task)).is_ok());
        for q in [Q::Query(&own), Q::Cancel(&own)] {
            assert_eq!(ask(&mut rig, &bot, q), forbidden());
        }
        // One that waits is Cancelled at once; one whose turn is over, only
        // its reply's context publishing, at the next pass.
        let cancelled = status(ask(&mut rig, &phone, Q::Cancel(&own)));
        assert_eq!(cancelled.to_string(), "cancelled (by owner)");
        status(ask(&mut rig, &mac, Q::Cancel(&task)));
        rig.until(|r| said(r, &task) == "cancelled (by owner)")
            .await;
        assert_eq!(escs(&rig), 0, "its turn was over");
    });
}

/// Design I.3.3 ("Revocation"): once a `revoke` record applies to the bot
/// (as the feeds will apply one), its waiting task is Cancelled, `sender
/// removed`, and the started one goes on; neither it nor its
/// reply is readable by the bot any more, and both are by the owner.
#[test]
fn revoked_senders_reply_readable_by_the_owner_not_the_sender() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let s = with_bot(&mut rig, root, &os, start + 3 * HOUR);
        let first = bot_task(&mut rig, &s, "REVOKED_FIRST", start + HOUR);
        run_awaiting(&mut rig, &first, "REVOKED_FIRST", "REVOKED_REPLY").await;
        rig.bridge.start_view().gates = Gates::default();
        let second = bot_task(&mut rig, &s, "REVOKED_SECOND", start + HOUR);
        waits(&mut rig, &second, "host not ready").await;
        rig.bridge
            .start_view()
            .standings
            .get_mut(BOT)
            .unwrap()
            .revoked = Some("rec-1".into());
        rig.until(|r| said(r, &second) == "cancelled (sender removed)")
            .await;
        assert_eq!(said(&rig, &first), "working");
        let (bot, phone) = (s.bot.clone(), s.phone.clone());
        for q in [Q::Query(&first), Q::Reply(&first), Q::Query(&second)] {
            assert_eq!(ask(&mut rig, &bot, q), forbidden());
        }
        assert_eq!(
            reply_text(ask(&mut rig, &phone, Q::Reply(&first))),
            "REVOKED_REPLY"
        );
        assert_eq!(
            status(ask(&mut rig, &phone, Q::Query(&second))),
            stored(&rig, &second)
        );
    });
}

/// designs/messages-and-tasks.md §10: the phone cancels a task whose attempt
/// waits `accepted` behind the running turn: the attempt is withdrawn in the
/// session host first (`withdrawn by the host`) and forgotten by the start
/// check, the task is Cancelled, `by sender`, and its prompt is never written.
/// A cancel of the running task interrupts its turn, once however often it is
/// asked; the task is Working until that turn has stopped, then Cancelled. A
/// repeated cancel returns the status.
#[test]
fn a_cancel_stops_what_runs_first() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let running = phone_task(&mut rig, &phone, "CANCEL_RUNNING", start + HOUR);
        turn_journaled(&mut rig, &running, "CANCEL_RUNNING").await;
        let waiting = phone_task(&mut rig, &phone, "CANCEL_WAITING", start + HOUR);
        waits(&mut rig, &waiting, "agent working").await;
        let attempt = attempt_behind_the_turn(&mut rig, &waiting, "CANCEL_WAITING");
        let cancelled = status(ask(&mut rig, &phone, Q::Cancel(&waiting)));
        assert_eq!(cancelled.to_string(), "cancelled (by sender)");
        let receipt = rig.bridge.host.attempt_receipt(&attempt, &waiting).unwrap();
        assert_eq!(
            (receipt.state, receipt.detail.as_deref()),
            (wire::ReceiptState::Rejected, Some(DETAIL_WITHDRAWN_BY_HOST))
        );
        assert_eq!(
            attempts(&rig, &waiting),
            [(attempt.clone(), Some("not_started".into()))]
        );
        assert!(!rig.bridge.start_view().is_live(&attempt));
        assert_eq!(
            status(ask(&mut rig, &phone, Q::Cancel(&waiting))),
            cancelled
        );
        let working = stored(&rig, &running);
        assert_eq!(working.to_string(), "working");
        for _ in 0..2 {
            assert_eq!(
                status(ask(&mut rig, &phone, Q::Cancel(&running))),
                working,
                "until the turn has stopped"
            );
        }
        escs_delivered(&mut rig, 1).await;
        turn_interrupted(&mut rig, &running).await;
        rig.until(|r| said(r, &running) == "cancelled (by sender)")
            .await;
        assert_eq!(stored(&rig, &running).n, working.n + 1);
        passes(&mut rig, 5);
        settle(&mut rig).await;
        assert_eq!(escs(&rig), 1);
        assert!(!input(&rig).contains("CANCEL_WAITING"));
        assert_eq!(stored(&rig, &waiting), cancelled);
    });
}

/// `prompt` is written to the rig's agent, which doesn't take it (its chat
/// hears of no turn until [`agent_takes_prompts`]), and the phone cancels its
/// task: Consumed until its turn has stopped. The task and its attempt.
async fn cancelled_before_its_turn(
    rig: &mut LocalRig,
    phone: &Authority,
    prompt: &str,
    expires_at: u64,
) -> (String, String) {
    std::fs::write(rig.fake.join("hold-prompt"), "").unwrap();
    let task = phone_task(rig, phone, prompt, expires_at);
    rig.until(|r| said(r, &task) == "consumed" && input(r).contains(prompt))
        .await;
    assert_eq!(
        status(ask(rig, phone, Q::Cancel(&task))).to_string(),
        "consumed"
    );
    let attempt = stored_record(rig, &task).attempt_id.unwrap();
    assert!(rig.bridge.host.recorded_turn(&attempt).is_none());
    (task, attempt)
}

/// The rig's agent takes the prompt it was given: its chat works.
async fn agent_takes_prompts(rig: &mut LocalRig) {
    std::fs::remove_file(rig.fake.join("hold-prompt")).unwrap();
    let sid = rig.sid.clone();
    rig.until(|r| r.sessions[&sid].chat.status().state == ChatState::Working)
        .await;
}

/// designs/messages-and-tasks.md §6, §10: Cancelled is said when the turn has
/// stopped. The runtime restarts after a cancelled task's prompt was written
/// and before its turn was journaled: its agent may run it still, so the task
/// is Paused, `needs a decision`, not Cancelled (its turn goes on, no Esc
/// written), and a second cancel, for one whose turn nobody can name, ends
/// it. With its agent's process gone too, the turn has stopped: Cancelled at
/// once.
#[test]
fn a_cancelled_task_whose_turn_a_restart_lost_isnt_cancelled_while_its_agent_runs() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let (task, attempt) =
            cancelled_before_its_turn(&mut rig, &phone, "LOST_AT_THE_RESTART", start + HOUR).await;
        let steps = restart(&mut rig, root, &os, false, true);
        assert_eq!(
            rig.bridge
                .host
                .attempt_receipt(&attempt, &task)
                .unwrap()
                .state,
            wire::ReceiptState::OutcomeUnknown
        );
        let paused = "paused (needs a decision)";
        assert_eq!(reconciled(&steps, &task).as_deref(), Some(paused));
        agent_takes_prompts(&mut rig).await;
        passes(&mut rig, 3);
        assert_eq!(said(&rig, &task), paused);
        assert_eq!(escs(&rig), 0);
        std::fs::write(rig.fake.join("complete"), "").unwrap();
        rig.until(|r| r.sessions[&r.sid].chat.status().state == ChatState::Ready)
            .await;
        assert_eq!(said(&rig, &task), paused);
        assert_eq!(
            status(ask(&mut rig, &phone, Q::Cancel(&task))).to_string(),
            "cancelled (by sender)"
        );

        rig.bridge.start_view().gates.open_own_station(ORIGIN);
        let (gone, _) =
            cancelled_before_its_turn(&mut rig, &phone, "GONE_AT_THE_RESTART", start + HOUR).await;
        restart(&mut rig, root, &os, true, true);
        assert_eq!(said(&rig, &gone), "cancelled (by sender)");
    });
}

/// The same with no restart: the agent takes the cancelled task's prompt only
/// after the chat stopped waiting for it (`ACCEPT_TIMEOUT`), and works on it:
/// the task is Paused, `needs a decision`, not Cancelled.
#[test]
fn a_cancelled_task_whose_prompt_was_taken_late_isnt_cancelled_while_it_runs() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        let (task, attempt) =
            cancelled_before_its_turn(&mut rig, &phone, "TAKEN_LATE", start + HOUR).await;
        let sid = rig.sid.clone();
        let late = Instant::now() + Duration::from_secs(11);
        let outs = rig.sessions.get_mut(&sid).unwrap().chat.tick(late);
        rig.bridge.chat_outs(
            sid.as_str(),
            outs,
            &mut Cx {
                client: &rig.app.astation_client,
                sessions: &mut rig.sessions,
            },
        );
        assert_eq!(
            rig.bridge
                .host
                .attempt_receipt(&attempt, &task)
                .unwrap()
                .state,
            wire::ReceiptState::OutcomeUnknown
        );
        passes(&mut rig, 1);
        assert_eq!(said(&rig, &task), "paused (needs a decision)");
        agent_takes_prompts(&mut rig).await;
        passes(&mut rig, 3);
        assert_eq!(said(&rig, &task), "paused (needs a decision)");
        assert_eq!(escs(&rig), 0);
    });
}

/// Design I.4.5, I.5.6: with the session journal halted the withdrawal
/// can't be confirmed, so a cancel of a task whose attempt waits `accepted`
/// is kept, and the answer is its status unchanged: never a Cancelled task
/// with a live attempt. The restart withdraws the attempt, and the task ends.
#[test]
fn a_cancel_that_cant_withdraw_waits_for_the_restart() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        phone_task(&mut rig, &phone, "HALT_RUNNING", start + HOUR);
        rig.until(|r| input(r).contains("HALT_RUNNING")).await;
        let waiting = phone_task(&mut rig, &phone, "HALT_WAITING", start + HOUR);
        waits(&mut rig, &waiting, "agent working").await;
        let attempt = attempt_behind_the_turn(&mut rig, &waiting, "HALT_WAITING");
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
        let before = stored(&rig, &waiting);
        assert_eq!(status(ask(&mut rig, &phone, Q::Cancel(&waiting))), before);
        assert_eq!(before.status, Status::Delivered);
        assert_eq!(attempts(&rig, &waiting), [(attempt.clone(), None)]);
        assert_eq!(
            rig.bridge
                .host
                .attempt_receipt(&attempt, &waiting)
                .unwrap()
                .state,
            wire::ReceiptState::Accepted
        );
        restart(&mut rig, root, &os, false, true);
        assert_eq!(said(&rig, &waiting), "cancelled (by sender)");
        assert_eq!(
            attempts(&rig, &waiting),
            [(attempt.clone(), Some("not_started".into()))]
        );
        assert!(!input(&rig).contains("HALT_WAITING"));
    });
}

/// Task 19's review ("Guard `end_attempt`"): an attempt ending after its
/// task finished ends, and the task keeps its stored status.
#[test]
fn end_attempt_keeps_a_finished_status() {
    use crate::runtime::delegated::attempts::AttemptEnd;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let (phone, _) = delegated(&mut rig, root, &os, false);
        let task = enqueue(&mut rig, &phone, "GUARDED_PROMPT");
        let a = {
            let store = rig.bridge.work.store.as_ref().unwrap();
            let tx = store.immediate().unwrap();
            let a = store
                .new_attempt(&tx, &mut stored_record(&rig, &task))
                .unwrap();
            tx.commit().unwrap();
            a
        };
        let mut record = stored_record(&rig, &task);
        record.state.set(Reason::BySender);
        rig.bridge
            .work
            .store
            .as_ref()
            .unwrap()
            .save_work(&mut record)
            .unwrap();
        rig.bridge
            .end_attempt(
                &mut record,
                &a,
                AttemptEnd::NotStarted,
                Some(Reason::AgentNotReady),
            )
            .unwrap();
        assert_eq!(said(&rig, &task), "cancelled (by sender)");
        assert_eq!(record.state, stored(&rig, &task));
        assert_eq!(
            attempts(&rig, &task),
            [(a.attempt_id.clone(), Some("not_started".into()))]
        );
    });
}

/// Task 20 review m1, design I.5.6: the withdrawal's own write fails (the
/// journal halts in it), so it can't be confirmed: the cancel is kept, its
/// answer the task's status unchanged, its live attempt as it was, and the
/// request is on the refusal list, so the restart rejects it.
#[test]
fn a_cancel_whose_withdrawal_halts_the_journal_is_kept() {
    use crate::session_protocol::journal::Journal as _;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let (phone, _) = delegated(&mut rig, root, &os, true);
        phone_task(&mut rig, &phone, "WITHDRAWAL_RUNNING", start + HOUR);
        rig.until(|r| input(r).contains("WITHDRAWAL_RUNNING")).await;
        let waiting = phone_task(&mut rig, &phone, "WITHDRAWAL_WAITING", start + HOUR);
        waits(&mut rig, &waiting, "agent working").await;
        let attempt = attempt_behind_the_turn(&mut rig, &waiting, "WITHDRAWAL_WAITING");
        let before = stored(&rig, &waiting);
        assert!(!rig.bridge.host.journal_halted());
        // The next journal write, the withdrawal's `rejected`, fails.
        rig.bridge.host.journal_mut().fail_append_of(1, false);
        assert_eq!(status(ask(&mut rig, &phone, Q::Cancel(&waiting))), before);
        assert!(rig.bridge.host.journal_halted());
        assert_eq!(before.status, Status::Delivered);
        assert_eq!(attempts(&rig, &waiting), [(attempt.clone(), None)]);
        let listed = rig.bridge.host.journal().refusals().unwrap();
        assert!(listed.iter().any(|r| r.request_id == attempt), "{listed:?}");
    });
}

// ── A bot scoped to `projects` (designs/projects.md §4) ──

/// A bot whose grant has `projects` reaches no session of no project (the
/// rig's; the project has no repos): its `work_enqueue` is `forbidden`, nothing stored.
#[test]
fn a_projects_scoped_bots_enqueue_is_forbidden() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let s = delegated_host(
            &mut rig,
            root,
            &os,
            start + 3 * HOUR,
            BotScope::Projects,
            &BOT_OPS,
        );
        let req = phone_enqueue(&rig, "PROJECTS_ENQUEUE");
        let bot = s.bot.clone();
        assert_eq!(ask_req(&mut rig, &bot, &req), forbidden());
        let store = rig.bridge.work.store.as_ref().unwrap();
        assert!(store.work(&enqueued(&req)).unwrap().is_none());
    });
}

/// The repo the scoped bot's tests put the rig's session in.
const BUILD_REPO: &str = "github.com/agora-build/atem";

/// `s`'s project `address` given `repos` on the rig's host, carried there;
/// its document.
fn build_repos(
    rig: &mut LocalRig,
    s: &mut Senders,
    address: &str,
    repos: &[&str],
) -> atem_client::project_repos::ReposDocument {
    use crate::session_protocol::membership::r9log::project_id;
    let document =
        atem_client::project_repos::ReposDocument::build(&project_id(address), repos).unwrap();
    s.log
        .set_project_repos(address, &["host"], false, Some(document.repos_hash()));
    let entry = s.log.entries.last().unwrap().object().to_json();
    carry(rig, &s.log, entry);
    document
}

/// Passes until the rig's session belongs to `address`'s project.
async fn session_in(rig: &mut LocalRig, address: &str) {
    let id = crate::session_protocol::membership::r9log::project_id(address);
    let sid = rig.sid.to_string();
    rig.until(|r| r.bridge.project_of(&sid).as_ref() == Some(&id))
        .await;
}

/// designs/projects.md §3, §4, §7: the bot's `work_enqueue` is taken on a
/// session of its project and refused on another's. The owner then changes
/// the project's repos: until the new document is read the waiting task
/// waits, `host not ready`, and starts once the document has
/// the session's repo; a second one, waiting while the document read lacks
/// it, is Cancelled, `sender removed`.
#[test]
fn a_projects_scoped_bots_task_waits_for_the_projects_document() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let bot_expiry = start + 3 * HOUR;
        let scope = BotScope::Projects;
        let mut s = delegated_host(&mut rig, root, &os, bot_expiry, scope, &BOT_OPS);
        let station = document_station(&mut rig, root);
        let sid = rig.sid.to_string();
        let key = Some(BUILD_REPO.to_string());
        rig.bridge.repos.session(&sid, key.clone(), None);
        station.serve(&build_repos(&mut rig, &mut s, "build", &[BUILD_REPO]));
        session_in(&mut rig, "build").await;
        rig.bridge
            .repos
            .session(&sid, Some("github.com/a/b".into()), None);
        let theirs = phone_enqueue(&rig, "ANOTHER_PROJECTS");
        let bot = s.bot.clone();
        assert_eq!(ask_req(&mut rig, &bot, &theirs), forbidden());
        rig.bridge.repos.session(&sid, key, None);

        // Queued while the gate is closed; the document changes; the gate
        // opens before the new one is served.
        rig.bridge.start_view().gates = Gates::default();
        let first = bot_task(&mut rig, &s, "DOCUMENT_WAIT", start + HOUR);
        waits(&mut rig, &first, "host not ready").await;
        let two = build_repos(&mut rig, &mut s, "build", &[BUILD_REPO, "github.com/a/b"]);
        rig.bridge.start_view().gates.open_own_station(ORIGIN);
        passes(&mut rig, 3);
        assert_eq!(said(&rig, &first), "delivered (host not ready)");
        assert!(attempts(&rig, &first).is_empty());
        // Served, and read again as the list moves.
        station.serve(&two);
        let moved = s.log.add_native("dev-two", &["view"]);
        carry(&mut rig, &s.log, moved);
        run_awaiting(&mut rig, &first, "DOCUMENT_WAIT", "DOCUMENT_REPLY").await;

        // The project really loses the repo.
        rig.bridge.start_view().gates = Gates::default();
        let second = bot_task(&mut rig, &s, "DOCUMENT_LOST", start + HOUR);
        waits(&mut rig, &second, "host not ready").await;
        let none = build_repos(&mut rig, &mut s, "build", &["github.com/a/b"]);
        rig.bridge.start_view().gates.open_own_station(ORIGIN);
        passes(&mut rig, 3);
        assert_eq!(said(&rig, &second), "delivered (host not ready)");
        station.serve(&none);
        let moved = s.log.add_native("dev-three", &["view"]);
        carry(&mut rig, &s.log, moved);
        rig.until(|r| said(r, &second) == "cancelled (sender removed)")
            .await;
    });
}

/// A task keeps the project its session's launch named beside the repo
/// key: with two projects matching, its bot reads it after the session and
/// all the host kept of it are gone.
#[test]
fn a_task_keeps_the_project_its_session_named() {
    use crate::session_protocol::membership::r9log::project_id;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let bot_expiry = start + 3 * HOUR;
        let scope = BotScope::Projects;
        let mut s = delegated_host(&mut rig, root, &os, bot_expiry, scope, &BOT_OPS);
        let station = document_station(&mut rig, root);
        let sid = rig.sid.to_string();
        let build = project_id("build");
        rig.bridge
            .repos
            .session(&sid, Some(BUILD_REPO.into()), Some(build.clone()));
        for address in ["build", "other"] {
            station.serve(&build_repos(&mut rig, &mut s, address, &[BUILD_REPO]));
        }
        rig.until(|r| r.bridge.projects().matching(BUILD_REPO).len() == 2)
            .await;
        let task = bot_task(&mut rig, &s, "NAMED_TASK", start + HOUR);
        run_awaiting(&mut rig, &task, "NAMED_TASK", "NAMED_REPLY").await;
        assert_eq!(stored_record(&rig, &task).named, Some(build));
        rig.bridge.repos.forget(&sid);
        let bot = s.bot.clone();
        for q in [Q::Query(&task), Q::Reply(&task)] {
            let answer = ask(&mut rig, &bot, q);
            assert!(answer.is_ok(), "{answer:?}");
        }
    });
}

/// designs/messages-and-tasks.md §10: the bot's grant re-issued with
/// `projects` no longer covers its tasks (their session belongs to no
/// project): both end, `sender removed`; the bot may ask about neither, and
/// the owner reads them.
#[test]
fn a_grant_narrowed_to_projects_ends_its_tasks() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let mut s = with_bot(&mut rig, root, &os, start + 3 * HOUR);
        let first = bot_task(&mut rig, &s, "PROJECTS_FIRST", start + HOUR);
        run_awaiting(&mut rig, &first, "PROJECTS_FIRST", "PROJECTS_FIRST_REPLY").await;
        rig.bridge.start_view().gates = Gates::default();
        let second = bot_task(&mut rig, &s, "PROJECTS_SECOND", start + HOUR);
        waits(&mut rig, &second, "host not ready").await;
        let project = s.log.set_project("build", &["host"], false);
        let entry = s.log.entries.last().unwrap().object().to_json();
        carry(&mut rig, &s.log, entry);
        let out = s.log.set_service(
            "svc-bot",
            &ServiceScope::new(["host"])
                .projects(Some([project]))
                .ops(BOT_OPS),
            start + 3 * HOUR,
        );
        carry(&mut rig, &s.log, out);
        for task in [&first, &second] {
            rig.until(|r| said(r, task) == "cancelled (sender removed)")
                .await;
        }
        let (bot, mac) = (s.bot.clone(), s.mac.clone());
        for q in [Q::Query(&first), Q::Reply(&first)] {
            assert_eq!(ask(&mut rig, &bot, q), forbidden());
        }
        assert_eq!(
            status(ask(&mut rig, &mac, Q::Query(&first))),
            stored(&rig, &first)
        );
    });
}

/// designs/messages-and-tasks.md §10: a project entry after which the bot's
/// scope covers its tasks' session no more (its project removed) ends the
/// running one, its turn interrupted, and the waiting one, `sender removed`.
/// An entry of another project ends nothing.
#[test]
fn removing_a_services_project_ends_its_tasks() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let bot_expiry = start + 3 * HOUR;
        let scope = BotScope::Projects;
        let mut s = delegated_host(&mut rig, root, &os, bot_expiry, scope, &BOT_OPS);
        let station = document_station(&mut rig, root);
        let sid = rig.sid.to_string();
        rig.bridge
            .repos
            .session(&sid, Some(BUILD_REPO.into()), None);
        station.serve(&build_repos(&mut rig, &mut s, "build", &[BUILD_REPO]));
        session_in(&mut rig, "build").await;
        let running = bot_task(&mut rig, &s, "PROJECT_RUNNING", start + HOUR);
        turn_journaled(&mut rig, &running, "PROJECT_RUNNING").await;
        let waiting = bot_task(&mut rig, &s, "PROJECT_WAITING", start + HOUR);
        waits(&mut rig, &waiting, "agent working").await;

        s.log.set_project("other", &["host"], false);
        let other = s.log.entries.last().unwrap().object().to_json();
        carry(&mut rig, &s.log, other);
        passes(&mut rig, 3);
        settle(&mut rig).await;
        assert_eq!(said(&rig, &running), "working");
        assert_eq!(escs(&rig), 0);

        let removed = s.log.append(MAC, hs_removed());
        carry(&mut rig, &s.log, removed);
        escs_delivered(&mut rig, 1).await;
        turn_interrupted(&mut rig, &running).await;
        for task in [&running, &waiting] {
            rig.until(|r| said(r, task) == "cancelled (sender removed)")
                .await;
        }
        passes(&mut rig, 3);
        settle(&mut rig).await;
        assert_eq!(escs(&rig), 1);
        assert!(!input(&rig).contains("PROJECT_WAITING"));
    });
}

/// The feed the control feeds' tests sign records in: the host's own
/// Station's.
const FEED_ID: &str = "22222222-2222-4222-8222-222222222222";

/// The bot's records with `actions`, signed with its key as its Station
/// issues them, applied by a feed store over the rig's store (as a sync
/// applies them) in one transaction, at positions 1, 2, …, and committed.
/// The bridge's own feed store doesn't see them until it loads again.
fn commit_bot_records(
    rig: &LocalRig,
    log: &TestLog,
    actions: &[atem_client::control::ControlAction],
) {
    use crate::runtime::delegated::feeds::{FeedStore, signed_record};
    let store = rig.bridge.work.store.as_ref().unwrap();
    let mut feeds = FeedStore::load(store, &log.log).unwrap();
    feeds.set_own_origin(Some(ORIGIN.into()));
    let list = rig.bridge.membership.as_ref().unwrap().list_state();
    let tx = feeds.begin(store).unwrap();
    for (i, action) in actions.iter().enumerate() {
        let rec = signed_record(
            log,
            "svc-bot",
            "svc-bot",
            *action,
            uuid::Uuid::new_v4().to_string(),
            (ORIGIN, FEED_ID),
            host_now().wall_ms + i as u64,
        );
        let pos = feeds.position(FEED_ID, i as u64 + 1).unwrap();
        feeds.apply(&tx, &rec, &list, pos).unwrap();
    }
    // As a sync's read of the feed up to its head (ruling T35d, B).
    feeds.clear_unread(&tx).unwrap();
    feeds.commit(tx).unwrap();
}

/// Decision 16 with the control feeds (PR 10): the bridge's feed store loads
/// with the device list; a service's tasks run once a cover record covers it;
/// and what a record commits is in the start view at its commit, with no
/// pass of host-work's in between (a pause included).
#[test]
fn the_feeds_cover_a_service_and_reach_the_start_view_at_commit() {
    use crate::runtime::delegated::feeds::{Feeds, signed_record};
    use atem_client::control::ControlAction;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let s = with_bot(&mut rig, root, &os, start + 3 * HOUR);
        // The feeds, not the tests' stand-in.
        rig.bridge.work.controls_stood_in = false;
        rig.bridge.start_view().standings.clear();
        passes(&mut rig, 1);
        assert!(matches!(rig.bridge.work.feeds, Feeds::Loaded(_)));
        // Never read in full yet (ruling T35d, B): unchecked.
        assert!(rig.bridge.controls_unchecked());
        let list = rig.bridge.membership.as_ref().unwrap().list_state();
        let apply = |rig: &mut LocalRig, action: ControlAction, seq: u64| {
            let rec = signed_record(
                &s.log,
                "svc-bot",
                "svc-bot",
                action,
                uuid::Uuid::new_v4().to_string(),
                (ORIGIN, FEED_ID),
                start + seq,
            );
            let State { feeds, store, .. } = &mut rig.bridge.work;
            let (Feeds::Loaded(feeds), Some(store)) = (feeds, store.as_ref()) else {
                panic!("the feeds loaded");
            };
            feeds.set_own_origin(Some(ORIGIN.into()));
            let tx = feeds.begin(store).unwrap();
            let pos = feeds.position(FEED_ID, seq).unwrap();
            feeds.apply(&tx, &rec, &list, pos).unwrap();
            // As a sync's read of the feed up to its head.
            feeds.clear_unread(&tx).unwrap();
            feeds.commit(tx).unwrap();
        };
        apply(&mut rig, ControlAction::Cover, 1);
        let feed = FeedRef {
            origin: ORIGIN.into(),
            feed_id: FEED_ID.into(),
        };
        assert_eq!(
            rig.bridge.start_view().standings[BOT].coverage,
            Some(feed),
            "at the commit"
        );
        assert!(!rig.bridge.controls_unchecked());
        let task = bot_task(&mut rig, &s, "COVERED_BY_A_RECORD", start + HOUR);
        run(&mut rig, &task, "COVERED_BY_A_RECORD").await;
        apply(&mut rig, ControlAction::Hold, 2);
        assert!(rig.bridge.start_view().standings[BOT].held);

        // A store whose state doesn't read, loaded as after a new identity
        // (Task 32 review m5, I1): the standings shown so far go, the control
        // state is unchecked, and no remote sender's task starts.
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
        rig.bridge.work.feeds = Feeds::Unloaded;
        rig.bridge.ensure_feeds();
        assert!(matches!(rig.bridge.work.feeds, Feeds::Damaged));
        assert!(rig.bridge.start_view().standings.is_empty());
        assert!(rig.bridge.start_view().controls_damaged);
        assert!(rig.bridge.controls_unchecked());
    });
}
