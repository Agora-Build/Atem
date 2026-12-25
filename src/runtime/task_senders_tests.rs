// Who may send a task to which session (designs/messages-and-tasks.md §2),
// as the bridge answers their `work_enqueue`s and the checks before a turn.
// Included in `host_work_bridge.rs`'s `local_tests` (the rig).

use crate::session_protocol::membership::r9log::{TestLog, host_now as now, secret};
use atem_client::channel::Principal;
use atem_client::principal::BrowserGrant;

/// The browser grant the phone issues for this host.
const GRANT: &str = "aaaaaaaa-1111-4111-8111-000000000001";
/// Another of its grants, naming a session.
const GRANT_OUT: &str = "aaaaaaaa-1111-4111-8111-000000000002";
/// A session id no session on the rig has.
const NO_SESSION: &str = "ses-zzzzzzzzzzzz";

/// The callers, as their channels resolve them on the account's list (the
/// rig's host, `host`, at trust generation 1): a native holding `control`
/// (`phone`) and one with `view` only (`viewer`); services with `notify`
/// and `prompt` scoped to the rig's session (`svc_in`) or to another
/// (`svc_out`); a service with `notify` but no `prompt` (`svc_notify`);
/// and browser grants of the phone's with `notify`, `prompt` and `view`, no
/// session named (`browser`) or another one (`browser_out`).
struct Callers {
    phone: Authority,
    viewer: Authority,
    svc_in: Authority,
    svc_out: Authority,
    svc_notify: Authority,
    browser: Authority,
    browser_out: Authority,
}

fn callers(rig: &LocalRig) -> Callers {
    let sid = rig.sid.to_string();
    let mut log = TestLog::genesis("acct", &secret("senders astation"));
    log.add_host("host", 1, &secret("senders host"));
    log.add_native("dev-phone", &["control", "view"]);
    log.add_native("dev-viewer", &["view"]);
    let expires = now().wall_ms + 3_600_000;
    let ops = ["notify", "prompt", "view"];
    log.add_service("svc-in", &["host"], Some(&[sid.as_str()]), &ops, expires);
    log.add_service("svc-out", &["host"], Some(&[NO_SESSION]), &ops, expires);
    log.add_service("svc-notify", &["host"], None, &["notify", "view"], expires);
    let wall = now().wall_ms;
    let mut grant = |id: &str, session: Option<&str>| {
        let ends = wall + 600_000;
        log.grant("dev-phone", id, "host", 1, session, &ops, wall, ends)
            .0
    };
    let (any, out) = (grant(GRANT, None), grant(GRANT_OUT, Some(NO_SESSION)));
    let member = |principal: Principal| {
        Authority::resolve(&log.log, &principal, None, "host", 1, &now(), &|_| false).unwrap()
    };
    let native = |id: &str| {
        member(Principal::Native {
            device_id: id.into(),
        })
    };
    let service = |id: &str| {
        member(Principal::Service {
            device_id: id.into(),
        })
    };
    let browser = |grant| {
        let grant = BrowserGrant::parse(grant).unwrap();
        Authority::of_grant(&grant, &log.log, "host", 1, wall, &|_| false).unwrap()
    };
    Callers {
        phone: native("dev-phone"),
        viewer: native("dev-viewer"),
        svc_in: service("svc-in"),
        svc_out: service("svc-out"),
        svc_notify: service("svc-notify"),
        browser: browser(any),
        browser_out: browser(out),
    }
}

/// A `work_enqueue` of `prompt` to the rig's session at its process
/// generation, its deadline `expires_at`.
fn request(rig: &LocalRig, expires_at: u64, prompt: &str) -> hw::Request {
    let host = rig.bridge.work_host();
    let id = || uuid::Uuid::new_v4().to_string();
    hw::Request::Enqueue {
        v: 1,
        id: id(),
        host: host.clone(),
        task: hw::WorkTask {
            task_id: id(),
            workflow_id: id(),
            target: wire::Target {
                account_id: host.account_id,
                atem_device_id: host.atem_device_id,
                host_trust_gen: host.host_trust_gen,
                session_id: rig.sid.to_string(),
                process_gen: rig.sessions[&rig.sid].process_gen.clone(),
            },
            expires_at,
            prompt: prompt.into(),
            context: vec![],
            attachments: vec![],
        },
    }
}

/// `req` from `a`, as its channel hands it to the bridge.
fn ask(rig: &mut LocalRig, a: &Authority, req: &hw::Request) -> Result<ResultBody, HostWorkError> {
    rig.bridge.work_request_as(
        "att-sender",
        req,
        Sender::Remote(Box::new(a.clone())),
        &mut Cx {
            client: &rig.app.astation_client,
            sessions: &mut rig.sessions,
        },
    )
}

/// `a`'s `work_enqueue` to the rig's session, due in a minute: the state its
/// task was stored in, or the refusal.
fn enqueue(rig: &mut LocalRig, a: &Authority) -> Result<WorkState, HostWorkError> {
    let req = request(rig, host_now().wall_ms + 60_000, "TASK_SENDER");
    match ask(rig, a, &req)? {
        ResultBody::Work { work } => Ok(work.state),
        other => panic!("a work result: {other:?}"),
    }
}

/// designs/messages-and-tasks.md §2, with no route in `runtime.toml` and no
/// profile of the session's provider: a member device holding `control`
/// sends a task to any session, a service and a browser grant to one in
/// their scope with `notify` and `prompt`; anyone else is `forbidden`. A
/// session whose launch record isn't read yet takes none, whoever asks.
#[test]
fn a_task_is_taken_by_its_senders_authority_alone() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let c = callers(&rig);
        rig.bridge.work.config.routes.clear();
        rig.bridge.work.config.profile_mut("p").provider = "codex".into();
        for (who, a, taken) in [
            ("phone", &c.phone, true),
            ("svc-in", &c.svc_in, true),
            ("browser", &c.browser, true),
            ("viewer", &c.viewer, false),
            ("svc-out", &c.svc_out, false),
            ("svc-notify", &c.svc_notify, false),
            ("browser-out", &c.browser_out, false),
        ] {
            let expected = if taken {
                Ok(WorkState::Queued)
            } else {
                Err("forbidden".into())
            };
            assert_eq!(enqueue(&mut rig, a), expected, "{who}");
        }
        rig.bridge.repos.forget(rig.sid.as_str());
        assert_eq!(enqueue(&mut rig, &c.phone), Err("forbidden".into()));
    });
}

/// A browser grant's task ends no later than the grant
/// (designs/messages-and-tasks.md §2): a deadline past the grant's expiry is
/// `invalid_request`, the expiry itself is taken; a member device's task may
/// end later.
#[test]
fn a_browsers_task_ends_no_later_than_its_grant() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let c = callers(&rig);
        let grant_ends = c.browser.expires_at.unwrap();
        let late = request(&rig, grant_ends + 1, "LATE");
        assert_eq!(
            ask(&mut rig, &c.browser, &late),
            Err("invalid_request".into())
        );
        let hw::Request::Enqueue { task, .. } = &late else {
            unreachable!()
        };
        let store = rig.bridge.work.store.as_ref().unwrap();
        assert!(store.work(&task.task_id).unwrap().is_none());
        let last = request(&rig, grant_ends, "LAST");
        assert!(ask(&mut rig, &c.browser, &last).is_ok());
        let phones = request(&rig, grant_ends + 1, "PHONE");
        assert!(ask(&mut rig, &c.phone, &phones).is_ok());
    });
}

/// A service scoped to `projects` (designs/projects.md §4), on the pinned
/// list: a session is in such a scope when it belongs to a listed project,
/// and the rig's belongs to none (the project has no repos), so its
/// `work_enqueue` is refused; one of a service with no `projects` is taken.
#[test]
fn a_projects_scope_sends_no_task() {
    use crate::session_protocol::membership::{HostPin, MembershipHost};
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        // The list: a service scoped to a project and one to none, pinned.
        let mut log = TestLog::genesis("acct", &secret("senders astation"));
        log.add_host("host", 1, &secret("senders host"));
        let project = log.set_project("build", &["host"], false);
        let expires = now().wall_ms + 3_600_000;
        let ops = ["notify", "prompt", "view"];
        log.add_service_projects(
            "svc-proj",
            &["host"],
            Some(&[project.as_str()]),
            None,
            &ops,
            expires,
        );
        log.add_service("svc-open", &["host"], None, &ops, expires);
        let pairing = crate::profile::Sources::in_dir(&root.join("profile"))
            .paths
            .pairing;
        let pin = HostPin {
            host_id: "host".into(),
            host_trust_gen: 1,
        };
        MembershipHost::pin(
            &pairing,
            &rig.bridge.dir,
            &pin,
            &log.log,
            &secret("senders host"),
        )
        .unwrap();
        rig.bridge.pairing = Some(pairing);
        rig.bridge.reopen_list_if_changed(&mut Cx {
            client: &rig.app.astation_client,
            sessions: &mut rig.sessions,
        });
        rig.bridge.pairing = None;
        assert!(rig.bridge.membership.is_some() && rig.bridge.host_key.is_some());
        // The control state read, no feed covering a service: its work is v1.
        rig.bridge.work.controls = Some(Box::new(crate::runtime::delegated::NoFeeds));
        let service = |id: &str| {
            Authority::resolve(
                &log.log,
                &Principal::Service {
                    device_id: id.into(),
                },
                None,
                "host",
                1,
                &now(),
                &|_| false,
            )
            .unwrap()
        };
        let (proj, open) = (service("svc-proj"), service("svc-open"));
        assert_eq!(enqueue(&mut rig, &open), Ok(WorkState::Queued));
        assert_eq!(enqueue(&mut rig, &proj), Err("forbidden".into()));
    });
}

/// The task of a native holding `control`, to a session no route reaches and
/// no profile matches: its record keeps no route, only the session's
/// project; a retry returns it. The dispatch's checks of the sender pass
/// (its submit, over a real channel, is host_work_binary's); an edit of the
/// profile changes nothing; the phone's control generation moving on fails
/// it `sender's authority changed`.
#[test]
fn a_natives_task_records_no_route_and_its_dispatch_checks_pass() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let c = callers(&rig);
        let sid = rig.sid.to_string();
        rig.bridge.work.config.routes.clear();
        rig.bridge.work.config.profile_mut("p").provider = "codex".into();
        let project = rig.bridge.repos.key_of(&sid).unwrap().to_string();
        let first = request(&rig, host_now().wall_ms + 60_000, "FIRST");
        let hw::Request::Enqueue { task, .. } = &first else {
            unreachable!()
        };
        let first_id = task.task_id.clone();
        let reply = ask(&mut rig, &c.phone, &first).unwrap();
        assert!(
            matches!(&reply, ResultBody::Work { work } if work.state == WorkState::Queued),
            "{reply:?}"
        );
        let record = stored_record(&rig, &first_id);
        assert_eq!((record.route, record.project), (None, project));
        assert!(record.delegated.is_none(), "v1: no delegated host work");
        // A retry returns the task.
        assert_eq!(ask(&mut rig, &c.phone, &first), Ok(reply));

        // The dispatch's checks of the sender (the v1
        // dispatch's channel seam is a real r9 attachment, not made here:
        // the task waits for one, holding no failure).
        let phone = Sender::Remote(Box::new(c.phone.clone()));
        let passes = |rig: &mut LocalRig| {
            for _ in 0..3 {
                rig.bridge.work.scheduled = Instant::now();
                rig.bridge.tick(&mut rig.app, &mut rig.sessions, false);
            }
        };
        let detail = |rig: &LocalRig| {
            let record = stored_record(rig, &first_id);
            (record.status.state, record.status.detail)
        };
        let allowed = |rig: &LocalRig| {
            let record = stored_record(rig, &first_id);
            rig.bridge.work_allowed(&record, &phone, &rig.sessions)
                && rig
                    .bridge
                    .work_lost(&record.accepted(), host_now().wall_ms)
                    .is_none()
        };
        assert!(allowed(&rig));
        passes(&mut rig);
        let waiting = (
            WorkState::Blocked,
            "waiting for the sender's authorized channel and current route".to_string(),
        );
        assert_eq!(detail(&rig), waiting);
        // A profile edit changes nothing of a task.
        rig.bridge.work.config.profile_mut("p").revision = 2;
        rig.bridge.work.config.profile_mut("p").provider = "claude".into();
        passes(&mut rig);
        assert!(allowed(&rig));
        assert_eq!(detail(&rig), waiting);

        // The phone's control generation moves on: it fails.
        let effects = rig.bridge.host.fence_principal("member:dev-phone", 0);
        rig.bridge.exec(
            effects,
            &mut Cx {
                client: &rig.app.astation_client,
                sessions: &mut rig.sessions,
            },
        );
        passes(&mut rig);
        assert_eq!(
            detail(&rig),
            (WorkState::Failed, AUTHORITY_CHANGED.to_string())
        );
    });
}

/// A task's target need not be live (host-work-v1 §4): `work_enqueue`
/// queues a task for a registered session at its process generation that has
/// ended; its dispatch checks still pass, and the session's readiness holds
/// it (a delegated task: `agent is busy, unavailable or readiness is
/// unknown`), so it waits until its deadline, never failed.
#[test]
fn a_task_for_a_session_that_isnt_live_is_queued_and_waits() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let c = callers(&rig);
        let sid = rig.sid.to_string();
        rig.sessions[&rig.sid].stop().unwrap();
        rig.until(|r| !r.sessions[&r.sid].is_live()).await;
        assert!(rig.bridge.repos.repo_of(&sid).is_some());
        let req = request(&rig, host_now().wall_ms + 60_000, "NOT_LIVE");
        let reply = ask(&mut rig, &c.phone, &req).unwrap();
        let ResultBody::Work { work } = reply else {
            panic!("a work result: {reply:?}");
        };
        assert_eq!(work.state, WorkState::Queued);
        let record = stored_record(&rig, &work.task_id);
        let phone = Sender::Remote(Box::new(c.phone.clone()));
        assert!(rig.bridge.work_allowed(&record, &phone, &rig.sessions));
        let blocker = rig.bridge.delegated_session_blocker(
            &record,
            &Cx {
                client: &rig.app.astation_client,
                sessions: &mut rig.sessions,
            },
        );
        assert_eq!(
            blocker,
            Some("agent is busy, unavailable or readiness is unknown")
        );
        for _ in 0..3 {
            rig.bridge.work.scheduled = Instant::now();
            rig.bridge.tick(&mut rig.app, &mut rig.sessions, false);
        }
        let state = stored_record(&rig, &work.task_id).status.state;
        assert!(
            matches!(state, WorkState::Queued | WorkState::Blocked),
            "{state:?}"
        );
    });
}
