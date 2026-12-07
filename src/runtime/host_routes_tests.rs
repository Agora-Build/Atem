// `host_routes` (`host.routes`, agreed with Astation, #120 comment
// 7370905131) as the bridge answers it: the routes a `work_enqueue` from
// the caller could name now, by `work_enqueue`'s own consent, matching and
// scope checks, each with the live sessions it matches in the caller's
// scope. Included in `host_work_bridge.rs`'s `local_tests` (the rig).

use crate::runtime::host_work::Route;
use crate::session_protocol::membership::r9log::{TestLog, host_now as now, secret};
use atem_client::channel::Principal;
use atem_client::principal::BrowserGrant;
use std::os::unix::fs::PermissionsExt;

/// The browser grant the phone issues for this host.
const GRANT: &str = "aaaaaaaa-1111-4111-8111-000000000001";
/// A session id no session on the rig has.
const NO_SESSION: &str = "ses-zzzzzzzzzzzz";

/// The callers, as their channels resolve them on the account's list (the
/// rig's host, `host`, at trust generation 1): a native holding `control`
/// (`phone`) and one with `view` only (`viewer`); services with `notify`
/// and `prompt` scoped to the rig's session (`svc_in`) or to another
/// (`svc_out`); a service with `notify` but no `prompt` (`svc_notify`);
/// and a browser grant of the phone's with `notify`, `prompt` and `view`, no
/// session named (`browser`).
struct Callers {
    phone: Authority,
    viewer: Authority,
    svc_in: Authority,
    svc_out: Authority,
    svc_notify: Authority,
    browser: Authority,
}

fn callers(rig: &LocalRig) -> Callers {
    let sid = rig.sid.to_string();
    let mut log = TestLog::genesis("acct", &secret("routes astation"));
    log.add_host("host", 1, &secret("routes host"));
    log.add_native("dev-phone", &["control", "view"]);
    log.add_native("dev-viewer", &["view"]);
    let expires = now().wall_ms + 3_600_000;
    let ops = ["notify", "prompt", "view"];
    log.add_service("svc-in", &["host"], Some(&[sid.as_str()]), &ops, expires);
    log.add_service("svc-out", &["host"], Some(&[NO_SESSION]), &ops, expires);
    log.add_service("svc-notify", &["host"], None, &["notify", "view"], expires);
    let wall = now().wall_ms;
    let (grant, _) = log.grant(
        "dev-phone",
        GRANT,
        "host",
        1,
        None,
        &["notify", "prompt", "view"],
        wall,
        wall + 600_000,
    );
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
    Callers {
        phone: native("dev-phone"),
        viewer: native("dev-viewer"),
        svc_in: service("svc-in"),
        svc_out: service("svc-out"),
        svc_notify: service("svc-notify"),
        browser: Authority::of_grant(
            &BrowserGrant::parse(grant).unwrap(),
            &log.log,
            "host",
            1,
            wall,
            &|_| false,
        )
        .unwrap(),
    }
}

fn route(id: &str, revision: u64, profile_id: &str, principals: &[&str]) -> Route {
    Route {
        id: id.into(),
        revision,
        profile_id: profile_id.into(),
        principals: principals.iter().map(|p| p.to_string()).collect(),
        labels: vec![],
        paths: vec![],
        launch: Default::default(),
        results: false,
        auto_report: Default::default(),
    }
}

/// `a`'s `host_routes` (for the session `named`, with its process
/// generation), as its channel hands it to the bridge.
fn host_routes(
    rig: &mut LocalRig,
    a: &Authority,
    named: Option<(&str, &str)>,
) -> Result<Vec<hw::RouteInfo>, HostWorkError> {
    match ask_routes(rig, a, named, false)? {
        ResultBody::Routes { routes } => Ok(routes),
        other => panic!("a routes result: {other:?}"),
    }
}

/// [`host_routes`] in its workspace form (`include_workspace: true`).
fn workspace_routes(
    rig: &mut LocalRig,
    a: &Authority,
    named: Option<(&str, &str)>,
) -> Result<Vec<hw::WorkspaceRouteInfo>, HostWorkError> {
    match ask_routes(rig, a, named, true)? {
        ResultBody::WorkspaceRoutes { routes } => Ok(routes),
        other => panic!("a workspace_routes result: {other:?}"),
    }
}

/// `a`'s `host_routes`, with `include_workspace: true` when
/// `with_workspace`: its result, checked as a reader takes it (it answers
/// the request, and names no principal).
fn ask_routes(
    rig: &mut LocalRig,
    a: &Authority,
    named: Option<(&str, &str)>,
    with_workspace: bool,
) -> Result<ResultBody, HostWorkError> {
    let req = hw::Request::HostRoutes {
        v: 1,
        id: uuid::Uuid::new_v4().to_string(),
        host: rig.bridge.work_host(),
        session_id: named.map(|(s, _)| s.to_string()),
        process_gen: named.map(|(_, g)| g.to_string()),
        include_workspace: with_workspace.then_some(true),
    };
    let body = rig.bridge.work_request_as(
        "att-routes",
        &req,
        Sender::Remote(Box::new(a.clone())),
        &mut Cx {
            client: &rig.app.astation_client,
            sessions: &mut rig.sessions,
        },
    )?;
    // What goes on the wire reads back, and never names a principal.
    let wire = hw::result(
        &uuid::Uuid::new_v4().to_string(),
        req.id(),
        req.host(),
        &uuid::Uuid::new_v4().to_string(),
        "channel",
        body.clone(),
    );
    let text = wire.to_string();
    for principal in ["principals", "member:", "service:", "browser:", "local"] {
        assert!(!text.contains(principal), "{principal} in {text}");
    }
    let read = hw::Response::from_data(&wire["data"]).unwrap();
    assert!(read.answers(&req), "{text}");
    Ok(body)
}

/// Each route listed, with the ids of the sessions it lists.
fn listed(routes: &[hw::RouteInfo]) -> Vec<(&str, Vec<&str>)> {
    routes
        .iter()
        .map(|r| {
            (
                r.id.as_str(),
                r.sessions.iter().map(|s| s.session_id.as_str()).collect(),
            )
        })
        .collect()
}

/// The rig's profile `p` (its session's provider), a profile `q`, and four
/// routes: `r` for `local` only, `rm` for the phone, `rq` (of `q`, only
/// under `elsewhere`, where no session runs) for the phone, `svc-in`,
/// `svc-notify` and the browser, and `rs` (of `p`, revision 3) for every
/// service, the browser and the viewer. Each caller gets exactly the
/// routes `work_enqueue` would take from it: its consent (the route names
/// it, and it holds `notify` and `prompt`), with the live sessions that
/// match the route (its profile's provider in a workspace it covers) in its
/// scope; a route its scope doesn't cover (a `sessions` scope) only with
/// such a session. Never a route's principals; a read that stores nothing.
#[test]
fn host_routes_lists_the_routes_a_callers_work_enqueue_could_name() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let c = callers(&rig);
        let sid = rig.sid.to_string();
        let pg = rig.sessions[&rig.sid].process_gen.clone();
        let mut q = rig.bridge.work.config.profiles[0].clone();
        q.id = "q".into();
        q.label = "Elsewhere Claude".into();
        rig.bridge.work.config.profiles.push(q);
        let (svc, browser) = ("service:svc-in", format!("browser:{GRANT}"));
        rig.bridge.work.config.routes.extend([
            route(
                "rs",
                3,
                "p",
                &[
                    svc,
                    "service:svc-out",
                    "service:svc-notify",
                    browser.as_str(),
                    "member:dev-viewer",
                ],
            ),
            route("rm", 1, "p", &["member:dev-phone"]),
            Route {
                paths: vec!["elsewhere".into()],
                ..route(
                    "rq",
                    1,
                    "q",
                    &[
                        "member:dev-phone",
                        svc,
                        "service:svc-notify",
                        browser.as_str(),
                    ],
                )
            },
        ]);
        rig.bridge.work.config.validate().unwrap();

        // Every caller, no session named.
        let phone = host_routes(&mut rig, &c.phone, None).unwrap();
        assert_eq!(listed(&phone), [("rm", vec![sid.as_str()]), ("rq", vec![])]);
        let rm = &phone[0];
        assert_eq!(
            (rm.revision, rm.profile_id.as_str(), rm.label.as_str()),
            (1, "p", "p")
        );
        assert_eq!(rm.sessions[0].process_gen, pg);
        assert_eq!(
            (phone[1].profile_id.as_str(), phone[1].label.as_str()),
            ("q", "Elsewhere Claude")
        );
        // `view` only: no `notify` (its channel refuses the request
        // first; the bridge lists nothing either).
        assert_eq!(host_routes(&mut rig, &c.viewer, None), Ok(vec![]));
        let svc_in = host_routes(&mut rig, &c.svc_in, None).unwrap();
        assert_eq!(listed(&svc_in), [("rs", vec![sid.as_str()])]);
        assert_eq!(svc_in[0].revision, 3);
        assert_eq!(host_routes(&mut rig, &c.svc_out, None), Ok(vec![]));
        // `notify` without `prompt`: no route `work_enqueue` would take.
        assert_eq!(host_routes(&mut rig, &c.svc_notify, None), Ok(vec![]));
        let browser = host_routes(&mut rig, &c.browser, None).unwrap();
        assert_eq!(
            listed(&browser),
            [("rq", vec![]), ("rs", vec![sid.as_str()])]
        );

        // One session, named with its process generation: only the routes
        // it matches.
        let named = Some((sid.as_str(), pg.as_str()));
        assert_eq!(
            listed(&host_routes(&mut rig, &c.phone, named).unwrap()),
            [("rm", vec![sid.as_str()])]
        );
        assert_eq!(
            listed(&host_routes(&mut rig, &c.svc_in, named).unwrap()),
            [("rs", vec![sid.as_str()])]
        );
        assert_eq!(
            listed(&host_routes(&mut rig, &c.browser, named).unwrap()),
            [("rs", vec![sid.as_str()])]
        );
        // In scope, but no route it may use matches it: none, not
        // `forbidden`.
        assert_eq!(host_routes(&mut rig, &c.svc_notify, named), Ok(vec![]));
        // Another process generation, a session the host doesn't have, a
        // session outside the caller's scope: `forbidden`, as
        // `work_enqueue` answers them.
        let other_gen = uuid::Uuid::new_v4().to_string();
        let forbidden = Err("forbidden".into());
        assert_eq!(
            host_routes(&mut rig, &c.phone, Some((&sid, &other_gen))),
            forbidden
        );
        assert_eq!(
            host_routes(&mut rig, &c.phone, Some((NO_SESSION, &pg))),
            forbidden
        );
        assert_eq!(host_routes(&mut rig, &c.svc_out, named), forbidden);

        // A read: nothing stored, reserved or granted.
        let store = rig.bridge.work.store.as_ref().unwrap();
        assert!(store.open_tasks().unwrap().is_empty());
        assert!(rig.bridge.work.pending.is_empty());

        // The session ends: no route lists it, and naming it is
        // `forbidden`.
        rig.sessions[&rig.sid].stop().unwrap();
        rig.until(|r| !r.sessions[&r.sid].is_live()).await;
        assert_eq!(
            listed(&host_routes(&mut rig, &c.phone, None).unwrap()),
            [("rm", vec![]), ("rq", vec![])]
        );
        assert_eq!(host_routes(&mut rig, &c.svc_in, None), Ok(vec![]));
        assert_eq!(host_routes(&mut rig, &c.phone, named), forbidden);
    });
}

/// A route that names no principals is the paired Astation's (filled in
/// when `runtime.toml` loads): its member gets it, as `work_enqueue` takes
/// it from it; a route naming another principal isn't listed.
#[test]
fn host_routes_lists_the_paired_astations_default_route() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let c = callers(&rig);
        let sid = rig.sid.to_string();
        let profile = root.join("paired");
        std::fs::create_dir_all(&profile).unwrap();
        crate::pairing::tests::write_bound(&profile, "dev-phone", 2, "binding-1", ("s", "t"));
        let path = profile.join(crate::runtime::host_work::CONFIG_FILE);
        std::fs::write(
            &path,
            format!(
                r#"{head}
[[profiles]]
id = "p"
revision = 1
label = "Paired default"
provider = "claude"
[[routes]]
id = "default"
revision = 2
profile_id = "p"
[[routes]]
id = "explicit"
revision = 1
profile_id = "p"
principals = ["member:dev-other"]
"#,
                head = rig_toml_head(root)
            ),
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let config = Config::load(&profile).unwrap();
        assert_eq!(config.routes[0].principals, ["member:dev-phone"]);
        rig.bridge.work.config = config;
        let routes = host_routes(&mut rig, &c.phone, None).unwrap();
        assert_eq!(listed(&routes), [("default", vec![sid.as_str()])]);
        assert_eq!(
            (routes[0].revision, routes[0].label.as_str()),
            (2, "Paired default")
        );
        assert_eq!(host_routes(&mut rig, &c.svc_in, None), Ok(vec![]));
    });
}

/// As many routes as `runtime.toml` holds (64), sorted by id whatever the
/// file's order, each with the session.
#[test]
fn host_routes_lists_up_to_64_routes_sorted_by_id() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let c = callers(&rig);
        let sid = rig.sid.to_string();
        rig.bridge.work.config.routes = (0..64)
            .rev()
            .map(|i| route(&format!("route-{i:02}"), 1, "p", &["member:dev-phone"]))
            .collect();
        rig.bridge.work.config.validate().unwrap();
        let routes = host_routes(&mut rig, &c.phone, None).unwrap();
        assert_eq!(routes.len(), 64);
        let ids: Vec<&str> = routes.iter().map(|r| r.id.as_str()).collect();
        let mut sorted = ids.clone();
        sorted.sort_unstable();
        assert_eq!(ids, sorted);
        assert_eq!(ids[0], "route-00");
        assert!(listed(&routes).iter().all(|(_, s)| *s == [sid.as_str()]));
    });
}

/// `a`'s `work_enqueue` through `route` at `revision` to the rig's session
/// at its process generation, as its channel hands it to the bridge.
fn enqueue(
    rig: &mut LocalRig,
    a: &Authority,
    route: &str,
    revision: u64,
) -> Result<ResultBody, HostWorkError> {
    let host = rig.bridge.work_host();
    let id = || uuid::Uuid::new_v4().to_string();
    let req = hw::Request::Enqueue {
        v: 1,
        id: id(),
        host: host.clone(),
        route_id: route.into(),
        route_revision: revision,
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
            expires_at: host_now().wall_ms + 60_000,
            prompt: "HOST_ROUTES_ENQUEUE".into(),
            context: vec![],
            attachments: vec![],
        },
    };
    rig.bridge.work_request_as(
        "att-routes",
        &req,
        Sender::Remote(Box::new(a.clone())),
        &mut Cx {
            client: &rig.app.astation_client,
            sessions: &mut rig.sessions,
        },
    )
}

/// Services scoped to `projects` (R9.6), on the pinned list, with the
/// rig's session's launch project hashed by a test cred agent: the scope
/// check `work_enqueue` makes is the session's own launch project (its
/// workspace's). A profile names no project, so a caller scoped to
/// `projects` sees a route only with a live session of its projects (Atem's
/// reading, ruling R8): one covering the rig's project (`svc-proj`) gets the
/// rig's route with the session, and not the route that reaches no session
/// (`rq`); one covering another project (`svc-elsewhere`) or none of them
/// (`svc-neither`) gets nothing, and the rig's session named is
/// `forbidden`; the workspace form (`include_workspace: true`) the same,
/// each session with its workspace. Each listed (route, session) is one its
/// `work_enqueue` takes, and each pair not listed one it refuses.
#[test]
fn host_routes_follows_a_projects_scope() {
    use crate::runtime::project_scope::{CredAgentHasher, ProjectScopes, TableAgent};
    use crate::session_protocol::membership::{HostPin, MembershipHost};
    const KID: &str = "0a0b0c0d";
    const PROJECT: &str =
        "h1.0a0b0c0d.1111111111111111111111111111111111111111111111111111111111111111";
    const ELSEWHERE: &str =
        "h1.0a0b0c0d.2222222222222222222222222222222222222222222222222222222222222222";
    const NEITHER: &str =
        "h1.0a0b0c0d.3333333333333333333333333333333333333333333333333333333333333333";
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let sid = rig.sid.to_string();
        let pg = rig.sessions[&rig.sid].process_gen.clone();
        let mut q = rig.bridge.work.config.profiles[0].clone();
        q.id = "q".into();
        q.label = "Elsewhere Claude".into();
        rig.bridge.work.config.profiles.push(q);

        // The list: three services scoped to one project each, pinned.
        let mut log = TestLog::genesis("acct", &secret("routes astation"));
        log.add_host("host", 1, &secret("routes host"));
        let expires = now().wall_ms + 3_600_000;
        let ops = ["notify", "prompt", "view"];
        for (id, project) in [
            ("svc-proj", PROJECT),
            ("svc-elsewhere", ELSEWHERE),
            ("svc-neither", NEITHER),
        ] {
            log.add_service_projects(id, &["host"], Some(&[project]), None, &ops, expires);
        }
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
            &secret("routes host"),
        )
        .unwrap();
        rig.bridge.pairing = Some(pairing);
        rig.bridge.reopen_list_if_changed(&mut Cx {
            client: &rig.app.astation_client,
            sessions: &mut rig.sessions,
        });
        rig.bridge.pairing = None;
        assert!(rig.bridge.membership.is_some() && rig.bridge.host_key.is_some());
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
        let (proj, elsewhere, neither) = (
            service("svc-proj"),
            service("svc-elsewhere"),
            service("svc-neither"),
        );
        let all = [
            "service:svc-proj",
            "service:svc-elsewhere",
            "service:svc-neither",
        ];
        rig.bridge.work.config.routes.extend([
            route("rs", 1, "p", &all),
            Route {
                paths: vec!["elsewhere".into()],
                ..route("rq", 1, "q", &all)
            },
        ]);
        rig.bridge.work.config.validate().unwrap();

        // The launch projects hashed under the services' kid.
        let agent = TableAgent::new(true);
        agent.table.lock().unwrap().extend([
            (("local:project".into(), KID.into()), PROJECT.into()),
            (("local:elsewhere".into(), KID.into()), ELSEWHERE.into()),
        ]);
        rig.bridge.projects = ProjectScopes::new(Arc::new(CredAgentHasher {
            agent: agent.clone(),
            astation_id: "astation-test".into(),
        }));
        rig.bridge
            .projects
            .session(sid.as_str(), Some("local:project".into()));
        rig.until(|r| r.bridge.projects.matches(&sid, PROJECT) == Some(true))
            .await;

        let named = Some((sid.as_str(), pg.as_str()));
        let forbidden = Err("forbidden".into());
        assert_eq!(
            listed(&host_routes(&mut rig, &proj, None).unwrap()),
            [("rs", vec![sid.as_str()])]
        );
        assert_eq!(
            listed(&host_routes(&mut rig, &proj, named).unwrap()),
            [("rs", vec![sid.as_str()])]
        );
        for other in [&elsewhere, &neither] {
            assert_eq!(host_routes(&mut rig, other, None), Ok(vec![]));
            assert_eq!(host_routes(&mut rig, other, named), forbidden);
        }
        // The workspace form, to the same callers: the same routes and
        // sessions (R8 alike), each session with its workspace.
        let workspace = rig.sessions[&rig.sid].workspace_id.clone().unwrap();
        for asked in [None, named] {
            let placed = workspace_routes(&mut rig, &proj, asked).unwrap();
            assert_eq!(
                placed
                    .iter()
                    .map(|r| (
                        r.id.as_str(),
                        r.sessions
                            .iter()
                            .map(|s| (s.session_id.as_str(), s.workspace_id.as_str()))
                            .collect::<Vec<_>>()
                    ))
                    .collect::<Vec<_>>(),
                [("rs", vec![(sid.as_str(), workspace.as_str())])],
                "{asked:?}"
            );
        }
        for other in [&elsewhere, &neither] {
            assert_eq!(workspace_routes(&mut rig, other, None), Ok(vec![]));
            assert_eq!(
                workspace_routes(&mut rig, other, named),
                Err("forbidden".into())
            );
        }

        // What `work_enqueue` takes from each: exactly the pairs listed.
        let queued = |reply: Result<ResultBody, HostWorkError>| matches!(reply, Ok(ResultBody::Work { work }) if work.state == WorkState::Queued);
        assert!(queued(enqueue(&mut rig, &proj, "rs", 1)));
        for (who, a, route) in [
            ("svc-proj", &proj, "rq"),
            ("svc-elsewhere", &elsewhere, "rs"),
            ("svc-elsewhere", &elsewhere, "rq"),
            ("svc-neither", &neither, "rs"),
            ("svc-neither", &neither, "rq"),
        ] {
            assert_eq!(
                enqueue(&mut rig, a, route, 1),
                Err("forbidden".into()),
                "{who} through {route}"
            );
        }
    });
}

/// A `routes` result a reader would refuse is never sent: `busy`, and
/// runtime.log says why once (here a route `runtime.toml` couldn't hold, a
/// revision over 2^53 − 1, put in place of the file's).
#[test]
fn a_routes_result_a_reader_would_refuse_is_busy_and_said_once() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let c = callers(&rig);
        rig.bridge.work.config.routes.push(route(
            "huge",
            atem_client::canonical::MAX_SAFE_INTEGER + 1,
            "p",
            &["member:dev-phone"],
        ));
        for _ in 0..2 {
            assert_eq!(host_routes(&mut rig, &c.phone, None), Err("busy".into()));
        }
        let logged: Vec<&String> = rig.bridge.work.routes_unlisted.keys().collect();
        assert_eq!(
            logged,
            ["host_routes: route `huge`: its revision is not one a reader takes"]
        );
    });
}

/// The workspace form (Astation's choice, #120 comment 7476817767): a
/// `host_routes` with `include_workspace: true` lists the routes the
/// ordinary form would, each session with its `workspace_id` (the
/// session's own, the same under every route that lists it), named or
/// not, for every caller as its scope allows; the ordinary reply keeps
/// #231's bytes while `host.workspaces` is on. A session that runs in no
/// workspace (a worker adopted from a build before workspaces) is in no
/// route of either form: named, it gets no route at all.
#[test]
fn host_routes_workspace_form_names_each_sessions_workspace() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let c = callers(&rig);
        let sid = rig.sid.to_string();
        let pg = rig.sessions[&rig.sid].process_gen.clone();
        let workspace = rig.sessions[&rig.sid].workspace_id.clone().unwrap();
        rig.bridge.work.config.routes.extend([
            route("rm", 1, "p", &["member:dev-phone"]),
            route("rn", 2, "p", &["member:dev-phone", "service:svc-in"]),
            Route {
                paths: vec!["elsewhere".into()],
                ..route("rq", 1, "p", &["member:dev-phone"])
            },
        ]);
        rig.bridge.work.config.validate().unwrap();
        // The ordinary reply, byte for byte (the welcome lists
        // `host.workspaces` with hosting on: host_work_binary).
        let ordinary = ask_routes(&mut rig, &c.phone, None, false).unwrap();
        let session = format!(r#"{{"session_id":"{sid}","process_gen":"{pg}"}}"#);
        assert_eq!(
            serde_json::to_string(&ordinary).unwrap(),
            format!(
                r#"{{"kind":"routes","routes":[{{"id":"rm","revision":1,"profile_id":"p","label":"p","sessions":[{session}]}},{{"id":"rn","revision":2,"profile_id":"p","label":"p","sessions":[{session}]}},{{"id":"rq","revision":1,"profile_id":"p","label":"p","sessions":[]}}]}}"#
            )
        );
        // The workspace form: the same routes, each session's workspace.
        let placed = |routes: &[hw::WorkspaceRouteInfo]| -> Vec<(String, Vec<(String, String)>)> {
            routes
                .iter()
                .map(|r| {
                    (
                        r.id.clone(),
                        r.sessions
                            .iter()
                            .map(|s| (s.session_id.clone(), s.workspace_id.clone()))
                            .collect(),
                    )
                })
                .collect()
        };
        let ours = vec![(sid.clone(), workspace.clone())];
        let all = workspace_routes(&mut rig, &c.phone, None).unwrap();
        assert_eq!(
            placed(&all),
            [
                ("rm".to_string(), ours.clone()),
                ("rn".to_string(), ours.clone()),
                ("rq".to_string(), vec![]),
            ]
        );
        assert!(all[0].sessions.iter().all(|s| s.process_gen == pg));
        assert_eq!(
            (
                all[1].revision,
                all[1].profile_id.as_str(),
                all[1].label.as_str()
            ),
            (2, "p", "p")
        );
        let named = Some((sid.as_str(), pg.as_str()));
        assert_eq!(
            placed(&workspace_routes(&mut rig, &c.phone, named).unwrap()),
            [
                ("rm".to_string(), ours.clone()),
                ("rn".to_string(), ours.clone())
            ]
        );
        assert_eq!(
            placed(&workspace_routes(&mut rig, &c.svc_in, None).unwrap()),
            [("rn".to_string(), ours.clone())]
        );
        assert_eq!(workspace_routes(&mut rig, &c.svc_out, None), Ok(vec![]));
        assert_eq!(
            workspace_routes(&mut rig, &c.svc_out, named),
            Err("forbidden".into())
        );
        // A session with no workspace: in no route of either form.
        rig.sessions.get_mut(&rig.sid).unwrap().workspace_id = None;
        let empty = |routes: &[hw::WorkspaceRouteInfo]| {
            routes
                .iter()
                .map(|r| (r.id.clone(), r.sessions.len()))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            empty(&workspace_routes(&mut rig, &c.phone, None).unwrap()),
            [
                ("rm".to_string(), 0),
                ("rn".to_string(), 0),
                ("rq".to_string(), 0)
            ]
        );
        assert_eq!(
            listed(&host_routes(&mut rig, &c.phone, None).unwrap()),
            [("rm", vec![]), ("rn", vec![]), ("rq", vec![])]
        );
        assert_eq!(workspace_routes(&mut rig, &c.phone, named), Ok(vec![]));
        assert_eq!(host_routes(&mut rig, &c.phone, named), Ok(vec![]));
    });
}
