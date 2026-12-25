// `host_routes` (`host.routes`, agreed with Astation, #120 comment
// 7370905131) as the bridge answers it: the routes a `work_enqueue` from
// the caller could name now, by `work_enqueue`'s own consent, matching and
// scope checks, each with the live sessions it matches in the caller's
// scope; to a native holding `control`, the implied route `direct` alone
// (designs/task-results.md §2, agreed with Astation, #120 7689758065).
// Included in `host_work_bridge.rs`'s `local_tests` (the rig).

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
/// service, the browser and the viewer. Each caller but the phone gets
/// exactly the routes `work_enqueue` would take from it: its consent (the
/// route names it, and it holds `notify` and `prompt`), with the live
/// sessions that match the route (its profile's provider in a workspace it
/// covers) in its scope; a route its scope doesn't cover (a `sessions`
/// scope) only with such a session. The phone, a native holding `control`,
/// gets `direct` alone (designs/task-results.md §2.2), whatever routes name
/// it. Never a route's principals; a read that stores nothing.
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
        assert_eq!(listed(&phone), [("direct", vec![sid.as_str()])]);
        let direct = &phone[0];
        assert_eq!(
            (
                direct.revision,
                direct.profile_id.as_str(),
                direct.label.as_str()
            ),
            (1, "direct", "Any session")
        );
        assert_eq!(direct.sessions[0].process_gen, pg);
        // `view` only: no `notify` (its channel refuses the request
        // first; the bridge lists nothing either).
        assert_eq!(host_routes(&mut rig, &c.viewer, None), Ok(vec![]));
        let svc_in = host_routes(&mut rig, &c.svc_in, None).unwrap();
        assert_eq!(listed(&svc_in), [("rs", vec![sid.as_str()])]);
        let rs = &svc_in[0];
        assert_eq!(
            (rs.revision, rs.profile_id.as_str(), rs.label.as_str()),
            (3, "p", "p")
        );
        assert_eq!(rs.sessions[0].process_gen, pg);
        assert_eq!(host_routes(&mut rig, &c.svc_out, None), Ok(vec![]));
        // `notify` without `prompt`: no route `work_enqueue` would take.
        assert_eq!(host_routes(&mut rig, &c.svc_notify, None), Ok(vec![]));
        let browser = host_routes(&mut rig, &c.browser, None).unwrap();
        assert_eq!(
            listed(&browser),
            [("rq", vec![]), ("rs", vec![sid.as_str()])]
        );
        assert_eq!(
            (browser[0].profile_id.as_str(), browser[0].label.as_str()),
            ("q", "Elsewhere Claude")
        );

        // One session, named with its process generation: only the routes
        // it matches.
        let named = Some((sid.as_str(), pg.as_str()));
        assert_eq!(
            listed(&host_routes(&mut rig, &c.phone, named).unwrap()),
            [("direct", vec![sid.as_str()])]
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

        // The session ends: no route lists it (`direct` is still listed,
        // so the phone has a route to select), and naming it is
        // `forbidden`.
        rig.sessions[&rig.sid].stop().unwrap();
        rig.until(|r| !r.sessions[&r.sid].is_live()).await;
        assert_eq!(
            listed(&host_routes(&mut rig, &c.phone, None).unwrap()),
            [("direct", vec![])]
        );
        assert_eq!(
            listed(&host_routes(&mut rig, &c.browser, None).unwrap()),
            [("rq", vec![]), ("rs", vec![])]
        );
        assert_eq!(host_routes(&mut rig, &c.svc_in, None), Ok(vec![]));
        assert_eq!(host_routes(&mut rig, &c.phone, named), forbidden);
    });
}

/// A route that names no principals is the paired Astation's (filled in
/// when `runtime.toml` loads): its member, a native holding `control`, is
/// listed `direct` alone (designs/task-results.md §2.2), and its
/// `work_enqueue` still takes the default route (a task composed before);
/// a route naming another principal isn't its to take.
#[test]
fn host_routes_lists_direct_to_the_paired_astation_and_its_route_is_still_taken() {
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
        assert_eq!(listed(&routes), [("direct", vec![sid.as_str()])]);
        assert_eq!(host_routes(&mut rig, &c.svc_in, None), Ok(vec![]));
        let queued = enqueue(&mut rig, &c.phone, "default", 2).unwrap();
        assert!(
            matches!(&queued, ResultBody::Work { work } if work.state == WorkState::Queued),
            "{queued:?}"
        );
        assert_eq!(
            enqueue(&mut rig, &c.phone, "explicit", 1),
            Err("forbidden".into())
        );
    });
}

/// As many routes as `runtime.toml` holds (64), sorted by id whatever the
/// file's order, each with the session; a native holding `control` that
/// they all name gets `direct` alone, so no caller sees more than 64
/// routes (designs/task-results.md §2.2).
#[test]
fn host_routes_lists_up_to_64_routes_sorted_by_id() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let c = callers(&rig);
        let sid = rig.sid.to_string();
        rig.bridge.work.config.routes = (0..64)
            .rev()
            .map(|i| {
                route(
                    &format!("route-{i:02}"),
                    1,
                    "p",
                    &["member:dev-phone", "service:svc-in"],
                )
            })
            .collect();
        rig.bridge.work.config.validate().unwrap();
        assert_eq!(
            listed(&host_routes(&mut rig, &c.phone, None).unwrap()),
            [("direct", vec![sid.as_str()])]
        );
        let routes = host_routes(&mut rig, &c.svc_in, None).unwrap();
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
            &["service:svc-in"],
        ));
        for _ in 0..2 {
            assert_eq!(host_routes(&mut rig, &c.svc_in, None), Err("busy".into()));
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
/// configured route of either form: named, it gets no route at all.
#[test]
fn host_routes_workspace_form_names_each_sessions_workspace() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let c = callers(&rig);
        let sid = rig.sid.to_string();
        let pg = rig.sessions[&rig.sid].process_gen.clone();
        let workspace = rig.sessions[&rig.sid].workspace_id.clone().unwrap();
        let browser = format!("browser:{GRANT}");
        rig.bridge.work.config.routes.extend([
            route("rm", 1, "p", &[browser.as_str()]),
            route("rn", 2, "p", &[browser.as_str(), "service:svc-in"]),
            Route {
                paths: vec!["elsewhere".into()],
                ..route("rq", 1, "p", &[browser.as_str()])
            },
        ]);
        rig.bridge.work.config.validate().unwrap();
        // The ordinary reply, byte for byte (the welcome lists
        // `host.workspaces` with hosting on: host_work_binary).
        let ordinary = ask_routes(&mut rig, &c.browser, None, false).unwrap();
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
        let all = workspace_routes(&mut rig, &c.browser, None).unwrap();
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
            placed(&workspace_routes(&mut rig, &c.browser, named).unwrap()),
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
            empty(&workspace_routes(&mut rig, &c.browser, None).unwrap()),
            [
                ("rm".to_string(), 0),
                ("rn".to_string(), 0),
                ("rq".to_string(), 0)
            ]
        );
        assert_eq!(
            listed(&host_routes(&mut rig, &c.browser, None).unwrap()),
            [("rm", vec![]), ("rn", vec![]), ("rq", vec![])]
        );
        assert_eq!(workspace_routes(&mut rig, &c.browser, named), Ok(vec![]));
        assert_eq!(host_routes(&mut rig, &c.browser, named), Ok(vec![]));
    });
}

/// `direct` (designs/task-results.md §2.2, agreed with Astation, #120
/// 7689758065) to a native holding `control`: every live session in its
/// scope whose launch record the host read, with no route in
/// `runtime.toml`, no profile at all, a session of a provider no profile
/// has, or one in no workspace (launched outside every root): no provider,
/// workspace or `paths` match. A session whose launch project isn't known
/// yet isn't listed (`work_enqueue` would refuse it), and named, the reply
/// has no route. Never to a service, a browser grant or a native with
/// `view` only.
#[test]
fn host_routes_lists_direct_with_every_live_session_in_scope() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let c = callers(&rig);
        let sid = rig.sid.to_string();
        let pg = rig.sessions[&rig.sid].process_gen.clone();
        let named = Some((sid.as_str(), pg.as_str()));
        let direct = |rig: &mut LocalRig, asked| {
            let routes = host_routes(rig, &c.phone, asked).unwrap();
            listed(&routes)
                .into_iter()
                .map(|(id, sessions)| (id.to_string(), sessions.join(",")))
                .collect::<Vec<_>>()
        };
        let ours = vec![("direct".to_string(), sid.clone())];
        // No route and no profile: `direct` still lists the session.
        rig.bridge.work.config.routes.clear();
        let profiles = std::mem::take(&mut rig.bridge.work.config.profiles);
        assert_eq!(direct(&mut rig, None), ours);
        assert_eq!(direct(&mut rig, named), ours);
        // A session of a provider no profile has, and a configured route
        // that names the phone: still `direct` alone.
        rig.bridge.work.config.profiles = profiles;
        rig.bridge.work.config.profiles[0].provider = "codex".into();
        rig.bridge.work.config.routes.push(route(
            "rs",
            1,
            "p",
            &["member:dev-phone", "service:svc-in"],
        ));
        rig.bridge.work.config.validate().unwrap();
        assert_eq!(direct(&mut rig, None), ours);
        // (`rs` reaches no session of its provider: the service, scoped to
        // the session, is listed none.)
        assert_eq!(host_routes(&mut rig, &c.svc_in, None), Ok(vec![]));
        // A session in no workspace (launched outside every root).
        rig.sessions.get_mut(&rig.sid).unwrap().workspace_id = None;
        assert_eq!(direct(&mut rig, None), ours);
        assert_eq!(direct(&mut rig, named), ours);
        // Never `direct` to anyone else.
        for a in [&c.svc_in, &c.svc_out, &c.svc_notify, &c.browser, &c.viewer] {
            let routes = host_routes(&mut rig, a, None).unwrap();
            assert!(routes.iter().all(|r| r.id != "direct"), "{routes:?}");
        }
        // Its launch project not known yet: not listed, as `work_enqueue`
        // refuses it; named, no route at all.
        let key = rig.bridge.projects.key_of(&sid).map(str::to_string);
        rig.bridge.projects.forget(&sid);
        assert_eq!(
            direct(&mut rig, None),
            [("direct".to_string(), String::new())]
        );
        assert_eq!(direct(&mut rig, named), Vec::<(String, String)>::new());
        assert_eq!(
            enqueue(&mut rig, &c.phone, "direct", 1),
            Err("forbidden".into())
        );
        rig.bridge.projects.session(&sid, key);
        assert_eq!(direct(&mut rig, named), ours);
    });
}

/// `direct`'s workspace form (designs/task-results.md §2.2, agreed with
/// Astation, #120 7689758065): `include_workspace: true` lists only the
/// sessions in a workspace, each with its `workspace_id`; a session in no
/// workspace shows only in the ordinary form (Astation's named-session
/// `host_routes` drops `include_workspace`), with no runtime.log line (by
/// design, not a backstop's catch).
#[test]
fn host_routes_direct_workspace_form_lists_sessions_in_a_workspace_only() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let c = callers(&rig);
        let sid = rig.sid.to_string();
        let pg = rig.sessions[&rig.sid].process_gen.clone();
        let workspace = rig.sessions[&rig.sid].workspace_id.clone().unwrap();
        let named = Some((sid.as_str(), pg.as_str()));
        let placed = |routes: Vec<hw::WorkspaceRouteInfo>| -> Vec<(String, Vec<(String, String)>)> {
            routes
                .into_iter()
                .map(|r| {
                    assert_eq!(
                        (r.revision, r.profile_id.as_str(), r.label.as_str()),
                        (1, "direct", "Any session")
                    );
                    (
                        r.id,
                        r.sessions
                            .into_iter()
                            .map(|s| (s.session_id, s.workspace_id))
                            .collect(),
                    )
                })
                .collect()
        };
        let ours = vec![("direct".to_string(), vec![(sid.clone(), workspace.clone())])];
        for asked in [None, named] {
            assert_eq!(
                placed(workspace_routes(&mut rig, &c.phone, asked).unwrap()),
                ours,
                "{asked:?}"
            );
        }
        // In no workspace: the ordinary form only.
        rig.sessions.get_mut(&rig.sid).unwrap().workspace_id = None;
        assert_eq!(
            placed(workspace_routes(&mut rig, &c.phone, None).unwrap()),
            [("direct".to_string(), vec![])]
        );
        assert_eq!(workspace_routes(&mut rig, &c.phone, named), Ok(vec![]));
        for asked in [None, named] {
            assert_eq!(
                listed(&host_routes(&mut rig, &c.phone, asked).unwrap()),
                [("direct", vec![sid.as_str()])]
            );
        }
        assert!(rig.bridge.work.unplaced_logged.is_empty());
    });
}

/// `work_enqueue` naming `direct` at revision 1 (designs/task-results.md
/// §2.2, §2.3): a native holding `control` queues a task for a live
/// session with no route in `runtime.toml` and no profile of the session's
/// provider; the record keeps route `direct` revision 1, profile `direct`
/// revision 1 and the session's project. Another revision is `forbidden`,
/// and so is `direct` from a service, a browser grant or a native with
/// `view` only; a retry returns the task. The dispatch's checks of the
/// sender and route pass (its submit, over a real channel, is
/// host_work_binary's); an edit of the profile changes nothing; the
/// phone's control generation moving on fails it `sender's authority
/// changed`.
#[test]
fn a_native_enqueues_through_direct_with_no_route_and_its_dispatch_checks_pass() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let c = callers(&rig);
        let sid = rig.sid.to_string();
        rig.bridge.work.config.routes.clear();
        rig.bridge.work.config.profiles[0].provider = "codex".into();
        rig.bridge.work.config.validate().unwrap();
        let project = rig.bridge.projects.key_of(&sid).unwrap().to_string();
        let id = || uuid::Uuid::new_v4().to_string();
        let host = rig.bridge.work_host();
        let request = |rig: &LocalRig, revision: u64, prompt: &str| hw::Request::Enqueue {
            v: 1,
            id: id(),
            host: host.clone(),
            route_id: "direct".into(),
            route_revision: revision,
            task: hw::WorkTask {
                task_id: id(),
                workflow_id: id(),
                target: wire::Target {
                    account_id: host.account_id.clone(),
                    atem_device_id: host.atem_device_id.clone(),
                    host_trust_gen: host.host_trust_gen,
                    session_id: rig.sid.to_string(),
                    process_gen: rig.sessions[&rig.sid].process_gen.clone(),
                },
                expires_at: host_now().wall_ms + 60_000,
                prompt: prompt.into(),
                context: vec![],
                attachments: vec![],
            },
        };
        let ask = |rig: &mut LocalRig, a: &Authority, req: &hw::Request| {
            rig.bridge.work_request_as(
                "att-routes",
                req,
                Sender::Remote(Box::new(a.clone())),
                &mut Cx {
                    client: &rig.app.astation_client,
                    sessions: &mut rig.sessions,
                },
            )
        };
        let task_of = |req: &hw::Request| match req {
            hw::Request::Enqueue { task, .. } => task.task_id.clone(),
            _ => unreachable!(),
        };
        let first = request(&rig, 1, "DIRECT_FIRST");
        let reply = ask(&mut rig, &c.phone, &first).unwrap();
        assert!(
            matches!(&reply, ResultBody::Work { work } if work.state == WorkState::Queued),
            "{reply:?}"
        );
        let record = stored_record(&rig, &task_of(&first));
        assert_eq!(
            (
                record.route_id.as_str(),
                record.route_revision,
                record.profile_id.as_str(),
                record.profile_revision,
                record.project.as_str(),
            ),
            ("direct", 1, "direct", 1, project.as_str())
        );
        assert!(record.delegated.is_none(), "v1: no delegated host work");
        // A retry returns the task.
        assert_eq!(ask(&mut rig, &c.phone, &first), Ok(reply));
        // Another revision; any other caller.
        let forbidden = Err("forbidden".into());
        let revision_2 = request(&rig, 2, "DIRECT_REVISION_2");
        assert_eq!(ask(&mut rig, &c.phone, &revision_2), forbidden);
        for a in [&c.svc_in, &c.browser, &c.viewer] {
            let other = request(&rig, 1, "DIRECT_OTHER");
            assert_eq!(ask(&mut rig, a, &other), forbidden);
        }

        // The dispatch's checks of the sender and its route (the v1
        // dispatch's channel seam is a real r9 attachment, not made here:
        // the task waits for one, holding no failure).
        let first_id = task_of(&first);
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
        // A profile edit changes nothing of a `direct` task.
        rig.bridge.work.config.profiles[0].revision = 2;
        rig.bridge.work.config.profiles[0].provider = "claude".into();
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

/// `direct`'s target need not be live (designs/task-results.md §2.3, as
/// for a configured route, host-work-v1 §4): `work_enqueue` queues a task
/// for a registered session at its process generation that has ended,
/// though `host_routes` no longer lists it (named, `forbidden`); its
/// dispatch checks still pass, and the session's readiness holds it (a
/// delegated task: `agent is busy, unavailable or readiness is unknown`),
/// so it waits until its deadline, never failed.
#[test]
fn a_direct_task_for_a_session_that_isnt_live_is_queued_and_waits() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let c = callers(&rig);
        let sid = rig.sid.to_string();
        let pg = rig.sessions[&rig.sid].process_gen.clone();
        rig.sessions[&rig.sid].stop().unwrap();
        rig.until(|r| !r.sessions[&r.sid].is_live()).await;
        assert!(rig.bridge.projects.project_of(&sid).is_some());
        assert_eq!(
            listed(&host_routes(&mut rig, &c.phone, None).unwrap()),
            [("direct", vec![])]
        );
        assert_eq!(
            host_routes(&mut rig, &c.phone, Some((&sid, &pg))),
            Err("forbidden".into())
        );
        let reply = enqueue(&mut rig, &c.phone, "direct", 1).unwrap();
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
