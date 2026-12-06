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
    let req = hw::Request::HostRoutes {
        v: 1,
        id: uuid::Uuid::new_v4().to_string(),
        host: rig.bridge.work_host(),
        session_id: named.map(|(s, _)| s.to_string()),
        process_gen: named.map(|(_, g)| g.to_string()),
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
    match body {
        ResultBody::Routes { routes } => Ok(routes),
        other => panic!("a routes result: {other:?}"),
    }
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

/// The rig's profile `p` (its session's directory, provider and project),
/// a profile `q` no live session matches, and four routes: `r` for `local`
/// only, `rm` for the phone, `rq` (of `q`) for the phone, `svc-in`,
/// `svc-notify` and the browser, and `rs` (of `p`, revision 3) for every
/// service, the browser and the viewer. Each caller gets exactly the
/// routes `work_enqueue` would take from it: its consent (the route names
/// it, and it holds `notify` and `prompt`), with the live sessions that
/// match the route's profile in its scope; a route its scope doesn't cover
/// (a `sessions` scope) only with such a session. Never a route's
/// principals; a read that stores nothing.
#[test]
fn host_routes_lists_the_routes_a_callers_work_enqueue_could_name() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let c = callers(&rig);
        let sid = rig.sid.to_string();
        let pg = rig.sessions[&rig.sid].process_gen.clone();
        let elsewhere = root.join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        let mut q = rig.bridge.work.config.profiles[0].clone();
        q.id = "q".into();
        q.label = "Elsewhere Claude".into();
        q.cwd = elsewhere;
        q.project = "local:elsewhere".into();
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
            route(
                "rq",
                1,
                "q",
                &[
                    "member:dev-phone",
                    svc,
                    "service:svc-notify",
                    browser.as_str(),
                ],
            ),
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
                r#"
version = 1
enabled = true
[[profiles]]
id = "p"
revision = 1
label = "Paired default"
provider = "claude"
cwd = {cwd:?}
project = "local:project"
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
                cwd = root.join("project")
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
