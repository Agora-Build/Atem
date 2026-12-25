//! Projects on the host (designs/projects.md §3, §4, §7) in the real
//! runtime and cred agent: a verified host whose device list has two
//! projects (tests/support/custody.rs's rig: the real cred agent, unlocked;
//! the relay identity room with Astation in it), their repos documents
//! sealed under the account's key and `PUT` to the fake Station's
//! `/api/project-repos` (tests/support/project_repos.rs), sessions launched
//! from a terminal in checkouts, and the Mac and a service as clients that
//! are the shared core.
#![cfg(target_os = "linux")]
mod support;

use atem_client::SignedObject;
use atem_client::account_key::KeyMode;
use atem_client::connect::{Event as CEvent, Identity};
use atem_client::membership::ServiceScope;
use atem_client::project_repos::ReposDocument;
use atem_client::session::wire::{Descriptor, Op};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use support::custodian::{Channel, Custodian, grant, key_get, key_put, state};
use support::custody::{HOST, Rig, Setup, Via};
use support::project_repos::{ProjectReposStation, checkout};
use support::r9::{Router, client_ms};
use support::r9log::{self, MAC, TestLog, auth, project_id};
use support::station::{FakeStation, Online, Pump};

const KID: &str = "7a3c9e10";
const KEY: [u8; 32] = [0x41; 32];
/// The longest a wait here waits (a passing run never gets near it).
const WAIT: Duration = Duration::from_secs(60);

/// `atem status`'s `Projects:` line once it is `want` (in either order).
#[track_caller]
fn projects_line(rig: &Rig, want: &[&str]) {
    let deadline = Instant::now() + WAIT;
    loop {
        let (out, err, _) = rig.sandbox.atem(&["status"]);
        let mut shown: Vec<&str> = out
            .lines()
            .find_map(|l| l.strip_prefix("Projects:"))
            .map(|l| l.trim().split(", ").collect())
            .unwrap_or_default();
        shown.sort();
        if shown == want {
            return;
        }
        assert!(Instant::now() < deadline, "{want:?}: {out}{err}");
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// The session operations `channel` gets next.
fn ops(router: &mut Router, channel: &mut Channel) -> Vec<Op> {
    router
        .events(&channel.handle, &mut channel.attached)
        .expect("the channel stays open")
        .into_iter()
        .filter_map(|event| match event {
            CEvent::Session(message) => Some(message.op),
            _ => None,
        })
        .collect()
}

/// The sessions `channel` sees: each id with its project.
fn listed(router: &mut Router, channel: &mut Channel) -> Vec<(String, Option<String>)> {
    let (_, frame) = channel.attached.list(client_ms()).unwrap();
    router.frame(&channel.handle, &frame);
    let deadline = Instant::now() + WAIT;
    loop {
        assert!(Instant::now() < deadline, "no sessions");
        for op in ops(router, channel) {
            if let Op::Sessions { sessions, .. } = op {
                return sessions
                    .into_iter()
                    .map(|d| (d.session_id, d.project_id))
                    .collect();
            }
        }
    }
}

/// `channel`'s sessions once they are `want`, in any order.
#[track_caller]
fn sees(router: &mut Router, channel: &mut Channel, want: &[(&str, Option<&str>)]) {
    let mut want: Vec<(String, Option<String>)> = want
        .iter()
        .map(|(sid, project)| (sid.to_string(), project.map(str::to_string)))
        .collect();
    want.sort();
    let deadline = Instant::now() + WAIT;
    loop {
        let mut shown = listed(router, channel);
        shown.sort();
        if shown == want {
            return;
        }
        assert!(Instant::now() < deadline, "{want:?}: {shown:?}");
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// The next `session_changed` of `sid` on `channel` that names a project.
#[track_caller]
fn changed(router: &mut Router, channel: &mut Channel, sid: &str) -> Descriptor {
    let deadline = Instant::now() + WAIT;
    loop {
        assert!(Instant::now() < deadline, "no change of {sid}");
        for op in ops(router, channel) {
            if let Op::SessionChanged { descriptor, .. } = op
                && descriptor.session_id == sid
                && descriptor.project_id.is_some()
            {
                return descriptor;
            }
        }
    }
}

/// The Mac's list moves on: `device` added, at the Station and carried on
/// its channel.
fn moved(
    log: &mut TestLog,
    station: &Mutex<FakeStation>,
    router: &mut Router,
    mac: &mut Channel,
    device: &str,
) {
    let entry = log.add_native(device, &["view"]);
    station.lock().unwrap().set_log(log);
    let entry = SignedObject::parse(entry.to_string().as_bytes()).unwrap();
    let (_, frame) = mac.attached.send_membership(&[entry], client_ms()).unwrap();
    router.frame(&mac.handle, &frame);
}

/// `atem agent launch <options> claude` in `cwd` (the fake agent), left
/// running: its session id.
fn launch(rig: &Rig, cwd: &Path, options: &[&str]) -> String {
    let fake = rig
        .sandbox
        .dir
        .path()
        .join(uuid::Uuid::new_v4().to_string());
    std::fs::create_dir_all(&fake).unwrap();
    let script =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/approvals/fake-agent.py");
    let args = [&["agent", "launch"], options, &["claude"]].concat();
    let mut frontend = rig.sandbox.spawn(
        &args,
        cwd,
        &[
            ("CLAUDE_CLI_BIN", script.to_str().unwrap()),
            ("FAKE_DIR", fake.to_str().unwrap()),
        ],
    );
    support::within("the agent", || {
        std::fs::read_to_string(fake.join("events")).is_ok_and(|e| e.contains("started"))
    });
    let sid = frontend.detach();
    rig.sandbox.track();
    sid
}

/// A launch in `cwd` with `options` refused: what the terminal shows.
fn refused(rig: &Rig, cwd: &Path, options: &[&str]) -> String {
    let args = [&["agent", "launch"], options, &["claude"]].concat();
    let mut frontend = rig
        .sandbox
        .spawn(&args, cwd, &[("CLAUDE_CLI_BIN", "/bin/true")]);
    assert!(!frontend.exits(), "not refused: {}", frontend.text());
    frontend.text()
}

/// Two projects, `web`'s document not at the Station yet. A session in a
/// checkout of `app`'s repo has `app` in its descriptor; one in a checkout
/// of `web`'s has none, `atem status` says why, and a service scoped to
/// `web` sees neither. Once the document is served (tried again as the
/// list moves), the session has `web`: a `session_changed` to the Mac, and
/// the service sees that session alone. A checkout both projects have needs
/// `--project`: refused without it, naming the choices; the project named
/// stays the session's over a runtime restart, which reads both documents
/// from its own disk.
#[test]
fn a_sessions_project_follows_its_repos_documents() {
    let station = ProjectReposStation::start();
    let mut rig = Rig::start(Setup::custody(Via::Astation));
    rig.astation.forward_api(&station.http.base);
    let dirs = rig.sandbox.dir.path().join("checkouts");
    let [site, atem, shared] =
        ["site", "atem", "shared"].map(|repo| (dirs.join(repo), checkout(&dirs.join(repo), repo)));
    let (web, app) = (project_id("web"), project_id("app"));
    let web_repos = ReposDocument::build(&web, &[&site.1, &shared.1]).unwrap();
    let app_repos = ReposDocument::build(&app, &[&atem.1, &shared.1]).unwrap();
    station.put(&app_repos, KID, &KEY);

    // The Mac's list, carried on its channel: the account's key, the
    // projects, the service.
    rig.log.k_backup(&[KID]);
    rig.log
        .set_project_repos("web", &[HOST], false, Some(web_repos.repos_hash()));
    rig.log
        .set_project_repos("app", &[HOST], false, Some(app_repos.repos_hash()));
    rig.log.enroll_service(
        "svc-web",
        &ServiceScope::new([HOST]).projects(Some([web.clone()])),
        r9log::host_now().wall_ms + 3_600_000,
    );
    rig.station().set_log(&rig.log);
    rig.station().silence_heads(false);
    let _online = Pump::start(rig.station.clone());
    let mut router = Router::on(&rig.astation, rig.link);
    let mut mac = Channel::open(&mut router, &rig, MAC);
    let info = key_get(&mut router, &mut mac);
    let on = state(&rig, MAC, KeyMode::On, KID);
    let granted = grant(&rig, MAC, &info, KID, &KEY);
    key_put(&mut router, &mut mac, Some(&on), &[granted]);
    Online::checked(&rig.sandbox);

    let in_atem = launch(&rig, &atem.0, &[]);
    let in_site = launch(&rig, &site.0, &[]);
    // The key came after the list: a document is tried again as the list
    // moves.
    moved(&mut rig.log, &rig.station, &mut router, &mut mac, "dev-one");
    projects_line(
        &rig,
        &[
            "app (2 repos)",
            "web (no repos: not fetched: the Station has no copy)",
        ],
    );
    sees(
        &mut router,
        &mut mac,
        &[(&in_atem, Some(&app)), (&in_site, None)],
    );
    let mut service = connect_service(&mut router, &rig);
    sees(&mut router, &mut service, &[]);

    station.put(&web_repos, KID, &KEY);
    moved(&mut rig.log, &rig.station, &mut router, &mut mac, "dev-two");
    let descriptor = changed(&mut router, &mut mac, &in_site);
    assert_eq!(descriptor.project_id.as_ref(), Some(&web));
    projects_line(&rig, &["app (2 repos)", "web (2 repos)"]);
    sees(&mut router, &mut service, &[(&in_site, Some(&web))]);

    // A checkout of a repo both have.
    let choose = refused(&rig, &shared.0, &[]);
    assert!(
        choose.contains("the workspace is in several projects; name one")
            && choose.contains("app")
            && choose.contains("web"),
        "{choose}"
    );
    let unknown = refused(&rig, &shared.0, &["--project", "none"]);
    assert!(
        unknown.contains("no project none in the device list"),
        "{unknown}"
    );
    let elsewhere = refused(&rig, &site.0, &["--project", "app"]);
    assert!(
        elsewhere.contains("the workspace isn't in that project"),
        "{elsewhere}"
    );
    let named = launch(&rig, &shared.0, &["--project", "WEB"]);
    let all = [
        (in_atem.as_str(), Some(app.as_str())),
        (&in_site, Some(&web)),
        (&named, Some(&web)),
    ];
    sees(&mut router, &mut mac, &all);
    let asked = (station.asked(&web_repos), station.asked(&app_repos));

    rig.restart_runtime();
    let mut router = Router::on(&rig.astation, rig.link);
    let mut mac = Channel::open(&mut router, &rig, MAC);
    sees(&mut router, &mut mac, &all);
    assert_eq!(
        (station.asked(&web_repos), station.asked(&app_repos)),
        asked,
        "kept documents are never fetched again"
    );
}

/// The channel of `svc-web`.
fn connect_service(router: &mut Router, rig: &Rig) -> Channel {
    let identity = Identity::service("svc-web", auth("svc-web"));
    let deadline = Instant::now() + WAIT;
    loop {
        let handle = format!("ch-svc-{}", uuid::Uuid::new_v4());
        match router.connect_via(&handle, "direct", &rig.log, HOST, &identity) {
            Ok(attached) => {
                return Channel {
                    handle,
                    attached,
                    custodian: Custodian::new("svc-web"),
                };
            }
            Err((code, _)) if code == "busy" && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(1_100));
            }
            Err(error) => panic!("svc-web's channel: {error:?}"),
        }
    }
}
