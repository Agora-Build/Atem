// Launches into workspaces and routes by workspace
// (designs/agent-workspaces.md §5, §6), as the bridge answers them: a
// `host_launch` names its workspace (`{root, path}` or a recorded `{id}`),
// resolved on disk with its project read from the directory and checked
// again at the spawn boundary; a route reaches its profile's sessions in any
// workspace under the roots, or under its `paths`; a local launch inside a
// root belongs to that workspace. Included in `host_work_bridge.rs`'s
// `local_tests` (the rig); every name here starts with `ws_`.

use crate::runtime::adopt::SpawnWorkspace;
use crate::session_protocol::membership::r9log::{TestLog, host_now as now, secret};
use atem_client::channel::Principal;
use atem_client::session::workspace::{CreateSpec, RootPath, WorkspaceSpec};
use std::os::unix::fs::PermissionsExt;

/// The phone: a native member holding `control` (it may launch), on the
/// rig's host.
fn ws_phone() -> Authority {
    let mut log = TestLog::genesis("acct", &secret("workspaces astation"));
    log.add_host("host", 1, &secret("workspaces host"));
    log.add_native("dev-phone", &["control", "view"]);
    Authority::resolve(
        &log.log,
        &Principal::Native {
            device_id: "dev-phone".into(),
        },
        None,
        "host",
        1,
        &now(),
        &|_| false,
    )
    .unwrap()
}

/// The rig's `runtime.toml`, on disk too (what a guard re-reads): its root,
/// profile `p`, its route `r` for `local`, and `routes` after it.
fn ws_configure(rig: &mut LocalRig, routes: &str) {
    let text = format!(
        "{head}[[profiles]]\nid = \"p\"\nrevision = 1\nlabel = \"p\"\n\
         provider = \"claude\"\n[[routes]]\nid = \"r\"\n\
         revision = 1\nprofile_id = \"p\"\nprincipals = [\"local\"]\n{routes}",
        head = rig_toml_head(&rig.root),
    );
    let path = rig.root.join("runtime.toml");
    std::fs::write(&path, text).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let config = Config::loaded(&rig.root);
    // The start view gets it at once too, as `work_config` gives it: a
    // launch's check may run before the next scheduling pass.
    rig.bridge.start_view().config = config.clone();
    rig.bridge.work.config = config;
    // The control state read, no feed covering a service: its work is v1.
    rig.bridge.work.controls = Some(Box::new(crate::runtime::delegated::NoFeeds));
    // And the host's own Station's gate open: a native's launch spawns.
    rig.bridge
        .start_view()
        .gates
        .open_own_station("https://station-dev.agora.build");
}

/// `a`'s `host_launch` of profile `p` in `workspace`: its request id and
/// the answer.
fn ws_launch(
    rig: &mut LocalRig,
    a: &Authority,
    workspace: WorkspaceSpec,
) -> (String, Result<ResultBody, HostWorkError>) {
    ws_launch_as(rig, Some(a), workspace)
}

/// [`ws_launch`] by `a`, or (none) by the runtime's own attachment, whose
/// launch no absent channel fences (a remote sender's is fenced once its
/// channel is gone, and this rig opens none): one that reaches its guard.
fn ws_launch_as(
    rig: &mut LocalRig,
    a: Option<&Authority>,
    workspace: WorkspaceSpec,
) -> (String, Result<ResultBody, HostWorkError>) {
    ws_launch_named(rig, a, workspace, None)
}

/// [`ws_launch_as`] naming the project `named`.
fn ws_launch_named(
    rig: &mut LocalRig,
    a: Option<&Authority>,
    workspace: WorkspaceSpec,
    named: Option<&String>,
) -> (String, Result<ResultBody, HostWorkError>) {
    let request_id = uuid::Uuid::new_v4().to_string();
    let req = hw::Request::Launch {
        project_id: named.cloned(),
        v: 1,
        id: uuid::Uuid::new_v4().to_string(),
        host: rig.bridge.work_host(),
        request_id: request_id.clone(),
        profile_id: "p".into(),
        profile_revision: 1,
        expires_at: host_now().wall_ms + 60_000,
        workspace,
        auth: None,
        model: None,
    };
    let (attachment, sender) = match a {
        Some(a) => ("att-ws".to_string(), Sender::Remote(Box::new(a.clone()))),
        None => (rig.bridge.local_attachment().to_string(), Sender::Local),
    };
    let answer = rig.bridge.work_request_as(
        &attachment,
        &req,
        sender,
        &mut Cx {
            client: &rig.app.astation_client,
            sessions: &mut rig.sessions,
        },
    );
    (request_id, answer)
}

/// `{root, path}` under the rig's root `root`.
fn ws_at(root: &Path, path: &str) -> WorkspaceSpec {
    WorkspaceSpec::Path(RootPath {
        root: root.to_str().unwrap().into(),
        path: path.into(),
    })
}

/// A refusal with its code and detail.
fn ws_refused(code: &'static str, detail: &'static str) -> HostWorkError {
    HostWorkError {
        code,
        detail: Some(detail.into()),
    }
}

/// `launch` spawned in process through its guard (and check), as the
/// runtime's pass hands it (`server.rs`), its session added: the session,
/// or why it didn't start.
async fn ws_spawn(rig: &mut LocalRig, launch: &RemoteLaunch) -> anyhow::Result<SessionId> {
    let launcher = Launcher::InProcess(InProcess {
        state: rig.root.join("runtime"),
        socket_dir: rig.root.join("ws"),
        chat_root: rig.root.join("chat"),
    });
    // Prepared as the runtime prepares it: its directory checked first, a
    // failure there (or in the profile) meaning nothing started.
    let prepared = launch.workspace.present().and_then(|()| {
        launch.profile.launch_in(
            &launch.workspace.dir,
            launch.session_id.clone(),
            launch.process_gen.clone(),
            launch.workspace.no_repo_config,
        )
    });
    let (mut request, _) = match prepared {
        Ok(prepared) => prepared,
        Err(error) => {
            rig.bridge
                .launch_finished(&launch.request_id, Err(&error), true);
            return Err(error);
        }
    };
    request.workspace = Some(SpawnWorkspace::of(&launch.workspace));
    request.project_id = launch.named.clone();
    request.rows = 24;
    request.cols = 80;
    let result = launcher
        .spawn_guarded(
            request.clone(),
            ws_env(rig, request.session_id.as_str()),
            None,
            launch.guard.clone(),
            launch.check.clone(),
        )
        .await;
    rig.bridge
        .launch_finished(&launch.request_id, result.as_ref().map(|_| ()), false);
    let (handle, created) = result?;
    let sid = request.session_id.clone();
    rig.sessions.insert(
        sid.clone(),
        BrokerSession::launched(handle, &request, created),
    );
    rig.bridge.session_added(&sid);
    Ok(sid)
}

/// The fake agent's launch environment for session `sid`.
fn ws_env(rig: &LocalRig, sid: &str) -> LaunchEnv {
    let fake = rig.root.join(format!("fake-{sid}"));
    std::fs::create_dir_all(&fake).unwrap();
    let bin =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/approvals/fake-agent.py");
    LaunchEnv(vec![
        ("PATH".into(), "/usr/bin:/bin".into()),
        ("HOME".into(), rig.root.display().to_string()),
        ("CLAUDE_CLI_BIN".into(), bin.display().to_string()),
        ("FAKE_DIR".into(), fake.display().to_string()),
    ])
}

/// A session launched locally in `cwd` (made first), as `atem agent launch`
/// there does: in the workspace `cwd` is under a root, or none; added.
async fn ws_session(rig: &mut LocalRig, cwd: &Path) -> SessionId {
    std::fs::create_dir_all(cwd).unwrap();
    let launcher = Launcher::InProcess(InProcess {
        state: rig.root.join("runtime"),
        socket_dir: rig.root.join("ws"),
        chat_root: rig.root.join("chat"),
    });
    let request = rig.request_in(cwd);
    let env = ws_env(rig, request.session_id.as_str());
    let (handle, created) = launcher.spawn(request.clone(), env).await.unwrap();
    let sid = request.session_id.clone();
    rig.sessions.insert(
        sid.clone(),
        BrokerSession::launched(handle, &request, created),
    );
    rig.bridge.session_added(&sid);
    sid
}

/// Spec §4, §5: a `host_launch` with `{root, path}` runs in that directory
/// (recorded as a workspace the first time), its session's project read
/// from it; `{id}` of that record launches there again. An unknown id, a
/// root that isn't configured and a symlinked or missing path are refused,
/// each with its own fixed detail, nothing reserved.
#[test]
fn ws_a_launch_runs_in_its_workspace_and_takes_its_project() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(&mut rig, "");
        let phone = ws_phone();
        std::fs::create_dir_all(root.join("proj-a")).unwrap();

        let (id, answer) = ws_launch_as(&mut rig, None, ws_at(root, "proj-a"));
        let ResultBody::Launch { launch } = answer.unwrap() else {
            panic!("a launch result");
        };
        assert_eq!(launch.state, LaunchState::Starting);
        let handed = rig.bridge.take_remote_launches();
        assert_eq!(handed.len(), 1);
        let ws = handed[0].workspace.clone();
        assert_eq!(ws.dir, root.join("proj-a"));
        assert_eq!(
            (
                ws.root.as_str(),
                ws.path.as_str(),
                ws.project.as_deref().unwrap()
            ),
            (root.to_str().unwrap(), "proj-a", "local:proj-a")
        );
        assert!(!ws.no_repo_config, "an existing directory: its own config");
        let record = rig.bridge.work.store.as_ref().unwrap().launch(&id).unwrap();
        assert_eq!(
            record.unwrap().workspace,
            Some(crate::runtime::workspace_launch::LaunchedWorkspace {
                id: ws.id.clone(),
                project: Some("local:proj-a".into()),
                created: false,
                handed: false,
            })
        );

        let sid = ws_spawn(&mut rig, &handed[0]).await.unwrap();
        let session = &rig.sessions[&sid];
        assert_eq!(session.cwd, root.join("proj-a"));
        assert_eq!(session.workspace_id.as_deref(), Some(ws.id.as_str()));
        assert_eq!(rig.bridge.repos.key_of(sid.as_str()), Some("local:proj-a"));
        let record = crate::runtime::worker::read_record(&crate::runtime::worker::record_path(
            &root.join("runtime"),
            sid.as_str(),
        ))
        .unwrap();
        assert_eq!(record.workspace_id.as_deref(), Some(ws.id.as_str()));
        assert_eq!(record.project_key.as_deref(), Some("local:proj-a"));

        // The same directory again: the same record; by its id too.
        let (_, again) = ws_launch(&mut rig, &phone, ws_at(root, "proj-a"));
        assert!(matches!(again, Ok(ResultBody::Launch { .. })));
        let (_, by_id) = ws_launch(&mut rig, &phone, WorkspaceSpec::Id { id: ws.id.clone() });
        assert!(matches!(by_id, Ok(ResultBody::Launch { .. })));
        let handed = rig.bridge.take_remote_launches();
        assert_eq!(handed.len(), 2);
        assert!(
            handed
                .iter()
                .all(|l| l.workspace.id == ws.id && l.workspace.dir == ws.dir)
        );

        // Refused, nothing reserved.
        std::os::unix::fs::symlink(root.join("proj-a"), root.join("link")).unwrap();
        let other = tempfile::tempdir().unwrap();
        let pending = rig.bridge.work.pending.len();
        for (workspace, refusal) in [
            (
                WorkspaceSpec::Id {
                    id: "ws-zzzzzzzzzzzz".into(),
                },
                ws_refused("forbidden", "no such workspace"),
            ),
            (
                WorkspaceSpec::Path(RootPath {
                    root: other.path().to_str().unwrap().into(),
                    path: "proj-a".into(),
                }),
                ws_refused("forbidden", "not a workspace root"),
            ),
            (
                ws_at(root, "link"),
                ws_refused("forbidden", "the path has a symlinked component"),
            ),
            (
                ws_at(root, "missing"),
                ws_refused("forbidden", "no such directory"),
            ),
        ] {
            let (id, answer) = ws_launch(&mut rig, &phone, workspace.clone());
            assert_eq!(answer.unwrap_err(), refusal, "{workspace:?}");
            assert!(
                rig.bridge
                    .work
                    .store
                    .as_ref()
                    .unwrap()
                    .launch(&id)
                    .unwrap()
                    .is_none()
            );
        }
        assert_eq!(rig.bridge.work.pending.len(), pending);
        // A retry answers as before; another workspace under its request
        // id is a reuse.
        let req = |rig: &LocalRig, workspace| hw::Request::Launch {
            project_id: None,
            v: 1,
            id: uuid::Uuid::new_v4().to_string(),
            host: rig.bridge.work_host(),
            request_id: "6ba7b810-9dad-41d1-80b4-00c04fd430c8".into(),
            profile_id: "p".into(),
            profile_revision: 1,
            expires_at: host_now().wall_ms + 60_000,
            workspace,
            auth: None,
            model: None,
        };
        let first = req(&rig, ws_at(root, "proj-a"));
        let send = |rig: &mut LocalRig, req: &hw::Request| {
            rig.bridge.work_request_as(
                "att-ws",
                req,
                Sender::Remote(Box::new(phone.clone())),
                &mut Cx {
                    client: &rig.app.astation_client,
                    sessions: &mut rig.sessions,
                },
            )
        };
        assert!(matches!(
            send(&mut rig, &first),
            Ok(ResultBody::Launch { .. })
        ));
        assert!(matches!(
            send(&mut rig, &first),
            Ok(ResultBody::Launch { .. })
        ));
        let hw::Request::Launch { expires_at, .. } = &first else {
            unreachable!()
        };
        let mut other = req(&rig, ws_at(root, "project"));
        if let hw::Request::Launch {
            expires_at: other_expiry,
            ..
        } = &mut other
        {
            *other_expiry = *expires_at;
        }
        assert_eq!(
            send(&mut rig, &other).unwrap_err(),
            "request_id_reused".into()
        );
    });
}

/// The guard at the spawn boundary checks the workspace again: a directory
/// that became another project (here a Git origin), or another directory
/// in its place, fences the launch. Found so as the launch is prepared,
/// before its spawn boundary, it fails, nothing started (as a missing
/// approved directory did before workspaces), never `outcome_unknown`.
#[test]
fn ws_the_guard_refuses_a_workspace_that_changed() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(&mut rig, "");
        for name in ["proj-b", "proj-c", "proj-d"] {
            std::fs::create_dir_all(root.join(name)).unwrap();
            let (_, answer) = ws_launch_as(&mut rig, None, ws_at(root, name));
            assert!(matches!(answer, Ok(ResultBody::Launch { .. })));
        }
        let handed = rig.bridge.take_remote_launches();
        assert_eq!(handed.len(), 3);
        assert!(
            handed.iter().all(|launch| (launch.guard)()),
            "unchanged: each may start"
        );
        // proj-b: now a Git checkout with an origin (another project key).
        let git = |dir: &Path, args: &[&str]| {
            let ok = std::process::Command::new("git")
                .arg("-C")
                .arg(dir)
                .args(args)
                .output()
                .unwrap()
                .status
                .success();
            assert!(ok, "git {args:?}");
        };
        let b = root.join("proj-b");
        git(&b, &["init", "-q"]);
        git(
            &b,
            &[
                "remote",
                "add",
                "origin",
                "https://github.com/agora-build/elsewhere.git",
            ],
        );
        assert!(!(handed[0].guard)());
        let error = ws_spawn(&mut rig, &handed[0]).await.unwrap_err();
        assert_eq!(
            error.to_string(),
            "the launch's workspace's Git project changed"
        );
        // proj-c: another directory in its place (the same path, another
        // identity).
        std::fs::rename(root.join("proj-c"), root.join("proj-c-old")).unwrap();
        std::fs::create_dir_all(root.join("proj-c")).unwrap();
        assert!(!(handed[1].guard)());
        let error = ws_spawn(&mut rig, &handed[1]).await.unwrap_err();
        assert_eq!(error.to_string(), "the launch's workspace changed");
        let store = rig.bridge.work.store.as_ref().unwrap();
        for launch in &handed[..2] {
            let record = store.launch(&launch.request_id).unwrap().unwrap();
            assert_eq!(record.status.state, LaunchState::Failed);
        }
        assert!(
            rig.sessions
                .values()
                .all(|s| s.cwd != root.join("proj-b") && s.cwd != root.join("proj-c"))
        );
        // proj-d, unchanged, starts.
        let sid = ws_spawn(&mut rig, &handed[2]).await.unwrap();
        assert_eq!(rig.sessions[&sid].cwd, root.join("proj-d"));
    });
}

/// The worker starts the agent only in the directory its launch resolved:
/// one whose identity changed (another directory at the same path) is
/// refused there too, nothing started (no fallback to `$HOME`).
#[test]
fn ws_the_worker_refuses_another_directory_than_resolved() {
    local_test(async |root| {
        let rig = LocalRig::new(root).await;
        let cwd = root.join("proj-w");
        std::fs::create_dir_all(&cwd).unwrap();
        let request = rig.request_in(&cwd);
        assert!(request.workspace.is_some());
        std::fs::rename(&cwd, root.join("proj-w-old")).unwrap();
        std::fs::create_dir_all(&cwd).unwrap();
        let launcher = Launcher::InProcess(InProcess {
            state: root.join("runtime"),
            socket_dir: root.join("ws"),
            chat_root: root.join("chat"),
        });
        let env = ws_env(&rig, request.session_id.as_str());
        let error = launcher.spawn(request, env).await.unwrap_err();
        assert!(
            format!("{error:#}").contains("the workspace directory changed"),
            "{error:#}"
        );
    });
}

/// `repos` in the document of the project at `address`, kept on the rig's
/// host as if fetched, and the project set to name it.
fn ws_project(rig: &LocalRig, log: &mut TestLog, address: &str, repos: &[&str]) {
    use crate::session_protocol::membership::r9log::project_id;
    let document =
        atem_client::project_repos::ReposDocument::build(&project_id(address), repos).unwrap();
    let dir = rig
        .root
        .join("runtime")
        .join(crate::runtime::project_documents::DIR);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(document.repos_hash().to_hex());
    std::fs::write(&path, document.bytes()).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    log.set_project_repos(address, &["host"], false, Some(document.repos_hash()));
}

/// designs/projects.md §4, §7: `host_launch` in a workspace of one project
/// gives its session that project; of several, the one it names, refused
/// when it names none or another, nothing reserved. A service scoped to a
/// project launches there and nowhere else. The named project joins the
/// request's digest and is kept with the launch, its session and its
/// worker's record; a project that no longer matches is judged anew.
#[test]
fn ws_a_launch_has_its_workspaces_project() {
    use crate::session_protocol::membership::r9log::project_id;
    use atem_client::session::host_work::{NAME_A_PROJECT, NOT_IN_THAT_PROJECT};
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(&mut rig, "");
        for (dir, repo) in [("one", "one"), ("both", "both")] {
            let dir = root.join(dir);
            std::fs::create_dir_all(&dir).unwrap();
            let url = format!("https://github.com/agora-build/{repo}.git");
            for args in [&["init", "-q"][..], &["remote", "add", "origin", &url]] {
                let git = std::process::Command::new("git")
                    .arg("-C")
                    .arg(&dir)
                    .args(args)
                    .status();
                assert!(git.unwrap().success());
            }
        }
        std::fs::create_dir_all(root.join("none")).unwrap();
        let (one, both) = ("github.com/agora-build/one", "github.com/agora-build/both");
        let mut log = ws_service_log(&["launch", "view"], true);
        ws_project(&rig, &mut log, "proj-a", &[one, both]);
        ws_project(&rig, &mut log, "proj-b", &[both]);
        ws_pin(&mut rig, &log);
        idle(&mut rig, 1).await;
        let (a, b) = (project_id("proj-a"), project_id("proj-b"));
        let service = ws_service_of(&log);
        let launch = |rig: &mut LocalRig, who: Option<&Authority>, dir: &str, named| {
            ws_launch_named(rig, who, ws_at(root, dir), named)
        };
        let scope = "the workspace's project isn't in the caller's scope";
        for (who, dir, named, detail) in [
            (None, "both", None, NAME_A_PROJECT),
            (None, "one", Some(&b), NOT_IN_THAT_PROJECT),
            (None, "none", Some(&a), NOT_IN_THAT_PROJECT),
            (Some(&service), "both", None, NAME_A_PROJECT),
            (Some(&service), "both", Some(&b), scope),
            (Some(&service), "none", None, scope),
        ] {
            let (id, out) = launch(&mut rig, who, dir, named);
            assert_eq!(
                out.unwrap_err(),
                ws_refused("forbidden", detail),
                "{dir} {named:?}"
            );
            let store = rig.bridge.work.store.as_ref().unwrap();
            assert!(store.launch(&id).unwrap().is_none(), "nothing reserved");
        }
        for (dir, named) in [("one", None), ("one", Some(&a)), ("both", Some(&a))] {
            let (id, out) = launch(&mut rig, Some(&service), dir, named);
            assert!(matches!(out, Ok(ResultBody::Launch { .. })), "{out:?}");
            let store = rig.bridge.work.store.as_ref().unwrap();
            let kept = store.launch(&id).unwrap().unwrap();
            assert_eq!(kept.project_id.as_ref(), named);
        }
        rig.bridge.take_remote_launches();

        // Its session's project: the named one of two; judged anew once
        // that one no longer matches.
        let (_, out) = launch(&mut rig, None, "both", Some(&b));
        assert!(matches!(out, Ok(ResultBody::Launch { .. })), "{out:?}");
        let handed = rig.bridge.take_remote_launches().remove(0);
        assert_eq!(handed.named.as_ref(), Some(&b));
        let sid = ws_spawn(&mut rig, &handed).await.unwrap();
        let sid = sid.as_str();
        idle(&mut rig, 1).await;
        assert_eq!(rig.bridge.project_of(sid), Some(b.clone()));
        assert_eq!(rig.bridge.host.session_project(sid), Some(b.as_str()));
        let record = crate::runtime::worker::read_record(&crate::runtime::worker::record_path(
            &root.join("runtime"),
            sid,
        ));
        assert_eq!(record.unwrap().project_id, Some(b.clone()));
        // Its credentials are looked up from there too, the launch's own
        // first ones included.
        let place = |project: &str| crate::runtime::session_project::Place {
            session: Some(sid.into()),
            repo: Some(both.into()),
            project: Some(project.into()),
        };
        assert_eq!(handed.place, Ok(place(&b)));
        assert_eq!(rig.bridge.credential_place(sid), Ok(place(&b)));
        ws_project(&rig, &mut log, "proj-b", &[one]);
        ws_carry(&mut rig, &log);
        idle(&mut rig, 1).await;
        assert_eq!(rig.bridge.host.session_project(sid), Some(a.as_str()));
        assert_eq!(rig.bridge.credential_place(sid), Ok(place(&a)));
        // A project whose repos aren't here changes nothing while one holds
        // its repo; with none, where to look can't be told.
        let unread = Some(atem_client::encoding::Hash32::of(b"unread"));
        log.set_project_repos("proj-c", &["host"], false, unread);
        ws_carry(&mut rig, &log);
        idle(&mut rig, 1).await;
        assert_eq!(rig.bridge.credential_place(sid), Ok(place(&a)));
        ws_project(&rig, &mut log, "proj-a", &[one]);
        ws_carry(&mut rig, &log);
        idle(&mut rig, 1).await;
        let refused = rig.bridge.credential_place(sid).unwrap_err();
        assert!(refused.contains("project proj-c"), "{refused}");
        // Nor can it for a session whose record says no repo.
        assert!(rig.bridge.credential_place("ses-unknownsessi").is_err());
    });
}

/// designs/projects.md §4, §7: a service whose scope has `projects`
/// launches only a session that belongs to one of them, and a workspace
/// belongs to no project here: its launch anywhere is `forbidden`, nothing
/// reserved. The same service without `projects`, and the phone, launch
/// anywhere.
#[test]
fn ws_a_service_scoped_to_projects_launches_nowhere() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(&mut rig, "");
        for name in ["proj-a", "proj-b"] {
            std::fs::create_dir_all(root.join(name)).unwrap();
        }
        let service = ws_scoped_service(&mut rig, &["launch", "view"]);
        for name in ["proj-a", "proj-b"] {
            let (id, out) = ws_launch(&mut rig, &service, ws_at(root, name));
            assert_eq!(
                out.unwrap_err(),
                ws_refused(
                    "forbidden",
                    "the workspace's project isn't in the caller's scope"
                ),
                "{name}"
            );
            let store = rig.bridge.work.store.as_ref().unwrap();
            assert!(store.launch(&id).unwrap().is_none(), "nothing reserved");
        }
        let unscoped = ws_service_as(&["launch", "view"], false);
        let (_, inside) = ws_launch(&mut rig, &unscoped, ws_at(root, "proj-a"));
        assert!(
            matches!(inside, Ok(ResultBody::Launch { .. })),
            "{inside:?}"
        );
        let (_, phone) = ws_launch(&mut rig, &ws_phone(), ws_at(root, "proj-b"));
        assert!(matches!(phone, Ok(ResultBody::Launch { .. })), "{phone:?}");
        let handed = rig.bridge.take_remote_launches();
        assert_eq!(
            handed
                .iter()
                .map(|l| l.workspace.project.as_deref().unwrap())
                .collect::<Vec<_>>(),
            ["local:proj-a", "local:proj-b"]
        );
    });
}

/// Spec §6: a route reaches its profile's sessions in any workspace under
/// the roots; with `paths`, only those whose workspace is at or under one
/// of them (by component). A session outside every root has no workspace,
/// and no route reaches it; a local launch inside a root is recorded as
/// that root's workspace.
#[test]
fn ws_routes_reach_sessions_by_workspace() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(
            &mut rig,
            "[[routes]]\nid = \"rp\"\nrevision = 1\nprofile_id = \"p\"\n\
             principals = [\"local\"]\npaths = [\"proj-a\"]\n",
        );
        let outside_dir = tempfile::Builder::new()
            .prefix("atem-ws-out")
            .tempdir_in("/tmp")
            .unwrap();
        let outside_cwd = outside_dir.path().canonicalize().unwrap().join("elsewhere");
        let a = ws_session(&mut rig, &root.join("proj-a")).await;
        let sub = ws_session(&mut rig, &root.join("proj-a/sub")).await;
        let ab = ws_session(&mut rig, &root.join("proj-ab")).await;
        let outside = ws_session(&mut rig, &outside_cwd).await;
        rig.until(|r| r.sessions.values().all(|s| s.is_live()))
            .await;
        // Recorded as workspaces (local launches inside the root), the
        // outside one none.
        assert!(rig.sessions[&a].workspace_id.is_some());
        assert!(rig.sessions[&sub].workspace_id.is_some());
        assert_ne!(
            rig.sessions[&a].workspace_id,
            rig.sessions[&sub].workspace_id
        );
        assert_eq!(rig.sessions[&outside].workspace_id, None);
        assert_eq!(
            rig.bridge.repos.key_of(outside.as_str()),
            Some("local:elsewhere"),
            "its launch project, as before"
        );
        let config = rig.bridge.work.config.clone();
        let p = config.profile("p").unwrap();
        let (r, rp) = (config.route("r").unwrap(), config.route("rp").unwrap());
        let matches =
            |sid: &SessionId, route| rig.bridge.session_matches(&rig.sessions[sid], route, p);
        for (sid, by_r, by_rp) in [
            (&rig.sid, true, false),
            (&a, true, true),
            (&sub, true, true),
            (&ab, true, false),
            (&outside, false, false),
        ] {
            assert_eq!((matches(sid, r), matches(sid, rp)), (by_r, by_rp), "{sid}");
        }
        // A task's project is its session's workspace's, fixed at launch:
        // a record of another project than its session's is no task the
        // route takes (`work_permitted`, which `work_enqueue` and every
        // later check run).
        let host = rig.bridge.work_host();
        let mut record = WorkRecord {
            principal: "local".into(),
            attachment_owner: Sender::Local.owner(),
            control_gen: rig.bridge.host.control_gen("local"),
            route: Some(AcceptedRoute {
                route_id: "r".into(),
                route_revision: 1,
                profile_id: "p".into(),
                profile_revision: 1,
            }),
            project: "local:proj-a".into(),
            named: None,
            digest: hw::digest(b"ws"),
            task: hw::WorkTask {
                task_id: uuid::Uuid::new_v4().to_string(),
                workflow_id: uuid::Uuid::new_v4().to_string(),
                target: wire::Target {
                    account_id: host.account_id,
                    atem_device_id: host.atem_device_id,
                    host_trust_gen: host.host_trust_gen,
                    session_id: a.to_string(),
                    process_gen: rig.sessions[&a].process_gen.clone(),
                },
                expires_at: host_now().wall_ms + 60_000,
                prompt: "ws".into(),
                context: vec![],
                attachments: vec![],
            },
            status: WorkStatus {
                task_id: String::new(),
                receipt_id: String::new(),
                state: WorkState::Queued,
                detail: String::new(),
                result: None,
                resolved: None,
            },
            turn_id: None,
            user_message_id: None,
            authorization_expires_at: None,
            message: None,
            delegated: None,
            deadline_passed: false,
            cancel_id: None,
            list_stop: None,
            rollback_of: None,
        };
        assert!(rig.bridge.work_permitted(&record, &Sender::Local));
        record.project = "local:proj-ab".into();
        assert!(!rig.bridge.work_permitted(&record, &Sender::Local));
        // A root no longer configured: none of its sessions is reached.
        rig.bridge.work.config.folders = vec![
            outside_dir
                .path()
                .canonicalize()
                .unwrap()
                .to_str()
                .unwrap()
                .into(),
        ];
        assert!(!rig.bridge.session_matches(&rig.sessions[&a], r, p));
    });
}

/// `workspace_launch::local_workspace`: what a local launch in a directory belongs to
/// (the workspace under a root, recorded once; none outside every root or
/// under a hidden component).
#[test]
fn ws_a_local_launch_belongs_to_the_workspace_it_is_in() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(&mut rig, "");
        let state = root.join("runtime");
        let at = |cwd: &Path| {
            std::fs::create_dir_all(cwd).unwrap();
            crate::runtime::workspace_launch::local_workspace(root, &state, cwd)
        };
        let inside = at(&root.join("team/app")).unwrap();
        assert_eq!(
            (inside.path.as_str(), inside.project.as_deref().unwrap()),
            ("team/app", "local:app")
        );
        assert_eq!(at(&root.join("team/app")).unwrap().id, inside.id);
        assert!(at(&root.join(".hidden/app")).is_none());
        let outside = tempfile::tempdir().unwrap();
        assert!(at(&outside.path().canonicalize().unwrap()).is_none());
        drop(rig);
    });
}

/// Passes (with a short sleep each) until `done`; the deadline only bounds
/// a failure.
async fn ws_until(rig: &mut LocalRig, mut done: impl FnMut(&mut LocalRig) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !done(rig) {
        assert!(Instant::now() < deadline, "never happened");
        tokio::time::sleep(Duration::from_millis(10)).await;
        for s in rig.sessions.values_mut() {
            s.pump();
        }
        rig.bridge.tick(&mut rig.app, &mut rig.sessions, false);
    }
}

/// Ruling R7: no Git on the bridge's pass. A launch into a directory whose
/// project isn't read yet answers `busy`, "reading the workspace's
/// project", nothing reserved, while a job reads it off the pass; asked
/// again once the pass collected it, it launches.
#[test]
fn ws_a_launch_waits_while_its_workspaces_project_is_read() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(
            &mut rig,
            "[[profiles]]\nid = \"q\"\nrevision = 1\nlabel = \"q\"\nprovider = \"claude\"\n\
             [[routes]]\nid = \"q\"\nrevision = 1\n\
             profile_id = \"q\"\nprincipals = [\"local\"]\npaths = [\"launch-q\"]\n\
             launch = \"on_message\"\n",
        );
        rig.bridge.work.facts.get_mut().unwrap().inline = false;
        let phone = ws_phone();
        std::fs::create_dir_all(root.join("proj-r")).unwrap();
        let (id, first) = ws_launch(&mut rig, &phone, ws_at(root, "proj-r"));
        assert_eq!(
            first.unwrap_err(),
            ws_refused("busy", "reading the workspace's project")
        );
        let store = rig.bridge.work.store.as_ref().unwrap();
        assert!(store.launch(&id).unwrap().is_none(), "nothing reserved");
        let dir = std::fs::symlink_metadata(root.join("proj-r")).unwrap();
        let dir_id = crate::runtime::workspaces::DirId::of(&dir);
        assert!(rig.bridge.work.facts.get_mut().unwrap().reading(&dir_id));
        let mut answer = None;
        ws_until(&mut rig, |rig| {
            let (_, reply) = ws_launch(rig, &phone, ws_at(root, "proj-r"));
            match reply {
                Err(e) if e == ws_refused("busy", "reading the workspace's project") => false,
                other => {
                    answer = Some(other);
                    true
                }
            }
        })
        .await;
        assert!(
            matches!(answer, Some(Ok(ResultBody::Launch { .. }))),
            "{answer:?}"
        );
        let launched = rig.bridge.take_remote_launches();
        assert_eq!(
            launched[0].workspace.project.as_deref(),
            Some("local:proj-r")
        );
    });
}

/// Launches go only into a `ready` workspace: an `{id}` of a deleted or
/// failed record is `forbidden`, of one being prepared `busy`, each with
/// its fixed detail; one whose directory can't be checked now (another
/// user may write it) is `busy`, "the workspace can't be checked now"
/// (review m9), nothing reserved.
#[test]
fn ws_an_id_launches_only_into_a_ready_workspace() {
    use atem_client::session::workspace::WorkspaceState;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(&mut rig, "");
        let phone = ws_phone();
        std::fs::create_dir_all(root.join("proj-s")).unwrap();
        let (_, answer) = ws_launch(&mut rig, &phone, ws_at(root, "proj-s"));
        assert!(matches!(answer, Ok(ResultBody::Launch { .. })));
        let id = rig.bridge.take_remote_launches()[0].workspace.id.clone();
        let set = |rig: &LocalRig, state| {
            rig.bridge
                .work
                .workspaces
                .as_ref()
                .unwrap()
                .store()
                .set_state(&id, state, None)
                .unwrap();
        };
        for (state, refusal) in [
            (
                WorkspaceState::Deleted,
                ws_refused("forbidden", "the workspace was deleted"),
            ),
            (
                WorkspaceState::Failed,
                ws_refused("forbidden", "the workspace failed to be prepared"),
            ),
            (
                WorkspaceState::Preparing,
                ws_refused("busy", "the workspace is being prepared"),
            ),
        ] {
            set(&rig, state);
            let (rid, answer) = ws_launch(&mut rig, &phone, WorkspaceSpec::Id { id: id.clone() });
            assert_eq!(answer.unwrap_err(), refusal, "{state:?}");
            let store = rig.bridge.work.store.as_ref().unwrap();
            assert!(store.launch(&rid).unwrap().is_none());
        }
        set(&rig, WorkspaceState::Ready);
        std::fs::set_permissions(root.join("proj-s"), std::fs::Permissions::from_mode(0o777))
            .unwrap();
        let (_, answer) = ws_launch(&mut rig, &phone, WorkspaceSpec::Id { id: id.clone() });
        assert_eq!(
            answer.unwrap_err(),
            ws_refused("busy", "the workspace can't be checked now")
        );
        std::fs::set_permissions(root.join("proj-s"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        let (_, answer) = ws_launch(&mut rig, &phone, WorkspaceSpec::Id { id });
        assert!(
            matches!(answer, Ok(ResultBody::Launch { .. })),
            "{answer:?}"
        );
    });
}

/// `dir` as a worktree of Atem's bare clone `<repos>/<bare>` (its `.git`
/// file naming it; the clone's own metadata needn't exist).
fn ws_fake_clone(dir: &Path, repos: &Path, bare: &str) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(
        dir.join(".git"),
        format!(
            "gitdir: {}\n",
            repos.join(bare).join("worktrees/w").display()
        ),
    )
    .unwrap();
}

/// Ruling R6, review I1: whether an Atem clone's own agent configuration
/// loads is decided from the directory's content, and decided again at the
/// spawn boundary against `runtime.toml` as re-read then: a launch reserved
/// while its repo allowed it is fenced once `agent_config` is turned off,
/// and one reserved while it was off once it is turned on.
#[test]
fn ws_the_repo_configuration_decision_is_checked_again_at_spawn() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let repos = crate::runtime::workspaces::repos_dir(&root.join("runtime"));
        let bare = crate::runtime::workspaces::bare_name("example.com/a/repo");
        ws_fake_clone(&root.join("clone-a"), &repos, &bare);
        let repo = |allowed: bool| {
            format!(
                "[[repos]]\nrepo = \"example.com/a/repo\"\nurl = \"file:///nowhere\"\n\
                 agent_config = {allowed}\n"
            )
        };
        for allowed in [true, false] {
            ws_configure(&mut rig, &repo(allowed));
            let (_, answer) = ws_launch_as(&mut rig, None, ws_at(root, "clone-a"));
            assert!(
                matches!(answer, Ok(ResultBody::Launch { .. })),
                "{answer:?}"
            );
            let launch = rig.bridge.take_remote_launches().remove(0);
            assert_eq!(launch.workspace.no_repo_config, !allowed);
            assert!((launch.guard)(), "unchanged: it may start");
            ws_configure(&mut rig, &repo(!allowed));
            assert!(!(launch.guard)(), "the decision changed: fenced");
        }
    });
}

/// The scoped service of these tests: `svc-proj`, its scope naming one
/// project (designs/projects.md §7), with `ops`, on the list the rig's
/// host pins. Its authority.
fn ws_scoped_service(rig: &mut LocalRig, ops: &[&str]) -> Authority {
    let log = ws_service_log(ops, true);
    ws_pin(rig, &log);
    ws_service_of(&log)
}

/// `svc-proj` with `ops` and no `projects` in its scope, on the list the
/// rig's host pins. Its authority.
fn ws_unscoped_service(rig: &mut LocalRig, ops: &[&str]) -> Authority {
    let log = ws_service_log(ops, false);
    ws_pin(rig, &log);
    ws_service_of(&log)
}

/// `svc-proj`'s authority with `ops`, scoped to the project `proj-a` when
/// `scoped`, as a channel of its would hold it (nothing pinned).
fn ws_service_as(ops: &[&str], scoped: bool) -> Authority {
    ws_service_of(&ws_service_log(ops, scoped))
}

/// The tests' list with `svc-proj` holding `ops`: scoped to the project
/// `proj-a` when `scoped`.
fn ws_service_log(ops: &[&str], scoped: bool) -> TestLog {
    let mut log = TestLog::genesis("acct", &secret("workspaces astation"));
    log.add_host("host", 1, &secret("workspaces host"));
    log.add_native("dev-phone", &["control", "view"]);
    let project = log.set_project("proj-a", &["host"], false);
    let listed = [project.as_str()];
    let projects: Option<&[&str]> = scoped.then_some(&listed);
    log.add_service_projects(
        "svc-proj",
        &["host"],
        projects,
        None,
        ops,
        now().wall_ms + 3_600_000,
    );
    log
}

/// `log`, pinned by the rig's host.
fn ws_pin(rig: &mut LocalRig, log: &TestLog) {
    use crate::session_protocol::membership::{HostPin, MembershipHost};
    let pairing = crate::profile::Sources::in_dir(&rig.root.join("profile"))
        .paths
        .pairing;
    MembershipHost::pin(
        &pairing,
        &rig.bridge.dir,
        &HostPin {
            host_id: "host".into(),
            host_trust_gen: 1,
        },
        &log.log,
        &secret("workspaces host"),
    )
    .unwrap();
    rig.bridge.pairing = Some(pairing);
    rig.bridge.reopen_list_if_changed(&mut Cx {
        client: &rig.app.astation_client,
        sessions: &mut rig.sessions,
    });
    rig.bridge.pairing = None;
}

/// `log`'s last entry, carried to the rig's host.
fn ws_carry(rig: &mut LocalRig, log: &TestLog) {
    let entry = log.entries.last().unwrap().object().to_json();
    let entry =
        atem_client::canonical::StrictValue::parse(entry.to_string().as_bytes(), usize::MAX);
    let mut cx = Cx {
        client: &rig.app.astation_client,
        sessions: &mut rig.sessions,
    };
    rig.bridge.carry(&[entry.unwrap()], &mut cx).unwrap();
}

/// `svc-proj`'s authority on `log`.
fn ws_service_of(log: &TestLog) -> Authority {
    Authority::resolve(
        &log.log,
        &Principal::Service {
            device_id: "svc-proj".into(),
        },
        None,
        "host",
        1,
        &now(),
        &|_| false,
    )
    .unwrap()
}

/// Review N1 (Task 2's round 3 moves records): a session's spot follows its
/// record. A root re-spelled while the session runs keeps it its route's
/// (the record re-homed when read again); a created workspace moved under
/// another route's `paths`, once a lookup finds it there by its content,
/// moves its sessions to that route.
#[test]
fn ws_a_sessions_spot_follows_its_record() {
    use atem_client::session::workspace::{WorkspaceKind, WorkspaceState};
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let routes = "[[routes]]\nid = \"ro\"\nrevision = 1\nprofile_id = \"p\"\n\
                      principals = [\"local\"]\npaths = [\"old\"]\n\
                      [[routes]]\nid = \"rn\"\nrevision = 1\nprofile_id = \"p\"\n\
                      principals = [\"local\"]\npaths = [\"new\"]\n";
        ws_configure(&mut rig, routes);
        let reached = |rig: &LocalRig, sid: &SessionId, route: &str| {
            let config = &rig.bridge.work.config;
            rig.bridge.session_matches(
                &rig.sessions[sid],
                config.route(route).unwrap(),
                config.profile("p").unwrap(),
            )
        };
        // A root re-spelled (here with a trailing `/`), loaded as the
        // runtime loads it.
        let rig_sid = rig.sid.clone();
        assert!(reached(&rig, &rig_sid, "r"));
        let text = std::fs::read_to_string(root.join("runtime.toml")).unwrap();
        let respelled = format!("{}/", root.to_str().unwrap());
        std::fs::write(
            root.join("runtime.toml"),
            text.replace(
                &format!("folders = [{:?}]", root.to_str().unwrap()),
                &format!("folders = [{respelled:?}]"),
            ),
        )
        .unwrap();
        rig.bridge.work.available = true;
        rig.bridge.work.refresh = Instant::now();
        rig.bridge.work_config();
        assert_eq!(rig.bridge.work.config.folders, vec![respelled.clone()]);
        rig.bridge.tick(&mut rig.app, &mut rig.sessions, false);
        assert!(reached(&rig, &rig_sid, "r"), "still its route's");
        std::fs::write(root.join("runtime.toml"), &text).unwrap();
        rig.bridge.work.refresh = Instant::now();
        rig.bridge.work_config();
        // A created workspace (its marker), a session in it under `old`.
        let ws = root.join("old/ws1");
        std::fs::create_dir_all(&ws).unwrap();
        let id = crate::runtime::workspaces::new_workspace_id();
        crate::runtime::workspaces::write_marker(&ws, &id).unwrap();
        let meta = std::fs::symlink_metadata(&ws).unwrap();
        let roots = rig.bridge.work.config.roots();
        rig.bridge
            .workspace_db()
            .unwrap()
            .store()
            .insert_created(
                &roots,
                &crate::runtime::workspaces::WorkspaceRow {
                    id: id.clone(),
                    root: root.to_str().unwrap().into(),
                    path: "old/ws1".into(),
                    dir_id: crate::runtime::workspaces::DirId::of(&meta),
                    kind: WorkspaceKind::Created,
                    project: "local:ws1".into(),
                    state: WorkspaceState::Ready,
                    git_ref: None,
                    branch: None,
                    repo: None,
                    clone: None,
                    created_by: Some("member:owner".into()),
                    created_at: 1,
                    last_used: 1,
                    reason: None,
                    agent_config: true,
                    start: None,
                },
                usize::MAX,
            )
            .unwrap();
        let sid = ws_session(&mut rig, &ws).await;
        assert_eq!(
            rig.sessions[&sid].workspace_id.as_deref(),
            Some(id.as_str())
        );
        assert!(reached(&rig, &sid, "ro") && !reached(&rig, &sid, "rn"));
        // Moved under `new`, then found there by its content.
        std::fs::create_dir_all(root.join("new")).unwrap();
        std::fs::rename(&ws, root.join("new/ws1")).unwrap();
        let (_, answer) = ws_launch_as(&mut rig, None, ws_at(root, "new/ws1"));
        assert!(
            matches!(answer, Ok(ResultBody::Launch { .. })),
            "{answer:?}"
        );
        assert_eq!(rig.bridge.take_remote_launches()[0].workspace.id, id);
        assert!(reached(&rig, &sid, "rn") && !reached(&rig, &sid, "ro"));
    });
}

/// Review N2: a local launch's decision on an Atem clone's own agent
/// configuration needs no record. With the workspace records unavailable,
/// a clone of a repo not allowing it (or of no listed repo) keeps it out,
/// one allowing it loads it; a clone whose `[[repos]]` entry is skipped (a
/// mistake in it) keeps it out; a directory with no clone loads its own.
#[test]
fn ws_a_local_launch_decides_a_clones_configuration_without_a_record() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        // Its own state, whose workspace records can't be opened.
        let state = root.join("state-x");
        std::fs::create_dir_all(state.join(crate::runtime::workspaces::DB_FILE)).unwrap();
        let repos = crate::runtime::workspaces::repos_dir(&state);
        let clone = root.join("clone-b");
        let bare = crate::runtime::workspaces::bare_name("example.com/a/repo");
        ws_fake_clone(&clone, &repos, &bare);
        let plain = root.join("plain-b");
        std::fs::create_dir_all(&plain).unwrap();
        let launch = |cwd: &Path| crate::runtime::workspace_launch::local_launch(root, &state, cwd);
        for (repos, off) in [
            ("", true),
            (
                "[[repos]]\nrepo = \"example.com/a/repo\"\nurl = \"file:///nowhere\"\n",
                true,
            ),
            (
                "[[repos]]\nrepo = \"example.com/a/repo\"\nurl = \"file:///nowhere\"\n\
                 agent_config = true\n",
                false,
            ),
        ] {
            ws_configure(&mut rig, repos);
            let local = launch(&clone);
            assert_eq!(local.workspace, None, "no record");
            assert_eq!(local.no_repo_config, off, "{repos}");
            assert!(!launch(&plain).no_repo_config);
        }
        // The repo's entry, the file's last table, with a key Atem doesn't
        // know: skipped whole, so the clone is of no listed repo.
        let text = std::fs::read_to_string(root.join("runtime.toml")).unwrap();
        std::fs::write(root.join("runtime.toml"), format!("{text}surprise = 1\n")).unwrap();
        assert!(launch(&clone).no_repo_config, "its entry skipped: off");
        assert!(!launch(&plain).no_repo_config);
    });
}

/// Ruling R10: a project that couldn't be read is never guessed. A `.git`
/// Git can't read (here a worktree whose gitdir is gone) leaves the
/// directory's project unread: a scoped caller's launch there is `busy`
/// (never `forbidden`, never `local:<folder>`), a native's goes ahead with
/// no project, and its session is in no `projects` scope.
#[test]
fn ws_a_project_that_cannot_be_read_is_never_guessed() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(&mut rig, "");
        std::fs::create_dir_all(root.join("broken/sub")).unwrap();
        std::fs::write(root.join("broken/.git"), "gitdir: /nowhere/at/all\n").unwrap();
        let service = ws_scoped_service(&mut rig, &["launch", "view"]);
        for path in ["broken", "broken/sub"] {
            let (id, out) = ws_launch(&mut rig, &service, ws_at(root, path));
            assert_eq!(
                out.unwrap_err(),
                ws_refused("busy", "the workspace's project couldn't be read"),
                "{path}"
            );
            let store = rig.bridge.work.store.as_ref().unwrap();
            assert!(store.launch(&id).unwrap().is_none(), "nothing reserved");
        }
        // A native's goes ahead, with no project.
        let phone = ws_phone();
        let (_, out) = ws_launch(&mut rig, &phone, ws_at(root, "broken"));
        assert!(matches!(out, Ok(ResultBody::Launch { .. })), "{out:?}");
        // The start view with the clock's `D`, as a pass reads it.
        idle(&mut rig, 300).await;
        let handed = rig.bridge.take_remote_launches();
        assert_eq!(handed.len(), 1);
        assert_eq!(handed[0].workspace.project, None);
        assert_eq!(handed[0].workspace.launched().project, None);
        assert_eq!(SpawnWorkspace::of(&handed[0].workspace).project, None);
        // Its record never took a guessed key from the read.
        let record = rig
            .bridge
            .workspace_db()
            .unwrap()
            .store()
            .by_id(&handed[0].workspace.id)
            .unwrap()
            .unwrap();
        assert_eq!(record.project, crate::runtime::workspaces::UNREAD_PROJECT);
        // Its session (launched as the runtime's own attachment: a remote
        // sender's is fenced here, no channel): no launch project, so in no
        // scope.
        let (_, out) = ws_launch_as(&mut rig, None, ws_at(root, "broken"));
        assert!(matches!(out, Ok(ResultBody::Launch { .. })), "{out:?}");
        let own = rig.bridge.take_remote_launches();
        assert_eq!(own[0].workspace.project, None);
        let sid = ws_spawn(&mut rig, &own[0]).await.unwrap();
        assert!(rig.bridge.repos.key_of(sid.as_str()).is_none());
        let service_in = service.session_in_scope(
            "host",
            sid.as_str(),
            rig.bridge.project_of(sid.as_str()).as_deref(),
        );
        assert!(!service_in, "a session with no project is in no scope");
    });
}

/// Ruling R10, at the spawn boundary: a launch resolved with a project
/// whose Git can't be read now fails (`still` never takes an unread key
/// for the same), while one resolved with none goes on.
#[test]
fn ws_the_spawn_check_never_takes_an_unread_project_for_the_same() {
    use crate::runtime::workspace_launch::ResolvedWorkspace;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(&mut rig, "");
        std::fs::create_dir_all(root.join("proj-a")).unwrap();
        let phone = ws_phone();
        let (_, out) = ws_launch(&mut rig, &phone, ws_at(root, "proj-a"));
        assert!(matches!(out, Ok(ResultBody::Launch { .. })), "{out:?}");
        let handed = rig.bridge.take_remote_launches();
        let workspace: ResolvedWorkspace = handed[0].workspace.clone();
        assert_eq!(workspace.project.as_deref(), Some("local:proj-a"));
        assert!(workspace.still(&rig.bridge.work.config));
        // The directory becomes a checkout Git can't read.
        std::fs::write(root.join("proj-a/.git"), "gitdir: /nowhere/at/all\n").unwrap();
        assert!(!workspace.still(&rig.bridge.work.config));
        let error = workspace.present().unwrap_err();
        assert_eq!(
            error.to_string(),
            "the launch's workspace's Git project couldn't be read"
        );
        // Resolved with none (a native's, unread): it takes what reads now.
        let mut unread = workspace.clone();
        unread.project = None;
        assert!(unread.still(&rig.bridge.work.config));
        assert!(unread.present().is_ok());
    });
}

/// `a` sends `req` over its channel (`att-ws`), as the bridge answers it.
fn ws_ask(
    rig: &mut LocalRig,
    a: &Authority,
    req: &hw::Request,
) -> Result<ResultBody, HostWorkError> {
    rig.bridge.work_request_as(
        "att-ws",
        req,
        Sender::Remote(Box::new(a.clone())),
        &mut Cx {
            client: &rig.app.astation_client,
            sessions: &mut rig.sessions,
        },
    )
}

/// The rig's host as a target of session `sid`.
fn ws_target(rig: &LocalRig, sid: &SessionId) -> wire::Target {
    let host = rig.bridge.work_host();
    wire::Target {
        account_id: host.account_id,
        atem_device_id: host.atem_device_id,
        host_trust_gen: host.host_trust_gen,
        session_id: sid.to_string(),
        process_gen: rig.sessions[sid].process_gen.clone(),
    }
}

/// A `work_enqueue` of a task for `sid`.
fn ws_enqueue(rig: &LocalRig, sid: &SessionId, prompt: &str) -> hw::Request {
    hw::Request::Enqueue {
        v: 1,
        id: uuid::Uuid::new_v4().to_string(),
        host: rig.bridge.work_host(),
        task: hw::WorkTask {
            task_id: uuid::Uuid::new_v4().to_string(),
            workflow_id: uuid::Uuid::new_v4().to_string(),
            target: ws_target(rig, sid),
            expires_at: host_now().wall_ms + 60_000,
            prompt: prompt.into(),
            context: vec![],
            attachments: vec![],
        },
    }
}

/// `sender`'s `message_publish` to `destinations` on the rig's host.
fn ws_publish(
    rig: &LocalRig,
    sender: &str,
    destinations: Vec<atem_client::session::messages::Destination>,
) -> hw::Request {
    use atem_client::session::messages::{Message, Recipient};
    let host = rig.bridge.work_host();
    hw::Request::Publish {
        v: 1,
        id: uuid::Uuid::new_v4().to_string(),
        host: host.clone(),
        message: Message {
            message_id: uuid::Uuid::new_v4().to_string(),
            workflow_id: uuid::Uuid::new_v4().to_string(),
            sender: sender.into(),
            kind: Default::default(),
            reply_to: None,
            from_session: None,
            created_at: host_now().wall_ms,
            expires_at: host_now().wall_ms + 60_000,
            recipients: destinations
                .into_iter()
                .map(|destination| Recipient {
                    recipient_id: uuid::Uuid::new_v4().to_string(),
                    host: host.clone(),
                    destination,
                })
                .collect(),
            text: "WS_MESSAGE".into(),
            context: vec![],
            mark: None,
        },
    }
}

/// The `message_query` of `publish`'s message.
fn ws_message_query(rig: &LocalRig, publish: &hw::Request) -> hw::Request {
    let hw::Request::Publish { message, .. } = publish else {
        unreachable!()
    };
    hw::Request::MessageQuery {
        v: 1,
        id: uuid::Uuid::new_v4().to_string(),
        host: rig.bridge.work_host(),
        message_id: message.message_id.clone(),
    }
}

/// Each recipient's delivery, by its state and code (`work`, `stored`,
/// `refused:<code>`), in envelope order.
/// The same message's receipt: its id, digest, sender and each
/// recipient's delivery kind. A queued task's state and detail move with
/// the host's passes, so a query is compared by these, not byte for byte.
fn ws_same_message(got: &ResultBody, want: &ResultBody) {
    let (ResultBody::Message { message: got_m }, ResultBody::Message { message: want_m }) =
        (got, want)
    else {
        panic!("message results: {got:?} and {want:?}");
    };
    assert_eq!(
        (&got_m.message_id, &got_m.digest, &got_m.sender),
        (&want_m.message_id, &want_m.digest, &want_m.sender)
    );
    let ids = |m: &atem_client::session::messages::MessageReceipt| {
        m.recipients
            .iter()
            .map(|r| r.recipient_id.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(ids(got_m), ids(want_m));
    assert_eq!(ws_deliveries(got), ws_deliveries(want));
}

fn ws_deliveries(body: &ResultBody) -> Vec<String> {
    use atem_client::session::messages::Delivery;
    let ResultBody::Message { message } = body else {
        panic!("a message result: {body:?}");
    };
    message
        .recipients
        .iter()
        .map(|r| match &r.delivery {
            Delivery::Work { .. } => "work".to_string(),
            Delivery::Stored {} => "stored".to_string(),
            Delivery::Refused { code } => format!("refused:{code}"),
            other => format!("{other:?}"),
        })
        .collect()
}

/// designs/projects.md §7, host-work-v1 §5: a service scoped to `projects`
/// reaches no session (a session belongs to no project here), so its
/// `message_publish` to an agent recipient is refused `forbidden` for that
/// recipient, and so is a route's notice (no live session in its scope,
/// ruling R8's reading). Its
/// `message_query` returns the stored receipt. The same service without
/// `projects` reaches both.
#[test]
fn ws_a_scoped_services_messages_reach_no_session() {
    use atem_client::session::messages::Destination;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(
            &mut rig,
            "[[routes]]\nid = \"rs\"\nrevision = 1\nprofile_id = \"p\"\n\
             principals = [\"service:svc-proj\"]\n",
        );
        let service = ws_scoped_service(&mut rig, &["message", "notify", "prompt", "view"]);
        let a = ws_session(&mut rig, &root.join("proj-a")).await;
        rig.until(|r| r.sessions[&a].is_live() && r.bridge.repos.repo_of(a.as_str()).is_some())
            .await;
        let agent = Destination::Agent {
            route_id: "rs".into(),
            route_revision: 1,
            target: ws_target(&rig, &a),
        };
        let notice = Destination::Project {
            route_id: "rs".into(),
            route_revision: 1,
        };
        let message = ws_publish(
            &rig,
            "service:svc-proj",
            vec![agent.clone(), notice.clone()],
        );
        let published = ws_ask(&mut rig, &service, &message).unwrap();
        assert_eq!(
            ws_deliveries(&published),
            ["refused:forbidden", "refused:forbidden"]
        );
        // The query returns the stored receipt.
        let query = ws_message_query(&rig, &message);
        ws_same_message(&ws_ask(&mut rig, &service, &query).unwrap(), &published);
        // The same service without `projects` reaches both.
        let unscoped = ws_service_as(&["message", "notify", "prompt", "view"], false);
        let message = ws_publish(&rig, "service:svc-proj", vec![agent, notice]);
        let published = ws_ask(&mut rig, &unscoped, &message).unwrap();
        assert_eq!(ws_deliveries(&published), ["work", "stored"]);
    });
}

/// The ruling on review I2: a session whose workspace's project couldn't be
/// read (a native's launch there, ruling R10) is in no `projects` scope,
/// and otherwise matches routes as any other session does. A native
/// reaches it with `work_enqueue` (its task's project `""`), and local collaboration reaches it; a service scoped to
/// `projects` never reaches it. A delegated task of project `""`
/// is that session's.
#[test]
fn ws_a_session_with_no_project_is_routed_for_unscoped_callers_only() {
    use crate::runtime::delegated::{Admission, DelegatedSender};
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(
            &mut rig,
            "[[routes]]\nid = \"rp\"\nrevision = 1\nprofile_id = \"p\"\n\
             principals = [\"member:dev-phone\", \"service:svc-proj\"]\n",
        );
        std::fs::create_dir_all(root.join("broken")).unwrap();
        std::fs::write(root.join("broken/.git"), "gitdir: /nowhere/at/all\n").unwrap();
        let service = ws_scoped_service(&mut rig, &["notify", "prompt", "view"]);
        let phone = ws_phone();
        // Launched as the runtime's own attachment (a remote sender's is
        // fenced here: no channel).
        let (_, out) = ws_launch_as(&mut rig, None, ws_at(root, "broken"));
        assert!(matches!(out, Ok(ResultBody::Launch { .. })), "{out:?}");
        let launch = rig.bridge.take_remote_launches().remove(0);
        assert_eq!(launch.workspace.project, None);
        let sid = ws_spawn(&mut rig, &launch).await.unwrap();
        rig.until(|r| r.sessions[&sid].is_live()).await;
        assert_eq!(rig.bridge.repos.repo_of(sid.as_str()), Some(None));

        // `work_enqueue`: the native's task is queued, with no project; the
        // scoped service's is refused.
        let enqueue = ws_enqueue(&rig, &sid, "WS_NO_PROJECT");
        assert!(
            matches!(
                ws_ask(&mut rig, &phone, &enqueue),
                Ok(ResultBody::Work { .. })
            ),
            "the native reaches it"
        );
        let hw::Request::Enqueue { task, .. } = &enqueue else {
            unreachable!()
        };
        let mut record = rig
            .bridge
            .work
            .store
            .as_ref()
            .unwrap()
            .work(&task.task_id)
            .unwrap()
            .unwrap();
        assert_eq!(record.project, "");
        let theirs = ws_enqueue(&rig, &sid, "WS_NO_PROJECT_SCOPED");
        assert_eq!(
            ws_ask(&mut rig, &service, &theirs).unwrap_err(),
            "forbidden".into()
        );
        // Local collaboration's candidates (route `r`, `local`'s).
        assert!(
            rig.bridge
                .collab_candidates(&rig.sessions)
                .iter()
                .any(|c| c.route_id == "r" && c.session_id == sid.as_str()),
            "local collaboration reaches it"
        );
        // The delegated start check: a task of project `""` is the
        // session's.
        let blocker = |rig: &mut LocalRig, record: &WorkRecord| {
            rig.bridge.delegated_session_blocker(
                record,
                &Cx {
                    client: &rig.app.astation_client,
                    sessions: &mut rig.sessions,
                },
            )
        };
        let unavailable = Some("target session unavailable");
        assert_ne!(blocker(&mut rig, &record), unavailable);
        record.delegated = Some(Admission {
            principal: "member:dev-phone".into(),
            principal_key: String::new(),
            sender: DelegatedSender::Native {
                device_id: "dev-phone".into(),
            },
            feed: None,
            ops_at_admission: vec![],
            scope_at_admission: serde_json::Value::Null,
            grant_expires_at: None,
            device_list_seq: 1,
            mailbox: None,
        });
        assert_ne!(blocker(&mut rig, &record), unavailable);
    });
}

/// Review M5: a root itself is never a workspace. A local launch in a root
/// runs as one outside every root does: no workspace (nothing recorded),
/// and no route reaches it.
#[test]
fn ws_a_root_itself_is_never_a_workspace() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let root = &rig.root.clone();
        ws_configure(
            &mut rig,
            "[[routes]]\nid = \"q\"\nrevision = 1\nprofile_id = \"p\"\n\
             principals = [\"local\"]\n",
        );
        let state = root.join("runtime");
        assert!(crate::runtime::workspace_launch::local_workspace(root, &state, root).is_none());
        let launch = crate::runtime::workspace_launch::local_launch(root, &state, root);
        assert_eq!(launch.workspace, None);
        // A session there: no workspace, no route.
        let sid = ws_session(&mut rig, root).await;
        rig.until(|r| r.sessions[&sid].is_live()).await;
        assert_eq!(rig.sessions[&sid].workspace_id, None);
        let config = rig.bridge.work.config.clone();
        let p = config.profile("p").unwrap();
        for route in ["r", "q"] {
            assert!(
                !rig.bridge
                    .session_matches(&rig.sessions[&sid], config.route(route).unwrap(), p),
                "{route}"
            );
        }
        let rows = rig.bridge.workspace_db().unwrap().store().list().unwrap();
        assert!(
            rows.iter().all(|row| !row.path.is_empty()),
            "nothing recorded at the root"
        );
    });
}

/// Review M7: a live session in a workspace whose spot isn't noted yet (the
/// records weren't open at its adoption, or the roots changed and the next
/// pass notes the spots again) has a route that can't be checked: its
/// origin waits (`origin_unchecked`), never read as gone (which ends a
/// return grant); once the spot is noted, the origin is live again.
#[test]
fn ws_an_origin_whose_spot_isnt_noted_waits() {
    use crate::runtime::collab::results::{Origin, OriginRoute};
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(&mut rig, "");
        let sid = ws_session(&mut rig, &root.join("proj-a")).await;
        rig.until(|r| r.sessions[&sid].is_live() && r.bridge.repos.repo_of(sid.as_str()).is_some())
            .await;
        let origin = Origin {
            target: ws_target(&rig, &sid),
            control_gen: rig.bridge.host.control_gen("local"),
            route: Some(OriginRoute {
                id: "r".into(),
                revision: 1,
                profile_id: "p".into(),
                profile_revision: 1,
                project: "local:proj-a".into(),
                results: false,
            }),
        };
        assert!(rig.bridge.collab_origin_live(&origin, &rig.sessions));
        assert!(!rig.bridge.origin_unchecked(&origin, &rig.sessions));
        rig.bridge.work.spots.clear();
        assert!(!rig.bridge.collab_origin_live(&origin, &rig.sessions));
        assert!(
            rig.bridge.origin_unchecked(&origin, &rig.sessions),
            "its route can't be told yet: it waits"
        );
        rig.bridge.note_workspaces(&rig.sessions);
        assert!(!rig.bridge.origin_unchecked(&origin, &rig.sessions));
        assert!(rig.bridge.collab_origin_live(&origin, &rig.sessions));
    });
}

// --- created workspaces (designs/agent-workspaces.md §3, §4) ---

/// The fixture repo's `[[repos]]` entry: `refs`, and its own agent
/// configuration off.
fn ws_repo(url: &str, refs: &str) -> String {
    format!("[[repos]]\nrepo = \"example.com/fixture/repo\"\nurl = \"{url}\"\nrefs = {refs}\n")
}

/// `{create}` for the fixture repo at `r` (a branch), on `branch` if named.
fn ws_clone(r: &str, branch: Option<&str>) -> CreateSpec {
    CreateSpec {
        repo: Some("example.com/fixture/repo".into()),
        git_ref: Some(atem_client::session::workspace::RefName::Branch(r.into())),
        branch: branch.map(str::to_string),
        ..CreateSpec::default()
    }
}

/// `a`'s (none: the runtime's own) `host_launch` creating its workspace as
/// `create` asks.
fn ws_create(
    rig: &mut LocalRig,
    a: Option<&Authority>,
    create: CreateSpec,
) -> (String, Result<ResultBody, HostWorkError>) {
    ws_launch_as(rig, a, WorkspaceSpec::Create { create })
}

/// A channel of `a` open on `attachment` (the seam beside the r9 engine's
/// channels): what a create's launch is handed on over.
fn ws_channel(rig: &mut LocalRig, attachment: &str, a: &Authority) {
    ws_close(rig, attachment);
    rig.bridge
        .work
        .channels
        .push((attachment.to_string(), a.clone()));
}

/// The channel on `attachment` closed.
fn ws_close(rig: &mut LocalRig, attachment: &str) {
    rig.bridge
        .work
        .channels
        .retain(|(att, _)| att != attachment);
}

/// Another native member holding `control`, `dev-tablet`.
fn ws_tablet() -> Authority {
    let mut log = TestLog::genesis("acct", &secret("workspaces astation"));
    log.add_host("host", 1, &secret("workspaces host"));
    log.add_native("dev-tablet", &["control", "view"]);
    Authority::resolve(
        &log.log,
        &Principal::Native {
            device_id: "dev-tablet".into(),
        },
        None,
        "host",
        1,
        &now(),
        &|_| false,
    )
    .unwrap()
}

/// Passes until launch `id` no longer waits for its workspace (handed to
/// the launcher, or failed).
async fn ws_created(rig: &mut LocalRig, id: &str) {
    let id = id.to_string();
    rig.until(|r| !r.bridge.work.creates.contains_key(&id))
        .await;
}

/// The fake agent's arguments, once its `argv` file holds them whole: it
/// is created before it is written, so its existence alone can be read
/// empty on a slow runner.
async fn fake_argv(rig: &mut LocalRig, path: &std::path::Path) -> Vec<String> {
    let read = |path: &std::path::Path| {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|text| serde_json::from_str::<Vec<String>>(&text).ok())
    };
    let wait = path.to_path_buf();
    rig.until(move |_| read(&wait).is_some()).await;
    read(path).unwrap()
}

/// Launch `id`'s record.
fn ws_record(rig: &LocalRig, id: &str) -> Option<LaunchRecord> {
    rig.bridge.work.store.as_ref().unwrap().launch(id).unwrap()
}

/// The workspace record `id`.
fn ws_row(rig: &mut LocalRig, id: &str) -> crate::runtime::workspaces::WorkspaceRow {
    rig.bridge
        .workspace_db()
        .unwrap()
        .store()
        .by_id(id)
        .unwrap()
        .unwrap()
}

/// Spec §3, §4: `{create:{}}` makes an empty directory at the first root's
/// default spot (its id), its marker in it, and launches there once it is
/// ready, its record `starting` meanwhile and naming the workspace (its
/// project once read); with a name, or `{root, path}`, there. A path that
/// exists is refused `forbidden` with its detail, nothing reserved.
#[test]
fn ws_a_create_makes_an_empty_directory_and_launches_there() {
    use atem_client::session::workspace::{WorkspaceKind, WorkspaceState};
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(&mut rig, "");
        let (id, answer) = ws_create(&mut rig, None, CreateSpec::default());
        let ResultBody::Launch { launch } = answer.unwrap() else {
            panic!("a launch result");
        };
        assert_eq!(launch.state, LaunchState::Starting);
        let record = ws_record(&rig, &id).unwrap();
        let ws_id = record.workspace.as_ref().unwrap().id.clone();
        assert_eq!(record.workspace.as_ref().unwrap().project, None);
        assert!(rig.bridge.take_remote_launches().is_empty(), "not yet");
        ws_created(&mut rig, &id).await;
        let handed = rig.bridge.take_remote_launches();
        assert_eq!(handed.len(), 1);
        let ws = handed[0].workspace.clone();
        assert_eq!(
            (ws.id.as_str(), ws.path.as_str()),
            (ws_id.as_str(), ws_id.as_str())
        );
        assert_eq!(ws.dir, root.join(&ws_id));
        assert_eq!(ws.project, Some(format!("local:{ws_id}")));
        assert!(!ws.no_repo_config);
        assert_eq!(
            crate::runtime::workspaces::marker_id(&ws.dir).as_deref(),
            Some(ws_id.as_str())
        );
        let row = ws_row(&mut rig, &ws_id);
        assert_eq!(
            (row.kind, row.state, row.created_by.as_deref()),
            (WorkspaceKind::Created, WorkspaceState::Ready, Some("local"))
        );
        assert_eq!(
            ws_record(&rig, &id).unwrap().workspace.unwrap().project,
            Some(format!("local:{ws_id}"))
        );
        let sid = ws_spawn(&mut rig, &handed[0]).await.unwrap();
        assert_eq!(rig.sessions[&sid].cwd, ws.dir);
        assert_eq!(
            rig.sessions[&sid].workspace_id.as_deref(),
            Some(ws_id.as_str())
        );

        let named = CreateSpec {
            name: Some("named".into()),
            ..CreateSpec::default()
        };
        let (id, _) = ws_create(&mut rig, None, named);
        ws_created(&mut rig, &id).await;
        let placed = CreateSpec {
            root: Some(root.to_str().unwrap().into()),
            path: Some("sub/new".into()),
            ..CreateSpec::default()
        };
        std::fs::create_dir_all(root.join("sub")).unwrap();
        let (id, _) = ws_create(&mut rig, None, placed);
        ws_created(&mut rig, &id).await;
        let dirs: Vec<PathBuf> = rig
            .bridge
            .take_remote_launches()
            .iter()
            .map(|l| l.workspace.dir.clone())
            .collect();
        assert_eq!(dirs, [root.join("named"), root.join("sub/new")]);

        std::fs::create_dir_all(root.join("taken")).unwrap();
        let taken = CreateSpec {
            root: Some(root.to_str().unwrap().into()),
            path: Some("taken".into()),
            ..CreateSpec::default()
        };
        let (id, answer) = ws_create(&mut rig, None, taken);
        assert_eq!(
            answer.unwrap_err(),
            ws_refused("forbidden", "the path already exists")
        );
        assert!(ws_record(&rig, &id).is_none());
    });
}

/// Spec §3, §4: `{create:{repo, ref, branch}}` clones the allowed repo (a
/// `file://` fixture) into Atem's store, adds a worktree on the new branch,
/// and launches there when it is ready: `host_launch_query` reads
/// `starting` meanwhile. The repo's own agent configuration is off
/// (`agent_config = false`), so the agent is spawned with Claude Code's
/// flags that keep it out.
#[test]
fn ws_a_create_of_a_repo_launches_in_its_worktree_when_ready() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let src = tempfile::tempdir().unwrap();
        let url = crate::runtime::workspaces::git_tests::fixture(src.path());
        ws_configure(&mut rig, &ws_repo(&url, "[\"main\", \"release/*\"]"));
        let phone = ws_phone();
        // Its channel (a create's launch is handed on over its sender's).
        ws_channel(&mut rig, "att-ws", &phone);
        let (id, answer) = ws_create(
            &mut rig,
            Some(&phone),
            ws_clone("release/1", Some("feature/x")),
        );
        assert!(
            matches!(answer, Ok(ResultBody::Launch { .. })),
            "{answer:?}"
        );
        let query = |rig: &mut LocalRig| {
            let req = hw::Request::LaunchQuery {
                v: 1,
                id: uuid::Uuid::new_v4().to_string(),
                host: rig.bridge.work_host(),
                request_id: id.clone(),
            };
            match rig.bridge.work_request_as(
                "att-ws",
                &req,
                Sender::Remote(Box::new(phone.clone())),
                &mut Cx {
                    client: &rig.app.astation_client,
                    sessions: &mut rig.sessions,
                },
            ) {
                Ok(ResultBody::Launch { launch }) => launch.state,
                other => panic!("{other:?}"),
            }
        };
        assert_eq!(query(&mut rig), LaunchState::Starting);
        ws_created(&mut rig, &id).await;
        assert_eq!(query(&mut rig), LaunchState::Starting, "not spawned yet");
        let handed = rig.bridge.take_remote_launches();
        let ws = &handed[0].workspace;
        assert!(ws.no_repo_config, "agent_config = false");
        let head = crate::runtime::workspaces::git_tests::fixture_git(
            &ws.dir,
            &["rev-parse", "--abbrev-ref", "HEAD"],
        );
        assert_eq!(head.trim(), "feature/x");
        assert!(ws.dir.join("r").exists(), "release/1's file");
        let row = ws_row(&mut rig, &ws.id);
        assert_eq!(row.branch.as_deref(), Some("feature/x"));
        assert!(row.clone.is_some() && !row.agent_config);

        // The runtime's own launch of a clone: spawned with the flags.
        let (id, _) = ws_create(&mut rig, None, ws_clone("main", None));
        ws_created(&mut rig, &id).await;
        let handed = rig.bridge.take_remote_launches();
        assert_eq!(handed.len(), 1);
        let sid = ws_spawn(&mut rig, &handed[0]).await.unwrap();
        let argv = fake_argv(&mut rig, &root.join(format!("fake-{sid}/argv"))).await;
        let at = argv.iter().position(|a| a == "--setting-sources").unwrap();
        assert_eq!(
            argv[at..at + 3],
            ["--setting-sources", "user", "--strict-mcp-config"]
        );
        // An existing directory loads its own configuration: no flag.
        std::fs::create_dir_all(root.join("own")).unwrap();
        let (_, _) = ws_launch_as(&mut rig, None, ws_at(root, "own"));
        let handed = rig.bridge.take_remote_launches();
        let sid = ws_spawn(&mut rig, &handed[0]).await.unwrap();
        let argv = fake_argv(&mut rig, &root.join(format!("fake-{sid}/argv"))).await;
        assert!(
            !argv
                .iter()
                .any(|a| a == "--setting-sources" || a == "--strict-mcp-config")
        );
    });
}

/// Spec §2, §3: what can be told without the disk is refused at once,
/// nothing reserved: a repo `[[repos]]` doesn't list, a ref its patterns
/// don't allow, a root that isn't configured (`forbidden`, each with its
/// detail); `[workspaces] max` created workspaces made or being prepared
/// (`busy`, with its reason). Less than `min_free_gb` free there fails the
/// launch, with the reason as its detail.
#[test]
fn ws_a_create_is_refused_before_anything_is_made() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let src = tempfile::tempdir().unwrap();
        let url = crate::runtime::workspaces::git_tests::fixture(src.path());
        ws_configure(&mut rig, &ws_repo(&url, "[\"release/*\"]"));
        let other = tempfile::tempdir().unwrap();
        let unlisted = CreateSpec {
            repo: Some("example.com/fixture/other".into()),
            ..ws_clone("release/1", None)
        };
        for (create, refusal) in [
            (
                unlisted,
                ws_refused("forbidden", "not a repo this host may clone"),
            ),
            (
                ws_clone("main", None),
                ws_refused("forbidden", "the ref isn't one its repo's patterns allow"),
            ),
            (
                CreateSpec {
                    root: Some(other.path().to_str().unwrap().into()),
                    path: Some("new".into()),
                    ..CreateSpec::default()
                },
                ws_refused("forbidden", "not a workspace root"),
            ),
        ] {
            let (id, answer) = ws_create(&mut rig, None, create.clone());
            assert_eq!(answer.unwrap_err(), refusal, "{create:?}");
            assert!(ws_record(&rig, &id).is_none());
        }
        assert!(!root.join("runtime/repos").exists(), "nothing cloned");

        // `max`: one made and one being prepared count.
        let head = rig_toml_head(root);
        let limited = |max: u32, min_free_gb: u32| {
            format!("{head}[workspaces]\nmax = {max}\nmin_free_gb = {min_free_gb}\n")
        };
        let mut config = std::fs::read_to_string(root.join("runtime.toml")).unwrap();
        config = config.replace(&head, &limited(2, 0));
        std::fs::write(root.join("runtime.toml"), &config).unwrap();
        rig.bridge.work.config = Config::loaded(root);
        let (first, _) = ws_create(&mut rig, None, CreateSpec::default());
        ws_created(&mut rig, &first).await;
        let (_, second) = ws_create(&mut rig, None, CreateSpec::default());
        assert!(second.is_ok(), "{second:?}");
        let (id, full) = ws_create(&mut rig, None, CreateSpec::default());
        assert_eq!(
            full.unwrap_err(),
            ws_refused("busy", "the most workspaces Atem may create exist")
        );
        assert!(ws_record(&rig, &id).is_none());

        // `min_free_gb` above the free space (the seam): the preparation
        // reads it (no `statvfs` on the pass, review N3), its launch fails
        // with the reason, nothing made.
        std::fs::write(
            root.join("runtime.toml"),
            config.replace(&limited(2, 0), &limited(64, 10)),
        )
        .unwrap();
        rig.bridge.work.config = Config::loaded(root);
        rig.bridge.work.free_gb = Some(9);
        let named = CreateSpec {
            name: Some("low".into()),
            ..CreateSpec::default()
        };
        let (id, low) = ws_create(&mut rig, None, named);
        assert!(low.is_ok(), "{low:?}");
        ws_created(&mut rig, &id).await;
        let status = ws_record(&rig, &id).unwrap().status;
        assert_eq!(status.state, LaunchState::Failed);
        assert_eq!(
            status.detail.as_deref(),
            Some(
                "its workspace couldn't be created: too little free disk space for a new workspace"
            )
        );
        assert!(!root.join("low").exists());
    });
}

/// Spec §4: a preparation that fails (the clone: a URL with no repo) fails
/// its launch, its record `failed`, nothing spawned and nothing left under
/// the root.
#[test]
fn ws_a_failed_preparation_fails_its_launch() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let gone = tempfile::tempdir().unwrap();
        let url = format!("file://{}", gone.path().join("nothing.git").display());
        ws_configure(&mut rig, &ws_repo(&url, "[\"*\"]"));
        let before: Vec<_> = std::fs::read_dir(root)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        let (id, answer) = ws_create(&mut rig, None, ws_clone("main", None));
        assert!(answer.is_ok(), "{answer:?}");
        ws_created(&mut rig, &id).await;
        assert_eq!(
            ws_record(&rig, &id).unwrap().status.state,
            LaunchState::Failed
        );
        assert!(rig.bridge.take_remote_launches().is_empty());
        let after: Vec<_> = std::fs::read_dir(root)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(after.len(), before.len(), "nothing left under the root");
        assert!(rig.bridge.work.pending.is_empty());
    });
}

/// Spec §3: two creates of one repo queue behind one job and share its one
/// bare clone; both launch.
#[test]
fn ws_two_creates_of_a_repo_share_one_clone() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let src = tempfile::tempdir().unwrap();
        let url = crate::runtime::workspaces::git_tests::fixture(src.path());
        ws_configure(&mut rig, &ws_repo(&url, "[\"*\"]"));
        let (a, _) = ws_create(&mut rig, None, ws_clone("main", None));
        let (b, _) = ws_create(&mut rig, None, ws_clone("v2/x", None));
        assert_eq!(rig.bridge.work.preparing.ids().len(), 2);
        ws_created(&mut rig, &a).await;
        ws_created(&mut rig, &b).await;
        let handed = rig.bridge.take_remote_launches();
        assert_eq!(handed.len(), 2);
        let clones: Vec<_> = std::fs::read_dir(root.join("runtime/repos"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            clones,
            [crate::runtime::workspaces::bare_name(
                "example.com/fixture/repo"
            )]
        );
    });
}

/// designs/projects.md §7: a service whose scope has `projects` creates
/// no workspace (the workspace would belong to no project), refused before
/// anything is made: an empty directory, named or not, and a clone alike.
/// Without `projects` in its scope it creates.
#[test]
fn ws_a_service_scoped_to_projects_creates_nothing() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let src = tempfile::tempdir().unwrap();
        let url = crate::runtime::workspaces::git_tests::fixture(src.path());
        ws_configure(&mut rig, &ws_repo(&url, "[\"*\"]"));
        let service = ws_scoped_service(&mut rig, &["launch", "view"]);
        // Its channel (a create's launch is handed on over its sender's).
        ws_channel(&mut rig, "att-ws", &service);
        let named = |name: &str| CreateSpec {
            name: Some(name.into()),
            ..CreateSpec::default()
        };
        let out = ws_refused(
            "forbidden",
            "the workspace's project isn't in the caller's scope",
        );
        for (what, create) in [
            ("unnamed", CreateSpec::default()),
            ("named", named("proj-a")),
            ("a clone", ws_clone("main", None)),
        ] {
            let (id, answer) = ws_create(&mut rig, Some(&service), create);
            assert_eq!(answer.unwrap_err(), out, "{what}");
            assert!(ws_record(&rig, &id).is_none(), "{what}");
        }
        assert!(!root.join("proj-a").exists());
        ws_close(&mut rig, "att-ws");
        let unscoped = ws_service_as(&["launch", "view"], false);
        ws_channel(&mut rig, "att-ws", &unscoped);
        let (id, proj_a) = ws_create(&mut rig, Some(&unscoped), named("proj-a"));
        assert!(
            matches!(proj_a, Ok(ResultBody::Launch { .. })),
            "{proj_a:?}"
        );
        ws_created(&mut rig, &id).await;
        let handed = rig.bridge.take_remote_launches();
        assert_eq!(handed[0].workspace.project.as_deref(), Some("local:proj-a"));
    });
}

/// `a`'s (none: the runtime's own) `host_launch` of profile `profile` in
/// `workspace`: its request id and the answer.
fn ws_launch_profile(
    rig: &mut LocalRig,
    a: Option<&Authority>,
    profile: &str,
    workspace: WorkspaceSpec,
) -> (String, Result<ResultBody, HostWorkError>) {
    ws_launch_until(rig, a, profile, workspace, host_now().wall_ms + 60_000)
}

/// [`ws_launch_profile`], expiring at `expires_at`.
fn ws_launch_until(
    rig: &mut LocalRig,
    a: Option<&Authority>,
    profile: &str,
    workspace: WorkspaceSpec,
    expires_at: u64,
) -> (String, Result<ResultBody, HostWorkError>) {
    let request_id = uuid::Uuid::new_v4().to_string();
    let req = hw::Request::Launch {
        project_id: None,
        v: 1,
        id: uuid::Uuid::new_v4().to_string(),
        host: rig.bridge.work_host(),
        request_id: request_id.clone(),
        profile_id: profile.into(),
        profile_revision: 1,
        expires_at,
        workspace,
        auth: None,
        model: None,
    };
    let (attachment, sender) = match a {
        Some(a) => ("att-ws".to_string(), Sender::Remote(Box::new(a.clone()))),
        None => (rig.bridge.local_attachment().to_string(), Sender::Local),
    };
    let answer = rig.bridge.work_request_as(
        &attachment,
        &req,
        sender,
        &mut Cx {
            client: &rig.app.astation_client,
            sessions: &mut rig.sessions,
        },
    );
    (request_id, answer)
}

/// Review I1 (owner decision 2026-12-12): a Codex launch into a clone whose
/// repo's agent configuration is off is refused `forbidden`, naming the
/// opt-in, nothing reserved: by `{root, path}`, by `{id}` and by `{create}`
/// (before anything is made); Claude Code goes ahead there, and Codex too
/// once the repo is opted in. The spawn boundary refuses it again.
#[test]
fn ws_codex_is_refused_in_a_clone_whose_configuration_is_off() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let src = tempfile::tempdir().unwrap();
        let url = crate::runtime::workspaces::git_tests::fixture(src.path());
        let codex = "[[profiles]]\nid = \"c\"\nrevision = 1\nlabel = \"c\"\n\
                     provider = \"codex\"\n";
        let config = |allowed: bool| {
            format!(
                "{codex}{}agent_config = {allowed}\n",
                ws_repo(&url, "[\"*\"]")
            )
        };
        ws_configure(&mut rig, &config(false));
        let repos = crate::runtime::workspaces::repos_dir(&root.join("runtime"));
        let bare = crate::runtime::workspaces::bare_name("example.com/fixture/repo");
        ws_fake_clone(&root.join("clone-c"), &repos, &bare);
        let refusal = ws_refused(
            "forbidden",
            crate::runtime::workspace_launch::CODEX_REPO_CONFIG_OFF,
        );
        let (id, answer) = ws_launch_profile(&mut rig, None, "c", ws_at(root, "clone-c"));
        assert_eq!(answer.unwrap_err(), refusal);
        assert!(ws_record(&rig, &id).is_none());
        let (_, claude) = ws_launch_profile(&mut rig, None, "p", ws_at(root, "clone-c"));
        assert!(
            matches!(claude, Ok(ResultBody::Launch { .. })),
            "{claude:?}"
        );
        let handed = rig.bridge.take_remote_launches();
        let ws_id = handed[0].workspace.id.clone();
        assert!(handed[0].workspace.no_repo_config);
        let (_, by_id) =
            ws_launch_profile(&mut rig, None, "c", WorkspaceSpec::Id { id: ws_id.clone() });
        assert_eq!(by_id.unwrap_err(), refusal);
        let create = WorkspaceSpec::Create {
            create: ws_clone("main", None),
        };
        let (id, created) = ws_launch_profile(&mut rig, None, "c", create.clone());
        assert_eq!(created.unwrap_err(), refusal);
        assert!(ws_record(&rig, &id).is_none());
        assert!(rig.bridge.work.creates.is_empty());
        assert!(!root.join("runtime/repos").exists(), "nothing cloned");
        // The spawn boundary says so too, whatever the launch resolved.
        let profile = rig.bridge.work.config.profile("c").unwrap().clone();
        assert!(!crate::runtime::workspace_launch::still_approved(
            root,
            &profile,
            &handed[0].workspace
        ));
        // Opted in: Codex goes ahead.
        ws_configure(&mut rig, &config(true));
        let (_, opted) = ws_launch_profile(&mut rig, None, "c", ws_at(root, "clone-c"));
        assert!(matches!(opted, Ok(ResultBody::Launch { .. })), "{opted:?}");
        let handed = rig.bridge.take_remote_launches();
        assert!(!handed[0].workspace.no_repo_config);
    });
}

/// Review M10: a launch whose workspace isn't ready by its expiry fails
/// (its preparation dropped if it hadn't started), the reason its detail.
#[test]
fn ws_a_create_past_its_expiry_fails() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(&mut rig, "");
        let spec = WorkspaceSpec::Create {
            create: CreateSpec {
                name: Some("late".into()),
                ..CreateSpec::default()
            },
        };
        let (id, answer) = ws_launch_until(&mut rig, None, "p", spec, host_now().wall_ms + 1_000);
        assert!(answer.is_ok(), "{answer:?}");
        // No pass meanwhile: it waits for its turn.
        tokio::time::sleep(Duration::from_millis(1_100)).await;
        rig.bridge.prepare_pass();
        assert!(!rig.bridge.work.creates.contains_key(&id));
        let status = ws_record(&rig, &id).unwrap().status;
        assert_eq!(status.state, LaunchState::Failed);
        assert_eq!(
            status.detail.as_deref(),
            Some("it expired before its workspace was ready")
        );
        assert!(rig.bridge.take_remote_launches().is_empty());
    });
}

/// Review M8: a device list that stopped opening fails the
/// launches waiting for their workspace and drops their preparations not
/// started.
#[test]
fn ws_a_list_that_stopped_opening_fails_the_creates() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(&mut rig, "");
        let (waits, _) = ws_create(&mut rig, None, CreateSpec::default());
        assert!(rig.bridge.work.creates.contains_key(&waits));
        rig.list_fails();
        rig.bridge.prepare_pass();
        assert!(rig.bridge.work.creates.is_empty());
        // None waits for its turn (one under way goes on, what it makes
        // kept).
        assert_eq!(rig.bridge.work.preparing.counts().1, 0);
        let status = ws_record(&rig, &waits).unwrap().status;
        assert_eq!(status.state, LaunchState::Failed);
        assert_eq!(
            status.detail.as_deref(),
            Some("the device list was no longer pinned before its workspace was ready")
        );
    });
}

/// Review M10: a new host identity drops the launches waiting for their
/// workspace (their records went aside with the old store) and the
/// preparations not started.
#[test]
fn ws_an_identity_change_drops_the_creates() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(&mut rig, "");
        let host = rig.bridge.work_host();
        assert!(rig.bridge.work_store_ready(&host));
        let (id, _) = ws_create(&mut rig, None, CreateSpec::default());
        assert!(rig.bridge.work.creates.contains_key(&id));
        let other = HostTarget {
            account_id: "another-account".into(),
            ..host
        };
        rig.bridge.work_store_ready(&other);
        assert!(rig.bridge.work.creates.is_empty());
        assert!(rig.bridge.work.preparing.ids().is_empty());
    });
}

/// Review N5 (round 2) and final review M11: at a start, a `{create}`
/// launch found `starting` that was never handed to the launcher (its
/// record says so before it is) provably never spawned: `failed`, not
/// `outcome_unknown`, with why: its workspace never got ready (no record
/// yet), or it was ready but the launch waited (here for its sender's
/// channel; a row that can't be read likewise). A created launch handed on,
/// and a `{root, path}` launch (its record gone too), stay unknown.
#[test]
fn ws_a_launch_whose_workspace_never_got_ready_recovers_failed() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(&mut rig, "");
        let named = |name: &str| CreateSpec {
            name: Some(name.into()),
            ..CreateSpec::default()
        };
        // Handed to the launcher; and ready while its sender had no
        // channel, never handed.
        let (handed_create, _) = ws_create(&mut rig, None, named("handed"));
        ws_created(&mut rig, &handed_create).await;
        assert!(
            ws_record(&rig, &handed_create)
                .unwrap()
                .workspace
                .unwrap()
                .handed
        );
        let phone = ws_phone();
        let (waited, _) = ws_create(&mut rig, Some(&phone), named("waited"));
        rig.until(|r| {
            r.bridge
                .work
                .creates
                .get(&waited)
                .is_some_and(|c| c.waits_for_sender())
        })
        .await;
        assert!(!ws_record(&rig, &waited).unwrap().workspace.unwrap().handed);
        let (never, _) = ws_create(&mut rig, None, CreateSpec::default());
        let (unreadable, _) = ws_create(&mut rig, None, CreateSpec::default());
        std::fs::create_dir_all(root.join("ready")).unwrap();
        let (handed, _) = ws_launch_as(&mut rig, None, ws_at(root, "ready"));
        std::fs::create_dir_all(root.join("missing")).unwrap();
        let (missing, _) = ws_launch_as(&mut rig, None, ws_at(root, "missing"));
        let ws_of = |rig: &LocalRig, id: &str| ws_record(rig, id).unwrap().workspace.unwrap();
        assert!(ws_of(&rig, &never).created && !ws_of(&rig, &missing).created);
        // `missing`'s record gone; a row this build can't read under
        // `unreadable`'s workspace id.
        let db = rusqlite::Connection::open(root.join("runtime/workspaces.sqlite")).unwrap();
        db.execute(
            "DELETE FROM workspaces WHERE id=?1",
            [&ws_of(&rig, &missing).id],
        )
        .unwrap();
        db.execute(
            "INSERT INTO workspaces(id, root, path, dev, ino, kind, project, state,
                created_at, last_used, agent_config)
            VALUES(?1, ?2, 'gone', 1, 1, 'created', 'local:\ngone', 'preparing', 1, 1, 1)",
            rusqlite::params![ws_of(&rig, &unreadable).id, root.to_str().unwrap()],
        )
        .unwrap();
        // A new run: what memory held is gone; the start recovers.
        rig.bridge.work.creates.clear();
        rig.bridge.work.preparing.cancel_all();
        rig.bridge.work.pending.clear();
        rig.bridge.work.launches.clear();
        rig.bridge.work.recovered = false;
        rig.bridge.tick(&mut rig.app, &mut rig.sessions, false);
        let never = ws_record(&rig, &never).unwrap().status;
        assert_eq!(never.state, LaunchState::Failed);
        assert_eq!(
            never.detail.as_deref(),
            Some(crate::runtime::host_work::NEVER_READY)
        );
        for id in [&waited, &unreadable] {
            let status = ws_record(&rig, id).unwrap().status;
            assert_eq!(status.state, LaunchState::Failed, "{id}");
            assert_eq!(
                status.detail.as_deref(),
                Some(crate::runtime::host_work::NOT_HANDED),
                "{id}"
            );
        }
        for id in [&handed_create, &handed, &missing] {
            let status = ws_record(&rig, id).unwrap().status;
            assert_eq!(status.state, LaunchState::OutcomeUnknown, "{id}");
            assert_eq!(status.detail, None);
        }
    });
}

/// Review M3: a restart waits only while a preparation's job runs (here a
/// fetch whose transport takes a while): not for a create waiting for its
/// turn.
#[test]
fn ws_a_restart_waits_only_for_a_running_preparation() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let src = tempfile::tempdir().unwrap();
        let url = crate::runtime::workspaces::git_tests::fixture(src.path());
        ws_configure(&mut rig, &ws_repo(&url, "[\"*\"]"));
        assert!(!rig.bridge.creating_workspaces());
        // Waiting for its turn (no pass yet): no wait.
        let (first, _) = ws_create(&mut rig, None, ws_clone("main", None));
        assert!(!rig.bridge.creating_workspaces());
        ws_created(&mut rig, &first).await;
        // A fetch whose transport takes a while: the restart waits.
        let bare = root
            .join("runtime/repos")
            .join(crate::runtime::workspaces::bare_name(
                "example.com/fixture/repo",
            ));
        let script = root.join("slow-ssh.sh");
        std::fs::write(&script, "#!/bin/sh\nsleep 2\nexit 1\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let git = crate::runtime::workspaces::git_tests::fixture_git;
        git(
            &bare,
            &["config", "core.sshCommand", script.to_str().unwrap()],
        );
        git(&bare, &["config", "ssh.variant", "ssh"]);
        ws_configure(&mut rig, &ws_repo("ssh://example.invalid/x.git", "[\"*\"]"));
        let (slow, _) = ws_create(&mut rig, None, ws_clone("main", None));
        rig.until(|r| r.bridge.creating_workspaces()).await;
        ws_created(&mut rig, &slow).await;
        rig.until(|r| !r.bridge.creating_workspaces()).await;
        assert_eq!(
            ws_record(&rig, &slow).unwrap().status.detail.as_deref(),
            Some("its workspace couldn't be created: the ref couldn't be fetched")
        );
    });
}

/// Final review I1 (Atem's reading, for Astation): a `{create}` whose
/// sender's channel closed while its workspace was prepared is handed on
/// over another channel of the same principal open then (its authority
/// there, checked as at a new launch), and isn't fenced; one with no channel
/// at its hand-off waits `starting` and goes once its principal connects
/// again; another principal's channel never takes it.
#[test]
fn ws_a_create_follows_its_sender_to_another_channel() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(&mut rig, "");
        let (phone, tablet) = (ws_phone(), ws_tablet());
        let named = |name: &str| CreateSpec {
            name: Some(name.into()),
            ..CreateSpec::default()
        };
        // Its channel closed during the preparation, another one open.
        ws_channel(&mut rig, "att-ws", &phone);
        let (moved, answer) = ws_create(&mut rig, Some(&phone), named("moved"));
        assert!(answer.is_ok(), "{answer:?}");
        ws_close(&mut rig, "att-ws");
        ws_channel(&mut rig, "att-phone-2", &phone);
        ws_created(&mut rig, &moved).await;
        let handed = rig.bridge.take_remote_launches();
        assert_eq!(handed.len(), 1);
        assert_eq!(handed[0].workspace.dir, root.join("moved"));
        let pending = &rig.bridge.work.pending[&moved];
        assert_eq!(pending.attachment, "att-phone-2");
        assert!(pending.permit.load(Ordering::SeqCst), "not fenced");

        // No channel of its principal at its hand-off: it waits, the
        // tablet's channel never taking it.
        ws_close(&mut rig, "att-phone-2");
        ws_channel(&mut rig, "att-tablet", &tablet);
        let (waits, answer) = ws_create(&mut rig, Some(&phone), named("waits"));
        assert!(answer.is_ok(), "{answer:?}");
        rig.until(|r| {
            r.bridge
                .work
                .creates
                .get(&waits)
                .is_some_and(|c| c.waits_for_sender())
        })
        .await;
        for _ in 0..5 {
            rig.bridge.tick(&mut rig.app, &mut rig.sessions, false);
        }
        assert!(rig.bridge.work.creates.contains_key(&waits), "it waits");
        assert!(!rig.bridge.work.pending.contains_key(&waits));
        assert!(rig.bridge.take_remote_launches().is_empty());
        assert_eq!(
            ws_record(&rig, &waits).unwrap().status.state,
            LaunchState::Starting
        );
        // Its principal connects again: it goes, over that channel.
        ws_channel(&mut rig, "att-phone-3", &phone);
        ws_created(&mut rig, &waits).await;
        let handed = rig.bridge.take_remote_launches();
        assert_eq!(handed.len(), 1);
        assert_eq!(handed[0].workspace.dir, root.join("waits"));
        assert_eq!(rig.bridge.work.pending[&waits].attachment, "att-phone-3");
    });
}

/// Final review I1: a `{create}` whose sender has no channel from its
/// workspace's readiness to its expiry fails then, with its own detail
/// (never `outcome_unknown`); another principal's channel meanwhile takes
/// nothing; its workspace stays, as any created one.
#[test]
fn ws_a_create_whose_sender_never_came_back_fails_at_its_expiry() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(&mut rig, "");
        let (phone, tablet) = (ws_phone(), ws_tablet());
        ws_channel(&mut rig, "att-tablet", &tablet);
        let spec = WorkspaceSpec::Create {
            create: CreateSpec {
                name: Some("late".into()),
                ..CreateSpec::default()
            },
        };
        let (late, answer) = ws_launch_until(
            &mut rig,
            Some(&phone),
            "p",
            spec,
            host_now().wall_ms + 3_000,
        );
        assert!(answer.is_ok(), "{answer:?}");
        rig.until(|r| {
            r.bridge
                .work
                .creates
                .get(&late)
                .is_some_and(|c| c.waits_for_sender())
        })
        .await;
        ws_created(&mut rig, &late).await;
        let status = ws_record(&rig, &late).unwrap().status;
        assert_eq!(status.state, LaunchState::Failed);
        assert_eq!(
            status.detail.as_deref(),
            Some("its sender wasn't connected when its workspace was ready")
        );
        assert!(rig.bridge.take_remote_launches().is_empty());
        assert!(!rig.bridge.work.pending.contains_key(&late));
        assert!(root.join("late").exists(), "its workspace stays");
    });
}

/// Final re-review N1: a `{create}` whose sender is fenced (§H: its control
/// generation raised) while its workspace is prepared, then reconnects on a
/// new channel, never starts: `failed`, its detail saying why, as a launch
/// waiting for its spawn is rejected.
#[test]
fn ws_a_create_whose_sender_was_fenced_meanwhile_fails() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(&mut rig, "");
        let phone = ws_phone();
        ws_channel(&mut rig, "att-ws", &phone);
        let named = CreateSpec {
            name: Some("fenced".into()),
            ..CreateSpec::default()
        };
        let (id, answer) = ws_create(&mut rig, Some(&phone), named);
        assert!(answer.is_ok(), "{answer:?}");
        // Fenced during the preparation (its channel closed with it), then
        // back on a new channel.
        ws_close(&mut rig, "att-ws");
        let accepted = rig.bridge.host.control_gen("member:dev-phone");
        let effects = rig.bridge.host.fence_principal("member:dev-phone", 0);
        rig.bridge.exec(
            effects,
            &mut Cx {
                client: &rig.app.astation_client,
                sessions: &mut rig.sessions,
            },
        );
        assert!(rig.bridge.host.control_gen("member:dev-phone") > accepted);
        ws_channel(&mut rig, "att-phone-2", &phone);
        ws_created(&mut rig, &id).await;
        let status = ws_record(&rig, &id).unwrap().status;
        assert_eq!(status.state, LaunchState::Failed);
        assert_eq!(
            status.detail.as_deref(),
            Some("its sender's control changed while its workspace was prepared")
        );
        assert!(rig.bridge.take_remote_launches().is_empty());
        assert!(!rig.bridge.work.pending.contains_key(&id));
    });
}

/// Final re-review: a `{create}` rebound to a new channel of its sender is
/// compared with that channel's scope: one narrowed meanwhile to
/// `projects` (none holds its workspace) fails the launch, the
/// scope's refusal its detail.
#[test]
fn ws_a_rebound_sender_out_of_scope_fails_its_create() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(&mut rig, "");
        let service = ws_unscoped_service(&mut rig, &["launch", "view"]);
        ws_channel(&mut rig, "att-ws", &service);
        let named = CreateSpec {
            name: Some("proj-a".into()),
            ..CreateSpec::default()
        };
        let (id, answer) = ws_create(&mut rig, Some(&service), named);
        assert!(answer.is_ok(), "{answer:?}");
        // Back on a new channel, its scope narrowed to a project.
        let narrowed = ws_service_as(&["launch", "view"], true);
        ws_close(&mut rig, "att-ws");
        ws_channel(&mut rig, "att-svc-2", &narrowed);
        ws_created(&mut rig, &id).await;
        let status = ws_record(&rig, &id).unwrap().status;
        assert_eq!(status.state, LaunchState::Failed);
        assert_eq!(
            status.detail.as_deref(),
            Some("the workspace's project isn't in the caller's scope")
        );
        assert!(rig.bridge.take_remote_launches().is_empty());
    });
}

/// Final re-review: a `{create}` whose workspace is ready but which can't
/// start before its expiry (here its workspace held by a removal) fails
/// with that said, not "before its workspace was ready".
#[test]
fn ws_a_ready_create_that_expires_waiting_says_so() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(&mut rig, "");
        let spec = WorkspaceSpec::Create {
            create: CreateSpec {
                name: Some("held".into()),
                ..CreateSpec::default()
            },
        };
        let (late, answer) = ws_launch_until(&mut rig, None, "p", spec, host_now().wall_ms + 3_000);
        assert!(answer.is_ok(), "{answer:?}");
        let ws_id = ws_record(&rig, &late).unwrap().workspace.unwrap().id;
        let holds = rig.bridge.workspace_holds();
        holds.hold_for_test(&ws_id, &root.join("held"));
        ws_created(&mut rig, &late).await;
        let status = ws_record(&rig, &late).unwrap().status;
        assert_eq!(status.state, LaunchState::Failed);
        assert_eq!(
            status.detail.as_deref(),
            Some("it expired before it could start")
        );
        assert!(root.join("held").exists(), "its workspace stays");
        holds.release_for_test(&ws_id);
    });
}

/// designs/projects.md §3: a service's `{create}` whose project can't be
/// told once its clone is ready (the project's repos changed meanwhile and
/// the new document isn't read) waits as it does for its sender, and is
/// handed on once the document is; one its project really lost fails.
#[test]
fn ws_a_create_waits_for_its_projects_document() {
    local_test(async |root| {
        const REPO: &str = "example.com/fixture/repo";
        let mut rig = LocalRig::new(root).await;
        let src = tempfile::tempdir().unwrap();
        let url = crate::runtime::workspaces::git_tests::fixture(src.path());
        ws_configure(&mut rig, &ws_repo(&url, "[\"*\"]"));
        let mut log = ws_service_log(&["launch", "view"], true);
        ws_project(&rig, &mut log, "proj-a", &[REPO]);
        ws_pin(&mut rig, &log);
        let station = document_station(&mut rig, root);
        idle(&mut rig, 1).await;
        let service = ws_service_of(&log);
        ws_channel(&mut rig, "att-ws", &service);
        for (n, repos, handed) in [
            (1, &[REPO, "github.com/a/b"][..], true),
            (2, &["github.com/a/b"][..], false),
        ] {
            let create = ws_clone("main", Some(&format!("wait-{n}")));
            let (id, answer) = ws_create(&mut rig, Some(&service), create);
            assert!(answer.is_ok(), "{answer:?}");
            let document = atem_client::project_repos::ReposDocument::build(
                &crate::session_protocol::membership::r9log::project_id("proj-a"),
                repos,
            )
            .unwrap();
            log.set_project_repos("proj-a", &["host"], false, Some(document.repos_hash()));
            ws_carry(&mut rig, &log);
            // Made from a file URL, so the repo key its origin would give
            // is set while a removal's hold keeps it from being handed on.
            let ws_id = ws_record(&rig, &id).unwrap().workspace.unwrap().id;
            let holds = rig.bridge.workspace_holds();
            holds.hold_for_test(&ws_id, &root.join(&ws_id));
            rig.until(|r| !r.bridge.creating_workspaces()).await;
            let create = rig.bridge.work.creates.get_mut(&id).unwrap();
            create.facts_mut().expect("ready").project = Some(REPO.into());
            holds.release_for_test(&ws_id);
            idle(&mut rig, 50).await;
            assert!(rig.bridge.work.creates.contains_key(&id), "it waits");
            station.serve(&document);
            log.add_native(&format!("dev-{n}"), &["view"]);
            ws_carry(&mut rig, &log);
            ws_created(&mut rig, &id).await;
            let status = ws_record(&rig, &id).unwrap().status;
            assert_eq!(status.state == LaunchState::Starting, handed, "{status:?}");
            assert_eq!(rig.bridge.take_remote_launches().len(), handed as usize);
        }
    });
}
