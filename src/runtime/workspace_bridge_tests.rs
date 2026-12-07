// Launches into workspaces and routes by workspace
// (designs/agent-workspaces.md §5, §6), as the bridge answers them: a
// `host_launch` names its workspace (`{root, path}` or a recorded `{id}`),
// resolved on disk with its project read from the directory and checked
// again at the spawn boundary; a route reaches its profile's sessions in any
// workspace under the roots, or under its `paths`; a local launch inside a
// root belongs to that workspace. Included in `host_work_bridge.rs`'s
// `local_tests` (the rig); every name here starts with `ws_`.

use crate::runtime::adopt::SpawnWorkspace;
use crate::runtime::collab::SendWorkspace;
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
/// profile `p` for the owner and the phone (and `extra` principals), its
/// route `r` for `local`, and `routes` after it.
fn ws_configure(rig: &mut LocalRig, extra: &[&str], routes: &str) {
    let mut principals = vec!["member:owner", "member:dev-phone"];
    principals.extend_from_slice(extra);
    let text = format!(
        "{head}[collab]\nsend = true\n[[profiles]]\nid = \"p\"\nrevision = 1\nlabel = \"p\"\n\
         provider = \"claude\"\nprincipals = {principals:?}\n[[routes]]\nid = \"r\"\n\
         revision = 1\nprofile_id = \"p\"\nprincipals = [\"local\"]\n{routes}",
        head = rig_toml_head(&rig.root),
    );
    let path = rig.root.join("runtime.toml");
    std::fs::write(&path, text).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    rig.bridge.work.config = Config::load(&rig.root).unwrap();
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
    let request_id = uuid::Uuid::new_v4().to_string();
    let req = hw::Request::Launch {
        v: 1,
        id: uuid::Uuid::new_v4().to_string(),
        host: rig.bridge.work_host(),
        request_id: request_id.clone(),
        profile_id: "p".into(),
        profile_revision: 1,
        expires_at: host_now().wall_ms + 60_000,
        workspace,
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
        detail: Some(detail),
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
    let (mut request, _) = launch.profile.launch_in(
        &launch.workspace.dir,
        launch.session_id.clone(),
        launch.process_gen.clone(),
        launch.workspace.no_repo_config,
    )?;
    request.workspace = Some(SpawnWorkspace::of(&launch.workspace));
    request.rows = 24;
    request.cols = 80;
    let result = launcher
        .spawn_guarded(
            request.clone(),
            ws_env(rig, request.session_id.as_str()),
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
/// root that isn't configured, a symlinked or missing path and `{create}`
/// (not built yet) are refused, each with its own fixed detail, nothing
/// reserved.
#[test]
fn ws_a_launch_runs_in_its_workspace_and_takes_its_project() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(&mut rig, &[], "");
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
            (ws.root.as_str(), ws.path.as_str(), ws.project.as_str()),
            (root.to_str().unwrap(), "proj-a", "local:proj-a")
        );
        assert!(!ws.no_repo_config, "an existing directory: its own config");
        let record = rig.bridge.work.store.as_ref().unwrap().launch(&id).unwrap();
        assert_eq!(
            record.unwrap().workspace,
            Some(crate::runtime::host_work::LaunchedWorkspace {
                id: ws.id.clone(),
                project: "local:proj-a".into(),
            })
        );

        let sid = ws_spawn(&mut rig, &handed[0]).await.unwrap();
        let session = &rig.sessions[&sid];
        assert_eq!(session.cwd, root.join("proj-a"));
        assert_eq!(session.workspace_id.as_deref(), Some(ws.id.as_str()));
        assert_eq!(
            rig.bridge.projects.key_of(sid.as_str()),
            Some("local:proj-a")
        );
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
            (
                WorkspaceSpec::Create {
                    create: CreateSpec::default(),
                },
                ws_refused("busy", "creating workspaces isn't available yet"),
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
            v: 1,
            id: uuid::Uuid::new_v4().to_string(),
            host: rig.bridge.work_host(),
            request_id: "6ba7b810-9dad-41d1-80b4-00c04fd430c8".into(),
            profile_id: "p".into(),
            profile_revision: 1,
            expires_at: host_now().wall_ms + 60_000,
            workspace,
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
/// in its place, fences the launch, nothing started; v1's refusal.
#[test]
fn ws_the_guard_refuses_a_workspace_that_changed() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(&mut rig, &[], "");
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
        assert_eq!(error.to_string(), "remote launch authorization changed");
        // proj-c: another directory in its place (the same path, another
        // identity).
        std::fs::rename(root.join("proj-c"), root.join("proj-c-old")).unwrap();
        std::fs::create_dir_all(root.join("proj-c")).unwrap();
        assert!(!(handed[1].guard)());
        assert!(ws_spawn(&mut rig, &handed[1]).await.is_err());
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

/// Spec §2, "An integration": a service scoped to `projects` launches only
/// into a workspace whose project its scope holds: `busy` while that
/// comparison is pending (the project kept hashed from then on), then
/// `forbidden` out of scope and a launch in scope. The phone (unscoped)
/// launches anywhere at once.
#[test]
fn ws_a_scoped_service_launches_only_into_its_projects() {
    use crate::runtime::project_scope::{CredAgentHasher, ProjectScopes, TableAgent};
    use crate::session_protocol::membership::{HostPin, MembershipHost};
    const KID: &str = "0a0b0c0d";
    const PROJECT: &str =
        "h1.0a0b0c0d.1111111111111111111111111111111111111111111111111111111111111111";
    const OTHER: &str =
        "h1.0a0b0c0d.2222222222222222222222222222222222222222222222222222222222222222";
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(&mut rig, &["service:svc-proj"], "");
        for name in ["proj-a", "proj-b"] {
            std::fs::create_dir_all(root.join(name)).unwrap();
        }
        let mut log = TestLog::genesis("acct", &secret("workspaces astation"));
        log.add_host("host", 1, &secret("workspaces host"));
        log.add_native("dev-phone", &["control", "view"]);
        log.add_service_projects(
            "svc-proj",
            &["host"],
            Some(&[PROJECT]),
            None,
            &["launch", "view"],
            now().wall_ms + 3_600_000,
        );
        let pairing = crate::profile::Sources::in_dir(&root.join("profile"))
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
        let agent = TableAgent::new(true);
        agent.table.lock().unwrap().extend([
            (("local:proj-a".into(), KID.into()), PROJECT.into()),
            (("local:proj-b".into(), KID.into()), OTHER.into()),
        ]);
        rig.bridge.projects = ProjectScopes::new(Arc::new(CredAgentHasher {
            agent: agent.clone(),
            astation_id: "astation-test".into(),
        }));
        let service = Authority::resolve(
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
        .unwrap();
        let pending = ws_refused(
            "busy",
            "the workspace's project is being compared with the caller's scope",
        );
        for (name, entry) in [("proj-b", OTHER), ("proj-a", PROJECT)] {
            let (_, first) = ws_launch(&mut rig, &service, ws_at(root, name));
            assert_eq!(first.unwrap_err(), pending, "{name}");
            let key = crate::runtime::project_scope::task_project_key(&format!("local:{name}"));
            rig.until(|r| r.bridge.projects.matches(&key, entry).is_some())
                .await;
        }
        let (_, out) = ws_launch(&mut rig, &service, ws_at(root, "proj-b"));
        assert_eq!(
            out.unwrap_err(),
            ws_refused(
                "forbidden",
                "the workspace's project isn't in the caller's scope"
            )
        );
        let (_, inside) = ws_launch(&mut rig, &service, ws_at(root, "proj-a"));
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
                .map(|l| l.workspace.project.as_str())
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
            &[],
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
            rig.bridge.projects.key_of(outside.as_str()),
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
        // route takes (`work_route_allowed`, which `work_enqueue` and every
        // later check run).
        let host = rig.bridge.work_host();
        let mut record = WorkRecord {
            principal: "local".into(),
            attachment_owner: Sender::Local.owner(),
            control_gen: rig.bridge.host.control_gen("local"),
            route_id: "r".into(),
            route_revision: 1,
            profile_id: "p".into(),
            profile_revision: 1,
            project: "local:proj-a".into(),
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
            authorization_expires_at: None,
            message: None,
            delegated: None,
            deadline_passed: false,
            cancel_id: None,
            list_stop: None,
        };
        assert!(rig.bridge.work_route_allowed(&record, &Sender::Local));
        record.project = "local:proj-ab".into();
        assert!(!rig.bridge.work_route_allowed(&record, &Sender::Local));
        // A root no longer configured: none of its sessions is reached.
        rig.bridge.work.config.workspaces.roots = vec![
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

/// `host::local_workspace`: what a local launch in a directory belongs to
/// (the workspace under a root, recorded once; none outside every root or
/// under a hidden component).
#[test]
fn ws_a_local_launch_belongs_to_the_workspace_it_is_in() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(&mut rig, &[], "");
        let state = root.join("runtime");
        let at = |cwd: &Path| {
            std::fs::create_dir_all(cwd).unwrap();
            crate::runtime::host_work::local_workspace(root, &state, cwd)
        };
        let inside = at(&root.join("team/app")).unwrap();
        assert_eq!(
            (inside.path.as_str(), inside.project.as_str()),
            ("team/app", "local:app")
        );
        assert_eq!(at(&root.join("team/app")).unwrap().id, inside.id);
        assert!(at(&root.join(".hidden/app")).is_none());
        let outside = tempfile::tempdir().unwrap();
        assert!(at(&outside.path().canonicalize().unwrap()).is_none());
        drop(rig);
    });
}

/// Spec §6, launch on message: a send's `--launch` runs in the workspace it
/// names (`--workspace ws-…`, or `--path <root>/<path>`), which must be one
/// the route reaches; with neither, a route with one `paths` entry uses it,
/// any other refuses the send (`--launch needs --workspace, --path or
/// --create`); `--create` waits for created workspaces.
#[test]
fn ws_a_launch_on_message_needs_a_workspace() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        for name in ["launch-a", "launch-b"] {
            std::fs::create_dir_all(root.join(name)).unwrap();
        }
        ws_configure(
            &mut rig,
            &[],
            "[[profiles]]\nid = \"q\"\nrevision = 1\nlabel = \"q\"\nprovider = \"claude\"\n\
             principals = [\"member:owner\"]\n[[routes]]\nid = \"q\"\nrevision = 1\n\
             profile_id = \"q\"\nprincipals = [\"local\"]\npaths = [\"launch-a\", \"launch-b\"]\n\
             launch = \"on_message\"\n",
        );
        let send = |rig: &mut LocalRig, workspace: Option<SendWorkspace>| {
            let message = select_message(rig, "atem:atem-host/q");
            let origin = origin_of(rig);
            rig.bridge
                .collab_accept(
                    "atem-host",
                    &message,
                    &origin,
                    (true, workspace.as_ref()),
                    &rig.sessions,
                    None,
                )
                .map(|()| message)
        };
        // Neither: two `paths` entries name no one workspace.
        let error = send(&mut rig, None).unwrap_err();
        assert_eq!(
            error.to_string(),
            "--launch needs --workspace, --path or --create"
        );
        assert_eq!(rows(&rig, "launches"), 0);
        // `--path`: the directory under the root.
        send(&mut rig, Some(SendWorkspace::Path(root.join("launch-a")))).unwrap();
        assert_eq!(rows(&rig, "launches"), 1);
        let launched = rig.bridge.work.launches.back().unwrap().workspace.clone();
        assert_eq!(launched.dir, root.join("launch-a"));
        // `--workspace`: a recorded one (another route's launch would
        // share the pending one: a new message after it started).
        rig.bridge.work.launches.clear();
        rig.bridge.work.pending.clear();
        let id = crate::runtime::host_work::local_workspace(
            root,
            &root.join("runtime"),
            &root.join("launch-b"),
        )
        .unwrap()
        .id;
        send(&mut rig, Some(SendWorkspace::Id(id.clone()))).unwrap();
        assert_eq!(rig.bridge.work.launches.back().unwrap().workspace.id, id);
        rig.bridge.work.launches.clear();
        rig.bridge.work.pending.clear();
        // Refused: a workspace the route doesn't reach, a path under no
        // root, `--create`.
        let error = send(&mut rig, Some(SendWorkspace::Path(root.join("project")))).unwrap_err();
        assert!(
            error
                .to_string()
                .starts_with("the launch's workspace: not a workspace route `q` reaches"),
            "{error}"
        );
        let outside = tempfile::tempdir().unwrap();
        let error = send(&mut rig, Some(SendWorkspace::Path(outside.path().into()))).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("names no directory under a workspace root"),
            "{error}"
        );
        let error = send(
            &mut rig,
            Some(SendWorkspace::Create {
                repo: None,
                git_ref: None,
                branch: None,
            }),
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "creating workspaces isn't available yet");
        // Each a refusal for good (its context publication not tried again).
        for detail in [
            "--launch needs --workspace, --path or --create",
            "creating workspaces isn't available yet",
            "the launch's workspace: not a workspace route `q` reaches (its `paths`)",
        ] {
            assert!(workspace_bridge::launch_refused(detail), "{detail}");
        }
        // One `paths` entry: the send names none and launches there.
        let text = std::fs::read_to_string(root.join("runtime.toml"))
            .unwrap()
            .replace(
                "paths = [\"launch-a\", \"launch-b\"]",
                "paths = [\"launch-b\"]",
            );
        std::fs::write(root.join("runtime.toml"), text).unwrap();
        rig.bridge.work.config = Config::load(root).unwrap();
        send(&mut rig, None).unwrap();
        assert_eq!(
            rig.bridge.work.launches.back().unwrap().workspace.dir,
            root.join("launch-b")
        );
    });
}

/// `atem message send`'s workspace flags go with `--launch` only and are
/// read for their form before anything resolves.
#[test]
fn ws_a_send_checks_its_workspace_flags() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let mut request = send_request(&["atem:atem-host/r"]);
        request.workspace = Some(SendWorkspace::Id("ws-x".into()));
        let send = |rig: &mut LocalRig, request: crate::runtime::collab::SendRequest| {
            let sid = rig.sid.clone();
            rig.bridge
                .collab_send("atem-host", &sid, request, &rig.sessions)
                .unwrap_err()
                .to_string()
        };
        assert_eq!(
            send(&mut rig, request.clone()),
            "--workspace, --path and --create go with --launch"
        );
        request.launch = true;
        assert!(send(&mut rig, request.clone()).starts_with("--workspace takes a workspace id"));
        request.workspace = Some(SendWorkspace::Path("relative".into()));
        assert!(send(&mut rig, request.clone()).starts_with("--path takes an absolute"));
        request.workspace = Some(SendWorkspace::Create {
            repo: None,
            git_ref: None,
            branch: None,
        });
        assert_eq!(
            send(&mut rig, request),
            "creating workspaces isn't available yet"
        );
    });
}
