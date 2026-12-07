// `workspace_list`, `workspace_browse` and `workspace_delete` as the bridge
// answers them (designs/agent-workspaces.md §3, "Finding workspaces", §4):
// the host's bounds and the workspaces it knows, each checked on disk and
// read off the pass; one directory's subdirectories, marked; a scoped
// integration's view; a caller allowed no launch. Included beside the
// launch tests (`workspace_bridge_tests.rs`, whose helpers it uses); every
// name here starts with `wr_`.

use atem_client::session::workspace::{
    BrowseEntry, RepoBound, WorkspaceInfo, WorkspaceKind, WorkspaceState as WsState,
};

/// `a`'s request (none: the runtime's own attachment), answered.
fn wr_ask(
    rig: &mut LocalRig,
    a: Option<&Authority>,
    req: hw::Request,
) -> Result<ResultBody, HostWorkError> {
    let (attachment, sender) = match a {
        Some(a) => ("att-ws".to_string(), Sender::Remote(Box::new(a.clone()))),
        None => (rig.bridge.local_attachment().to_string(), Sender::Local),
    };
    rig.bridge.work_request_as(
        &attachment,
        &req,
        sender,
        &mut Cx {
            client: &rig.app.astation_client,
            sessions: &mut rig.sessions,
        },
    )
}

/// `a`'s `workspace_list` with its filters.
fn wr_list(
    rig: &mut LocalRig,
    a: &Authority,
    root: Option<&str>,
    project: Option<&str>,
) -> Result<ResultBody, HostWorkError> {
    let req = hw::Request::WorkspaceList {
        v: 1,
        id: uuid::Uuid::new_v4().to_string(),
        host: rig.bridge.work_host(),
        root: root.map(str::to_string),
        project: project.map(str::to_string),
    };
    wr_ask(rig, Some(a), req)
}

/// `a`'s `workspace_browse` of `{root, path}`.
fn wr_browse(
    rig: &mut LocalRig,
    a: &Authority,
    root: &str,
    path: &str,
) -> Result<ResultBody, HostWorkError> {
    let req = hw::Request::WorkspaceBrowse {
        v: 1,
        id: uuid::Uuid::new_v4().to_string(),
        host: rig.bridge.work_host(),
        root: root.into(),
        path: path.into(),
    };
    wr_ask(rig, Some(a), req)
}

/// A `workspaces` result's workspaces (sorted by id), `more` false.
fn wr_workspaces(answer: Result<ResultBody, HostWorkError>) -> Vec<WorkspaceInfo> {
    match answer {
        Ok(ResultBody::Workspaces {
            workspaces, more, ..
        }) => {
            assert!(!more);
            workspaces
        }
        other => panic!("{other:?}"),
    }
}

/// A `browse` result's entries, `more` false.
fn wr_entries(answer: Result<ResultBody, HostWorkError>) -> Vec<BrowseEntry> {
    match answer {
        Ok(ResultBody::Browse { entries, more, .. }) => {
            assert!(!more);
            entries
        }
        other => panic!("{other:?}"),
    }
}

/// The listed workspaces' paths, sorted.
fn wr_paths(workspaces: &[WorkspaceInfo]) -> Vec<String> {
    let mut paths: Vec<String> = workspaces.iter().map(|w| w.path.clone()).collect();
    paths.sort();
    paths
}

/// `git` in `dir`, as a test's user (it must succeed).
fn wr_git(dir: &Path, args: &[&str]) {
    let ok = std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
        .args(args)
        .output()
        .unwrap()
        .status
        .success();
    assert!(ok, "git {args:?}");
}

/// A native member with `control` whom no profile names.
fn wr_stranger() -> Authority {
    let mut log = TestLog::genesis("acct", &secret("workspaces astation"));
    log.add_host("host", 1, &secret("workspaces host"));
    log.add_native("dev-other", &["control", "view"]);
    Authority::resolve(
        &log.log,
        &Principal::Native {
            device_id: "dev-other".into(),
        },
        None,
        "host",
        1,
        &now(),
        &|_| false,
    )
    .unwrap()
}

/// Spec §4: `workspace_list` answers the host's bounds (its roots as
/// configured, each repo with its ref patterns, never its URL) and the
/// workspaces it knows, each with its project read from its directory and
/// its live sessions; `root` and `project` filter exactly, together when
/// both are named. A record whose directory is gone is retired and left
/// out; one that can't be checked now is left out and kept.
#[test]
fn wr_a_list_answers_the_bounds_and_the_workspaces_it_knows() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(
            &mut rig,
            &[],
            "[[repos]]\nrepo = \"example.com/a/repo\"\nurl = \"file:///nowhere\"\n\
             refs = [\"main\", \"release/*\"]\n",
        );
        let phone = ws_phone();
        let mut ids = HashMap::new();
        for name in ["proj-a", "proj-b"] {
            std::fs::create_dir_all(root.join(name)).unwrap();
            let (_, answer) = ws_launch(&mut rig, &phone, ws_at(root, name));
            assert!(
                matches!(answer, Ok(ResultBody::Launch { .. })),
                "{answer:?}"
            );
            ids.insert(
                name,
                rig.bridge.take_remote_launches()[0].workspace.id.clone(),
            );
        }
        let top = root.to_str().unwrap();
        let answer = wr_list(&mut rig, &phone, None, None).unwrap();
        let ResultBody::Workspaces {
            roots,
            repos,
            workspaces,
            more,
        } = answer
        else {
            panic!("{answer:?}");
        };
        assert_eq!(roots, [top]);
        assert_eq!(
            repos,
            [RepoBound {
                repo: "example.com/a/repo".into(),
                refs: vec!["main".into(), "release/*".into()],
            }]
        );
        assert!(!more);
        // The rig's own session runs in `project` (a local launch there).
        assert_eq!(wr_paths(&workspaces), ["proj-a", "proj-b", "project"]);
        let project = workspaces.iter().find(|w| w.path == "project").unwrap();
        assert_eq!(project.sessions, [rig.sid.to_string()]);
        assert_eq!(project.project, "local:project");
        assert!(workspaces.iter().all(|w| {
            w.root == top
                && w.kind == WorkspaceKind::Existing
                && w.state == WsState::Ready
                && !w.dirty
                && !w.unpushed
                && w.reason.is_none()
        }));
        let a = workspaces.iter().find(|w| w.path == "proj-a").unwrap();
        assert_eq!(
            (a.id.as_str(), a.project.as_str()),
            (ids["proj-a"].as_str(), "local:proj-a")
        );
        assert!(a.sessions.is_empty());
        // Filters: exact, and together.
        let listed = |rig: &mut LocalRig, root: Option<&str>, project: Option<&str>| {
            wr_paths(&wr_workspaces(wr_list(rig, &phone, root, project)))
        };
        assert_eq!(listed(&mut rig, Some(top), None).len(), 3);
        assert!(listed(&mut rig, Some("/elsewhere"), None).is_empty());
        assert!(listed(&mut rig, Some(&format!("{top}/")), None).is_empty());
        assert_eq!(listed(&mut rig, None, Some("local:proj-a")), ["proj-a"]);
        assert_eq!(
            listed(&mut rig, Some(top), Some("local:proj-a")),
            ["proj-a"]
        );
        assert!(listed(&mut rig, Some("/elsewhere"), Some("local:proj-a")).is_empty());
        assert!(listed(&mut rig, None, Some("local:proj")).is_empty());
        // Gone: retired, left out.
        std::fs::remove_dir(root.join("proj-b")).unwrap();
        assert_eq!(listed(&mut rig, None, None), ["proj-a", "project"]);
        let store = |rig: &LocalRig, id: &str| {
            rig.bridge
                .work
                .workspaces
                .as_ref()
                .unwrap()
                .store()
                .by_id(id)
                .unwrap()
                .unwrap()
                .state
        };
        assert_eq!(store(&rig, &ids["proj-b"]), WsState::Deleted);
        // Can't be checked now (others may write it): left out, kept.
        std::fs::set_permissions(root.join("proj-a"), std::fs::Permissions::from_mode(0o777))
            .unwrap();
        assert_eq!(listed(&mut rig, None, None), ["project"]);
        assert_eq!(store(&rig, &ids["proj-a"]), WsState::Ready);
        std::fs::set_permissions(root.join("proj-a"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        assert_eq!(listed(&mut rig, None, None), ["proj-a", "project"]);
    });
}

/// Ruling R7 and the review's stale-record carry: a list reads each
/// directory's project and Git work off the pass, `busy`, "reading the
/// workspaces' projects", until they are read; it shows the directory's
/// project, never the record's, and the record takes the one read. A Git
/// checkout with uncommitted work and a commit on no remote branch shows
/// both; a plain directory neither.
#[test]
fn wr_a_list_reads_each_directory_off_the_pass() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(&mut rig, &[], "");
        let checkout = root.join("proj-g");
        std::fs::create_dir_all(&checkout).unwrap();
        wr_git(&checkout, &["init", "-q"]);
        wr_git(&checkout, &["commit", "-q", "--allow-empty", "-m", "one"]);
        std::fs::write(checkout.join("new.txt"), "uncommitted").unwrap();
        let phone = ws_phone();
        let (_, answer) = ws_launch(&mut rig, &phone, ws_at(root, "proj-g"));
        assert!(
            matches!(answer, Ok(ResultBody::Launch { .. })),
            "{answer:?}"
        );
        let id = rig.bridge.take_remote_launches()[0].workspace.id.clone();
        // A stale key in its record.
        let dir =
            crate::runtime::workspaces::DirId::of(&std::fs::symlink_metadata(&checkout).unwrap());
        let record = |rig: &LocalRig| {
            rig.bridge
                .work
                .workspaces
                .as_ref()
                .unwrap()
                .store()
                .by_id(&id)
                .unwrap()
                .unwrap()
                .project
        };
        rig.bridge
            .work
            .workspaces
            .as_ref()
            .unwrap()
            .store()
            .set_project(dir, "local:stale")
            .unwrap();
        assert_eq!(record(&rig), "local:stale");
        // Nothing read yet, off the pass.
        let facts = rig.bridge.work.facts.get_mut().unwrap();
        *facts = crate::runtime::workspace_launch::DirFactsCache::new();
        facts.inline = false;
        assert_eq!(
            wr_list(&mut rig, &phone, None, None).unwrap_err(),
            ws_refused("busy", "reading the workspaces' projects")
        );
        let mut workspaces = Vec::new();
        ws_until(&mut rig, |rig| match wr_list(rig, &phone, None, None) {
            Ok(answer) => {
                workspaces = wr_workspaces(Ok(answer));
                true
            }
            Err(e) if e == ws_refused("busy", "reading the workspaces' projects") => false,
            Err(e) => panic!("{e:?}"),
        })
        .await;
        let g = workspaces.iter().find(|w| w.path == "proj-g").unwrap();
        assert_eq!(g.project, "local:proj-g");
        assert!(g.dirty && g.unpushed && g.reason.is_none(), "{g:?}");
        let plain = workspaces.iter().find(|w| w.path == "project").unwrap();
        assert!(!plain.dirty && !plain.unpushed);
        // The record took the key read.
        rig.bridge.tick(&mut rig.app, &mut rig.sessions, false);
        assert_eq!(record(&rig), "local:proj-g");
        // Committed: no uncommitted work; still on no remote branch.
        wr_git(&checkout, &["add", "new.txt"]);
        wr_git(&checkout, &["commit", "-q", "-m", "two"]);
        *rig.bridge.work.facts.get_mut().unwrap() =
            crate::runtime::workspace_launch::DirFactsCache::new();
        let workspaces = wr_workspaces(wr_list(&mut rig, &phone, None, Some("local:proj-g")));
        assert_eq!((workspaces[0].dirty, workspaces[0].unpushed), (false, true));
    });
}

/// Spec §4: listing and browsing need what launching needs: a caller
/// allowed to launch no profile is `forbidden`, with its fixed detail.
#[test]
fn wr_a_caller_who_may_launch_no_profile_is_refused() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(&mut rig, &[], "");
        let stranger = wr_stranger();
        let refused = ws_refused("forbidden", "the caller may launch no profile");
        assert_eq!(
            wr_list(&mut rig, &stranger, None, None).unwrap_err(),
            refused
        );
        let top = root.to_str().unwrap().to_string();
        assert_eq!(
            wr_browse(&mut rig, &stranger, &top, "").unwrap_err(),
            refused
        );
        // `workspace_delete` waits for created workspaces (Stage 2).
        let req = hw::Request::WorkspaceDelete {
            v: 1,
            id: uuid::Uuid::new_v4().to_string(),
            host: rig.bridge.work_host(),
            request_id: uuid::Uuid::new_v4().to_string(),
            workspace_id: "ws-abcdefgh2345".into(),
            discard: None,
        };
        assert_eq!(
            wr_ask(&mut rig, Some(&ws_phone()), req).unwrap_err(),
            ws_refused("busy", "deleting workspaces isn't available yet")
        );
    });
}

/// Spec §4: `workspace_browse` lists a directory's subdirectories by name,
/// each a Git checkout with its project key or not, the workspace it is
/// and whether a session runs there; hidden directories and files are left
/// out. A path that is a file, missing, or under no root is `forbidden`
/// with its fixed detail.
#[test]
fn wr_a_browse_marks_checkouts_workspaces_and_sessions() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(&mut rig, &[], "");
        let phone = ws_phone();
        std::fs::create_dir_all(root.join("proj-a/inner")).unwrap();
        std::fs::create_dir_all(root.join("proj-g")).unwrap();
        wr_git(&root.join("proj-g"), &["init", "-q"]);
        std::fs::create_dir_all(root.join(".hidden")).unwrap();
        std::fs::write(root.join("notes.txt"), "a file").unwrap();
        let (_, answer) = ws_launch(&mut rig, &phone, ws_at(root, "proj-a"));
        assert!(
            matches!(answer, Ok(ResultBody::Launch { .. })),
            "{answer:?}"
        );
        let a = rig.bridge.take_remote_launches()[0].workspace.id.clone();
        let top = root.to_str().unwrap().to_string();
        let entries = wr_entries(wr_browse(&mut rig, &phone, &top, ""));
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert!(names.windows(2).all(|pair| pair[0] < pair[1]), "{names:?}");
        assert!(!names.contains(&".hidden") && !names.contains(&"notes.txt"));
        let entry = |name: &str| entries.iter().find(|e| e.name == name).unwrap().clone();
        let project = entry("project");
        assert!(project.in_use && !project.git);
        assert_eq!(
            project.workspace_id,
            rig.sessions[&rig.sid].workspace_id.clone()
        );
        let proj_a = entry("proj-a");
        assert_eq!(proj_a.workspace_id.as_deref(), Some(a.as_str()));
        assert!(!proj_a.in_use && !proj_a.git && proj_a.project.is_none());
        let proj_g = entry("proj-g");
        assert_eq!(proj_g.project.as_deref(), Some("local:proj-g"));
        assert!(proj_g.git && proj_g.workspace_id.is_none() && !proj_g.in_use);
        // One level down.
        let inner = wr_entries(wr_browse(&mut rig, &phone, &top, "proj-a"));
        assert_eq!(
            inner.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
            ["inner"]
        );
        for (rp, detail) in [
            ((top.as_str(), "notes.txt"), "not a directory"),
            ((top.as_str(), "missing"), "no such directory"),
            (("/elsewhere", ""), "not a workspace root"),
        ] {
            assert_eq!(
                wr_browse(&mut rig, &phone, rp.0, rp.1).unwrap_err(),
                ws_refused("forbidden", detail),
                "{rp:?}"
            );
        }
    });
}

/// Ruling R7 for browsing: the directory is read off the pass, `busy`,
/// "reading the directory", while it is; asked again, the browse answers.
#[test]
fn wr_a_browse_reads_its_directory_off_the_pass() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(&mut rig, &[], "");
        let phone = ws_phone();
        rig.bridge.work.browses.inline = false;
        let top = root.to_str().unwrap().to_string();
        assert_eq!(
            wr_browse(&mut rig, &phone, &top, "").unwrap_err(),
            ws_refused("busy", "reading the directory")
        );
        let dir = crate::runtime::workspaces::DirId::of(&std::fs::symlink_metadata(root).unwrap());
        assert!(rig.bridge.work.browses.scanning(&dir));
        let mut names = Vec::new();
        ws_until(&mut rig, |rig| match wr_browse(rig, &phone, &top, "") {
            Ok(answer) => {
                names = wr_entries(Ok(answer)).into_iter().map(|e| e.name).collect();
                true
            }
            Err(e) if e == ws_refused("busy", "reading the directory") => false,
            Err(e) => panic!("{e:?}"),
        })
        .await;
        assert!(names.contains(&"project".to_string()), "{names:?}");
    });
}

/// Spec §2, "An integration": a service scoped to `projects` lists and
/// browses only what its scope holds (`busy` while the comparison is
/// pending): the workspaces of its project, with only the sessions it may
/// see; in a browse, only the Git checkouts of its project (a plain
/// directory has no project key, so it is in no scope).
#[test]
fn wr_a_scoped_service_lists_and_browses_only_its_projects() {
    use crate::runtime::project_scope::{CredAgentHasher, ProjectScopes};
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(&mut rig, &["service:svc-proj"], "");
        for name in ["proj-a", "proj-b"] {
            std::fs::create_dir_all(root.join(name)).unwrap();
            wr_git(&root.join(name), &["init", "-q"]);
        }
        std::fs::create_dir_all(root.join("proj-c")).unwrap();
        let phone = ws_phone();
        for name in ["proj-a", "proj-b", "proj-c"] {
            let (_, answer) = ws_launch(&mut rig, &phone, ws_at(root, name));
            assert!(
                matches!(answer, Ok(ResultBody::Launch { .. })),
                "{answer:?}"
            );
        }
        rig.bridge.take_remote_launches();
        let service = ws_scoped_service(&mut rig, &["launch", "view"]);
        // Every project here hashed (local:proj-a in the scope).
        let agent = ws_table();
        agent.table.lock().unwrap().extend([
            (
                ("local:proj-c".into(), WS_KID.into()),
                format!("h1.{WS_KID}.{}", "3".repeat(64)),
            ),
            (
                ("local:project".into(), WS_KID.into()),
                format!("h1.{WS_KID}.{}", "4".repeat(64)),
            ),
        ]);
        rig.bridge.projects = ProjectScopes::new(Arc::new(CredAgentHasher {
            agent,
            astation_id: "astation-test".into(),
        }));
        let sid = ws_session(&mut rig, &root.join("proj-a")).await;
        let comparing = ws_refused(
            "busy",
            "the projects are being compared with the caller's scope",
        );
        assert_eq!(
            wr_list(&mut rig, &service, None, None).unwrap_err(),
            comparing
        );
        let top = root.to_str().unwrap().to_string();
        assert_eq!(
            wr_browse(&mut rig, &service, &top, "").unwrap_err(),
            comparing
        );
        let keys: Vec<String> = [
            "local:proj-a",
            "local:proj-b",
            "local:proj-c",
            "local:project",
        ]
        .iter()
        .map(|p| crate::runtime::project_scope::task_project_key(p))
        .collect();
        rig.until(|r| {
            keys.iter()
                .all(|k| r.bridge.projects.matches(k, WS_PROJECT).is_some())
                && r.bridge.projects.matches(sid.as_str(), WS_PROJECT) == Some(true)
        })
        .await;
        let workspaces = wr_workspaces(wr_list(&mut rig, &service, None, None));
        assert_eq!(wr_paths(&workspaces), ["proj-a"]);
        assert_eq!(workspaces[0].sessions, [sid.to_string()]);
        // The phone (unscoped) sees them all, and every session.
        let all = wr_workspaces(wr_list(&mut rig, &phone, None, None));
        assert_eq!(wr_paths(&all), ["proj-a", "proj-b", "proj-c", "project"]);
        let entries = wr_entries(wr_browse(&mut rig, &service, &top, ""));
        assert_eq!(
            entries
                .iter()
                .map(|e| (e.name.as_str(), e.in_use))
                .collect::<Vec<_>>(),
            [("proj-a", true)]
        );
        let entries = wr_entries(wr_browse(&mut rig, &phone, &top, ""));
        assert!(entries.iter().any(|e| e.name == "proj-c"));
    });
}

/// Review carry 5: the one `paths` entry of a launch route that can't be
/// read now (a directory on its way this user can't search) may be read
/// later: a local launch on message waits, never refused for good.
#[test]
fn wr_a_route_path_that_cannot_be_read_now_waits() {
    local_test(async |root| {
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let mut rig = LocalRig::new(root).await;
        ws_configure(
            &mut rig,
            &[],
            "[[profiles]]\nid = \"q\"\nrevision = 1\nlabel = \"q\"\nprovider = \"claude\"\n\
             principals = [\"member:owner\"]\n[[routes]]\nid = \"q\"\nrevision = 1\n\
             profile_id = \"q\"\nprincipals = [\"local\"]\npaths = [\"locked/sub\"]\n\
             launch = \"on_message\"\n",
        );
        std::fs::create_dir_all(root.join("locked/sub")).unwrap();
        let route = rig.bridge.work.config.route("q").unwrap().clone();
        std::fs::set_permissions(root.join("locked"), std::fs::Permissions::from_mode(0o000))
            .unwrap();
        let waits = rig.bridge.local_launch_workspace(None, &route);
        std::fs::set_permissions(root.join("locked"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        assert_eq!(
            waits.unwrap_err(),
            workspace_bridge::LaunchWorkspaceError::Unavailable(
                "the workspace can't be checked now"
            )
        );
        let ready = rig.bridge.local_launch_workspace(None, &route).unwrap();
        assert_eq!(ready.dir, root.join("locked/sub"));
    });
}
