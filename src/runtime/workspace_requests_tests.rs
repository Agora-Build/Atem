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

/// A service `svc-proj` scoped to `projects` (keyed hashes under
/// [`WS_KID`], the kid `ws_scoped_service`'s pinned list names) with `ops`.
fn wr_scoped(ops: &[&str], projects: &[&str]) -> Authority {
    let mut log = TestLog::genesis("acct", &secret("workspaces astation"));
    log.add_host("host", 1, &secret("workspaces host"));
    log.add_service_projects(
        "svc-proj",
        &["host"],
        Some(projects),
        None,
        ops,
        now().wall_ms + 3_600_000,
    );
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

/// A keyed hash of the tests' own under [`WS_KID`].
fn wr_hash(i: usize) -> String {
    format!("h1.{WS_KID}.{i:064x}")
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
        // Gone: retired, left out (read again: a list once answered is
        // kept for its retries).
        std::fs::remove_dir(root.join("proj-b")).unwrap();
        rig.bridge.work.lists.forget();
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
        rig.bridge.work.lists.forget();
        assert_eq!(listed(&mut rig, None, None), ["project"]);
        assert_eq!(store(&rig, &ids["proj-a"]), WsState::Ready);
        std::fs::set_permissions(root.join("proj-a"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        rig.bridge.work.lists.forget();
        assert_eq!(listed(&mut rig, None, None), ["proj-a", "project"]);
    });
}

/// Ruling R7 and the review's I1: one ask starts a list's read, and the
/// runtime's pass drives it to its end with no other ask (each record
/// checked and its directory's project read off the pass, then the chosen
/// rows' Git work): `busy`, "reading the workspaces' projects", until then;
/// the next ask gets the answer. It shows the directory's project, never
/// the record's, and the record takes the one read. A Git checkout with
/// uncommitted work and a commit on no remote branch shows both; a plain
/// directory neither.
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
        // One ask; then only the pass.
        rig.bridge.work.lists.forget();
        rig.bridge.work.lists.inline = false;
        assert_eq!(
            wr_list(&mut rig, &phone, None, None).unwrap_err(),
            ws_refused("busy", "reading the workspaces' projects")
        );
        let caller = Sender::Remote(Box::new(phone.clone())).name();
        rig.until(|r| r.bridge.work.lists.done(&caller, None, None))
            .await;
        let workspaces = wr_workspaces(wr_list(&mut rig, &phone, None, None));
        let g = workspaces.iter().find(|w| w.path == "proj-g").unwrap();
        assert_eq!(g.project, "local:proj-g");
        assert!(g.dirty && g.unpushed && g.reason.is_none(), "{g:?}");
        let plain = workspaces.iter().find(|w| w.path == "project").unwrap();
        assert!(!plain.dirty && !plain.unpushed);
        // The record took the key read.
        assert_eq!(record(&rig), "local:proj-g");
        // Committed: no uncommitted work; still on no remote branch.
        wr_git(&checkout, &["add", "new.txt"]);
        wr_git(&checkout, &["commit", "-q", "-m", "two"]);
        rig.bridge.work.lists.forget();
        rig.bridge.work.lists.inline = true;
        let workspaces = wr_workspaces(wr_list(&mut rig, &phone, None, Some("local:proj-g")));
        assert_eq!((workspaces[0].dirty, workspaces[0].unpushed), (false, true));
    });
}

/// Review I1: with more than 256 records, one ask and no other until the
/// pass has read them (no polling): the next ask gets the 256 most
/// recently used, sorted by id, `more` set; a caller scoped to `projects`
/// over those 300 records gets its few, from one ask too, while the pass
/// makes their hashes.
#[test]
fn wr_a_list_of_many_records_answers_after_one_ask() {
    use crate::runtime::project_scope::{CredAgentHasher, ProjectScopes};
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(&mut rig, &["service:svc-proj"], "");
        let roots = rig.bridge.work_roots().unwrap();
        let top = root.to_str().unwrap().to_string();
        for i in 0..300 {
            let name = format!("d{i:03}");
            std::fs::create_dir_all(root.join(&name)).unwrap();
            let at = roots
                .existing(&RootPath {
                    root: top.clone(),
                    path: name.clone(),
                })
                .unwrap();
            rig.bridge
                .workspace_db()
                .unwrap()
                .store()
                .record_existing(
                    &roots,
                    &at,
                    Some(&format!("local:{name}")),
                    1_000 + i as u64,
                )
                .unwrap();
        }
        let phone = ws_phone();
        rig.bridge.work.lists.forget();
        rig.bridge.work.lists.inline = false;
        let mut asks = 0;
        let mut ask = |rig: &mut LocalRig, a: &Authority| {
            asks += 1;
            wr_list(rig, a, None, None)
        };
        assert_eq!(
            ask(&mut rig, &phone).unwrap_err(),
            ws_refused("busy", "reading the workspaces' projects")
        );
        let caller = Sender::Remote(Box::new(phone.clone())).name();
        rig.until(|r| r.bridge.work.lists.done(&caller, None, None))
            .await;
        let Ok(ResultBody::Workspaces {
            workspaces, more, ..
        }) = ask(&mut rig, &phone)
        else {
            panic!("a workspaces result");
        };
        assert_eq!(workspaces.len(), 256);
        assert!(more);
        // The most recently used: the rig's own (used now), then d299 down.
        let mut paths = wr_paths(&workspaces);
        paths.sort();
        assert!(paths.contains(&"project".to_string()));
        assert!(paths.contains(&"d299".to_string()) && paths.contains(&"d045".to_string()));
        assert!(!paths.contains(&"d044".to_string()));
        assert!(workspaces.windows(2).all(|w| w[0].id < w[1].id));
        // A scoped caller over the same 300: its five.
        let service = ws_scoped_service(&mut rig, &["launch", "view"]);
        let agent = ws_table();
        let hash = wr_hash;
        {
            let mut table = agent.table.lock().unwrap();
            for i in 0..300 {
                table.insert((format!("local:d{i:03}"), WS_KID.into()), hash(i + 10));
            }
            table.insert(("local:project".into(), WS_KID.into()), hash(9));
        }
        rig.bridge.projects = ProjectScopes::new(Arc::new(CredAgentHasher {
            agent,
            astation_id: "astation-test".into(),
        }));
        // Its scope: five of these.
        drop(service);
        let five: Vec<String> = (0..5).map(|i| hash(i + 10)).collect();
        let five: Vec<&str> = five.iter().map(String::as_str).collect();
        let service = wr_scoped(&["launch", "view"], &five);
        let first = ask(&mut rig, &service).unwrap_err();
        assert!(
            first == ws_refused("busy", "reading the workspaces' projects")
                || first
                    == ws_refused(
                        "busy",
                        "the projects are being compared with the caller's scope"
                    ),
            "{first:?}"
        );
        let caller = Sender::Remote(Box::new(service.clone())).name();
        rig.until(|r| r.bridge.work.lists.done(&caller, None, None))
            .await;
        let mine = wr_workspaces(ask(&mut rig, &service));
        assert_eq!(wr_paths(&mine), ["d000", "d001", "d002", "d003", "d004"]);
        assert_eq!(asks, 4);
    });
}

/// Spec §4: listing and browsing need what launching needs: a caller
/// allowed to launch no profile is `forbidden`, with its fixed detail
/// (deleting doesn't: the `view` op).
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
        // `workspace_delete` is in the `view` op: launching nothing, the
        // caller is still answered (no such workspace).
        let req = hw::Request::WorkspaceDelete {
            v: 1,
            id: uuid::Uuid::new_v4().to_string(),
            host: rig.bridge.work_host(),
            request_id: uuid::Uuid::new_v4().to_string(),
            workspace_id: "ws-abcdefgh2345".into(),
            discard: None,
        };
        assert_eq!(
            wr_ask(&mut rig, Some(&stranger), req).unwrap_err(),
            ws_refused("forbidden", "no such workspace")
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

/// Spec §2, "An integration", and the review's I2 and M1: a service
/// scoped to `projects` lists and browses only what its scope holds
/// (`busy` while a comparison is pending), by the key a launch there takes:
/// the workspaces of its projects, with only the sessions it may see; the
/// repos whose key its scope holds (the roots, the host's bounds, to every
/// launcher); in a browse, the checkouts and plain directories
/// (`local:<name>`) of its projects. A `project` filter never tells whether
/// a project out of its scope exists: the same answers for one that does
/// and one that doesn't, pending or not.
#[test]
fn wr_a_scoped_service_lists_and_browses_only_its_projects() {
    use crate::runtime::project_scope::{CredAgentHasher, ProjectScopes};
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(
            &mut rig,
            &["service:svc-proj"],
            "[[repos]]\nrepo = \"example.com/a/in\"\nurl = \"file:///nowhere\"\n\
             [[repos]]\nrepo = \"example.com/a/out\"\nurl = \"file:///nowhere\"\n",
        );
        for name in ["proj-a", "proj-b"] {
            std::fs::create_dir_all(root.join(name)).unwrap();
            wr_git(&root.join(name), &["init", "-q"]);
        }
        for name in ["proj-c", "plain-in"] {
            std::fs::create_dir_all(root.join(name)).unwrap();
        }
        let phone = ws_phone();
        for name in ["proj-a", "proj-b", "proj-c"] {
            let (_, answer) = ws_launch(&mut rig, &phone, ws_at(root, name));
            assert!(
                matches!(answer, Ok(ResultBody::Launch { .. })),
                "{answer:?}"
            );
        }
        rig.bridge.take_remote_launches();
        // The pinned list names the kid; this service's scope: proj-a,
        // plain-in and the repo example.com/a/in.
        ws_scoped_service(&mut rig, &["launch", "view"]);
        let service = wr_scoped(&["launch", "view"], &[WS_PROJECT, &wr_hash(1), &wr_hash(2)]);
        let agent = ws_table();
        rig.bridge.projects = ProjectScopes::new(Arc::new(CredAgentHasher {
            agent: agent.clone(),
            astation_id: "astation-test".into(),
        }));
        let sid = ws_session(&mut rig, &root.join("proj-a")).await;
        // Every key a list or a browse here compares, hashed.
        {
            let mut table = agent.table.lock().unwrap();
            for (i, entry) in std::fs::read_dir(root).unwrap().enumerate() {
                let name = entry.unwrap().file_name().into_string().unwrap();
                table
                    .entry((format!("local:{name}"), WS_KID.into()))
                    .or_insert_with(|| wr_hash(100 + i));
            }
            table.insert(("local:plain-in".into(), WS_KID.into()), wr_hash(2));
            table.insert(("example.com/a/in".into(), WS_KID.into()), wr_hash(1));
            table.insert(("example.com/a/out".into(), WS_KID.into()), wr_hash(3));
        }
        let comparing = ws_refused(
            "busy",
            "the projects are being compared with the caller's scope",
        );
        // M1: a project out of its scope that exists, and one that doesn't.
        let probe = |rig: &mut LocalRig, project: &str| wr_list(rig, &service, None, Some(project));
        let (b, none) = (
            probe(&mut rig, "local:proj-b"),
            probe(&mut rig, "local:nothing"),
        );
        assert_eq!(b, none);
        assert_eq!(b.unwrap_err(), comparing);
        let top = root.to_str().unwrap().to_string();
        assert_eq!(
            wr_browse(&mut rig, &service, &top, "").unwrap_err(),
            comparing
        );
        let caller = Sender::Remote(Box::new(service.clone())).name();
        rig.until(|r| {
            r.bridge
                .work
                .lists
                .done(&caller, None, Some("local:proj-b"))
                && r.bridge
                    .work
                    .lists
                    .done(&caller, None, Some("local:nothing"))
                && r.bridge.projects.matches(sid.as_str(), WS_PROJECT) == Some(true)
        })
        .await;
        let (b, none) = (
            probe(&mut rig, "local:proj-b"),
            probe(&mut rig, "local:nothing"),
        );
        assert_eq!(b, none);
        assert!(wr_workspaces(b).is_empty());
        // Its list: proj-a with its session; the repo of its scope.
        let Ok(ResultBody::Workspaces {
            roots,
            repos,
            workspaces,
            ..
        }) = wr_list(&mut rig, &service, None, None)
        else {
            panic!("a workspaces result");
        };
        assert_eq!(roots, vec![top.clone()]);
        assert_eq!(
            repos.iter().map(|r| r.repo.as_str()).collect::<Vec<_>>(),
            ["example.com/a/in"]
        );
        assert_eq!(wr_paths(&workspaces), ["proj-a"]);
        assert_eq!(workspaces[0].sessions, [sid.to_string()]);
        // The phone (unscoped) sees them all, every repo and session.
        let Ok(ResultBody::Workspaces {
            repos, workspaces, ..
        }) = wr_list(&mut rig, &phone, None, None)
        else {
            panic!("a workspaces result");
        };
        assert_eq!(repos.len(), 2);
        assert_eq!(
            wr_paths(&workspaces),
            ["proj-a", "proj-b", "proj-c", "project"]
        );
        // Its browse: proj-a (a checkout) and plain-in (`local:plain-in`).
        let mut entries = Vec::new();
        ws_until(&mut rig, |rig| match wr_browse(rig, &service, &top, "") {
            Ok(answer) => {
                entries = wr_entries(Ok(answer));
                true
            }
            Err(e) if e == comparing => false,
            Err(e) => panic!("{e:?}"),
        })
        .await;
        assert_eq!(
            entries
                .iter()
                .map(|e| (e.name.as_str(), e.git, e.in_use))
                .collect::<Vec<_>>(),
            [("plain-in", false, false), ("proj-a", true, true)]
        );
        let entries = wr_entries(wr_browse(&mut rig, &phone, &top, ""));
        assert!(entries.iter().any(|e| e.name == "proj-c"));
    });
}

/// A scoped caller's browse compares the first 1,024 names with its scope
/// (no cursor): a subdirectory of its project beyond them isn't listed;
/// an unscoped one gets the first 256, `more` set.
#[test]
fn wr_a_scoped_browse_compares_the_first_1024_names() {
    use crate::runtime::project_scope::{CredAgentHasher, ProjectScopes};
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(&mut rig, &["service:svc-proj"], "");
        let many = root.join("many");
        for i in 0..1030 {
            std::fs::create_dir_all(many.join(format!("n{i:04}"))).unwrap();
        }
        ws_scoped_service(&mut rig, &["launch", "view"]);
        let agent = ws_table();
        {
            let mut table = agent.table.lock().unwrap();
            for i in 0..1030 {
                table.insert((format!("local:n{i:04}"), WS_KID.into()), wr_hash(100 + i));
            }
        }
        rig.bridge.projects = ProjectScopes::new(Arc::new(CredAgentHasher {
            agent,
            astation_id: "astation-test".into(),
        }));
        let service = wr_scoped(&["launch", "view"], &[&wr_hash(103), &wr_hash(100 + 1027)]);
        let top = root.to_str().unwrap().to_string();
        let mut entries = Vec::new();
        ws_until(&mut rig, |rig| {
            match wr_browse(rig, &service, &top, "many") {
                Ok(answer) => {
                    entries = wr_entries(Ok(answer));
                    true
                }
                Err(e)
                    if e == ws_refused(
                        "busy",
                        "the projects are being compared with the caller's scope",
                    ) =>
                {
                    false
                }
                Err(e) => panic!("{e:?}"),
            }
        })
        .await;
        assert_eq!(
            entries.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
            ["n0003"]
        );
        match wr_browse(&mut rig, &ws_phone(), &top, "many") {
            Ok(ResultBody::Browse { entries, more, .. }) => {
                assert_eq!(entries.len(), 256);
                assert!(more);
            }
            other => panic!("{other:?}"),
        }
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

/// Ruling R10: a row whose project couldn't be read (a `.git` Git can't
/// read) is left out of a list and a browse for every caller, scoped or
/// not, never shown under `local:<folder>`, and its record never takes a
/// guessed key; a service whose scope holds `local:<folder>`'s hash sees
/// nothing of it. Read again once it reads.
#[test]
fn wr_a_row_whose_project_was_cut_short_is_left_out_not_guessed() {
    use crate::runtime::project_scope::{CredAgentHasher, ProjectScopes};
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(&mut rig, &["service:svc-proj"], "");
        std::fs::create_dir_all(root.join("fine")).unwrap();
        std::fs::create_dir_all(root.join("broken")).unwrap();
        std::fs::write(root.join("broken/.git"), "gitdir: /nowhere/at/all\n").unwrap();
        let top = root.to_str().unwrap().to_string();
        let roots = rig.bridge.work_roots().unwrap();
        let at = roots
            .existing(&RootPath {
                root: top.clone(),
                path: "broken".into(),
            })
            .unwrap();
        let store_row = |rig: &mut LocalRig| {
            rig.bridge
                .workspace_db()
                .unwrap()
                .store()
                .by_dir(at.id())
                .unwrap()
                .unwrap()
        };
        rig.bridge
            .workspace_db()
            .unwrap()
            .store()
            .record_existing(&roots, &at, Some("local:stale"), 1_000)
            .unwrap();
        // A caller that sees every project: it is left out (not under
        // `local:broken`), the plain one is not, and the record is as it was.
        let phone = ws_phone();
        let (_, answer) = ws_launch(&mut rig, &phone, ws_at(root, "fine"));
        assert!(
            matches!(answer, Ok(ResultBody::Launch { .. })),
            "{answer:?}"
        );
        rig.bridge.take_remote_launches();
        rig.bridge.work.lists.forget();
        let listed = wr_workspaces(wr_list(&mut rig, &phone, None, None));
        assert_eq!(wr_paths(&listed), ["fine", "project"]);
        assert!(listed.iter().all(|w| w.project != "local:broken"));
        let others = ["chat", "fake", "profile", "runtime", "ws"];
        assert_eq!(store_row(&mut rig).project, "local:stale");
        let entries = wr_entries(wr_browse(&mut rig, &phone, &top, ""));
        let names = |entries: &[BrowseEntry]| -> Vec<String> {
            entries
                .iter()
                .map(|e| e.name.clone())
                .filter(|n| !others.contains(&n.as_str()))
                .collect()
        };
        assert_eq!(names(&entries), ["fine", "project"]);
        // A service holding `local:broken`'s hash (and nothing else's).
        ws_scoped_service(&mut rig, &["launch", "view"]);
        let service = wr_scoped(&["launch", "view"], &[&wr_hash(7)]);
        let agent = ws_table();
        {
            let mut table = agent.table.lock().unwrap();
            for entry in std::fs::read_dir(root).unwrap() {
                let name = entry.unwrap().file_name().into_string().unwrap();
                table.insert((format!("local:{name}"), WS_KID.into()), wr_hash(7));
            }
        }
        rig.bridge.projects = ProjectScopes::new(Arc::new(CredAgentHasher {
            agent,
            astation_id: "astation-test".into(),
        }));
        // Its scope holds `local:fine` and `local:project` under that
        // hash here, so only the unread one separates the answers: it is
        // missing from the list and from the browse.
        let mut listed = Vec::new();
        ws_until(&mut rig, |rig| match wr_list(rig, &service, None, None) {
            Ok(answer) => {
                listed = wr_workspaces(Ok(answer));
                true
            }
            Err(_) => false,
        })
        .await;
        assert_eq!(wr_paths(&listed), ["fine", "project"]);
        let mut entries = Vec::new();
        ws_until(&mut rig, |rig| match wr_browse(rig, &service, &top, "") {
            Ok(answer) => {
                entries = wr_entries(Ok(answer));
                true
            }
            Err(_) => false,
        })
        .await;
        assert_eq!(names(&entries), ["fine", "project"]);
        // Read again once it reads: Git can read it now.
        std::fs::remove_file(root.join("broken/.git")).unwrap();
        wr_git(&root.join("broken"), &["init", "-q"]);
        rig.bridge.work.lists.forget();
        let listed = wr_workspaces(wr_list(&mut rig, &phone, None, None));
        assert!(wr_paths(&listed).contains(&"broken".to_string()));
        assert_eq!(store_row(&mut rig).project, "local:broken");
    });
}

/// A caller holds at most four list reads (a fifth is `busy`), and a read
/// nobody asks about for five minutes is dropped in whatever stage.
#[test]
fn wr_a_caller_holds_four_reads_and_an_unasked_one_is_dropped() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(&mut rig, &[], "");
        let phone = ws_phone();
        // Under a budget that starts no background job, each read stays
        // under way however slow the host (on a slow one a later ask's job
        // could end before the pass first looked at it: answered at once).
        rig.bridge.work.lists = super::super::workspace_requests::ListReads::new(
            crate::runtime::workspace_launch::JobBudget::with(Duration::from_secs(60), 0),
        );
        rig.bridge.work.lists.inline = false;
        let reading = ws_refused("busy", "reading the workspaces' projects");
        for i in 0..4 {
            let filter = format!("local:x{i}");
            assert_eq!(
                wr_list(&mut rig, &phone, None, Some(&filter)).unwrap_err(),
                reading
            );
        }
        assert_eq!(
            wr_list(&mut rig, &phone, None, Some("local:x4")).unwrap_err(),
            reading
        );
        assert_eq!(rig.bridge.work.lists.held(), 4);
        // Another caller's reads aren't counted against it.
        assert_eq!(
            wr_list(&mut rig, &wr_stranger(), None, Some("local:x4")).unwrap_err(),
            ws_refused("forbidden", "the caller may launch no profile")
        );
        rig.bridge.work.lists.pretend_unasked();
        rig.bridge.list_reads_pass();
        assert_eq!(rig.bridge.work.lists.held(), 0);
    });
}

/// A browse's answer is kept for [`BROWSE_TTL`] after it is first given
/// (not from when the scan ended), and a scan nobody asks for again is
/// dropped after five minutes: a client slower than the scan still gets its
/// answer once.
#[test]
fn wr_a_browse_answer_is_kept_from_when_it_is_first_given() {
    use crate::runtime::workspaces::DirId;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(&mut rig, &[], "");
        std::fs::create_dir_all(root.join("one")).unwrap();
        let phone = ws_phone();
        let top = root.to_str().unwrap().to_string();
        rig.bridge.work.browses.inline = false;
        assert_eq!(
            wr_browse(&mut rig, &phone, &top, "").unwrap_err(),
            ws_refused("busy", "reading the directory")
        );
        let id = DirId::of(&std::fs::symlink_metadata(root).unwrap());
        // The pass collects it with no further ask, and holds it past the
        // time a retry slower than the scan would be answered.
        ws_until(&mut rig, |r| !r.bridge.work.browses.scanning(&id)).await;
        std::thread::sleep(Duration::from_millis(300));
        let first = wr_entries(wr_browse(&mut rig, &phone, &top, ""));
        assert!(first.iter().any(|e| e.name == "one"));
        // Given: new subdirectories aren't seen until its time is out.
        std::fs::create_dir_all(root.join("two")).unwrap();
        let again = wr_entries(wr_browse(&mut rig, &phone, &top, ""));
        assert_eq!(again.len(), first.len());
        rig.bridge.work.browses.expire_given();
        assert_eq!(
            wr_browse(&mut rig, &phone, &top, "").unwrap_err(),
            ws_refused("busy", "reading the directory")
        );
    });
}

/// An answer given is kept [`LIST_KEPT`] and dropped by a change of the
/// records (given again from a fresh read), one not yet given is kept; and
/// a snapshot serves a read only if the records didn't change between its
/// start and the read's.
#[test]
fn wr_a_change_and_the_kept_time_drop_an_answer_given() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(&mut rig, &[], "");
        let phone = ws_phone();
        rig.bridge.work.lists.forget();
        wr_workspaces(wr_list(&mut rig, &phone, None, None));
        assert_eq!(rig.bridge.work.lists.held(), 1);
        rig.bridge.work.lists.records_changed();
        assert_eq!(rig.bridge.work.lists.held(), 0, "an answer given goes");
        wr_workspaces(wr_list(&mut rig, &phone, None, None));
        assert_eq!(rig.bridge.work.lists.held(), 1);
        rig.bridge.work.lists.pretend_kept_out();
        rig.bridge.list_reads_pass();
        assert_eq!(rig.bridge.work.lists.held(), 0, "kept only so long");
        // One read, not asked for again: kept (its answer not given yet).
        rig.bridge.work.lists.forget();
        rig.bridge.work.lists.inline = false;
        let _ = wr_list(&mut rig, &phone, None, None);
        rig.bridge.work.lists.records_changed();
        assert_eq!(rig.bridge.work.lists.held(), 1);

        // Which snapshot serves which read.
        let mut lists = super::super::workspace_requests::ListReads::new(Default::default());
        let t0 = Instant::now();
        std::thread::sleep(Duration::from_millis(5));
        lists.seed(t0);
        let t1 = Instant::now();
        std::thread::sleep(Duration::from_millis(5));
        assert!(lists.serves(t1), "no change since");
        lists.records_changed();
        let t2 = Instant::now();
        assert!(lists.serves(t1), "a change after the read began");
        assert!(!lists.serves(t2), "a change before it, after the snapshot");
        let t3 = Instant::now();
        std::thread::sleep(Duration::from_millis(5));
        lists.seed(t3);
        assert!(lists.serves(Instant::now()), "a snapshot begun after");
    });
}
