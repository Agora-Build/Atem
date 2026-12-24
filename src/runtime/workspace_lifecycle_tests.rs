// Created workspaces' lifecycle in the bridge (designs/agent-workspaces.md
// §3, "Lifecycle"; §4, `workspace_delete`): a delete asked over a channel,
// answered from its job and then from its record, refused in its order;
// launches held off a workspace being removed; the daily expiry; the
// `Workspaces:` counts. Included in `host_work_bridge.rs`'s `local_tests`
// (the rig) beside the other workspace tests; every name here starts with
// `wl_`.

/// The first answer to a delete, and every one while its job runs.
const WL_DELETING: &str = "the workspace is being checked and deleted";
/// A delete before the last run's workspaces are settled.
const WL_SETTLING: &str = "the last run's workspaces are being settled";

/// Passes until the last run's workspaces are settled (deletes wait for
/// it).
async fn wl_settled(rig: &mut LocalRig) {
    rig.until(|r| r.bridge.work.preparing.settled()).await;
}

/// A workspace made in the rig's root as `kind` asks (at the default spot,
/// or at `name`), as a launch's preparation makes it, with no launch: its
/// id and directory.
fn wl_create(
    rig: &LocalRig,
    kind: crate::runtime::workspaces::prepare::CreateKind,
    name: Option<&str>,
) -> (String, PathBuf) {
    use crate::runtime::workspaces::prepare::{CreatePlan, Prepared, run};
    let plan = CreatePlan {
        id: crate::runtime::workspaces::new_workspace_id(),
        roots: rig.bridge.work_roots().unwrap(),
        at: None,
        name: name.map(str::to_string),
        kind,
        state: rig.bridge.workspace_state(),
        config_dir: rig.bridge.work.dir.clone(),
        created_by: "member:owner".into(),
        max: 64,
        min_free_gb: 0,
        git: crate::runtime::workspaces::git::Git::default(),
        abandoned: Default::default(),
        free_gb: None,
    };
    match run(&plan) {
        Prepared::Ready { id, at, .. } => (id, at.dir().to_path_buf()),
        Prepared::Failed { reason } => panic!("failed: {reason}"),
    }
}

/// A worktree of the fixture repo (`url`) at `main`, detached.
fn wl_worktree(url: &str) -> crate::runtime::workspaces::prepare::CreateKind {
    crate::runtime::workspaces::prepare::CreateKind::Git {
        repo: crate::runtime::host_work::RepoConfig {
            repo: "example.com/fixture/repo".into(),
            url: url.into(),
            refs: vec!["*".into()],
            agent_config: false,
        },
        r: atem_client::session::workspace::RefName::Branch("main".into()),
        branch: None,
    }
}

/// `workspace_delete` of `id` under `request_id`.
fn wl_delete(rig: &LocalRig, id: &str, request_id: &str, discard: Option<bool>) -> hw::Request {
    hw::Request::WorkspaceDelete {
        v: 1,
        id: uuid::Uuid::new_v4().to_string(),
        host: rig.bridge.work_host(),
        request_id: request_id.into(),
        workspace_id: id.into(),
        discard,
    }
}

/// `a` asks `req` until it is no longer being read or done off the pass
/// (its job, its directory's project): the answer.
async fn wl_answer(
    rig: &mut LocalRig,
    a: &Authority,
    req: &hw::Request,
) -> Result<ResultBody, HostWorkError> {
    let waiting = [WL_DELETING, WL_SETTLING, "reading the workspace's project"];
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let answer = ws_ask(rig, a, req);
        let busy = matches!(&answer, Err(e) if e.code == "busy"
            && e.detail.as_deref().is_some_and(|d| waiting.contains(&d)));
        if !busy {
            return answer;
        }
        assert!(Instant::now() < deadline, "never answered: {answer:?}");
        rig.until(|_| true).await;
    }
}

/// A `busy` refusal made for its workspace (its work counted).
fn wl_busy(detail: &str) -> HostWorkError {
    HostWorkError {
        code: "busy",
        detail: Some(detail.to_string().into()),
    }
}

/// Spec §4: the first ask starts the delete off the pass (`busy`); a retry
/// gets its answer, `workspace_deleted`, the directory gone. The same
/// request again is answered from the record (also once the run is
/// forgotten, as after a restart); its id with another workspace or with
/// `discard` is `request_id_reused`; another request for the deleted
/// workspace finds none.
#[test]
fn wl_a_delete_is_answered_and_idempotent_by_its_request() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(&mut rig, &[], "");
        let phone = ws_phone();
        wl_settled(&mut rig).await;
        let empty = crate::runtime::workspaces::prepare::CreateKind::Empty;
        let (id, dir) = wl_create(&rig, empty.clone(), None);
        let req = wl_delete(&rig, &id, "req-a", None);
        assert_eq!(
            ws_ask(&mut rig, &phone, &req),
            Err(ws_refused("busy", WL_DELETING))
        );
        let deleted = ResultBody::WorkspaceDeleted {
            request_id: "req-a".into(),
            workspace_id: id.clone(),
        };
        assert_eq!(wl_answer(&mut rig, &phone, &req).await, Ok(deleted.clone()));
        assert!(!dir.exists());
        assert_eq!(ws_ask(&mut rig, &phone, &req), Ok(deleted.clone()));
        rig.bridge.work.lifecycle = Default::default();
        assert_eq!(ws_ask(&mut rig, &phone, &req), Ok(deleted));
        let (other, other_dir) = wl_create(&rig, empty, None);
        for reused in [
            wl_delete(&rig, &other, "req-a", None),
            wl_delete(&rig, &id, "req-a", Some(true)),
        ] {
            assert_eq!(
                ws_ask(&mut rig, &phone, &reused),
                Err("request_id_reused".into())
            );
        }
        assert!(other_dir.exists());
        // Another sender with that id: reused too.
        let same_id = wl_delete(&rig, &id, "req-a", None);
        assert_eq!(
            wr_ask(&mut rig, None, same_id),
            Err("request_id_reused".into())
        );
        let again = wl_delete(&rig, &id, "req-b", None);
        assert_eq!(
            wl_answer(&mut rig, &phone, &again).await,
            Err(ws_refused("forbidden", "no such workspace"))
        );
    });
}

/// Spec §4 and the rulings' order: no such workspace; a caller scoped to
/// `projects` whose scope doesn't hold the workspace's project is answered
/// as for a missing one (before anything else, an existing directory
/// included); an existing directory is `forbidden`; a session in it (in a
/// directory under it) is `busy` even with `discard`; work it holds needs
/// `discard` (`busy`, counted), which removes it.
#[test]
fn wl_refusals_come_in_their_order() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let src = tempfile::tempdir().unwrap();
        let url = crate::runtime::workspaces::git_tests::fixture(src.path());
        ws_configure(&mut rig, &["service:svc-proj"], &ws_repo(&url, "[\"*\"]"));
        let phone = ws_phone();
        let missing = wl_delete(&rig, "ws-abcdefgh2345", "req-0", None);
        assert_eq!(
            ws_ask(&mut rig, &phone, &missing),
            Err(ws_refused("forbidden", "no such workspace"))
        );
        // An existing directory, recorded.
        std::fs::create_dir_all(root.join("proj-b")).unwrap();
        let roots = rig.bridge.work_roots().unwrap();
        let at = roots.locate(&root.join("proj-b")).unwrap();
        let existing = rig
            .bridge
            .workspace_db()
            .unwrap()
            .store()
            .record_existing(&roots, &at, Some("local:proj-b"), 1)
            .unwrap();
        let service = ws_scoped_service(&mut rig, &["view"]);
        let req = wl_delete(&rig, &existing.id, "req-1", None);
        assert_eq!(
            wl_answer(&mut rig, &service, &req).await,
            Err(ws_refused("forbidden", "no such workspace"))
        );
        assert_eq!(
            ws_ask(&mut rig, &phone, &req),
            Err(ws_refused("forbidden", "not a workspace Atem created"))
        );
        // A created one is no more in the service's scope (no workspace
        // belongs to a project); the phone's delete removes it.
        let empty = crate::runtime::workspaces::prepare::CreateKind::Empty;
        let (mine, mine_dir) = wl_create(&rig, empty, Some("proj-a"));
        let req = wl_delete(&rig, &mine, "req-2", None);
        assert_eq!(
            wl_answer(&mut rig, &service, &req).await,
            Err(ws_refused("forbidden", "no such workspace"))
        );
        assert!(mine_dir.exists());
        let req = wl_delete(&rig, &mine, "req-2b", None);
        assert!(matches!(
            wl_answer(&mut rig, &phone, &req).await,
            Ok(ResultBody::WorkspaceDeleted { .. })
        ));
        assert!(!mine_dir.exists());

        // A session in a directory under it, then work it holds.
        let (id, dir) = wl_create(&rig, wl_worktree(&url), None);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("sub/new.txt"), "n").unwrap();
        let cwd = rig.sessions[&rig.sid].cwd.clone();
        rig.sessions.get_mut(&rig.sid).unwrap().cwd = dir.join("sub");
        for (n, discard) in [(3, None), (4, Some(true))] {
            let req = wl_delete(&rig, &id, &format!("req-{n}"), discard);
            assert_eq!(
                wl_answer(&mut rig, &phone, &req).await,
                Err(ws_refused("busy", "a session runs in it"))
            );
        }
        rig.sessions.get_mut(&rig.sid).unwrap().cwd = cwd;
        let req = wl_delete(&rig, &id, "req-5", None);
        assert_eq!(
            wl_answer(&mut rig, &phone, &req).await,
            Err(wl_busy("1 uncommitted file"))
        );
        let req = wl_delete(&rig, &id, "req-6", Some(true));
        assert!(matches!(
            wl_answer(&mut rig, &phone, &req).await,
            Ok(ResultBody::WorkspaceDeleted { .. })
        ));
        assert!(!dir.exists());
        assert_eq!(ws_row(&mut rig, &id).reason.as_deref(), Some("discarded"));
    });
}

/// A workspace a delete is removing takes no launch, by its id or by its
/// path (`busy`): its clone held here keeps the delete's job waiting.
#[test]
fn wl_a_workspace_being_deleted_takes_no_launch() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let src = tempfile::tempdir().unwrap();
        let url = crate::runtime::workspaces::git_tests::fixture(src.path());
        ws_configure(&mut rig, &[], &ws_repo(&url, "[\"*\"]"));
        let phone = ws_phone();
        let (id, dir) = wl_create(&rig, wl_worktree(&url), None);
        wl_settled(&mut rig).await;
        let bare = rig
            .bridge
            .repos_dir()
            .join(crate::runtime::workspaces::bare_name(
                "example.com/fixture/repo",
            ));
        let held = crate::runtime::workspaces::git::hold(&bare);
        let req = wl_delete(&rig, &id, "req-held", None);
        assert_eq!(
            ws_ask(&mut rig, &phone, &req),
            Err(ws_refused("busy", WL_DELETING))
        );
        let being_deleted = ws_refused("busy", "the workspace is being deleted");
        let (_, by_id) = ws_launch(&mut rig, &phone, WorkspaceSpec::Id { id: id.clone() });
        assert_eq!(by_id, Err(being_deleted.clone()));
        let path = dir.file_name().unwrap().to_str().unwrap().to_string();
        let (_, by_path) = ws_launch(&mut rig, &phone, ws_at(root, &path));
        assert_eq!(by_path, Err(being_deleted.clone()));
        // Another request for it waits too.
        let other = wl_delete(&rig, &id, "req-other", None);
        assert_eq!(ws_ask(&mut rig, &phone, &other), Err(being_deleted));
        assert!(rig.bridge.removing_workspaces(), "a restart waits");
        drop(held);
        assert!(matches!(
            wl_answer(&mut rig, &phone, &req).await,
            Ok(ResultBody::WorkspaceDeleted { .. })
        ));
        assert!(!rig.bridge.removing_workspaces());
    });
}

/// Spec §3, "Expiry", and `atem status`: the daily expiry removes a created
/// Git workspace idle for `idle_days` and safe to remove (`expired`), keeps
/// one that isn't with its reason (counted as with work to save; a
/// session's use clears it), never a plain one; a safe idle one a list read
/// is counted as expiring.
#[test]
fn wl_the_daily_expiry_and_the_status_counts() {
    use crate::runtime::protocol::WorkspacesStatus;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let src = tempfile::tempdir().unwrap();
        let url = crate::runtime::workspaces::git_tests::fixture(src.path());
        ws_configure(&mut rig, &[], &ws_repo(&url, "[\"*\"]"));
        let (clean, clean_dir) = wl_create(&rig, wl_worktree(&url), None);
        let (kept, kept_dir) = wl_create(&rig, wl_worktree(&url), None);
        std::fs::write(kept_dir.join("b"), "b\n").unwrap();
        crate::runtime::workspaces::git_tests::fixture_git(&kept_dir, &["add", "b"]);
        crate::runtime::workspaces::git_tests::fixture_git(&kept_dir, &["commit", "-q", "-m", "b"]);
        let empty = crate::runtime::workspaces::prepare::CreateKind::Empty;
        let (plain, plain_dir) = wl_create(&rig, empty, None);
        let later = host_now().wall_ms + 15 * 24 * 3_600_000;
        rig.bridge.work.expiry_now = Some(later);
        rig.bridge.work.lifecycle.expire_now();
        rig.until(|r| !r.bridge.work.lifecycle.busy() && !clean_dir.exists())
            .await;
        rig.until(|r| !r.bridge.work.lifecycle.busy()).await;
        assert_eq!(ws_row(&mut rig, &clean).reason.as_deref(), Some("expired"));
        let row = ws_row(&mut rig, &kept);
        assert_eq!(
            (row.state, row.reason.as_deref()),
            (
                atem_client::session::workspace::WorkspaceState::Ready,
                Some("1 unpushed commit")
            )
        );
        assert!(kept_dir.exists() && plain_dir.exists());
        assert_eq!(
            ws_row(&mut rig, &plain).state,
            atem_client::session::workspace::WorkspaceState::Ready
        );
        rig.bridge.work.status_due = true;
        rig.until(|_| true).await;
        assert_eq!(
            rig.bridge.workspaces_status(),
            Some(WorkspacesStatus {
                total: 2,
                unsafe_to_remove: 1,
                expiring: 0,
            })
        );
        // A clean, idle one a list read as safe: due at the next expiry.
        let (due, _) = wl_create(&rig, wl_worktree(&url), None);
        rig.bridge.work.lifecycle.note_safety(&due, false);
        rig.bridge.work.status_due = true;
        rig.until(|_| true).await;
        assert_eq!(
            rig.bridge.workspaces_status(),
            Some(WorkspacesStatus {
                total: 3,
                unsafe_to_remove: 1,
                expiring: 1,
            })
        );
        // A session's use restarts the count and clears the reason.
        let before = ws_row(&mut rig, &kept).last_used;
        rig.bridge.note_workspace(&kept);
        let row = ws_row(&mut rig, &kept);
        assert!(row.last_used >= before && row.reason.is_none());
    });
}

/// Review I-1: a launch waiting for the workspace it creates counts as a
/// session in it. Its workspace ready, the launch held back (its sender has
/// no channel to hand it on over), a delete of that workspace is `busy`,
/// "a session runs in it", and the launch still waits.
#[test]
fn wl_a_create_waiting_to_launch_holds_its_workspace() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let src = tempfile::tempdir().unwrap();
        let url = crate::runtime::workspaces::git_tests::fixture(src.path());
        ws_configure(&mut rig, &["member:dev-tablet"], &ws_repo(&url, "[\"*\"]"));
        let phone = ws_phone();
        ws_channel(&mut rig, "att-tablet", &ws_tablet());
        let held = CreateSpec {
            root: Some(root.to_str().unwrap().into()),
            path: Some("held-clone".into()),
            ..ws_clone("main", None)
        };
        let (launch, answer) = ws_create(&mut rig, Some(&phone), held);
        assert!(answer.is_ok(), "{answer:?}");
        rig.until(|r| {
            root.join("held-clone/.git").exists()
                && r.bridge.work.preparing.counts() == (0, 0)
                && r.bridge
                    .work
                    .creates
                    .get(&launch)
                    .is_some_and(|c| c.waits_for_sender())
        })
        .await;
        assert_eq!(
            rig.bridge.work.creates.get(&launch).map(|c| c.live().cwd),
            Some(root.join("held-clone")),
            "ready, waiting to launch"
        );
        let ws_id = ws_record(&rig, &launch).unwrap().workspace.unwrap().id;
        let req = wl_delete(&rig, &ws_id, "req-race", Some(true));
        assert_eq!(
            wl_answer(&mut rig, &ws_phone(), &req).await,
            Err(ws_refused("busy", "a session runs in it"))
        );
        assert!(root.join("held-clone/.git").exists());
        assert!(rig.bridge.work.creates.contains_key(&launch), "still waits");
    });
}

/// Review M12: at most 16 deletes are kept at once: a 17th, while all of
/// them run (their clone held here), is `busy`.
#[test]
fn wl_too_many_deletes_at_once_are_busy() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let src = tempfile::tempdir().unwrap();
        let url = crate::runtime::workspaces::git_tests::fixture(src.path());
        ws_configure(&mut rig, &[], &ws_repo(&url, "[\"*\"]"));
        let phone = ws_phone();
        let max = crate::runtime::workspaces::lifecycle::MAX_DELETES;
        let ids: Vec<String> = (0..=max)
            .map(|_| wl_create(&rig, wl_worktree(&url), None).0)
            .collect();
        wl_settled(&mut rig).await;
        let bare = rig
            .bridge
            .repos_dir()
            .join(crate::runtime::workspaces::bare_name(
                "example.com/fixture/repo",
            ));
        let held = crate::runtime::workspaces::git::hold(&bare);
        for (n, id) in ids[..max].iter().enumerate() {
            let req = wl_delete(&rig, id, &format!("req-{n}"), None);
            assert_eq!(
                ws_ask(&mut rig, &phone, &req),
                Err(ws_refused("busy", WL_DELETING))
            );
        }
        let last = wl_delete(&rig, &ids[max], "req-last", None);
        assert_eq!(
            ws_ask(&mut rig, &phone, &last),
            Err(ws_refused("busy", "too many workspaces are being deleted"))
        );
        drop(held);
        rig.until(|r| !r.bridge.removing_workspaces()).await;
        assert!(matches!(
            wl_answer(&mut rig, &phone, &last).await,
            Ok(ResultBody::WorkspaceDeleted { .. })
        ));
    });
}

/// Review M12: an orderly stop kills a delete's Git (here its fetch, whose
/// transport takes long): the job ends at once, `busy`, nothing removed.
#[test]
fn wl_an_orderly_stop_kills_a_deletes_git() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let src = tempfile::tempdir().unwrap();
        let url = crate::runtime::workspaces::git_tests::fixture(src.path());
        ws_configure(&mut rig, &[], &ws_repo(&url, "[\"*\"]"));
        let phone = ws_phone();
        let (id, dir) = wl_create(&rig, wl_worktree(&url), None);
        let bare = rig
            .bridge
            .repos_dir()
            .join(crate::runtime::workspaces::bare_name(
                "example.com/fixture/repo",
            ));
        let started = root.join("ssh-started");
        let script = root.join("slow-ssh.sh");
        std::fs::write(
            &script,
            format!("#!/bin/sh\ntouch '{}'\nsleep 60\n", started.display()),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let git = crate::runtime::workspaces::git_tests::fixture_git;
        git(
            &bare,
            &["config", "core.sshCommand", script.to_str().unwrap()],
        );
        git(&bare, &["config", "ssh.variant", "ssh"]);
        git(
            &bare,
            &["config", "remote.origin.url", "ssh://example.invalid/x.git"],
        );
        wl_settled(&mut rig).await;
        let req = wl_delete(&rig, &id, "req-slow", None);
        assert_eq!(
            ws_ask(&mut rig, &phone, &req),
            Err(ws_refused("busy", WL_DELETING))
        );
        rig.until(|_| started.exists()).await;
        assert!(rig.bridge.removing_workspaces());
        let stopped = Instant::now();
        rig.bridge.work_close();
        let answer = wl_answer(&mut rig, &phone, &req).await;
        assert!(stopped.elapsed() < Duration::from_secs(30));
        assert!(matches!(&answer, Err(e) if e.code == "busy"), "{answer:?}");
        assert!(dir.exists());
        assert!(!rig.bridge.removing_workspaces());
    });
}

/// Review N5: no delete runs before the last run's workspaces are settled
/// (the start's sweep then never meets this run's tombstone): `busy` until
/// then.
#[test]
fn wl_a_delete_waits_for_the_last_runs_settling() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(&mut rig, &[], "");
        let phone = ws_phone();
        let empty = crate::runtime::workspaces::prepare::CreateKind::Empty;
        let (id, dir) = wl_create(&rig, empty, None);
        // As at a start: the last run's not settled yet.
        rig.bridge.work.preparing = Default::default();
        assert!(!rig.bridge.work.preparing.settled());
        let req = wl_delete(&rig, &id, "req-early", None);
        assert_eq!(
            ws_ask(&mut rig, &phone, &req),
            Err(ws_refused("busy", WL_SETTLING))
        );
        assert!(dir.exists());
        wl_settled(&mut rig).await;
        assert_eq!(
            ws_ask(&mut rig, &phone, &req),
            Err(ws_refused("busy", WL_DELETING))
        );
        assert!(matches!(
            wl_answer(&mut rig, &phone, &req).await,
            Ok(ResultBody::WorkspaceDeleted { .. })
        ));
    });
}

/// Review M9: when no job can start (too many given up still run), a delete
/// is `busy`, "too many workspace jobs", and holds nothing.
#[test]
fn wl_a_delete_with_no_room_for_a_job_is_busy() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(&mut rig, &[], "");
        wl_settled(&mut rig).await;
        let phone = ws_phone();
        let empty = crate::runtime::workspaces::prepare::CreateKind::Empty;
        let (id, dir) = wl_create(&rig, empty, None);
        rig.bridge.work.lifecycle = crate::runtime::workspaces::lifecycle::Lifecycle::with_budget(
            crate::runtime::workspace_launch::JobBudget::with(Duration::from_secs(60), 0),
        );
        let req = wl_delete(&rig, &id, "req-full", None);
        assert_eq!(
            ws_ask(&mut rig, &phone, &req),
            Err(ws_refused("busy", "too many workspace jobs"))
        );
        assert!(!rig.bridge.work.lifecycle.held(&id));
        assert!(dir.exists());
    });
}

/// Review I-1 (N7): a launch whose workspace is ready but held for removal
/// isn't handed on while it is held; it is once the hold ends.
#[test]
fn wl_a_ready_create_waits_while_its_workspace_is_held() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        ws_configure(&mut rig, &[], "");
        wl_settled(&mut rig).await;
        let (launch, answer) = ws_create(&mut rig, None, CreateSpec::default());
        assert!(answer.is_ok(), "{answer:?}");
        let ws_id = ws_record(&rig, &launch).unwrap().workspace.unwrap().id;
        let dir = root.join(&ws_id);
        // Held before it is made (as a delete holds it, by its id).
        rig.bridge
            .work
            .lifecycle
            .holds()
            .hold_for_test(&ws_id, &dir);
        rig.until(|r| {
            dir.join(crate::runtime::workspaces::MARKER).exists()
                && r.bridge.work.preparing.counts() == (0, 0)
        })
        .await;
        for _ in 0..5 {
            rig.bridge.tick(&mut rig.app, &mut rig.sessions, false);
        }
        assert!(rig.bridge.take_remote_launches().is_empty(), "held");
        assert!(rig.bridge.work.creates.contains_key(&launch));
        rig.bridge.work.lifecycle.holds().release_for_test(&ws_id);
        ws_created(&mut rig, &launch).await;
        let handed = rig.bridge.take_remote_launches();
        assert_eq!(handed.len(), 1);
        assert_eq!(handed[0].workspace.id, ws_id);
    });
}

/// Final review M5: an interrupted session counts as a session in its
/// workspace (a removal waits for it) until its worker and its agent are
/// confirmed gone, by the check adoption uses (a pid running with its
/// recorded start time); once confirmed, it counts no more.
#[test]
fn wl_an_interrupted_session_counts_until_its_processes_are_gone() {
    use crate::runtime::adopt::{Adoption, process_start_time};
    use crate::runtime::worker_protocol::WorkerRecord;
    local_test(async |root| {
        let rig = LocalRig::new(root).await;
        let me = std::process::id();
        let my_start = process_start_time(me).unwrap();
        let mut ended = std::process::Command::new("true").spawn().unwrap();
        let dead = ended.id();
        ended.wait().unwrap();
        let interrupted = |cwd: &str, agent: (u32, u64)| {
            let record = WorkerRecord {
                session_id: SessionId::new().to_string(),
                process_gen: uuid::Uuid::new_v4().to_string(),
                provider: "claude".into(),
                cwd: root.join(cwd),
                created_at_ms: 1,
                socket: root.join("gone.sock"),
                worker_pid: dead,
                start_time: 1,
                agent_pid: Some(agent.0),
                agent_start_time: Some(agent.1),
                exited: None,
                project_key: None,
                workspace_id: None,
                model: None,
                models: Vec::new(),
                sign_in: false,
                credentials: false,
                profile_id: None,
            };
            BrokerSession::from_adoption(Adoption::Interrupted { record }).unwrap()
        };
        let mut sessions = BTreeMap::new();
        for session in [
            interrupted("agent-runs", (me, my_start)),
            interrupted("all-gone", (dead, 1)),
        ] {
            sessions.insert(session.id.clone(), session);
        }
        let cwds: Vec<PathBuf> = rig
            .bridge
            .live_sessions(&sessions)
            .into_iter()
            .map(|s| s.cwd)
            .collect();
        assert_eq!(cwds, [root.join("agent-runs")]);
        let gone = sessions
            .values()
            .find(|s| s.cwd == root.join("all-gone"))
            .unwrap();
        assert!(!gone.may_still_run(), "confirmed gone, not asked again");
    });
}
