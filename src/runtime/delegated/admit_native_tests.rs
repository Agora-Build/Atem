// Admission of natives' objects on the receiving host
// (designs/offline-tasks.md §3.3 to §3.5, §3.8; host-work-v1 §11.5): the
// rig's host as a `[delegated]` host (`nm_host`: native mail alone, its
// encryption key set by a manager's entry, its Station link up by hand),
// the phone (`dev-phone`, a native holding `control`) and its objects
// written into the native inbox as the native mailbox writes an opened one
// (or, end to end, sealed with the shared core and read through the
// mailbox), then admission (`admit_native`). Included beside the native
// mailbox's tests, whose rig and helpers it shares; every name here starts
// with `an_`.

use crate::runtime::delegated::start::CANCELLED_BEFORE_SUBMISSION;
use atem_client::host_mail::NativePlain;

/// The phone's device id.
const AN_PHONE: &str = "dev-phone";
/// Another native holding `control`, added by the tests that need one.
const AN_TABLET: &str = "dev-tablet";

/// An object id and evidence of a row written into the native inbox.
struct AnRow {
    id: String,
    hash: String,
}

/// The phone's task of `prompt` through route `rm` to the rig's session,
/// its deadline `expires_at`: its plaintext and the channel's
/// `work_enqueue` of the same request.
fn an_task(rig: &LocalRig, prompt: &str, expires_at: u64) -> (NativePlain, hw::Request) {
    let mut req = phone_enqueue(rig, prompt);
    if let hw::Request::Enqueue { task, .. } = &mut req {
        task.expires_at = expires_at;
    }
    (an_plain_of(&req), req)
}

/// A `work_enqueue` request as a native's `task` plaintext.
fn an_plain_of(req: &hw::Request) -> NativePlain {
    let hw::Request::Enqueue {
        host,
        route_id,
        route_revision,
        task,
        ..
    } = req
    else {
        unreachable!()
    };
    NativePlain::Task {
        host: host.clone(),
        route_id: route_id.clone(),
        route_revision: *route_revision,
        task: task.clone(),
    }
}

/// `plain`'s task as `edit` changes it (its route, its target, its text).
fn an_edit(
    plain: &NativePlain,
    edit: impl FnOnce(&mut String, &mut u64, &mut hw::WorkTask),
) -> NativePlain {
    let mut plain = plain.clone();
    if let NativePlain::Task {
        route_id,
        route_revision,
        task,
        ..
    } = &mut plain
    {
        edit(route_id, route_revision, task);
    }
    plain
}

/// The inbox kind of `plain`.
fn an_kind(plain: &NativePlain) -> &'static str {
    match plain {
        NativePlain::Task { .. } => "task",
        NativePlain::Cancel { .. } => "cancel",
        NativePlain::Interrupt { .. } => "interrupt",
        NativePlain::Complete { .. } => "complete",
    }
}

/// The list's head now.
fn an_head(rig: &LocalRig) -> u64 {
    rig.bridge.membership.as_ref().unwrap().head().seq
}

/// A row of the native inbox as the native mailbox writes one: `device`'s
/// object of `kind` holding `plain`, its envelope expiring at
/// `expires_at`, signed at `signed_seq` (the list's head unless given).
fn an_row(
    rig: &LocalRig,
    device: &str,
    kind: &str,
    plain: &[u8],
    expires_at: u64,
    signed_seq: Option<u64>,
) -> AnRow {
    let id = uuid::Uuid::new_v4().to_string();
    let hash = hw::digest(id.as_bytes());
    let seq = signed_seq.unwrap_or_else(|| an_head(rig));
    rig.bridge
        .work
        .store
        .as_ref()
        .unwrap()
        .db
        .execute(
            "INSERT INTO native_mailbox_inbox(device_id, object_id, kind, plain, object_hash,
                at_ms, expires_at, signed_seq) VALUES(?1, ?2, ?3, ?4, ?5, 0, ?6, ?7)",
            rusqlite::params![device, id, kind, plain, hash, expires_at, seq],
        )
        .unwrap();
    AnRow { id, hash }
}

/// The phone's `plain`, written into the native inbox, signed at the
/// list's head.
fn an_inbox(rig: &LocalRig, plain: &NativePlain, expires_at: u64) -> AnRow {
    an_inbox_from(rig, AN_PHONE, plain, expires_at, None)
}

/// [`an_inbox`] of `device`'s object, signed at `signed_seq`.
fn an_inbox_from(
    rig: &LocalRig,
    device: &str,
    plain: &NativePlain,
    expires_at: u64,
    signed_seq: Option<u64>,
) -> AnRow {
    an_row(
        rig,
        device,
        an_kind(plain),
        &plain.to_bytes().unwrap(),
        expires_at,
        signed_seq,
    )
}

/// The phone's refused task's `closed` row (the native mailbox's, for a
/// task refused `reason` after its copy proved the phone's).
fn an_closed(rig: &LocalRig, task_id: &str, expires_at: u64, reason: &str) -> AnRow {
    an_closed_of(
        rig,
        &crate::runtime::delegated::native_mail_store::ClosedRow {
            task_id: task_id.into(),
            workflow_id: uuid::Uuid::new_v4().to_string(),
            expires_at,
            reason: reason.into(),
        },
    )
}

/// The `closed` row of `closed`, with the refusal row the native mailbox
/// writes with it (its reason, under the object's evidence, reported to no
/// one), as a real host's mailbox commits both.
fn an_closed_of(
    rig: &LocalRig,
    closed: &crate::runtime::delegated::native_mail_store::ClosedRow,
) -> AnRow {
    let row = an_row(
        rig,
        AN_PHONE,
        "closed",
        &serde_json::to_vec(closed).unwrap(),
        closed.expires_at,
        None,
    );
    rig.bridge
        .work
        .store
        .as_ref()
        .unwrap()
        .db
        .execute(
            "INSERT INTO native_mailbox_refused(evidence, reason, device_id, object_id, report,
                bytes, keep_until, at_ms) VALUES(?1, ?2, ?3, ?4, 0, NULL, ?5, 0)",
            rusqlite::params![
                row.hash,
                closed.reason,
                AN_PHONE,
                row.id,
                closed.expires_at + 86_400_000
            ],
        )
        .unwrap();
    row
}

fn an_cancel(task_id: &str) -> NativePlain {
    NativePlain::Cancel {
        task_id: task_id.into(),
    }
}

fn an_interrupt(task_id: &str, rollback: Option<&str>) -> NativePlain {
    NativePlain::Interrupt {
        task_id: task_id.into(),
        rollback: rollback.map(|id| hw::Rollback { task_id: id.into() }),
    }
}

/// One admission pass.
fn an_admit(rig: &mut LocalRig) {
    rig.bridge.admit_native(&mut Cx {
        client: &rig.app.astation_client,
        sessions: &mut rig.sessions,
    });
}

fn an_inbox_rows(rig: &LocalRig) -> i64 {
    rows(rig, "native_mailbox_inbox")
}

/// The reason of the native mailbox's refusal row for `row`, if any.
fn an_refusal(rig: &LocalRig, row: &AnRow) -> Option<String> {
    crate::runtime::delegated::native_mail_store::refusal_of(
        &rig.bridge.work.store.as_ref().unwrap().db,
        &row.hash,
    )
    .unwrap()
}

/// The record of `task_id`, if the host has one.
fn an_record(rig: &LocalRig, task_id: &str) -> Option<WorkRecord> {
    rig.bridge
        .work
        .store
        .as_ref()
        .unwrap()
        .work(task_id)
        .unwrap()
}

/// A record as stored, to compare.
fn an_json(r: &WorkRecord) -> Value {
    serde_json::to_value(r).unwrap()
}

/// The early stops kept: `(device, task, kind)`.
fn an_stops(rig: &LocalRig) -> Vec<(String, String, String)> {
    crate::runtime::delegated::native_mail_store::stops(&rig.bridge.work.store.as_ref().unwrap().db)
        .unwrap()
}

/// `entry` (signed into the host's list by the Mac) carried to the host.
fn an_carry(rig: &mut LocalRig, host: &MbHost, entry: Value) {
    carry(rig, &host.s.log, entry);
}

/// The tablet joins the list holding `control`: its channel's authority.
fn an_tablet(rig: &mut LocalRig, host: &mut MbHost) -> Authority {
    let entry = host.s.log.add_native(AN_TABLET, &["control", "view"]);
    an_carry(rig, host, entry);
    resolve(
        &host.s.log,
        atem_client::channel::Principal::Native {
            device_id: AN_TABLET.into(),
        },
    )
}

/// The phone's object `plain` to this host, created at `created_at` and
/// expiring at `expires_at`, signed at the list's head, sealed with the
/// shared core.
fn an_sealed(
    rig: &LocalRig,
    host: &MbHost,
    plain: &NativePlain,
    created_at: u64,
    expires_at: u64,
) -> Value {
    use crate::session_protocol::membership::r9log::auth;
    let list = rig.bridge.membership.as_ref().unwrap().membership();
    let fields = atem_client::host_mail::NativeFields {
        account_id: "acct".into(),
        genesis_hash: list.genesis_hash(),
        device_id: AN_PHONE.into(),
        recipient: atem_client::host_mail::HostRef {
            host_id: "host".into(),
            host_trust_gen: 1,
        },
        enc_kid: atem_client::keys::enc_kid(&host.enc_pub).unwrap(),
        id: uuid::Uuid::new_v4().to_string(),
        created_at,
        expires_at,
        signed_at_head: list.head(),
    };
    atem_client::host_mail::seal_native_envelope(
        &host.s.log.keys,
        &auth(AN_PHONE),
        &fields,
        plain,
        &host.enc_pub,
    )
    .unwrap()
    .to_json()
}

/// designs/offline-tasks.md §3.3 step 7, §3.6: the phone's task from its
/// native mailbox becomes its delegated task, as its channel's
/// `work_enqueue` of the same request would: principal `member:dev-phone`,
/// that request's digest, an admission record built from the committed
/// list (`Admission::for_native`) with the object it came in, `queued`;
/// the row goes with it. The phone reads it over a channel, and it runs to
/// its turn's end, completed with its answer.
#[test]
fn an_a_mailbox_task_is_the_phones_delegated_task() {
    use crate::runtime::delegated::MailboxProvenance;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let host = mb_host(&mut rig, root, &os);
        r9_link_up(&mut rig);
        let (plain, req) = an_task(&rig, "AN_RUNS", start + HOUR);
        let task = plain.task_id().to_owned();
        let row = an_inbox(&rig, &plain, start + HOUR);
        an_admit(&mut rig);
        assert_eq!(an_inbox_rows(&rig), 0);
        let r = stored_record(&rig, &task);
        assert_eq!(r.principal, PHONE);
        let hw::Request::Enqueue {
            host: target,
            route_id,
            route_revision,
            task: t,
            ..
        } = &req
        else {
            unreachable!()
        };
        assert_eq!(
            r.digest,
            hw::digest(&serde_json::to_vec(&(target, route_id, route_revision, t)).unwrap()),
            "work_enqueue's digest of the same request"
        );
        let list = rig.bridge.membership.as_ref().unwrap().membership();
        assert_eq!(
            r.delegated,
            Admission::for_native(
                list,
                AN_PHONE,
                "rm",
                1,
                MailboxProvenance {
                    object_id: row.id.clone(),
                    signed_seq: list.head().seq,
                }
            )
        );
        assert_eq!(
            (r.status.state, r.status.detail.as_str()),
            (WorkState::Queued, "waiting for a ready agent")
        );
        assert_eq!(an_refusal(&rig, &row), None);
        assert_eq!(
            status(ask(&mut rig, &host.s.phone, Q::Query(&task))),
            r.status
        );
        run(&mut rig, &task, "AN_RUNS").await;
        assert_eq!(
            stored_record(&rig, &task).status.state,
            WorkState::Completed
        );
    });
}

/// §3.3 ("on the pass after a commit decided an object"): a task sealed by
/// the phone is read through the native mailbox; its page's commit marks
/// admission due, and the very next pass admits it, host work's cadence
/// held off.
#[test]
fn an_admission_runs_on_the_pass_after_a_page_commits() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let host = mb_host(&mut rig, root, &os);
        let (plain, _) = an_task(&rig, "AN_E2E", start + HOUR);
        let object = an_sealed(&rig, &host, &plain, start - 1_000, start + HOUR);
        rig.bridge.work.admit_due = false;
        nm_heads(&mut rig, None, Some((NM_MAILBOX, 1)));
        let (syncs, _) = mb_out(&mut rig);
        mb_receive(&mut rig, &mb_page(&syncs[0], 1, &[object]));
        assert_eq!(nm_store(&rig).inbox, 1);
        assert!(rig.bridge.work.admit_due, "admission due on the next pass");
        hold_host_work(&mut rig);
        rig.bridge.tick(&mut rig.app, &mut rig.sessions, false);
        assert!(an_record(&rig, plain.task_id()).is_some(), "admitted");
        assert_eq!(an_inbox_rows(&rig), 0);
    });
}

/// §3.3 step 2, before any record (security review M1): a native without
/// `control` at the committed head (`no_control`), or without it at some
/// head since the one it signed at (`control_lapsed`: a regained control
/// doesn't revive what was signed before it was lost), gets a refusal row
/// and no record, whatever its object: a task, a task already past its
/// deadline (no closed record either), a refused task's `closed` row, a
/// stop. The row goes. What it signs once it holds `control` again is
/// admitted.
#[test]
fn an_the_senders_standing_comes_before_any_record() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let mut host = mb_host(&mut rig, root, &os);
        let signed = an_head(&rig);
        let (queued, _) = an_task(&rig, "AN_NO_CONTROL", start + HOUR);
        let (late, _) = an_task(&rig, "AN_NO_CONTROL_LATE", start + HOUR);
        let entry = host.s.log.set_native_roles(AN_PHONE, &["view"]);
        an_carry(&mut rig, &host, entry);
        let task_row = an_inbox_from(&rig, AN_PHONE, &queued, start + HOUR, Some(signed));
        // Its deadline passed: a closed `expired` record if it stood.
        let late_row = an_row(
            &rig,
            AN_PHONE,
            "task",
            &late.to_bytes().unwrap(),
            start - 1,
            Some(signed),
        );
        let closed_task = uuid::Uuid::new_v4().to_string();
        let closed_row = an_closed(&rig, &closed_task, start + HOUR, "invalid_task");
        let cancel_row = an_inbox(&rig, &an_cancel(queued.task_id()), start + HOUR);
        an_admit(&mut rig);
        assert_eq!(an_inbox_rows(&rig), 0);
        for row in [&task_row, &late_row, &cancel_row] {
            assert_eq!(an_refusal(&rig, row).as_deref(), Some("no_control"));
        }
        // The closed row's refusal row is the mailbox's, its first reason
        // kept (admission's own goes to runtime.log).
        assert_eq!(
            an_refusal(&rig, &closed_row).as_deref(),
            Some("invalid_task")
        );
        for task in [queued.task_id(), late.task_id(), closed_task.as_str()] {
            assert!(an_record(&rig, task).is_none(), "no record of {task}");
        }
        assert!(an_stops(&rig).is_empty(), "no early stop kept");
        // `control` again: what was signed before it lapsed stays refused.
        let entry = host.s.log.set_native_roles(AN_PHONE, &["control", "view"]);
        an_carry(&mut rig, &host, entry);
        let (again, _) = an_task(&rig, "AN_LAPSED", start + HOUR);
        let lapsed = an_inbox_from(&rig, AN_PHONE, &again, start + HOUR, Some(signed));
        an_admit(&mut rig);
        assert_eq!(an_refusal(&rig, &lapsed).as_deref(), Some("control_lapsed"));
        assert!(an_record(&rig, again.task_id()).is_none());
        let (now, _) = an_task(&rig, "AN_REGAINED", start + HOUR);
        let fresh = an_inbox(&rig, &now, start + HOUR);
        an_admit(&mut rig);
        assert_eq!(an_refusal(&rig, &fresh), None);
        assert_eq!(
            stored_record(&rig, now.task_id()).status.state,
            WorkState::Queued
        );
    });
}

/// §3.3 step 3, §3.4: a task whose deadline passed on `D` before admission
/// took it is a closed record, `expired`, `expired before the host took
/// it`, its deadline the envelope's (the row's `expires_at`, here not the
/// plaintext's, which a real object can't differ from), delegated with its
/// provenance, so the phone's `work_query` finds it; no reply. Not judged
/// expired under a pending clock anchor.
#[test]
fn an_a_task_past_its_deadline_is_a_closed_expired_record() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let host = mb_host(&mut rig, root, &os);
        let (plain, _) = an_task(&rig, "AN_EXPIRED", start + HOUR);
        let task = plain.task_id().to_owned();
        let row = an_row(
            &rig,
            AN_PHONE,
            "task",
            &plain.to_bytes().unwrap(),
            start + 1_000,
            None,
        );
        os.pass(2_000);
        rig.bridge.take_reading();
        an_admit(&mut rig);
        assert_eq!(an_inbox_rows(&rig), 0);
        assert_eq!(
            settled(&rig, &task),
            (WorkState::Expired, details::EXPIRED_BEFORE_TAKEN.into())
        );
        let r = stored_record(&rig, &task);
        assert_eq!(r.task.expires_at, start + 1_000, "the envelope's deadline");
        assert_eq!(r.principal, PHONE);
        let admission = r.delegated.clone().expect("delegated");
        assert_eq!(admission.mailbox.unwrap().object_id, row.id);
        assert_eq!(an_refusal(&rig, &row), None);
        let read = status(ask(&mut rig, &host.s.phone, Q::Query(&task)));
        assert_eq!(
            (read.state, read.detail.as_str()),
            (WorkState::Expired, details::EXPIRED_BEFORE_TAKEN)
        );
        assert_eq!(
            ask(&mut rig, &host.s.phone, Q::Reply(&task)),
            Ok(ResultBody::Reply { reply: None })
        );
    });
}

/// §3.3 step 4: the route, `direct` (a native holding `control`) or a
/// configured route whose principals name it, at the revision named. A
/// route the host doesn't have, another revision, a route that doesn't
/// consent to the phone (`rh`, `project:build`'s), or `direct` at another
/// revision: a closed record, `failed`, `not admitted: route changed`,
/// recording the route as named. `direct` at revision 1 admits it.
#[test]
fn an_a_route_that_doesnt_admit_it_closes_the_task() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let _host = mb_host(&mut rig, root, &os);
        let (base, _) = an_task(&rig, "AN_ROUTE", start + HOUR);
        let routes = [("zz", 1), ("rm", 2), ("rh", 1), (hw::DIRECT_ROUTE, 2)];
        for (id, revision) in routes {
            let plain = an_edit(&base, |route_id, route_revision, task| {
                *route_id = id.into();
                *route_revision = revision;
                task.task_id = uuid::Uuid::new_v4().to_string();
            });
            let row = an_inbox(&rig, &plain, start + HOUR);
            an_admit(&mut rig);
            assert_eq!(
                settled(&rig, plain.task_id()),
                (
                    WorkState::Failed,
                    details::NOT_ADMITTED_ROUTE_CHANGED.into()
                ),
                "{id} at {revision}"
            );
            let r = stored_record(&rig, plain.task_id());
            assert_eq!((r.route_id.as_str(), r.route_revision), (id, revision));
            assert_eq!(an_refusal(&rig, &row), None);
        }
        let direct = an_edit(&base, |route_id, _, task| {
            *route_id = hw::DIRECT_ROUTE.into();
            task.task_id = uuid::Uuid::new_v4().to_string();
        });
        an_inbox(&rig, &direct, start + HOUR);
        an_admit(&mut rig);
        let r = stored_record(&rig, direct.task_id());
        assert_eq!(
            (r.status.state, r.route_id.as_str()),
            (WorkState::Queued, hw::DIRECT_ROUTE)
        );
    });
}

/// §3.3 step 5 (owner decision 2026-12-14): a target session the host
/// doesn't have, of another process generation, or no longer running is a
/// closed record, `failed`, `not admitted: target session ended`. One whose
/// project is still being read waits in the inbox (no record, no failure
/// counted) and is admitted once it is known.
#[test]
fn an_a_target_session_that_ended_closes_the_task() {
    use crate::runtime::broker::SessionState;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let _host = mb_host(&mut rig, root, &os);
        let (base, _) = an_task(&rig, "AN_TARGET", start + HOUR);
        let fresh = |edit: &dyn Fn(&mut hw::WorkTask)| {
            an_edit(&base, |_, _, task| {
                task.task_id = uuid::Uuid::new_v4().to_string();
                edit(task);
            })
        };
        let unknown = fresh(&|task| task.target.session_id = SessionId::new().to_string());
        let other_gen = fresh(&|task| task.target.process_gen = uuid::Uuid::new_v4().to_string());
        for plain in [&unknown, &other_gen] {
            an_inbox(&rig, plain, start + HOUR);
        }
        an_admit(&mut rig);
        let ended = (
            WorkState::Failed,
            details::NOT_ADMITTED_TARGET_ENDED.to_string(),
        );
        assert_eq!(settled(&rig, unknown.task_id()), ended);
        assert_eq!(settled(&rig, other_gen.task_id()), ended);
        // The session exited.
        let exited = fresh(&|_| {});
        an_inbox(&rig, &exited, start + HOUR);
        rig.sessions.get_mut(&rig.sid).unwrap().state = SessionState::Exited;
        an_admit(&mut rig);
        rig.sessions.get_mut(&rig.sid).unwrap().state = SessionState::Running;
        assert_eq!(settled(&rig, exited.task_id()), ended);
        // Its project still being read: the row waits.
        let sid = rig.sid.to_string();
        let key = rig.bridge.projects.key_of(&sid).map(String::from);
        rig.bridge.projects.forget(&sid);
        let reading = fresh(&|_| {});
        an_inbox(&rig, &reading, start + HOUR);
        an_admit(&mut rig);
        an_admit(&mut rig);
        assert_eq!(an_inbox_rows(&rig), 1, "it waits");
        assert!(an_record(&rig, reading.task_id()).is_none());
        assert!(
            rig.bridge.work.native_admit_failures.is_empty(),
            "no failure"
        );
        rig.bridge.projects.session(&sid, key);
        an_admit(&mut rig);
        assert_eq!(an_inbox_rows(&rig), 0);
        assert_eq!(
            stored_record(&rig, reading.task_id()).status.state,
            WorkState::Queued
        );
    });
}

/// §3.3 step 6: the phone's 64 unresolved outcomes close a new task
/// `not admitted: too many unresolved outcomes`; the 256 unfinished tasks
/// close one `not admitted: the host is at capacity`, stored all the same
/// (a closed record takes no queue slot).
#[test]
fn an_the_limits_close_the_task_with_their_text() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let _host = mb_host(&mut rig, root, &os);
        let (first, _) = an_task(&rig, "AN_FIRST", start + HOUR);
        an_inbox(&rig, &first, start + HOUR);
        an_admit(&mut rig);
        let template = stored_record(&rig, first.task_id());
        let unknown = unknown_outcomes(&rig, &template, PHONE, 64);
        let (over, _) = an_task(&rig, "AN_UNRESOLVED", start + HOUR);
        an_inbox(&rig, &over, start + HOUR);
        an_admit(&mut rig);
        assert_eq!(
            settled(&rig, over.task_id()),
            (WorkState::Failed, details::NOT_ADMITTED_UNRESOLVED.into())
        );
        for id in &unknown {
            end_alert(&rig, id);
        }
        // The host's 256 unfinished tasks.
        let store = rig.bridge.work.store.as_ref().unwrap();
        for _ in 1..crate::runtime::host_work::MAX_QUEUED {
            let mut r = template.clone();
            let id = uuid::Uuid::new_v4().to_string();
            r.task.task_id = id.clone();
            r.status.task_id = id;
            assert!(store.enqueue(&r).unwrap());
        }
        let (full, _) = an_task(&rig, "AN_FULL", start + HOUR);
        an_inbox(&rig, &full, start + HOUR);
        an_admit(&mut rig);
        assert_eq!(
            settled(&rig, full.task_id()),
            (WorkState::Failed, details::NOT_ADMITTED_AT_CAPACITY.into())
        );
        assert_eq!(an_inbox_rows(&rig), 0);
    });
}

/// §3.4: a task the native mailbox refused after its copy proved the
/// phone's, for what it says (`invalid_task`), kept as a `closed` row,
/// becomes a closed record after its dedup and the phone's standing:
/// `failed`, `not admitted: invalid_task`, its ids as read, its deadline
/// the envelope's, nothing else of the task (no prompt). The same refusal
/// again (a copy sealed again) is nothing more; another of that task id is
/// `request_id_reused` (a runtime.log line: the row's refusal row is the
/// mailbox's, which keeps its first reason), no record; so is the phone's
/// channel `work_enqueue` of that id.
#[test]
fn an_a_refused_tasks_closed_row_becomes_not_admitted() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let host = mb_host(&mut rig, root, &os);
        let task = uuid::Uuid::new_v4().to_string();
        let row = an_closed(&rig, &task, start + HOUR, "invalid_task");
        an_admit(&mut rig);
        assert_eq!(an_inbox_rows(&rig), 0);
        assert_eq!(
            settled(&rig, &task),
            (WorkState::Failed, details::NOT_ADMITTED_INVALID_TASK.into())
        );
        let r = stored_record(&rig, &task);
        assert_eq!(r.task.expires_at, start + HOUR);
        assert!(r.task.prompt.is_empty() && r.task.context.is_empty());
        assert_eq!(r.principal, PHONE);
        assert_eq!(r.delegated.unwrap().mailbox.unwrap().object_id, row.id);
        let read = status(ask(&mut rig, &host.s.phone, Q::Query(&task)));
        assert_eq!(read.detail, details::NOT_ADMITTED_INVALID_TASK);
        // The same refusal again: nothing more.
        let mut kept = an_record(&rig, &task).unwrap();
        let db = &rig.bridge.work.store.as_ref().unwrap().db;
        let workflow: String = db
            .query_row(
                "SELECT json_extract(record,'$.task.workflow_id') FROM work WHERE id=?1",
                [&task],
                |r| r.get(0),
            )
            .unwrap();
        let again = crate::runtime::delegated::native_mail_store::ClosedRow {
            task_id: task.clone(),
            workflow_id: workflow,
            expires_at: start + HOUR,
            reason: "invalid_task".into(),
        };
        let again_row = an_closed_of(&rig, &again);
        an_admit(&mut rig);
        assert_eq!(an_inbox_rows(&rig), 0);
        assert_eq!(
            an_refusal(&rig, &again_row).as_deref(),
            Some("invalid_task"),
            "the mailbox's own, nothing more"
        );
        kept.status.receipt_id = an_record(&rig, &task).unwrap().status.receipt_id;
        assert_eq!(
            an_json(&an_record(&rig, &task).unwrap()),
            an_json(&kept),
            "unchanged"
        );
        // Another refusal of that id: `request_id_reused` (to runtime.log;
        // its refusal row the mailbox's, kept), no record.
        let other = an_closed(&rig, &task, start + HOUR, "attachments_not_allowed");
        an_admit(&mut rig);
        assert_eq!(an_inbox_rows(&rig), 0);
        assert_eq!(
            an_refusal(&rig, &other).as_deref(),
            Some("attachments_not_allowed")
        );
        assert_eq!(an_json(&an_record(&rig, &task).unwrap()), an_json(&kept));
        // The channel's task of that id.
        let (_, mut req) = an_task(&rig, "AN_CLOSED_ID", start + HOUR);
        if let hw::Request::Enqueue { task: t, .. } = &mut req {
            t.task_id = task.clone();
        }
        assert_eq!(
            as_phone(&mut rig, &host.s.phone, &req),
            Err("request_id_reused".into())
        );
    });
}

/// §1.6, §3.8: one task, one identity, two transports. The channel's
/// `work_enqueue` first, then the mailbox copy of the same request: a
/// duplicate, nothing more (no refusal row, the record as it was). The
/// mailbox copy first, then the channel's: the channel's answer is the
/// task's status, nothing stored again. Another request of that task id is
/// `request_id_reused` either way (a refusal row from the mailbox, the
/// error on the channel), and so is another native's. The stops too: a
/// channel `work_cancel`, then the mailbox's `cancel` of the same task,
/// changes nothing more.
#[test]
fn an_one_task_whichever_transport_comes_first() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let mut host = mb_host(&mut rig, root, &os);
        // The channel first.
        let (plain, req) = an_task(&rig, "AN_CHANNEL_FIRST", start + HOUR);
        let task = plain.task_id().to_owned();
        as_phone(&mut rig, &host.s.phone, &req).unwrap();
        let before = stored_record(&rig, &task);
        let copy = an_inbox(&rig, &plain, start + HOUR);
        an_admit(&mut rig);
        assert_eq!(an_inbox_rows(&rig), 0);
        assert_eq!(an_refusal(&rig, &copy), None);
        assert_eq!(
            an_json(&stored_record(&rig, &task)),
            an_json(&before),
            "the channel's record"
        );
        let other = an_edit(&plain, |_, _, t| t.prompt = "AN_OTHER".into());
        let reused = an_inbox(&rig, &other, start + HOUR);
        an_admit(&mut rig);
        assert_eq!(
            an_refusal(&rig, &reused).as_deref(),
            Some("request_id_reused")
        );
        assert_eq!(an_json(&stored_record(&rig, &task)), an_json(&before));
        // The mailbox first.
        let (plain, req) = an_task(&rig, "AN_MAILBOX_FIRST", start + HOUR);
        let task = plain.task_id().to_owned();
        an_inbox(&rig, &plain, start + HOUR);
        an_admit(&mut rig);
        let before = stored_record(&rig, &task);
        assert_eq!(
            status(as_phone(&mut rig, &host.s.phone, &req)),
            before.status
        );
        assert_eq!(
            an_json(&stored_record(&rig, &task)),
            an_json(&before),
            "nothing stored again"
        );
        let mut other = req.clone();
        if let hw::Request::Enqueue { task: t, .. } = &mut other {
            t.prompt = "AN_OTHER".into();
        }
        assert_eq!(
            as_phone(&mut rig, &host.s.phone, &other),
            Err("request_id_reused".into())
        );
        // Another native's task of that id.
        an_tablet(&mut rig, &mut host);
        let theirs = an_inbox_from(&rig, AN_TABLET, &plain, start + HOUR, None);
        an_admit(&mut rig);
        assert_eq!(
            an_refusal(&rig, &theirs).as_deref(),
            Some("request_id_reused")
        );
        assert_eq!(an_json(&stored_record(&rig, &task)), an_json(&before));
        // A channel cancel, then the mailbox's.
        status(ask(&mut rig, &host.s.phone, Q::Cancel(&task)));
        let cancelled = stored_record(&rig, &task);
        assert_eq!(cancelled.status.state, WorkState::Cancelled);
        let cancel = an_inbox(&rig, &an_cancel(&task), start + HOUR);
        an_admit(&mut rig);
        assert_eq!(an_refusal(&rig, &cancel), None);
        assert_eq!(an_json(&stored_record(&rig, &task)), an_json(&cancelled));
        assert!(an_stops(&rig).is_empty());
    });
}

/// §3.5, `cancel`: `work_cancel`'s delegated rule on the phone's own task.
/// Queued (behind another turn): `cancelled before submission`. Its attempt
/// waiting `accepted`: the durable cancel mark (`cancel_id`, the stop's
/// object id) in the row's transaction, then its withdrawal: the task
/// settles `cancelled`, never written. Running: nothing. Another native's
/// cancel of the phone's task: nothing, no refusal.
#[test]
fn an_cancel_follows_work_cancels_delegated_rule() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let mut host = mb_host(&mut rig, root, &os);
        r9_link_up(&mut rig);
        let phone = host.s.phone.clone();
        let running = phone_task(&mut rig, &phone, "AN_C_RUN", start + 3 * HOUR);
        turn_journaled(&mut rig, &running, "AN_C_RUN").await;
        let behind = "waiting for an earlier task on this session";
        let queued = phone_task(&mut rig, &phone, "AN_C_QUEUED", start + 3 * HOUR);
        blocked(&mut rig, &queued, behind).await;
        an_inbox(&rig, &an_cancel(&queued), start + HOUR);
        an_admit(&mut rig);
        assert_eq!(
            settled(&rig, &queued),
            (WorkState::Cancelled, CANCELLED_BEFORE_SUBMISSION.into())
        );
        // Its attempt waits `accepted` behind the turn.
        let accepted = phone_task(&mut rig, &phone, "AN_C_ACCEPTED", start + 3 * HOUR);
        blocked(&mut rig, &accepted, behind).await;
        let attempt = attempt_behind_the_turn(&mut rig, &accepted, "AN_C_ACCEPTED");
        let row = an_inbox(&rig, &an_cancel(&accepted), start + HOUR);
        an_admit(&mut rig);
        assert_eq!(an_inbox_rows(&rig), 0);
        assert_eq!(stored_record(&rig, &accepted).cancel_id, Some(row.id));
        rig.until(|r| stored_record(r, &accepted).status.state == WorkState::Cancelled)
            .await;
        let receipt = rig
            .bridge
            .host
            .attempt_receipt(&attempt, &accepted)
            .unwrap();
        assert_eq!(receipt.state, wire::ReceiptState::Rejected);
        // Running: nothing.
        let before = stored_record(&rig, &running).status;
        let row = an_inbox(&rig, &an_cancel(&running), start + HOUR);
        an_admit(&mut rig);
        assert_eq!(stored_record(&rig, &running).status, before);
        assert_eq!(an_refusal(&rig, &row), None);
        // Another native's cancel of the phone's task.
        an_tablet(&mut rig, &mut host);
        let fourth = phone_task(&mut rig, &phone, "AN_C_THEIRS", start + 3 * HOUR);
        blocked(&mut rig, &fourth, behind).await;
        let theirs = an_inbox_from(&rig, AN_TABLET, &an_cancel(&fourth), start + HOUR, None);
        an_admit(&mut rig);
        assert_eq!(
            stored_record(&rig, &fourth).status.state,
            WorkState::Blocked
        );
        assert_eq!(an_refusal(&rig, &theirs), None);
        assert!(!input(&rig).contains("AN_C_QUEUED") && !input(&rig).contains("AN_C_ACCEPTED"));
    });
}

/// §3.5, `complete`: `work_complete`'s rule. The phone's task awaiting its
/// result (its reply's context still publishing, task-results.md §1.5)
/// completes with the snapshot; the same complete again changes nothing;
/// another result is `request_id_reused` (a refusal row), the task as it
/// was. A task not awaiting its result: nothing.
#[test]
fn an_complete_follows_work_completes_rule() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let host = mb_host(&mut rig, root, &os);
        r9_link_up(&mut rig);
        let phone = host.s.phone.clone();
        let task = phone_task(&mut rig, &phone, "AN_COMPLETE", start + 3 * HOUR);
        run_awaiting(&mut rig, &task, "AN_COMPLETE", "the answer").await;
        let done = NativePlain::Complete {
            task_id: task.clone(),
            result: ad_snapshot(),
        };
        an_inbox(&rig, &done, start + HOUR);
        an_admit(&mut rig);
        let r = stored_record(&rig, &task);
        assert_eq!(
            (r.status.state, r.status.detail.as_str()),
            (
                WorkState::Completed,
                crate::runtime::host_work::RESULT_PUBLISHED
            )
        );
        assert_eq!(r.status.result, Some(ad_snapshot()));
        let again = an_inbox(&rig, &done, start + HOUR);
        an_admit(&mut rig);
        assert_eq!(an_refusal(&rig, &again), None);
        let mut other = ad_snapshot();
        other.text = "another".into();
        other.digest = hw::digest(b"another");
        let other = an_inbox(
            &rig,
            &NativePlain::Complete {
                task_id: task.clone(),
                result: other,
            },
            start + HOUR,
        );
        an_admit(&mut rig);
        assert_eq!(
            an_refusal(&rig, &other).as_deref(),
            Some("request_id_reused")
        );
        assert_eq!(an_json(&stored_record(&rig, &task)), an_json(&r));
        // Not awaiting its result.
        let queued = phone_task(&mut rig, &phone, "AN_COMPLETE_Q", start + 3 * HOUR);
        let before = stored_record(&rig, &queued).status;
        an_inbox(
            &rig,
            &NativePlain::Complete {
                task_id: queued.clone(),
                result: ad_snapshot(),
            },
            start + HOUR,
        );
        an_admit(&mut rig);
        assert_eq!(stored_record(&rig, &queued).status, before);
    });
}

/// §3.5, `interrupt` (no `rollback`): `work_interrupt`'s rule. The phone's
/// running task's turn gets one Esc, written once the row's removal
/// commits (no intent: one-shot); the turn ends interrupted and the task
/// fails with it. Another interrupt of the ended task does nothing; nor
/// does one of a task not running yet.
#[test]
fn an_interrupt_stops_a_running_turn_once() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let host = mb_host(&mut rig, root, &os);
        r9_link_up(&mut rig);
        let phone = host.s.phone.clone();
        let task = phone_task(&mut rig, &phone, "AN_I_RUN", start + 3 * HOUR);
        turn_journaled(&mut rig, &task, "AN_I_RUN").await;
        let attempt = stored_record(&rig, &task).status.receipt_id;
        let waiting = phone_task(&mut rig, &phone, "AN_I_WAIT", start + 3 * HOUR);
        blocked(
            &mut rig,
            &waiting,
            "waiting for an earlier task on this session",
        )
        .await;
        an_inbox(&rig, &an_interrupt(&waiting, None), start + HOUR);
        an_inbox(&rig, &an_interrupt(&task, None), start + HOUR);
        an_admit(&mut rig);
        assert_eq!(an_inbox_rows(&rig), 0);
        assert!(pending_write(&rig, &attempt).is_some(), "the Esc");
        settle(&mut rig).await;
        rig.until(|r| escs(r) == 1).await;
        assert!(intents(&rig, &task).is_empty(), "one-shot");
        assert!(intents(&rig, &waiting).is_empty());
        turn_interrupted(&mut rig, &task).await;
        rig.until(|r| stored_record(r, &task).status.state == WorkState::Failed)
            .await;
        an_inbox(&rig, &an_interrupt(&task, None), start + HOUR);
        an_admit(&mut rig);
        settle(&mut rig).await;
        passes(&mut rig, 2);
        assert_eq!(escs(&rig), 1, "nothing for an ended task");
        assert_eq!(
            settled(&rig, &task),
            (WorkState::Failed, TURN_INTERRUPTED.into())
        );
    });
}

/// §3.5, `interrupt` with `rollback` (#265's code path): the running
/// task's turn gets its Esc, and the rollback task, the phone's through
/// `direct`, `rollback_of` the task, its provenance the stop's object, is
/// stored with a durable stop intent in the row's transaction; it runs
/// after the stopped turn. The same rollback again is a plain interrupt
/// (no second task, no second Esc); another rollback of the task is
/// refused whole (`forbidden`, a refusal row, nothing stored).
#[test]
fn an_interrupt_with_rollback_stops_and_queues_the_rollback() {
    use atem_client::session::framing;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let host = mb_host(&mut rig, root, &os);
        r9_link_up(&mut rig);
        let phone = host.s.phone.clone();
        let task = phone_task(&mut rig, &phone, "AN_RB_RUN", start + 3 * HOUR);
        turn_journaled(&mut rig, &task, "AN_RB_RUN").await;
        let attempt = stored_record(&rig, &task).status.receipt_id;
        let rb = rollback_id();
        let row = an_inbox(&rig, &an_interrupt(&task, Some(&rb)), start + HOUR);
        an_admit(&mut rig);
        assert_eq!(an_inbox_rows(&rig), 0);
        assert!(pending_write(&rig, &attempt).is_some(), "the Esc");
        let r = rollback_record(&rig, &rb).expect("the rollback task stored");
        assert_eq!(r.principal, PHONE);
        assert_eq!(r.route_id, hw::DIRECT_ROUTE);
        assert_eq!(r.rollback_of.clone().unwrap().task_id, task);
        assert_eq!(r.task.prompt, framing::rollback_line(&task, false));
        assert_eq!(
            r.delegated.clone().unwrap().mailbox.unwrap().object_id,
            row.id
        );
        let stops = intents(&rig, &task);
        assert_eq!(stops.len(), 1, "{stops:?}");
        assert_eq!(
            (&stops[0].attempt_id, &stops[0].reason),
            (&attempt, &IntentReason::Stop)
        );
        settle(&mut rig).await;
        rig.until(|r| escs(r) == 1).await;
        // The same request again: a plain interrupt.
        let tasks = task_count(&rig);
        let again = an_inbox(&rig, &an_interrupt(&task, Some(&rb)), start + HOUR);
        an_admit(&mut rig);
        assert_eq!(an_refusal(&rig, &again), None);
        assert_eq!(task_count(&rig), tasks, "no second task");
        // Another rollback of it: refused whole.
        let rb2 = rollback_id();
        let second = an_inbox(&rig, &an_interrupt(&task, Some(&rb2)), start + HOUR);
        an_admit(&mut rig);
        assert_eq!(an_refusal(&rig, &second).as_deref(), Some("forbidden"));
        assert!(rollback_record(&rig, &rb2).is_none());
        assert_eq!(task_count(&rig), tasks);
        turn_interrupted(&mut rig, &task).await;
        turn_journaled(&mut rig, &rb, &framing::rollback_line(&task, true)).await;
        settle(&mut rig).await;
        assert_eq!(escs(&rig), 1);
        assert_eq!(
            settled(&rig, &task),
            (WorkState::Failed, TURN_INTERRUPTED.into())
        );
    });
}

/// §3.5 `interrupt` with `rollback`, the turn not shown running yet (its
/// prompt just pasted): no Esc can go, so the rollback task is stored with
/// its durable stop intent, which delivers the Esc once the turn shows.
/// A task that ended gets its rollback task and no Esc; one that never
/// started gets nothing.
#[test]
fn an_rollback_when_the_turn_isnt_shown_ended_or_never_started() {
    use atem_client::session::framing;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let host = mb_host(&mut rig, root, &os);
        r9_link_up(&mut rig);
        let phone = host.s.phone.clone();
        let task = phone_task(&mut rig, &phone, "AN_RB_SHOWN", start + 3 * HOUR);
        turn_journaled(&mut rig, &task, "AN_RB_SHOWN").await;
        let attempt = stored_record(&rig, &task).status.receipt_id;
        let waiting = phone_task(&mut rig, &phone, "AN_RB_NEVER", start + 3 * HOUR);
        blocked(
            &mut rig,
            &waiting,
            "waiting for an earlier task on this session",
        )
        .await;
        let never = rollback_id();
        an_inbox(&rig, &an_interrupt(&waiting, Some(&never)), start + HOUR);
        rig.sessions.get_mut(&rig.sid).unwrap().chat_v1 = false;
        let rb = rollback_id();
        an_inbox(&rig, &an_interrupt(&task, Some(&rb)), start + HOUR);
        an_admit(&mut rig);
        assert_eq!(an_inbox_rows(&rig), 0);
        assert!(rollback_record(&rig, &never).is_none(), "never started");
        assert_eq!(pending_write(&rig, &attempt), None, "no Esc yet");
        assert!(rollback_record(&rig, &rb).is_some());
        assert_eq!(intents(&rig, &task)[0].reason, IntentReason::Stop);
        rig.sessions.get_mut(&rig.sid).unwrap().chat_v1 = true;
        rig.until(|r| escs(r) == 1).await;
        turn_interrupted(&mut rig, &task).await;
        turn_journaled(&mut rig, &rb, &framing::rollback_line(&task, true)).await;
        complete(&mut rig, &rb).await;
        // The waiting task runs and ends: its rollback, no Esc.
        run(&mut rig, &waiting, "AN_RB_NEVER").await;
        let ended = rollback_id();
        an_inbox(&rig, &an_interrupt(&waiting, Some(&ended)), start + HOUR);
        an_admit(&mut rig);
        let r = rollback_record(&rig, &ended).expect("queued");
        assert_eq!(r.rollback_of.unwrap().task_id, waiting);
        assert!(intents(&rig, &waiting).is_empty(), "nothing to stop");
        turn_journaled(&mut rig, &ended, &framing::rollback_line(&waiting, true)).await;
        settle(&mut rig).await;
        assert_eq!(escs(&rig), 1, "never an Esc for an ended task");
    });
}

/// The coordinator's ruling on row 8: a plain `interrupt` of a turn not
/// shown running yet (`AttemptNow::NotShown`: here the chat withheld, as
/// for a prompt just pasted) is never lost. The row settles at once with
/// the durable stop intent (#265's `IntentReason::Stop`, no rollback task),
/// and no Esc goes yet; once the turn shows, the intent writes exactly one
/// Esc. A second task's plain `interrupt` in the same window, whose attempt
/// then ends without the turn ever showing (the agent exits): the intent
/// ends with it, nothing written.
#[test]
fn an_a_plain_interrupt_of_a_turn_not_shown_keeps_a_durable_stop() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let host = mb_host(&mut rig, root, &os);
        r9_link_up(&mut rig);
        let phone = host.s.phone.clone();
        // Shown later: one Esc.
        let task = phone_task(&mut rig, &phone, "AN_NOT_SHOWN", start + 3 * HOUR);
        turn_journaled(&mut rig, &task, "AN_NOT_SHOWN").await;
        let attempt = stored_record(&rig, &task).status.receipt_id;
        rig.sessions.get_mut(&rig.sid).unwrap().chat_v1 = false;
        let row = an_inbox(&rig, &an_interrupt(&task, None), start + HOUR);
        an_admit(&mut rig);
        assert_eq!(an_inbox_rows(&rig), 0, "settled at once");
        assert_eq!(an_refusal(&rig, &row), None);
        let stops = intents(&rig, &task);
        assert_eq!(stops.len(), 1);
        assert_eq!(
            (&stops[0].attempt_id, &stops[0].reason, stops[0].done_ms),
            (&attempt, &IntentReason::Stop, None)
        );
        assert!(
            rig.bridge
                .work
                .store
                .as_ref()
                .unwrap()
                .rollback_task_of(&task)
                .unwrap()
                .is_none(),
            "no rollback task"
        );
        assert_eq!(pending_write(&rig, &attempt), None, "no Esc yet");
        passes(&mut rig, 3);
        settle(&mut rig).await;
        assert_eq!(escs(&rig), 0, "never a blind Esc");
        rig.sessions.get_mut(&rig.sid).unwrap().chat_v1 = true;
        rig.until(|r| escs(r) == 1).await;
        turn_interrupted(&mut rig, &task).await;
        rig.until(|r| intents(r, &task)[0].done_ms.is_some()).await;
        passes(&mut rig, 3);
        settle(&mut rig).await;
        assert_eq!(escs(&rig), 1, "exactly one Esc");

        // Never shown: the attempt ends first.
        let other = phone_task(&mut rig, &phone, "AN_NEVER_SHOWN", start + 3 * HOUR);
        turn_journaled(&mut rig, &other, "AN_NEVER_SHOWN").await;
        let attempt = stored_record(&rig, &other).status.receipt_id;
        rig.sessions.get_mut(&rig.sid).unwrap().chat_v1 = false;
        an_inbox(&rig, &an_interrupt(&other, None), start + HOUR);
        an_admit(&mut rig);
        assert_eq!(an_inbox_rows(&rig), 0, "settled at once");
        assert_eq!(intents(&rig, &other).len(), 1);
        std::fs::write(rig.fake.join("exit"), "").unwrap();
        rig.until(|r| intents(r, &other)[0].done_ms.is_some()).await;
        assert_ne!(
            rig.bridge
                .host
                .attempt_receipt(&attempt, &other)
                .unwrap()
                .state,
            wire::ReceiptState::Executing,
            "the attempt ended"
        );
        settle(&mut rig).await;
        assert_eq!(escs(&rig), 1, "nothing written for it");
    });
}

/// §3.5's early stops: a stop whose task isn't here yet is kept, bound to
/// its sender. The task's admission from the mailbox takes it in its own
/// transaction: a `cancel` cancels it; an `interrupt` (with or without
/// rollback) or a `complete` finds it neither running nor awaiting its
/// result, so the task is queued as it came. A channel `work_enqueue` of
/// the task by the same native takes it too (item 7's reading): the reply
/// says `cancelled`. Another native's stop of that task id changes nothing
/// of the phone's task and stays its own.
#[test]
fn an_early_stops_wait_for_their_task_whichever_transport_brings_it() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let mut host = mb_host(&mut rig, root, &os);
        // By mail.
        let (plain, _) = an_task(&rig, "AN_EARLY_MAIL", start + HOUR);
        let task = plain.task_id().to_owned();
        an_inbox(&rig, &an_cancel(&task), start + HOUR);
        an_admit(&mut rig);
        assert_eq!(an_inbox_rows(&rig), 0);
        assert_eq!(
            an_stops(&rig),
            [(AN_PHONE.into(), task.clone(), "cancel".into())]
        );
        an_inbox(&rig, &plain, start + HOUR);
        an_admit(&mut rig);
        assert_eq!(
            settled(&rig, &task),
            (WorkState::Cancelled, CANCELLED_BEFORE_SUBMISSION.into())
        );
        assert!(an_stops(&rig).is_empty(), "taken");
        // By a channel.
        let (_, req) = an_task(&rig, "AN_EARLY_CHANNEL", start + HOUR);
        let task = enqueued(&req);
        an_inbox(&rig, &an_cancel(&task), start + HOUR);
        an_admit(&mut rig);
        let answer = status(as_phone(&mut rig, &host.s.phone, &req));
        assert_eq!(
            (answer.state, answer.detail.as_str()),
            (WorkState::Cancelled, CANCELLED_BEFORE_SUBMISSION)
        );
        assert!(an_stops(&rig).is_empty());
        // An interrupt and a complete: taken, nothing changed.
        let (plain, _) = an_task(&rig, "AN_EARLY_OTHERS", start + HOUR);
        let task = plain.task_id().to_owned();
        let rb = rollback_id();
        an_inbox(&rig, &an_interrupt(&task, Some(&rb)), start + HOUR);
        an_inbox(
            &rig,
            &NativePlain::Complete {
                task_id: task.clone(),
                result: ad_snapshot(),
            },
            start + HOUR,
        );
        an_admit(&mut rig);
        assert_eq!(an_stops(&rig).len(), 2);
        an_inbox(&rig, &plain, start + HOUR);
        an_admit(&mut rig);
        assert_eq!(stored_record(&rig, &task).status.state, WorkState::Queued);
        assert!(an_stops(&rig).is_empty());
        assert!(rollback_record(&rig, &rb).is_none());
        // Another native's cancel of a task id the phone then sends.
        an_tablet(&mut rig, &mut host);
        let (plain, _) = an_task(&rig, "AN_EARLY_THEIRS", start + HOUR);
        let task = plain.task_id().to_owned();
        an_inbox_from(&rig, AN_TABLET, &an_cancel(&task), start + HOUR, None);
        an_admit(&mut rig);
        an_inbox(&rig, &plain, start + HOUR);
        an_admit(&mut rig);
        assert_eq!(stored_record(&rig, &task).status.state, WorkState::Queued);
        assert_eq!(
            an_stops(&rig),
            [(AN_TABLET.into(), task.clone(), "cancel".into())]
        );
    });
}

/// An early stop applies only while it would be admitted now: its sender's
/// standing at the head it signed at (a `cancel` signed before the phone
/// lost `control`, then its task sent once it holds it again, cancels
/// nothing), and before its expiry on `D` (one expired meanwhile cancels
/// nothing). The mailbox's minute prune drops an expired one.
#[test]
fn an_an_early_stop_that_no_longer_holds_cancels_nothing() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let mut host = mb_host(&mut rig, root, &os);
        let (lapsed, _) = an_task(&rig, "AN_EARLY_LAPSED", start + HOUR);
        an_inbox(&rig, &an_cancel(lapsed.task_id()), start + HOUR);
        an_admit(&mut rig);
        let entry = host.s.log.set_native_roles(AN_PHONE, &["view"]);
        an_carry(&mut rig, &host, entry);
        let entry = host.s.log.set_native_roles(AN_PHONE, &["control", "view"]);
        an_carry(&mut rig, &host, entry);
        let lapsed = an_edit(&lapsed, |_, _, _| {});
        an_inbox(&rig, &lapsed, start + HOUR);
        an_admit(&mut rig);
        assert_eq!(
            stored_record(&rig, lapsed.task_id()).status.state,
            WorkState::Queued,
            "signed before control lapsed"
        );
        // Expired before its task came.
        let (late, _) = an_task(&rig, "AN_EARLY_EXPIRED", start + HOUR);
        an_inbox(&rig, &an_cancel(late.task_id()), start + 1_000);
        an_admit(&mut rig);
        assert_eq!(an_stops(&rig).len(), 1);
        os.pass(2_000);
        rig.bridge.take_reading();
        an_inbox(&rig, &late, start + HOUR);
        an_admit(&mut rig);
        assert_eq!(
            stored_record(&rig, late.task_id()).status.state,
            WorkState::Queued
        );
        // One kept past its expiry: pruned.
        let (gone, _) = an_task(&rig, "AN_EARLY_PRUNED", start + HOUR);
        an_inbox(&rig, &an_cancel(gone.task_id()), start + 3_000);
        an_admit(&mut rig);
        assert_eq!(an_stops(&rig).len(), 1);
        os.pass(2_000);
        rig.bridge.take_reading();
        rig.bridge.work.native_mail.pruned_at = None;
        mb_tick(&mut rig, &mut host, 1_000);
        assert!(an_stops(&rig).is_empty(), "pruned");
    });
}

/// §3.5: at most 32 early stops per native; a 33rd stays in the inbox,
/// held (holding the phone's starts, as every row does), unchanged pass
/// after pass. It is decided again only when something it waits on changed
/// (a task taking a stop, a prune) or at its own cadence (review M4), and
/// is kept once there is room.
#[test]
fn an_the_33rd_early_stop_stays_held_in_the_inbox() {
    use crate::runtime::delegated::native_mail_store::MAX_EARLY_STOPS;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let _host = mb_host(&mut rig, root, &os);
        let (first, _) = an_task(&rig, "AN_33", start + HOUR);
        an_inbox(&rig, &an_cancel(first.task_id()), start + HOUR);
        for _ in 1..MAX_EARLY_STOPS {
            an_inbox(
                &rig,
                &an_cancel(&uuid::Uuid::new_v4().to_string()),
                start + HOUR,
            );
        }
        let last = uuid::Uuid::new_v4().to_string();
        an_inbox(&rig, &an_cancel(&last), start + HOUR);
        an_admit(&mut rig);
        assert_eq!(an_stops(&rig).len() as u64, MAX_EARLY_STOPS);
        assert_eq!(an_inbox_rows(&rig), 1, "the 33rd stays");
        let held = |rig: &LocalRig| -> bool {
            rig.bridge
                .work
                .store
                .as_ref()
                .unwrap()
                .db
                .query_row("SELECT held FROM native_mailbox_inbox", [], |r| r.get(0))
                .unwrap()
        };
        assert!(held(&rig));
        assert_eq!(
            nm_store(&rig).undecided,
            [AN_PHONE.to_string()].into_iter().collect(),
            "holding the phone's starts"
        );
        an_admit(&mut rig);
        assert_eq!(an_inbox_rows(&rig), 1, "still held");
        // Review M4: a place freed that admission isn't told of: the held
        // row isn't decided again (no write transaction each pass) before
        // its own cadence, then is.
        rig.bridge
            .work
            .store
            .as_ref()
            .unwrap()
            .db
            .execute(
                "DELETE FROM native_stops WHERE object_id=(SELECT object_id FROM native_stops
                    WHERE task_id != ?1 LIMIT 1)",
                [first.task_id()],
            )
            .unwrap();
        an_admit(&mut rig);
        assert_eq!(an_inbox_rows(&rig), 1, "not decided again yet");
        rig.bridge.clock.skip(10_000);
        an_admit(&mut rig);
        assert_eq!(an_inbox_rows(&rig), 0, "decided at its cadence: kept");
        assert!(an_stops(&rig).iter().any(|(_, task, _)| *task == last));
        // Another 33rd, held; a task taking its stop (its row after the
        // held one: the 33rd still finds no room in that pass) has it
        // decided again on the next pass: kept.
        let next = uuid::Uuid::new_v4().to_string();
        an_inbox(&rig, &an_cancel(&next), start + HOUR);
        an_admit(&mut rig);
        assert_eq!(an_inbox_rows(&rig), 1);
        assert!(held(&rig));
        an_inbox(&rig, &first, start + HOUR);
        an_admit(&mut rig);
        assert_eq!(
            settled(&rig, first.task_id()),
            (WorkState::Cancelled, CANCELLED_BEFORE_SUBMISSION.into())
        );
        assert_eq!(an_inbox_rows(&rig), 1);
        an_admit(&mut rig);
        assert_eq!(an_inbox_rows(&rig), 0);
        assert!(an_stops(&rig).iter().any(|(_, task, _)| *task == next));
    });
}

/// §3.3: a row that can't be decided (a store fault on its own record)
/// never wedges admission: the rows after it, another native's included,
/// are decided all the same, and it is tried again pass after pass; after
/// `MAX_ADMIT_FAILURES` tries in a row and a minute on the monotonic clock
/// since its first failure (never before both) it is settled: a refusal
/// row `busy`, removed, no record.
#[test]
fn an_a_row_that_keeps_failing_is_settled_after_eight_tries_and_a_minute() {
    use super::super::delegated_admit_pass::MAX_ADMIT_FAILURES;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let mut host = mb_host(&mut rig, root, &os);
        an_tablet(&mut rig, &mut host);
        let (stuck, _) = an_task(&rig, "AN_STUCK", start + HOUR);
        let row = an_inbox(&rig, &stuck, start + HOUR);
        rig.bridge
            .work
            .store
            .as_ref()
            .unwrap()
            .db
            .execute_batch(&format!(
                "CREATE TRIGGER an_fault BEFORE INSERT ON work WHEN NEW.id = '{}'
                BEGIN SELECT RAISE(ABORT, 'disk I/O error'); END;",
                stuck.task_id()
            ))
            .unwrap();
        let next = uuid::Uuid::new_v4().to_string();
        an_inbox_from(&rig, AN_TABLET, &an_cancel(&next), start + HOUR, None);
        an_admit(&mut rig);
        assert_eq!(an_inbox_rows(&rig), 1, "the next row decided");
        assert_eq!(an_stops(&rig).len(), 1);
        for _ in 1..MAX_ADMIT_FAILURES + 4 {
            an_admit(&mut rig);
        }
        assert_eq!(an_inbox_rows(&rig), 1, "not within a minute");
        rig.bridge.clock.skip(59_000);
        an_admit(&mut rig);
        assert_eq!(an_inbox_rows(&rig), 1, "not within a minute");
        rig.bridge.clock.skip(1_000);
        an_admit(&mut rig);
        assert_eq!(an_inbox_rows(&rig), 0, "settled");
        assert_eq!(an_refusal(&rig, &row).as_deref(), Some("busy"));
        assert!(an_record(&rig, stuck.task_id()).is_none());
        assert!(rig.bridge.work.native_admit_failures.is_empty());
    });
}

/// §3.3: a row's admission and its removal are one `BEGIN IMMEDIATE`
/// transaction, so no crash can come between them. Shown by a removal that
/// can't be written (a trigger aborts it): the record the admission wrote
/// in that transaction is rolled back with it (no task), the row stays and
/// is tried again; once the removal writes, the task is admitted once.
#[test]
fn an_a_rows_admission_and_its_removal_commit_together() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let _host = mb_host(&mut rig, root, &os);
        let (plain, _) = an_task(&rig, "AN_ATOMIC", start + HOUR);
        an_inbox(&rig, &plain, start + HOUR);
        let db = |rig: &LocalRig, sql: &str| {
            rig.bridge
                .work
                .store
                .as_ref()
                .unwrap()
                .db
                .execute_batch(sql)
                .unwrap()
        };
        db(
            &rig,
            "CREATE TRIGGER an_keep BEFORE DELETE ON native_mailbox_inbox
            BEGIN SELECT RAISE(ABORT, 'disk I/O error'); END;",
        );
        an_admit(&mut rig);
        an_admit(&mut rig);
        assert_eq!(an_inbox_rows(&rig), 1);
        assert!(an_record(&rig, plain.task_id()).is_none(), "rolled back");
        db(&rig, "DROP TRIGGER an_keep");
        an_admit(&mut rig);
        assert_eq!(an_inbox_rows(&rig), 0);
        assert_eq!(
            stored_record(&rig, plain.task_id()).status.state,
            WorkState::Queued
        );
    });
}

/// §3.3: while hosting is paused the rows wait (host work's pass admits
/// nothing then); once hosting is back the next pass admits them.
#[test]
fn an_rows_wait_while_hosting_is_paused() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let _host = mb_host(&mut rig, root, &os);
        let (plain, _) = an_task(&rig, "AN_PAUSED", start + HOUR);
        an_inbox(&rig, &plain, start + HOUR);
        rig.bridge.work.config.enabled = false;
        passes(&mut rig, 3);
        assert_eq!(an_inbox_rows(&rig), 1, "waits");
        assert!(an_record(&rig, plain.task_id()).is_none());
        rig.bridge.work.config.enabled = true;
        passes(&mut rig, 1);
        assert_eq!(an_inbox_rows(&rig), 0);
        assert!(an_record(&rig, plain.task_id()).is_some());
    });
}

/// The owner's decision of 2026-12-18: while hosting is paused, the
/// mailbox's stops that start nothing are decided and carried out at once,
/// as their channel twin `work_interrupt` is served then: a plain
/// `interrupt` (the running turn's Esc) and a `cancel` (an unstarted task
/// cancelled, an attempt waiting `accepted` withdrawn). Every other row
/// waits in the inbox, the rows behind it decided all the same: a task, a
/// `complete`, and a stop-and-undo (`interrupt` with `rollback`, whose
/// rollback task is a new task; a channel's gets `busy`, `rollback task
/// refused: hosting is paused`). Once hosting resumes they are admitted as
/// before: the task queued, the rollback task stored for the stopped task.
#[test]
fn an_stops_are_decided_while_hosting_is_paused() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let host = mb_host(&mut rig, root, &os);
        r9_link_up(&mut rig);
        let phone = host.s.phone.clone();
        let running = phone_task(&mut rig, &phone, "AN_P_RUN", start + 3 * HOUR);
        turn_journaled(&mut rig, &running, "AN_P_RUN").await;
        let attempt = stored_record(&rig, &running).status.receipt_id;
        let behind = "waiting for an earlier task on this session";
        let queued = phone_task(&mut rig, &phone, "AN_P_QUEUED", start + 3 * HOUR);
        blocked(&mut rig, &queued, behind).await;
        let accepted = phone_task(&mut rig, &phone, "AN_P_ACCEPTED", start + 3 * HOUR);
        blocked(&mut rig, &accepted, behind).await;
        let waiting = attempt_behind_the_turn(&mut rig, &accepted, "AN_P_ACCEPTED");
        // Paused: `enabled = false`.
        rig.bridge.work.config.enabled = false;
        passes(&mut rig, 1);
        assert!(!rig.bridge.hosting_enabled());
        let (task, _) = an_task(&rig, "AN_P_NEW", start + HOUR);
        an_inbox(&rig, &task, start + HOUR);
        let rb = rollback_id();
        an_inbox(&rig, &an_interrupt(&running, Some(&rb)), start + HOUR);
        let done = NativePlain::Complete {
            task_id: queued.clone(),
            result: ad_snapshot(),
        };
        an_inbox(&rig, &done, start + HOUR);
        an_inbox(&rig, &an_cancel(&queued), start + HOUR);
        let cancel = an_inbox(&rig, &an_cancel(&accepted), start + HOUR);
        an_inbox(&rig, &an_interrupt(&running, None), start + HOUR);
        passes(&mut rig, 1);
        assert_eq!(
            an_inbox_rows(&rig),
            3,
            "the task, the stop-and-undo, the complete"
        );
        assert!(pending_write(&rig, &attempt).is_some(), "the Esc");
        assert_eq!(
            settled(&rig, &queued),
            (WorkState::Cancelled, CANCELLED_BEFORE_SUBMISSION.into())
        );
        assert_eq!(stored_record(&rig, &accepted).cancel_id, Some(cancel.id));
        rig.until(|r| stored_record(r, &accepted).status.state == WorkState::Cancelled)
            .await;
        assert_eq!(
            rig.bridge
                .host
                .attempt_receipt(&waiting, &accepted)
                .unwrap()
                .state,
            wire::ReceiptState::Rejected
        );
        rig.until(|r| escs(r) == 1).await;
        assert!(
            an_record(&rig, task.task_id()).is_none(),
            "no task admitted"
        );
        assert!(rollback_record(&rig, &rb).is_none(), "no rollback task");
        // The stopped turn ends (its task settles once hosting resumes);
        // still paused, the rows still wait.
        turn_interrupted(&mut rig, &running).await;
        passes(&mut rig, 3);
        assert_eq!(an_inbox_rows(&rig), 3);
        assert!(rollback_record(&rig, &rb).is_none());
        // Hosting resumes: admitted as before.
        rig.bridge.work.config.enabled = true;
        passes(&mut rig, 1);
        assert_eq!(an_inbox_rows(&rig), 0);
        assert!(an_record(&rig, task.task_id()).is_some(), "the task queued");
        let r = rollback_record(&rig, &rb).expect("the rollback task stored");
        assert_eq!(r.rollback_of.unwrap().task_id, running);
        rig.until(|r| stored_record(r, &running).status.state == WorkState::Failed)
            .await;
        settle(&mut rig).await;
        assert_eq!(escs(&rig), 1, "one Esc in all");
        assert!(!input(&rig).contains("AN_P_QUEUED") && !input(&rig).contains("AN_P_ACCEPTED"));
    });
}

/// The owner's decision of 2026-12-18 (reading 5, agreed with Astation,
/// #120 7808168877): only the sending phone's mail stops its tasks.
/// Another native holding `control` (here the tablet) stops nothing of the
/// phone's by mail, running or paused: its plain `interrupt` writes no
/// Esc, its stop-and-undo stores no rollback task, its `cancel` cancels
/// nothing; none is refused (each is removed, changing nothing). It still
/// stops them over a channel.
#[test]
fn an_only_the_sending_phones_mail_stops_its_tasks() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let mut host = mb_host(&mut rig, root, &os);
        r9_link_up(&mut rig);
        let phone = host.s.phone.clone();
        an_tablet(&mut rig, &mut host);
        let running = phone_task(&mut rig, &phone, "AN_O_RUN", start + 3 * HOUR);
        turn_journaled(&mut rig, &running, "AN_O_RUN").await;
        let queued = phone_task(&mut rig, &phone, "AN_O_QUEUED", start + 3 * HOUR);
        blocked(
            &mut rig,
            &queued,
            "waiting for an earlier task on this session",
        )
        .await;
        let before = (
            stored_record(&rig, &running).status,
            stored_record(&rig, &queued).status,
        );
        let tasks = task_count(&rig);
        for paused in [false, true] {
            rig.bridge.work.config.enabled = !paused;
            let rb = rollback_id();
            let rows = [
                an_inbox_from(
                    &rig,
                    AN_TABLET,
                    &an_interrupt(&running, Some(&rb)),
                    start + HOUR,
                    None,
                ),
                an_inbox_from(
                    &rig,
                    AN_TABLET,
                    &an_interrupt(&running, None),
                    start + HOUR,
                    None,
                ),
                an_inbox_from(&rig, AN_TABLET, &an_cancel(&queued), start + HOUR, None),
            ];
            if paused {
                passes(&mut rig, 1);
                assert_eq!(an_inbox_rows(&rig), 1, "the stop-and-undo waits");
                rig.bridge.work.config.enabled = true;
            }
            an_admit(&mut rig);
            assert_eq!(an_inbox_rows(&rig), 0);
            for row in &rows {
                assert_eq!(an_refusal(&rig, row), None);
            }
            assert!(rollback_record(&rig, &rb).is_none());
        }
        settle(&mut rig).await;
        passes(&mut rig, 2);
        assert_eq!(escs(&rig), 0, "no Esc");
        assert_eq!(task_count(&rig), tasks, "no rollback task");
        assert_eq!(
            (
                stored_record(&rig, &running).status,
                stored_record(&rig, &queued).status,
            ),
            before
        );
    });
}

/// §3.8: a host at a newer trust generation answers a request naming the
/// old `host` `stale_target`: the phone's `work_enqueue` and `work_cancel`
/// built for generation 0 here, before any other check.
#[test]
fn an_a_request_naming_an_older_generation_is_stale() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let _host = mb_host(&mut rig, root, &os);
        let (_, mut req) = an_task(&rig, "AN_STALE", start + HOUR);
        let mut old = rig.bridge.work_host();
        old.host_trust_gen -= 1;
        if let hw::Request::Enqueue { host, .. } = &mut req {
            *host = old.clone();
        }
        let cancel = Q::Cancel(&enqueued(&req)).request(old);
        for request in [&req, &cancel] {
            let answer = rig.bridge.work_request(
                "att-phone",
                request,
                &mut Cx {
                    client: &rig.app.astation_client,
                    sessions: &mut rig.sessions,
                },
            );
            assert_eq!(answer, Err("stale_target".into()));
        }
        assert!(an_record(&rig, &enqueued(&req)).is_none());
    });
}

/// §3.3's order among steps 3 to 6 (review M7): a task failing two of them
/// gets the first one's text. Past its deadline, through a route that
/// doesn't admit it or to a session that ended: `expired before the host
/// took it`. Through a route that doesn't admit it, to a session that
/// ended: `route changed`. At the limits, to a session that ended: `target
/// session ended`; through a route that doesn't admit it: `route changed`.
#[test]
fn an_steps_three_to_six_come_in_their_order() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let _host = mb_host(&mut rig, root, &os);
        let (base, _) = an_task(&rig, "AN_ORDER", start + HOUR);
        let bad_route = |route: &mut String, _: &mut u64, _: &mut hw::WorkTask| {
            *route = "zz".into();
        };
        let ended = |_: &mut String, _: &mut u64, task: &mut hw::WorkTask| {
            task.target.session_id = SessionId::new().to_string();
        };
        let both = |route: &mut String, revision: &mut u64, task: &mut hw::WorkTask| {
            bad_route(route, revision, task);
            ended(route, revision, task);
        };
        let fresh = |edit: &dyn Fn(&mut String, &mut u64, &mut hw::WorkTask)| {
            an_edit(&base, |route, revision, task| {
                task.task_id = uuid::Uuid::new_v4().to_string();
                edit(route, revision, task);
            })
        };
        // Step 3 before steps 4 and 5.
        let late_route = fresh(&bad_route);
        let late_ended = fresh(&ended);
        for plain in [&late_route, &late_ended] {
            an_row(
                &rig,
                AN_PHONE,
                "task",
                &plain.to_bytes().unwrap(),
                start + 1_000,
                None,
            );
        }
        os.pass(2_000);
        rig.bridge.take_reading();
        an_admit(&mut rig);
        let expired = (
            WorkState::Expired,
            details::EXPIRED_BEFORE_TAKEN.to_string(),
        );
        assert_eq!(settled(&rig, late_route.task_id()), expired);
        assert_eq!(settled(&rig, late_ended.task_id()), expired);
        // Step 4 before step 5.
        let route_ended = fresh(&both);
        an_inbox(&rig, &route_ended, start + HOUR);
        an_admit(&mut rig);
        let route_changed = (
            WorkState::Failed,
            details::NOT_ADMITTED_ROUTE_CHANGED.to_string(),
        );
        assert_eq!(settled(&rig, route_ended.task_id()), route_changed);
        // Steps 4 and 5 before step 6.
        let (first, _) = an_task(&rig, "AN_ORDER_FIRST", start + HOUR);
        an_inbox(&rig, &first, start + HOUR);
        an_admit(&mut rig);
        let template = stored_record(&rig, first.task_id());
        unknown_outcomes(&rig, &template, PHONE, 64);
        let ended_full = fresh(&ended);
        let route_full = fresh(&bad_route);
        for plain in [&ended_full, &route_full] {
            an_inbox(&rig, plain, start + HOUR);
        }
        an_admit(&mut rig);
        assert_eq!(
            settled(&rig, ended_full.task_id()),
            (
                WorkState::Failed,
                details::NOT_ADMITTED_TARGET_ENDED.to_string()
            )
        );
        assert_eq!(settled(&rig, route_full.task_id()), route_changed);
    });
}

/// §3.3 step 1 before step 2 (review M7): a native that no longer holds
/// `control` sends again a task the host admitted: a duplicate, nothing
/// more (no refusal row); the same id with other content is
/// `request_id_reused`, not refused for its standing.
#[test]
fn an_dedup_comes_before_the_standing() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let mut host = mb_host(&mut rig, root, &os);
        let (plain, _) = an_task(&rig, "AN_DEDUP_FIRST", start + HOUR);
        an_inbox(&rig, &plain, start + HOUR);
        an_admit(&mut rig);
        let before = stored_record(&rig, plain.task_id());
        let entry = host.s.log.set_native_roles(AN_PHONE, &["view"]);
        an_carry(&mut rig, &host, entry);
        let copy = an_inbox(&rig, &plain, start + HOUR);
        let other = an_edit(&plain, |_, _, task| task.prompt = "AN_DEDUP_OTHER".into());
        let reused = an_inbox(&rig, &other, start + HOUR);
        an_admit(&mut rig);
        assert_eq!(an_inbox_rows(&rig), 0);
        assert_eq!(an_refusal(&rig, &copy), None, "a duplicate: nothing more");
        assert_eq!(
            an_refusal(&rig, &reused).as_deref(),
            Some("request_id_reused")
        );
        assert_eq!(
            an_json(&stored_record(&rig, plain.task_id())),
            an_json(&before)
        );
    });
}

/// §3.8 (review M7): the stops are one across transports too. A channel
/// `work_interrupt` with `rollback`, then its mailbox copy: one rollback
/// task, one Esc; the mailbox's first, then the channel's: the same. A
/// channel `work_complete`, then its mailbox copy: nothing more (no
/// refusal row, the record as it was); the mailbox's first, then the
/// channel's: the task's status.
#[test]
fn an_interrupt_and_complete_are_one_across_transports() {
    use atem_client::session::framing;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let host = mb_host(&mut rig, root, &os);
        r9_link_up(&mut rig);
        let phone = host.s.phone.clone();
        // The channel's interrupt with rollback first.
        let one = phone_task(&mut rig, &phone, "AN_X_ONE", start + 3 * HOUR);
        turn_journaled(&mut rig, &one, "AN_X_ONE").await;
        let attempt = stored_record(&rig, &one).status.receipt_id;
        let rb = rollback_id();
        status(ask(&mut rig, &phone, Q::InterruptRollback(&one, &rb)));
        let seq = pending_write(&rig, &attempt).expect("the Esc");
        let tasks = task_count(&rig);
        let copy = an_inbox(&rig, &an_interrupt(&one, Some(&rb)), start + HOUR);
        an_admit(&mut rig);
        assert_eq!(an_inbox_rows(&rig), 0);
        assert_eq!(an_refusal(&rig, &copy), None);
        assert_eq!(task_count(&rig), tasks, "one rollback task");
        assert_eq!(pending_write(&rig, &attempt), Some(seq), "one Esc");
        settle(&mut rig).await;
        rig.until(|r| escs(r) == 1).await;
        turn_interrupted(&mut rig, &one).await;
        turn_journaled(&mut rig, &rb, &framing::rollback_line(&one, true)).await;
        complete(&mut rig, &rb).await;
        // The mailbox's first.
        let two = phone_task(&mut rig, &phone, "AN_X_TWO", start + 3 * HOUR);
        turn_journaled(&mut rig, &two, "AN_X_TWO").await;
        let attempt = stored_record(&rig, &two).status.receipt_id;
        let rb2 = rollback_id();
        an_inbox(&rig, &an_interrupt(&two, Some(&rb2)), start + HOUR);
        an_admit(&mut rig);
        let seq = pending_write(&rig, &attempt).expect("the Esc");
        let tasks = task_count(&rig);
        status(ask(&mut rig, &phone, Q::InterruptRollback(&two, &rb2)));
        assert_eq!(task_count(&rig), tasks, "one rollback task");
        assert_eq!(pending_write(&rig, &attempt), Some(seq), "one Esc");
        settle(&mut rig).await;
        rig.until(|r| escs(r) == 2).await;
        turn_interrupted(&mut rig, &two).await;
        turn_journaled(&mut rig, &rb2, &framing::rollback_line(&two, true)).await;
        complete(&mut rig, &rb2).await;
        settle(&mut rig).await;
        assert_eq!(escs(&rig), 2);
        // The channel's complete first.
        let three = phone_task(&mut rig, &phone, "AN_X_THREE", start + 3 * HOUR);
        run_awaiting(&mut rig, &three, "AN_X_THREE", "answer three").await;
        let done = status(ask(&mut rig, &phone, Q::Complete(&three, "AN_X_RESULT")));
        assert_eq!(done.state, WorkState::Completed);
        let snapshot = done.result.clone().unwrap();
        let before = stored_record(&rig, &three);
        let copy = an_inbox(
            &rig,
            &NativePlain::Complete {
                task_id: three.clone(),
                result: snapshot.clone(),
            },
            start + HOUR,
        );
        an_admit(&mut rig);
        assert_eq!(an_refusal(&rig, &copy), None);
        assert_eq!(an_json(&stored_record(&rig, &three)), an_json(&before));
        // The mailbox's first.
        let four = phone_task(&mut rig, &phone, "AN_X_FOUR", start + 3 * HOUR);
        run_awaiting(&mut rig, &four, "AN_X_FOUR", "answer four").await;
        an_inbox(
            &rig,
            &NativePlain::Complete {
                task_id: four.clone(),
                result: snapshot,
            },
            start + HOUR,
        );
        an_admit(&mut rig);
        let completed = stored_record(&rig, &four).status;
        assert_eq!(completed.state, WorkState::Completed);
        assert_eq!(
            status(ask(&mut rig, &phone, Q::Complete(&four, "AN_X_RESULT"))),
            completed
        );
    });
}

/// Review M1: a fault while the rollback part is checked is no verdict. A
/// store read that fails (the unresolved outcomes can't be counted): the
/// row stays, a failing row counted (settled only after 8 tries and a
/// minute), nothing written and no Esc. The task's session whose launch
/// project isn't read yet (as after a restart; final review M3): the row
/// waits uncounted, as a task's does at step 5, so it is never settled for
/// it (which would lose the stop's Esc too). Once each clears, the stop and
/// its rollback go.
#[test]
fn an_a_fault_in_the_rollback_check_waits_and_is_tried_again() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let host = mb_host(&mut rig, root, &os);
        r9_link_up(&mut rig);
        let phone = host.s.phone.clone();
        let task = phone_task(&mut rig, &phone, "AN_FAULT", start + 3 * HOUR);
        turn_journaled(&mut rig, &task, "AN_FAULT").await;
        let attempt = stored_record(&rig, &task).status.receipt_id;
        let db = |rig: &LocalRig, sql: &str| {
            rig.bridge
                .work
                .store
                .as_ref()
                .unwrap()
                .db
                .execute_batch(sql)
                .unwrap()
        };
        let waits = |rig: &LocalRig, row: &AnRow, rb: &str, tries: &[u32]| {
            assert_eq!(an_inbox_rows(rig), 1, "it waits");
            assert_eq!(an_refusal(rig, row), None, "no verdict");
            assert!(rollback_record(rig, rb).is_none());
            assert_eq!(pending_write(rig, &attempt), None, "no Esc");
            let counts: Vec<u32> = rig
                .bridge
                .work
                .native_admit_failures
                .values()
                .map(|(t, _)| *t)
                .collect();
            assert_eq!(counts, tries, "failures counted");
        };
        // A store read that fails.
        db(&rig, "ALTER TABLE alerts RENAME TO an_alerts_away");
        let rb = rollback_id();
        let row = an_inbox(&rig, &an_interrupt(&task, Some(&rb)), start + HOUR);
        an_admit(&mut rig);
        an_admit(&mut rig);
        waits(&rig, &row, &rb, &[2]);
        db(&rig, "ALTER TABLE an_alerts_away RENAME TO alerts");
        // The session's launch project not read yet: uncounted, past a
        // minute too.
        let sid = rig.sid.to_string();
        let key = rig.bridge.projects.key_of(&sid).map(String::from);
        rig.bridge.projects.forget(&sid);
        for _ in 0..10 {
            an_admit(&mut rig);
        }
        rig.bridge.clock.skip(61_000);
        an_admit(&mut rig);
        waits(&rig, &row, &rb, &[]);
        rig.bridge.projects.session(&sid, key);
        an_admit(&mut rig);
        assert_eq!(an_inbox_rows(&rig), 0);
        assert!(rollback_record(&rig, &rb).is_some());
        assert!(pending_write(&rig, &attempt).is_some(), "the Esc");
        assert!(rig.bridge.work.native_admit_failures.is_empty());
    });
}

/// Review M3: a plain `interrupt` of a running turn while the session
/// journal is halted can't write its Esc, and nothing durable would carry
/// it: the row waits, uncounted (a halt ends only with a restart, so
/// counting would settle it a minute later), never lost to a refusal, and
/// no Esc goes. The restart decides it as the channel's `work_interrupt`
/// would be decided then (row 6 re-review, Minor 1): the turn, reconciled
/// with its adopted worker's chat, still runs, so the Esc goes once; with
/// the worker gone the turn is `outcome_unknown`, the row goes and no Esc
/// is written. Either way the row never outlives the restart.
#[test]
fn an_a_plain_interrupt_waits_while_the_journal_is_halted() {
    an_halted_interrupt(false);
}

/// [`an_a_plain_interrupt_waits_while_the_journal_is_halted`], the
/// worker gone at the restart: nothing to interrupt, the row goes.
#[test]
fn an_a_plain_interrupt_held_by_a_halt_goes_at_a_restart_that_ends_the_turn() {
    an_halted_interrupt(true);
}

/// A plain `interrupt` read while the journal is halted, then a restart
/// that adopts the worker (or, with `gone`, finds it gone).
fn an_halted_interrupt(gone: bool) {
    local_test(async move |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let host = mb_host(&mut rig, root, &os);
        r9_link_up(&mut rig);
        let phone = host.s.phone.clone();
        let task = phone_task(&mut rig, &phone, "AN_HALTED", start + 3 * HOUR);
        turn_journaled(&mut rig, &task, "AN_HALTED").await;
        let attempt = stored_record(&rig, &task).status.receipt_id;
        rig.bridge.host.journal_mut().fail_append_of(1, false);
        let effects = rig.bridge.host.fence_principal("service:other", 0);
        rig.bridge.exec(
            effects,
            &mut Cx {
                client: &rig.app.astation_client,
                sessions: &mut rig.sessions,
            },
        );
        assert!(rig.bridge.host.journal_halted());
        let row = an_inbox(&rig, &an_interrupt(&task, None), start + HOUR);
        for _ in 0..10 {
            an_admit(&mut rig);
        }
        rig.bridge.clock.skip(61_000);
        an_admit(&mut rig);
        assert_eq!(an_inbox_rows(&rig), 1, "it waits");
        assert_eq!(an_refusal(&rig, &row), None);
        assert!(
            rig.bridge.work.native_admit_failures.is_empty(),
            "uncounted"
        );
        assert_eq!(pending_write(&rig, &attempt), None);
        settle(&mut rig).await;
        assert_eq!(escs(&rig), 0);

        // The restart (no clean close: the halt).
        restart(&mut rig, root, &os, gone, true);
        assert!(!rig.bridge.host.journal_halted());
        // The new run's link sync makes the native tables its own.
        passes(&mut rig, 2);
        an_admit(&mut rig);
        assert_eq!(an_inbox_rows(&rig), 0, "decided at the restart");
        assert_eq!(an_refusal(&rig, &row), None);
        assert!(rig.bridge.work.native_admit_failures.is_empty());
        if gone {
            let receipt = rig.bridge.host.attempt_receipt(&attempt, &task).unwrap();
            assert_eq!(receipt.state, wire::ReceiptState::OutcomeUnknown);
            assert_eq!(pending_write(&rig, &attempt), None);
            settle(&mut rig).await;
            assert_eq!(escs(&rig), 0);
        } else {
            escs_reach(&rig, 1).await;
            passes(&mut rig, 2);
            settle(&mut rig).await;
            assert_eq!(escs(&rig), 1, "once");
        }
    });
}

/// Row 8 review, I1: a plain `interrupt` read while the start's
/// reconciliation hasn't matched its turn to the adopted worker's chat yet
/// (`AttemptNow::Reconciling`: the chat not arrived) waits, uncounted, as
/// an interrupt intent does, never decided `Nothing` and lost (a mailbox
/// object can't be asked again): no refusal, no Esc, the phone's row kept.
/// Once the chat arrives and the turn is rebound, running, the row is
/// decided: one Esc, the row gone.
#[test]
fn an_a_plain_interrupt_waits_while_its_turn_is_reconciled() {
    an_reconciling_interrupt(false);
}

/// [`an_a_plain_interrupt_waits_while_its_turn_is_reconciled`], the chat
/// never arriving: the wait is bounded by the reconciliation's own
/// `RECONCILE_MS`, after which the turn is `outcome_unknown` (`outcome
/// could not be established`) and the row goes with nothing written.
#[test]
fn an_a_plain_interrupt_waits_no_longer_than_the_reconciliation() {
    an_reconciling_interrupt(true);
}

/// A plain `interrupt` read while its turn is reconciled after a restart;
/// then the chat arrives (or, with `expire`, never does, past
/// `RECONCILE_MS`).
fn an_reconciling_interrupt(expire: bool) {
    use crate::session_protocol::host::RECONCILE_MS;
    local_test(async move |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let host = mb_host(&mut rig, root, &os);
        r9_link_up(&mut rig);
        let phone = host.s.phone.clone();
        let task = phone_task(&mut rig, &phone, "AN_RECONCILING", start + 3 * HOUR);
        turn_journaled(&mut rig, &task, "AN_RECONCILING").await;
        let attempt = stored_record(&rig, &task).status.receipt_id;
        // A restart; the adopted worker's chat hasn't reached the new
        // broker yet.
        rig.sessions.get_mut(&rig.sid).unwrap().chat_synced = false;
        restart(&mut rig, root, &os, false, true);
        // The new run's link sync makes the native tables its own.
        passes(&mut rig, 2);
        assert!(rig.bridge.host_work_reconciling(&attempt));
        let row = an_inbox(&rig, &an_interrupt(&task, None), start + HOUR);
        for _ in 0..10 {
            an_admit(&mut rig);
        }
        assert!(rig.bridge.host_work_reconciling(&attempt));
        assert_eq!(an_inbox_rows(&rig), 1, "it waits");
        assert_eq!(an_refusal(&rig, &row), None);
        assert!(
            rig.bridge.work.native_admit_failures.is_empty(),
            "uncounted"
        );
        assert_eq!(pending_write(&rig, &attempt), None);
        settle(&mut rig).await;
        assert_eq!(escs(&rig), 0, "never a blind Esc");
        if expire {
            // The chat never comes: the reconciliation gives up.
            rig.bridge.clock.skip(RECONCILE_MS + 1);
        } else {
            // The chat arrives: the turn is rebound.
            rig.sessions.get_mut(&rig.sid).unwrap().chat_synced = true;
        }
        rig.until(|r| !r.bridge.host_work_reconciling(&attempt))
            .await;
        an_admit(&mut rig);
        assert_eq!(an_inbox_rows(&rig), 0, "decided");
        assert_eq!(an_refusal(&rig, &row), None);
        assert!(rig.bridge.work.native_admit_failures.is_empty());
        if expire {
            let receipt = rig.bridge.host.attempt_receipt(&attempt, &task).unwrap();
            assert_eq!(receipt.state, wire::ReceiptState::OutcomeUnknown);
            passes(&mut rig, 2);
            settle(&mut rig).await;
            assert_eq!(escs(&rig), 0);
        } else {
            escs_reach(&rig, 1).await;
            passes(&mut rig, 2);
            settle(&mut rig).await;
            assert_eq!(escs(&rig), 1, "once");
        }
    });
}

/// Review M5: a mailbox stop finds an `outcome_unknown` task as the
/// channel's ops would, reconciled from its receipt first: a task recorded
/// `outcome_unknown` whose turn's receipt shows it ended, its reply's
/// context still publishing (so it awaits its result), completes with the
/// mailbox's `complete`.
#[test]
fn an_a_stop_reconciles_an_outcome_unknown_task_first() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let host = mb_host(&mut rig, root, &os);
        r9_link_up(&mut rig);
        let phone = host.s.phone.clone();
        let task = phone_task(&mut rig, &phone, "AN_RECONCILE", start + 3 * HOUR);
        run_awaiting(&mut rig, &task, "AN_RECONCILE", "the answer").await;
        let mut r = stored_record(&rig, &task);
        r.status.state = WorkState::OutcomeUnknown;
        r.status.detail = details::AGENT_EXITED.into();
        rig.bridge
            .work
            .store
            .as_ref()
            .unwrap()
            .save_work(&r)
            .unwrap();
        an_inbox(
            &rig,
            &NativePlain::Complete {
                task_id: task.clone(),
                result: ad_snapshot(),
            },
            start + HOUR,
        );
        an_admit(&mut rig);
        let done = stored_record(&rig, &task).status;
        assert_eq!(
            (done.state, done.result),
            (WorkState::Completed, Some(ad_snapshot()))
        );
    });
}

/// Final review I1: a rollback task takes the early stops its native's
/// mailbox kept for its id, as any new task of theirs does
/// (`take_native_stops` in `store_stop`). The owner stops running task T
/// with rollback R, then cancels R; the interrupt's row fails for a fault
/// (a store read) while `cancel(R)`, after it, is kept as an early stop.
/// Once the fault clears, T gets its Esc and R is stored `cancelled before
/// submission`: it never runs.
#[test]
fn an_a_rollback_task_takes_a_cancel_kept_before_it() {
    use atem_client::session::framing;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let host = mb_host(&mut rig, root, &os);
        r9_link_up(&mut rig);
        let phone = host.s.phone.clone();
        let task = phone_task(&mut rig, &phone, "AN_RB_CANCEL", start + 3 * HOUR);
        turn_journaled(&mut rig, &task, "AN_RB_CANCEL").await;
        let attempt = stored_record(&rig, &task).status.receipt_id;
        let db = |rig: &LocalRig, sql: &str| {
            rig.bridge
                .work
                .store
                .as_ref()
                .unwrap()
                .db
                .execute_batch(sql)
                .unwrap()
        };
        db(&rig, "ALTER TABLE alerts RENAME TO an_alerts_away");
        let rb = rollback_id();
        an_inbox(&rig, &an_interrupt(&task, Some(&rb)), start + HOUR);
        an_inbox(&rig, &an_cancel(&rb), start + HOUR);
        an_admit(&mut rig);
        assert_eq!(an_inbox_rows(&rig), 1, "the interrupt fails, tried again");
        assert_eq!(
            an_stops(&rig),
            [(AN_PHONE.into(), rb.clone(), "cancel".into())],
            "cancel(R) kept"
        );
        db(&rig, "ALTER TABLE an_alerts_away RENAME TO alerts");
        an_admit(&mut rig);
        assert_eq!(an_inbox_rows(&rig), 0);
        assert!(an_stops(&rig).is_empty(), "taken by R");
        assert_eq!(
            settled(&rig, &rb),
            (WorkState::Cancelled, CANCELLED_BEFORE_SUBMISSION.into())
        );
        assert!(
            pending_write(&rig, &attempt).is_some(),
            "T's Esc all the same"
        );
        settle(&mut rig).await;
        rig.until(|r| escs(r) == 1).await;
        turn_interrupted(&mut rig, &task).await;
        passes(&mut rig, 5);
        settle(&mut rig).await;
        assert!(
            !input(&rig).contains(&framing::rollback_line(&task, true)),
            "R never runs"
        );
    });
}

/// Final review I1, the Station reordering the two objects: `cancel(R)`
/// read before `interrupt(T, R)` is an early stop, and R, stored by the
/// interrupt after it, takes it: `cancelled before submission`.
#[test]
fn an_a_cancel_of_a_rollback_read_first_still_cancels_it() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let host = mb_host(&mut rig, root, &os);
        r9_link_up(&mut rig);
        let phone = host.s.phone.clone();
        let task = phone_task(&mut rig, &phone, "AN_RB_REORDER", start + 3 * HOUR);
        turn_journaled(&mut rig, &task, "AN_RB_REORDER").await;
        let rb = rollback_id();
        an_inbox(&rig, &an_cancel(&rb), start + HOUR);
        an_admit(&mut rig);
        assert_eq!(an_stops(&rig).len(), 1);
        an_inbox(&rig, &an_interrupt(&task, Some(&rb)), start + HOUR);
        an_admit(&mut rig);
        assert!(an_stops(&rig).is_empty());
        assert_eq!(
            settled(&rig, &rb),
            (WorkState::Cancelled, CANCELLED_BEFORE_SUBMISSION.into())
        );
    });
}

/// Final review I1 on the channel: the mailbox's `cancel(R)` kept as an
/// early stop, then the phone's channel `work_interrupt` of T with
/// rollback R (its re-send): R is stored `cancelled before submission`,
/// T still gets its Esc.
#[test]
fn an_a_channel_rollback_takes_the_mailboxs_early_cancel() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let host = mb_host(&mut rig, root, &os);
        r9_link_up(&mut rig);
        let phone = host.s.phone.clone();
        let task = phone_task(&mut rig, &phone, "AN_RB_CHANNEL", start + 3 * HOUR);
        turn_journaled(&mut rig, &task, "AN_RB_CHANNEL").await;
        let attempt = stored_record(&rig, &task).status.receipt_id;
        let rb = rollback_id();
        an_inbox(&rig, &an_cancel(&rb), start + HOUR);
        an_admit(&mut rig);
        assert_eq!(an_stops(&rig).len(), 1);
        status(ask(&mut rig, &phone, Q::InterruptRollback(&task, &rb)));
        assert!(pending_write(&rig, &attempt).is_some(), "the Esc");
        assert!(an_stops(&rig).is_empty());
        assert_eq!(
            settled(&rig, &rb),
            (WorkState::Cancelled, CANCELLED_BEFORE_SUBMISSION.into())
        );
    });
}

/// Review M6, the owner's decision of 2026-12-18: while hosting is paused,
/// a plain `interrupt` of a turn not shown running yet (its prompt just
/// pasted) gets its durable stop intent with the row's removal, and the
/// paused pass carries it out in the same pass (the native mailbox's stops
/// are decided before the paused intents): once the turn shows, one Esc,
/// still paused.
#[test]
fn an_a_paused_plain_interrupt_of_a_turn_not_shown_keeps_its_stop() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let host = mb_host(&mut rig, root, &os);
        r9_link_up(&mut rig);
        let phone = host.s.phone.clone();
        let task = phone_task(&mut rig, &phone, "AN_P_NOT_SHOWN", start + 3 * HOUR);
        turn_journaled(&mut rig, &task, "AN_P_NOT_SHOWN").await;
        let attempt = stored_record(&rig, &task).status.receipt_id;
        rig.sessions.get_mut(&rig.sid).unwrap().chat_v1 = false;
        rig.bridge.work.config.enabled = false;
        passes(&mut rig, 1);
        assert!(!rig.bridge.hosting_enabled());
        an_inbox(&rig, &an_interrupt(&task, None), start + HOUR);
        passes(&mut rig, 1);
        assert_eq!(an_inbox_rows(&rig), 0, "settled at once, paused");
        let stops = intents(&rig, &task);
        assert_eq!(stops.len(), 1);
        assert_eq!(
            (&stops[0].attempt_id, &stops[0].reason),
            (&attempt, &IntentReason::Stop)
        );
        assert_eq!(pending_write(&rig, &attempt), None, "no Esc yet");
        rig.sessions.get_mut(&rig.sid).unwrap().chat_v1 = true;
        rig.until(|r| escs(r) == 1).await;
        assert!(!rig.bridge.hosting_enabled(), "still paused");
        settle(&mut rig).await;
        passes(&mut rig, 3);
        assert_eq!(escs(&rig), 1, "exactly one Esc");
    });
}

/// Review M6, the owner's decisions of 2026-12-18 through an early stop:
/// while paused, the tablet's `cancel` of a task id whose `task` row (the
/// phone's) still waits is decided as an early stop bound to the tablet;
/// once hosting resumes the phone's task is admitted and runs as it came,
/// the tablet's stop never taken by it.
#[test]
fn an_only_the_senders_early_stop_while_paused() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let mut host = mb_host(&mut rig, root, &os);
        an_tablet(&mut rig, &mut host);
        rig.bridge.work.config.enabled = false;
        passes(&mut rig, 1);
        let (plain, _) = an_task(&rig, "AN_P_EARLY_THEIRS", start + HOUR);
        let task = plain.task_id().to_owned();
        an_inbox(&rig, &plain, start + HOUR);
        an_inbox_from(&rig, AN_TABLET, &an_cancel(&task), start + HOUR, None);
        passes(&mut rig, 1);
        assert_eq!(an_inbox_rows(&rig), 1, "the task waits");
        assert_eq!(
            an_stops(&rig),
            [(AN_TABLET.into(), task.clone(), "cancel".into())]
        );
        rig.bridge.work.config.enabled = true;
        passes(&mut rig, 1);
        assert_eq!(an_inbox_rows(&rig), 0);
        let state = stored_record(&rig, &task).status.state;
        assert!(
            matches!(
                state,
                WorkState::Queued | WorkState::Submitting | WorkState::Submitted
            ),
            "admitted and on its way, never cancelled: {state:?}"
        );
        assert_eq!(
            an_stops(&rig),
            [(AN_TABLET.into(), task.clone(), "cancel".into())],
            "the tablet's own, untaken"
        );
    });
}

/// Review M6: the paused stops are decided only once the store was
/// recovered and with no receipt-database fault, as `work_interrupt` is
/// served then (`stops_while_paused`): before, or after a fault, every row
/// waits.
#[test]
fn an_paused_stops_wait_before_recovery_and_after_a_fault() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let host = mb_host(&mut rig, root, &os);
        let phone = host.s.phone.clone();
        let queued = phone_task(&mut rig, &phone, "AN_P_WAIT", start + 3 * HOUR);
        rig.bridge.work.config.enabled = false;
        passes(&mut rig, 1);
        an_inbox(&rig, &an_cancel(&queued), start + HOUR);
        let stops = |rig: &mut LocalRig| {
            rig.bridge.admit_native_stops(&mut Cx {
                client: &rig.app.astation_client,
                sessions: &mut rig.sessions,
            })
        };
        rig.bridge.work.recovered = false;
        stops(&mut rig);
        assert_eq!(an_inbox_rows(&rig), 1, "not recovered");
        rig.bridge.work.recovered = true;
        rig.bridge.work.error = true;
        stops(&mut rig);
        assert_eq!(an_inbox_rows(&rig), 1, "a receipt-database fault");
        rig.bridge.work.error = false;
        stops(&mut rig);
        assert_eq!(an_inbox_rows(&rig), 0);
        assert_eq!(
            settled(&rig, &queued),
            (WorkState::Cancelled, CANCELLED_BEFORE_SUBMISSION.into())
        );
    });
}

/// Review M2: the paused pass leaves alone what belongs to the rows it
/// skips: the failure count of a row that waits (its settle bound never
/// restarts at a pause), and the trigger and cadence of held rows (decided
/// again once hosting resumes, never up to 10 s late).
#[test]
fn an_the_paused_pass_keeps_what_it_skips() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let _host = mb_host(&mut rig, root, &os);
        let (plain, _) = an_task(&rig, "AN_P_KEEP", start + HOUR);
        let row = an_inbox(&rig, &plain, start + HOUR);
        let n: i64 = rig
            .bridge
            .work
            .store
            .as_ref()
            .unwrap()
            .db
            .query_row(
                "SELECT n FROM native_mailbox_inbox WHERE object_id=?1",
                [&row.id],
                |r| r.get(0),
            )
            .unwrap();
        rig.bridge.work.config.enabled = false;
        rig.bridge.work.native_admit_failures.insert(n, (3, 42));
        rig.bridge.work.native_held_due = true;
        rig.bridge.work.native_held_at = Some(7);
        passes(&mut rig, 3);
        assert_eq!(an_inbox_rows(&rig), 1);
        assert_eq!(
            rig.bridge.work.native_admit_failures.get(&n),
            Some(&(3, 42))
        );
        assert!(rig.bridge.work.native_held_due);
        assert_eq!(rig.bridge.work.native_held_at, Some(7));
    });
}
