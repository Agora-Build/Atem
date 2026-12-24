// `atem message cancel` of a task on another host (design II.4.4, II.7;
// host-work-v1 §11.5, "On the sending host"): the task id a status named
// routes to a sealed `cancel` envelope, its own delivery row, put every 10
// minutes until a status shows its effect, the host answers it by its own
// id, or it expires. Nothing here seals a `complete`: nobody completes a
// task from the sender's side (designs/messages-and-tasks.md §8). Shares
// the results tests' rig (`sp_host`, `rb_*`); every name here starts with
// `rs_`.

use crate::runtime::protocol::{RemoteStop, StopOutcome};

/// This host's send to B, B's status naming its one task in `state`
/// applied: the message, its recipient and the task.
fn rs_task(rig: &mut LocalRig, host: &mut MbHost, state: WorkState) -> (String, String, String) {
    let (m, r) = rb_send(rig);
    let task = rb_task_id(&m, &r);
    let status = rs_status(rig, host, host_now().wall_ms, (&m, &r, &task), state);
    rb_receive(rig, host, &[status]);
    (m, r, task)
}

/// A stop row: (kind, task id, state, code, detail).
type RsRow = (String, Option<String>, String, Option<String>, String);

/// What `atem message cancel` says of a stop to B.
fn rs_said(outcome: StopOutcome) -> Option<RemoteStop> {
    Some(RemoteStop {
        host: "host-b".into(),
        outcome,
    })
}

/// The stop rows of `message`.
fn rs_rows(rig: &LocalRig, message: &str) -> Vec<RsRow> {
    crate::runtime::delegated::remote_send::rows(
        &rig.bridge.work.store.as_ref().unwrap().db,
        message,
    )
    .unwrap()
    .into_iter()
    .filter(|r| r.kind != "request")
    .map(|r| (r.kind, r.task_id, r.state, r.code, r.detail))
    .collect()
}

/// The state of `message`'s request row to B.
fn rs_request(rig: &LocalRig, message: &str) -> String {
    crate::runtime::delegated::remote_send::rows(
        &rig.bridge.work.store.as_ref().unwrap().db,
        message,
    )
    .unwrap()
    .into_iter()
    .find(|r| r.kind == "request")
    .unwrap()
    .state
}

/// The engine row of the stop `kind` of `message`: its object id, state,
/// policy and bytes.
fn rs_engine(rig: &LocalRig, message: &str, kind: &str) -> (String, String, String, Vec<u8>) {
    rig.bridge
        .work
        .store
        .as_ref()
        .unwrap()
        .db
        .query_row(
            "SELECT o.object_id, o.state, o.policy, o.bytes FROM remote_deliveries d
            JOIN mail_outbox o ON o.n=d.outbox_n WHERE d.message_id=?1 AND d.kind=?2",
            [message, kind],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap()
}

/// B's status of `message` naming `task` (its recipient `recipient`) in
/// `state`, made `at`.
fn rs_status(
    rig: &LocalRig,
    host: &MbHost,
    at: u64,
    (message, recipient, task): (&str, &str, &str),
    state: WorkState,
) -> Value {
    let mut progress = rb_progress(message, recipient, RB_SESSION, state, "on B");
    progress.task_id = task.into();
    if state == WorkState::Completed {
        progress.result = Some(atem_client::session::messages::ContextReference {
            kind: hw::ContextKind::Memory,
            id: "mem_rs".into(),
            version: 1,
            digest: hw::digest(b"done"),
        });
    }
    let status = rb_status(
        message,
        recipient,
        Delivery::Resolved {
            tasks: vec![progress],
        },
    );
    rb_from_b(rig, host, at, &status)
}

/// Item 1: a cancel of a task B queued is sealed to B as its own envelope,
/// committed (another connection reads it) before any put, with its own
/// delivery row; a second cancel sends nothing more. It is put again every
/// 10 minutes, the same bytes, until B's status shows the task cancelled:
/// its row is then `accepted` and put no more.
#[test]
fn a_cancel_is_put_until_a_status_shows_the_task_cancelled() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = sp_host(&mut rig, root, &os);
        let t = host_now().wall_ms;
        sp_d(&rig, t);
        let (m, r, task) = rs_task(&mut rig, &mut host, WorkState::Queued);
        assert_eq!(
            rig.bridge.collab_cancel(None, &task).unwrap(),
            rs_said(StopOutcome::Sent)
        );
        let other = Store::open(&root.join("runtime")).unwrap();
        let committed: i64 = other
            .db
            .query_row(
                "SELECT count(*) FROM remote_deliveries WHERE kind='cancel' AND task_id=?1",
                [&task],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(committed, 1, "committed before any put");
        assert_eq!(
            rs_rows(&rig, &m),
            [(
                "cancel".into(),
                Some(task.clone()),
                "ready".into(),
                None,
                "waiting to be put in the host's mailbox".into()
            )]
        );
        let (id, state, policy, bytes) = rs_engine(&rig, &m, "cancel");
        assert_eq!((state.as_str(), policy.as_str()), ("queued", "repeat"));
        assert_eq!(
            sp_open(&rig, &bytes),
            atem_client::host_mail::EnvelopePlain::Cancel {
                task_id: task.clone()
            }
        );
        let object = atem_client::host_mail::parse_object(&bytes).unwrap();
        let (_, body) = atem_client::host_mail::MailBody::from_object(&object).unwrap();
        assert_eq!(body.id, id);
        assert_eq!(body.created_at, t, "made on D");
        let expires: u64 = rig
            .bridge
            .work
            .store
            .as_ref()
            .unwrap()
            .db
            .query_row(
                "SELECT expires_at FROM mail_outbox WHERE object_id=?1",
                [&m],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(body.expires_at, expires, "alive while its message is");
        // A second cancel while the first stands: nothing more, and it says
        // so (review L4).
        assert_eq!(
            rig.bridge.collab_cancel(None, &task).unwrap(),
            rs_said(StopOutcome::Pending)
        );
        assert_eq!(rs_rows(&rig, &m).len(), 1);
        let puts = sp_out(&mut rig);
        assert_eq!(puts.len(), 1);
        assert_eq!(puts[0].object().to_json().to_string().into_bytes(), bytes);
        sp_stored(&mut rig, &puts[0]);
        assert_eq!(rs_rows(&rig, &m)[0].2, "sent");
        sp_d(&rig, t + 10 * 60_000);
        let again = sp_out(&mut rig);
        assert_eq!(again.len(), 1, "put again in 10 minutes");
        assert_eq!(again[0].object(), puts[0].object());
        sp_stored(&mut rig, &again[0]);
        // B's status shows the effect: accepted, put no more.
        let at = host_now().wall_ms + 1;
        let shown = rs_status(&rig, &host, at, (&m, &r, &task), WorkState::Cancelled);
        rb_receive(&mut rig, &mut host, &[shown]);
        let rows = rs_rows(&rig, &m);
        assert_eq!(
            (rows[0].2.as_str(), rows[0].4.as_str()),
            ("accepted", "the host's status shows the task cancelled")
        );
        assert_eq!(rs_engine(&rig, &m, "cancel").1, "done");
        // `atem message status` shows it under its task.
        let view = rig.bridge.collab_status(None, Some(&m)).unwrap();
        assert_eq!(
            view[0].remote[0].tasks[0].stops,
            [crate::runtime::collab::RemoteStopView {
                kind: "cancel".into(),
                state: "accepted".into(),
                code: None,
                detail: "the host's status shows the task cancelled".into(),
            }]
        );
        sp_d(&rig, t + 20 * 60_000);
        assert!(
            sp_out(&mut rig)
                .iter()
                .all(|p| p.mail().unwrap().1.id != id),
            "put no more"
        );
    });
}

/// B answers a stop it doesn't reach by its own id (`busy`, `forbidden`):
/// the stop's row is `refused` with that code and put no more; the
/// request's row is untouched.
#[test]
fn a_stop_the_host_refuses_by_its_own_id_is_put_no_more() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = sp_host(&mut rig, root, &os);
        let t = host_now().wall_ms;
        sp_d(&rig, t);
        let (m, _, task) = rs_task(&mut rig, &mut host, WorkState::Blocked);
        rig.bridge.collab_cancel(None, &task).unwrap();
        let (id, ..) = rs_engine(&rig, &m, "cancel");
        let refusal = ResultPlain::Refusal {
            object_id: id.clone(),
            refused: "busy".into(),
        };
        let object = rb_from_b(&rig, &host, t, &refusal);
        rb_receive(&mut rig, &mut host, &[object]);
        assert_eq!(
            rs_rows(&rig, &m),
            [(
                "cancel".into(),
                Some(task),
                "refused".into(),
                Some("busy".into()),
                "refused by the host (busy)".into()
            )]
        );
        assert_eq!(rs_engine(&rig, &m, "cancel").1, "done");
        assert_eq!(rs_request(&rig, &m), "accepted", "the request's row");
    });
}

/// Only the task's sending session, or the owner outside any session,
/// cancels a remote task, as stage 1 allows; a task the host's status
/// shows started isn't cancelled, nor one that ended; nothing is sealed
/// for a refused cancel.
#[test]
fn who_may_stop_a_remote_task_and_when() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = sp_host(&mut rig, root, &os);
        sp_d(&rig, host_now().wall_ms);
        let (m, _, task) = rs_task(&mut rig, &mut host, WorkState::Queued);
        let stranger = SessionId::parse("ses-zzzzzzzzzzzz").unwrap();
        assert_eq!(
            rig.bridge
                .collab_cancel(Some(&stranger), &task)
                .unwrap_err()
                .to_string(),
            format!(
                "task {task} is not one of this session's messages; only the session that sent it (or the owner, outside any session) cancels it"
            )
        );
        assert!(rs_rows(&rig, &m).is_empty());
        let sid = rig.sid.clone();
        assert!(rig.bridge.collab_cancel(Some(&sid), &task).is_ok());
        assert_eq!(rs_rows(&rig, &m).len(), 1);
        // Started at B, or ended there: not cancelled, nothing kept.
        for (state, name) in [
            (WorkState::Submitted, "submitted"),
            (WorkState::Completed, "completed"),
            (WorkState::Failed, "failed"),
            (WorkState::OutcomeUnknown, "outcome_unknown"),
        ] {
            let (m, _, task) = rs_task(&mut rig, &mut host, state);
            let refused = rig.bridge.collab_cancel(None, &task);
            assert_eq!(
                refused.unwrap_err().to_string(),
                format!(
                    "task {task} on host host-b is {name}; only a task that hasn't started can be cancelled"
                )
            );
            assert!(rs_rows(&rig, &m).is_empty(), "{state:?}");
        }
    });
}

/// A stop that can't be sealed now (B no longer a current host at its
/// generation) is refused with why, nothing kept; one past its message's
/// expiry too.
#[test]
fn a_stop_that_cant_go_is_refused_with_why() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = sp_host(&mut rig, root, &os);
        let t = host_now().wall_ms;
        sp_d(&rig, t);
        let (m, _, task) = rs_task(&mut rig, &mut host, WorkState::Queued);
        sp_d(&rig, t + 2 * HOUR);
        assert_eq!(
            rig.bridge
                .collab_cancel(None, &task)
                .unwrap_err()
                .to_string(),
            format!("task {task}'s message expired")
        );
        sp_d(&rig, t);
        sign_and_carry(
            &mut rig,
            &mut host.s,
            ListAction::RemoveHost {
                host_id: "host-b".into(),
            },
        );
        mb_tick(&mut rig, &mut host, 0);
        assert_eq!(
            rig.bridge
                .collab_cancel(None, &task)
                .unwrap_err()
                .to_string(),
            "host host-b is no longer a current host at trust generation 1"
        );
        assert!(rs_rows(&rig, &m).is_empty());
    });
}
