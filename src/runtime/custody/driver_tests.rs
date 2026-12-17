// Unlock custody's rotation driver (driver.rs; the custody plan's row 9),
// as a pure state machine: the host's facts, the cred agent's replies and
// the Station's answers in; jobs, copies, slots and lines out. The agent
// here is the test's script (its replies built from the agent's own wire
// types); the real agent's requests are row 8's tests, and the whole path
// is tests/custody_binary.rs.
use super::*;
use crate::memory::custody::{
    AlarmRecord, HeldFile, ListStatus, Phase, RotationRecord, RotationStatus,
};

const MAC: &str = "dev-mac";
const PHONE: &str = "dev-phone";
const KID: &str = "0a0b0c0d";
const KID2: &str = "1a1b1c1d";
const DAY: u64 = 86_400_000;
/// `D` at the tests' start.
const D0: u64 = 1_800_000_000_000;

/// The Station link's slots: every slot may take a copy unless named.
#[derive(Default)]
struct Slots {
    busy: BTreeSet<String>,
}

impl Puts for Slots {
    fn may_put(&self, device_id: &str) -> bool {
        !self.busy.contains(device_id)
    }
}

/// The host at `mono` ms with its list at `head` holding `custodians`,
/// the link ready and at the Station's head, `D` read.
fn facts(mono: u64, head: u64, custodians: &[&str]) -> Facts {
    Facts {
        mono_ms: mono,
        d_ms: Some(D0 + mono),
        wall_ms: D0 + mono,
        list: Some(ListFacts {
            head_seq: head,
            host_trust_gen: Some(1),
            custodians: custodians.iter().map(|d| d.to_string()).collect(),
            unreconciled: None,
        }),
        link: LinkFacts {
            ready: true,
            at_station_head: true,
        },
    }
}

/// The agent's custody status: unlocked, its list open at `head` with
/// `custodians`, the current key held by `last` (none: pending).
fn status(head: u64, custodians: &[&str], last: Option<HeldFile>) -> Box<Status> {
    Box::new(Status {
        unlocked: true,
        via_prev: false,
        list: ListStatus {
            state: "open".into(),
            head_seq: Some(head),
            host_trust_gen: Some(1),
            custodians: custodians.iter().map(|d| d.to_string()).collect(),
            text: None,
        },
        state_error: None,
        rotation: None,
        pending: last.is_none(),
        last_complete: last,
        kept_prev: None,
        highest: None,
        alarm: None,
        log_lost: false,
        lost_at: None,
        plain_keys: false,
    })
}

/// A complete rotation's file: `epoch` under `kid`, made at `created_at`,
/// sealed for `custodians`.
fn held(epoch: u64, kid: &str, created_at: u64, custodians: &[&str]) -> HeldFile {
    HeldFile {
        host_trust_gen: 1,
        epoch,
        storage_kid: kid.into(),
        created_at,
        custodians: custodians.iter().map(|d| d.to_string()).collect(),
    }
}

/// `st` with the agent's live rotation `epoch` (`kid`), sealed for
/// `sealed`, `done` done: what a full look finds mid-rotation.
fn live(mut st: Box<Status>, epoch: u64, kid: &str, sealed: &[&str], done: &[&str]) -> Box<Status> {
    st.rotation = Some(RotationStatus {
        record: RotationRecord {
            host_trust_gen: 1,
            epoch,
            storage_kid: kid.into(),
            prev_storage_kid: None,
            created_at: D0,
            reason: Reason::Pairing,
            head_seq: 5,
            head_hash: "00".repeat(32),
            phase: Phase::Running,
            drop_prev: false,
        },
        live: true,
        sealed: sealed.iter().map(|d| d.to_string()).collect(),
        done: done.iter().map(|d| d.to_string()).collect(),
        refused: Default::default(),
    });
    st
}

/// A full look's reply: unlocked (pid 7), with `status`.
fn seen(status: Box<Status>) -> Done {
    Done::Look(Seen::Status {
        unlocked: true,
        pid: Some(7),
        custody: Some(Ok(status)),
    })
}

/// The agent's copies of `epoch` under `kid` for `devices`.
fn copies(epoch: u64, kid: &str, devices: &[&str]) -> Copies {
    Copies {
        host_trust_gen: 1,
        epoch,
        storage_kid: kid.into(),
        created_at: D0,
        copies: devices
            .iter()
            .map(|d| CopyWire {
                device_id: d.to_string(),
                body: format!("body of {d} at {epoch}"),
                enc: "enc".into(),
                ct: "ct".into(),
            })
            .collect(),
    }
}

fn answer(device: &str, epoch: u64, kid: &str, outcome: &str) -> AnswerJob {
    AnswerJob {
        device_id: device.into(),
        epoch,
        storage_kid: kid.into(),
        outcome: outcome.into(),
        stored: None,
    }
}

fn answered(action: &str, complete: bool) -> Answered {
    Answered {
        action: action.into(),
        epoch: None,
        alarm: None,
        why: format!("why {action}"),
        complete,
    }
}

fn refused(code: &str) -> Refused {
    Refused {
        code: Some(code.into()),
        text: format!("refused {code}"),
    }
}

/// The one job `outs` asks for.
fn job(outs: &[Out]) -> Option<Job> {
    let jobs: Vec<&Job> = outs
        .iter()
        .filter_map(|o| match o {
            Out::Job(job) => Some(job),
            _ => None,
        })
        .collect();
    assert!(jobs.len() <= 1, "{outs:?}");
    jobs.first().map(|j| (*j).clone())
}

/// The copies `outs` hands to the puts, by device.
fn puts(outs: &[Out]) -> Vec<String> {
    outs.iter()
        .flat_map(|o| match o {
            Out::Put(copies) => copies.iter().map(|c| c.device_id.clone()).collect(),
            _ => Vec::new(),
        })
        .collect()
}

fn lines(outs: &[Out]) -> Vec<String> {
    outs.iter()
        .filter_map(|o| match o {
            Out::Line(line) => Some(line.clone()),
            _ => None,
        })
        .collect()
}

/// A driver that looked once (fully) and found `status`, at mono 0.
fn looked(status: Box<Status>, f: &Facts) -> Driver {
    let mut d = Driver::new();
    assert_eq!(
        job(&d.step(f, &Slots::default())),
        Some(Job::Look { full: true })
    );
    d.on_done(seen(status), f);
    d
}

/// Drives `d` through a begin of `epoch` (`kid`) for `devices`, and the
/// seal of each copy: the copies handed to the puts.
fn begin(d: &mut Driver, f: &Facts, epoch: u64, kid: &str, devices: &[&str]) {
    let Some(Job::Begin { .. }) = job(&d.step(f, &Slots::default())) else {
        panic!("no begin: {}", d.dump());
    };
    d.on_done(Done::Begin(Ok(copies(epoch, kid, devices))), f);
    let Some(Job::SealFor(asked)) = job(&d.step(f, &Slots::default())) else {
        panic!("no seal: {}", d.dump());
    };
    assert_eq!(asked, devices);
    let sealed = asked
        .iter()
        .map(|dev| (dev.clone(), Ok(copies(epoch, kid, &[dev]))))
        .collect();
    let outs = d.on_done(Done::SealFor(sealed), f);
    assert_eq!(puts(&outs), devices);
}

/// The first look at the runtime's start finds the agent unlocked and
/// custody pending (a fresh pairing): the first rotation (`pairing`) begins
/// once the link may take its puts and the list is at the Station's head,
/// with a reading of `D` as its `created_at` (ruling O2). Every put's bytes
/// come from `custody_seal_for` (R32); each answer goes to the agent; once
/// the agent says every custodian is done, the completion; then nothing is
/// due, and the status line says the key is held.
#[test]
fn the_first_rotation_seals_puts_reads_and_completes() {
    let f = facts(0, 5, &[MAC, PHONE]);
    let mut d = looked(status(5, &[MAC, PHONE], None), &f);
    assert_eq!(d.status_line(&f), format!("{PENDING}; a rotation is due"));
    // The link not ready, or the list behind the Station's: nothing yet.
    for link in [
        LinkFacts {
            ready: false,
            at_station_head: true,
        },
        LinkFacts {
            ready: true,
            at_station_head: false,
        },
    ] {
        let mut g = f.clone();
        g.link = link;
        assert_eq!(job(&d.step(&g, &Slots::default())), None);
    }
    let Some(Job::Begin { created_at, reason }) = job(&d.step(&f, &Slots::default())) else {
        panic!("no begin");
    };
    assert_eq!((created_at, reason.clone()), (D0, Reason::Pairing));
    let outs = d.on_done(Done::Begin(Ok(copies(1, KID, &[MAC, PHONE]))), &f);
    assert!(
        lines(&outs)[0].contains("custody epoch 1 (generation 1) begun (pairing)"),
        "{outs:?}"
    );
    assert!(outs.contains(&Out::Crash("crash_after_custody_begin")));
    // The phone's slot is busy: only the Mac's copy is sealed now.
    let slots = Slots {
        busy: [PHONE.to_string()].into(),
    };
    assert_eq!(
        job(&d.step(&f, &slots)),
        Some(Job::SealFor(vec![MAC.into()]))
    );
    let outs = d.on_done(
        Done::SealFor(vec![(MAC.into(), Ok(copies(1, KID, &[MAC])))]),
        &f,
    );
    assert_eq!(puts(&outs), [MAC]);
    assert_eq!(
        job(&d.step(&f, &Slots::default())),
        Some(Job::SealFor(vec![PHONE.into()]))
    );
    d.on_done(
        Done::SealFor(vec![(PHONE.into(), Ok(copies(1, KID, &[PHONE])))]),
        &f,
    );
    assert!(
        d.status_line(&f)
            .contains("rotating: epoch 1 (pairing), 0 of 2 custodians done")
    );
    // The answers go to the agent, the Mac's and the phone's in one job.
    d.on_answer(answer(MAC, 1, KID, "stored"));
    d.on_answer(answer(PHONE, 1, KID, "unchanged"));
    // An answer of another rotation is dropped.
    d.on_answer(answer(MAC, 2, KID2, "stored"));
    let Some(Job::Answer(asked)) = job(&d.step(&f, &Slots::default())) else {
        panic!("no answer job");
    };
    assert_eq!(asked.len(), 2);
    let outs = d.on_done(
        Done::Answer(vec![
            (asked[0].clone(), Ok(answered("done", false))),
            (asked[1].clone(), Ok(answered("done", true))),
        ]),
        &f,
    );
    assert!(outs.contains(&Out::Crash("crash_before_custody_complete")));
    assert_eq!(
        job(&d.step(&f, &Slots::default())),
        Some(Job::Complete { excused: vec![] })
    );
    let outs = d.on_done(
        Done::Complete(Ok(Completed {
            host_trust_gen: 1,
            epoch: 1,
            storage_kid: KID.into(),
            follow_up: false,
            left: vec![],
            excused: vec![],
            prev_deleted: false,
            plain_deleted: true,
        })),
        &f,
    );
    assert!(outs.contains(&Out::Abandon), "its late answers drain");
    assert_eq!(
        lines(&outs),
        ["custody epoch 1 (generation 1) complete; the plain device_keys file deleted"]
    );
    // A full look next; then nothing is due.
    assert_eq!(
        job(&d.step(&f, &Slots::default())),
        Some(Job::Look { full: true })
    );
    d.on_done(
        seen(status(
            5,
            &[MAC, PHONE],
            Some(held(1, KID, D0, &[MAC, PHONE])),
        )),
        &f,
    );
    assert_eq!(job(&d.step(&f, &Slots::default())), None);
    assert_eq!(
        d.status_line(&f),
        "held by 2 custodians (epoch 1, generation 1)"
    );
}

/// "When it writes": the keep-alive on `D` (24 hours after the last complete
/// rotation's `created_at`), a custodian set other than the current key's,
/// and the host's own `add_host` generation moving, each begin a rotation;
/// a key held by exactly the committed custodians and made within the day
/// begins none.
#[test]
fn a_rotation_is_due_at_the_keep_alive_a_custodian_change_and_an_add_host() {
    let f = facts(0, 5, &[MAC]);
    let mut d = looked(status(5, &[MAC], Some(held(3, KID, D0, &[MAC]))), &f);
    // The first look found it unlocked: an unlock's rotation is owed.
    let Some(Job::Begin { reason, .. }) = job(&d.step(&f, &Slots::default())) else {
        panic!("the unlock's rotation");
    };
    assert_eq!(reason, Reason::Unlock);
    d.on_done(Done::Begin(Err(refused("next_in_the_way"))), &f);
    let quiet = |g: &Facts| {
        let mut d = Driver::new();
        d.seen_unlocked = Some(true);
        d.seen_pid = Some(7);
        d.step(g, &Slots::default());
        d
    };
    let cases: [(&str, Facts, Box<Status>, Option<Reason>); 5] = [
        (
            "within the day",
            facts(DAY - 1, 5, &[MAC]),
            status(5, &[MAC], Some(held(3, KID, D0, &[MAC]))),
            None,
        ),
        (
            "the keep-alive",
            facts(DAY, 5, &[MAC]),
            status(5, &[MAC], Some(held(3, KID, D0, &[MAC]))),
            Some(Reason::KeepAlive),
        ),
        (
            "a custodian joined",
            facts(0, 6, &[MAC, PHONE]),
            status(6, &[MAC, PHONE], Some(held(3, KID, D0, &[MAC]))),
            Some(Reason::Custodians),
        ),
        (
            "a custodian left",
            facts(0, 6, &[MAC]),
            status(6, &[MAC], Some(held(3, KID, D0, &[MAC, PHONE]))),
            Some(Reason::Custodians),
        ),
        (
            "a new add_host",
            Facts {
                list: Some(ListFacts {
                    host_trust_gen: Some(2),
                    ..facts(0, 6, &[MAC]).list.unwrap()
                }),
                ..facts(0, 6, &[MAC])
            },
            status(6, &[MAC], Some(held(3, KID, D0, &[MAC]))),
            Some(Reason::AddHost),
        ),
    ];
    for (what, g, st, want) in cases {
        let mut d = quiet(&g);
        // The look (the same process, unlocked again: no unlock).
        d.on_done(seen(st), &g);
        let got = match job(&d.step(&g, &Slots::default())) {
            Some(Job::Begin { reason, .. }) => Some(reason),
            None => None,
            other => panic!("{what}: {other:?}"),
        };
        assert_eq!(got, want, "{what}");
    }
}

/// An unlock begins a rotation: the agent seen unlocked after locked or
/// absent, or a new agent process unlocked (a lock and an unlock between
/// two looks); the same process seen unlocked again doesn't.
#[test]
fn an_unlock_is_seen_by_the_agents_state_or_a_new_process() {
    let f = facts(0, 5, &[MAC]);
    let fresh = status(5, &[MAC], Some(held(3, KID, D0, &[MAC])));
    let mut d = looked(fresh.clone(), &f);
    d.owed = None;
    let look = |d: &mut Driver, unlocked: bool, pid: Option<u32>| {
        d.on_done(
            Done::Look(Seen::Status {
                unlocked,
                pid,
                custody: Some(Ok(fresh.clone())),
            }),
            &f,
        );
        d.owed.clone()
    };
    assert_eq!(look(&mut d, true, Some(7)), None, "the same process");
    assert_eq!(
        look(&mut d, true, Some(8)),
        Some(Reason::Unlock),
        "a new one"
    );
    d.owed = None;
    assert_eq!(look(&mut d, false, Some(8)), None, "locked");
    assert_eq!(
        look(&mut d, true, Some(8)),
        Some(Reason::Unlock),
        "unlocked"
    );
    d.owed = None;
    d.on_done(Done::Look(Seen::Absent), &f);
    assert_eq!(
        d.status_line(&f),
        "the cred agent isn't running (locked): rotations wait for `atem cred unlock`"
    );
    assert_eq!(
        look(&mut d, true, None),
        Some(Reason::Unlock),
        "after absent"
    );
    // A look that failed between two unlocked ones is no unlock.
    d.owed = None;
    d.on_done(Done::Look(Seen::Failed("timed out".into())), &f);
    assert_eq!(look(&mut d, true, None), None);
}

/// Ruling O19: a put the Station refused (or whose answer moved nothing) is
/// put again at the next of: a `heads` that moved the list, a new
/// association of the link (a new proof), 10 minutes; each time sealed by
/// the agent again first.
#[test]
fn a_refused_put_is_tried_again_at_a_head_move_a_new_proof_or_ten_minutes() {
    for trigger in ["head", "proof", "time"] {
        let f = facts(0, 5, &[MAC]);
        let mut d = looked(status(5, &[MAC], None), &f);
        begin(&mut d, &f, 1, KID, &[MAC]);
        d.on_answer(answer(MAC, 1, KID, "head_unknown"));
        let Some(Job::Answer(asked)) = job(&d.step(&f, &Slots::default())) else {
            panic!("the answer");
        };
        d.on_done(
            Done::Answer(vec![(asked[0].clone(), Ok(answered("retry", false)))]),
            &f,
        );
        let mut g = facts(1_000, 5, &[MAC]);
        assert_eq!(job(&d.step(&g, &Slots::default())), None, "{trigger}");
        match trigger {
            "head" => g.list.as_mut().unwrap().head_seq = 6,
            "proof" => {
                // The link lost its association, then proved again.
                let mut lost = g.clone();
                lost.link.ready = false;
                d.step(&lost, &Slots::default());
            }
            _ => g = facts(RETRY_EVERY_MS, 5, &[MAC]),
        }
        // A head move asks the agent's custody state again first.
        let mut asked = job(&d.step(&g, &Slots::default()));
        if let Some(Job::Look { .. }) = asked {
            d.on_done(seen(live(status(6, &[MAC], None), 1, KID, &[MAC], &[])), &g);
            asked = job(&d.step(&g, &Slots::default()));
        }
        assert_eq!(asked, Some(Job::SealFor(vec![MAC.into()])), "{trigger}");
    }
}

/// The Station's `not_a_custodian` is put again only after a fresh fetch
/// (a `heads` read after it, the list at the Station's head: "It fetches
/// again on any not_a_custodian before it seals again"); refused so again
/// then, the custodian is excused: the rotation completes without it,
/// naming it.
#[test]
fn not_a_custodian_after_a_fresh_fetch_is_excused() {
    let f = facts(0, 5, &[MAC, PHONE]);
    let mut d = looked(status(5, &[MAC, PHONE], None), &f);
    begin(&mut d, &f, 1, KID, &[MAC, PHONE]);
    d.on_answer(answer(MAC, 1, KID, "stored"));
    d.on_answer(answer(PHONE, 1, KID, "not_a_custodian"));
    let Some(Job::Answer(asked)) = job(&d.step(&f, &Slots::default())) else {
        panic!("the answers");
    };
    d.on_done(
        Done::Answer(vec![
            (asked[0].clone(), Ok(answered("done", false))),
            (asked[1].clone(), Ok(answered("retry", false))),
        ]),
        &f,
    );
    // Ten minutes, no fresh fetch: nothing.
    let later = facts(RETRY_EVERY_MS + 1, 5, &[MAC, PHONE]);
    let mut asked = job(&d.step(&later, &Slots::default()));
    if let Some(Job::Look { .. }) = asked {
        d.on_done(
            seen(live(
                status(5, &[MAC, PHONE], None),
                1,
                KID,
                &[MAC, PHONE],
                &[MAC],
            )),
            &later,
        );
        asked = job(&d.step(&later, &Slots::default()));
    }
    assert_eq!(asked, None, "{}", d.dump());
    // A `heads` with the list at its head: sealed and put again.
    d.on_heads();
    assert_eq!(
        job(&d.step(&later, &Slots::default())),
        Some(Job::SealFor(vec![PHONE.into()]))
    );
    d.on_done(
        Done::SealFor(vec![(PHONE.into(), Ok(copies(1, KID, &[PHONE])))]),
        &later,
    );
    d.on_answer(answer(PHONE, 1, KID, "not_a_custodian"));
    let Some(Job::Answer(asked)) = job(&d.step(&later, &Slots::default())) else {
        panic!("the answer");
    };
    let outs = d.on_done(
        Done::Answer(vec![(asked[0].clone(), Ok(answered("retry", false)))]),
        &later,
    );
    assert!(
        lines(&outs)[0].contains("dev-phone refused not_a_custodian after a fresh fetch"),
        "{outs:?}"
    );
    assert_eq!(
        job(&d.step(&later, &Slots::default())),
        Some(Job::Complete {
            excused: vec![PHONE.into()]
        })
    );
}

/// An answer's `next_epoch` (a restored cred/state.json, or another kid of
/// its own at this epoch): the agent abandoned the rotation, so its puts'
/// request ids are retired (row 2's review I1) and a rotation past it
/// begins (`next_epoch`). An `alarm`: the same, and none begins in this
/// generation (ruling O24); the status line says to pair again.
#[test]
fn next_epoch_begins_again_and_an_alarm_stops_rotations() {
    let f = facts(0, 5, &[MAC]);
    let mut d = looked(status(5, &[MAC], None), &f);
    begin(&mut d, &f, 1, KID, &[MAC]);
    d.on_answer(answer(MAC, 1, KID, "custody_superseded"));
    let Some(Job::Answer(asked)) = job(&d.step(&f, &Slots::default())) else {
        panic!("the answer");
    };
    let mut next = answered("next_epoch", false);
    next.epoch = Some(4);
    let outs = d.on_done(Done::Answer(vec![(asked[0].clone(), Ok(next))]), &f);
    assert!(outs.contains(&Out::Abandon));
    assert!(lines(&outs)[0].contains("custody epoch 1 abandoned"));
    assert_eq!(
        job(&d.step(&f, &Slots::default())),
        Some(Job::Look { full: true })
    );
    d.on_done(seen(status(5, &[MAC], None)), &f);
    let Some(Job::Begin { reason, .. }) = job(&d.step(&f, &Slots::default())) else {
        panic!("the next epoch's");
    };
    // Still the first rotation: `pairing` wins (it names custody pending).
    assert_eq!(reason, Reason::Pairing);
    d.on_done(Done::Begin(Ok(copies(4, KID2, &[MAC]))), &f);
    let Some(Job::SealFor(_)) = job(&d.step(&f, &Slots::default())) else {
        panic!("the seal");
    };
    d.on_done(
        Done::SealFor(vec![(MAC.into(), Ok(copies(4, KID2, &[MAC])))]),
        &f,
    );
    d.on_answer(answer(MAC, 4, KID2, "custody_superseded"));
    let Some(Job::Answer(asked)) = job(&d.step(&f, &Slots::default())) else {
        panic!("the answer");
    };
    let mut alarm = answered("alarm", false);
    alarm.alarm = Some("never_written".into());
    let outs = d.on_done(Done::Answer(vec![(asked[0].clone(), Ok(alarm))]), &f);
    assert!(outs.contains(&Out::Abandon));
    assert_eq!(lines(&outs), [alarm_text("never_written")]);
    assert!(
        lines(&outs)[0].contains("let running work finish, then `atem unpair`, then `atem pair`")
    );
    // The agent records the alarm: nothing begins in this generation.
    assert_eq!(
        job(&d.step(&f, &Slots::default())),
        Some(Job::Look { full: true })
    );
    let mut st = status(5, &[MAC], None);
    st.alarm = Some(AlarmRecord {
        code: "never_written".into(),
        host_trust_gen: 1,
        raised_at: 1,
    });
    d.on_done(seen(st.clone()), &f);
    let later = facts(DAY * 2, 6, &[MAC, PHONE]);
    for _ in 0..3 {
        let asked = job(&d.step(&later, &Slots::default()));
        if let Some(Job::Look { .. }) = asked {
            d.on_done(seen(st.clone()), &later);
        } else {
            assert_eq!(asked, None);
        }
    }
    assert_eq!(d.status_line(&later), alarm_text("never_written"));
    // A newer generation (a new pairing): rotations again.
    let mut newer = later.clone();
    newer.list.as_mut().unwrap().host_trust_gen = Some(2);
    let mut asked = job(&d.step(&newer, &Slots::default()));
    if let Some(Job::Look { .. }) = asked {
        d.on_done(seen(st.clone()), &newer);
        asked = job(&d.step(&newer, &Slots::default()));
    }
    assert!(matches!(asked, Some(Job::Begin { .. })), "{asked:?}");
}

/// A runtime restart while the agent holds a live rotation: the first full
/// look takes it up as the agent records it (its done custodians done, a
/// refused one waiting, the rest sealed again from `custody_seal_for`, the
/// same bytes) and goes on to its completion; no rotation begins.
#[test]
fn a_live_rotation_is_taken_up_after_a_runtime_restart() {
    let f = facts(0, 5, &[MAC, PHONE, "dev-pad"]);
    let mut st = status(5, &[MAC, PHONE, "dev-pad"], Some(held(1, KID, D0, &[MAC])));
    st.rotation = Some(RotationStatus {
        record: RotationRecord {
            host_trust_gen: 1,
            epoch: 2,
            storage_kid: KID2.into(),
            prev_storage_kid: Some(KID.into()),
            created_at: D0,
            reason: Reason::Custodians,
            head_seq: 5,
            head_hash: "00".repeat(32),
            phase: Phase::Running,
            drop_prev: false,
        },
        live: true,
        sealed: vec![MAC.into(), PHONE.into(), "dev-pad".into()],
        done: vec![MAC.into()],
        refused: [("dev-pad".to_string(), "head_unknown".to_string())].into(),
    });
    let mut d = Driver::new();
    d.step(&f, &Slots::default());
    let outs = d.on_done(seen(st), &f);
    assert!(lines(&outs)[0].contains("custody epoch 2 (generation 1) taken up"));
    assert_eq!(d.owed, None, "no unlock's rotation over a live one");
    assert_eq!(
        job(&d.step(&f, &Slots::default())),
        Some(Job::SealFor(vec![PHONE.into()]))
    );
}

/// The puts' lapsed slots (a put unanswered for 35 s, a new link
/// generation) are sealed again by the agent, never put again as they
/// were (R32); a custodian that left the committed list gets its slot
/// dropped and no copy; one that joined gets this rotation's copy, sealed
/// for it by the agent.
#[test]
fn lapsed_slots_are_sealed_again_leavers_dropped_and_joiners_sealed() {
    let f = facts(0, 5, &[MAC, PHONE]);
    let mut d = looked(status(5, &[MAC, PHONE], None), &f);
    begin(&mut d, &f, 1, KID, &[MAC, PHONE]);
    d.on_lapsed(&[MAC.into()]);
    assert_eq!(
        job(&d.step(&f, &Slots::default())),
        Some(Job::SealFor(vec![MAC.into()]))
    );
    d.on_done(
        Done::SealFor(vec![(MAC.into(), Ok(copies(1, KID, &[MAC])))]),
        &f,
    );
    // The phone left, the pad joined (head 6).
    let g = facts(1_000, 6, &[MAC, "dev-pad"]);
    let outs = d.step(&g, &Slots::default());
    assert!(outs.contains(&Out::DropSlot(PHONE.into())), "{outs:?}");
    let mut asked = job(&outs);
    if let Some(Job::Look { .. }) = asked {
        d.on_done(
            seen(live(
                status(6, &[MAC, "dev-pad"], None),
                1,
                KID,
                &[MAC, PHONE],
                &[],
            )),
            &g,
        );
        asked = job(&d.step(&g, &Slots::default()));
    }
    assert_eq!(asked, Some(Job::SealFor(vec!["dev-pad".into()])));
    // The agent's own reading refuses a device it doesn't count: dropped.
    let outs = d.on_done(
        Done::SealFor(vec![("dev-pad".into(), Err(refused("not_a_custodian")))]),
        &g,
    );
    assert!(outs.contains(&Out::DropSlot("dev-pad".into())));
    assert_eq!(job(&d.step(&g, &Slots::default())), None);
}

/// Nothing begins while the agent is locked, opened from `.prev`, the list
/// is frozen (or held, or stopped at a deferred entry: ruling O3), holds no
/// custodian, or there is no reading of `D` (ruling O18); the status line
/// says which. A begin the agent refuses waits for a head move or 10
/// minutes. `D` ahead of the wall clock by more than 5 minutes still
/// begins, with a warning.
#[test]
fn a_rotation_waits_for_what_it_needs() {
    let f = facts(0, 5, &[MAC]);
    let blocked = |what: &str, g: Facts, st: Box<Status>, line: &str| {
        let mut d = looked(st, &g);
        assert_eq!(job(&d.step(&g, &Slots::default())), None, "{what}");
        assert!(
            d.status_line(&g).contains(line),
            "{what}: {}",
            d.status_line(&g)
        );
    };
    let mut locked = status(5, &[MAC], None);
    locked.unlocked = false;
    let mut d = Driver::new();
    d.step(&f, &Slots::default());
    d.on_done(
        Done::Look(Seen::Status {
            unlocked: false,
            pid: Some(7),
            custody: Some(Ok(locked)),
        }),
        &f,
    );
    assert_eq!(job(&d.step(&f, &Slots::default())), None, "locked");
    assert!(
        d.status_line(&f)
            .contains("locked: rotations wait for `atem cred unlock`")
    );
    let mut via_prev = status(5, &[MAC], None);
    via_prev.via_prev = true;
    blocked(
        "via .prev",
        f.clone(),
        via_prev,
        "opened from the previous sealed file",
    );
    let mut frozen = f.clone();
    frozen.list.as_mut().unwrap().unreconciled = Some("frozen".into());
    blocked(
        "frozen",
        frozen,
        status(5, &[MAC], None),
        "the device list is frozen",
    );
    blocked(
        "no custodian",
        facts(0, 5, &[]),
        status(5, &[], None),
        NO_CUSTODIAN,
    );
    let mut no_d = f.clone();
    no_d.d_ms = None;
    blocked(
        "no D",
        no_d,
        status(5, &[MAC], None),
        "waits for a reading of the delegated clock",
    );
    let mut d = looked(status(5, &[MAC], None), &f);
    let Some(Job::Begin { .. }) = job(&d.step(&f, &Slots::default())) else {
        panic!("a begin");
    };
    d.on_done(Done::Begin(Err(refused("keys_not_pinned"))), &f);
    let mut asked = job(&d.step(&f, &Slots::default()));
    if let Some(Job::Look { .. }) = asked {
        d.on_done(seen(status(5, &[MAC], None)), &f);
        asked = job(&d.step(&f, &Slots::default()));
    }
    assert_eq!(asked, None, "refused: it waits");
    assert!(
        d.status_line(&f)
            .contains("a rotation was refused: refused keys_not_pinned")
    );
    let later = facts(RETRY_EVERY_MS, 5, &[MAC]);
    let mut asked = job(&d.step(&later, &Slots::default()));
    if let Some(Job::Look { .. }) = asked {
        d.on_done(seen(status(5, &[MAC], None)), &later);
        asked = job(&d.step(&later, &Slots::default()));
    }
    assert!(matches!(asked, Some(Job::Begin { .. })), "10 minutes later");
    // `D` ahead of the wall clock: a begin, and a warning.
    let mut ahead = f.clone();
    ahead.d_ms = Some(f.wall_ms + D_AHEAD_MS + 1);
    let mut d = looked(status(5, &[MAC], None), &ahead);
    let outs = d.step(&ahead, &Slots::default());
    assert!(matches!(job(&outs), Some(Job::Begin { .. })));
    assert!(lines(&outs)[0].contains("ahead of the wall clock"));
}

/// An agent that doesn't serve custody (another build's: no `"custody":
/// 1`) gets the lock-then-unlock advice, in runtime.log once and as the
/// status line.
#[test]
fn an_agent_without_custody_is_told_to_lock_and_unlock() {
    let f = facts(0, 5, &[MAC]);
    let mut d = Driver::new();
    d.step(&f, &Slots::default());
    let outs = d.on_done(Done::Look(Seen::NoCustody), &f);
    assert_eq!(lines(&outs), [NO_CUSTODY_AGENT]);
    assert_eq!(d.status_line(&f), NO_CUSTODY_AGENT);
    let outs = d.on_done(Done::Look(Seen::NoCustody), &f);
    assert!(lines(&outs).is_empty(), "said once");
    // Asked again, as any agent, for when it is replaced.
    assert!(matches!(
        job(&d.step(&facts(LOOK_EVERY_MS, 5, &[MAC]), &Slots::default())),
        Some(Job::Look { .. })
    ));
}

/// A completion the agent refuses `not_done` (a custodian joined at its
/// head meanwhile) waits for the next answer or head move; one with a
/// custodian that left gives a follow-up rotation (`follow_up`).
#[test]
fn a_completion_waits_or_follows_up() {
    let f = facts(0, 5, &[MAC]);
    let mut d = looked(status(5, &[MAC], None), &f);
    begin(&mut d, &f, 1, KID, &[MAC]);
    d.on_answer(answer(MAC, 1, KID, "stored"));
    let Some(Job::Answer(asked)) = job(&d.step(&f, &Slots::default())) else {
        panic!("the answer");
    };
    d.on_done(
        Done::Answer(vec![(asked[0].clone(), Ok(answered("done", true)))]),
        &f,
    );
    assert!(matches!(
        job(&d.step(&f, &Slots::default())),
        Some(Job::Complete { .. })
    ));
    d.on_done(Done::Complete(Err(refused("not_done"))), &f);
    let mut asked = job(&d.step(&f, &Slots::default()));
    if let Some(Job::Look { .. }) = asked {
        d.on_done(
            seen(live(status(5, &[MAC], None), 1, KID, &[MAC], &[MAC])),
            &f,
        );
        asked = job(&d.step(&f, &Slots::default()));
    }
    assert_eq!(asked, None, "waits");
    let g = facts(1_000, 6, &[MAC]);
    let mut asked = job(&d.step(&g, &Slots::default()));
    if let Some(Job::Look { .. }) = asked {
        d.on_done(
            seen(live(status(6, &[MAC], None), 1, KID, &[MAC], &[MAC])),
            &g,
        );
        asked = job(&d.step(&g, &Slots::default()));
    }
    assert!(matches!(asked, Some(Job::Complete { .. })), "a head move");
    d.on_done(
        Done::Complete(Ok(Completed {
            host_trust_gen: 1,
            epoch: 1,
            storage_kid: KID.into(),
            follow_up: true,
            left: vec![PHONE.into()],
            excused: vec![],
            prev_deleted: false,
            plain_deleted: false,
        })),
        &g,
    );
    assert_eq!(d.owed, Some(Reason::FollowUp));
}

/// Never a completion no custodian holds: with every custodian at the head
/// excused (refused `not_a_custodian` after a fresh fetch) and none done,
/// the driver doesn't ask for one (the agent would refuse it too).
#[test]
fn no_completion_with_every_custodian_excused_and_none_done() {
    let f = facts(0, 5, &[MAC]);
    let mut d = looked(status(5, &[MAC], None), &f);
    begin(&mut d, &f, 1, KID, &[MAC]);
    let refuse = |d: &mut Driver| {
        d.on_answer(answer(MAC, 1, KID, "not_a_custodian"));
        let Some(Job::Answer(asked)) = job(&d.step(&f, &Slots::default())) else {
            panic!("the answer: {}", d.dump());
        };
        d.on_done(
            Done::Answer(vec![(asked[0].clone(), Ok(answered("retry", false)))]),
            &f,
        );
    };
    refuse(&mut d);
    // A fresh fetch, then sealed and put again, and refused again.
    d.on_heads();
    assert_eq!(
        job(&d.step(&f, &Slots::default())),
        Some(Job::SealFor(vec![MAC.into()]))
    );
    d.on_done(
        Done::SealFor(vec![(MAC.into(), Ok(copies(1, KID, &[MAC])))]),
        &f,
    );
    refuse(&mut d);
    assert!(
        d.dump()["run"]["custodians"][MAC]
            .as_str()
            .unwrap()
            .contains("excused: true"),
        "{}",
        d.dump()
    );
    let g = facts(1_000, 5, &[MAC]);
    let asked = job(&d.step(&g, &Slots::default()));
    assert!(
        !matches!(asked, Some(Job::Complete { .. })),
        "{asked:?}: {}",
        d.dump()
    );
}

/// Only an answer to a copy the driver put goes to the agent: one for a
/// custodian done already, left, or not put since its slot lapsed, or of
/// another rotation, is dropped (the puts drain a retired put's answer
/// already; this is the driver's own guard).
#[test]
fn only_an_answer_to_a_live_put_goes_to_the_agent() {
    let f = facts(0, 5, &[MAC, PHONE]);
    let mut d = looked(status(5, &[MAC, PHONE], None), &f);
    begin(&mut d, &f, 1, KID, &[MAC, PHONE]);
    d.on_answer(answer(MAC, 1, KID, "stored"));
    let Some(Job::Answer(asked)) = job(&d.step(&f, &Slots::default())) else {
        panic!("the answer");
    };
    d.on_done(
        Done::Answer(vec![(asked[0].clone(), Ok(answered("done", false)))]),
        &f,
    );
    // The Mac done: another answer for it is dropped; the phone's slot
    // lapsed: its late answer is dropped too.
    d.on_lapsed(&[PHONE.into()]);
    d.on_answer(answer(MAC, 1, KID, "unchanged"));
    d.on_answer(answer(PHONE, 1, KID, "stored"));
    assert_eq!(d.dump()["answers"], 0);
    assert_eq!(
        job(&d.step(&f, &Slots::default())),
        Some(Job::SealFor(vec![PHONE.into()]))
    );
}
