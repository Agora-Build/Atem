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
            host_removed: false,
            custodians: custodians.iter().map(|d| d.to_string()).collect(),
            unreconciled: None,
            waiting: None,
        }),
        link: LinkFacts {
            ready: true,
            at_station_head: true,
            origin: None,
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
            host_removed: false,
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
        before_custody: false,
        unlock_owed: false,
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
    look_of(Seen::Status {
        unlocked: true,
        pid: Some(7),
        custody: Some(Ok(status)),
    })
}

/// A look's reply: `seen`, no plain file, no recorded origin.
fn look_of(seen: Seen) -> Done {
    Done::Look(Look {
        seen,
        plain_keys: false,
        before_custody: false,
        origin: None,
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
            origin: None,
        },
        LinkFacts {
            ready: true,
            at_station_head: false,
            origin: None,
        },
    ] {
        let mut g = f.clone();
        g.link = link;
        assert_eq!(job(&d.step(&g, &Slots::default())), None);
    }
    let Some(Job::Begin {
        created_at, reason, ..
    }) = job(&d.step(&f, &Slots::default()))
    else {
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
        Some(Job::Complete {
            excused: vec![],
            origin: None
        })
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
        "sealed for 2 custodians (epoch 1, generation 1)"
    );
}

/// A host paired before custody (the custody plan's row 13; review M4):
/// whether the look's own reading or the agent's custody status says so,
/// no rotation ever begins (not even the first, pending one, nor one an
/// unlock owes), and the `Custody:` line is the advice to pair again.
#[test]
fn a_host_paired_before_custody_begins_nothing_and_says_to_pair_again() {
    let f = facts(0, 5, &[MAC]);
    for (by_look, by_status) in [(true, false), (false, true), (true, true)] {
        let mut st = status(5, &[MAC], None);
        st.before_custody = by_status;
        st.unlock_owed = true;
        let mut d = Driver::new();
        assert_eq!(
            job(&d.step(&f, &Slots::default())),
            Some(Job::Look { full: true })
        );
        d.on_done(
            Done::Look(Look {
                seen: Seen::Status {
                    unlocked: true,
                    pid: Some(7),
                    custody: Some(Ok(st)),
                },
                plain_keys: true,
                before_custody: by_look,
                origin: None,
            }),
            &f,
        );
        for mono in [0, 60_000, 25 * 3_600_000] {
            let g = facts(mono, 5, &[MAC]);
            let asked = job(&d.step(&g, &Slots::default()));
            assert!(
                !matches!(asked, Some(Job::Begin { .. })),
                "{by_look} {by_status} at {mono}: {asked:?}"
            );
            if matches!(asked, Some(Job::Look { .. })) {
                let mut st = status(5, &[MAC], None);
                st.before_custody = by_status;
                d.on_done(
                    Done::Look(Look {
                        seen: Seen::Status {
                            unlocked: true,
                            pid: Some(7),
                            custody: Some(Ok(st)),
                        },
                        plain_keys: true,
                        before_custody: by_look,
                        origin: None,
                    }),
                    &g,
                );
            }
        }
        assert_eq!(
            d.status_line(&f),
            crate::memory::custody::BEFORE_CUSTODY_LINE,
            "{by_look} {by_status}"
        );
        assert_eq!(d.dump()["before_custody"], true);
    }
}

/// "When it writes": the keep-alive on `D` (24 hours after the last complete
/// rotation's `created_at`), a custodian set other than the current key's,
/// and the host's own `add_host` generation moving, each begin a rotation;
/// a key held by exactly the committed custodians and made within the day
/// begins none.
#[test]
fn a_rotation_is_due_at_the_keep_alive_a_custodian_change_and_an_add_host() {
    let f = facts(0, 5, &[MAC]);
    // Unlocked, no unlock owed (a runtime's start): nothing within the day.
    let mut d = looked(status(5, &[MAC], Some(held(3, KID, D0, &[MAC]))), &f);
    assert_eq!(job(&d.step(&f, &Slots::default())), None);
    let quiet = |g: &Facts| {
        let mut d = Driver::new();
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
        d.on_done(seen(st), &g);
        let got = match job(&d.step(&g, &Slots::default())) {
            Some(Job::Begin { reason, .. }) => Some(reason),
            None => None,
            other => panic!("{what}: {other:?}"),
        };
        assert_eq!(got, want, "{what}");
    }
}

/// Row 9's review (R48): an unlock owes a rotation exactly while the agent
/// says so (`custody_status.unlock_owed`, set at every unlock, cleared at a
/// completion): the agent seen unlocked at a runtime's first look, or again
/// after a failed look, owes none by itself; a new agent process is read
/// fully at once.
#[test]
fn an_unlock_owes_a_rotation_while_the_agent_says_so() {
    let f = facts(0, 5, &[MAC]);
    let fresh = status(5, &[MAC], Some(held(3, KID, D0, &[MAC])));
    let mut owed = fresh.clone();
    owed.unlock_owed = true;
    let begins = |d: &mut Driver| {
        matches!(
            job(&d.step(&f, &Slots::default())),
            Some(Job::Begin {
                reason: Reason::Unlock,
                ..
            })
        )
    };
    let mut d = looked(fresh.clone(), &f);
    assert!(
        !begins(&mut d),
        "a runtime's start while unlocked owes none"
    );
    let mut d = looked(owed.clone(), &f);
    assert!(begins(&mut d), "owed");
    // A failed look, then unlocked again: still the agent's word.
    let mut d = looked(fresh.clone(), &f);
    d.on_done(look_of(Seen::Failed("timed out".into())), &f);
    d.on_done(seen(fresh.clone()), &f);
    assert!(!begins(&mut d));
    // A new agent process, seen by a status look alone: read fully at once.
    let mut d = looked(fresh.clone(), &f);
    d.on_done(
        look_of(Seen::Status {
            unlocked: true,
            pid: Some(8),
            custody: None,
        }),
        &f,
    );
    assert_eq!(
        job(&d.step(&f, &Slots::default())),
        Some(Job::Look { full: true })
    );
    d.on_done(seen(owed), &f);
    assert!(begins(&mut d));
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
            excused: vec![PHONE.into()],
            origin: None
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
        look_of(Seen::Status {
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
    // Held at an action this build doesn't know (designs/projects.md §8):
    // no rotation starts, and the line says to update Atem.
    let mut needs_update = f.clone();
    needs_update.list.as_mut().unwrap().unreconciled = Some(NEEDS_UPDATE.into());
    blocked(
        "held at an unknown action",
        needs_update,
        status(5, &[MAC], None),
        "the device list is held at an action this build doesn't know (update Atem)",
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
    let outs = d.on_done(look_of(Seen::NoCustody), &f);
    assert_eq!(lines(&outs), [NO_CUSTODY_AGENT]);
    assert_eq!(d.status_line(&f), NO_CUSTODY_AGENT);
    let outs = d.on_done(look_of(Seen::NoCustody), &f);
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

/// `f` with the committed list at generation `generation`.
fn at_generation(mut f: Facts, generation: u64) -> Facts {
    f.list.as_mut().unwrap().host_trust_gen = Some(generation);
    f
}

/// Row 9's review, I1: after `atem unpair` and `atem pair` while the agent
/// stayed unlocked mid-rotation, the agent still holds generation 1's live
/// rotation and the committed list is at generation 2. The driver never
/// takes it up: the new pairing's first rotation (`pairing`) begins at
/// once, superseding it (the agent abandons it). A rotation the driver ran
/// whose seal comes back `host_not_current` or `list_changed` is dropped the
/// same way, never retried for good.
#[test]
fn a_live_rotation_of_another_generation_is_never_taken_up() {
    let f = at_generation(facts(0, 6, &[MAC]), 2);
    let mut old = live(status(6, &[MAC], None), 3, KID, &[MAC], &[]);
    old.rotation.as_mut().unwrap().record.host_trust_gen = 1;
    old.list.host_trust_gen = Some(2);
    let mut d = Driver::new();
    d.step(&f, &Slots::default());
    let outs = d.on_done(seen(old.clone()), &f);
    assert!(
        lines(&outs)[0].contains("custody epoch 3 of generation 1"),
        "{outs:?}"
    );
    assert!(d.dump()["run"].is_null(), "not taken up");
    assert_eq!(
        job(&d.step(&f, &Slots::default())),
        Some(Job::Begin {
            created_at: D0,
            reason: Reason::Pairing,
            supersede: true,
        })
    );
    d.on_done(Done::Begin(Ok(copies(1, KID2, &[MAC]))), &f);
    assert_eq!(d.dump()["run"]["epoch"], 1);
    assert!(d.dump()["foreign"].is_null());

    // The review's probe: a rotation the driver took up in generation 1,
    // the list moving to generation 2 under it.
    let f1 = facts(0, 5, &[MAC]);
    let mut d = Driver::new();
    d.step(&f1, &Slots::default());
    d.on_done(
        seen(live(status(5, &[MAC], None), 3, KID, &[MAC], &[])),
        &f1,
    );
    assert_eq!(d.dump()["run"]["epoch"], 3);
    let f2 = at_generation(facts(1_000, 6, &[MAC]), 2);
    // The head moved: a full look first; the agent still holds epoch 3.
    assert_eq!(
        job(&d.step(&f2, &Slots::default())),
        Some(Job::Look { full: true })
    );
    let mut still = live(status(6, &[MAC], None), 3, KID, &[MAC], &[]);
    still.list.host_trust_gen = Some(2);
    d.on_done(seen(still.clone()), &f2);
    assert!(d.dump()["run"].is_null(), "not this generation's");
    assert!(matches!(
        job(&d.step(&f2, &Slots::default())),
        Some(Job::Begin {
            supersede: true,
            ..
        })
    ));
    // The seal's own refusal drops it too.
    let mut d = Driver::new();
    d.step(&f1, &Slots::default());
    d.on_done(
        seen(live(status(5, &[MAC], None), 3, KID, &[MAC], &[])),
        &f1,
    );
    assert_eq!(
        job(&d.step(&f1, &Slots::default())),
        Some(Job::SealFor(vec![MAC.into()]))
    );
    let outs = d.on_done(
        Done::SealFor(vec![(MAC.into(), Err(refused("host_not_current")))]),
        &f1,
    );
    assert!(outs.contains(&Out::Abandon));
    assert_eq!(
        job(&d.step(&f1, &Slots::default())),
        Some(Job::Look { full: true })
    );
    d.on_done(
        seen(live(status(5, &[MAC], None), 3, KID, &[MAC], &[])),
        &f1,
    );
    assert!(d.dump()["run"].is_null(), "refused: not taken up again");
    assert!(matches!(
        job(&d.step(&f1, &Slots::default())),
        Some(Job::Begin {
            supersede: true,
            ..
        })
    ));
}

/// Row 9's review, I2: custody pending stays in the line when the agent
/// doesn't run, doesn't serve custody or didn't answer (the last full
/// look's `pending`), and whenever the plain `device_keys` file is on disk,
/// whatever the agent says or whether it was ever asked.
#[test]
fn custody_pending_shows_whatever_the_agent() {
    let f = facts(0, 5, &[MAC]);
    let mut d = looked(status(5, &[MAC], None), &f);
    for seen in [
        Seen::Absent,
        Seen::NoCustody,
        Seen::Failed("timed out".into()),
    ] {
        d.on_done(look_of(seen.clone()), &f);
        let line = d.status_line(&f);
        assert!(line.starts_with(PENDING), "{seen:?}: {line}");
    }
    d.on_done(look_of(Seen::Absent), &f);
    assert_eq!(d.status_line(&f), format!("{PENDING}; {NO_AGENT}"));
    // Never asked, the plain file seen: pending.
    let mut d = Driver::new();
    d.step(&f, &Slots::default());
    d.on_done(
        Done::Look(Look {
            seen: Seen::Absent,
            plain_keys: true,
            before_custody: false,
            origin: None,
        }),
        &f,
    );
    assert_eq!(d.status_line(&f), format!("{PENDING}; {NO_AGENT}"));
    // The agent says complete, but the plain file is on disk: pending.
    let mut d = Driver::new();
    d.step(&f, &Slots::default());
    d.on_done(
        Done::Look(Look {
            seen: Seen::Status {
                unlocked: true,
                pid: None,
                custody: Some(Ok(status(5, &[MAC], Some(held(1, KID, D0, &[MAC]))))),
            },
            plain_keys: true,
            before_custody: false,
            origin: None,
        }),
        &f,
    );
    assert!(d.status_line(&f).starts_with(PENDING));
}

/// The coordinator's ruling on R53: a rotation that can't complete blocks
/// no later one. With no custodian newly done for 24 hours of `D` it is
/// superseded (`keep_alive`, `custody_begin{supersede}`); once the committed
/// custodians differ from the ones it began for, after 10 minutes with no
/// custodian newly done (`custodians`). Meanwhile the line says what it
/// waits for. A superseding begin refused keeps the rotation, asked again
/// after 10 minutes.
#[test]
fn a_rotation_that_cant_complete_is_superseded() {
    // No progress for 24 hours of `D`.
    let f = facts(0, 5, &[MAC, PHONE]);
    let mut d = looked(status(5, &[MAC, PHONE], None), &f);
    begin(&mut d, &f, 1, KID, &[MAC, PHONE]);
    d.on_answer(answer(MAC, 1, KID, "stored"));
    d.on_answer(answer(PHONE, 1, KID, "head_unknown"));
    let Some(Job::Answer(asked)) = job(&d.step(&f, &Slots::default())) else {
        panic!("the answers");
    };
    let progress = facts(1_000, 5, &[MAC, PHONE]);
    d.on_done(
        Done::Answer(vec![
            (asked[0].clone(), Ok(answered("done", false))),
            (asked[1].clone(), Ok(answered("retry", false))),
        ]),
        &progress,
    );
    assert!(
        d.status_line(&progress)
            .contains("it waits for dev-phone (why retry)"),
        "{}",
        d.status_line(&progress)
    );
    // Its retries go on, refused again each time (sealed, put, refused).
    let mut later = facts(1_000 + KEEP_ALIVE_MS - 1, 5, &[MAC, PHONE]);
    later.d_ms = Some(D0 + 1_000 + KEEP_ALIVE_MS - 1);
    let step = |d: &mut Driver, g: &Facts| {
        let mut asked = job(&d.step(g, &Slots::default()));
        if let Some(Job::Look { .. }) = asked {
            d.on_done(
                seen(live(
                    status(5, &[MAC, PHONE], None),
                    1,
                    KID,
                    &[MAC, PHONE],
                    &[MAC],
                )),
                g,
            );
            asked = job(&d.step(g, &Slots::default()));
        }
        asked
    };
    assert_eq!(
        step(&mut d, &later),
        Some(Job::SealFor(vec![PHONE.into()])),
        "within the day: retried"
    );
    d.on_done(
        Done::SealFor(vec![(PHONE.into(), Ok(copies(1, KID, &[PHONE])))]),
        &later,
    );
    d.on_answer(answer(PHONE, 1, KID, "head_unknown"));
    let Some(Job::Answer(asked)) = job(&d.step(&later, &Slots::default())) else {
        panic!("the answer");
    };
    d.on_done(
        Done::Answer(vec![(asked[0].clone(), Ok(answered("retry", false)))]),
        &later,
    );
    let mut day = later.clone();
    day.mono_ms += 2;
    day.d_ms = Some(D0 + 1_000 + KEEP_ALIVE_MS);
    assert!(
        d.status_line(&day)
            .contains("superseded next (no custodian newly done in 24 hours)"),
        "{}",
        d.status_line(&day)
    );
    assert_eq!(
        step(&mut d, &day),
        Some(Job::Begin {
            created_at: D0 + 1_000 + KEEP_ALIVE_MS,
            reason: Reason::KeepAlive,
            supersede: true,
        })
    );
    // Refused: kept, asked again only after 10 minutes.
    d.on_done(Done::Begin(Err(refused("next_in_the_way"))), &day);
    assert_eq!(d.dump()["run"]["epoch"], 1);
    let mut soon = day.clone();
    soon.mono_ms += 1_000;
    assert!(!matches!(step(&mut d, &soon), Some(Job::Begin { .. })));
    let mut retry = day.clone();
    retry.mono_ms += RETRY_EVERY_MS;
    let mut asked = step(&mut d, &retry);
    while matches!(asked, Some(Job::SealFor(_))) {
        // A retry of the phone in between.
        d.on_done(
            Done::SealFor(vec![(PHONE.into(), Ok(copies(1, KID, &[PHONE])))]),
            &retry,
        );
        asked = step(&mut d, &retry);
    }
    assert!(
        matches!(
            asked,
            Some(Job::Begin {
                supersede: true,
                ..
            })
        ),
        "{asked:?}"
    );
    let outs = d.on_done(Done::Begin(Ok(copies(2, KID2, &[MAC, PHONE]))), &retry);
    assert!(outs.contains(&Out::Abandon), "the old puts retired");
    assert!(
        lines(&outs)[0]
            .starts_with("custody epoch 1 abandoned (no custodian newly done in 24 hours)"),
        "{outs:?}"
    );
    assert_eq!(d.dump()["run"]["epoch"], 2);

    // The committed custodians changed (the pad joined, refused for good):
    // superseded after 10 minutes with no custodian newly done.
    let f = facts(0, 5, &[MAC]);
    let mut d = looked(status(5, &[MAC], None), &f);
    begin(&mut d, &f, 1, KID, &[MAC]);
    let g = facts(1_000, 6, &["dev-pad", MAC]);
    let mut asked = job(&d.step(&g, &Slots::default()));
    if let Some(Job::Look { .. }) = asked {
        d.on_done(
            seen(live(
                status(6, &["dev-pad", MAC], None),
                1,
                KID,
                &[MAC],
                &[],
            )),
            &g,
        );
        asked = job(&d.step(&g, &Slots::default()));
    }
    assert_eq!(
        asked,
        Some(Job::SealFor(vec!["dev-pad".into()])),
        "the joiner sealed"
    );
    d.on_done(
        Done::SealFor(vec![("dev-pad".into(), Err(refused("not_verified")))]),
        &g,
    );
    let mut nine = g.clone();
    nine.mono_ms = 1_000 + RETRY_EVERY_MS - 1;
    let mut asked = job(&d.step(&nine, &Slots::default()));
    if let Some(Job::Look { .. }) = asked {
        d.on_done(
            seen(live(
                status(6, &["dev-pad", MAC], None),
                1,
                KID,
                &[MAC],
                &[],
            )),
            &nine,
        );
        asked = job(&d.step(&nine, &Slots::default()));
    }
    assert!(!matches!(asked, Some(Job::Begin { .. })), "{asked:?}");
    let mut ten = g.clone();
    ten.mono_ms = 1_000 + RETRY_EVERY_MS;
    let mut asked = job(&d.step(&ten, &Slots::default()));
    while let Some(Job::Look { .. } | Job::SealFor(_)) = &asked {
        if let Some(Job::SealFor(devices)) = &asked {
            let sealed = devices
                .iter()
                .map(|dev| (dev.clone(), Err(refused("not_verified"))))
                .collect();
            d.on_done(Done::SealFor(sealed), &ten);
        } else {
            d.on_done(
                seen(live(
                    status(6, &["dev-pad", MAC], None),
                    1,
                    KID,
                    &[MAC],
                    &[],
                )),
                &ten,
            );
        }
        asked = job(&d.step(&ten, &Slots::default()));
    }
    assert!(
        matches!(
            asked,
            Some(Job::Begin {
                reason: Reason::Custodians,
                supersede: true,
                ..
            })
        ),
        "{asked:?}"
    );
}

/// Row 9's review (R48's Station switch): a rotation begins when the link's
/// Station origin isn't the one the last complete rotation's copies went to
/// (`station`); none with the same origin or none recorded. The completion
/// carries the link's origin, recorded once it completes.
#[test]
fn a_new_station_origin_begins_a_rotation() {
    let mut f = facts(0, 5, &[MAC]);
    f.link.origin = Some("https://station-b.test".into());
    let file = Some(held(1, KID, D0, &[MAC]));
    let look = |origin: Option<&str>| {
        Done::Look(Look {
            seen: Seen::Status {
                unlocked: true,
                pid: None,
                custody: Some(Ok(status(5, &[MAC], file.clone()))),
            },
            plain_keys: false,
            before_custody: false,
            origin: origin.map(str::to_string),
        })
    };
    for (recorded, want) in [
        (Some("https://station-b.test"), None),
        (None, None),
        (
            Some("https://station-a.test"),
            Some(Reason::Other(STATION.into())),
        ),
    ] {
        let mut d = Driver::new();
        d.step(&f, &Slots::default());
        d.on_done(look(recorded), &f);
        let got = match job(&d.step(&f, &Slots::default())) {
            Some(Job::Begin { reason, .. }) => Some(reason),
            None => None,
            other => panic!("{other:?}"),
        };
        assert_eq!(got, want, "{recorded:?}");
    }
    // The completion carries the origin, recorded once complete.
    let mut d = Driver::new();
    d.step(&f, &Slots::default());
    d.on_done(look(Some("https://station-a.test")), &f);
    begin(&mut d, &f, 2, KID2, &[MAC]);
    d.on_answer(answer(MAC, 2, KID2, "stored"));
    let Some(Job::Answer(asked)) = job(&d.step(&f, &Slots::default())) else {
        panic!("the answer");
    };
    d.on_done(
        Done::Answer(vec![(asked[0].clone(), Ok(answered("done", true)))]),
        &f,
    );
    assert_eq!(
        job(&d.step(&f, &Slots::default())),
        Some(Job::Complete {
            excused: vec![],
            origin: Some("https://station-b.test".into())
        })
    );
    d.on_done(
        Done::Complete(Ok(Completed {
            host_trust_gen: 1,
            epoch: 2,
            storage_kid: KID2.into(),
            follow_up: false,
            left: vec![],
            excused: vec![],
            prev_deleted: false,
            plain_deleted: false,
        })),
        &f,
    );
    assert_eq!(d.dump()["recorded_origin"], "https://station-b.test");
}

/// Row 9's review, M5, M6, M7: a custodian the agent called
/// `not_a_custodian` at the same head is sealed again after 10 minutes;
/// on a list that stops being reconciled, copies not sent are taken back
/// (`Unsend`) and none sealed meanwhile is handed in; a re-pair's first
/// rotation is `pairing` though an older generation's completion is
/// recorded.
#[test]
fn gone_is_retried_unsent_copies_are_taken_back_and_a_repair_is_pairing() {
    let f = facts(0, 5, &[MAC, PHONE]);
    let mut d = looked(status(5, &[MAC, PHONE], None), &f);
    begin(&mut d, &f, 1, KID, &[MAC, PHONE]);
    d.on_lapsed(&[PHONE.into()]);
    assert_eq!(
        job(&d.step(&f, &Slots::default())),
        Some(Job::SealFor(vec![PHONE.into()]))
    );
    d.on_done(
        Done::SealFor(vec![(PHONE.into(), Err(refused("not_a_custodian")))]),
        &f,
    );
    let mut later = facts(RETRY_EVERY_MS, 5, &[MAC, PHONE]);
    let mut asked = job(&d.step(&later, &Slots::default()));
    if let Some(Job::Look { .. }) = asked {
        d.on_done(
            seen(live(
                status(5, &[MAC, PHONE], None),
                1,
                KID,
                &[MAC, PHONE],
                &[],
            )),
            &later,
        );
        asked = job(&d.step(&later, &Slots::default()));
    }
    assert_eq!(asked, Some(Job::SealFor(vec![PHONE.into()])), "M5");
    // M6: the list froze while that seal was out.
    later.list.as_mut().unwrap().unreconciled = Some("frozen".into());
    let outs = d.on_done(
        Done::SealFor(vec![(PHONE.into(), Ok(copies(1, KID, &[PHONE])))]),
        &later,
    );
    assert!(puts(&outs).is_empty(), "none handed in on a frozen list");
    let outs = d.step(&later, &Slots::default());
    assert!(outs.contains(&Out::Unsend), "{outs:?}");
    // M7: generation 1 completed, the re-pair's generation 2 pending.
    let g = at_generation(facts(0, 7, &[MAC]), 2);
    let mut st = status(7, &[MAC], Some(held(4, KID, D0, &[MAC])));
    st.pending = true;
    st.list.host_trust_gen = Some(2);
    let mut d = looked(st, &g);
    assert!(matches!(
        job(&d.step(&g, &Slots::default())),
        Some(Job::Begin {
            reason: Reason::Pairing,
            ..
        })
    ));
}

/// Astation's 6a (the cutover's follow-up): a committed `remove_host` of
/// this host (the list at the head no longer holds it,
/// `ListFacts::removed`) stops custody. No rotation begins however much is
/// due (pending, an unlock owed, the keep-alive past), a running one's
/// unsent copies are taken back and none goes, and the `Custody:` line
/// says it stopped and to pair again, whatever it sealed last.
#[test]
fn a_host_removed_from_its_list_begins_nothing_and_says_to_pair_again() {
    use crate::session_protocol::membership::HOST_REMOVED_CUSTODY;
    let removed = |mono| {
        let mut f = facts(mono, 6, &[MAC, PHONE]);
        let list = f.list.as_mut().unwrap();
        list.host_trust_gen = None;
        list.host_removed = true;
        f
    };
    let f = removed(0);
    let owed = || {
        let mut st = status(6, &[MAC, PHONE], None);
        st.unlock_owed = true;
        st
    };
    let mut d = looked(owed(), &f);
    for mono in [0, 60_000, 25 * 3_600_000] {
        let g = removed(mono);
        let asked = job(&d.step(&g, &Slots::default()));
        assert!(
            !matches!(asked, Some(Job::Begin { .. })),
            "at {mono}: {asked:?}"
        );
        if matches!(asked, Some(Job::Look { .. })) {
            d.on_done(seen(owed()), &g);
        }
    }
    assert_eq!(d.status_line(&f), HOST_REMOVED_CUSTODY);
    // Sealed for its custodians before the removal: the same line.
    let sealed = status(6, &[MAC, PHONE], Some(held(1, KID, D0, &[MAC, PHONE])));
    assert_eq!(looked(sealed, &f).status_line(&f), HOST_REMOVED_CUSTODY);
    // A rotation running when the removal is committed: what wasn't sent
    // is taken back, nothing more goes.
    let g = facts(0, 5, &[MAC, PHONE]);
    let mut d = looked(status(5, &[MAC, PHONE], None), &g);
    begin(&mut d, &g, 1, KID, &[MAC, PHONE]);
    let outs = d.step(&removed(1_000), &Slots::default());
    assert!(outs.contains(&Out::Unsend), "{outs:?}");
    assert!(puts(&outs).is_empty(), "{outs:?}");
    assert_eq!(d.status_line(&removed(1_000)), HOST_REMOVED_CUSTODY);
    // Stopped at a deferred entry, the committed head still open: removed.
    let mut deferred = removed(1_000);
    deferred.list.as_mut().unwrap().unreconciled = Some(DEFERRED_STOP.into());
    assert_eq!(d.status_line(&deferred), HOST_REMOVED_CUSTODY);
}

/// #292's review: the list's own state (frozen, held, faulted) is said
/// before "removed", which is a reading of an open committed head, as the
/// `Device list:` line says it: the `Custody:` line never claims the
/// removal of a frozen or held list. Nothing more begins either way.
#[test]
fn a_removal_on_a_frozen_or_held_list_is_said_as_the_lists_state() {
    use crate::session_protocol::membership::HOST_REMOVED_CUSTODY;
    for state in ["frozen", "held", "faulted"] {
        let mut f = facts(0, 6, &[MAC, PHONE]);
        let list = f.list.as_mut().unwrap();
        list.host_trust_gen = None;
        list.host_removed = true;
        list.unreconciled = Some(state.into());
        let sealed = status(6, &[MAC, PHONE], Some(held(1, KID, D0, &[MAC, PHONE])));
        let mut d = looked(sealed, &f);
        let line = d.status_line(&f);
        assert_ne!(line, HOST_REMOVED_CUSTODY, "{state}");
        assert!(
            line.starts_with("sealed for 2 custodians"),
            "{state}: {line}"
        );
        let asked = job(&d.step(&f, &Slots::default()));
        assert!(
            !matches!(asked, Some(Job::Begin { .. })),
            "{state}: {asked:?}"
        );
    }
}

/// #292's review: on a removed host a rotation the agent still holds in
/// another generation is no "next rotation"'s to abandon: none begins.
#[test]
fn a_removed_host_says_the_agents_rotation_is_left_as_it_is() {
    let mut f = facts(0, 6, &[MAC, PHONE]);
    let list = f.list.as_mut().unwrap();
    list.host_trust_gen = None;
    list.host_removed = true;
    let st = live(status(6, &[MAC, PHONE], None), 1, KID, &[MAC, PHONE], &[]);
    let mut d = Driver::new();
    assert_eq!(
        job(&d.step(&f, &Slots::default())),
        Some(Job::Look { full: true })
    );
    let outs = d.on_done(seen(st), &f);
    let said: Vec<&String> = outs
        .iter()
        .filter_map(|o| match o {
            Out::Line(line) => Some(line),
            _ => None,
        })
        .collect();
    assert!(
        said.iter().any(|l| l.ends_with(
            "is left as it is: this host was removed from the device list, so no rotation begins"
        )),
        "{said:?}"
    );
    assert!(!said.iter().any(|l| l.contains("abandons")), "{said:?}");
}

/// Row 9's review, M1/M2: custody holds the runtime's idle exit (for a
/// bounded time, the server's) only with the agent unlocked and a rotation
/// running or due.
#[test]
fn custody_holds_an_idle_runtime_only_with_work_to_do() {
    let f = facts(0, 5, &[MAC]);
    let d = looked(status(5, &[MAC], Some(held(1, KID, D0, &[MAC]))), &f);
    assert!(!d.wants_runtime(&f), "nothing due");
    let mut d = looked(status(5, &[MAC], None), &f);
    assert!(d.wants_runtime(&f), "the first rotation due");
    begin(&mut d, &f, 1, KID, &[MAC]);
    assert!(d.wants_runtime(&f), "running");
    d.on_done(look_of(Seen::Absent), &f);
    assert!(!d.wants_runtime(&f), "locked: nothing can go on");
}

/// Row 9's re-review, N2: a rotation taken up after a runtime restart with
/// no custodian done keeps its 24-hour clock from its own `created_at` (a
/// `D` reading), so restarts don't hold back its supersession; one with a
/// custodian done counts from now.
#[test]
fn a_taken_up_rotation_keeps_its_supersession_clock() {
    let mut f = facts(0, 5, &[MAC, PHONE]);
    f.d_ms = Some(D0 + KEEP_ALIVE_MS);
    let mut d = Driver::new();
    d.step(&f, &Slots::default());
    // Its record's `created_at` is D0 (the `live` helper's).
    d.on_done(
        seen(live(
            status(5, &[MAC, PHONE], None),
            1,
            KID,
            &[MAC, PHONE],
            &[],
        )),
        &f,
    );
    assert!(
        matches!(
            job(&d.step(&f, &Slots::default())),
            Some(Job::Begin {
                supersede: true,
                reason: Reason::KeepAlive,
                ..
            })
        ),
        "{}",
        d.dump()
    );
    // One done already: progress counts from the restart.
    let mut d = Driver::new();
    d.step(&f, &Slots::default());
    d.on_done(
        seen(live(
            status(5, &[MAC, PHONE], None),
            1,
            KID,
            &[MAC, PHONE],
            &[MAC],
        )),
        &f,
    );
    assert!(!matches!(
        job(&d.step(&f, &Slots::default())),
        Some(Job::Begin { .. })
    ));
}

/// Row 9's re-review, N1 on the driver's side: a supersession the agent
/// refuses (`prev_held`: it would delete the `.prev` a custodian may hold)
/// keeps the rotation, and the `Custody:` line says why it waits; asked
/// again after 10 minutes.
#[test]
fn a_refused_supersession_says_why_it_waits() {
    let mut f = facts(0, 5, &[MAC]);
    f.d_ms = Some(D0 + KEEP_ALIVE_MS);
    let mut d = Driver::new();
    d.step(&f, &Slots::default());
    d.on_done(seen(live(status(5, &[MAC], None), 1, KID, &[MAC], &[])), &f);
    let Some(Job::Begin {
        supersede: true, ..
    }) = job(&d.step(&f, &Slots::default()))
    else {
        panic!("the supersession: {}", d.dump());
    };
    d.on_done(Done::Begin(Err(refused("prev_held"))), &f);
    assert_eq!(d.dump()["run"]["epoch"], 1, "kept");
    let line = d.status_line(&f);
    assert!(
        line.contains(
            "not superseded yet (no custodian newly done in 24 hours): refused prev_held"
        ),
        "{line}"
    );
    let mut soon = f.clone();
    soon.mono_ms += 1_000;
    let mut asked = job(&d.step(&soon, &Slots::default()));
    while let Some(Job::Look { .. } | Job::SealFor(_)) = &asked {
        if let Some(Job::SealFor(devices)) = &asked {
            let sealed = devices
                .iter()
                .map(|dev| (dev.clone(), Ok(copies(1, KID, &[dev]))))
                .collect();
            d.on_done(Done::SealFor(sealed), &soon);
        } else {
            d.on_done(
                seen(live(status(5, &[MAC], None), 1, KID, &[MAC], &[])),
                &soon,
            );
        }
        asked = job(&d.step(&soon, &Slots::default()));
    }
    assert!(!matches!(asked, Some(Job::Begin { .. })), "{asked:?}");
}

/// `atem pair`'s wait (the custody plan's row 12) reads the driver's
/// progress: nothing before a full look; pending, with no complete rotation,
/// at a fresh pairing; then the last complete rotation's generation and
/// custody no longer pending; and a plain `device_keys` file still on disk
/// keeps it pending whatever the status says.
#[test]
fn progress_says_pending_and_the_last_complete_generation() {
    use crate::runtime::protocol::CustodyProgress;
    let f = facts(0, 5, &[MAC]);
    assert_eq!(Driver::new().progress(), None, "no look yet");
    let d = looked(status(5, &[MAC], None), &f);
    assert_eq!(
        d.progress(),
        Some(CustodyProgress {
            pending: true,
            complete_gen: None
        })
    );
    let done = looked(status(5, &[MAC], Some(held(1, KID, D0, &[MAC]))), &f);
    let progress = done.progress().unwrap();
    assert_eq!(
        progress,
        CustodyProgress {
            pending: false,
            complete_gen: Some(1)
        }
    );
    assert!(progress.complete_in(1) && !progress.complete_in(2));
    let mut plain = Driver::new();
    assert_eq!(
        job(&plain.step(&f, &Slots::default())),
        Some(Job::Look { full: true })
    );
    plain.on_done(
        Done::Look(Look {
            seen: Seen::Status {
                unlocked: true,
                pid: Some(7),
                custody: Some(Ok(status(5, &[MAC], Some(held(1, KID, D0, &[MAC]))))),
            },
            plain_keys: true,
            before_custody: false,
            origin: None,
        }),
        &f,
    );
    assert!(plain.progress().unwrap().pending, "the plain file");
}
