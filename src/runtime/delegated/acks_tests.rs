// The acknowledgments' book (Task 36; host-work-v1 §11.4
// "Acknowledgments", wire rules 9 and 10; design I.5.8): results as a
// record's transaction gives them, written in a transaction of an
// in-memory database, sent on links the tests make, at `D` the tests give.
use super::*;
use crate::runtime::delegated::station::LinkKind;
use crate::session_protocol::membership::r9log::{auth, secret};
use atem_client::control::{
    ControlAbout, ControlBody, ControlFeed, PendingReason, Why, build_control, principal_key_of,
};
use atem_client::{KeyProvider, SoftwareKeys};

const ORIGIN: &str = "https://station-dev.agora.build";
const FEED: &str = "11111111-1111-4111-8111-111111111111";
const BOT: &str = "svc-bot";
/// When the tests' records are issued.
const ISSUED: u64 = 1_800_000_000_000;
const MIN: u64 = 60_000;
const HOUR: u64 = 60 * MIN;

/// A record of `service:<service>` in the own feed, signed by `signer` (a
/// key the test makes: these tests read records, never verify them).
fn record(
    service: &str,
    signer: ControlSigner,
    action: ControlAction,
    issued_at: u64,
) -> ControlRecord {
    let record_id = uuid::Uuid::new_v4().to_string();
    record_with_id(service, signer, action, issued_at, &record_id)
}

/// [`record`] under `record_id`.
fn record_with_id(
    service: &str,
    signer: ControlSigner,
    action: ControlAction,
    issued_at: u64,
    record_id: &str,
) -> ControlRecord {
    let mut keys = SoftwareKeys::new();
    keys.insert_ed25519(auth("k"), &secret("acks k"));
    let public = keys.public_key(&auth("k")).unwrap();
    let body = ControlBody {
        account_id: "acct".into(),
        genesis_hash: Hash32([1; 32]),
        feed: Some(ControlFeed {
            origin: ORIGIN.into(),
            feed_id: FEED.into(),
        }),
        principal: ControlPrincipal::Service(service.into()),
        principal_key: Some(principal_key_of(&public).unwrap()),
        signer,
        action,
        record_id: record_id.into(),
        issued_at,
        about: ControlAbout {
            integration_id: Some(format!("i-{service}")),
            by: "owner".into(),
        },
    };
    ControlRecord::from_signed(build_control(&keys, &auth("k"), &body).unwrap()).unwrap()
}

/// The bot's own revoke (signed with its key).
fn own_revoke(interrupt_running: bool, issued_at: u64) -> ControlRecord {
    record(
        BOT,
        ControlSigner::Principal,
        ControlAction::Revoke { interrupt_running },
        issued_at,
    )
}

/// What applying a record gave: each effect's result and reason, as the
/// state writes them (a reason exactly beside `pending` or `refused`).
fn applied(effects: &[(EffectKind, ApplicationResult, Option<Why>)]) -> Applied {
    let effects: Vec<EffectResult> = effects
        .iter()
        .map(|(effect, result, why)| EffectResult {
            effect: *effect,
            result: *result,
            why: why.map(EffectWhy::Known),
        })
        .collect();
    Applied {
        record_result: ApplicationResult::of_effects(&effects),
        why: effects.iter().find_map(|e| match &e.why {
            Some(EffectWhy::Known(why)) => Some(*why),
            _ => None,
        }),
        effects,
        actions: Vec::new(),
        evidence: false,
    }
}

fn in_force(effect: EffectKind) -> Applied {
    applied(&[(effect, ApplicationResult::Applied, None)])
}

fn at(seq: u64) -> FeedPos {
    FeedPos {
        origin: ORIGIN.into(),
        feed_id: FEED.into(),
        feed_seq: seq,
    }
}

/// The link's generation `n`, on its own socket.
fn link(n: u64) -> StationLink {
    StationLink {
        link_gen: n,
        socket: n,
        kind: LinkKind::Relay,
        origin: Some(ORIGIN.into()),
    }
}

fn claim() -> Claim {
    Claim {
        account_id: "acct".into(),
        genesis_hash: Hash32([1; 32]),
        host_id: "host".into(),
        host_trust_gen: 1,
    }
}

/// The book of a fresh database.
fn fresh() -> (Connection, AckBook) {
    let db = Connection::open_in_memory().unwrap();
    let book = AckBook::load(&db).unwrap();
    (db, book)
}

/// `results` written in a transaction that commits; the book adopted then.
fn commit(db: &Connection, book: &mut AckBook, results: &[Acked]) {
    let tx = db.unchecked_transaction().unwrap();
    let mut next = book.clone();
    next.on_committed(&tx, results).unwrap();
    tx.commit().unwrap();
    *book = next;
}

/// The acks due on `link` at `D` = `now`, the feed read to `cursor`, handed
/// to it and marked sent: their results.
fn send(
    db: &Connection,
    book: &mut AckBook,
    link: &StationLink,
    cursor: u64,
    now: u64,
) -> Vec<Vec<AckResult>> {
    send_at(db, book, link, cursor, Some(now))
}

/// [`send`] at `D` = `now`, which may have no reading.
fn send_at(
    db: &Connection,
    book: &mut AckBook,
    link: &StationLink,
    cursor: u64,
    now: Option<u64>,
) -> Vec<Vec<AckResult>> {
    let due = book.due(link, Some((FEED, cursor)), &claim(), now, true);
    let tx = db.unchecked_transaction().unwrap();
    book.sent(&tx, link, now, &due).unwrap();
    tx.commit().unwrap();
    due.into_iter().map(|d| d.ack.results).collect()
}

/// The record ids of the results the acks carry, in order.
fn ids(acks: &[Vec<AckResult>]) -> Vec<String> {
    acks.iter()
        .flatten()
        .map(|r| match r {
            AckResult::Record { record_id, .. } => record_id.clone(),
            AckResult::Entry { .. } => panic!("no entry results in step 4"),
        })
        .collect()
}

/// The table's rows: key, `resend_until_ms`, `sent_gen`.
fn table(db: &Connection) -> Vec<(String, Option<i64>, Option<i64>)> {
    let mut q = db
        .prepare("SELECT key, resend_until_ms, sent_gen FROM control_acks ORDER BY rowid")
        .unwrap();
    q.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// §11.4 "When a host acknowledges", wire rules 3, 9 and 10 (O5): an ack
/// carries each record's result exactly as its application gave it, every
/// effect the record carries in the record's order, each not in force with
/// the state's reason and never one beside `applied` or `duplicate`; under
/// the host's claim, naming the feed and the cursor given. The shared
/// core's writer takes it and its reader reads back the same ack. The rows
/// are durable: a book loaded again owes the same. A record applied again
/// is owed with its new result (a `duplicate`), never the old one.
#[test]
fn results_carry_exactly_the_records_effects() {
    use atem_client::control::ControlAck;
    let (db, mut book) = fresh();
    let cover = record(BOT, ControlSigner::Principal, ControlAction::Cover, ISSUED);
    let revoke = own_revoke(true, ISSUED + 1);
    let release = record(
        BOT,
        ControlSigner::Principal,
        ControlAction::Release,
        ISSUED + 2,
    );
    let interrupt = record(
        "svc-other",
        ControlSigner::Principal,
        ControlAction::InterruptRunning { revoke_seq: None },
        ISSUED + 3,
    );
    let results = [
        (&cover, in_force(EffectKind::Cover)),
        (
            &revoke,
            applied(&[
                (EffectKind::Revocation, ApplicationResult::Duplicate, None),
                (EffectKind::Interrupt, ApplicationResult::Applied, None),
            ]),
        ),
        (
            &release,
            applied(&[(
                EffectKind::Release,
                ApplicationResult::Refused,
                Some(Why::NotAfterHold),
            )]),
        ),
        (
            &interrupt,
            applied(&[(
                EffectKind::Interrupt,
                ApplicationResult::Pending,
                Some(Why::Pending(PendingReason::NotRevoked)),
            )]),
        ),
    ];
    let acked: Vec<Acked> = results
        .iter()
        .enumerate()
        .map(|(i, (record, applied))| Acked::of(record, applied, Some(&at(i as u64 + 1))))
        .collect();
    commit(&db, &mut book, &acked);
    let expected: Vec<AckResult> = results
        .iter()
        .map(|(record, applied)| AckResult::Record {
            record_id: record.record_id().to_owned(),
            effects: applied.effects.clone(),
        })
        .collect();
    let due = book.due(&link(1), Some((FEED, 4)), &claim(), Some(ISSUED), true);
    assert_eq!(due.len(), 1);
    let ack = &due[0].ack;
    assert_eq!(ack.results, expected);
    assert_eq!(
        (
            ack.account_id.as_str(),
            ack.genesis_hash,
            ack.host_id.as_str(),
            ack.host_trust_gen
        ),
        ("acct", Hash32([1; 32]), "host", 1)
    );
    assert_eq!(
        (ack.origin.as_str(), ack.feed_id.as_str(), ack.cursor),
        (ORIGIN, FEED, 4)
    );
    let wire = ack.to_json().unwrap().to_string();
    assert_eq!(&ControlAck::decode(wire.as_bytes()).unwrap(), ack);
    assert!(wire.contains(r#""why":"not_after_hold""#), "{wire}");
    assert!(wire.contains(r#""why":"not_revoked""#), "{wire}");
    // Durable: a book loaded again owes the same.
    let again = AckBook::load(&db).unwrap();
    assert_eq!(
        again.due(&link(1), Some((FEED, 4)), &claim(), Some(ISSUED), true),
        due
    );
    // Sent; then the revoke served again: owed with this result.
    send(&db, &mut book, &link(1), 4, ISSUED);
    let duplicate = applied(&[
        (EffectKind::Revocation, ApplicationResult::Duplicate, None),
        (EffectKind::Interrupt, ApplicationResult::Duplicate, None),
    ]);
    commit(
        &db,
        &mut book,
        &[Acked::of(&revoke, &duplicate, Some(&at(5)))],
    );
    let due = book.due(&link(1), Some((FEED, 5)), &claim(), Some(ISSUED), true);
    assert_eq!(
        due.into_iter().map(|d| d.ack.results).collect::<Vec<_>>(),
        [vec![AckResult::Record {
            record_id: revoke.record_id().to_owned(),
            effects: duplicate.effects,
        }]]
    );
}

/// §11.4: the result of a service's own revoke (signed with its key), in
/// force, is sent again on every connection and every 10 minutes on `D`
/// while connected, until its `issued_at` plus 25 hours; then it leaves the
/// book. A restart is a connection: the book loaded again owes it at once.
#[test]
fn own_revoke_results_resent_every_10_minutes_until_issued_at_plus_25h() {
    let (db, mut book) = fresh();
    let revoke = own_revoke(false, ISSUED);
    let acked = Acked::of(&revoke, &in_force(EffectKind::Revocation), Some(&at(1)));
    assert_eq!(acked.resend, Resend::Until(ISSUED + RESEND_FOR_MS));
    assert_eq!(RESEND_FOR_MS, 25 * HOUR);
    assert_eq!(RESEND_EVERY_MS, 10 * MIN);
    commit(&db, &mut book, &[acked]);
    let id = vec![revoke.record_id().to_owned()];
    let d0 = ISSUED + MIN;
    assert_eq!(ids(&send(&db, &mut book, &link(1), 1, d0)), id);
    assert!(send(&db, &mut book, &link(1), 1, d0 + 9 * MIN).is_empty());
    assert_eq!(ids(&send(&db, &mut book, &link(1), 1, d0 + 10 * MIN)), id);
    assert!(send(&db, &mut book, &link(1), 1, d0 + 19 * MIN).is_empty());
    // A new connection: at once.
    assert_eq!(ids(&send(&db, &mut book, &link(2), 1, d0 + 11 * MIN)), id);
    // A restart (the book loaded again): at its first connection.
    let mut again = AckBook::load(&db).unwrap();
    assert_eq!(ids(&send(&db, &mut again, &link(1), 1, d0 + 12 * MIN)), id);
    // `D` went back (a lowering): sent again rather than never.
    assert_eq!(ids(&send(&db, &mut again, &link(1), 1, d0)), id);
    // Its last resend before the deadline; none at it, and it leaves the
    // book and its table.
    let last = ISSUED + RESEND_FOR_MS - 1;
    assert_eq!(ids(&send(&db, &mut again, &link(1), 1, last)), id);
    assert!(send(&db, &mut again, &link(3), 1, ISSUED + RESEND_FOR_MS).is_empty());
    assert!(table(&db).is_empty(), "{:?}", table(&db));
    assert_eq!(again.dump()["results"], 0);
    // One first owed past its deadline (an old revoke read late) still
    // goes once, then leaves.
    let late = own_revoke(false, ISSUED);
    commit(
        &db,
        &mut again,
        &[Acked::of(
            &late,
            &in_force(EffectKind::Revocation),
            Some(&at(2)),
        )],
    );
    let after = ISSUED + 2 * RESEND_FOR_MS;
    assert_eq!(
        ids(&send(&db, &mut again, &link(3), 2, after)),
        [late.record_id()]
    );
    assert!(table(&db).is_empty());
}

/// §11.4: any other in-force result of a stop (a native's revoke, an
/// `interrupt_running`), which no deadline bounds, goes once per
/// connection, a restart's first one included; results not in force, and
/// those of a `cover`, `hold` or `release`, go once and leave the book.
/// A principal's first [`RESENT_PER_PRINCIPAL`] in-force results are kept
/// for resending: a fifth goes once.
#[test]
fn other_in_force_results_once_per_connection() {
    let (db, mut book) = fresh();
    let native = record(
        BOT,
        ControlSigner::Member("dev-mac".into()),
        ControlAction::Revoke {
            interrupt_running: false,
        },
        ISSUED,
    );
    let interrupt = record(
        BOT,
        ControlSigner::Principal,
        ControlAction::InterruptRunning { revoke_seq: None },
        ISSUED + 1,
    );
    let cover = record(
        "svc-two",
        ControlSigner::Principal,
        ControlAction::Cover,
        ISSUED + 2,
    );
    let hold = record(
        "svc-two",
        ControlSigner::Principal,
        ControlAction::Hold,
        ISSUED + 3,
    );
    let waiting = record(
        "svc-two",
        ControlSigner::Member("dev-mac".into()),
        ControlAction::Revoke {
            interrupt_running: false,
        },
        ISSUED + 4,
    );
    let pending = applied(&[(
        EffectKind::Revocation,
        ApplicationResult::Pending,
        Some(Why::Pending(PendingReason::SignerUnknown)),
    )]);
    let acked = [
        Acked::of(&native, &in_force(EffectKind::Revocation), Some(&at(1))),
        Acked::of(&interrupt, &in_force(EffectKind::Interrupt), Some(&at(2))),
        Acked::of(&cover, &in_force(EffectKind::Cover), Some(&at(3))),
        Acked::of(&hold, &in_force(EffectKind::Hold), Some(&at(4))),
        Acked::of(&waiting, &pending, Some(&at(5))),
    ];
    let kinds: Vec<Resend> = acked.iter().map(|a| a.resend).collect();
    assert_eq!(
        kinds,
        [
            Resend::PerConnection,
            Resend::PerConnection,
            Resend::Once,
            Resend::Once,
            Resend::Once
        ]
    );
    commit(&db, &mut book, &acked);
    let all: Vec<String> = [&native, &interrupt, &cover, &hold, &waiting]
        .iter()
        .map(|r| r.record_id().to_owned())
        .collect();
    assert_eq!(ids(&send(&db, &mut book, &link(1), 5, ISSUED)), all);
    let kept = vec![
        native.record_id().to_owned(),
        interrupt.record_id().to_owned(),
    ];
    let stored =
        |db: &Connection| -> Vec<String> { table(db).into_iter().map(|(key, _, _)| key).collect() };
    // Those sent once are kept until their connection ends with no
    // refusal (review m1).
    assert_eq!(stored(&db), all);
    // The same connection, an hour on: nothing.
    assert!(send(&db, &mut book, &link(1), 5, ISSUED + HOUR).is_empty());
    // The next connection: once each, and again not on it; those sent
    // once on the last one, which ended with no refusal, left.
    assert_eq!(ids(&send(&db, &mut book, &link(2), 5, ISSUED + HOUR)), kept);
    assert_eq!(stored(&db), kept);
    assert!(send(&db, &mut book, &link(2), 5, ISSUED + 2 * HOUR).is_empty());
    // A restart's first connection, a day on: once each.
    let mut again = AckBook::load(&db).unwrap();
    assert_eq!(
        ids(&send(&db, &mut again, &link(1), 5, ISSUED + 30 * HOUR)),
        kept
    );
    assert!(send(&db, &mut again, &link(1), 5, ISSUED + 31 * HOUR).is_empty());

    // The bound: a principal's first four in-force results are kept.
    let (db, mut book) = fresh();
    let revokes: Vec<ControlRecord> = (0..5)
        .map(|n| {
            record(
                BOT,
                ControlSigner::Member(format!("dev-{n}")),
                ControlAction::Revoke {
                    interrupt_running: false,
                },
                ISSUED + n,
            )
        })
        .collect();
    let duplicate = applied(&[(EffectKind::Revocation, ApplicationResult::Duplicate, None)]);
    for (n, revoke) in revokes.iter().enumerate() {
        commit(
            &db,
            &mut book,
            &[Acked::of(revoke, &duplicate, Some(&at(n as u64 + 1)))],
        );
    }
    assert_eq!(ids(&send(&db, &mut book, &link(1), 5, ISSUED)).len(), 5);
    let first: Vec<String> = revokes[..RESENT_PER_PRINCIPAL]
        .iter()
        .map(|r| r.record_id().to_owned())
        .collect();
    assert_eq!(ids(&send(&db, &mut book, &link(2), 5, ISSUED)), first);
}

/// Brief C (the removal: agreed with Astation, #120 7450924202; the
/// acknowledgments: Atem's own condition, stricter than that answer): a start
/// reads from the table what is still owed a principal's Station
/// ([`AckBook::owed`]). A result kept only to go once per connection (a
/// native's revoke) is delivered once a connection it went on ended with no
/// refusal, or lasted [`ONCE_KEPT_MS`] with none (the rule that spends one that
/// goes once); the book marks it, and keeps the mark when it goes again. Sent
/// on a connection a refusal came on, or sent when the run stopped before its
/// connection ended: owed. One that goes once is owed until spent; a service's
/// own revoke until the book drops it, its window over. A row that doesn't read
/// is owed. What the book sends doesn't depend on the mark.
#[test]
fn a_start_reads_what_is_delivered_from_the_table() {
    let (db, mut book) = fresh();
    let native = |service: &str| {
        record(
            service,
            ControlSigner::Member("dev-mac".into()),
            ControlAction::Revoke {
                interrupt_running: false,
            },
            ISSUED,
        )
    };
    let revoke = own_revoke(false, ISSUED);
    let cover = record(
        "svc-cover",
        ControlSigner::Principal,
        ControlAction::Cover,
        ISSUED,
    );
    let two = native("svc-two");
    commit(
        &db,
        &mut book,
        &[
            Acked::of(&revoke, &in_force(EffectKind::Revocation), Some(&at(1))),
            Acked::of(&two, &in_force(EffectKind::Revocation), Some(&at(2))),
            Acked::of(&cover, &in_force(EffectKind::Cover), Some(&at(3))),
        ],
    );
    let owed = |principal: &str| AckBook::owed(&db, principal).unwrap();
    let delivered = |db: &Connection, principal: &str| -> Option<i64> {
        db.query_row(
            "SELECT delivered_gen FROM control_acks WHERE principal=?1",
            [principal],
            |r| r.get(0),
        )
        .unwrap()
    };
    assert!(owed("service:svc-two"), "never sent");
    assert!(owed("service:svc-cover"), "goes once, not sent");
    assert!(!owed("service:nobody"));
    assert_eq!(ids(&send(&db, &mut book, &link(1), 3, ISSUED)).len(), 3);
    // Its connection not ended: owed. A run that stopped now leaves it so
    // (a start reads it sent on an earlier run, never marked).
    assert!(owed("service:svc-two"), "its connection still up");
    assert!(owed("service:svc-cover"), "not spent");
    assert_eq!(delivered(&db, "service:svc-two"), None);
    let earlier = AckBook::load(&db).unwrap();
    assert!(earlier.rows.iter().all(|r| !r.delivered));
    // Connection 1 ended with no refusal: on connection 2 the native's
    // result is marked delivered (and sent again there), the cover spent.
    assert_eq!(ids(&send(&db, &mut book, &link(2), 3, ISSUED)).len(), 2);
    assert_eq!(delivered(&db, "service:svc-two"), Some(1));
    assert!(!owed("service:svc-two"), "delivered");
    assert!(!owed("service:svc-cover"), "spent, gone");
    assert!(
        owed(&format!("service:{BOT}")),
        "an own revoke until the book drops it"
    );
    // Sent again and refused there: the mark stays (delivered once).
    book.on_refused();
    send(&db, &mut book, &link(3), 3, ISSUED);
    assert!(!owed("service:svc-two"), "delivered once");
    // A result sent on a connection a refusal came on: owed, then delivered
    // once a later connection it went on ends with no refusal.
    let four = native("svc-four");
    commit(
        &db,
        &mut book,
        &[Acked::of(
            &four,
            &in_force(EffectKind::Revocation),
            Some(&at(4)),
        )],
    );
    send(&db, &mut book, &link(4), 4, ISSUED);
    book.on_refused();
    send(&db, &mut book, &link(5), 4, ISSUED);
    assert!(owed("service:svc-four"), "refused on 4, 5 still up");
    send(&db, &mut book, &link(6), 4, ISSUED);
    assert!(!owed("service:svc-four"), "5 ended with no refusal");
    // Ten minutes on its connection with no refusal deliver it too.
    let five = native("svc-five");
    commit(
        &db,
        &mut book,
        &[Acked::of(
            &five,
            &in_force(EffectKind::Revocation),
            Some(&at(5)),
        )],
    );
    send(&db, &mut book, &link(7), 5, ISSUED);
    assert!(owed("service:svc-five"));
    assert!(book.tidy_due(&link(7), Some(ISSUED + ONCE_KEPT_MS)));
    send(&db, &mut book, &link(7), 5, ISSUED + ONCE_KEPT_MS);
    assert!(!owed("service:svc-five"), "ten minutes with no refusal");
    // The own revoke's window over: the book drops it, nothing owed.
    send(&db, &mut book, &link(8), 5, ISSUED + RESEND_FOR_MS);
    assert!(!owed(&format!("service:{BOT}")), "dropped, its window over");
    // What goes doesn't depend on the marks.
    let unmarked = AckBook {
        rows: book
            .rows
            .iter()
            .map(|r| Row {
                delivered: false,
                ..r.clone()
            })
            .collect(),
        ..book.clone()
    };
    let due = |b: &AckBook| {
        b.due(&link(9), Some((FEED, 5)), &claim(), Some(ISSUED), true)
            .into_iter()
            .map(|d| d.ack.results)
            .collect::<Vec<_>>()
    };
    assert_eq!(due(&book), due(&unmarked));
    db.execute(
        "UPDATE control_acks SET digest='not hex' WHERE principal='service:svc-two'",
        [],
    )
    .unwrap();
    assert!(owed("service:svc-two"), "a row that doesn't read");
}

/// Review N3: a suspension read before the book judges a result kept to go
/// once per connection leaves no delivered mark, whether a Station link
/// took it ([`AckBook::on_suspended`], a re-authentication's next
/// generation on the same socket included) or none did, its socket gone
/// ([`AckBook::on_socket_suspended`]): what went there is judged afresh
/// where it goes next. A mark that doesn't read is none (review N2): the
/// row still reads, goes as before, and is owed.
#[test]
fn a_suspension_before_the_judgement_leaves_no_delivered_mark() {
    let (db, mut book) = fresh();
    let native = |service: &str| {
        record(
            service,
            ControlSigner::Member("dev-mac".into()),
            ControlAction::Revoke {
                interrupt_running: false,
            },
            ISSUED,
        )
    };
    let on = |link_gen: u64, socket: u64| StationLink {
        link_gen,
        socket,
        kind: LinkKind::Relay,
        origin: Some(ORIGIN.into()),
    };
    let delivered = |principal: &str| -> Option<i64> {
        db.query_row(
            "SELECT delivered_gen FROM control_acks WHERE principal=?1",
            [principal],
            |r| r.get(0),
        )
        .unwrap()
    };
    let owed = |principal: &str| AckBook::owed(&db, principal).unwrap();
    let one = native("svc-one");
    commit(
        &db,
        &mut book,
        &[Acked::of(
            &one,
            &in_force(EffectKind::Revocation),
            Some(&at(1)),
        )],
    );
    // A Station link's suspension: sent on generation 1 of socket 1, the
    // notice read, then generation 2 on the same socket.
    send(&db, &mut book, &on(1, 1), 1, ISSUED);
    book.on_suspended(&on(1, 1));
    send(&db, &mut book, &on(2, 1), 1, ISSUED);
    assert_eq!(delivered("service:svc-one"), None, "suspended before");
    assert!(owed("service:svc-one"));
    book.on_resumed();
    send(&db, &mut book, &on(3, 2), 1, ISSUED);
    send(&db, &mut book, &on(4, 3), 1, ISSUED);
    assert!(!owed("service:svc-one"), "a later connection ended clean");
    // A notice for a socket no Station link took (gone first).
    let two = native("svc-two");
    commit(
        &db,
        &mut book,
        &[Acked::of(
            &two,
            &in_force(EffectKind::Revocation),
            Some(&at(2)),
        )],
    );
    send(&db, &mut book, &on(5, 5), 2, ISSUED);
    book.on_socket_suspended(5);
    send(&db, &mut book, &on(6, 6), 2, ISSUED);
    assert_eq!(delivered("service:svc-two"), None, "suspended before");
    assert!(owed("service:svc-two"));
    send(&db, &mut book, &on(7, 7), 2, ISSUED);
    assert_eq!(delivered("service:svc-two"), Some(6));
    assert!(!owed("service:svc-two"));
    // A mark that doesn't read: no mark, the row read and sent as before.
    db.execute(
        "UPDATE control_acks SET delivered_gen='not a generation' WHERE principal='service:svc-two'",
        [],
    )
    .unwrap();
    assert!(owed("service:svc-two"), "a mark that doesn't read is none");
    let reloaded = AckBook::load(&db).unwrap();
    let row = reloaded
        .rows
        .iter()
        .find(|r| r.principal == "service:svc-two")
        .expect("the row still reads");
    assert!(!row.delivered);
    assert!(
        reloaded
            .due(&on(8, 8), Some((FEED, 2)), &claim(), Some(ISSUED), true)
            .iter()
            .any(|d| keys(std::slice::from_ref(&d.ack.results))
                .contains(&two.record_id().to_owned())),
        "it still goes"
    );
}

/// Review N3: a delivered mark whose write fails leaves the row owed; the
/// book's failure path marks the sends in memory as before, and the result
/// is judged again where it went last, marked once that write succeeds.
#[test]
fn a_mark_that_cant_be_written_leaves_the_row_owed() {
    let (db, mut book) = fresh();
    let native = record(
        "svc-one",
        ControlSigner::Member("dev-mac".into()),
        ControlAction::Revoke {
            interrupt_running: false,
        },
        ISSUED,
    );
    commit(
        &db,
        &mut book,
        &[Acked::of(
            &native,
            &in_force(EffectKind::Revocation),
            Some(&at(1)),
        )],
    );
    let owed = || AckBook::owed(&db, "service:svc-one").unwrap();
    send(&db, &mut book, &link(1), 1, ISSUED);
    db.execute_batch(
        "CREATE TRIGGER no_mark BEFORE UPDATE OF delivered_gen ON control_acks
        BEGIN SELECT RAISE(ABORT, 'disk full'); END;",
    )
    .unwrap();
    // Connection 1 ended clean: the mark is due on 2, its write fails, the
    // transaction rolls back; the feed store then marks the sends in
    // memory (its failure path).
    let due = book.due(&link(2), Some((FEED, 1)), &claim(), Some(ISSUED), true);
    let mut next = book.clone();
    {
        let tx = db.unchecked_transaction().unwrap();
        assert!(next.sent(&tx, &link(2), Some(ISSUED), &due).is_err());
    }
    book.mark_sent(&link(2), Some(ISSUED), &due);
    assert!(owed(), "the mark wasn't written");
    db.execute_batch("DROP TRIGGER no_mark").unwrap();
    // Judged again where it went last: connection 2 ended clean.
    send(&db, &mut book, &link(3), 1, ISSUED);
    assert!(!owed());
}

/// The delivered mark is a column a table of an earlier build lacks: the
/// book's load adds it, and a start's read-only reader takes that table as
/// owing (fail safe).
#[test]
fn a_table_without_the_delivered_mark_owes_until_the_book_loads() {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch(
        "CREATE TABLE control_acks (
            origin TEXT NOT NULL, feed_id TEXT NOT NULL, key TEXT NOT NULL, principal TEXT NOT NULL,
            digest TEXT NOT NULL, effects TEXT NOT NULL, resend_until_ms INTEGER, sent_gen INTEGER,
            sent_ms INTEGER, alone INTEGER NOT NULL DEFAULT 0, applied_seq INTEGER,
            superseded_by INTEGER, PRIMARY KEY(principal, key))",
    )
    .unwrap();
    assert!(AckBook::owed(&db, "service:x").unwrap());
    AckBook::load(&db).unwrap();
    assert!(!AckBook::owed(&db, "service:x").unwrap());
}

/// Decision 20, §11.4 "Refusals": `control_ack_refused` advances nothing in
/// the book: no result is taken as delivered or dropped, and its table is
/// unchanged; what went on the refused connection reads as never sent
/// there (ruling T36b, N4: in memory only). Nothing more goes on the
/// connection it came on (the next ack there would be refused too), not
/// even a new commit's result or an own revoke's 10 minutes; at the next
/// connection everything owed goes, as without the refusal.
#[test]
fn an_ack_refusal_advances_nothing() {
    let (db, mut book) = fresh();
    let revoke = own_revoke(false, ISSUED);
    let native = record(
        "svc-two",
        ControlSigner::Member("dev-mac".into()),
        ControlAction::Revoke {
            interrupt_running: false,
        },
        ISSUED,
    );
    commit(
        &db,
        &mut book,
        &[
            Acked::of(&revoke, &in_force(EffectKind::Revocation), Some(&at(1))),
            Acked::of(&native, &in_force(EffectKind::Revocation), Some(&at(2))),
        ],
    );
    assert_eq!(ids(&send(&db, &mut book, &link(1), 2, ISSUED)).len(), 2);
    let stored = table(&db);
    let before = book.clone();
    book.on_refused();
    assert_eq!(table(&db), stored);
    let unsent = |rows: &[Row]| -> Vec<Row> {
        rows.iter()
            .map(|r| Row {
                sent: Sent::Never,
                ..r.clone()
            })
            .collect()
    };
    assert_eq!(
        book.rows,
        unsent(&before.rows),
        "nothing taken as delivered or moved; what went reads as never sent"
    );
    assert_eq!(book.acked, before.acked);
    // Nothing more on that connection: the 10 minutes passed, a new
    // commit's result and its cursor.
    let hold = record(
        "svc-two",
        ControlSigner::Principal,
        ControlAction::Hold,
        ISSUED + 1,
    );
    commit(
        &db,
        &mut book,
        &[Acked::of(&hold, &in_force(EffectKind::Hold), Some(&at(3)))],
    );
    assert!(send(&db, &mut book, &link(1), 3, ISSUED + 20 * MIN).is_empty());
    assert_eq!(table(&db).len(), 3, "the hold still owed");
    // The next connection: all of it.
    assert_eq!(
        ids(&send(&db, &mut book, &link(2), 3, ISSUED + 21 * MIN)),
        [revoke.record_id(), native.record_id(), hold.record_id()]
    );
}

/// §11.4 "the ack of the cursor itself goes on": a commit that moved the
/// cursor with no result (a page of no record) is acknowledged once, with
/// none; a result read from a feed of another Station (one the host left)
/// goes nowhere and leaves the book; one read at no position (a record
/// carried over a channel) names the own Station's feed (wire rule 9).
#[test]
fn the_cursor_goes_on_and_feedless_results_name_the_own_feed() {
    let (db, mut book) = fresh();
    let first = send(&db, &mut book, &link(1), 3, ISSUED);
    assert_eq!(first, [Vec::<AckResult>::new()], "the cursor");
    assert!(send(&db, &mut book, &link(1), 3, ISSUED).is_empty());
    assert_eq!(send(&db, &mut book, &link(1), 4, ISSUED).len(), 1);
    let elsewhere = own_revoke(false, ISSUED);
    let carried = record(
        BOT,
        ControlSigner::Member("dev-mac".into()),
        ControlAction::InterruptRunning { revoke_seq: None },
        ISSUED,
    );
    let other = FeedPos {
        origin: "https://station-other.agora.build".into(),
        ..at(9)
    };
    commit(
        &db,
        &mut book,
        &[
            Acked::of(&elsewhere, &in_force(EffectKind::Revocation), Some(&other)),
            Acked::of(&carried, &in_force(EffectKind::Interrupt), None),
        ],
    );
    let due = book.due(&link(1), Some((FEED, 4)), &claim(), Some(ISSUED), true);
    assert_eq!(due.len(), 1);
    assert_eq!(
        (due[0].ack.origin.as_str(), due[0].ack.feed_id.as_str()),
        (ORIGIN, FEED)
    );
    assert_eq!(ids(&[due[0].ack.results.clone()]), [carried.record_id()]);
    send(&db, &mut book, &link(1), 4, ISSUED);
    let stored: Vec<String> = table(&db).into_iter().map(|(key, _, _)| key).collect();
    assert_eq!(stored, [carried.record_id()], "the other Station's left");
}

/// Review I1 (ruling T36a): the per-principal bound takes only results that
/// are entirely `duplicate` and go once per connection. A result that puts
/// an effect in force (`applied`) and a service's own revoke are always
/// kept: here, after a native revoke and four re-signed copies, the
/// Station's own revoke adding `interrupt_running` (`revocation`
/// duplicate, `interrupt` applied) still goes on every connection and every
/// 10 minutes; a fifth copy, beyond the bound, goes once.
#[test]
fn the_bound_never_takes_an_applied_effect_or_an_own_revoke() {
    let (db, mut book) = fresh();
    let natives: Vec<ControlRecord> = (0..6)
        .map(|n| {
            record(
                BOT,
                ControlSigner::Member(format!("dev-{n}")),
                ControlAction::Revoke {
                    interrupt_running: false,
                },
                ISSUED + n,
            )
        })
        .collect();
    let duplicate = applied(&[(EffectKind::Revocation, ApplicationResult::Duplicate, None)]);
    commit(
        &db,
        &mut book,
        &[Acked::of(
            &natives[0],
            &in_force(EffectKind::Revocation),
            Some(&at(1)),
        )],
    );
    for (n, native) in natives[1..5].iter().enumerate() {
        commit(
            &db,
            &mut book,
            &[Acked::of(native, &duplicate, Some(&at(n as u64 + 2)))],
        );
    }
    let own = own_revoke(true, ISSUED + 10);
    let interrupt = applied(&[
        (EffectKind::Revocation, ApplicationResult::Duplicate, None),
        (EffectKind::Interrupt, ApplicationResult::Applied, None),
    ]);
    commit(&db, &mut book, &[Acked::of(&own, &interrupt, Some(&at(6)))]);
    commit(
        &db,
        &mut book,
        &[Acked::of(&natives[5], &duplicate, Some(&at(7)))],
    );
    assert_eq!(
        ids(&send(&db, &mut book, &link(1), 7, ISSUED + 20)).len(),
        7
    );
    let mut kept: Vec<String> = natives[..5]
        .iter()
        .map(|r| r.record_id().to_owned())
        .collect();
    kept.push(own.record_id().to_owned());
    assert_eq!(ids(&send(&db, &mut book, &link(2), 7, ISSUED + 21)), kept);
    // Ten minutes on: the own revoke again.
    assert_eq!(
        ids(&send(&db, &mut book, &link(2), 7, ISSUED + 21 + 10 * MIN)),
        [own.record_id()]
    );
}

/// The delegated host-work design III.5: the Station suspended this
/// host's service on a connection (its `service_suspended` notice). What
/// went on that connection reads as never sent, so a result that goes
/// once goes again on the next connection, exactly once, and nothing more
/// goes on the suspended one; a later connection sends it no more. One
/// sent on an earlier connection, which ended with no refusal, isn't sent
/// again.
#[test]
fn a_suspended_connections_once_results_go_again_on_the_next_exactly_once() {
    let (db, mut book) = fresh();
    let early = record(BOT, ControlSigner::Principal, ControlAction::Cover, ISSUED);
    commit(
        &db,
        &mut book,
        &[Acked::of(
            &early,
            &in_force(EffectKind::Cover),
            Some(&at(1)),
        )],
    );
    assert_eq!(
        ids(&send(&db, &mut book, &link(1), 1, ISSUED)),
        [early.record_id()]
    );
    let hold = record(BOT, ControlSigner::Principal, ControlAction::Hold, ISSUED);
    commit(
        &db,
        &mut book,
        &[Acked::of(&hold, &in_force(EffectKind::Hold), Some(&at(2)))],
    );
    assert_eq!(
        ids(&send(&db, &mut book, &link(2), 2, ISSUED + MIN)),
        [hold.record_id()]
    );
    book.on_suspended(&link(2));
    assert!(
        send(&db, &mut book, &link(2), 2, ISSUED + 2 * MIN).is_empty(),
        "nothing more on the suspended connection"
    );
    assert_eq!(
        ids(&send(&db, &mut book, &link(3), 2, ISSUED + 3 * MIN)),
        [hold.record_id()],
        "once again on the next, and only the suspended connection's"
    );
    assert!(send(&db, &mut book, &link(3), 2, ISSUED + 4 * MIN).is_empty());
    assert!(send(&db, &mut book, &link(4), 2, ISSUED + 5 * MIN).is_empty());
    assert!(table(&db).is_empty(), "{:?}", table(&db));
}

/// Generation `link_gen` on socket `socket`.
fn on(link_gen: u64, socket: u64) -> StationLink {
    StationLink {
        link_gen,
        socket,
        ..link(link_gen)
    }
}

/// Review M1: a suspension on a socket resets what went on every
/// connection on it: here one sent on the socket's earlier generation,
/// still kept (the suspension read as a re-authentication brought the
/// next generation up on the same socket, before anything went on it),
/// never another socket's.
#[test]
fn a_suspension_resets_every_connection_on_its_socket() {
    let (db, mut book) = fresh();
    let elsewhere = record(BOT, ControlSigner::Principal, ControlAction::Cover, ISSUED);
    commit(
        &db,
        &mut book,
        &[Acked::of(
            &elsewhere,
            &in_force(EffectKind::Cover),
            Some(&at(1)),
        )],
    );
    assert_eq!(
        ids(&send(&db, &mut book, &on(1, 1), 1, ISSUED)),
        [elsewhere.record_id()]
    );
    let hold = record(BOT, ControlSigner::Principal, ControlAction::Hold, ISSUED);
    commit(
        &db,
        &mut book,
        &[Acked::of(&hold, &in_force(EffectKind::Hold), Some(&at(2)))],
    );
    assert_eq!(
        ids(&send(&db, &mut book, &on(2, 7), 2, ISSUED + MIN)),
        [hold.record_id()]
    );
    // The socket's next generation (a re-authentication), suspended.
    book.on_suspended(&on(3, 7));
    assert!(send(&db, &mut book, &on(3, 7), 2, ISSUED + 2 * MIN).is_empty());
    assert_eq!(
        ids(&send(&db, &mut book, &on(4, 8), 2, ISSUED + 3 * MIN)),
        [hold.record_id()],
        "the socket's earlier generation's, not the other socket's"
    );
    assert!(send(&db, &mut book, &on(4, 8), 2, ISSUED + 4 * MIN).is_empty());
}

/// Review M2: on Astation's local link (which stays) a suspension's hold
/// ends when the Station serves the link again: what it held goes then on
/// the same connection, once. A refusal's hold doesn't end so.
#[test]
fn a_local_suspensions_hold_ends_when_the_station_serves_the_link_again() {
    let (db, mut book) = fresh();
    let cover = record(BOT, ControlSigner::Principal, ControlAction::Cover, ISSUED);
    commit(
        &db,
        &mut book,
        &[Acked::of(
            &cover,
            &in_force(EffectKind::Cover),
            Some(&at(1)),
        )],
    );
    let local = on(1, 1);
    assert_eq!(
        ids(&send(&db, &mut book, &local, 1, ISSUED)),
        [cover.record_id()]
    );
    book.on_suspended(&local);
    assert!(
        send(&db, &mut book, &local, 1, ISSUED + MIN).is_empty(),
        "held"
    );
    book.on_resumed();
    assert_eq!(
        ids(&send(&db, &mut book, &local, 1, ISSUED + 2 * MIN)),
        [cover.record_id()],
        "once again, on the same connection"
    );
    assert!(send(&db, &mut book, &local, 1, ISSUED + 3 * MIN).is_empty());
    // A refusal's hold stays.
    book.on_refused();
    book.on_resumed();
    assert!(send(&db, &mut book, &local, 1, ISSUED + 4 * MIN).is_empty());
    assert_eq!(book.dump()["held"], true);
}

/// Review m1 (ruling T36a): a result that goes once is kept until its
/// connection ends with no `control_ack_refused`. On a connection that is
/// refused it goes again on the next one; one that ends with no refusal
/// lets it leave the book, and so do 10 minutes on `D` on a live connection
/// with no refusal. A restart (which can't know whether its last connection
/// was refused) sends it once more.
#[test]
fn a_refused_connections_once_results_go_again_on_the_next() {
    let (db, mut book) = fresh();
    let cover = record(BOT, ControlSigner::Principal, ControlAction::Cover, ISSUED);
    let waiting = record(
        "svc-two",
        ControlSigner::Member("dev-mac".into()),
        ControlAction::Revoke {
            interrupt_running: false,
        },
        ISSUED,
    );
    let pending = applied(&[(
        EffectKind::Revocation,
        ApplicationResult::Pending,
        Some(Why::Pending(PendingReason::SignerUnknown)),
    )]);
    commit(
        &db,
        &mut book,
        &[
            Acked::of(&cover, &in_force(EffectKind::Cover), Some(&at(1))),
            Acked::of(&waiting, &pending, Some(&at(2))),
        ],
    );
    let both = [cover.record_id(), waiting.record_id()];
    assert_eq!(ids(&send(&db, &mut book, &link(1), 2, ISSUED)), both);
    book.on_refused();
    // The next connection: both again; it ends with no refusal.
    assert_eq!(ids(&send(&db, &mut book, &link(2), 2, ISSUED + MIN)), both);
    assert_eq!(table(&db).len(), 2, "kept while their connection lasts");
    assert!(send(&db, &mut book, &link(3), 2, ISSUED + 2 * MIN).is_empty());
    assert!(table(&db).is_empty(), "{:?}", table(&db));
    // Ten minutes with no refusal on a live connection: gone too.
    let hold = record(BOT, ControlSigner::Principal, ControlAction::Hold, ISSUED);
    commit(
        &db,
        &mut book,
        &[Acked::of(&hold, &in_force(EffectKind::Hold), Some(&at(3)))],
    );
    assert_eq!(
        ids(&send(&db, &mut book, &link(3), 3, ISSUED + 3 * MIN)),
        [hold.record_id()]
    );
    assert_eq!(table(&db).len(), 1);
    assert!(send(&db, &mut book, &link(3), 3, ISSUED + 13 * MIN).is_empty());
    assert!(table(&db).is_empty());
    // Sent, then a restart: once more at the first connection.
    let release = record(
        BOT,
        ControlSigner::Principal,
        ControlAction::Release,
        ISSUED,
    );
    commit(
        &db,
        &mut book,
        &[Acked::of(
            &release,
            &in_force(EffectKind::Release),
            Some(&at(4)),
        )],
    );
    send(&db, &mut book, &link(3), 4, ISSUED + 14 * MIN);
    let mut again = AckBook::load(&db).unwrap();
    assert_eq!(
        ids(&send(&db, &mut again, &link(1), 4, ISSUED + 15 * MIN)),
        [release.record_id()]
    );
}

/// Review m2 (ruling T36a): a second body under a `record_id` this
/// principal's result is held for (a collision: a Station fault or a
/// double-signing signer) never replaces the first body's result, which
/// goes on as before; it is logged once (with no content) and sent
/// nowhere, so it never blocks the other results. The same body applied
/// again (a `pending` record that now applies) is held with its new
/// result.
#[test]
fn a_second_body_never_replaces_the_first_bodys_result() {
    let (db, mut book) = fresh();
    let id = uuid::Uuid::new_v4().to_string();
    let first = record_with_id(
        BOT,
        ControlSigner::Principal,
        ControlAction::Revoke {
            interrupt_running: false,
        },
        ISSUED,
        &id,
    );
    let second = record_with_id(
        BOT,
        ControlSigner::Principal,
        ControlAction::Revoke {
            interrupt_running: true,
        },
        ISSUED + 1,
        &id,
    );
    let other = record(
        "svc-two",
        ControlSigner::Member("dev-mac".into()),
        ControlAction::Revoke {
            interrupt_running: false,
        },
        ISSUED,
    );
    commit(
        &db,
        &mut book,
        &[
            Acked::of(&first, &in_force(EffectKind::Revocation), Some(&at(1))),
            Acked::of(&other, &in_force(EffectKind::Revocation), Some(&at(2))),
        ],
    );
    send(&db, &mut book, &link(1), 2, ISSUED);
    // The state's verdict: a collision (ruling T36b, N2).
    let collision = collided(applied(&[
        (EffectKind::Revocation, ApplicationResult::Duplicate, None),
        (EffectKind::Interrupt, ApplicationResult::Applied, None),
    ]));
    for n in 0..2 {
        commit(
            &db,
            &mut book,
            &[Acked::of(&second, &collision, Some(&at(3 + n)))],
        );
    }
    let lines = book.take_lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].contains(&id) && lines[0].contains("service:svc-bot"),
        "{lines:?}"
    );
    // No result due for it on this connection (the cursor alone goes);
    // the next has the first body's result, with the other's.
    assert!(ids(&send(&db, &mut book, &link(1), 4, ISSUED + MIN)).is_empty());
    let due = book.due(
        &link(2),
        Some((FEED, 4)),
        &claim(),
        Some(ISSUED + MIN),
        true,
    );
    let results: Vec<AckResult> = due.into_iter().flat_map(|d| d.ack.results).collect();
    assert_eq!(
        results,
        [
            AckResult::Record {
                record_id: id.clone(),
                effects: in_force(EffectKind::Revocation).effects,
            },
            AckResult::Record {
                record_id: other.record_id().into(),
                effects: in_force(EffectKind::Revocation).effects,
            },
        ]
    );
    // The same body, pending first, then applied: held with its new result.
    let late = record(
        "svc-three",
        ControlSigner::Member("dev-mac".into()),
        ControlAction::Hold,
        ISSUED,
    );
    let waits = applied(&[(
        EffectKind::Hold,
        ApplicationResult::Pending,
        Some(Why::Pending(PendingReason::SignerUnknown)),
    )]);
    commit(&db, &mut book, &[Acked::of(&late, &waits, Some(&at(5)))]);
    commit(
        &db,
        &mut book,
        &[Acked::of(&late, &in_force(EffectKind::Hold), None)],
    );
    let due = book.due(
        &link(1),
        Some((FEED, 5)),
        &claim(),
        Some(ISSUED + MIN),
        true,
    );
    assert_eq!(
        due.into_iter()
            .flat_map(|d| d.ack.results)
            .collect::<Vec<_>>(),
        [AckResult::Record {
            record_id: late.record_id().into(),
            effects: in_force(EffectKind::Hold).effects,
        }]
    );
    assert!(book.take_lines().is_empty());
}

/// Review m4: at most `MAX_ACK_RESULTS` results an ack (65 make two acks
/// naming the same feed and cursor), and a `record_id` once an ack (wire
/// rule 6: two principals' results under one `record_id` go in two acks).
#[test]
fn a_batch_splits_at_64_results_and_at_a_shared_record_id() {
    let (db, mut book) = fresh();
    let covers: Vec<Acked> = (0..65)
        .map(|n| {
            let cover = record(
                &format!("svc-{n}"),
                ControlSigner::Principal,
                ControlAction::Cover,
                ISSUED,
            );
            Acked::of(&cover, &in_force(EffectKind::Cover), Some(&at(n + 1)))
        })
        .collect();
    commit(&db, &mut book, &covers);
    let due = book.due(&link(1), Some((FEED, 65)), &claim(), Some(ISSUED), true);
    let sizes: Vec<usize> = due.iter().map(|d| d.ack.results.len()).collect();
    assert_eq!(sizes, [MAX_ACK_RESULTS, 1]);
    assert!(
        due.iter()
            .all(|d| d.ack.cursor == 65 && d.ack.feed_id == FEED)
    );
    assert!(due.iter().all(|d| d.ack.to_json().is_ok()));
    send(&db, &mut book, &link(1), 65, ISSUED);
    let id = uuid::Uuid::new_v4().to_string();
    let shared: Vec<Acked> = ["svc-a", "svc-b"]
        .iter()
        .map(|service| {
            let hold = record_with_id(
                service,
                ControlSigner::Principal,
                ControlAction::Hold,
                ISSUED,
                &id,
            );
            Acked::of(&hold, &in_force(EffectKind::Hold), Some(&at(66)))
        })
        .collect();
    commit(&db, &mut book, &shared);
    let due = book.due(&link(1), Some((FEED, 66)), &claim(), Some(ISSUED), true);
    let sizes: Vec<usize> = due.iter().map(|d| d.ack.results.len()).collect();
    assert_eq!(sizes, [1, 1], "a record_id once an ack");
    assert!(due.iter().all(|d| d.ack.to_json().is_ok()));
}

/// Review m4: with no reading of `D`, a service's own revoke goes on every
/// connection only (no 10-minute resend) and is never taken as past its
/// deadline; sent with no reading, it goes again at once when a reading
/// comes.
#[test]
fn with_no_reading_of_d_an_own_revoke_goes_per_connection_only() {
    let (db, mut book) = fresh();
    let revoke = own_revoke(false, ISSUED);
    commit(
        &db,
        &mut book,
        &[Acked::of(
            &revoke,
            &in_force(EffectKind::Revocation),
            Some(&at(1)),
        )],
    );
    let id = [revoke.record_id()];
    assert_eq!(ids(&send_at(&db, &mut book, &link(1), 1, None)), id);
    assert!(send_at(&db, &mut book, &link(1), 1, None).is_empty());
    assert_eq!(ids(&send_at(&db, &mut book, &link(2), 1, None)), id);
    assert!(send_at(&db, &mut book, &link(2), 1, None).is_empty());
    // A reading now: the 10 minutes start, at once.
    assert_eq!(ids(&send(&db, &mut book, &link(2), 1, ISSUED + MIN)), id);
    assert!(send(&db, &mut book, &link(2), 1, ISSUED + 2 * MIN).is_empty());
    // Never spent without a reading, however long.
    assert_eq!(ids(&send_at(&db, &mut book, &link(3), 1, None)), id);
    assert_eq!(table(&db).len(), 1);
}

/// Review m6 (ruling T36a): rows of the table that don't read, or read but
/// aren't results the shared writer takes (a reason beside `applied`, the
/// wrong effects for a record), are skipped, kept as they are, and logged
/// once with no content; the other rows go as usual.
#[test]
fn rows_that_dont_read_are_logged_once_and_skipped() {
    let (db, mut book) = fresh();
    let good = record(BOT, ControlSigner::Principal, ControlAction::Hold, ISSUED);
    commit(
        &db,
        &mut book,
        &[Acked::of(&good, &in_force(EffectKind::Hold), Some(&at(1)))],
    );
    // Each wrong in one way: a key that isn't a record id, effects that
    // don't read, a reason beside `applied`, effects no record carries, a
    // digest that doesn't read.
    let digest = Hash32([7; 32]).to_hex();
    for (key, effects, digest) in [
        (
            "not-a-uuid",
            r#"[{"effect":"hold","result":"applied"}]"#,
            digest.as_str(),
        ),
        (
            "22222222-2222-4222-8222-222222222222",
            "not json",
            digest.as_str(),
        ),
        (
            "33333333-3333-4333-8333-333333333333",
            r#"[{"effect":"hold","result":"applied","why":"order"}]"#,
            digest.as_str(),
        ),
        (
            "44444444-4444-4444-8444-444444444444",
            r#"[{"effect":"hold","result":"applied"},{"effect":"cover","result":"applied"}]"#,
            digest.as_str(),
        ),
        (
            "55555555-5555-4555-8555-555555555555",
            r#"[{"effect":"hold","result":"applied"}]"#,
            "00",
        ),
    ] {
        db.execute(
            "INSERT INTO control_acks(origin,feed_id,key,principal,digest,effects,resend_until_ms)
            VALUES(?1,?2,?3,'service:svc-x',?4,?5,0)",
            rusqlite::params![ORIGIN, FEED, key, digest, effects],
        )
        .unwrap();
    }
    let mut book = AckBook::load(&db).unwrap();
    let lines = book.take_lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].contains("5 control acknowledgment row(s)"),
        "{lines:?}"
    );
    assert!(
        !lines[0].contains("order") && !lines[0].contains("2222"),
        "{lines:?}"
    );
    assert_eq!(
        ids(&send(&db, &mut book, &link(1), 1, ISSUED)),
        [good.record_id()]
    );
    assert_eq!(table(&db).len(), 6, "kept as they are");
    assert!(AckBook::load(&db).unwrap().dump()["unreadable"] == 5);
}

/// What applying `record` gave when the state took it as a collision
/// (another body under a `record_id` its principal's record counted with:
/// `Why::Collision`, kept as evidence), its effects `applied`'s.
fn collided(applied: Applied) -> Applied {
    Applied {
        why: Some(Why::Collision),
        evidence: true,
        ..applied
    }
}

/// Ruling T36b, N1 (Task 36 re-review 1): a kept result with an `applied`
/// effect, applied again with the same body (a reset's read from 0 serves
/// it again: every effect `duplicate`), stays kept once per connection,
/// though four results of its principal that are entirely `duplicate` are
/// kept already. Only a new row, or one that goes once, is capped.
#[test]
fn an_applied_row_served_again_stays_kept() {
    let (db, mut book) = fresh();
    let natives: Vec<ControlRecord> = (0..5)
        .map(|n| {
            record(
                BOT,
                ControlSigner::Member(format!("dev-{n}")),
                ControlAction::Revoke {
                    interrupt_running: n == 0,
                },
                ISSUED + n,
            )
        })
        .collect();
    let both = applied(&[
        (EffectKind::Revocation, ApplicationResult::Applied, None),
        (EffectKind::Interrupt, ApplicationResult::Applied, None),
    ]);
    commit(
        &db,
        &mut book,
        &[Acked::of(&natives[0], &both, Some(&at(1)))],
    );
    let duplicate = applied(&[(EffectKind::Revocation, ApplicationResult::Duplicate, None)]);
    for (n, native) in natives[1..].iter().enumerate() {
        commit(
            &db,
            &mut book,
            &[Acked::of(native, &duplicate, Some(&at(n as u64 + 2)))],
        );
    }
    assert_eq!(ids(&send(&db, &mut book, &link(1), 5, ISSUED)).len(), 5);
    // A reset's read from 0 serves the first again: both effects duplicate.
    let again = applied(&[
        (EffectKind::Revocation, ApplicationResult::Duplicate, None),
        (EffectKind::Interrupt, ApplicationResult::Duplicate, None),
    ]);
    commit(
        &db,
        &mut book,
        &[Acked::of(&natives[0], &again, Some(&at(1)))],
    );
    assert_eq!(
        book.rows[0].resend,
        Resend::PerConnection,
        "kept, never demoted"
    );
    let all: Vec<String> = natives.iter().map(|r| r.record_id().to_owned()).collect();
    assert_eq!(
        ids(&send(&db, &mut book, &link(1), 5, ISSUED)),
        [all[0].clone()]
    );
    for n in 2..4 {
        assert_eq!(ids(&send(&db, &mut book, &link(n), 5, ISSUED)), all);
    }
    // After a restart too.
    let mut loaded = AckBook::load(&db).unwrap();
    assert_eq!(ids(&send(&db, &mut loaded, &link(1), 5, ISSUED)), all);
    assert_eq!(ids(&send(&db, &mut loaded, &link(2), 5, ISSUED)), all);
}

/// Ruling T36b, N2: whether a second body under a held `record_id` is a
/// collision is the state's verdict (`Why::Collision`), never the book's
/// first sighting. A first body the state never counted (`pending`) holds
/// the key in the book, but a second body the state then applies (no
/// collision for the state) replaces its result: owed, in an ack of its
/// own (the Station may track the first body's effects under that id), and
/// written with its own digest (N5). A real collision is never kept,
/// whether or not the first body's row is still in the book (one that left
/// it after its connection), and is logged once.
#[test]
fn the_states_collision_verdict_decides_the_first_body() {
    let (db, mut book) = fresh();
    let id = uuid::Uuid::new_v4().to_string();
    let first = record_with_id(
        BOT,
        ControlSigner::Member("dev-mac".into()),
        ControlAction::Revoke {
            interrupt_running: false,
        },
        ISSUED,
        &id,
    );
    let second = record_with_id(
        BOT,
        ControlSigner::Member("dev-mac".into()),
        ControlAction::Revoke {
            interrupt_running: true,
        },
        ISSUED + 1,
        &id,
    );
    let other = record(
        "svc-two",
        ControlSigner::Member("dev-mac".into()),
        ControlAction::Revoke {
            interrupt_running: false,
        },
        ISSUED,
    );
    let pending = applied(&[(
        EffectKind::Revocation,
        ApplicationResult::Pending,
        Some(Why::Pending(PendingReason::SignerUnknown)),
    )]);
    commit(&db, &mut book, &[Acked::of(&first, &pending, Some(&at(1)))]);
    send(&db, &mut book, &link(1), 1, ISSUED);
    // The second body applies (the first never counted): it replaces the
    // first's result, beside another principal's result.
    let both = applied(&[
        (EffectKind::Revocation, ApplicationResult::Applied, None),
        (EffectKind::Interrupt, ApplicationResult::Applied, None),
    ]);
    commit(
        &db,
        &mut book,
        &[
            Acked::of(&second, &both, Some(&at(2))),
            Acked::of(&other, &in_force(EffectKind::Revocation), Some(&at(3))),
        ],
    );
    assert!(book.take_lines().is_empty(), "no collision");
    let due = book.due(&link(2), Some((FEED, 3)), &claim(), Some(ISSUED), true);
    let acks: Vec<Vec<AckResult>> = due.into_iter().map(|d| d.ack.results).collect();
    assert_eq!(
        acks,
        [
            vec![AckResult::Record {
                record_id: id.clone(),
                effects: both.effects.clone(),
            }],
            vec![AckResult::Record {
                record_id: other.record_id().into(),
                effects: in_force(EffectKind::Revocation).effects,
            }],
        ],
        "the replaced result alone"
    );
    // Written with the second body's digest (N5), and alone after a
    // restart too.
    let digest: String = db
        .query_row(
            "SELECT digest FROM control_acks WHERE key=?1",
            [id.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        digest,
        Hash32::of(second.object().jcs().as_bytes()).to_hex()
    );
    let mut loaded = AckBook::load(&db).unwrap();
    let due = loaded.due(&link(1), Some((FEED, 3)), &claim(), Some(ISSUED), true);
    assert_eq!(
        due.iter().map(|d| d.ack.results.len()).collect::<Vec<_>>(),
        [1, 1]
    );
    send(&db, &mut loaded, &link(1), 3, ISSUED);

    // A real collision whose first body's row has left the book (a hold,
    // sent once on a connection that ended with no refusal): never kept,
    // logged once.
    let hold_id = uuid::Uuid::new_v4().to_string();
    let hold = record_with_id(
        BOT,
        ControlSigner::Principal,
        ControlAction::Hold,
        ISSUED,
        &hold_id,
    );
    let replayed = record_with_id(
        BOT,
        ControlSigner::Principal,
        ControlAction::Hold,
        ISSUED + 5,
        &hold_id,
    );
    commit(
        &db,
        &mut loaded,
        &[Acked::of(&hold, &in_force(EffectKind::Hold), Some(&at(4)))],
    );
    send(&db, &mut loaded, &link(1), 4, ISSUED);
    send(&db, &mut loaded, &link(2), 4, ISSUED);
    assert!(
        !table(&db).iter().any(|(key, _, _)| *key == hold_id),
        "the first hold's row left"
    );
    for n in 0..2 {
        commit(
            &db,
            &mut loaded,
            &[Acked::of(
                &replayed,
                &collided(in_force(EffectKind::Hold)),
                Some(&at(5 + n)),
            )],
        );
    }
    assert!(
        !table(&db).iter().any(|(key, _, _)| *key == hold_id),
        "a collision is never kept"
    );
    let lines = loaded.take_lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains(&hold_id), "{lines:?}");
    assert!(
        ids(&send(&db, &mut loaded, &link(3), 6, ISSUED))
            .iter()
            .all(|r| *r != hold_id)
    );
}

/// Ruling T36b, N4: a result that goes once survives two refused
/// connections in a row though the second never took it (a full queue):
/// sent on refused connection A, not taken on B (its other ack was), B
/// refused too: it goes on C.
#[test]
fn two_refused_connections_in_a_row_lose_no_send_once_result() {
    let (db, mut book) = fresh();
    let cover = record(BOT, ControlSigner::Principal, ControlAction::Cover, ISSUED);
    commit(
        &db,
        &mut book,
        &[Acked::of(
            &cover,
            &in_force(EffectKind::Cover),
            Some(&at(1)),
        )],
    );
    assert_eq!(
        ids(&send(&db, &mut book, &link(1), 1, ISSUED)),
        [cover.record_id()]
    );
    book.on_refused();
    // Two principals' holds under one `record_id`: two acks on B, the
    // cover's with the first.
    let id = uuid::Uuid::new_v4().to_string();
    let holds: Vec<Acked> = ["svc-a", "svc-b"]
        .iter()
        .enumerate()
        .map(|(n, service)| {
            let hold = record_with_id(
                service,
                ControlSigner::Principal,
                ControlAction::Hold,
                ISSUED,
                &id,
            );
            Acked::of(&hold, &in_force(EffectKind::Hold), Some(&at(2 + n as u64)))
        })
        .collect();
    commit(&db, &mut book, &holds);
    let due = book.due(&link(2), Some((FEED, 3)), &claim(), Some(ISSUED), true);
    assert_eq!(due.len(), 2, "{due:?}");
    assert!(ids(&[due[0].ack.results.clone()]).contains(&cover.record_id().to_owned()));
    // The first isn't taken (the queue is full); the second is.
    let tx = db.unchecked_transaction().unwrap();
    book.sent(&tx, &link(2), Some(ISSUED), &due[1..]).unwrap();
    tx.commit().unwrap();
    book.on_refused();
    let resent = ids(&send(&db, &mut book, &link(3), 3, ISSUED + MIN));
    assert!(resent.contains(&cover.record_id().to_owned()), "{resent:?}");
}

// ------------------------------------------- host senders' revoke entries

/// A host sender's revoke entry at `seq`, its hash made up (the book never
/// checks one against a list).
fn entry_ref(seq: u64) -> EntryRef {
    EntryRef {
        seq,
        entry_hash: Hash32([seq as u8; 32]),
    }
}

/// The keys of the results the acks carry, in order: a record's id, or
/// `entry:<seq>`.
fn keys(acks: &[Vec<AckResult>]) -> Vec<String> {
    acks.iter()
        .flatten()
        .map(|r| match r {
            AckResult::Record { record_id, .. } => record_id.clone(),
            AckResult::Entry { entry, .. } => format!("entry:{}", entry.seq),
        })
        .collect()
}

fn in_force_effect(effect: EffectKind) -> EffectResult {
    EffectResult {
        effect,
        result: ApplicationResult::Applied,
        why: None,
    }
}

/// Host-work-v1 §11.4 wire rules 3 to 6 and 9 (rule 4's entry form): a host
/// sender's revoke entry's result, written with its effects, names the
/// entry (`seq`, `entry_hash`) and host-work's applied device-list `seq`
/// they were written with: the revocation `applied`, and the interrupt too
/// when the entry asked for one, each with no reason. It is feedless and
/// goes in an ack that names the host's own Station's feed and cursor
/// (rule 9), beside records' results, one result per `record_id` and per
/// entry `seq` (rule 6); the shared writer takes it and its reader reads
/// it back. Durable: a book loaded again owes the same.
#[test]
fn a_host_sender_revoke_entry_is_acknowledged_in_the_entry_form() {
    use atem_client::control::ControlAck;
    let (db, mut book) = fresh();
    let cover = record(BOT, ControlSigner::Principal, ControlAction::Cover, ISSUED);
    let plain = Acked::entry("host-b", entry_ref(7), false, 9);
    let interrupting = Acked::entry("host-c", entry_ref(9), true, 9);
    assert_eq!(
        (
            plain.origin.as_str(),
            plain.feed_id.as_str(),
            plain.principal.as_str(),
            plain.resend,
            plain.collision
        ),
        ("", "", "host:host-b", Resend::PerConnection, false)
    );
    commit(
        &db,
        &mut book,
        &[
            Acked::of(&cover, &in_force(EffectKind::Cover), Some(&at(1))),
            plain,
            interrupting,
        ],
    );
    let due = book.due(&link(1), Some((FEED, 1)), &claim(), Some(ISSUED), true);
    assert_eq!(due.len(), 1, "{due:?}");
    let ack = &due[0].ack;
    assert_eq!(
        (ack.origin.as_str(), ack.feed_id.as_str(), ack.cursor),
        (ORIGIN, FEED, 1)
    );
    assert_eq!(
        ack.results,
        [
            AckResult::Record {
                record_id: cover.record_id().to_owned(),
                effects: vec![in_force_effect(EffectKind::Cover)],
            },
            AckResult::Entry {
                entry: entry_ref(7),
                applied_seq: 9,
                effects: vec![in_force_effect(EffectKind::Revocation)],
            },
            AckResult::Entry {
                entry: entry_ref(9),
                applied_seq: 9,
                effects: vec![
                    in_force_effect(EffectKind::Revocation),
                    in_force_effect(EffectKind::Interrupt)
                ],
            },
        ]
    );
    let wire = ack.to_json().unwrap().to_string();
    assert_eq!(&ControlAck::decode(wire.as_bytes()).unwrap(), ack);
    assert!(wire.contains(r#""applied_seq":9"#), "{wire}");
    // The table: the entry's key, its hash and the applied `seq`.
    let rows: Vec<(String, String, String, Option<i64>)> = db
        .prepare("SELECT principal, key, digest, applied_seq FROM control_acks ORDER BY rowid")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(rows[0].3, None, "a record's row has none");
    assert_eq!(
        rows[1..],
        [
            (
                "host:host-b".to_owned(),
                "entry:7".to_owned(),
                Hash32([7; 32]).to_hex(),
                Some(9)
            ),
            (
                "host:host-c".to_owned(),
                "entry:9".to_owned(),
                Hash32([9; 32]).to_hex(),
                Some(9)
            ),
        ]
    );
    // Durable: a book loaded again owes the same.
    let again = AckBook::load(&db).unwrap();
    assert_eq!(
        again.due(&link(1), Some((FEED, 1)), &claim(), Some(ISSUED), true),
        due
    );
}

/// §11.4 "When a host acknowledges": a host sender's revoke entry's result,
/// in force and bounded by no deadline, goes once per connection (a
/// restart's first included), whatever the time, and never leaves the
/// book. It puts its effects in force, so a principal's bound on results
/// that are entirely `duplicate` never takes it.
#[test]
fn an_entry_result_goes_once_per_connection() {
    let (db, mut book) = fresh();
    let entry = Acked::entry("host-b", entry_ref(7), true, 7);
    assert!(!Row::bounded(entry.resend, &entry.effects));
    commit(&db, &mut book, &[entry]);
    let key = ["entry:7"];
    assert_eq!(keys(&send(&db, &mut book, &link(1), 1, ISSUED)), key);
    assert!(send(&db, &mut book, &link(1), 1, ISSUED + 11 * MIN).is_empty());
    assert!(send(&db, &mut book, &link(1), 1, ISSUED + 30 * HOUR).is_empty());
    assert_eq!(keys(&send(&db, &mut book, &link(2), 1, ISSUED)), key);
    let mut again = AckBook::load(&db).unwrap();
    assert_eq!(keys(&send(&db, &mut again, &link(2), 1, ISSUED)), key);
    assert!(send(&db, &mut again, &link(2), 1, ISSUED).is_empty());
    assert_eq!(table(&db).len(), 1, "kept: {:?}", table(&db));
}

/// A table of a build before entry results (no `applied_seq`) gets the
/// column at load, its rows kept and owed as before. A row naming an entry
/// whose key isn't `entry:<seq>` doesn't read: kept as it is, never sent,
/// logged once (as any row the writer wouldn't take).
#[test]
fn an_older_table_gets_the_entry_column() {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch(
        "CREATE TABLE control_acks (
            origin TEXT NOT NULL, feed_id TEXT NOT NULL, key TEXT NOT NULL, principal TEXT NOT NULL,
            digest TEXT NOT NULL, effects TEXT NOT NULL, resend_until_ms INTEGER, sent_gen INTEGER,
            sent_ms INTEGER, alone INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(principal, key))",
    )
    .unwrap();
    let cover = record(BOT, ControlSigner::Principal, ControlAction::Cover, ISSUED);
    db.execute(
        "INSERT INTO control_acks(origin,feed_id,key,principal,digest,effects,resend_until_ms)
        VALUES(?1,?2,?3,?4,?5,?6,0)",
        params![
            ORIGIN,
            FEED,
            cover.record_id(),
            format!("service:{BOT}"),
            Hash32::of(cover.object().jcs().as_bytes()).to_hex(),
            r#"[{"effect":"cover","result":"applied"}]"#,
        ],
    )
    .unwrap();
    let mut book = AckBook::load(&db).unwrap();
    let columns: Vec<String> = db
        .prepare("SELECT name FROM pragma_table_info('control_acks')")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert!(
        columns.ends_with(&[
            "applied_seq".to_owned(),
            "superseded_by".to_owned(),
            "delivered_gen".to_owned()
        ]),
        "{columns:?}"
    );
    commit(
        &db,
        &mut book,
        &[Acked::entry("host-b", entry_ref(4), false, 5)],
    );
    let again = AckBook::load(&db).unwrap();
    let due = again.due(&link(1), Some((FEED, 1)), &claim(), Some(ISSUED), true);
    assert_eq!(
        keys(&due.into_iter().map(|d| d.ack.results).collect::<Vec<_>>()),
        [cover.record_id(), "entry:4"]
    );
    for key in ["entry:x", "entry:04", "entry:0", "entry:+7", "entry:", "7"] {
        db.execute(
            "INSERT INTO control_acks(origin,feed_id,key,principal,digest,effects,resend_until_ms,applied_seq)
            VALUES('','',?1,'host:host-z',?2,'[{\"effect\":\"revocation\",\"result\":\"applied\"}]',NULL,9)",
            params![key, Hash32([1; 32]).to_hex()],
        )
        .unwrap();
    }
    let mut odd = AckBook::load(&db).unwrap();
    assert_eq!(odd.dump()["unreadable"], 6);
    assert_eq!(odd.take_lines().len(), 1);
    let due = odd.due(&link(1), Some((FEED, 1)), &claim(), Some(ISSUED), true);
    assert_eq!(
        keys(&due.into_iter().map(|d| d.ack.results).collect::<Vec<_>>()),
        [cover.record_id(), "entry:4"]
    );
}

/// The rows' `superseded_by`, by key.
fn superseded(db: &Connection) -> Vec<(String, Option<i64>)> {
    db.prepare("SELECT key, superseded_by FROM control_acks ORDER BY rowid")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// Host-work-v1 §11.4 "A host sender's revoke entry", "Resends" (ruling
/// R57, L2): once host-work applied a later `host_sender_readmit` of the
/// same host, the revoke's result is kept (its row and `superseded_by`,
/// the readmit's `seq`) but no longer due, durably; a revoke of the host
/// after the readmit, or of another host, is due as before. A result
/// written already lifted (the readmit in the same catch-up) is never due,
/// and the table-only path (`AckBook::owe`) marks the rows it holds alike.
#[test]
fn an_entry_result_lifted_by_a_readmit_is_kept_not_resent() {
    let (db, mut book) = fresh();
    commit(
        &db,
        &mut book,
        &[
            Acked::entry("host-b", entry_ref(7), false, 7),
            Acked::entry("host-c", entry_ref(8), false, 8),
        ],
    );
    assert_eq!(
        keys(&send(&db, &mut book, &link(1), 1, ISSUED)),
        ["entry:7", "entry:8"]
    );
    let tx = db.unchecked_transaction().unwrap();
    let mut next = book.clone();
    next.on_readmitted(&tx, &[("host:host-b".to_owned(), 9)])
        .unwrap();
    tx.commit().unwrap();
    book = next;
    assert_eq!(
        keys(&send(&db, &mut book, &link(2), 1, ISSUED)),
        ["entry:8"],
        "entry 7 lifted, entry 8 another host's"
    );
    assert_eq!(
        superseded(&db),
        [
            ("entry:7".to_owned(), Some(9)),
            ("entry:8".to_owned(), None)
        ]
    );
    // Durable: a book loaded again doesn't send it either.
    let mut again = AckBook::load(&db).unwrap();
    assert_eq!(
        keys(&send(&db, &mut again, &link(3), 1, ISSUED)),
        ["entry:8"]
    );
    // A revoke after the readmit is due; one written already lifted isn't.
    let mut lifted = Acked::entry("host-b", entry_ref(12), false, 13);
    lifted.superseded = Some(13);
    commit(
        &db,
        &mut again,
        &[Acked::entry("host-b", entry_ref(10), true, 13), lifted],
    );
    assert_eq!(
        keys(&send(&db, &mut again, &link(4), 1, ISSUED)),
        ["entry:8", "entry:10"]
    );
    // The table-only path marks the rows it holds.
    let tx = db.unchecked_transaction().unwrap();
    AckBook::owe(&tx, &[], &[("host:host-b".to_owned(), 11)]).unwrap();
    tx.commit().unwrap();
    let rows = superseded(&db);
    assert_eq!(
        rows,
        [
            ("entry:7".to_owned(), Some(9)),
            ("entry:8".to_owned(), None),
            ("entry:10".to_owned(), Some(11)),
            ("entry:12".to_owned(), Some(13)),
        ]
    );
    let mut loaded = AckBook::load(&db).unwrap();
    assert_eq!(
        keys(&send(&db, &mut loaded, &link(5), 1, ISSUED)),
        ["entry:8"]
    );
    assert_eq!(table(&db).len(), 4, "every row kept");
}

/// Ruling R57, L1: with `host.senders` off no entry result is due, rows an
/// earlier run wrote included: they stay as they are (never marked sent,
/// never removed) and go once it is on again. Records' results go as
/// before.
#[test]
fn entry_results_wait_while_host_senders_is_off() {
    let (db, mut book) = fresh();
    let cover = record(BOT, ControlSigner::Principal, ControlAction::Cover, ISSUED);
    commit(
        &db,
        &mut book,
        &[
            Acked::of(&cover, &in_force(EffectKind::Cover), Some(&at(1))),
            Acked::entry("host-b", entry_ref(7), false, 7),
        ],
    );
    let off = |book: &mut AckBook, n: u64| -> Vec<Vec<AckResult>> {
        let due = book.due(&link(n), Some((FEED, 1)), &claim(), Some(ISSUED), false);
        let tx = db.unchecked_transaction().unwrap();
        book.sent(&tx, &link(n), Some(ISSUED), &due).unwrap();
        tx.commit().unwrap();
        due.into_iter().map(|d| d.ack.results).collect()
    };
    assert_eq!(keys(&off(&mut book, 1)), [cover.record_id()]);
    assert!(off(&mut book, 2).is_empty());
    let entry_row = |db: &Connection| -> (Option<i64>, i64) {
        db.query_row(
            "SELECT sent_gen, count(*) FROM control_acks WHERE key='entry:7'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
    };
    assert_eq!(entry_row(&db), (None, 1), "kept, never marked sent");
    let mut again = AckBook::load(&db).unwrap();
    assert_eq!(
        keys(&send(&db, &mut again, &link(3), 1, ISSUED)),
        ["entry:7"]
    );
}

/// Review N1: while a suspension holds the local connection, the
/// suspended Station's refusals (a `control_ack_refused` answering an ack
/// sent before it) are the suspension's: the hold stays the suspension's
/// and still ends when the Station serves the link again, and what it held
/// goes once. A hold whose link generation ended is over, and a later
/// refusal on the next connection is a refusal's.
#[test]
fn a_refusal_during_a_local_suspension_keeps_its_hold_owed_to_end() {
    let (db, mut book) = fresh();
    let cover = record(BOT, ControlSigner::Principal, ControlAction::Cover, ISSUED);
    commit(
        &db,
        &mut book,
        &[Acked::of(
            &cover,
            &in_force(EffectKind::Cover),
            Some(&at(1)),
        )],
    );
    let local = on(1, 1);
    assert_eq!(
        ids(&send(&db, &mut book, &local, 1, ISSUED)),
        [cover.record_id()]
    );
    book.on_suspended(&local);
    book.on_refused();
    assert!(
        send(&db, &mut book, &local, 1, ISSUED + MIN).is_empty(),
        "held"
    );
    book.on_resumed();
    assert_eq!(
        ids(&send(&db, &mut book, &local, 1, ISSUED + 2 * MIN)),
        [cover.record_id()],
        "once, on the same connection"
    );
    assert!(send(&db, &mut book, &local, 1, ISSUED + 3 * MIN).is_empty());
    // A suspension whose link generation ended: over at the next one.
    book.on_suspended(&local);
    book.on_resumed();
    let next = on(2, 1);
    assert_eq!(
        ids(&send(&db, &mut book, &next, 1, ISSUED + 4 * MIN)),
        [cover.record_id()]
    );
    book.on_refused();
    assert!(
        send(&db, &mut book, &next, 1, ISSUED + 5 * MIN).is_empty(),
        "a refusal's hold"
    );
    assert_eq!(book.dump()["held"], true);
}
