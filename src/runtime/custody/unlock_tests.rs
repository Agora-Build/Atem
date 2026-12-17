//! The shared unlock record (unlock.rs) alone, on a manual clock: what each
//! answer does to the run, the hints it orders, the memo's lifetime, expiry,
//! a cancel and a new run.
use super::*;
use atem_client::custody::unlock::GrantWire;
use atem_client::session::unlock::{AnswerBody, Denied, UnlockAnswer, UnlockOutcome};
use std::sync::atomic::{AtomicU64, Ordering};

const U1: &str = "11111111-1111-4111-8111-111111111111";
const U2: &str = "22222222-2222-4222-8222-222222222222";
const U3: &str = "33333333-3333-4333-8333-333333333333";

/// A cred agent that answers nothing (the record never calls it).
struct NoAgent;

impl CredAgentApi for NoAgent {
    fn call(
        &self,
        _: crate::memory::cred_agent::Request,
    ) -> anyhow::Result<crate::memory::cred_agent::Reply> {
        anyhow::bail!("no agent")
    }
}

struct Rig {
    now: Arc<AtomicU64>,
    unlocks: Unlocks,
}

impl Rig {
    fn new() -> Rig {
        let now = Arc::new(AtomicU64::new(1_800_000_000_000));
        let clock = now.clone();
        Rig {
            unlocks: Unlocks::with_clock(Arc::new(move || clock.load(Ordering::SeqCst))),
            now,
        }
    }

    fn at(&self) -> u64 {
        self.now.load(Ordering::SeqCst)
    }

    fn advance(&self, ms: u64) {
        self.now.fetch_add(ms, Ordering::SeqCst);
    }

    fn request(&self, unlock_id: &str, kid: &str) -> Request {
        self.unlocks.request(
            unlock_id.into(),
            format!("statement {unlock_id}").into_bytes(),
            [7; 64],
            kid.into(),
            TTL_MS,
        )
    }

    fn start(&self) -> RunId {
        self.unlocks
            .start(Arc::new(NoAgent), self.request(U1, "5c6d7e8f"))
    }
}

fn denied(unlock_id: &str, code: DeniedCode) -> UnlockAnswer {
    answer(
        unlock_id,
        AnswerBody::Denied(Denied::new(code, "the custodian's reason").unwrap()),
    )
}

fn answer(unlock_id: &str, body: AnswerBody) -> UnlockAnswer {
    UnlockAnswer {
        id: uuid::Uuid::new_v4().to_string(),
        unlock_id: unlock_id.into(),
        body,
    }
}

fn grant() -> UnlockAnswer {
    let wire = GrantWire::from_json(&serde_json::json!({
        "grant": {"statement": "c3RhdGVtZW50", "signature": "c2lnbmF0dXJl"},
        "encapped_key": "ZW5j", "ciphertext": "Y3Q=",
    }))
    .unwrap();
    answer(U1, AnswerBody::Grant(wire))
}

/// A run orders its first unlock's hints at once, with the request's hash
/// and `created_at`; the memo knows it and `unlock_get` gets its exact
/// bytes; an unknown `unlock_id` gets nothing.
#[test]
fn a_run_orders_its_hints_and_serves_its_request() {
    let rig = Rig::new();
    let mut version = rig.unlocks.subscribe();
    let id = rig.start();
    assert!(version.has_changed().unwrap());
    version.mark_unchanged();
    let request = rig.request(U1, "5c6d7e8f");
    assert_eq!(
        rig.unlocks.take_orders(),
        [Order::Open {
            unlock_id: U1.into(),
            request_hash: request.request_hash(),
            created_at: rig.at(),
        }]
    );
    assert!(rig.unlocks.take_orders().is_empty());
    assert!(rig.unlocks.knows(U1, rig.at()));
    assert!(!rig.unlocks.knows(U2, rig.at()));
    assert_eq!(
        rig.unlocks.pending(U1),
        Some((request.statement.clone(), [7; 64]))
    );
    assert_eq!(rig.unlocks.pending(U2), None);
    assert!(rig.unlocks.is_open(id, U1));
    assert!(rig.unlocks.open(U1));
    assert_eq!(rig.unlocks.outcome(id), None);
    assert!(!rig.unlocks.idle());
}

/// An automatic refusal over r9 is recorded (`recorded`), told to the
/// operation with its `held`, and the unlock stays open; a byte-identical
/// resend gets its first outcome from the memo.
#[test]
fn an_automatic_refusal_is_recorded_and_the_unlock_stays_open() {
    let rig = Rig::new();
    let id = rig.start();
    rig.unlocks.take_orders();
    let held = HeldKid {
        storage_kid: "4e5f6a7b".into(),
        epoch: 1,
    };
    let refusal = answer(
        U1,
        AnswerBody::Denied(
            Denied::new(DeniedCode::StorageKidNotCurrent, "another copy")
                .unwrap()
                .with_held(held.clone()),
        ),
    );
    let judged = rig.unlocks.judge_denied(
        "dev-phone",
        &refusal,
        match &refusal.body {
            AnswerBody::Denied(d) => d,
            _ => unreachable!(),
        },
    );
    assert_eq!(judged, UnlockOutcome::Recorded);
    assert_eq!(
        rig.unlocks.take_events(id),
        [Event::Recorded {
            unlock_id: U1.into(),
            custodian: "dev-phone".into(),
            code: DeniedCode::StorageKidNotCurrent,
            reason: "another copy".into(),
            held: Some(held.clone()),
        }]
    );
    assert!(rig.unlocks.is_open(id, U1));
    assert_eq!(rig.unlocks.outcome(id), None);
    assert!(rig.unlocks.take_orders().is_empty());
    let resend = UnlockAnswer {
        id: uuid::Uuid::new_v4().to_string(),
        ..refusal.clone()
    };
    assert_eq!(
        rig.unlocks.first("dev-phone", &resend),
        Some(UnlockOutcome::Recorded)
    );
    // Another custodian's identical answer is its own.
    assert_eq!(rig.unlocks.first("dev-mac", &resend), None);
    assert_eq!(
        rig.unlocks.retry_kid(id, &held, &["5c6d7e8f", "4e5f6a7b"]),
        Some("4e5f6a7b".into())
    );
    assert_eq!(rig.unlocks.recorded(id).len(), 1);
}

/// The owner's denial ends the run (`accepted`), with its reason and
/// `revoked`; both of the run's unlocks, the retry's too, are resolved
/// `denied` at once; a later answer gets `ended`.
#[test]
fn the_owners_denial_ends_the_run_and_resolves_both_unlocks() {
    let rig = Rig::new();
    let id = rig.start();
    assert!(rig.unlocks.retry(id, rig.request(U2, "4e5f6a7b")));
    assert!(
        !rig.unlocks.retry(id, rig.request(U3, "6d7e8f90")),
        "one retry"
    );
    let orders = rig.unlocks.take_orders();
    assert_eq!(orders.len(), 2, "{orders:?}");
    assert!(matches!(&orders[1], Order::Open { unlock_id, .. } if unlock_id == U2));
    assert!(rig.unlocks.knows(U2, rig.at()));
    let deny = answer(
        U2,
        AnswerBody::Denied(
            Denied::new(DeniedCode::OwnerDenied, "not now")
                .unwrap()
                .with_revoked(true),
        ),
    );
    let AnswerBody::Denied(d) = &deny.body else {
        unreachable!()
    };
    assert_eq!(
        rig.unlocks.judge_denied("dev-phone", &deny, d),
        UnlockOutcome::Accepted
    );
    assert_eq!(
        rig.unlocks.outcome(id),
        Some(Outcome::Denied {
            unlock_id: U2.into(),
            custodian: "dev-phone".into(),
            revoked: true,
            reason: "not now".into(),
        })
    );
    assert_eq!(
        rig.unlocks.take_orders(),
        [Order::Close {
            unlock_ids: vec![U1.into(), U2.into()],
            reason: UnlockReason::Denied,
        }]
    );
    let late = denied(U1, DeniedCode::NoCustody);
    let AnswerBody::Denied(d) = &late.body else {
        unreachable!()
    };
    assert_eq!(
        rig.unlocks.judge_denied("dev-mac", &late, d),
        UnlockOutcome::Ended
    );
    assert!(rig.unlocks.take_orders().is_empty(), "resolved once");
    assert_eq!(rig.unlocks.pending(U1), None, "an ended unlock is stale");
    assert!(rig.unlocks.knows(U1, rig.at()), "but still known");
    // Nothing reaches the operation for an answer that changed nothing.
    assert!(rig.unlocks.take_events(id).is_empty());
}

/// A grant the agent accepted ends the run with the kid it opened; the
/// memo, told by the bridge, gives a resend `accepted` again, until the
/// unlock's `expires_at` + 300 s, after which it is unknown.
#[test]
fn a_grant_ends_the_run_and_its_resend_gets_accepted_until_the_memo_forgets() {
    let rig = Rig::new();
    let id = rig.start();
    rig.unlocks.take_orders();
    let g = grant();
    assert!(rig.unlocks.grant_target(U1).is_some());
    assert_eq!(rig.unlocks.granted(U1, "dev-mac", "5c6d7e8f"), Step::Ended);
    rig.unlocks
        .record("dev-mac", &g, Final::of_step(Step::Ended));
    assert_eq!(
        rig.unlocks.outcome(id),
        Some(Outcome::Granted {
            unlock_id: U1.into(),
            custodian: "dev-mac".into(),
            storage_kid: "5c6d7e8f".into(),
        })
    );
    assert_eq!(
        rig.unlocks.take_orders(),
        [Order::Close {
            unlock_ids: vec![U1.into()],
            reason: UnlockReason::Granted,
        }]
    );
    assert!(
        rig.unlocks.grant_target(U1).is_none(),
        "nothing more to judge"
    );
    assert_eq!(
        rig.unlocks.granted(U1, "dev-phone", "5c6d7e8f"),
        Step::Closed,
        "the first grant wins"
    );
    assert_eq!(
        rig.unlocks.first("dev-mac", &g),
        Some(UnlockOutcome::Accepted)
    );
    // Known until `expires_at` + 300 s, whatever ended it.
    rig.advance(TTL_MS + 299_999);
    rig.unlocks.expire_due(rig.at());
    assert!(rig.unlocks.knows(U1, rig.at()));
    assert_eq!(
        rig.unlocks.first("dev-mac", &g),
        Some(UnlockOutcome::Accepted)
    );
    rig.advance(1);
    rig.unlocks.expire_due(rig.at());
    assert!(!rig.unlocks.knows(U1, rig.at()));
    assert_eq!(rig.unlocks.first("dev-mac", &g), None);
    assert!(rig.unlocks.idle());
}

/// Each request expires on its own, resolved `expired` then; the run
/// ends `expired` with the last, which nothing reopens.
#[test]
fn requests_expire_on_their_own_and_the_run_with_the_last() {
    let rig = Rig::new();
    let id = rig.start();
    rig.advance(100_000);
    assert!(rig.unlocks.retry(id, rig.request(U2, "4e5f6a7b")));
    rig.unlocks.take_orders();
    rig.advance(TTL_MS - 100_001);
    assert!(!rig.unlocks.expire_due(rig.at()));
    rig.advance(1);
    assert!(rig.unlocks.expire_due(rig.at()));
    assert_eq!(
        rig.unlocks.take_orders(),
        [Order::Close {
            unlock_ids: vec![U1.into()],
            reason: UnlockReason::Expired,
        }]
    );
    assert!(!rig.unlocks.is_open(id, U1));
    assert!(rig.unlocks.is_open(id, U2));
    assert_eq!(rig.unlocks.outcome(id), None);
    rig.advance(100_000);
    assert!(rig.unlocks.expire_due(rig.at()));
    assert_eq!(rig.unlocks.outcome(id), Some(Outcome::Expired));
    assert_eq!(
        rig.unlocks.take_orders(),
        [Order::Close {
            unlock_ids: vec![U2.into()],
            reason: UnlockReason::Expired,
        }]
    );
    assert!(!rig.unlocks.expire_due(rig.at() + 1));
    assert_eq!(rig.unlocks.granted(U2, "dev-mac", "4e5f6a7b"), Step::Closed);
}

/// The operation ending first cancels the run: its unlocks are resolved,
/// a later answer gets `ended`; a new run starts afresh, its own id.
#[test]
fn a_cancelled_run_resolves_its_unlocks_and_a_new_run_starts_afresh() {
    let rig = Rig::new();
    let id = rig.start();
    rig.unlocks.take_orders();
    rig.unlocks.cancel(id);
    assert_eq!(rig.unlocks.outcome(id), Some(Outcome::Cancelled));
    assert_eq!(
        rig.unlocks.take_orders(),
        [Order::Close {
            unlock_ids: vec![U1.into()],
            reason: UnlockReason::Expired,
        }]
    );
    let late = denied(U1, DeniedCode::OwnerDenied);
    let AnswerBody::Denied(d) = &late.body else {
        unreachable!()
    };
    assert_eq!(
        rig.unlocks.judge_denied("dev-mac", &late, d),
        UnlockOutcome::Ended
    );
    let next = rig
        .unlocks
        .start(Arc::new(NoAgent), rig.request(U2, "5c6d7e8f"));
    assert_ne!(next, id);
    assert_eq!(rig.unlocks.outcome(id), None, "the old run is gone");
    assert!(rig.unlocks.is_open(next, U2));
    assert!(rig.unlocks.knows(U1, rig.at()), "the memo outlives its run");
    // Starting over a run still open cancels it, resolving its unlocks.
    rig.unlocks.take_orders();
    let third = rig
        .unlocks
        .start(Arc::new(NoAgent), rig.request(U3, "5c6d7e8f"));
    let orders = rig.unlocks.take_orders();
    assert_eq!(
        orders[0],
        Order::Close {
            unlock_ids: vec![U2.into()],
            reason: UnlockReason::Expired,
        }
    );
    assert!(matches!(&orders[1], Order::Open { unlock_id, .. } if unlock_id == U3));
    assert!(rig.unlocks.is_open(third, U3));
}

/// The link's answers move the same run: its grant ends it (the r9 path's
/// later grant is `Closed`), its automatic refusal is recorded beside the
/// r9 path's.
#[test]
fn the_links_answers_move_the_same_run() {
    let rig = Rig::new();
    let id = rig.start();
    let no_custody = Answer::Denied {
        code: DeniedCode::NoCustody,
        revoked: false,
        held: None,
    };
    assert_eq!(
        rig.unlocks
            .link_answer(id, U1, "dev-mac", no_custody, "no copy", None),
        Step::Recorded
    );
    let late = denied(U1, DeniedCode::Time);
    let AnswerBody::Denied(d) = &late.body else {
        unreachable!()
    };
    assert_eq!(
        rig.unlocks.judge_denied("dev-phone", &late, d),
        UnlockOutcome::Recorded
    );
    assert_eq!(rig.unlocks.recorded(id).len(), 2);
    assert_eq!(
        rig.unlocks
            .link_answer(id, U1, "dev-mac", Answer::Granted, "", Some("5c6d7e8f")),
        Step::Ended
    );
    assert!(matches!(
        rig.unlocks.outcome(id),
        Some(Outcome::Granted { custodian, .. }) if custodian == "dev-mac"
    ));
    assert_eq!(
        rig.unlocks.granted(U1, "dev-phone", "5c6d7e8f"),
        Step::Closed
    );
}

/// The hints' side: who was hinted and whether a relay acknowledged one
/// reach the operation; an unlock the bridge couldn't hint says why.
#[test]
fn the_hints_side_reaches_the_operation() {
    let rig = Rig::new();
    let id = rig.start();
    assert!(!rig.unlocks.delivered(id));
    rig.unlocks
        .hinted_for(U1, vec!["dev-mac".into(), "dev-phone".into()]);
    rig.unlocks.hinted_for(U3, vec!["dev-mac".into()]);
    rig.unlocks.not_hinted(U1, "device list frozen");
    assert_eq!(
        rig.unlocks.take_events(id),
        [
            Event::Hinted {
                unlock_id: U1.into(),
                custodians: vec!["dev-mac".into(), "dev-phone".into()],
            },
            Event::NotHinted {
                unlock_id: U1.into(),
                why: "device list frozen".into(),
            }
        ]
    );
    assert_eq!(rig.unlocks.hinted(id), ["dev-mac", "dev-phone"]);
    rig.unlocks.delivered_for(&[U3.into()]);
    assert!(!rig.unlocks.delivered(id), "another unlock's");
    rig.unlocks.delivered_for(&[U1.into()]);
    assert!(rig.unlocks.delivered(id));
}

/// The keys unlocked otherwise (a grant answered `already_unlocked`) end
/// the run that holds the unlock, resolved `granted`.
#[test]
fn keys_unlocked_meanwhile_end_the_run() {
    let rig = Rig::new();
    let id = rig.start();
    rig.unlocks.take_orders();
    rig.unlocks.unlocked_by_another(U2);
    assert_eq!(rig.unlocks.outcome(id), None, "not the run's unlock");
    rig.unlocks.unlocked_by_another(U1);
    assert_eq!(rig.unlocks.outcome(id), Some(Outcome::UnlockedMeanwhile));
    assert_eq!(
        rig.unlocks.take_orders(),
        [Order::Close {
            unlock_ids: vec![U1.into()],
            reason: UnlockReason::Granted,
        }]
    );
}

/// A grant the agent accepted after another path's `already_unlocked` was
/// told first (their answers raced): that grant is what unlocked the keys,
/// so the run names it (`accepted` for its custodian); a denial after it
/// changes nothing.
#[test]
fn a_grant_after_unlocked_meanwhile_names_the_run() {
    let rig = Rig::new();
    let id = rig.start();
    rig.unlocks.unlocked_by_another(U1);
    assert_eq!(rig.unlocks.outcome(id), Some(Outcome::UnlockedMeanwhile));
    let late = denied(U1, DeniedCode::OwnerDenied);
    let AnswerBody::Denied(d) = &late.body else {
        unreachable!()
    };
    assert_eq!(
        rig.unlocks.judge_denied("dev-phone", &late, d),
        UnlockOutcome::Ended
    );
    assert_eq!(rig.unlocks.granted(U1, "dev-mac", "5c6d7e8f"), Step::Ended);
    assert_eq!(
        rig.unlocks.outcome(id),
        Some(Outcome::Granted {
            unlock_id: U1.into(),
            custodian: "dev-mac".into(),
            storage_kid: "5c6d7e8f".into(),
        })
    );
    assert_eq!(
        rig.unlocks.granted(U1, "dev-phone", "5c6d7e8f"),
        Step::Closed
    );
    // Resolved once, `granted`.
    let orders = rig.unlocks.take_orders();
    let closes: Vec<_> = orders
        .iter()
        .filter(|o| matches!(o, Order::Close { .. }))
        .collect();
    assert_eq!(closes.len(), 1, "{orders:?}");
}
