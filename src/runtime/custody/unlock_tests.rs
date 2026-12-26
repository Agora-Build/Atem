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
            ask(None),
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

/// A grant for `unlock_id` the agent judged with `end`: its step, or none
/// when it was never sent to the agent (the request not open, the run
/// ending).
fn agent(rig: &Rig, unlock_id: &str, end: GrantEnd) -> Option<Step> {
    let ticket = rig.unlocks.begin_grant(unlock_id, rig.at())?;
    Some(rig.unlocks.end_grant(&ticket, end))
}

fn unlocked(signer: &str, kid: &str) -> GrantEnd {
    GrantEnd::Unlocked {
        signer: signer.into(),
        storage_kid: kid.into(),
    }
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
        rig.unlocks.pending(U1, rig.at()),
        Some(Asked {
            unlock_id: U1.into(),
            statement: request.statement.clone(),
            signature: [7; 64],
            ask: ask(None),
        })
    );
    assert_eq!(rig.unlocks.pending(U2, rig.at()), None);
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
    assert_eq!(judged, Judged::Now(UnlockOutcome::Recorded));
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
        Judged::Now(UnlockOutcome::Accepted)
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
        Judged::Now(UnlockOutcome::Ended)
    );
    assert!(rig.unlocks.take_orders().is_empty(), "resolved once");
    assert_eq!(
        rig.unlocks.pending(U1, rig.at()),
        None,
        "an ended unlock is stale"
    );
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
    assert_eq!(
        agent(&rig, U1, unlocked("dev-mac", "5c6d7e8f")),
        Some(Step::Ended)
    );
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
        rig.unlocks.begin_grant(U1, rig.at()).is_none(),
        "nothing more to judge: the first grant wins"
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
    assert!(
        rig.unlocks.begin_grant(U2, rig.at()).is_none(),
        "an expired unlock's grant is never judged"
    );
}

/// The operation ending first cancels the run: its unlocks are resolved,
/// a later answer gets `ended`; a new run starts afresh, its own id.
#[test]
fn a_cancelled_run_resolves_its_unlocks_and_a_new_run_starts_afresh() {
    let rig = Rig::new();
    let id = rig.start();
    rig.unlocks.take_orders();
    assert_eq!(rig.unlocks.leave(id), Some(Outcome::Cancelled));
    assert_eq!(rig.unlocks.outcome(id), None, "forgotten");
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
        Judged::Now(UnlockOutcome::Ended)
    );
    let next = rig
        .unlocks
        .start(Arc::new(NoAgent), rig.request(U2, "5c6d7e8f"));
    assert_ne!(next, id);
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
            .link_denied(id, U1, "dev-mac", no_custody, "no copy"),
        Judged::Now(UnlockOutcome::Recorded)
    );
    let late = denied(U1, DeniedCode::Time);
    let AnswerBody::Denied(d) = &late.body else {
        unreachable!()
    };
    assert_eq!(
        rig.unlocks.judge_denied("dev-phone", &late, d),
        Judged::Now(UnlockOutcome::Recorded)
    );
    assert_eq!(rig.unlocks.recorded(id).len(), 2);
    assert_eq!(
        agent(&rig, U1, unlocked("dev-mac", "5c6d7e8f")),
        Some(Step::Ended)
    );
    assert!(matches!(
        rig.unlocks.outcome(id),
        Some(Outcome::Granted { custodian, .. }) if custodian == "dev-mac"
    ));
    assert!(rig.unlocks.begin_grant(U1, rig.at()).is_none());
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

/// The keys unlocked otherwise (a grant answered `already_unlocked`, none
/// of the run's grants unlocking) end the run that holds the unlock,
/// resolved `granted`.
#[test]
fn keys_unlocked_meanwhile_end_the_run() {
    let rig = Rig::new();
    let id = rig.start();
    rig.unlocks.take_orders();
    assert_eq!(
        agent(&rig, U2, GrantEnd::AlreadyUnlocked),
        None,
        "not the run's"
    );
    assert_eq!(rig.unlocks.outcome(id), None);
    assert_eq!(
        agent(&rig, U1, GrantEnd::AlreadyUnlocked),
        Some(Step::Closed)
    );
    assert_eq!(rig.unlocks.outcome(id), Some(Outcome::UnlockedMeanwhile));
    assert_eq!(
        rig.unlocks.take_orders(),
        [Order::Close {
            unlock_ids: vec![U1.into()],
            reason: UnlockReason::Granted,
        }]
    );
}

/// Row 11's review, I1: the owner's denial while a grant is with the agent
/// waits (held) and nothing expires meanwhile; the grant the agent then
/// accepts ends the run `Granted` (`accepted`), the held denial gets
/// `ended`, in the memo too, and the run's unlocks are resolved `granted`.
#[test]
fn a_grant_with_the_agent_outranks_a_denial_held_meanwhile() {
    let rig = Rig::new();
    let id = rig.start();
    rig.unlocks.take_orders();
    let ticket = rig.unlocks.begin_grant(U1, rig.at()).unwrap();
    assert_eq!(rig.unlocks.out(id), 1);
    let deny = denied(U1, DeniedCode::OwnerDenied);
    let AnswerBody::Denied(d) = &deny.body else {
        unreachable!()
    };
    assert_eq!(
        rig.unlocks.judge_denied("dev-phone", &deny, d),
        Judged::Held
    );
    assert_eq!(rig.unlocks.outcome(id), None, "held");
    assert_eq!(rig.unlocks.first("dev-phone", &deny), None, "not final yet");
    assert!(
        rig.unlocks.pending(U1, rig.at()).is_none(),
        "an ending run hands nothing out"
    );
    assert!(
        rig.unlocks.begin_grant(U1, rig.at()).is_none(),
        "nor judges more grants"
    );
    rig.advance(TTL_MS + 1);
    assert!(
        !rig.unlocks.expire_due(rig.at()),
        "nothing expires meanwhile"
    );
    assert!(rig.unlocks.take_orders().is_empty());
    assert_eq!(
        rig.unlocks
            .end_grant(&ticket, unlocked("dev-mac", "5c6d7e8f")),
        Step::Ended
    );
    assert_eq!(
        rig.unlocks.outcome(id),
        Some(Outcome::Granted {
            unlock_id: U1.into(),
            custodian: "dev-mac".into(),
            storage_kid: "5c6d7e8f".into(),
        })
    );
    assert_eq!(
        rig.unlocks.take_resolved(),
        [Resolved {
            custodian: "dev-phone".into(),
            digest: deny.digest(),
            outcome: UnlockOutcome::Ended,
        }]
    );
    assert_eq!(
        rig.unlocks.first("dev-phone", &deny),
        Some(UnlockOutcome::Ended)
    );
    assert_eq!(
        rig.unlocks.take_orders(),
        [Order::Close {
            unlock_ids: vec![U1.into()],
            reason: UnlockReason::Granted,
        }]
    );
}

/// I1, the other way: the grant with the agent is refused, so the held
/// denial applies (`accepted`, the run `Denied`). A second owner's denial
/// while the first waits gets `ended` at once: the run is ending, by the
/// first denial or by the grant.
#[test]
fn a_denial_held_applies_when_the_grant_out_is_refused() {
    let rig = Rig::new();
    let id = rig.start();
    rig.unlocks.take_orders();
    let ticket = rig.unlocks.begin_grant(U1, rig.at()).unwrap();
    let first = denied(U1, DeniedCode::OwnerDenied);
    let second = denied(U1, DeniedCode::OwnerDenied);
    let judge = |custodian: &str, answer: &UnlockAnswer| {
        let AnswerBody::Denied(d) = &answer.body else {
            unreachable!()
        };
        rig.unlocks.judge_denied(custodian, answer, d)
    };
    assert_eq!(judge("dev-phone", &first), Judged::Held);
    assert_eq!(judge("dev-pad", &second), Judged::Now(UnlockOutcome::Ended));
    assert_eq!(
        rig.unlocks.end_grant(&ticket, GrantEnd::NotTaken),
        Step::Closed
    );
    assert!(matches!(
        rig.unlocks.outcome(id),
        Some(Outcome::Denied { custodian, .. }) if custodian == "dev-phone"
    ));
    assert_eq!(
        rig.unlocks
            .take_resolved()
            .iter()
            .map(|r| (r.custodian.as_str(), r.outcome))
            .collect::<Vec<_>>(),
        [("dev-phone", UnlockOutcome::Accepted)]
    );
    assert_eq!(
        rig.unlocks.first("dev-phone", &first),
        Some(UnlockOutcome::Accepted)
    );
    assert_eq!(
        rig.unlocks.take_orders(),
        [Order::Close {
            unlock_ids: vec![U1.into()],
            reason: UnlockReason::Denied,
        }]
    );
}

/// I2: with a retry open, the first request's time passes while its grant
/// is with the agent; the agent accepts it, and the whole run ends
/// `Granted`, both `unlock_id`s resolved `granted`, the retry no longer
/// handed out. The same with no retry: the grant ends the run although its
/// request's time had passed.
#[test]
fn a_grant_accepted_after_its_requests_time_ends_the_whole_run() {
    for retry in [true, false] {
        let rig = Rig::new();
        let id = rig.start();
        if retry {
            assert!(rig.unlocks.retry(id, rig.request(U2, "4e5f6a7b")));
        }
        rig.unlocks.take_orders();
        let ticket = rig.unlocks.begin_grant(U1, rig.at()).unwrap();
        rig.advance(TTL_MS);
        assert!(!rig.unlocks.expire_due(rig.at()));
        assert_eq!(
            rig.unlocks
                .end_grant(&ticket, unlocked("dev-mac", "5c6d7e8f")),
            Step::Ended
        );
        assert!(matches!(
            rig.unlocks.outcome(id),
            Some(Outcome::Granted { .. })
        ));
        let ids: Vec<String> = if retry {
            vec![U1.into(), U2.into()]
        } else {
            vec![U1.into()]
        };
        assert_eq!(
            rig.unlocks.take_orders(),
            [Order::Close {
                unlock_ids: ids,
                reason: UnlockReason::Granted,
            }]
        );
        assert!(rig.unlocks.pending(U2, rig.at()).is_none());
        assert!(!rig.unlocks.expire_due(rig.at() + 1));
    }
}

/// The operation gone while a grant is with the agent: the run waits; the
/// grant the agent accepts ends it granted; refused, the run ends
/// cancelled. It is forgotten either way, its unlock resolved.
#[test]
fn a_cancel_waits_for_the_grant_out() {
    for accepted in [true, false] {
        let rig = Rig::new();
        let id = rig.start();
        let ticket = rig.unlocks.begin_grant(U1, rig.at()).unwrap();
        rig.unlocks.take_orders();
        assert_eq!(rig.unlocks.leave(id), None, "held");
        assert_eq!(rig.unlocks.open_runs(), 1);
        let end = if accepted {
            unlocked("dev-mac", "5c6d7e8f")
        } else {
            GrantEnd::NotTaken
        };
        rig.unlocks.end_grant(&ticket, end);
        assert_eq!(rig.unlocks.open_runs(), 0);
        assert_eq!(rig.unlocks.outcome(id), None, "forgotten");
        let reason = if accepted {
            UnlockReason::Granted
        } else {
            UnlockReason::Expired
        };
        assert_eq!(
            rig.unlocks.take_orders(),
            [Order::Close {
                unlock_ids: vec![U1.into()],
                reason,
            }]
        );
    }
}

/// Two grants out (one per path): the one answered `already_unlocked`
/// first waits for the other; that one's acceptance names the run. With
/// the other refused instead, the keys were unlocked otherwise:
/// `UnlockedMeanwhile`.
#[test]
fn an_already_unlocked_waits_for_the_other_grant_out() {
    for other_unlocks in [true, false] {
        let rig = Rig::new();
        let id = rig.start();
        let link = rig.unlocks.begin_grant(U1, rig.at()).unwrap();
        let r9 = rig.unlocks.begin_grant(U1, rig.at()).unwrap();
        assert_eq!(rig.unlocks.out(id), 2);
        assert_eq!(
            rig.unlocks.end_grant(&r9, GrantEnd::AlreadyUnlocked),
            Step::Closed
        );
        assert_eq!(rig.unlocks.outcome(id), None);
        let end = if other_unlocks {
            unlocked("dev-mac", "5c6d7e8f")
        } else {
            GrantEnd::NotTaken
        };
        rig.unlocks.end_grant(&link, end);
        if other_unlocks {
            assert!(matches!(
                rig.unlocks.outcome(id),
                Some(Outcome::Granted { custodian, .. }) if custodian == "dev-mac"
            ));
        } else {
            assert_eq!(rig.unlocks.outcome(id), Some(Outcome::UnlockedMeanwhile));
        }
    }
}

/// The link's owner's denial while a grant is out is held as the r9
/// path's is: no outcome until the grant is judged.
#[test]
fn a_link_denial_is_held_too() {
    let rig = Rig::new();
    let id = rig.start();
    let ticket = rig.unlocks.begin_grant(U1, rig.at()).unwrap();
    let deny = Answer::Denied {
        code: DeniedCode::OwnerDenied,
        revoked: true,
        held: None,
    };
    assert_eq!(
        rig.unlocks.link_denied(id, U1, "dev-mac", deny, "no"),
        Judged::Held
    );
    assert_eq!(rig.unlocks.outcome(id), None);
    rig.unlocks.end_grant(&ticket, GrantEnd::NotTaken);
    assert_eq!(
        rig.unlocks.outcome(id),
        Some(Outcome::Denied {
            unlock_id: U1.into(),
            custodian: "dev-mac".into(),
            revoked: true,
            reason: "no".into(),
        })
    );
    assert!(rig.unlocks.take_resolved().is_empty(), "no r9 answer held");
}

/// Re-review R1: a ticket dropped before its grant was judged (the
/// operation's future dropped mid-judgement) releases its count, so the
/// end that waited applies: no run held forever.
#[test]
fn a_ticket_dropped_unjudged_releases_its_count() {
    let rig = Rig::new();
    let id = rig.start();
    rig.unlocks.take_orders();
    let ticket = rig.unlocks.begin_grant(U1, rig.at()).unwrap();
    assert_eq!(rig.unlocks.leave(id), None, "held");
    assert_eq!(rig.unlocks.out(id), 1);
    drop(ticket);
    assert_eq!(rig.unlocks.open_runs(), 0);
    assert_eq!(
        rig.unlocks.take_orders(),
        [Order::Close {
            unlock_ids: vec![U1.into()],
            reason: UnlockReason::Expired,
        }]
    );
    // A ticket ended once is never ended again by its drop.
    let rig = Rig::new();
    let id = rig.start();
    let a = rig.unlocks.begin_grant(U1, rig.at()).unwrap();
    let b = rig.unlocks.begin_grant(U1, rig.at()).unwrap();
    rig.unlocks.end_grant(&a, GrantEnd::NotTaken);
    drop(a);
    assert_eq!(rig.unlocks.out(id), 1, "b still out");
    drop(b);
    assert_eq!(rig.unlocks.out(id), 0);
}

/// Re-review R3: during a hold, a request whose time passed takes no new
/// grant and is no longer handed out; only the grants already out are
/// judged, then it expires.
#[test]
fn a_request_past_its_time_takes_no_new_grant_during_a_hold() {
    let rig = Rig::new();
    let id = rig.start();
    rig.unlocks.take_orders();
    let ticket = rig.unlocks.begin_grant(U1, rig.at()).unwrap();
    assert!(rig.unlocks.pending(U1, rig.at()).is_some());
    rig.advance(TTL_MS);
    assert!(rig.unlocks.begin_grant(U1, rig.at()).is_none());
    assert!(rig.unlocks.pending(U1, rig.at()).is_none());
    assert!(!rig.unlocks.expire_due(rig.at()), "the grant out first");
    rig.unlocks.end_grant(&ticket, GrantEnd::NotTaken);
    assert!(rig.unlocks.expire_due(rig.at()));
    assert_eq!(rig.unlocks.outcome(id), Some(Outcome::Expired));
}

/// An unlock for the whole host and one for each session are open side by
/// side, each with its own ask; one session's grant ends its own alone, and
/// a grant for the whole host ends every session's as granted.
#[test]
fn a_whole_host_grant_ends_every_sessions_unlock() {
    let rig = Rig::new();
    let start = |unlock_id: &str, session: Option<&str>| {
        let request = Request {
            ask: ask(session),
            ..rig.request(unlock_id, "5c6d7e8f")
        };
        rig.unlocks.start(Arc::new(NoAgent), request)
    };
    let one = start(U1, Some("ses-1"));
    let two = start(U2, Some("ses-2"));
    assert!(
        rig.unlocks.open_for_host(rig.at()).is_none(),
        "a session's unlock isn't the host's"
    );
    let host = start(U3, None);
    assert_eq!(rig.unlocks.open_runs(), 3);
    let asked = |unlock_id: &str| rig.unlocks.pending(unlock_id, rig.at()).unwrap().ask;
    assert_eq!(asked(U2), ask(Some("ses-2")));
    let open = rig.unlocks.open_for_host(rig.at()).unwrap();
    assert_eq!((open.unlock_id.as_str(), open.ask), (U3, ask(None)));

    rig.unlocks.take_orders();
    let granted = unlocked("dev-mac", "5c6d7e8f");
    assert_eq!(agent(&rig, U1, granted.clone()), Some(Step::Ended));
    assert!(matches!(
        rig.unlocks.leave(one),
        Some(Outcome::Granted { .. })
    ));
    assert_eq!(rig.unlocks.open_runs(), 2);

    // The second session's grant is with the agent when the whole host's
    // is accepted: its unlock ends once that one is judged.
    let ticket = rig.unlocks.begin_grant(U2, rig.at()).unwrap();
    assert_eq!(agent(&rig, U3, granted), Some(Step::Ended));
    assert!(matches!(
        rig.unlocks.outcome(host),
        Some(Outcome::Granted { .. })
    ));
    assert_eq!(rig.unlocks.outcome(two), None);
    rig.unlocks.end_grant(&ticket, GrantEnd::AlreadyUnlocked);
    assert_eq!(rig.unlocks.outcome(two), Some(Outcome::UnlockedMeanwhile));
    let closed = |unlock_id: &str| Order::Close {
        unlock_ids: vec![unlock_id.into()],
        reason: UnlockReason::Granted,
    };
    assert_eq!(
        rig.unlocks.take_orders(),
        [closed(U1), closed(U3), closed(U2)]
    );
}

/// The host ends its unlocks: a session's end that session's, a lock all of
/// them. A grant refused for a manager's lock leaves its unlock open and
/// asks for the statement that clears it, once.
#[test]
fn the_host_withdraws_its_unlocks() {
    let rig = Rig::new();
    let host = rig.start();
    let request = Request {
        ask: ask(Some("ses-1")),
        ..rig.request(U2, "5c6d7e8f")
    };
    let one = rig.unlocks.start(Arc::new(NoAgent), request);
    let of = |sid: &'static str| move |session: Option<&str>| session == Some(sid);
    rig.unlocks.withdraw(of("ses-2"), "the session ended");
    assert_eq!(rig.unlocks.open_runs(), 2, "another session's");
    rig.unlocks.withdraw(of("ses-1"), "the session ended");
    assert_eq!(
        rig.unlocks.outcome(one),
        Some(Outcome::Withdrawn("the session ended"))
    );
    assert!(rig.unlocks.is_open(host, U1));

    assert!(!rig.unlocks.take_lock_due());
    assert_eq!(
        agent(&rig, U1, GrantEnd::LockedByManager),
        Some(Step::Closed)
    );
    assert!(rig.unlocks.is_open(host, U1), "the unlock stays open");
    assert!(rig.unlocks.take_lock_due());
    assert!(!rig.unlocks.take_lock_due());

    rig.unlocks.withdraw(|_| true, "this host was locked");
    assert_eq!(
        rig.unlocks.outcome(host),
        Some(Outcome::Withdrawn("this host was locked"))
    );
    assert_eq!(rig.unlocks.pending(U1, rig.at()), None);
}
