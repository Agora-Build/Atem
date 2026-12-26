//! The r9 path of an unlock (carrier.rs) against the real in-process cred
//! agent, locked, of a verified host whose committed device list makes
//! `dev-mac` (the paired Astation's key) a custodian holding the current
//! file's key (`fake_astation`'s `FakeCustodian`): the ops' answers, grants
//! judged off the pass, the memo, and the hints' timing.
use super::*;
use crate::memory::cred_agent::{
    Reply as AgentReply, Request as AgentRequest, build_unlock_request, test_agent,
};
use crate::memory::device_keys::UnlockAuthKey;
use crate::memory::fake_astation::{FakeCustodian, FakeKeyServer, custodian_list, sealed_device};
use crate::memory::statements::SignedWire;
use crate::paths::CredPaths;
use crate::runtime::custody::unlock::{Event, Outcome, RunId, TTL_MS, ask};
use atem_client::custody::unlock::{DeniedCode, GrantWire};
use atem_client::session::unlock::{Denied, UnlockGet};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::Value;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

const KID: &str = "0a1b2c3d";
const CUSTODIAN: &str = "dev-mac";
const ATT: &str = "att-mac";

/// The agent, its `custody_unlock_finish` held while `hold` is set, or
/// failing uncoded (a host fault) while `fail` is.
struct Gate {
    inner: Arc<dyn CredAgentApi>,
    hold: AtomicBool,
    fail: AtomicBool,
    /// The judgement panics (a bug in it, injected).
    panics: AtomicBool,
    /// Finishes in the agent now, and the most at once.
    judging: AtomicU64,
    most: AtomicU64,
}

impl CredAgentApi for Gate {
    fn call(&self, request: AgentRequest) -> anyhow::Result<AgentReply> {
        if !matches!(request, AgentRequest::CustodyUnlockFinish { .. }) {
            return self.inner.call(request);
        }
        let now = self.judging.fetch_add(1, Ordering::SeqCst) + 1;
        self.most.fetch_max(now, Ordering::SeqCst);
        if self.panics.load(Ordering::SeqCst) {
            self.judging.fetch_sub(1, Ordering::SeqCst);
            panic!("an injected panic in the judgement");
        }
        let answered = (|| {
            if self.fail.load(Ordering::SeqCst) {
                anyhow::bail!("the cred agent isn't running");
            }
            while self.hold.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(5));
            }
            self.inner.call(request)
        })();
        self.judging.fetch_sub(1, Ordering::SeqCst);
        answered
    }
}

struct Rig {
    _dir: tempfile::TempDir,
    paths: CredPaths,
    gate: Arc<Gate>,
    server: FakeKeyServer,
    unlock_auth_pub: [u8; 32],
    now: Arc<AtomicU64>,
    carrier: Carrier,
}

impl Rig {
    fn new() -> Rig {
        let dir = tempfile::tempdir().unwrap();
        let (paths, server, keys) = sealed_device(dir.path(), KID);
        custodian_list(&paths, &server.astation);
        let inner: Arc<dyn CredAgentApi> = Arc::new(test_agent(&paths));
        let now = Arc::new(AtomicU64::new(1_800_000_000_000));
        let clock = now.clone();
        let unlocks = Unlocks::with_clock(Arc::new(move || clock.load(Ordering::SeqCst)));
        Rig {
            _dir: dir,
            paths,
            gate: Arc::new(Gate {
                inner,
                hold: AtomicBool::new(false),
                fail: AtomicBool::new(false),
                panics: AtomicBool::new(false),
                judging: AtomicU64::new(0),
                most: AtomicU64::new(0),
            }),
            server,
            unlock_auth_pub: keys.unlock_auth_pub(),
            now,
            carrier: Carrier::new(unlocks),
        }
    }

    fn at(&self) -> u64 {
        self.now.load(Ordering::SeqCst)
    }

    fn custodian(&self) -> FakeCustodian {
        FakeCustodian::new(
            CUSTODIAN,
            self.server.astation.clone(),
            self.unlock_auth_pub,
        )
        .holding(KID, self.server.storage_keys[KID], 1)
    }

    /// The agent's challenge, signed: one request of the unlock.
    fn request(&self, unlock_id: &str) -> (SignedWire, crate::runtime::custody::unlock::Request) {
        let (challenge, _) = self.gate.custody_unlock_begin(None, None).unwrap();
        let unlock_auth = UnlockAuthKey::load_from(&self.paths.unlock_auth_key)
            .unwrap()
            .unwrap();
        let wire = build_unlock_request(&challenge, "boot-1", 1_800_000_000, &unlock_auth);
        let request = self.carrier.unlocks.request(
            unlock_id.into(),
            STANDARD.decode(&wire.statement).unwrap(),
            STANDARD
                .decode(&wire.signature)
                .unwrap()
                .try_into()
                .unwrap(),
            ask(None),
            challenge.storage_kid,
            TTL_MS,
        );
        (wire, request)
    }

    /// A run of one request: its signed wire.
    fn start(&mut self, unlock_id: &str) -> (RunId, SignedWire) {
        let (wire, request) = self.request(unlock_id);
        let id = self
            .carrier
            .unlocks
            .start(self.gate.clone(), request);
        (id, wire)
    }

    /// Every grant with the agent judged: their replies.
    fn settle(&mut self) -> Vec<Reply> {
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut replies = Vec::new();
        while !self.carrier.judging().is_empty() {
            assert!(Instant::now() < deadline, "a grant never came back");
            replies.extend(self.carrier.poll());
            std::thread::sleep(Duration::from_millis(5));
        }
        replies
    }

    fn call(&mut self, custodian: &str, op: UnlockOp) -> Option<Reply> {
        let now = self.at();
        self.carrier.call(
            UnlockCall {
                attachment: ATT.into(),
                custodian: custodian.into(),
                op,
            },
            now,
        )
    }
}

const U1: &str = "11111111-1111-4111-8111-111111111111";
const U2: &str = "22222222-2222-4222-8222-222222222222";

fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

fn get(unlock_id: &str) -> UnlockOp {
    UnlockOp::Get(UnlockGet {
        id: new_id(),
        unlock_id: unlock_id.into(),
    })
}

fn answer(unlock_id: &str, body: AnswerBody) -> UnlockAnswer {
    UnlockAnswer {
        id: new_id(),
        unlock_id: unlock_id.into(),
        body,
    }
}

fn grant_body(grant: UnlockGrantWire) -> AnswerBody {
    AnswerBody::Grant(GrantWire::from_json(&serde_json::to_value(grant).unwrap()).unwrap())
}

fn denial(code: DeniedCode) -> AnswerBody {
    AnswerBody::Denied(Denied::new(code, "the custodian's reason").unwrap())
}

/// A reply's `data`.
fn data(reply: &Reply) -> Value {
    serde_json::from_slice::<Value>(&reply.bytes).unwrap()["data"].clone()
}

fn outcome(reply: &Reply) -> String {
    data(reply)["outcome"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

/// `unlock_get` gets the open request's exact bytes and signature, echoing
/// its `id`; an unknown `unlock_id`, and one that ended, `stale_target`.
#[test]
fn unlock_get_hands_out_the_open_request() {
    let mut rig = Rig::new();
    let (id, wire) = rig.start(U1);
    let reply = rig.call(CUSTODIAN, get(U1)).unwrap();
    assert_eq!(reply.attachment, ATT);
    let pending = UnlockPending::from_data(&data(&reply)).unwrap();
    assert_eq!(pending.request, STANDARD.decode(&wire.statement).unwrap());
    assert_eq!(
        pending.signature.to_vec(),
        STANDARD.decode(&wire.signature).unwrap()
    );
    assert_eq!(
        data(&rig.call(CUSTODIAN, get(U2)).unwrap())["code"],
        "stale_target"
    );
    rig.carrier.unlocks.leave(id);
    assert_eq!(
        data(&rig.call(CUSTODIAN, get(U1)).unwrap())["code"],
        "stale_target"
    );
}

/// A custodian's grant over r9 is judged by the agent off the pass, its
/// `unlock_result` held until then: `accepted`, the run ended with the kid
/// it opened, the agent unlocked; a byte-identical resend gets `accepted`
/// again from the memo; another custodian's late answer `ended`.
#[test]
fn a_grant_over_r9_unlocks_and_its_resend_gets_its_first_outcome() {
    let mut rig = Rig::new();
    let (id, wire) = rig.start(U1);
    let grant = answer(
        U1,
        grant_body(
            rig.custodian()
                .grant(&wire, KID, &rig.server.storage_keys[KID]),
        ),
    );
    assert!(
        rig.call(CUSTODIAN, UnlockOp::Answer(Box::new(grant.clone())))
            .is_none()
    );
    let replies = rig.settle();
    assert_eq!(replies.len(), 1);
    assert_eq!(outcome(&replies[0]), "accepted");
    assert_eq!(data(&replies[0])["re"], grant.id.as_str());
    assert_eq!(
        rig.carrier.unlocks.outcome(id),
        Some(Outcome::Granted {
            unlock_id: U1.into(),
            custodian: CUSTODIAN.into(),
            storage_kid: KID.into(),
        })
    );
    assert!(rig.gate.status().unwrap().unlocked);
    let resend = UnlockAnswer {
        id: new_id(),
        ..grant.clone()
    };
    let reply = rig
        .call(CUSTODIAN, UnlockOp::Answer(Box::new(resend.clone())))
        .unwrap();
    assert_eq!(outcome(&reply), "accepted");
    assert_eq!(data(&reply)["re"], resend.id.as_str());
    let late = answer(U1, denial(DeniedCode::NoCustody));
    let reply = rig
        .call("dev-phone", UnlockOp::Answer(Box::new(late)))
        .unwrap();
    assert_eq!(outcome(&reply), "ended");
}

/// A grant refused by its own bytes (a key that doesn't open the sealed
/// file: `open_failed`) is `refused`, recorded (its resend gets `refused`
/// at once) and told to the operation; the unlock stays open and `E` is
/// kept, so the custodian's right grant then unlocks.
#[test]
fn a_refused_grant_is_recorded_and_the_unlock_stays_open() {
    let mut rig = Rig::new();
    let (id, wire) = rig.start(U1);
    let wrong = answer(
        U1,
        grant_body(rig.custodian().grant(&wire, KID, &[0x99; 32])),
    );
    assert!(
        rig.call(CUSTODIAN, UnlockOp::Answer(Box::new(wrong.clone())))
            .is_none()
    );
    assert_eq!(outcome(&rig.settle()[0]), "refused");
    let events = rig.carrier.unlocks.take_events(id);
    assert!(
        matches!(&events[..], [Event::GrantRefused { custodian, code: Some(code), host_fault: false, .. }]
            if custodian == CUSTODIAN && code == "open_failed"),
        "{events:?}"
    );
    assert_eq!(rig.carrier.unlocks.outcome(id), None);
    let resend = UnlockAnswer {
        id: new_id(),
        ..wrong
    };
    let reply = rig
        .call(CUSTODIAN, UnlockOp::Answer(Box::new(resend)))
        .unwrap();
    assert_eq!(outcome(&reply), "refused");
    let right = answer(
        U1,
        grant_body(
            rig.custodian()
                .grant(&wire, KID, &rig.server.storage_keys[KID]),
        ),
    );
    assert!(
        rig.call(CUSTODIAN, UnlockOp::Answer(Box::new(right)))
            .is_none()
    );
    assert_eq!(outcome(&rig.settle()[0]), "accepted");
}

/// A grant this host couldn't take for a fault of its own (the cred agent
/// unavailable) is answered `refused` but recorded nowhere: its resend is
/// judged afresh, and unlocks once the agent answers.
#[test]
fn a_host_fault_records_nothing() {
    let mut rig = Rig::new();
    let (id, wire) = rig.start(U1);
    let grant = answer(
        U1,
        grant_body(
            rig.custodian()
                .grant(&wire, KID, &rig.server.storage_keys[KID]),
        ),
    );
    rig.gate.fail.store(true, Ordering::SeqCst);
    assert!(
        rig.call(CUSTODIAN, UnlockOp::Answer(Box::new(grant.clone())))
            .is_none()
    );
    assert_eq!(outcome(&rig.settle()[0]), "refused");
    assert!(matches!(
        &rig.carrier.unlocks.take_events(id)[..],
        [Event::GrantRefused {
            code: None,
            host_fault: true,
            ..
        }]
    ));
    rig.gate.fail.store(false, Ordering::SeqCst);
    let resend = UnlockAnswer {
        id: new_id(),
        ..grant
    };
    assert!(
        rig.call(CUSTODIAN, UnlockOp::Answer(Box::new(resend)))
            .is_none(),
        "judged afresh"
    );
    assert_eq!(outcome(&rig.settle()[0]), "accepted");
}

/// The same answer again while its first copy is with the agent waits for
/// that copy's result: one judgement, both copies answered with it.
#[test]
fn a_resend_while_its_first_copy_is_judged_waits_for_it() {
    let mut rig = Rig::new();
    let (id, wire) = rig.start(U1);
    rig.gate.hold.store(true, Ordering::SeqCst);
    let key = rig.server.storage_keys[KID];
    let grant = answer(U1, grant_body(rig.custodian().grant(&wire, KID, &key)));
    let resend = UnlockAnswer {
        id: new_id(),
        ..grant.clone()
    };
    assert!(
        rig.call(CUSTODIAN, UnlockOp::Answer(Box::new(grant.clone())))
            .is_none()
    );
    assert!(
        rig.call(CUSTODIAN, UnlockOp::Answer(Box::new(resend.clone())))
            .is_none()
    );
    assert_eq!(rig.carrier.judging(), [CUSTODIAN], "one judgement");
    rig.gate.hold.store(false, Ordering::SeqCst);
    let replies = rig.settle();
    let by_re: std::collections::BTreeMap<String, String> = replies
        .iter()
        .map(|r| (data(r)["re"].as_str().unwrap().to_string(), outcome(r)))
        .collect();
    assert_eq!(by_re.len(), 2);
    assert_eq!(by_re[&grant.id], "accepted");
    assert_eq!(by_re[&resend.id], "accepted");
    assert!(matches!(
        rig.carrier.unlocks.outcome(id),
        Some(Outcome::Granted { .. })
    ));
}

/// Two custodians' grants with the agent at once: the first the agent
/// takes unlocks (`accepted`); the other finds the keys unlocked
/// (`already_unlocked`), `ended`.
#[test]
fn of_two_grants_judged_at_once_the_first_wins() {
    let mut rig = Rig::new();
    let (id, wire) = rig.start(U1);
    rig.gate.hold.store(true, Ordering::SeqCst);
    let key = rig.server.storage_keys[KID];
    let grant = answer(U1, grant_body(rig.custodian().grant(&wire, KID, &key)));
    let other = answer(U1, grant_body(rig.custodian().grant(&wire, KID, &key)));
    assert!(
        rig.call(CUSTODIAN, UnlockOp::Answer(Box::new(grant.clone())))
            .is_none()
    );
    assert!(
        rig.call("dev-keeper", UnlockOp::Answer(Box::new(other.clone())))
            .is_none()
    );
    assert_eq!(rig.carrier.judging(), [CUSTODIAN, "dev-keeper"]);
    rig.gate.hold.store(false, Ordering::SeqCst);
    let mut outcomes: Vec<String> = rig.settle().iter().map(outcome).collect();
    outcomes.sort();
    assert_eq!(outcomes, ["accepted", "ended"]);
    assert!(matches!(
        rig.carrier.unlocks.outcome(id),
        Some(Outcome::Granted { .. })
    ));
}

/// Denials over r9: an automatic one `recorded` (the unlock stays open), the
/// owner's `accepted` (it ends the unlock), a later one `ended`; an
/// `unlock_id` the memo doesn't know `stale_target`.
#[test]
fn denials_are_judged_at_once() {
    let mut rig = Rig::new();
    let (id, _) = rig.start(U1);
    let refusal = answer(U1, denial(DeniedCode::NoCustody));
    let reply = rig
        .call("dev-keeper", UnlockOp::Answer(Box::new(refusal)))
        .unwrap();
    assert_eq!(outcome(&reply), "recorded");
    let unknown = answer(U2, denial(DeniedCode::OwnerDenied));
    let reply = rig
        .call(CUSTODIAN, UnlockOp::Answer(Box::new(unknown)))
        .unwrap();
    assert_eq!(data(&reply)["code"], "stale_target");
    let deny = answer(U1, denial(DeniedCode::OwnerDenied));
    let reply = rig
        .call(CUSTODIAN, UnlockOp::Answer(Box::new(deny)))
        .unwrap();
    assert_eq!(outcome(&reply), "accepted");
    assert!(matches!(
        rig.carrier.unlocks.outcome(id),
        Some(Outcome::Denied { custodian, .. }) if custodian == CUSTODIAN
    ));
    let late = answer(U1, denial(DeniedCode::Time));
    let reply = rig
        .call("dev-keeper", UnlockOp::Answer(Box::new(late)))
        .unwrap();
    assert_eq!(outcome(&reply), "ended");
    // A grant after the end: `ended`, never judged.
    let (wire, _) = rig.request(U2);
    let grant = answer(
        U1,
        grant_body(
            rig.custodian()
                .grant(&wire, KID, &rig.server.storage_keys[KID]),
        ),
    );
    let reply = rig
        .call(CUSTODIAN, UnlockOp::Answer(Box::new(grant)))
        .unwrap();
    assert_eq!(outcome(&reply), "ended");
    assert!(!rig.gate.status().unwrap().unlocked);
}

/// The hints' timing: an unlock's first hints wait for the link, and go
/// only within 120 s of its request; later, none, and the operation is
/// told why. A resolution goes at once, and an unlock resolved before its
/// hints went never gets them.
#[test]
fn an_unlocks_first_hints_wait_for_the_link_within_120_s() {
    let mut rig = Rig::new();
    let (id, wire) = rig.start(U1);
    let at = rig.at();
    assert!(rig.carrier.hint_actions(at, false, true).is_empty());
    rig.now.fetch_add(120_000, Ordering::SeqCst);
    let actions = rig.carrier.hint_actions(rig.at(), true, true);
    let hash =
        atem_client::custody::unlock::request_hash(&STANDARD.decode(&wire.statement).unwrap());
    assert_eq!(
        actions,
        [HintAction::Open {
            unlock_id: U1.into(),
            request_hash: hash,
            created_at: at,
        }]
    );
    rig.carrier
        .opened(U1, Ok(vec![CUSTODIAN.into(), "dev-keeper".into()]));
    assert!(matches!(
        &rig.carrier.unlocks.take_events(id)[..],
        [Event::Hinted { custodians, .. }] if custodians.len() == 2
    ));
    // The retry, asked while the link is down past 120 s: no hint.
    let retry = rig.carrier.unlocks.request(
        U2.into(),
        b"the retry's statement".to_vec(),
        [1; 64],
        ask(None),
        "4e5f6a7b".into(),
        TTL_MS,
    );
    assert!(rig.carrier.unlocks.retry(id, retry));
    assert!(rig.carrier.hint_actions(rig.at(), false, true).is_empty());
    rig.now.fetch_add(120_001, Ordering::SeqCst);
    assert!(rig.carrier.hint_actions(rig.at(), true, true).is_empty());
    assert!(matches!(
        &rig.carrier.unlocks.take_events(id)[..],
        [Event::NotHinted { unlock_id, .. }] if unlock_id == U2
    ));
    // At the first request's expiry, its resolution.
    rig.now.store(at + TTL_MS, Ordering::SeqCst);
    assert_eq!(
        rig.carrier.hint_actions(rig.at(), true, true),
        [HintAction::Close {
            unlock_ids: vec![U1.into()],
            reason: UnlockReason::Expired,
        }]
    );
    // An unlock resolved before its hints went: none.
    let mut rig = Rig::new();
    let (id, _) = rig.start(U1);
    rig.carrier.unlocks.leave(id);
    assert_eq!(
        rig.carrier.hint_actions(rig.at(), true, true),
        [HintAction::Close {
            unlock_ids: vec![U1.into()],
            reason: UnlockReason::Expired,
        }]
    );
    assert!(rig.carrier.hint_actions(rig.at(), true, true).is_empty());
    // While custody doesn't run on the host: no hint, and why.
    let mut rig = Rig::new();
    let (id, _) = rig.start(U1);
    assert!(rig.carrier.hint_actions(rig.at(), true, false).is_empty());
    assert!(matches!(
        &rig.carrier.unlocks.take_events(id)[..],
        [Event::NotHinted { why, .. }] if why.contains("doesn't run")
    ));
}

/// Row 11's review, I1 (the reviewer's scratch test A): the owner's denial
/// arrives while a grant is with the agent. Its `unlock_result` is held;
/// the agent accepts the grant, so the run ends `Granted` (`accepted`, the
/// host unlocked) and the denial gets `ended`, never `accepted`.
#[test]
fn a_denial_while_a_grant_is_judged_waits_and_the_grant_wins() {
    let mut rig = Rig::new();
    let (id, wire) = rig.start(U1);
    rig.gate.hold.store(true, Ordering::SeqCst);
    let key = rig.server.storage_keys[KID];
    let grant = answer(U1, grant_body(rig.custodian().grant(&wire, KID, &key)));
    assert!(
        rig.call(CUSTODIAN, UnlockOp::Answer(Box::new(grant.clone())))
            .is_none()
    );
    let deny = answer(U1, denial(DeniedCode::OwnerDenied));
    assert!(
        rig.call("dev-keeper", UnlockOp::Answer(Box::new(deny.clone())))
            .is_none(),
        "held with the grant out"
    );
    assert_eq!(rig.carrier.held(), 1);
    // A resend of the held denial waits for it too.
    let again = UnlockAnswer {
        id: new_id(),
        ..deny.clone()
    };
    assert!(
        rig.call("dev-keeper", UnlockOp::Answer(Box::new(again.clone())))
            .is_none()
    );
    assert_eq!(rig.carrier.unlocks.outcome(id), None);
    rig.gate.hold.store(false, Ordering::SeqCst);
    let by_re: std::collections::BTreeMap<String, String> = rig
        .settle()
        .iter()
        .map(|r| (data(r)["re"].as_str().unwrap().to_string(), outcome(r)))
        .collect();
    assert_eq!(by_re[&grant.id], "accepted");
    assert_eq!(by_re[&deny.id], "ended");
    assert_eq!(by_re[&again.id], "ended");
    assert!(matches!(
        rig.carrier.unlocks.outcome(id),
        Some(Outcome::Granted { .. })
    ));
    assert!(rig.gate.status().unwrap().unlocked);
    assert_eq!(rig.carrier.held(), 0);
}

/// I1, the other way: the grant with the agent is refused (a key that
/// doesn't open the file), so the held denial applies: `accepted`, the run
/// `Denied`, the host locked.
#[test]
fn a_denial_held_applies_when_the_grant_is_refused() {
    let mut rig = Rig::new();
    let (id, wire) = rig.start(U1);
    rig.gate.hold.store(true, Ordering::SeqCst);
    let wrong = answer(
        U1,
        grant_body(rig.custodian().grant(&wire, KID, &[0x99; 32])),
    );
    assert!(
        rig.call(CUSTODIAN, UnlockOp::Answer(Box::new(wrong.clone())))
            .is_none()
    );
    let deny = answer(U1, denial(DeniedCode::OwnerDenied));
    assert!(
        rig.call("dev-keeper", UnlockOp::Answer(Box::new(deny.clone())))
            .is_none()
    );
    rig.gate.hold.store(false, Ordering::SeqCst);
    let by_re: std::collections::BTreeMap<String, String> = rig
        .settle()
        .iter()
        .map(|r| (data(r)["re"].as_str().unwrap().to_string(), outcome(r)))
        .collect();
    assert_eq!(by_re[&wrong.id], "refused");
    assert_eq!(by_re[&deny.id], "accepted");
    assert!(matches!(
        rig.carrier.unlocks.outcome(id),
        Some(Outcome::Denied { custodian, .. }) if custodian == "dev-keeper"
    ));
    assert!(!rig.gate.status().unwrap().unlocked);
}

/// I2 (the reviewer's scratch test B): the request's time passes while its
/// grant is with the agent, with a retry open and without one. Nothing
/// expires meanwhile; the agent accepts the grant, the run ends `Granted`
/// and every one of its unlocks is resolved `granted` (the retry no longer
/// handed out).
#[test]
fn a_request_whose_time_passes_while_its_grant_is_judged() {
    for retry in [true, false] {
        let mut rig = Rig::new();
        let (id, wire) = rig.start(U1);
        if retry {
            let request = rig.carrier.unlocks.request(
                U2.into(),
                b"the retry's statement".to_vec(),
                [1; 64],
                ask(None),
                "4e5f6a7b".into(),
                TTL_MS,
            );
            assert!(rig.carrier.unlocks.retry(id, request));
        }
        rig.carrier.hint_actions(rig.at(), false, true);
        rig.gate.hold.store(true, Ordering::SeqCst);
        let key = rig.server.storage_keys[KID];
        let grant = answer(U1, grant_body(rig.custodian().grant(&wire, KID, &key)));
        assert!(
            rig.call(CUSTODIAN, UnlockOp::Answer(Box::new(grant)))
                .is_none()
        );
        rig.now.fetch_add(TTL_MS + 1, Ordering::SeqCst);
        assert!(
            rig.carrier.hint_actions(rig.at(), true, true).is_empty(),
            "nothing expires while its grant is out"
        );
        rig.gate.hold.store(false, Ordering::SeqCst);
        assert_eq!(outcome(&rig.settle()[0]), "accepted");
        assert!(matches!(
            rig.carrier.unlocks.outcome(id),
            Some(Outcome::Granted { .. })
        ));
        let ids: Vec<String> = if retry {
            vec![U1.into(), U2.into()]
        } else {
            vec![U1.into()]
        };
        assert_eq!(
            rig.carrier.hint_actions(rig.at(), true, true),
            [HintAction::Close {
                unlock_ids: ids,
                reason: UnlockReason::Granted,
            }]
        );
        assert_eq!(
            data(&rig.call(CUSTODIAN, get(U2)).unwrap())["code"],
            "stale_target"
        );
    }
}

/// Review M1: one grant with the agent at a time, the rest waiting in
/// order; at most `MAX_GRANTS` waiting or judged, and at most
/// `MAX_COPIES_WAITING` copies of one answer: more is `busy`, recorded
/// nowhere.
#[test]
fn grants_go_to_the_agent_one_at_a_time_and_are_bounded() {
    let mut rig = Rig::new();
    let (_, wire) = rig.start(U1);
    rig.gate.hold.store(true, Ordering::SeqCst);
    let key = rig.server.storage_keys[KID];
    let first = answer(U1, grant_body(rig.custodian().grant(&wire, KID, &key)));
    assert!(
        rig.call(CUSTODIAN, UnlockOp::Answer(Box::new(first.clone())))
            .is_none()
    );
    for _ in 1..MAX_GRANTS {
        let other = answer(
            U1,
            grant_body(rig.custodian().grant(&wire, KID, &[0x99; 32])),
        );
        assert!(
            rig.call("dev-keeper", UnlockOp::Answer(Box::new(other)))
                .is_none()
        );
    }
    assert_eq!(rig.carrier.judging().len(), MAX_GRANTS);
    let one_more = answer(U1, grant_body(rig.custodian().grant(&wire, KID, &key)));
    let reply = rig
        .call("dev-pad", UnlockOp::Answer(Box::new(one_more.clone())))
        .unwrap();
    assert_eq!(data(&reply)["code"], "busy");
    assert_eq!(rig.carrier.unlocks.first("dev-pad", &one_more), None);
    for _ in 1..MAX_COPIES_WAITING {
        let copy = UnlockAnswer {
            id: new_id(),
            ..first.clone()
        };
        assert!(
            rig.call(CUSTODIAN, UnlockOp::Answer(Box::new(copy)))
                .is_none()
        );
    }
    let copy = UnlockAnswer {
        id: new_id(),
        ..first.clone()
    };
    let reply = rig
        .call(CUSTODIAN, UnlockOp::Answer(Box::new(copy)))
        .unwrap();
    assert_eq!(data(&reply)["code"], "busy");
    rig.gate.hold.store(false, Ordering::SeqCst);
    let replies = rig.settle();
    assert_eq!(replies.len(), MAX_COPIES_WAITING + MAX_GRANTS - 1);
    assert_eq!(rig.gate.most.load(Ordering::SeqCst), 1, "one at a time");
}

/// Re-review R2: a judgement that panics frees its slot: its grant is
/// answered `refused` as a fault of the host's (recorded nowhere), the run's
/// count drops, and the next grant (here its resend) is judged.
#[test]
fn a_panic_in_the_judgement_frees_its_slot() {
    let mut rig = Rig::new();
    let (id, wire) = rig.start(U1);
    rig.gate.panics.store(true, Ordering::SeqCst);
    let key = rig.server.storage_keys[KID];
    let grant = answer(U1, grant_body(rig.custodian().grant(&wire, KID, &key)));
    assert!(
        rig.call(CUSTODIAN, UnlockOp::Answer(Box::new(grant.clone())))
            .is_none()
    );
    assert_eq!(outcome(&rig.settle()[0]), "refused");
    assert!(matches!(
        &rig.carrier.unlocks.take_events(id)[..],
        [Event::GrantRefused {
            host_fault: true,
            ..
        }]
    ));
    assert_eq!(rig.carrier.unlocks.out(id), 0);
    assert_eq!(
        rig.carrier.unlocks.first(CUSTODIAN, &grant),
        None,
        "recorded nowhere"
    );
    rig.gate.panics.store(false, Ordering::SeqCst);
    let resend = UnlockAnswer {
        id: new_id(),
        ..grant
    };
    assert!(
        rig.call(CUSTODIAN, UnlockOp::Answer(Box::new(resend)))
            .is_none()
    );
    assert_eq!(outcome(&rig.settle()[0]), "accepted");
}
