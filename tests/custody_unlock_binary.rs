//! Unlock custody's r9 carrier in the real runtime (#234): a verified host
//! with a pinned device list whose first custody rotation completed (the rig,
//! tests/support/custody.rs: the real cred agent, the fake Station's
//! custody slots, the relay identity room with Astation in it), its agent
//! then locked, and `atem
//! cred unlock` run as the owner runs it. The custodians are the shared
//! core (tests/support/custodian.rs): each opens its `unlock_requested`
//! hint from the relay messages on the link, fetches the request over its
//! own r9 channel (`unlock_get`), reads its copy from the Station, checks
//! the request and answers (`unlock_answer`) with a v2 grant it signs or a
//! refusal. Covered: a grant ends the unlock; `no_custody`, then a grant;
//! the owner's denial ends it; automatic refusals only, until it expires
//! (the debug host clock moved); a custodian promoted mid-unlock is hinted
//! and asked; `forbidden` and `stale_target`; both paths at once, the
//! first grant wins; a resend gets its first outcome; a frozen list, the
//! link path only; the retry's two `unlock_id`s both resolved. The
//! automatic unlock of a host that starts (designs/credentials.md "Unlock"),
//! released by the core's own check for a host that `atem pair` paired,
//! asked for once its network is up and never when it is told not to. And
//! the host's lock state (session-v1 R9.17, designs/credentials.md "Unlock") as
//! a manager's app reads it: `unlock_begin`; `host_lock`, in force over a
//! restart and until a statement clears it, and a grant that comes ahead of
//! that one; `atem cred lock`; the unlock an
//! agent's own `atem cred get`, `atem cred run` or `atem cred unlock` opens
//! for its session alone, and its denial. And an agent's `atem cred request`
//! (designs/credentials.md "Requests"), hinted to the custodians and
//! answered over a channel, up to the line the agent reads.
#![cfg(target_os = "linux")]
mod support;

use atem_client::credentials::Scope;
use atem_client::custody::unlock::{Ask, AskedBy};
use atem_client::membership::{Action, Machine};
use atem_client::push::{CredRequestHintState, CredRequestReason, UnlockReason};
use atem_client::session::creds::{
    CREDS_FEATURE, CredAnswer, CredAnswerOutcome, CredCause, CredState, LockState,
};
use atem_client::session::unlock::{AnswerBody, Denied, DeniedCode, HeldKid, UnlockPending};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::time::Duration;
use support::astation::Ceremony;
use support::cred_station::scenario::{Books, for_sessions, put_connection, put_value};
use support::custodian::{Channel, Cli, Custodian, Link, host_that_asks, locked_host, wall_ms};
use support::custody::{ACCOUNT, HOST, OLD_KID, Rig, Setup, pair};
use support::r9::{Router, client_ms};
use support::r9log::{MAC, enc};

const KEEPER: &str = "dev-keeper";
const PHONE: &str = "dev-phone";

/// A custodian's grant over r9 ends the unlock: its hint went to every
/// custodian at the committed head (the Mac and the keeper), the keeper
/// reads its copy, checks the request and grants; `accepted`, the command
/// says who released the key, the agent is unlocked, and the unlock's
/// resolved hint says `granted`.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_custodians_grant_over_r9_ends_the_unlock() {
    let rig = locked_host(vec![KEEPER], false);
    let mut router = Router::on(&rig.astation, rig.link);
    let mut link = Link::default();
    let cli = Cli::start(&rig);
    let hint = link.open_for(&mut router, &rig, KEEPER, &[]);
    let unlock_id = hint.key().id.clone();
    link.open_for(&mut router, &rig, MAC, &[]);
    assert_eq!(link.recipients(&unlock_id), [KEEPER, MAC]);
    let mut keeper = Channel::open(&mut router, &rig, KEEPER);
    assert!(
        keeper
            .attached
            .welcome()
            .features
            .iter()
            .any(|f| f == "host.unlock")
    );
    assert_eq!(
        keeper.fetch_and_answer(&mut router, &rig, &hint),
        "accepted"
    );
    let (ok, out) = cli.end(&rig);
    assert!(ok, "{out}");
    assert!(out.contains("released by dev-keeper"), "{out}");
    assert!(
        out.contains("isn't one of them: only their notices carry this unlock"),
        "{out}"
    );
    assert_eq!(
        rig.custody_status()["unlocked"],
        true,
        "{}",
        rig.custody_status()
    );
    assert_eq!(
        link.resolved(&mut router, &rig, &unlock_id),
        UnlockReason::Granted
    );
    assert!(
        link.requests.is_empty(),
        "no link path: Astation isn't a custodian"
    );
    // The unlock owes a rotation (row 9's `unlock_owed`): epoch 2 follows.
    rig.heads();
    rig.until_complete(2);
    assert!(
        rig.begun().iter().any(|l| l.contains("(unlock)")),
        "{:?}",
        rig.begun()
    );
}

/// `no_custody` from one custodian is recorded (`recorded`) and shown, the
/// unlock stays open, and another custodian's grant then ends it; a
/// byte-identical resend of either answer gets its first outcome.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn no_custody_then_a_grant_and_resends_get_their_first_outcome() {
    let rig = locked_host(vec![KEEPER], false);
    let mut router = Router::on(&rig.astation, rig.link);
    let mut link = Link::default();
    let cli = Cli::start(&rig);
    let mac_hint = link.open_for(&mut router, &rig, MAC, &[]);
    let unlock_id = mac_hint.key().id.clone();
    let mut mac = Channel::open(&mut router, &rig, MAC);
    mac.get(&mut router, &rig, &mac_hint);
    let refusal = Custodian::refuse(DeniedCode::NoCustody);
    assert_eq!(mac.answer(&mut router, &unlock_id, &refusal), "recorded");
    assert_eq!(
        mac.answer(&mut router, &unlock_id, &refusal),
        "recorded",
        "a resend: its first outcome"
    );
    let hint = link.open_for(&mut router, &rig, KEEPER, &[]);
    let mut keeper = Channel::open(&mut router, &rig, KEEPER);
    let pending = UnlockPending::from_data(&keeper.get(&mut router, &rig, &hint)).unwrap();
    let copy = rig.station().custody_slot(HOST, KEEPER);
    let grant = keeper
        .custodian
        .answer(&pending, copy.as_deref(), &rig.log, wall_ms());
    assert!(matches!(grant, AnswerBody::Grant(_)));
    assert_eq!(keeper.answer(&mut router, &unlock_id, &grant), "accepted");
    assert_eq!(
        keeper.answer(&mut router, &unlock_id, &grant),
        "accepted",
        "the grant that ended it, resent"
    );
    assert_eq!(
        mac.answer(
            &mut router,
            &unlock_id,
            &Custodian::refuse(DeniedCode::Time)
        ),
        "ended",
        "a new answer after the end"
    );
    let (ok, out) = cli.end(&rig);
    assert!(ok, "{out}");
    assert!(
        out.contains("dev-mac can't release the key: no_custody"),
        "{out}"
    );
    assert!(out.contains("released by dev-keeper"), "{out}");
}

/// The owner's denial ends the unlock (`accepted`), and "Deny and revoke"
/// is named; the command fails, the keys stay locked, the resolved hint
/// says `denied`.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn the_owners_denial_ends_the_unlock() {
    let rig = locked_host(vec![], false);
    let mut router = Router::on(&rig.astation, rig.link);
    let mut link = Link::default();
    let cli = Cli::start(&rig);
    let hint = link.open_for(&mut router, &rig, MAC, &[]);
    let unlock_id = hint.key().id.clone();
    let mut mac = Channel::open(&mut router, &rig, MAC);
    mac.get(&mut router, &rig, &hint);
    assert_eq!(
        mac.answer(&mut router, &unlock_id, &Custodian::deny(true)),
        "accepted"
    );
    let (ok, out) = cli.end(&rig);
    assert!(!ok, "{out}");
    assert!(
        out.contains("dev-mac denied the unlock: the owner denied it"),
        "{out}"
    );
    assert!(out.contains("Deny and revoke"), "{out}");
    assert_eq!(rig.custody_status()["unlocked"], false);
    assert_eq!(
        link.resolved(&mut router, &rig, &unlock_id),
        UnlockReason::Denied
    );
}

/// Automatic refusals only: each is recorded, the unlock stays open until
/// it expires (300 s on the host clock, moved here), then the command
/// names them and the resolved hint says `expired`; a custodian's answer
/// after that gets `ended`.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn automatic_refusals_only_until_it_expires() {
    let rig = locked_host(vec![KEEPER], false);
    let mut router = Router::on(&rig.astation, rig.link);
    let mut link = Link::default();
    let cli = Cli::start(&rig);
    let hint = link.open_for(&mut router, &rig, KEEPER, &[]);
    let unlock_id = hint.key().id.clone();
    let mut keeper = Channel::open(&mut router, &rig, KEEPER);
    keeper.get(&mut router, &rig, &hint);
    assert_eq!(
        keeper.answer(
            &mut router,
            &unlock_id,
            &Custodian::refuse(DeniedCode::CopyTooOld)
        ),
        "recorded"
    );
    rig.serve_for(1_000);
    assert!(Cli::running(&cli), "the unlock stays open");
    rig.clock.advance(300_001);
    let (ok, out) = cli.end(&rig);
    assert!(!ok, "{out}");
    assert!(
        out.contains(
            "The keys stay locked: no custodian released the key: dev-keeper answered copy_too_old"
        ),
        "{out}"
    );
    assert_eq!(
        link.resolved(&mut router, &rig, &unlock_id),
        UnlockReason::Expired
    );
    assert_eq!(
        keeper.answer(
            &mut router,
            &unlock_id,
            &Custodian::refuse(DeniedCode::Time)
        ),
        "ended"
    );
}

/// A custodian promoted while the unlock is open (a manager added to the
/// committed list) is hinted then, its hint signed then with the unlock's
/// window, and may fetch and answer: with no copy yet (the agent is
/// locked, so no rotation sealed it one) its checks give `no_custody`,
/// recorded. The Mac's grant then ends the unlock.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_MEMBERSHIP_FAULTS, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_custodian_promoted_mid_unlock_is_hinted_and_asked() {
    let mut rig = locked_host(vec![], false);
    let cli = Cli::start(&rig);
    let first = {
        let mut router = Router::on(&rig.astation, rig.link);
        let mut link = Link::default();
        link.open_for(&mut router, &rig, MAC, &[])
    };
    let unlock_id = first.key().id.clone();
    let entry = rig.log.add_native(PHONE, &["control", "manage", "view"]);
    let carried = rig.carry(vec![entry]);
    assert!(carried.starts_with("Committed"), "{carried}");
    let mut router = Router::on(&rig.astation, rig.link);
    let mut link = Link::default();
    let hint = link.open_for(&mut router, &rig, PHONE, &[]);
    assert_eq!(hint.key().id, unlock_id);
    assert!(hint.created_at() > first.created_at());
    assert_eq!(hint.expires_at(), first.expires_at());
    let mut phone = Channel::open(&mut router, &rig, PHONE);
    assert_eq!(phone.fetch_and_answer(&mut router, &rig, &hint), "recorded");
    let mut mac = Channel::open(&mut router, &rig, MAC);
    assert_eq!(mac.fetch_and_answer(&mut router, &rig, &first), "accepted");
    let (ok, out) = cli.end(&rig);
    assert!(ok, "{out}");
    assert!(
        out.contains("dev-phone can't release the key: no_custody"),
        "{out}"
    );
    assert!(out.contains("released by dev-mac"), "{out}");
}

/// Only a custodian at the committed head may call the ops: a native
/// member with `control` but no `manage` gets `forbidden`; a custodian
/// asking about an `unlock_id` the host doesn't know gets `stale_target`.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_MEMBERSHIP_FAULTS, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn forbidden_and_stale_target() {
    let mut rig = locked_host(vec![], false);
    let entry = rig.log.add_native(PHONE, &["control", "view"]);
    rig.carry(vec![entry]);
    let cli = Cli::start(&rig);
    let mut router = Router::on(&rig.astation, rig.link);
    let mut link = Link::default();
    let hint = link.open_for(&mut router, &rig, MAC, &[]);
    let unlock_id = hint.key().id.clone();
    assert_eq!(
        link.recipients(&unlock_id),
        [MAC],
        "the phone is no custodian"
    );
    let mut phone = Channel::open(&mut router, &rig, PHONE);
    // The phone has no hint; it asks with what the Mac's opens to.
    let plain = Custodian::new(MAC).open(&hint, &rig.log);
    let (_, frame) = phone
        .attached
        .send_unlock_get(&unlock_id, &plain, client_ms())
        .unwrap();
    assert_eq!(phone.reply(&mut router, &frame)["code"], "forbidden");
    let mut mac = Channel::open(&mut router, &rig, MAC);
    let (_, frame) = mac
        .attached
        .send_unlock_get(&uuid::Uuid::new_v4().to_string(), &plain, client_ms())
        .unwrap();
    assert_eq!(mac.reply(&mut router, &frame)["code"], "stale_target");
    assert_eq!(
        mac.answer(
            &mut router,
            &uuid::Uuid::new_v4().to_string(),
            &Custodian::deny(false)
        ),
        "stale_target"
    );
    assert_eq!(mac.fetch_and_answer(&mut router, &rig, &hint), "accepted");
    let (ok, out) = cli.end(&rig);
    assert!(ok, "{out}");
}

/// Both paths at once (the paired Astation a custodian): the request goes
/// on the Astation link and as hints; the Mac's grant on the link wins,
/// and the keeper's grant over r9 after it gets `ended`.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn both_paths_at_once_the_first_grant_wins() {
    let rig = locked_host(vec![KEEPER], true);
    let mut router = Router::on(&rig.astation, rig.link);
    let mut link = Link::default();
    let cli = Cli::start(&rig);
    let hint = link.open_for(&mut router, &rig, KEEPER, &[]);
    let unlock_id = hint.key().id.clone();
    let request = link.until(&mut router, &rig, "the link's unlockRequest", |l| {
        l.requests.first().cloned()
    });
    assert_eq!(
        request["unlock_id"],
        unlock_id.as_str(),
        "one unlock, both paths"
    );
    // The keeper fetches first, then the Mac grants on its link.
    let mut keeper = Channel::open(&mut router, &rig, KEEPER);
    let pending = UnlockPending::from_data(&keeper.get(&mut router, &rig, &hint)).unwrap();
    let statement = STANDARD
        .decode(request["request"].as_str().unwrap())
        .unwrap();
    let signature = STANDARD
        .decode(request["signature"].as_str().unwrap())
        .unwrap();
    assert_eq!(statement, pending.request, "the same request on both paths");
    let copy = rig.station().custody_slot(HOST, MAC);
    let AnswerBody::Grant(grant) = Custodian::new(MAC).answer_request(
        &statement,
        &signature,
        copy.as_deref(),
        &rig.log,
        wall_ms(),
    ) else {
        panic!("the Mac grants")
    };
    router.send_raw(json!({"type": "unlockGrant", "data": grant.to_json()}).to_string());
    let (ok, out) = cli.end(&rig);
    assert!(ok, "{out}");
    assert!(out.contains("released by dev-mac"), "{out}");
    let copy = rig.station().custody_slot(HOST, KEEPER);
    let late = keeper
        .custodian
        .answer(&pending, copy.as_deref(), &rig.log, wall_ms());
    assert_eq!(keeper.answer(&mut router, &unlock_id, &late), "ended");
    assert_eq!(
        link.resolved(&mut router, &rig, &unlock_id),
        UnlockReason::Granted
    );
}

/// [`locked_host`], the Mac a custodian on the link too, that a manager
/// locked by hand, as the Station's statement says.
fn locked_by_hand() -> Rig {
    let mut rig = locked_host(vec![KEEPER], true);
    rig.station_has(Some(&rig.log.host_lock(MAC, HOST, 2, (true, true))));
    rig.restart_runtime();
    rig
}

/// `atem cred unlock` on it, waiting for its grant, and the link's
/// `unlockRequest`; `channel` has read the lock by then.
fn asks(rig: &Rig, router: &mut Router, channel: &mut Channel) -> (Cli, Value) {
    let locked = channel.cred_when(router, |cred| cred.lock == 2);
    assert_eq!(locked.state, LockState::Locked);
    let cli = Cli::start(rig);
    let request = Link::default().until(router, rig, "the link's unlockRequest", |l| {
        l.requests.first().cloned()
    });
    (cli, request)
}

/// The Mac's grant for the link's `request`, sent on the link.
fn grant_on_the_link(rig: &Rig, router: &Router, request: &Value) -> AnswerBody {
    let bytes = |field: &str| STANDARD.decode(request[field].as_str().unwrap()).unwrap();
    let copy = rig.station().custody_slot(HOST, MAC);
    let body = Custodian::new(MAC).answer_request(
        &bytes("request"),
        &bytes("signature"),
        copy.as_deref(),
        &rig.log,
        wall_ms(),
    );
    let AnswerBody::Grant(grant) = &body else {
        panic!("the Mac grants")
    };
    router.send_raw(json!({"type": "unlockGrant", "data": grant.to_json()}).to_string());
    body
}

/// What `atem cred unlock` says of a grant this host couldn't take.
const NOT_TAKEN: &str = "couldn't be taken";

/// The lock state's line for keys a grant opened.
fn opened(rig: &Rig) -> usize {
    let log = rig.runtime_log();
    log.matches("lock state: unlocked (cause: grant by").count()
}

/// An approval on the Astation link alone, for a host locked by hand: the
/// statement that clears the lock is at the Station, and the host reads it
/// there before it takes the grant.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_CLOCK and ATEM_TEST_CRED_STATION hooks"
)]
fn a_grant_on_the_link_alone_ends_with_the_stations_statement() {
    let rig = locked_by_hand();
    let mut router = Router::on(&rig.astation, rig.link);
    let mut keeper = Channel::open(&mut router, &rig, KEEPER);
    let (cli, request) = asks(&rig, &mut router, &mut keeper);
    rig.station_has(Some(&rig.log.host_lock(MAC, HOST, 3, (false, true))));
    grant_on_the_link(&rig, &router, &request);
    let open = keeper.cred_when(&mut router, is(LockState::Unlocked));
    assert_eq!(why(&open), (CredCause::Grant, Some(MAC), 3));
    let (ok, out) = cli.end(&rig);
    assert!(ok, "{out}");
    assert!(out.contains("released by dev-mac"), "{out}");
    assert!(!out.contains(NOT_TAKEN), "{out}");
}

/// The Mac's approval as its app sends it: the statement that clears the
/// lock to the Station, the grant on the link, `host_lock` and the same
/// grant on its channel. The link's copy is there before the statement: one
/// unlock, and no warning.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_CLOCK and ATEM_TEST_CRED_STATION hooks"
)]
fn a_grant_ahead_of_its_host_lock_unlocks_once() {
    let rig = locked_by_hand();
    let mut router = Router::on(&rig.astation, rig.link);
    let mut mac = Channel::open(&mut router, &rig, MAC);
    let (cli, request) = asks(&rig, &mut router, &mut mac);
    let cleared = rig.log.host_lock(MAC, HOST, 3, (false, true));
    rig.station_has(Some(&cleared));
    let grant = grant_on_the_link(&rig, &router, &request);
    assert_eq!(mac.host_lock(&mut router, &cleared), 3);
    let unlock_id = request["unlock_id"].as_str().unwrap();
    let outcome = mac.answer(&mut router, unlock_id, &grant);
    assert!(
        ["accepted", "ended"].contains(&outcome.as_str()),
        "{outcome}"
    );
    mac.cred_when(&mut router, is(LockState::Unlocked));
    let (ok, out) = cli.end(&rig);
    assert!(ok, "{out}");
    assert!(out.contains("released by dev-mac"), "{out}");
    assert!(!out.contains(NOT_TAKEN), "{out}");
    // A line reaches the log through a process of its own.
    rig.serve_until("the unlock in runtime.log", |rig| opened(rig) > 0);
    assert_eq!(opened(&rig), 1, "{}", rig.runtime_log());
}

/// A lock by hand that stands: the grant is refused, once, and the host
/// stays locked. A grant over r9 whose statement only the Station has opens
/// it then.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_CLOCK and ATEM_TEST_CRED_STATION hooks"
)]
fn a_grant_for_a_lock_that_stands_is_refused_once() {
    let rig = locked_by_hand();
    let mut router = Router::on(&rig.astation, rig.link);
    let mut keeper = Channel::open(&mut router, &rig, KEEPER);
    let (cli, request) = asks(&rig, &mut router, &mut keeper);
    grant_on_the_link(&rig, &router, &request);
    let unlock_id = request["unlock_id"].as_str().unwrap();
    let refusal = format!("unlock {unlock_id}: dev-mac's grant on the link refused");
    rig.serve_until("the refusal in runtime.log", |rig| {
        rig.runtime_log().contains(&refusal)
    });
    let asked = keeper.unlock_begin(&mut router).unwrap();
    assert_eq!(asked.unlock_id, unlock_id, "the one that is open");
    assert_eq!(grant(&rig, &mut router, &mut keeper, &asked), "refused");
    assert_eq!(opened(&rig), 0, "{}", rig.runtime_log());

    rig.station_has(Some(&rig.log.host_lock(MAC, HOST, 3, (false, true))));
    assert_eq!(grant(&rig, &mut router, &mut keeper, &asked), "accepted");
    let (ok, out) = cli.end(&rig);
    assert!(ok, "{out}");
    assert!(out.contains("released by dev-keeper"), "{out}");
    let told = |who: &str| out.matches(who).count();
    assert_eq!(told("A grant naming dev-mac couldn't be taken"), 1, "{out}");
    assert_eq!(
        told("A grant from dev-keeper couldn't be taken"),
        1,
        "{out}"
    );
}

/// A frozen device list (a conflicting entry carried): push is suppressed,
/// so no hint goes and the command says so; the Astation link, the paired
/// Astation a custodian, carries the unlock alone, and the Mac's grant on
/// it unlocks (the agent judges at the last committed head).
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_MEMBERSHIP_FAULTS, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_frozen_list_takes_the_link_path_only() {
    let mut rig = locked_host(vec![], true);
    let conflict = rig.log.conflicting_add("dev-other");
    let carried = rig.carry(vec![conflict]);
    assert!(carried.starts_with("Frozen"), "{carried}");
    let mut router = Router::on(&rig.astation, rig.link);
    let mut link = Link::default();
    let cli = Cli::start(&rig);
    let request = link.until(&mut router, &rig, "the link's unlockRequest", |l| {
        l.requests.first().cloned()
    });
    let statement = STANDARD
        .decode(request["request"].as_str().unwrap())
        .unwrap();
    let signature = STANDARD
        .decode(request["signature"].as_str().unwrap())
        .unwrap();
    // The Mac's own view: the list as it was before the fork (the host's
    // committed head; the conflicting entry is a fork the Mac never took).
    let copy = rig.station().custody_slot(HOST, MAC);
    let AnswerBody::Grant(grant) = Custodian::new(MAC).answer_request(
        &statement,
        &signature,
        copy.as_deref(),
        &rig.log,
        wall_ms(),
    ) else {
        panic!("the Mac grants")
    };
    router.send_raw(json!({"type": "unlockGrant", "data": grant.to_json()}).to_string());
    let (ok, out) = cli.end(&rig);
    assert!(ok, "{out}");
    assert!(out.contains("released by dev-mac"), "{out}");
    assert!(
        out.contains("The custodians couldn't be notified: device list frozen"),
        "{out}"
    );
    assert!(link.hints.is_empty(), "no hint on a frozen list");
}

/// The retry for a held kid: the keeper's `storage_kid_not_current` names
/// the kid `.prev` carries, so the command asks again as a new unlock (a
/// fresh `unlock_id`, its own hints). The owner's denial on the retry ends
/// the run, and both `unlock_id`s are resolved `denied`.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn the_retrys_two_unlock_ids_are_both_resolved() {
    let rig = locked_host(vec![KEEPER], false);
    let mut router = Router::on(&rig.astation, rig.link);
    let mut link = Link::default();
    let cli = Cli::start(&rig);
    let first = link.open_for(&mut router, &rig, KEEPER, &[]);
    let first_id = first.key().id.clone();
    let mut keeper = Channel::open(&mut router, &rig, KEEPER);
    let first_pending = UnlockPending::from_data(&keeper.get(&mut router, &rig, &first)).unwrap();
    let held = Denied::new(
        DeniedCode::StorageKidNotCurrent,
        "my copy is of another key",
    )
    .unwrap()
    .with_held(HeldKid {
        storage_kid: OLD_KID.into(),
        epoch: 1,
    });
    assert_eq!(
        keeper.answer(&mut router, &first_id, &AnswerBody::Denied(held)),
        "recorded"
    );
    let retry = link.open_for(&mut router, &rig, KEEPER, &[&first_id]);
    let retry_id = retry.key().id.clone();
    assert_ne!(retry_id, first_id);
    assert_eq!(link.recipients(&retry_id), [KEEPER, MAC]);
    let pending = UnlockPending::from_data(&keeper.get(&mut router, &rig, &retry)).unwrap();
    assert_ne!(
        pending.request, first_pending.request,
        "the retry is its own request"
    );
    assert_eq!(
        keeper.answer(&mut router, &retry_id, &Custodian::deny(false)),
        "accepted"
    );
    let (ok, out) = cli.end(&rig);
    assert!(!ok, "{out}");
    assert!(
        out.contains("Asking again, for storage key 0a1b2c3d"),
        "{out}"
    );
    assert_eq!(
        link.resolved(&mut router, &rig, &first_id),
        UnlockReason::Denied
    );
    assert_eq!(
        link.resolved(&mut router, &rig, &retry_id),
        UnlockReason::Denied
    );
    // Either `unlock_id` is ended now, for any custodian.
    let mut mac = Channel::open(&mut router, &rig, MAC);
    assert_eq!(
        mac.answer(&mut router, &first_id, &Custodian::refuse(DeniedCode::Time)),
        "ended"
    );
    assert_eq!(
        mac.answer(&mut router, &retry_id, &Custodian::refuse(DeniedCode::Time)),
        "ended"
    );
}

// ---------------------------------------------------- the automatic unlock

/// A paired host that starts is unlocked with no person: `atem pair`
/// registered its fingerprint in its `add_host`, its runtime and cred agent
/// start again, it asks by itself, and the shared core's own check releases
/// the request it really made.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_paired_host_that_starts_is_unlocked_with_no_person() {
    let mut rig = Rig::start(Setup::pairing(1));
    rig.start_agent();
    let mut ceremony = Ceremony::new(ACCOUNT);
    let (mut cli, _, _) = pair(&mut rig, &mut ceremony, &[]);
    let listed = &rig.log.log.host(HOST).unwrap().machine;
    assert!(matches!(listed, Some(Machine::Fingerprint { .. })));
    rig.serve_until_proved();
    rig.heads();
    rig.until_complete(1);
    assert!(cli.exits(), "{}", cli.written());

    rig.stop_runtime();
    rig.stop_agent();
    rig.station_has(None);
    rig.start_agent();
    rig.start_runtime();
    let mut router = Router::on(&rig.astation, rig.link);
    let mut link = Link::default();
    let hint = link.open_for(&mut router, &rig, MAC, &[]);
    let mut mac = Channel::open(&mut router, &rig, MAC);
    let locked = mac.cred_when(&mut router, is(LockState::Locked));
    assert_eq!(locked.cause, CredCause::Start);
    let asked = UnlockPending::from_data(&mac.get(&mut router, &rig, &hint)).unwrap();
    assert_eq!(asked.ask.by, AskedBy::Auto);
    let copy = rig.station().custody_slot(HOST, MAC).unwrap();
    let released = mac
        .custodian
        .answer_alone(&asked, &copy, &rig.log, wall_ms());
    assert_eq!(
        mac.answer(&mut router, &asked.unlock_id, &released),
        "accepted"
    );
    let open = mac.cred_when(&mut router, is(LockState::Unlocked));
    assert_eq!(why(&open), (CredCause::Grant, Some(MAC), 0));
}

/// A host asks by itself each time it starts: its runtime, or the cred agent
/// losing its keys. When nobody answered it asks again as a custodian comes;
/// after the owner's denial only once it starts again, and after `atem cred
/// lock` not even then. (A manager's lock and the off switch:
/// `an_app_unlocks_the_host_and_locks_it_again`.)
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_host_asks_by_itself_until_it_is_told_no() {
    // `unlock_begin` gives the unlock that is open, or a person's new one.
    let begun = |router: &mut Router, custodian: &mut Channel, by: AskedBy| {
        let asked = custodian.unlock_begin(router).unwrap();
        assert_eq!(asked.ask.by, by);
        asked
    };
    let mut rig = host_that_asks(vec![KEEPER]);
    rig.start_runtime();
    let mut router = Router::on(&rig.astation, rig.link);
    let mut link = Link::default();
    let hint = link.open_for(&mut router, &rig, KEEPER, &[]);
    let mut keeper = Channel::open(&mut router, &rig, KEEPER);
    let first = begun(&mut router, &mut keeper, AskedBy::Auto);
    assert_eq!(first.unlock_id, hint.key().id);
    assert_eq!(first.ask.machine, None, "this list names no machine");
    assert!(rig.runtime_log().contains("goes without a machine proof"));
    // The keeper's app has it now: the runtime can't be replaced under it.
    let (out, err, ok) = rig.sandbox.atem(&["runtime", "restart"]);
    assert!(!ok, "{out}{err}");
    assert!(err.contains("an Astation operation runs"), "{out}{err}");

    rig.clock.advance(300_001);
    let ended = link.resolved(&mut router, &rig, &first.unlock_id);
    assert_eq!(ended, UnlockReason::Expired);
    rig.serve_until("the end of that unlock", |rig| failed(rig) == 1);
    let mut mac = Channel::open(&mut router, &rig, MAC);
    let second = begun(&mut router, &mut mac, AskedBy::Auto);
    assert_ne!(second.unlock_id, first.unlock_id);
    let denied = mac.answer(&mut router, &second.unlock_id, &Custodian::deny(false));
    assert_eq!(denied, "accepted");
    rig.serve_until("the end of that one", |rig| failed(rig) == 2);
    let mut keeper = Channel::open(&mut router, &rig, KEEPER);
    begun(&mut router, &mut keeper, AskedBy::Person);

    rig.restart_runtime();
    let mut router = Router::on(&rig.astation, rig.link);
    Link::default().open_for(&mut router, &rig, KEEPER, &[]);
    let mut keeper = Channel::open(&mut router, &rig, KEEPER);
    let asked = begun(&mut router, &mut keeper, AskedBy::Auto);
    assert_eq!(grant(&rig, &mut router, &mut keeper, &asked), "accepted");
    keeper.cred_when(&mut router, is(LockState::Unlocked));

    rig.stop_agent();
    let mut router = Router::on(&rig.astation, rig.link);
    let locked = keeper.cred_when(&mut router, is(LockState::Locked));
    assert_eq!(locked.cause, CredCause::Start);
    let asked = begun(&mut router, &mut keeper, AskedBy::Auto);
    assert_eq!(grant(&rig, &mut router, &mut keeper, &asked), "accepted");
    keeper.cred_when(&mut router, is(LockState::Unlocked));

    let (out, err, ok) = rig.sandbox.atem(&["cred", "lock"]);
    assert!(ok, "{out}{err}");
    keeper.cred_when(&mut router, is(LockState::Locked));
    rig.restart_runtime();
    let mut router = Router::on(&rig.astation, rig.link);
    let mut keeper = Channel::open(&mut router, &rig, KEEPER);
    begun(&mut router, &mut keeper, AskedBy::Person);
}

/// A host that starts before its network is up asks by itself once it reaches
/// Astation, however long that took: the notices of an unlock opened before
/// would have ended (they go for 120 s), and nobody would have heard of it.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_CLOCK and ATEM_TEST_CRED_STATION hooks"
)]
fn a_host_whose_network_comes_late_asks_once_it_is_there() {
    let mut rig = host_that_asks(vec![KEEPER]);
    rig.astation.reachable(false);
    rig.start_without_link();
    let looks = |rig: &Rig| {
        support::within("the runtime's look at its locked keys", || {
            let (status, _, _) = rig.sandbox.atem(&["status"]);
            status.contains("Atem's runtime started")
        });
    };
    looks(&rig);
    rig.clock.advance(130_000);
    looks(&rig);
    assert!(!asked_by_itself(&rig), "{}", rig.runtime_log());

    rig.astation.reachable(true);
    rig.until_linked();
    let mut router = Router::on(&rig.astation, rig.link);
    let hint = Link::default().open_for(&mut router, &rig, KEEPER, &[]);
    let mut keeper = Channel::open(&mut router, &rig, KEEPER);
    let asked = keeper.unlock_begin(&mut router).unwrap();
    assert_eq!(asked.unlock_id, hint.key().id);
    assert_eq!(asked.ask.by, AskedBy::Auto);
    assert_eq!(grant(&rig, &mut router, &mut keeper, &asked), "accepted");
    keeper.cred_when(&mut router, is(LockState::Unlocked));
}

/// A host whose automatic unlock a manager switched off while the host was
/// away asks for none: it reads the Station's newest lock statement first.
/// One that comes over a channel ends the unlock the host opened by itself.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_CLOCK and ATEM_TEST_CRED_STATION hooks"
)]
fn a_host_told_not_to_asks_for_no_unlock_by_itself() {
    let mut rig = host_that_asks(vec![KEEPER]);
    rig.start_runtime();
    let mut router = Router::on(&rig.astation, rig.link);
    let mut link = Link::default();
    let hint = link.open_for(&mut router, &rig, KEEPER, &[]);
    let mut keeper = Channel::open(&mut router, &rig, KEEPER);
    let off = rig.log.host_lock(MAC, HOST, 1, (false, false));
    assert_eq!(keeper.host_lock(&mut router, &off), 1);
    let ended = link.resolved(&mut router, &rig, &hint.key().id);
    assert_eq!(ended, UnlockReason::Expired, "withdrawn");
    let asked = keeper.unlock_begin(&mut router).unwrap();
    assert_eq!(asked.ask.by, AskedBy::Person);
    assert_eq!(rig.runtime_log().matches(BY_ITSELF).count(), 1);

    // The same statement at the Station, none on the host.
    let mut rig = host_that_asks(vec![KEEPER]);
    rig.station_has(Some(&off));
    rig.start_runtime();
    let mut router = Router::on(&rig.astation, rig.link);
    let mut keeper = Channel::open(&mut router, &rig, KEEPER);
    let locked = keeper.cred_when(&mut router, |cred| cred.lock == 1);
    assert_eq!(why(&locked), (CredCause::Start, None, 1));
    let asked = keeper.unlock_begin(&mut router).unwrap();
    assert_eq!(asked.ask.by, AskedBy::Person, "none was open");
    assert!(!asked_by_itself(&rig), "{}", rig.runtime_log());
}

/// The runtime.log text of an unlock the host opens by itself.
const BY_ITSELF: &str = "atem cred unlock for this host, by itself";

fn asked_by_itself(rig: &Rig) -> bool {
    rig.runtime_log().contains(BY_ITSELF)
}

/// How many unlocks ended without a grant.
fn failed(rig: &Rig) -> usize {
    let log = rig.runtime_log();
    log.matches("atem runtime: cred_unlock failed\n").count()
}

// ------------------------------------------------------- the lock state

/// What a lock state says besides its state: cause, by, newest statement.
fn why(cred: &CredState) -> (CredCause, Option<&str>, u64) {
    (cred.cause, cred.by.as_deref(), cred.lock)
}

fn is(state: LockState) -> impl Fn(&CredState) -> bool {
    move |cred| cred.state == state
}

/// The cred agent is gone, its keys with it: a lock stops it.
fn agent_stops(rig: &Rig) {
    let socket = support::profile::agent_sock(&rig.sandbox.run);
    support::within("the cred agent to stop", || {
        std::os::unix::net::UnixStream::connect(&socket).is_err()
    });
}

/// `keeper`'s grant for the request it holds: the outcome.
fn grant(rig: &Rig, router: &mut Router, keeper: &mut Channel, asked: &UnlockPending) -> String {
    let copy = rig.station().custody_slot(HOST, KEEPER);
    let body = keeper
        .custodian
        .answer(asked, copy.as_deref(), &rig.log, wall_ms());
    keeper.answer(router, &asked.unlock_id, &body)
}

/// A manager's app opens the unlock itself (`unlock_begin`), gets the open
/// one when it asks again, and grants it. Its lock statement then locks the
/// host at once and keeps it locked: over a restart, and against a grant,
/// until a newer statement clears it; an older one changes nothing.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn an_app_unlocks_the_host_and_locks_it_again() {
    let mut rig = locked_host(vec![KEEPER], false);
    {
        let mut router = Router::on(&rig.astation, rig.link);
        let mut keeper = Channel::open(&mut router, &rig, KEEPER);
        let features = &keeper.attached.welcome().features;
        assert!(features.iter().any(|f| f == CREDS_FEATURE), "{features:?}");
        keeper.cred_when(&mut router, is(LockState::Locked));
        let asked = keeper.unlock_begin(&mut router).unwrap();
        let person = Ask {
            by: AskedBy::Person,
            machine: None,
        };
        assert_eq!(asked.ask, person);
        let again = keeper.unlock_begin(&mut router).unwrap();
        assert_eq!(again.unlock_id, asked.unlock_id, "the one that is open");
        assert_eq!(grant(&rig, &mut router, &mut keeper, &asked), "accepted");
        let open = keeper.cred_when(&mut router, is(LockState::Unlocked));
        assert_eq!(why(&open), (CredCause::Grant, Some(KEEPER), 1));
        assert_eq!(rig.custody_status()["unlocked"], true);
        assert_eq!(
            keeper.unlock_begin(&mut router).unwrap_err(),
            "stale_target"
        );

        let lock = rig.log.host_lock(KEEPER, HOST, 2, (true, true));
        assert_eq!(keeper.host_lock(&mut router, &lock), 2);
        agent_stops(&rig);
        let locked = keeper.cred.clone().unwrap();
        assert_eq!(locked.state, LockState::Locked, "told before the answer");
        assert_eq!(why(&locked), (CredCause::Manager, Some(KEEPER), 2));
        let older = rig.log.host_lock(MAC, HOST, 1, (false, true));
        assert_eq!(keeper.host_lock(&mut router, &older), 2);
    }
    rig.restart_runtime();
    let mut router = Router::on(&rig.astation, rig.link);
    let mut keeper = Channel::open(&mut router, &rig, KEEPER);
    let locked = keeper.cred_when(&mut router, |cred| cred.lock == 2);
    assert_eq!(locked.state, LockState::Locked);
    assert_eq!(why(&locked), (CredCause::Manager, Some(KEEPER), 2));
    let (status, _, _) = rig.sandbox.atem(&["status"]);
    assert!(status.contains("(by dev-keeper)"), "{status}");

    let asked = keeper.unlock_begin(&mut router).unwrap();
    assert_eq!(asked.ask.by, AskedBy::Person, "none was open");
    assert_eq!(grant(&rig, &mut router, &mut keeper, &asked), "refused");
    let cleared = rig.log.host_lock(MAC, HOST, 3, (false, true));
    assert_eq!(keeper.host_lock(&mut router, &cleared), 3);
    let locked = keeper.cred_when(&mut router, |cred| cred.lock == 3);
    assert_eq!(
        locked.state,
        LockState::Locked,
        "it opens nothing by itself"
    );
    let asked = keeper.unlock_begin(&mut router).unwrap();
    assert_eq!(grant(&rig, &mut router, &mut keeper, &asked), "accepted");
    let open = keeper.cred_when(&mut router, is(LockState::Unlocked));
    assert_eq!(why(&open), (CredCause::Grant, Some(KEEPER), 3));
}

/// `atem cred lock` locks at once, ends the unlock that is open, and its
/// lock outlives a restart of the host (the runtime's and the cred
/// agent's) until a grant.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_lock_by_command_lasts_until_a_grant() {
    let mut rig = locked_host(vec![KEEPER], false);
    let since = {
        let mut router = Router::on(&rig.astation, rig.link);
        let mut link = Link::default();
        let mut keeper = Channel::open(&mut router, &rig, KEEPER);
        keeper.cred_when(&mut router, is(LockState::Locked));
        let asked = keeper.unlock_begin(&mut router).unwrap();
        assert_eq!(grant(&rig, &mut router, &mut keeper, &asked), "accepted");
        keeper.cred_when(&mut router, is(LockState::Unlocked));
        let (out, err, ok) = rig.sandbox.atem(&["cred", "lock"]);
        assert!(ok, "{out}{err}");
        agent_stops(&rig);
        let locked = keeper.cred_when(&mut router, is(LockState::Locked));
        assert_eq!(why(&locked), (CredCause::Command, None, 1));

        // Locked again while an unlock is open: that unlock ends.
        let asked = keeper.unlock_begin(&mut router).unwrap();
        let (_, _, ok) = rig.sandbox.atem(&["cred", "lock"]);
        assert!(ok);
        assert_eq!(
            link.resolved(&mut router, &rig, &asked.unlock_id),
            UnlockReason::Expired,
            "withdrawn"
        );
        assert_eq!(grant(&rig, &mut router, &mut keeper, &asked), "ended");
        locked.since
    };
    rig.stop_runtime();
    rig.stop_agent();
    rig.start_agent();
    rig.start_runtime();
    let mut router = Router::on(&rig.astation, rig.link);
    let mut keeper = Channel::open(&mut router, &rig, KEEPER);
    let locked = keeper.cred_when(&mut router, |cred| cred.cause == CredCause::Command);
    assert_eq!((locked.state, locked.since), (LockState::Locked, since));
    let (status, _, _) = rig.sandbox.atem(&["status"]);
    assert!(status.contains("(atem cred lock)"), "{status}");
    let asked = keeper.unlock_begin(&mut router).unwrap();
    assert_eq!(grant(&rig, &mut router, &mut keeper, &asked), "accepted");
    keeper.cred_when(&mut router, is(LockState::Unlocked));
}

/// An agent's session that runs the `atem` commands it is told, and ends
/// when it is told.
struct Agent {
    _frontend: support::Frontend,
    dir: PathBuf,
    asked: usize,
}

impl Agent {
    /// `first`: `hold_record`'s file: its first command, `atem cred get
    /// API_KEY`, runs at once, before the runtime knows which process the
    /// agent is; removed a second later.
    fn start(rig: &Rig, name: &str, first: Option<PathBuf>) -> Agent {
        let dir = rig.sandbox.dir.path().join(format!("{name}-out"));
        std::fs::create_dir_all(&dir).unwrap();
        let asked = usize::from(first.is_some());
        let mut start = String::new();
        if let Some(hold) = first {
            std::fs::write(&hold, "").unwrap();
            std::fs::write(dir.join("go-1"), "cred get API_KEY").unwrap();
            start = format!("(sleep 1; rm '{}') &\n", hold.display());
        }
        let script = rig.sandbox.script(
            name,
            &format!(
                "echo AGENT_READY
{start}n=1
while :; do
  while [ ! -e \"$OUT/go-$n\" ]; do
    [ -e \"$OUT/end\" ] && exit 0
    sleep 0.05
  done
  \"$ATEM_BIN\" $(cat \"$OUT/go-$n\") > \"$OUT/$n.out\" 2> \"$OUT/$n.err\" < /dev/null
  echo $? > \"$OUT/code\"
  mv \"$OUT/code\" \"$OUT/$n.code\"
  n=$((n+1))
done"
            ),
        );
        let station = rig.sandbox.config().join("station.json");
        let frontend = rig.sandbox.spawn(
            &["agent", "launch", "claude"],
            &rig.sandbox.home,
            &[
                ("CLAUDE_CLI_BIN", script.to_str().unwrap()),
                ("ATEM_BIN", support::atem_bin().to_str().unwrap()),
                ("OUT", dir.to_str().unwrap()),
                ("ATEM_TEST_CRED_STATION", station.to_str().unwrap()),
            ],
        );
        frontend.shows("AGENT_READY");
        Agent {
            _frontend: frontend,
            dir,
            asked,
        }
    }

    /// Runs `atem` with `args` (words without a space).
    fn runs(&mut self, args: &str) {
        self.asked += 1;
        let next = self.dir.join("next");
        std::fs::write(&next, args).unwrap();
        std::fs::rename(next, self.dir.join(format!("go-{}", self.asked))).unwrap();
    }

    /// The exit code, stdout and stderr of the last command.
    fn got(&self) -> (String, String, String) {
        let file = |what: &str| self.dir.join(format!("{}.{what}", self.asked));
        support::within("the agent's command", || file("code").exists());
        let text = |what| std::fs::read_to_string(file(what)).unwrap();
        (text("code").trim().to_string(), text("out"), text("err"))
    }

    fn end(&self) {
        std::fs::write(self.dir.join("end"), "").unwrap();
    }
}

/// `API_KEY` for every host, as the Station answers this one.
fn write_credentials(rig: &Rig) -> Books {
    let mut books = rig.books();
    books.commit(vec![put_value(&Scope::Global, "API_KEY", "sk-1")]);
    publish(rig, &books);
    books
}

/// What the Station holds from now on.
fn publish(rig: &Rig, books: &Books) {
    let station = rig.sandbox.config().join("station.json");
    let next = station.with_extension("next");
    std::fs::write(&next, books.doc().to_string()).unwrap();
    std::fs::rename(next, station).unwrap();
}

/// On a locked host an agent's `atem cred get` asks for its session, even
/// as the agent's first command, before its worker said which process it
/// is. A grant opens the keys for that session alone: another session asks
/// for its own, by `atem cred unlock` too, and once the owner denied it,
/// asks no more; `atem cred run` asks as `cred get` does, and starts its
/// command only after the grant; a command outside any session finds the
/// host locked. The session's end locks them.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_CRED_STATION, ATEM_TEST_PTY_FAULTS, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_sessions_read_opens_the_keys_for_it_alone() {
    let rig = locked_host(vec![KEEPER], false);
    write_credentials(&rig);
    let mut router = Router::on(&rig.astation, rig.link);
    let mut link = Link::default();
    let mut keeper = Channel::open(&mut router, &rig, KEEPER);

    let mut before: Vec<String> = Vec::new();
    // The unlock a session opened next: its request, and which session.
    let mut asks = |router: &mut Router, keeper: &mut Channel| {
        let seen: Vec<&str> = before.iter().map(String::as_str).collect();
        let hint = link.open_for(router, &rig, KEEPER, &seen);
        before.push(hint.key().id.clone());
        let asked = UnlockPending::from_data(&keeper.get(router, &rig, &hint)).unwrap();
        let AskedBy::Session { session_id } = asked.ask.by.clone() else {
            panic!("{:?}", asked.ask)
        };
        (asked, session_id)
    };

    let mut first = Agent::start(&rig, "first", Some(rig.faults().join("hold_record")));
    let (asked, session_id) = asks(&mut router, &mut keeper);
    assert_eq!(rig.sandbox.list()[0][0], session_id);
    assert_eq!(grant(&rig, &mut router, &mut keeper, &asked), "accepted");
    let (code, out, err) = first.got();
    assert_eq!((code.as_str(), out.as_str()), ("0", "sk-1"), "{err}");
    let sessions = vec![session_id.clone()];
    let for_first = LockState::Session { sessions };
    let open = keeper.cred_when(&mut router, is(for_first.clone()));
    assert_eq!(why(&open), (CredCause::Grant, Some(KEEPER), 1));
    first.runs("cred unlock");
    let (code, out, err) = first.got();
    assert_eq!(code, "0", "{out}{err}");
    let only = format!("Already unlocked for session {session_id} only");
    assert!(out.contains(&only), "{out}");
    assert!(
        out.contains("run `atem cred unlock` in a terminal outside a session"),
        "{out}"
    );

    let mut second = Agent::start(&rig, "second", None);
    second.runs("cred unlock");
    let (asked, second_session) = asks(&mut router, &mut keeper);
    assert_ne!(second_session, session_id);
    let denied = keeper.answer(&mut router, &asked.unlock_id, &Custodian::deny(false));
    assert_eq!(denied, "accepted");
    let (code, out, err) = second.got();
    assert_eq!(code, "1", "{out}{err}");
    let started = rig.sandbox.dir.path().join("started");
    let run = format!("cred run API_KEY -- touch {}", started.display());
    for command in ["cred get API_KEY", &run] {
        second.runs(command);
        let (code, out, err) = second.got();
        assert_eq!((code.as_str(), out.as_str()), ("4", ""), "{err}");
        assert!(
            err.contains("the owner denied an unlock for this session"),
            "{err}"
        );
    }

    let mut third = Agent::start(&rig, "third", None);
    third.runs(&run);
    let (asked, _) = asks(&mut router, &mut keeper);
    assert!(!started.exists(), "nothing starts before the grant");
    assert_eq!(grant(&rig, &mut router, &mut keeper, &asked), "accepted");
    let (code, out, err) = third.got();
    assert_eq!((code.as_str(), out.as_str()), ("0", ""), "{err}");
    assert!(started.exists());
    third.end();
    keeper.cred_when(&mut router, is(for_first));

    let station = rig.sandbox.config().join("station.json");
    let outside = std::process::Command::new(support::atem_bin())
        .args(["cred", "get", "API_KEY"])
        .env_clear()
        .envs(rig.sandbox.env())
        .env("ATEM_TEST_CRED_STATION", &station)
        .current_dir(&rig.sandbox.home)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&outside.stderr);
    assert_eq!(outside.status.code(), Some(4), "{err}");
    assert!(err.contains("open for other sessions only"), "{err}");

    first.end();
    let locked = keeper.cred_when(&mut router, is(LockState::Locked));
    assert_eq!(why(&locked), (CredCause::SessionEnd, None, 1));
    second.end();
}

/// The next entry of the list, which has `hosts` in the group `dialf`,
/// committed by the host. The group's id.
fn put_in_group(rig: &mut Rig, hosts: &[&str]) -> String {
    let group = rig.log.set_group("dialf", hosts, false);
    let entry = rig.log.wire().pop().unwrap();
    let carried = rig.carry(vec![entry]);
    assert!(carried.starts_with("Committed"), "{carried}");
    group
}

/// The approval tests' fake Claude in a session, which reads what it is
/// prompted with and runs commands as its children.
struct FakeClaude {
    _frontend: support::Frontend,
    dir: PathBuf,
    asked: usize,
}

impl FakeClaude {
    fn start(rig: &Rig) -> FakeClaude {
        let dir = rig.sandbox.dir.path().join("fake");
        std::fs::create_dir_all(&dir).unwrap();
        let script = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/approvals/fake-agent.py");
        let station = rig.sandbox.config().join("station.json");
        let frontend = rig.sandbox.spawn(
            &["agent", "launch", "claude"],
            &rig.sandbox.home,
            &[
                ("CLAUDE_CLI_BIN", script.to_str().unwrap()),
                ("FAKE_DIR", dir.to_str().unwrap()),
                ("ATEM_TEST_CRED_STATION", station.to_str().unwrap()),
            ],
        );
        // The agent runs a moment before the runtime lists its session.
        support::within("the fake agent", || {
            dir.join("events").exists() && !rig.sandbox.list().is_empty()
        });
        FakeClaude {
            _frontend: frontend,
            dir,
            asked: 0,
        }
    }

    /// `atem ARGS` by the agent's child: its exit code, stdout and stderr.
    fn runs(&mut self, args: &[&str]) -> (i64, String, String) {
        self.asked += 1;
        let file = |what: &str| self.dir.join(format!("run-{}.{what}", self.asked));
        let bin = support::atem_bin();
        let argv: Vec<&str> = [bin.to_str().unwrap()]
            .into_iter()
            .chain(args.iter().copied())
            .collect();
        std::fs::write(file("tmp"), json!({ "argv": argv }).to_string()).unwrap();
        std::fs::rename(file("tmp"), file("json")).unwrap();
        support::within("the agent's command", || file("out").exists());
        let got: Value = serde_json::from_slice(&std::fs::read(file("out")).unwrap()).unwrap();
        let text = |what: &str| got[what].as_str().unwrap().to_string();
        (
            got["code"].as_i64().unwrap(),
            text("stdout"),
            text("stderr"),
        )
    }

    /// Waits for `line` as Atem's own in what the agent was prompted with,
    /// then ends that turn.
    fn reads(&self, line: &str) {
        let input = self.dir.join("input");
        let line = format!("] {line}\n[atem ");
        support::within(&line, || {
            std::fs::read_to_string(&input).is_ok_and(|text| text.contains(&line))
        });
        std::fs::write(self.dir.join("complete"), "").unwrap();
    }
}

/// An agent asks for a credential it can't use. Every custodian is hinted;
/// one reads the request on its channel, writes the credential for the
/// session and answers. The host reads it again, the agent gets one line,
/// and the credential is there for it. A denial is told the same way, and
/// ends that session's asking for the credential, whichever word means it: by
/// its service or its App ID nobody is asked again, nor for an unlock when
/// the host is locked. The runtime's log says neither what was asked for nor
/// why.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_CRED_STATION, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_custodian_answers_an_agents_request() {
    const WHY: &str = "Run the audio test";
    const APP_ID: &str = "0123456789abcdef0123456789abcdef";
    let mut rig = locked_host(vec![KEEPER], false);
    let mut books = write_credentials(&rig);
    let there = Scope::host("dev-other").unwrap();
    // A scope this host has the key of, and no session of it.
    let their_repo = Scope::repo("github.com/agora-build/other").unwrap();
    books.commit(vec![
        put_value(&there, "FISH_KEY", "sk-elsewhere"),
        put_connection(&their_repo, "Agora:prod", &[("app_id", APP_ID)], &[]),
    ]);
    publish(&rig, &books);
    // The runtime reads that Station too.
    rig.restart_runtime();
    let mut router = Router::on(&rig.astation, rig.link);
    let mut link = Link::default();
    let mut keeper = Channel::open(&mut router, &rig, KEEPER);
    let asked = keeper.unlock_begin(&mut router).unwrap();
    assert_eq!(grant(&rig, &mut router, &mut keeper, &asked), "accepted");
    keeper.cred_when(&mut router, is(LockState::Unlocked));

    let mut agent = FakeClaude::start(&rig);
    let session = rig.sandbox.list()[0][0].clone();
    let (code, _, err) = agent.runs(&["cred", "get", "FISH_KEY"]);
    assert_eq!(code, 3, "{err}");
    let (code, out, err) = agent.runs(&["cred", "request", "NO_KEY", "--why", WHY]);
    assert_eq!((code, out.as_str()), (2, ""), "{err}");
    let (code, out, err) = agent.runs(&["cred", "request", "FISH_KEY", "--why", WHY]);
    assert_eq!((code, err.as_str()), (0, ""), "{out}");
    let id = out.trim().to_string();
    let again = agent.runs(&["cred", "request", "fish_key", "--why", "Again"]);
    assert_eq!(again, (0, out, String::new()), "the open one");

    let hint = link.until(&mut router, &rig, "the request's hints", |link| {
        let to = |device: &str| {
            let mine = |h: &&atem_client::push::CredRequestHint| {
                matches!(h.state(), CredRequestHintState::Open { device_id, .. } if device_id == device)
            };
            link.cred_requests.iter().find(mine).cloned()
        };
        to(MAC).and(to(KEEPER))
    });
    let sealed = hint
        .open(&rig.log.keys, &enc(KEEPER), KEEPER)
        .expect("the keeper's own");
    assert_eq!((&hint.key().id, &sealed.request_id), (&id, &id));
    let open = keeper.cred_requests(&mut router);
    assert_eq!(open, std::slice::from_ref(&sealed));
    assert_eq!(
        (sealed.reference.as_str(), sealed.why.as_str()),
        ("FISH_KEY", WHY)
    );
    assert_eq!(sealed.session_id.as_ref(), Some(&session));

    let here = Scope::host(HOST).unwrap();
    let kept = for_sessions(put_value(&here, "FISH_KEY", "sk-fish"), &[&session]);
    books.commit(vec![kept]);
    publish(&rig, &books);
    let fetches = || {
        let log = rig.sandbox.config().join("station.json.fetches");
        let text = std::fs::read_to_string(log).unwrap();
        text.lines().filter(|l| l.starts_with("row ")).count()
    };
    let before = fetches();
    let answered = keeper.cred_answer(&mut router, &id, CredAnswer::Session);
    assert_eq!(answered, CredAnswerOutcome::Recorded);
    let late = keeper.cred_answer(&mut router, &id, CredAnswer::Denied);
    assert_eq!(late, CredAnswerOutcome::Ended);
    // The list's row and its own, with no command running.
    support::within("the host's read", || fetches() >= before + 2);
    agent.reads("FISH_KEY: approved for this session");
    let (code, out, err) = agent.runs(&["cred", "list", "FISH_KEY"]);
    assert_eq!(code, 0, "{err}");
    let row: Vec<&str> = out.lines().nth(1).unwrap().split_whitespace().collect();
    assert_eq!(row, ["FISH_KEY", "-", "host", "dev-other", "yes"]);
    let (code, out, err) = agent.runs(&["cred", "get", "FISH_KEY"]);
    assert_eq!((code, out.as_str()), (0, "sk-fish"), "{err}");

    let (code, out, err) = agent.runs(&["cred", "request", "Agora", "--why", WHY]);
    assert_eq!(code, 0, "{err}");
    let second = out.trim().to_string();
    for word in ["Agora:prod", APP_ID] {
        let again = agent.runs(&["cred", "request", word, "--why", WHY]);
        assert_eq!(
            again,
            (0, out.clone(), String::new()),
            "{word}: the open one"
        );
    }
    let denied = keeper.cred_answer(&mut router, &second, CredAnswer::Denied);
    assert_eq!(denied, CredAnswerOutcome::Recorded);
    agent.reads("Agora:prod: denied");
    let mut refused = |args: &[&str]| {
        let (code, out, err) = agent.runs(args);
        assert_eq!((code, out.as_str()), (3, ""), "{args:?}: {err}");
        assert!(err.contains("Denied: "), "{args:?}: {err}");
    };
    for word in ["Agora:prod", "Agora", APP_ID] {
        refused(&["cred", "request", word, "--why", WHY]);
    }
    refused(&["cred", "get", "Agora"]);
    assert!(keeper.cred_requests(&mut router).is_empty());
    for (request, reason) in [
        (&id, CredRequestReason::Approved),
        (&second, CredRequestReason::Denied),
    ] {
        let resolved = link.until(&mut router, &rig, "the resolved hint", |link| {
            link.cred_requests.iter().find_map(|h| match h.state() {
                CredRequestHintState::Resolved { reason, .. } if h.key().id == *request => {
                    Some(*reason)
                }
                _ => None,
            })
        });
        assert_eq!(resolved, reason);
    }

    let (_, err, locked) = rig.sandbox.atem(&["cred", "lock"]);
    assert!(locked, "{err}");
    keeper.cred_when(&mut router, is(LockState::Locked));
    let unlocks = link.hints.len();
    refused(&["cred", "get", "agora:prod"]);
    refused(&["cred", "run", "Agora:prod", "--", "true"]);
    link.pump(&mut router, &rig, Duration::from_millis(300));
    assert_eq!(link.hints.len(), unlocks, "no unlock was asked for");

    let log = rig.runtime_log();
    assert!(log.contains(&format!("cred request {id}: answered (session)")));
    for secret in ["FISH_KEY", "Agora", APP_ID, WHY] {
        assert!(!log.contains(secret), "{secret}");
    }
}

/// A host that reads its own removal in the device list locks, whatever
/// unlocked it, then deletes its keys, those of its channels included, and
/// all it stores of memory and skills, from the agents' files too; `atem
/// status` says why. One that leaves a group deletes only that group's.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_MEMBERSHIP_FAULTS, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_removed_host_deletes_its_keys_and_its_memory() {
    let mut rig = locked_host(vec![KEEPER], false);
    {
        let mut router = Router::on(&rig.astation, rig.link);
        let mut keeper = Channel::open(&mut router, &rig, KEEPER);
        keeper.cred_when(&mut router, is(LockState::Locked));
        let asked = keeper.unlock_begin(&mut router).unwrap();
        assert_eq!(grant(&rig, &mut router, &mut keeper, &asked), "accepted");
        keeper.cred_when(&mut router, is(LockState::Unlocked));
    }
    let cred = support::profile::CredPaths::in_dir(&rig.sandbox.config());
    assert!(cred.device_keys_sealed.exists());
    let pairing = rig.sandbox.config().join("pairing");
    assert!(pairing.join("host_channel_key").exists());
    std::fs::create_dir_all(rig.sandbox.home.join(".claude")).unwrap();
    let group = put_in_group(&mut rig, &[HOST]);
    for fact in ["Release on Tuesdays", "The fan is loud"] {
        let add = ["memory", "add", fact, "--scope", "global"];
        let (_, said, done) = rig.sandbox.atem(&add);
        assert!(done, "{fact}: {said}");
    }
    // The first is the group's: the sandbox's own id isn't the list's, so
    // its commands are in no group.
    let store = rusqlite::Connection::open(rig.sandbox.config().join("knowledge.db")).unwrap();
    let of_group = "UPDATE memories SET scope = 'group', scope_id = ?1 WHERE content LIKE 'Rel%'";
    assert_eq!(store.execute(of_group, [&group]).unwrap(), 1);
    drop(store);
    rig.sandbox.atem(&["sync"]);
    let facts = |rig: &Rig| {
        let (list, _, _) = rig.sandbox.atem(&["memory", "list", "--all"]);
        ["Release on Tuesdays", "The fan is loud"].map(|fact| list.contains(fact))
    };
    assert_eq!(facts(&rig), [true, true]);
    put_in_group(&mut rig, &[]);
    support::within("the group's fact deleted", || facts(&rig) == [false, true]);
    let claudes = rig.sandbox.home.join(".claude/CLAUDE.md");
    let claudes = || std::fs::read_to_string(&claudes).unwrap();
    assert!(claudes().contains("The fan is loud"));
    let removal = Action::RemoveHost {
        host_id: HOST.into(),
    };
    let removal = rig.log.append(MAC, removal);
    let carried = rig.carry(vec![removal]);
    assert!(carried.starts_with("Committed"), "{carried}");
    support::within("the removed host's keys deleted", || {
        !cred.device_keys_sealed.exists()
            && !cred.unlock_auth_key.exists()
            && !pairing.join("host_channel_key").exists()
    });
    support::within("its memory deleted", || facts(&rig) == [false, false]);
    support::within("the agents' files cleaned", || {
        !claudes().contains("The fan is loud")
    });
    // The keys values are sealed to for this host: the file stays, with
    // their ids alone (a missing file would be answered with a new key).
    support::within("the removed host's sealing keys erased", || {
        let file = std::fs::read_to_string(pairing.join("host_enc_key")).unwrap_or_default();
        !file.contains("secret")
    });
    agent_stops(&rig);
    rig.serve_until("atem status saying why", |rig| {
        let (status, _, _) = rig.sandbox.atem(&["status"]);
        status.contains("(removed, or refused by the Station)")
    });
}
