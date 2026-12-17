//! Unlock custody's r9 carrier in the real runtime (#234, the custody
//! plan's row 11), behind its debug-only gate
//! (`ATEM_TEST_HOST_FEATURES=host.unlock`): a verified host with a pinned
//! device list whose first custody rotation completed (row 9's rig,
//! tests/support/custody.rs: the real cred agent, the fake Station's
//! custody slots, Astation's local link), its agent then locked, and `atem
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
//! link path only; the retry's two `unlock_id`s both resolved.
#![cfg(target_os = "linux")]
mod support;

use atem_client::push::UnlockReason;
use atem_client::session::unlock::{AnswerBody, Denied, DeniedCode, HeldKid, UnlockPending};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::json;
use support::custodian::{Channel, Cli, Custodian, Link, locked_host, wall_ms};
use support::custody::{HOST, OLD_KID};
use support::r9::{Router, client_ms};
use support::r9log::MAC;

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
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_custodians_grant_over_r9_ends_the_unlock() {
    let rig = locked_host(vec![KEEPER], false);
    let mut router = Router::on(&rig.astation, rig.link);
    let mut link = Link::default();
    let cli = Cli::start(&rig);
    let hint = link.open_for(&mut router, &rig, KEEPER, &[]);
    let unlock_id = hint.key().unlock_id.clone();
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
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn no_custody_then_a_grant_and_resends_get_their_first_outcome() {
    let rig = locked_host(vec![KEEPER], false);
    let mut router = Router::on(&rig.astation, rig.link);
    let mut link = Link::default();
    let cli = Cli::start(&rig);
    let mac_hint = link.open_for(&mut router, &rig, MAC, &[]);
    let unlock_id = mac_hint.key().unlock_id.clone();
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
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn the_owners_denial_ends_the_unlock() {
    let rig = locked_host(vec![], false);
    let mut router = Router::on(&rig.astation, rig.link);
    let mut link = Link::default();
    let cli = Cli::start(&rig);
    let hint = link.open_for(&mut router, &rig, MAC, &[]);
    let unlock_id = hint.key().unlock_id.clone();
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
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn automatic_refusals_only_until_it_expires() {
    let rig = locked_host(vec![KEEPER], false);
    let mut router = Router::on(&rig.astation, rig.link);
    let mut link = Link::default();
    let cli = Cli::start(&rig);
    let hint = link.open_for(&mut router, &rig, KEEPER, &[]);
    let unlock_id = hint.key().unlock_id.clone();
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
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_MEMBERSHIP_FAULTS, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_custodian_promoted_mid_unlock_is_hinted_and_asked() {
    let mut rig = locked_host(vec![], false);
    let cli = Cli::start(&rig);
    let first = {
        let mut router = Router::on(&rig.astation, rig.link);
        let mut link = Link::default();
        link.open_for(&mut router, &rig, MAC, &[])
    };
    let unlock_id = first.key().unlock_id.clone();
    let entry = rig.log.add_native(PHONE, &["control", "manage", "view"]);
    let carried = rig.carry(vec![entry]);
    assert!(carried.starts_with("Committed"), "{carried}");
    let mut router = Router::on(&rig.astation, rig.link);
    let mut link = Link::default();
    let hint = link.open_for(&mut router, &rig, PHONE, &[]);
    assert_eq!(hint.key().unlock_id, unlock_id);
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
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_MEMBERSHIP_FAULTS, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn forbidden_and_stale_target() {
    let mut rig = locked_host(vec![], false);
    let entry = rig.log.add_native(PHONE, &["control", "view"]);
    rig.carry(vec![entry]);
    let cli = Cli::start(&rig);
    let mut router = Router::on(&rig.astation, rig.link);
    let mut link = Link::default();
    let hint = link.open_for(&mut router, &rig, MAC, &[]);
    let unlock_id = hint.key().unlock_id.clone();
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
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn both_paths_at_once_the_first_grant_wins() {
    let rig = locked_host(vec![KEEPER], true);
    let mut router = Router::on(&rig.astation, rig.link);
    let mut link = Link::default();
    let cli = Cli::start(&rig);
    let hint = link.open_for(&mut router, &rig, KEEPER, &[]);
    let unlock_id = hint.key().unlock_id.clone();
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

/// A frozen device list (a conflicting entry carried): push is suppressed,
/// so no hint goes and the command says so; the Astation link, the paired
/// Astation a custodian, carries the unlock alone, and the Mac's grant on
/// it unlocks (the agent judges at the last committed head).
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_MEMBERSHIP_FAULTS, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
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
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn the_retrys_two_unlock_ids_are_both_resolved() {
    let rig = locked_host(vec![KEEPER], false);
    let mut router = Router::on(&rig.astation, rig.link);
    let mut link = Link::default();
    let cli = Cli::start(&rig);
    let first = link.open_for(&mut router, &rig, KEEPER, &[]);
    let first_id = first.key().unlock_id.clone();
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
    let retry_id = retry.key().unlock_id.clone();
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
