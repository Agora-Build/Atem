//! Unlock custody's plumbing in the real runtime (#234, the custody plan's
//! row 7), behind its debug-only gate (`ATEM_TEST_HOST_FEATURES=host.unlock`)
//! on a verified host with a pinned device list and no delegated opt-in
//! (agent hosting off): the local link's proxied route proof through
//! Astation's `:8080` (the fake Station requires it), the delegated clock,
//! the Station link's device-list fetch and custody puts without the control
//! feeds, answered by the fake Station's custody slots (tests/support/
//! station.rs, the shared core's reference store); the same on a routed
//! relay link and beside delegated work; and, with the gate off or no list
//! pinned, none of it. The copies are the rotation driver's (row 9), sealed
//! by the real cred agent (row 8), unlocked on the host's profile
//! (tests/support/custody.rs; row 7's stand-in hook `ATEM_TEST_CUSTODY_PUTS`
//! is gone). The host's state is read from the debug state dump and its
//! store; its monotonic clock is moved on the debug host clock, never by
//! waiting.
#![cfg(target_os = "linux")]
mod support;

use serde_json::json;
use std::time::{Duration, Instant};
use support::astation::{ASTATION, Event};
use support::custody::{Rig, Setup, Via};
use support::delegated::WAIT;
use support::r9log::MAC;
use support::station::HOST_NATIVE_MAIL;
use support::within;

/// Rows of `sql` (a count) in `db`.
fn count(db: &rusqlite::Connection, sql: &str) -> i64 {
    db.query_row(sql, [], |r| r.get(0)).unwrap()
}

/// The Station's list grows by a native member; announced, and served
/// until the host's own fetch brought its list there.
fn grow_and_fetch(rig: &mut Rig) {
    rig.log.add_native("dev-tablet", &["view"]);
    rig.announce_and_fetch();
}

/// The Station's list grows by a native member and is announced now (the
/// host fetches it only where its Station link runs).
fn grow_and_announce(rig: &mut Rig) {
    rig.log.add_native("dev-tablet", &["view"]);
    rig.station().set_log(&rig.log);
    rig.heads();
}

/// The Station challenges the host's local link (it requires the proxied
/// proof) and the link's next round trip shows what the host answered:
/// here, that it answered nothing.
#[track_caller]
fn challenge_unanswered(rig: &Rig) {
    let atem_id = support::station::atem_id(&rig.sandbox.config());
    rig.station().require_proof(ASTATION, &atem_id);
    rig.station().serve(rig.link);
    // The challenge went before this round trip: anything the host would
    // have answered is on the link before its reply.
    round_trip(rig);
    rig.station().serve(rig.link);
    assert!(rig.station().proofs().is_empty(), "no proof");
    within("the ignored challenge's line", || {
        rig.runtime_log()
            .contains("a host_challenge on a link that isn't a relay identity link was ignored")
    });
}

/// A round trip on the host's link: a session `hello` the host must answer
/// (an r9 host refuses it, `unsupported_version`), sent again each second
/// until its answer comes back. Whatever the host sent for an earlier
/// message on the link came before that answer.
#[track_caller]
fn round_trip(rig: &Rig) {
    let deadline = Instant::now() + WAIT;
    loop {
        let id = uuid::Uuid::new_v4().to_string();
        let hello = json!({"type": "session",
            "data": {"v": 1, "op": "hello", "id": id, "revision": 8}});
        rig.astation.send(rig.link, hello.to_string());
        let answered = Instant::now() + Duration::from_secs(1);
        while let Ok(event) = rig
            .astation
            .events
            .recv_timeout(answered.saturating_duration_since(Instant::now()))
        {
            if let Event::Message(link, reply) = event
                && link == rig.link
                && reply["type"] == "session"
                && reply["data"]["re"] == id.as_str()
            {
                return;
            }
        }
        assert!(
            Instant::now() < deadline,
            "the host never answered a hello\n{}",
            rig.runtime_log()
        );
    }
}

/// The custody plan's row 7, on Astation's local link with the gate on and
/// no delegated opt-in: the host answers the Station's challenge Astation's
/// proxy forwards with a proxy-kind proof (a): the fake Station's verifier
/// of that kind takes it. Its Station link runs for custody alone (c): at a
/// `heads` naming a newer list head it fetches the list, then the rotation
/// driver's first copy goes as `custody_put` and the fake Station's slot
/// answers `stored`. No `control_sync` or `control_ack` goes, for the feed
/// the `heads` name included. The delegated clock is built (b): the store
/// holds its row and no control table.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES and ATEM_TEST_STATE_DUMP hooks"
)]
fn custody_runs_on_the_local_link_without_the_control_feeds() {
    let mut rig = Rig::start(Setup::custody(Via::Local));
    // (a) The proxied proof: verified by the Station, no announcement.
    rig.prove_local(&[]);
    let proofs = rig.station().proofs().to_vec();
    assert!(proofs.last().unwrap().verdict.is_ok(), "{proofs:?}");
    assert!(
        rig.station().host_features().is_empty(),
        "nothing announced"
    );
    // (c) The device list's part: fetched up to the announced head, then
    // the first rotation's copy put and stored.
    grow_and_fetch(&mut rig);
    rig.until_complete(1);
    assert_eq!(rig.outcomes(), ["stored"]);
    assert!(rig.slot(MAC).is_some());
    // Nothing of the control feeds: every call the host sent is the
    // fetch or a put (no `control_sync`, `control_ack` or mailbox call, for
    // the feed the `heads` name included), no feed state.
    let station = rig.dump()["station"].clone();
    assert_eq!(station["feeds"], false, "{station}");
    assert_eq!(station["custody"]["answered"], 1, "{station}");
    assert_eq!(rig.ops(), ["membership_fetch", "custody_put"]);
    // (b) The delegated clock, with agent hosting off: its row, and no
    // control table.
    let db = rig.db().expect("the host-work store, opened for custody");
    rig.serve_until("the clock's row", |_| {
        count(&db, "SELECT count(*) FROM clock") == 1
    });
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM sqlite_master WHERE name LIKE 'control%'"
        ),
        0
    );
    // `atem status` has no `Control feeds:` line: none runs.
    let (out, err, _) = rig.sandbox.atem(&["status"]);
    assert!(out.contains("Local agents:"), "{out}{err}");
    assert!(!out.contains("Control feeds:"), "{out}");
    let log = rig.runtime_log();
    assert!(log.contains("host.unlock on"), "{log}");
    assert!(log.contains("delegated host work: off"), "{log}");
    assert!(
        !log.contains("Station message(s) the reader refused"),
        "{log}"
    );
}

/// The custody plan's row 7(c) on a routed relay link (§R9.7b, no
/// Astation): the Station link runs for custody there too, a copy put and
/// stored.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES and ATEM_TEST_STATE_DUMP hooks"
)]
fn custody_puts_go_on_a_routed_link() {
    let mut rig = Rig::start(Setup::custody(Via::Routed));
    grow_and_fetch(&mut rig);
    rig.until_complete(1);
    assert_eq!(rig.outcomes(), ["stored"]);
    assert_eq!(rig.dump()["station"]["link"]["kind"], "routed");
    assert_eq!(rig.ops(), ["membership_fetch", "custody_put"]);
}

/// "Whether or not delegated work is opted in": beside `host.delegated`
/// with agent hosting on (the control feeds on, its Station link reading
/// the feed), the feed still syncs and the gate opens, and custody's puts
/// still go and are answered on the same link.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES and ATEM_TEST_STATE_DUMP hooks"
)]
fn custody_puts_go_beside_delegated_work() {
    let mut setup = Setup::custody(Via::Local);
    setup.hook = Some("host.delegated,host.unlock");
    setup.hosting = true;
    let rig = Rig::start(setup);
    rig.prove_local(&[HOST_NATIVE_MAIL]);
    rig.heads();
    rig.serve_until("the put answered and the feed read", |rig| {
        let station = rig.dump()["station"].clone();
        rig.outcomes().len() == 1 && station["feed"]["open"] == true && station["list_part"] == true
    });
    assert_eq!(rig.outcomes(), ["stored"]);
    assert_eq!(rig.dump()["station"]["feeds"], true);
    let ops = rig.ops();
    assert!(ops.iter().any(|op| op == "control_sync"), "{ops:?}");
    assert_eq!(ops.iter().filter(|op| *op == "custody_put").count(), 1);
    rig.until_complete(1);
}

/// The gate off (as in every release build until the cutover): on the same
/// host, with its cred agent unlocked, nothing of rows 7 and 9 runs. The
/// local link ignores the Station's forwarded challenge (no proof, as
/// before), no Station call goes (a `heads` naming a newer list head
/// fetches nothing), the bridge has no Station link, no host-work store or
/// delegated clock is made with agent hosting off, the agent is never
/// asked for a rotation, and `atem status` has no `Custody:` line.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_STATE_DUMP hook"
)]
fn with_the_gate_off_nothing_of_custody_runs() {
    let mut setup = Setup::custody(Via::Local);
    setup.hook = None;
    let mut rig = Rig::start(setup);
    nothing_of_custody(&mut rig);
}

/// What a host where custody doesn't run does on its local link: the
/// Station's forwarded challenge ignored, a `heads` naming a newer list head
/// fetching nothing, no Station link, no store, no rotation in the agent.
fn nothing_of_custody(rig: &mut Rig) {
    challenge_unanswered(rig);
    grow_and_announce(rig);
    round_trip(rig);
    rig.serve_for(500);
    assert!(rig.station().sent().is_empty(), "no Station call");
    assert!(rig.dump()["station"].is_null(), "no Station link");
    assert!(rig.db().is_none(), "no store, no clock");
    let status = rig.custody_status();
    assert!(status["rotation"].is_null(), "{status}");
    assert!(status["last_complete"].is_null(), "{status}");
    assert_eq!(rig.kid_of("device_keys.sealed.next"), None);
    assert_eq!(rig.status_custody(), None, "no Custody: line");
}

/// The gate on but no device list pinned: custody doesn't run (it is a
/// pinned host's): the local link has no route, so the Station's forwarded
/// challenge is ignored and nothing is proved; no Station call, link,
/// store or clock; no rotation.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES and ATEM_TEST_STATE_DUMP hooks"
)]
fn custody_needs_a_pinned_list() {
    let mut setup = Setup::custody(Via::Local);
    setup.pinned = false;
    let mut rig = Rig::start(setup);
    nothing_of_custody(&mut rig);
}

/// The custody plan's row 7(a), "re-evaluated when a list is pinned": a
/// local link that connected before its host pinned a list has no route,
/// so it ignores the Station's challenge; once the list is pinned (as a
/// verification does, mid-run) it reconnects once, and the new link
/// proves its route through Astation's proxy, the Station link runs and
/// the first rotation's copy is put and stored.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_FEATURES and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_local_link_from_before_a_pin_reconnects_once_and_proves() {
    let mut setup = Setup::custody(Via::Local);
    setup.pinned = false;
    let mut rig = Rig::start(setup);
    challenge_unanswered(&rig);
    let before = rig.link;
    rig.pin();
    within("the list opened", || {
        rig.runtime_log().contains("device list: opened at seq")
    });
    rig.link = rig.next_link(before);
    support::station::serve_until_verified(&rig.station, rig.link, &[]);
    rig.heads();
    rig.until_complete(1);
    assert_eq!(rig.outcomes(), ["stored"]);
    assert_eq!(rig.station().sent_on(before), Vec::<String>::new());
    let log = rig.runtime_log();
    assert_eq!(
        log.matches("local link reconnecting to prove its route through Astation's proxy")
            .count(),
        1,
        "{log}"
    );
}
