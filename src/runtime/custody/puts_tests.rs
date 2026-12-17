// Unlock custody's puts on the Station link (#234, the custody plan's row
// 7(c)): one put in flight per slot, answers matched by `request_id`, a
// fresh start on a new link generation, retirement after 35 s, at an
// identity change and at a suspension, and nothing put before the
// Station's `heads` on the link generation (plan ruling O20).
use super::*;
use crate::runtime::delegated::station::LinkKind;
use crate::session_protocol::membership::r9log::{MAC, TestLog, secret};
use atem_client::custody::Outcome;

const HOST: &str = "host-custody";
const PAD: &str = "dev-pad";

fn link(link_gen: u64, socket: u64) -> StationLink {
    StationLink {
        link_gen,
        socket,
        kind: LinkKind::Relay,
        origin: None,
    }
}

/// The list: the Mac, this host and a second custodian, the pad.
fn log() -> TestLog {
    let mut log = TestLog::genesis("acct-custody", &secret("custody puts astation"));
    log.add_host(HOST, 1, &secret("custody puts host"));
    log.add_native(PAD, &["manage", "view"]);
    log
}

/// This host's copy for `device` at `epoch`.
fn copy(log: &TestLog, device: &str, epoch: u64) -> CustodyObject {
    log.custody_copy(HOST, 1, &secret("custody puts host"), device, epoch)
}

fn slot(device: &str) -> Slot {
    Slot {
        host_id: HOST.into(),
        device_id: device.into(),
    }
}

/// The Station's answer to `put`: `outcome`, with the put's own object as
/// the slot's when the outcome carries one.
fn answer(put: &CustodyPut, outcome: Outcome) -> CustodyPutResult {
    let stored = outcome
        .carries_stored()
        .then(|| String::from_utf8(put.object_bytes().to_vec()).unwrap());
    CustodyPutResult::new(put.request_id.clone(), outcome, stored)
}

/// A client on link generation 1, its `heads` read, at 1 s.
fn client() -> CustodyPuts {
    let mut c = CustodyPuts::default();
    c.on_link(Some(&link(1, 1)));
    c.on_heads();
    c.tick(1_000);
    c
}

/// Plan ruling O20: a put on a link that proved no route gets no answer,
/// and goes again after the proof. Puts go only once the Station's `heads`
/// came on this link generation (it associated the link with this host,
/// as host senders' puts wait for one); none with no link, none on a new
/// generation until its own `heads`, none on a socket where this host's
/// identity moved, until a new socket's `heads`.
#[test]
fn puts_wait_for_the_stations_heads_on_each_link_generation() {
    let log = log();
    // The agent's sealing is idempotent (R32): one copy's bytes throughout.
    let epoch1 = copy(&log, MAC, 1);
    let mut c = CustodyPuts::default();
    c.put(&epoch1).unwrap();
    assert!(c.outgoing().is_empty(), "no link");
    c.on_heads();
    assert!(c.outgoing().is_empty(), "no link: a heads counts nothing");
    c.on_link(Some(&link(1, 1)));
    // A copy handed in with no link lapses as the link begins: the driver
    // seals only for a ready link.
    assert_eq!(c.take_lapsed(), [slot(MAC)]);
    c.put(&epoch1).unwrap();
    assert!(c.outgoing().is_empty(), "no heads yet");
    c.on_heads();
    let first = c.outgoing();
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].object().unwrap(), copy_of(&first[0]));
    // A new generation: the live put retired (its answer drained) and its
    // slot lapsed: the driver seals it again (`custody_seal_for`, plan
    // fix R32) and hands it in, put with a fresh id once the new
    // generation's own `heads` came.
    c.on_link(Some(&link(2, 1)));
    assert_eq!(c.take_lapsed(), [slot(MAC)]);
    assert!(c.take_lapsed().is_empty(), "taken once");
    assert!(!c.may_put(&slot(MAC)), "the new generation's heads first");
    c.put(&epoch1).unwrap();
    assert!(c.outgoing().is_empty(), "the new generation's heads first");
    c.on_heads();
    assert!(c.holds(&slot(MAC)));
    let second = c.outgoing();
    assert_eq!(second.len(), 1);
    assert_ne!(second[0].request_id, first[0].request_id);
    assert_eq!(second[0].object_bytes(), first[0].object_bytes());
    assert_eq!(
        c.on_result(&answer(&first[0], Outcome::Stored)),
        Answered::Drained
    );
    // The identity moved on the live socket: retired, lapsed, nothing more
    // there.
    c.on_identity_moved();
    assert_eq!(c.take_lapsed(), [slot(MAC)]);
    c.on_heads();
    assert!(!c.may_put(&slot(MAC)), "nothing on a moved socket");
    c.put(&epoch1).unwrap();
    assert!(c.outgoing().is_empty(), "nothing on a moved socket");
    c.on_link(Some(&link(3, 1)));
    assert_eq!(c.take_lapsed(), [slot(MAC)], "the unsent copy lapses too");
    c.on_heads();
    c.put(&epoch1).unwrap();
    assert!(c.outgoing().is_empty(), "the same socket: still moved");
    c.on_link(Some(&link(4, 2)));
    assert_eq!(c.take_lapsed(), [slot(MAC)]);
    c.put(&epoch1).unwrap();
    assert!(c.outgoing().is_empty(), "a new socket waits for its heads");
    c.on_heads();
    assert!(c.ready());
    assert_eq!(c.outgoing().len(), 1);
    // The link down: every put retired and lapsed, none until the next
    // link's heads.
    c.on_link(None);
    assert_eq!(c.take_lapsed(), [slot(MAC)]);
    c.on_heads();
    assert!(!c.ready());
    assert!(c.outgoing().is_empty());
    assert_eq!(c.dump()["live"], serde_json::json!([]));
}

/// The object a put carries, read back.
fn copy_of(put: &CustodyPut) -> CustodyObject {
    CustodyObject::parse(put.object_bytes()).unwrap()
}

/// One put in flight per slot: a newer copy for a slot with a put live
/// waits for that put's answer, then goes; another slot's goes at once.
/// An answer settles the copy it answers only (the newer one stays
/// wanted), and gives the put as sent with the Station's answer.
#[test]
fn one_put_in_flight_per_slot() {
    let log = log();
    let mut c = client();
    assert_eq!(c.put(&copy(&log, MAC, 1)).unwrap(), slot(MAC));
    let first = c.outgoing();
    assert_eq!(first.len(), 1);
    assert!(c.outgoing().is_empty(), "live: not put again");
    c.put(&copy(&log, MAC, 2)).unwrap();
    c.put(&copy(&log, PAD, 2)).unwrap();
    let pad = c.outgoing();
    assert_eq!(pad.len(), 1, "the pad's at once, the Mac's waits");
    assert_eq!(copy_of(&pad[0]).body().custodian.device_id, PAD);
    let result = answer(&first[0], Outcome::Stored);
    assert_eq!(
        c.on_result(&result),
        Answered::Put {
            slot: slot(MAC),
            put: first[0].clone(),
            result: result.clone(),
        }
    );
    let next = c.outgoing();
    assert_eq!(next.len(), 1);
    assert_eq!(copy_of(&next[0]).body().rotation.epoch, 2);
    // Answered: settled, nothing wanted for the Mac any more.
    assert!(matches!(
        c.on_result(&answer(&next[0], Outcome::Unchanged)),
        Answered::Put { .. }
    ));
    assert!(matches!(
        c.on_result(&answer(&pad[0], Outcome::CustodyConflict)),
        Answered::Put { .. }
    ));
    assert!(c.outgoing().is_empty(), "every copy answered");
    assert_eq!(c.dump()["wanted"], 0);
    assert_eq!(c.dump()["answered"], 3);
}

/// Answers by `request_id` only: one the host never sent is unsolicited,
/// one of a retired put (answered already, unanswered for 35 s, of an
/// earlier link generation, dropped) drained; neither moves anything.
#[test]
fn answers_match_their_put_by_request_id() {
    let log = log();
    let mut c = client();
    c.put(&copy(&log, MAC, 1)).unwrap();
    let put = c.outgoing().remove(0);
    let stranger = CustodyPutResult::new(
        crate::runtime::delegated::mailbox::fresh_request_id(),
        Outcome::Stored,
        Some(String::from_utf8(put.object_bytes().to_vec()).unwrap()),
    );
    assert_eq!(c.on_result(&stranger), Answered::Unsolicited);
    assert!(matches!(
        c.on_result(&answer(
            &put,
            Outcome::Refused(atem_client::custody::Code::NotACustodian)
        )),
        Answered::Put { .. }
    ));
    assert_eq!(
        c.on_result(&answer(&put, Outcome::Stored)),
        Answered::Drained,
        "answered already"
    );
    assert_eq!(c.dump()["unsolicited"], 1);
    assert_eq!(c.dump()["drained"], 1);
}

/// A put unanswered for 35 s is retired (its late answer drained) and its
/// slot lapses: the driver seals it again and hands it in, and it goes,
/// with a fresh id, at the link's next `heads`: a Station that answers
/// nothing (a link that proved no route, plan ruling O20) gets at most one
/// put per `heads`.
#[test]
fn an_unanswered_put_is_retired_after_35_s_and_goes_again_at_the_next_heads() {
    let log = log();
    let mut c = client();
    c.put(&copy(&log, MAC, 1)).unwrap();
    let first = c.outgoing().remove(0);
    c.tick(1_000 + 34_999);
    assert!(c.outgoing().is_empty(), "still live");
    assert!(c.take_lapsed().is_empty());
    assert!(c.holds(&slot(MAC)));
    c.tick(1_000 + 35_000);
    assert!(c.outgoing().is_empty(), "retired: nothing goes by itself");
    assert_eq!(c.dump()["timeouts"], 1);
    assert_eq!(c.take_lapsed(), [slot(MAC)]);
    assert!(!c.holds(&slot(MAC)));
    assert!(!c.may_put(&slot(MAC)), "waits for the next heads");
    assert!(c.ready(), "the link itself still may");
    c.put(&copy(&log, MAC, 1)).unwrap();
    assert!(
        c.outgoing().is_empty(),
        "handed in again: waits for the heads"
    );
    c.on_heads();
    assert!(c.holds(&slot(MAC)));
    let again = c.outgoing();
    assert_eq!(again.len(), 1);
    assert_ne!(again[0].request_id, first.request_id);
    assert_eq!(
        c.on_result(&answer(&first, Outcome::Stored)),
        Answered::Drained
    );
    assert!(matches!(
        c.on_result(&answer(&again[0], Outcome::Stored)),
        Answered::Put { .. }
    ));
}

/// The Station suspended this host's service (the delegated host-work
/// design III.5): every live put retired; on a relay or routed link
/// (`socket_ends`) nothing more is put on that socket, a new socket's
/// `heads` first; on Astation's local link (which stays) the copies go
/// again at the link's next `heads`.
#[test]
fn a_suspension_retires_every_put() {
    let log = log();
    let mut c = client();
    c.put(&copy(&log, MAC, 1)).unwrap();
    let put = c.outgoing().remove(0);
    c.on_suspended(false);
    assert_eq!(
        c.on_result(&answer(&put, Outcome::Stored)),
        Answered::Drained
    );
    assert_eq!(c.take_lapsed(), [slot(MAC)]);
    c.put(&copy(&log, MAC, 1)).unwrap();
    assert!(c.outgoing().is_empty());
    c.on_heads();
    assert_eq!(c.outgoing().len(), 1, "the local link's next heads");
    c.on_suspended(true);
    assert_eq!(c.take_lapsed(), [slot(MAC)]);
    c.on_heads();
    assert!(!c.ready(), "nothing more on that socket");
    c.put(&copy(&log, MAC, 1)).unwrap();
    assert!(c.outgoing().is_empty(), "nothing more on that socket");
    c.on_link(Some(&link(2, 2)));
    assert_eq!(c.take_lapsed(), [slot(MAC)], "the unsent copy lapses");
    c.put(&copy(&log, MAC, 1)).unwrap();
    c.on_heads();
    assert_eq!(c.outgoing().len(), 1, "a new socket");
}

/// A put the link didn't take goes again at the next `outgoing`, never as
/// retired (it was never sent, so no answer can carry its id).
#[test]
fn a_put_the_link_didnt_take_goes_again() {
    let log = log();
    let mut c = client();
    c.put(&copy(&log, MAC, 1)).unwrap();
    let put = c.outgoing().remove(0);
    c.unsent(&put.request_id);
    assert_eq!(
        c.on_result(&answer(&put, Outcome::Stored)),
        Answered::Unsolicited
    );
    assert_eq!(c.outgoing().len(), 1);
}

/// The driver's own: a slot dropped (its custodian left) or a rotation
/// abandoned (row 2's review I1: its request ids retired, so a late answer
/// can't raise a false alarm) puts nothing more, and their answers drain.
#[test]
fn a_dropped_slot_and_an_abandoned_rotation_drain_their_answers() {
    let log = log();
    let mut c = client();
    c.put(&copy(&log, MAC, 1)).unwrap();
    c.put(&copy(&log, PAD, 1)).unwrap();
    let puts = c.outgoing();
    assert_eq!(puts.len(), 2);
    c.drop_slot(&slot(PAD));
    assert!(!c.holds(&slot(PAD)));
    let pad = puts
        .iter()
        .find(|p| copy_of(p).body().custodian.device_id == PAD)
        .unwrap();
    assert_eq!(
        c.on_result(&answer(pad, Outcome::Stored)),
        Answered::Drained
    );
    c.abandon();
    let mac = puts
        .iter()
        .find(|p| copy_of(p).body().custodian.device_id == MAC)
        .unwrap();
    assert_eq!(
        c.on_result(&answer(mac, Outcome::Stored)),
        Answered::Drained
    );
    c.on_heads();
    assert!(c.outgoing().is_empty());
    assert!(c.take_lapsed().is_empty(), "nothing to seal again");
    assert_eq!(c.dump()["wanted"], 0);
}

/// Row 7's review, M2: a copy handed in again after its put went
/// unanswered for 35 s (the driver's own cadence) keeps waiting for the
/// link's next `heads`: at most one put per slot per `heads` on a link
/// that may not answer, never at once.
#[test]
fn a_copy_handed_in_again_after_a_retirement_waits_for_the_next_heads() {
    let log = log();
    let mut c = client();
    let epoch1 = copy(&log, MAC, 1);
    c.put(&epoch1).unwrap();
    assert_eq!(c.outgoing().len(), 1);
    c.tick(1_000 + 35_000);
    assert_eq!(c.take_lapsed(), [slot(MAC)]);
    c.put(&epoch1).unwrap();
    assert!(c.outgoing().is_empty(), "the same copy again: still waits");
    c.put(&copy(&log, MAC, 2)).unwrap();
    assert!(
        c.outgoing().is_empty(),
        "a newer copy for the slot: waits too"
    );
    // Another slot, never retired, goes at once.
    c.put(&copy(&log, PAD, 1)).unwrap();
    assert_eq!(c.outgoing().len(), 1);
    c.on_heads();
    let again = c.outgoing();
    assert_eq!(again.len(), 1);
    assert_eq!(copy_of(&again[0]).body().rotation.epoch, 2);
}

/// Row 7's review, M6: at most [`MAX_LIVE_CUSTODY_PUTS`] puts live on a
/// link generation, as rule 8 caps host senders' mailbox puts (host-work-v1
/// §11.5): the rest wait for an answer or a retirement, in slot order.
#[test]
fn live_puts_are_capped_per_link_generation() {
    let mut log = log();
    let devices: Vec<String> = (0..MAX_LIVE_CUSTODY_PUTS + 2)
        .map(|n| format!("dev-custodian-{n:02}"))
        .collect();
    for device in &devices {
        log.add_native(device, &["manage", "view"]);
    }
    let mut c = client();
    for device in &devices {
        c.put(&copy(&log, device, 1)).unwrap();
    }
    let first = c.outgoing();
    assert_eq!(first.len(), MAX_LIVE_CUSTODY_PUTS);
    assert!(c.outgoing().is_empty(), "the cap holds");
    // One answer frees one place.
    assert!(matches!(
        c.on_result(&answer(&first[0], Outcome::Stored)),
        Answered::Put { .. }
    ));
    assert_eq!(c.outgoing().len(), 1);
    // A new link generation: retired and lapsed (live and waiting alike),
    // handed in again, the cap again from its heads.
    c.on_link(Some(&link(2, 1)));
    assert_eq!(c.take_lapsed().len(), devices.len() - 1);
    for device in &devices[1..] {
        c.put(&copy(&log, device, 1)).unwrap();
    }
    c.on_heads();
    assert_eq!(c.outgoing().len(), MAX_LIVE_CUSTODY_PUTS);
}

/// The plan's fix R32: the client never puts a copy twice by itself. A
/// copy goes once; a put the link didn't take goes again at the next
/// `outgoing` (it was never sent); anything retired unanswered lapses to
/// the driver, which seals it again first.
#[test]
fn a_copy_is_put_once_and_a_retired_one_lapses_to_the_driver() {
    let log = log();
    let mut c = client();
    c.put(&copy(&log, MAC, 1)).unwrap();
    assert!(c.holds(&slot(MAC)));
    assert!(!c.may_put(&slot(MAC)), "a copy is held already");
    let first = c.outgoing();
    assert_eq!(first.len(), 1);
    assert_eq!(c.dump()["wanted"], 0, "sent: no longer wanted");
    assert!(!c.may_put(&slot(MAC)), "live");
    assert!(c.may_put(&slot(PAD)));
    c.tick(1_000 + 35_000);
    c.on_heads();
    assert!(c.outgoing().is_empty(), "never put again by itself");
    assert_eq!(c.take_lapsed(), [slot(MAC)]);
}
