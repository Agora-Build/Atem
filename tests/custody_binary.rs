//! Unlock custody's rotation driver in the real runtime (#234, the custody
//! plan's row 9; in every build since the cutover, row 13), with the real
//! cred agent (row 8) unlocked on a verified host with a pinned device
//! list, against the fake Station's custody slots (the shared core's
//! reference store):
//! the first rotation through the relay link with Astation in the room
//! and the route proof required (a paired host's only link since the
//! owner's decision of 2026-12-20), and on a routed relay link; a lost answer, then
//! `unchanged`; the 24-hour keep-alive on `D`; a Station restored from a
//! backup; a restored `cred/state.json` (`custody_superseded`, then the
//! next epoch); a forged copy (the alarm, and no copies after it); a
//! demotion and a removal (a rotation at once, the previous sealed file
//! deleted); a Recovery Kit manager becoming a custodian on the host's
//! clock (the Station's `not_a_custodian`, excused after a fresh fetch);
//! the runtime killed at each crash point (the agent's live rotation taken
//! up and finished); a frozen list (no copies). `atem status`'s `Custody:`
//! line at each step. And `atem pair` itself (row 12) through the real
//! binary on an unpaired profile, the fake Astation running the ceremony:
//! fresh device keys (an earlier pairing's key files retired, its custody
//! alarm cleared), no escrow, and the CLI's wait for the first rotation,
//! complete or custody pending. The host's clocks are the debug host
//! clock, moved by the tests.
#![cfg(target_os = "linux")]
mod support;

use serde_json::Value;
use support::astation::{ASTATION, Ceremony, Event};
use support::custody::{ACCOUNT, DAY, HOST, OLD_KID, PUT_DEADLINE, Rig, Setup, Via};
use support::r9log::MAC;

const PAD: &str = "dev-pad";
const PHONE: &str = "dev-phone";
const KIT: &str = "dev-kit";

/// The first rotation's run on a rig whose link is up: `heads`, the
/// rotation stored for every custodian and complete at epoch 1.
fn first_rotation(rig: &Rig) {
    rig.heads();
    rig.until_complete(1);
}

/// The custody plan's row 9 on the paired host's relay link (Astation in
/// the room), the route proof required (ruling O7: the first rotation
/// waits for the link's proof and the Station's `heads`): custody pending in `atem status`
/// until then (Astation's item 7); then the first rotation (`pairing`),
/// its `created_at` a reading of `D`, the Mac's copy taken from the
/// agent's `custody_seal_for`, signed with `host_channel_key`, put and
/// stored; the agent reads the answer done and completes: `.next` becomes
/// the current file (the Mac's copy opens its key), the old one `.prev`.
/// `atem status` then says who holds the key; nothing more is put.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn the_first_rotation_waits_for_the_proof_and_completes() {
    let rig = Rig::start(Setup::custody(Via::Astation));
    rig.serve_until("custody pending in atem status", |rig| {
        rig.status_custody()
            .is_some_and(|line| line.starts_with("pending: no custodian holds"))
    });
    rig.custody_line("waiting for the Station link", |l| {
        l.contains("waits for the Station link")
    });
    rig.prove(&[]);
    assert_eq!(rig.puts(), 0, "nothing before the Station's heads");
    let before = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    first_rotation(&rig);
    let copy = rig.slot(MAC).expect("the Mac's copy");
    let rotation = &copy.body().rotation;
    assert_eq!((rotation.host_trust_gen, rotation.epoch), (1, 1));
    assert_eq!(rotation.prev_storage_kid, None, "a first sealing");
    assert!(
        rotation.created_at >= before && rotation.created_at < before + 60_000,
        "a D reading"
    );
    assert_eq!(rig.outcomes(), ["stored"]);
    // One put (the host's control feed is read on the same link).
    let ops = rig.ops();
    assert_eq!(
        ops.iter().filter(|op| *op == "custody_put").count(),
        1,
        "{ops:?}"
    );
    // The current file is the rotation's, the old one `.prev`.
    assert_eq!(
        rig.kid_of("device_keys.sealed"),
        Some(rotation.storage_kid.clone())
    );
    assert_eq!(
        rig.kid_of("device_keys.sealed.prev").as_deref(),
        Some(OLD_KID)
    );
    assert_eq!(rig.kid_of("device_keys.sealed.next"), None);
    // The Mac's copy opens: the key the agent holds now.
    rig.open(MAC);
    rig.serve_until("atem status: sealed for the Mac", |rig| {
        rig.status_custody().as_deref() == Some("sealed for 1 custodian (epoch 1, generation 1)")
    });
    let lines = rig.custody_lines();
    assert!(
        lines.iter().any(|l| l.starts_with(
            "custody epoch 1 (generation 1) begun (pairing): copies sealed for dev-mac"
        )),
        "{lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l == "custody epoch 1 (generation 1) complete"),
        "{lines:?}"
    );
    rig.serve_for(1_000);
    assert_eq!(rig.puts(), 1, "nothing more is due");
}

/// The same on a routed relay link (§R9.7b, no Astation): the copies go on
/// the routed link.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn the_first_rotation_goes_on_a_routed_link() {
    let rig = Rig::start(Setup::custody(Via::Routed));
    first_rotation(&rig);
    assert_eq!(rig.dump()["station"]["link"]["kind"], "routed");
    assert_eq!(rig.outcomes(), ["stored"]);
}

/// A lost answer (the Station stored the copy, the host heard nothing):
/// the put is retired after 35 s, its slot lapses to the driver, which
/// takes the copy's bytes from `custody_seal_for` again (the same bytes:
/// the plan's fix R32) and puts it at the next `heads`, never before; the
/// Station answers `unchanged`, which the agent reads done.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_lost_answer_is_put_again_and_unchanged() {
    let rig = Rig::start(Setup::custody(Via::Routed));
    rig.station().lose_custody_results(1);
    rig.heads();
    rig.serve_until("the copy stored, its answer lost", |rig| {
        rig.outcomes().len() == 1
    });
    let stored = rig.slot(MAC).unwrap();
    assert_eq!(
        rig.custody_status()["rotation"]["done"],
        serde_json::json!([])
    );
    rig.clock.add_mono(PUT_DEADLINE);
    rig.serve_until("the put retired", |rig| {
        rig.dump()["station"]["custody"]["timeouts"] == 1
    });
    rig.serve_for(500);
    assert_eq!(rig.puts(), 1, "nothing put again before a heads");
    rig.heads();
    rig.until_complete(1);
    assert_eq!(rig.outcomes(), ["stored", "unchanged"]);
    assert_eq!(rig.slot(MAC).unwrap(), stored, "the same bytes");
}

/// The copy the Station holds for `device`, as its bytes.
fn slot_bytes(rig: &Rig, device: &str) -> Vec<u8> {
    rig.slot(device).expect("a copy").to_bytes()
}

fn slot_of(device: &str) -> atem_client::custody::Slot {
    atem_client::custody::Slot {
        host_id: HOST.into(),
        device_id: device.into(),
    }
}

/// The keep-alive (e2e-encryption.md "Old disk images: the time bound",
/// ruling O24): 24 hours of `D` after the last complete rotation's
/// `created_at`, an unlocked host rotates again (`keep_alive`), naming the
/// previous kid; before that, nothing. Then a Station restored from a
/// backup (its slot back at epoch 1): the next rotation, epoch 3, is
/// stored over it (the Station puts no bound on a put's epoch; the host's
/// own write log gives the epoch, never the Station).
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn the_keep_alive_rotates_daily_and_a_restored_station_takes_the_next_epoch() {
    let rig = Rig::start(Setup::custody(Via::Routed));
    first_rotation(&rig);
    let epoch1 = slot_bytes(&rig, MAC);
    let kid1 = rig.slot(MAC).unwrap().body().rotation.storage_kid.clone();
    rig.clock.advance(DAY - 60_000);
    rig.serve_for(1_000);
    assert_eq!(rig.puts(), 1, "within the day: nothing");
    rig.clock.advance(60_000);
    rig.until_complete(2);
    let copy = rig.slot(MAC).unwrap();
    assert_eq!(copy.body().rotation.epoch, 2);
    assert_eq!(copy.body().rotation.prev_storage_kid, Some(kid1));
    assert!(
        rig.custody_lines()
            .iter()
            .any(|l| l.starts_with("custody epoch 2 (generation 1) begun (keep_alive)")),
        "{:?}",
        rig.custody_lines()
    );
    // The Station restored from a backup: the Mac's slot back at epoch 1.
    rig.station().restore_custody(slot_of(MAC), epoch1);
    rig.a_day_later();
    rig.until_complete(3);
    assert_eq!(rig.slot(MAC).unwrap().body().rotation.epoch, 3);
    assert_eq!(rig.outcomes(), ["stored", "stored", "stored"]);
}

/// "The host's reading of the answers", the next epoch: the host's
/// `cred/state.json` (and the agent's floor beside it) restored from a
/// backup taken at epoch 1 while the Station holds epoch 3. The agent,
/// unlocked with the current file's key (the one the Mac's epoch-3 copy
/// opens), begins epoch 2 again; the Station answers
/// `custody_superseded` with its epoch-3 copy, which the agent reads as
/// its own (its `key_check` matches the current file's key): the next
/// epoch, 4, past it, stored. No alarm.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_restored_state_is_superseded_and_goes_on_past_the_stations_epoch() {
    let mut rig = Rig::start(Setup::custody(Via::Routed));
    first_rotation(&rig);
    let cred = rig.sandbox.config().join("cred");
    let backup: Vec<(String, Vec<u8>)> = ["state.json", "custody_floor"]
        .iter()
        .filter_map(|name| Some((name.to_string(), std::fs::read(cred.join(name)).ok()?)))
        .collect();
    assert_eq!(backup.len(), 2, "the state and its floor");
    rig.a_day_later();
    rig.until_complete(2);
    rig.a_day_later();
    rig.until_complete(3);
    let kid3 = rig.slot(MAC).unwrap().body().rotation.storage_kid.clone();
    let key3 = rig.open(MAC);
    assert_eq!(rig.kid_of("device_keys.sealed"), Some(kid3.clone()));
    // The agent stops; the state comes back from the backup; it starts
    // again and an unlock opens the current file.
    rig.stop_agent();
    for (name, bytes) in &backup {
        std::fs::write(cred.join(name), bytes).unwrap();
    }
    rig.start_agent();
    rig.unlock_with(&kid3, &key3);
    rig.until_complete(4);
    assert_eq!(rig.slot(MAC).unwrap().body().rotation.epoch, 4);
    let outcomes = rig.outcomes();
    assert_eq!(
        outcomes[outcomes.len() - 2..],
        ["custody_superseded".to_string(), "stored".to_string()],
        "{outcomes:?}"
    );
    assert!(
        rig.custody_lines()
            .iter()
            .any(|l| l.starts_with("custody epoch 2 abandoned")),
        "{:?}",
        rig.custody_lines()
    );
    assert!(rig.custody_status()["alarm"].is_null());
}

/// The alarm ("The host's reading of the answers", ruling O24; the owner's
/// decisions of 2026-12-16): a copy under this host's key that it never
/// wrote (a forgery at a higher epoch) at the Station; the next rotation's
/// put is answered `custody_superseded` with it, the agent reads
/// `never_written` and records the alarm: runtime.log and `atem status`
/// say to let running work finish, then `atem unpair`, then `atem pair`;
/// no copy is put in this generation any more, a keep-alive included.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_forged_copy_raises_the_alarm_and_stops_the_copies() {
    let mut rig = Rig::start(Setup::custody(Via::Routed));
    first_rotation(&rig);
    let forged = rig
        .log
        .custody_copy(HOST, 1, &support::custody::host_seed(), MAC, 9);
    rig.station().inject_custody(&forged.to_bytes());
    rig.a_day_later();
    rig.serve_until("the alarm", |rig| {
        rig.custody_status()["alarm"]["code"] == "never_written"
    });
    let alarm = "alarm (never_written): the Station holds a copy under this host's key that this host never wrote";
    rig.serve_until("the alarm's line", |rig| {
        rig.custody_lines().iter().any(|l| l.starts_with(alarm))
    });
    let line = rig.custody_line("the alarm", |l| l.starts_with(alarm));
    assert!(
        line.ends_with("let running work finish, then `atem unpair`, then `atem pair`"),
        "{line}"
    );
    let puts = rig.puts();
    rig.a_day_later();
    rig.serve_for(1_500);
    assert_eq!(rig.puts(), puts, "no copy after the alarm");
    assert_eq!(rig.custody_status()["last_complete"]["epoch"], 1);
    // Durable: the agent keeps it, so a restarted runtime says it too.
    rig.restart_runtime();
    rig.heads();
    rig.serve_until("the alarm after a restart", |rig| {
        rig.status_custody()
            .is_some_and(|line| line.starts_with(alarm))
    });
    rig.serve_for(1_000);
    assert_eq!(rig.puts(), puts, "still no copy");
}

/// The cred agent restarted in the middle of a rotation (its key, and so
/// the rotation, went with it; the Mac's copy was stored, its answer lost):
/// the agent comes back locked, nothing is put; after the unlock the driver
/// begins a rotation (the agent abandons the lost one), puts it past the
/// lost epoch (the Station's copy is below it: `stored`) and completes it;
/// the file the host started with is `.prev`.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn an_agent_restarted_mid_rotation_rotates_again_after_the_unlock() {
    let mut rig = Rig::start(Setup::custody(Via::Routed));
    rig.station().lose_custody_results(1);
    rig.heads();
    rig.serve_until("the copy stored, its answer lost", |rig| {
        rig.outcomes().len() == 1
    });
    let lost = rig.slot(MAC).unwrap().body().rotation.clone();
    rig.stop_agent();
    rig.start_agent();
    rig.serve_until("atem status: locked", |rig| {
        rig.status_custody()
            .is_some_and(|line| line.contains("locked: rotations wait for `atem cred unlock`"))
    });
    rig.serve_for(500);
    assert_eq!(rig.puts(), 1, "nothing put while locked");
    rig.unlock();
    rig.until_complete(2);
    let copy = rig.slot(MAC).unwrap();
    assert_eq!(copy.body().rotation.epoch, lost.epoch + 1);
    assert_eq!(rig.outcomes(), ["stored", "stored"]);
    assert_eq!(
        rig.kid_of("device_keys.sealed.prev").as_deref(),
        Some(OLD_KID)
    );
    assert_eq!(
        rig.kid_of("device_keys.sealed"),
        Some(copy.body().rotation.storage_kid.clone())
    );
}

/// A custodian demoted, then another removed ("The host's lifecycle",
/// "Removal or demotion"): the committed custodian set changes, so the
/// unlocked host rotates at once (`custodians`), sealing for those left
/// only; the Station deleted the left custodian's copy; at the
/// completion the previous sealed file, under a key the left one may
/// hold, is deleted.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_demotion_and_a_removal_rotate_at_once_and_delete_the_previous_file() {
    let mut setup = Setup::custody(Via::Routed);
    setup.managers = vec![PAD, PHONE];
    let mut rig = Rig::start(setup);
    first_rotation(&rig);
    assert_eq!(rig.outcomes().len(), 3, "the Mac, the pad and the phone");
    rig.log.set_native_roles(PAD, &["view"]);
    rig.announce_and_fetch();
    rig.until_complete(2);
    assert!(
        rig.slot(PAD).is_none(),
        "the Station deleted the pad's copy"
    );
    assert_eq!(rig.slot(MAC).unwrap().body().rotation.epoch, 2);
    assert_eq!(rig.slot(PHONE).unwrap().body().rotation.epoch, 2);
    assert_eq!(rig.kid_of("device_keys.sealed.prev"), None, "deleted");
    assert!(
        rig.custody_lines()
            .iter()
            .any(|l| l
                == "custody epoch 2 (generation 1) complete; the previous sealed file deleted"),
        "{:?}",
        rig.custody_lines()
    );
    rig.log.remove(PHONE);
    rig.announce_and_fetch();
    rig.until_complete(3);
    assert!(rig.slot(PHONE).is_none());
    assert_eq!(rig.kid_of("device_keys.sealed.prev"), None, "deleted");
    assert_eq!(
        rig.custody_status()["last_complete"]["custodians"],
        serde_json::json!([MAC])
    );
}

/// A Recovery Kit manager ("The host's lifecycle", "A kit-restored
/// manager"): its `recovery_add` takes effect 24 hours after the host saw
/// it, on the host's clock; then the committed custodian set changes and
/// the host rotates at once. The Station, whose own wait hasn't ended,
/// refuses its copy `not_a_custodian`; the host fetches again (the next
/// `heads`), puts it again, is refused again, and the rotation completes
/// without it.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_kit_manager_becomes_a_custodian_on_the_hosts_clock() {
    let mut rig = Rig::start(Setup::custody(Via::Routed));
    first_rotation(&rig);
    rig.log.recovery_add(KIT);
    rig.announce_and_fetch();
    rig.serve_for(1_000);
    assert_eq!(rig.puts(), 1, "pending on the host: no custodian yet");
    rig.a_day_later();
    rig.serve_until("the kit's copy refused", |rig| {
        rig.outcomes().iter().any(|o| o == "not_a_custodian")
    });
    rig.serve_for(500);
    let refused = rig
        .outcomes()
        .iter()
        .filter(|o| *o == "not_a_custodian")
        .count();
    assert_eq!(refused, 1, "put again only after a fresh fetch");
    rig.heads();
    rig.until_complete(2);
    assert_eq!(
        rig.outcomes()
            .iter()
            .filter(|o| *o == "not_a_custodian")
            .count(),
        2
    );
    assert!(
        rig.custody_lines()
            .iter()
            .any(|l| l.starts_with("custody epoch 2 (generation 1) complete; without dev-kit")),
        "{:?}",
        rig.custody_lines()
    );
}

/// The runtime SIGKILLed at each of its custody crash points (the cred
/// agent, another process, goes on: its state is the truth): started
/// again, the driver takes the agent's live rotation up at its first look
/// and finishes it (no other epoch begins): after the begin (no copy put
/// yet), after a put (its answer never read: put again, `unchanged`), and
/// before the completion (every custodian done).
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_PTY_FAULTS, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn the_runtime_killed_at_each_crash_point_finishes_the_agents_rotation() {
    for (point, outcomes) in [
        ("crash_after_custody_begin", vec!["stored"]),
        ("crash_after_custody_put", vec!["stored", "unchanged"]),
        ("crash_before_custody_complete", vec!["stored"]),
    ] {
        let mut rig = Rig::start(Setup::custody(Via::Routed));
        rig.arm(point);
        let hold = rig.faults().join("hold_crash");
        if point == "crash_after_custody_put" {
            // Held at the crash point until the put reached the Station
            // (the link's writer runs on), then killed.
            support::delegated::private(&hold, "");
        }
        rig.heads();
        if hold.exists() {
            rig.serve_until("the put stored", |rig| rig.outcomes().len() == 1);
            std::fs::remove_file(&hold).unwrap();
        }
        rig.restart_after_crash(point);
        rig.heads();
        rig.until_complete(1);
        assert_eq!(rig.outcomes(), outcomes, "{point}");
        assert_eq!(rig.custody_status()["highest"]["epoch"], 1, "{point}");
        let lines = rig.custody_lines();
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("custody epoch 1 (generation 1) taken up")),
            "{point}: {lines:?}"
        );
        assert_eq!(
            lines.iter().filter(|l| l.contains(" begun ")).count(),
            1,
            "{point}: no other rotation begun: {lines:?}"
        );
    }
}

/// A frozen device list (a conflicting entry carried: §R9.4): no copy is
/// written until it is reconciled ("The cred agent reads the list itself",
/// ruling O3), a keep-alive due included; `atem status` says why.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_MEMBERSHIP_FAULTS, ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_frozen_list_writes_no_copies() {
    let mut rig = Rig::start(Setup::custody(Via::Routed));
    first_rotation(&rig);
    let conflict = rig.log.conflicting_add("dev-other");
    let carried = rig.carry(vec![conflict]);
    assert!(carried.starts_with("Frozen"), "{carried}");
    rig.a_day_later();
    rig.serve_for(1_500);
    assert_eq!(rig.puts(), 1, "no copy on a frozen list");
    assert_eq!(rig.custody_status()["list"]["state"], "frozen");
    rig.custody_line("the list frozen", |l| {
        l.contains("the device list is frozen")
    });
}

/// Row 9's review, I1: `atem unpair` and `atem pair` while the agent stays
/// unlocked mid-rotation (the Station stored the generation-1 copy, its
/// answer lost). The new pairing pins the list at generation 2 (a new
/// `add_host`, a new `host_channel_key`) with the same device keys, and
/// leaves a plain `device_keys` file. The driver never takes the agent's
/// generation-1 rotation up: the new pairing's first rotation (`pairing`)
/// begins, superseding it, is stored and completes, and the plain file
/// goes.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_repair_mid_rotation_completes_the_new_pairings_first_rotation() {
    let mut rig = Rig::start(Setup::custody(Via::Routed));
    rig.station().lose_custody_results(1);
    rig.heads();
    rig.serve_until("generation 1's copy stored, its answer lost", |rig| {
        rig.outcomes().len() == 1
    });
    assert_eq!(rig.custody_status()["rotation"]["live"], true);
    // The re-pair: generation 2 pinned, a plain file beside the sealed one.
    let seed2 = support::r9log::secret("custody host, the second pairing");
    rig.log.add_host(HOST, 2, &seed2);
    rig.station().set_log(&rig.log);
    rig.write_plain_keys();
    let before = rig.link;
    support::r9::write_pin(&rig.sandbox.config(), &rig.log, HOST, 2, &seed2);
    rig.link = rig.next_link(before);
    rig.heads();
    rig.serve_until("the new pairing's first rotation complete", |rig| {
        let status = rig.custody_status();
        status["last_complete"]["host_trust_gen"] == 2 && status["pending"] == false
    });
    let copy = rig.slot(MAC).unwrap();
    assert_eq!(
        (
            copy.body().rotation.host_trust_gen,
            copy.body().rotation.epoch
        ),
        (2, 1)
    );
    assert!(!rig.plain_keys(), "the plain file goes");
    let begun = rig.begun();
    assert!(
        begun
            .last()
            .unwrap()
            .starts_with("custody epoch 1 (generation 2) begun (pairing)"),
        "{begun:?}"
    );
    assert!(
        rig.custody_lines()
            .iter()
            .any(|l| l
                .starts_with("custody epoch 1 of generation 1 (the cred agent still holds it)")),
        "{:?}",
        rig.custody_lines()
    );
}

/// Row 9's review, I2: on a fresh pairing (a plain `device_keys` file on
/// disk, no custody rotation yet), `atem status` says custody pending
/// whether the cred agent isn't running or runs locked.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn custody_pending_shows_with_the_agent_stopped_or_locked() {
    let mut setup = Setup::custody(Via::Routed);
    setup.agent = false;
    let mut rig = Rig::start(setup);
    rig.write_plain_keys();
    let pending = "pending: no custodian holds this host's storage key yet";
    rig.serve_until("pending, no agent", |rig| {
        rig.status_custody().is_some_and(|line| {
            line.starts_with(pending) && line.contains("the cred agent isn't running")
        })
    });
    // A locked agent (the plain file doesn't open: its start leaves it
    // locked).
    rig.start_agent();
    rig.serve_until("pending, the agent locked", |rig| {
        rig.status_custody().is_some_and(|line| {
            line.starts_with(pending) && line.contains("locked: rotations wait")
        })
    });
    assert_eq!(rig.custody_status()["unlocked"], false);
    rig.stop_agent();
    rig.serve_until("pending, the agent stopped again", |rig| {
        rig.status_custody().is_some_and(|line| {
            line.starts_with(pending) && line.contains("the cred agent isn't running")
        })
    });
    assert_eq!(rig.puts(), 0);
}

/// Row 9's review, R48: whether an unlock owes a rotation is the agent's
/// own `unlock_owed` (set at an unlock, cleared at a completion). A runtime
/// restart while unlocked with none owed starts none; an unlock while the
/// runtime is down, then its start, rotates exactly once (`unlock`), and a
/// restart after that rotates no more.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_runtime_restart_rotates_only_when_an_unlock_is_owed() {
    let mut rig = Rig::start(Setup::custody(Via::Routed));
    first_rotation(&rig);
    assert_eq!(rig.custody_status()["unlock_owed"], false);
    rig.restart_runtime();
    rig.heads();
    rig.serve_for(2_000);
    assert_eq!(rig.begun().len(), 1, "none owed: {:?}", rig.begun());
    assert_eq!(rig.puts(), 1);
    // The runtime down; the agent locked and unlocked meanwhile.
    rig.stop_runtime();
    let key = rig.open(MAC);
    let kid = rig.kid_of("device_keys.sealed").unwrap();
    rig.stop_agent();
    rig.start_agent();
    rig.unlock_with(&kid, &key);
    assert_eq!(rig.custody_status()["unlock_owed"], true);
    rig.start_runtime();
    rig.heads();
    rig.until_complete(2);
    let begun = rig.begun();
    assert_eq!(begun.len(), 2, "{begun:?}");
    assert!(
        begun[1].starts_with("custody epoch 2 (generation 1) begun (unlock)"),
        "{begun:?}"
    );
    assert_eq!(rig.custody_status()["unlock_owed"], false);
    rig.restart_runtime();
    rig.heads();
    rig.serve_for(2_000);
    assert_eq!(rig.begun().len(), 2, "owed no more");
}

/// The coordinator's ruling on R53: a rotation no custodian moves on (its
/// answers lost, for a day) blocks no later one: after 24 hours of `D`
/// with no custodian newly done it is superseded (`keep_alive`): the agent
/// abandons it, the next epoch begins, is stored and completes. Meanwhile
/// `atem status` says what it waits for.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn a_rotation_that_cant_complete_is_superseded_after_a_day() {
    let rig = Rig::start(Setup::custody(Via::Routed));
    rig.station().lose_custody_results(u64::MAX);
    rig.heads();
    rig.serve_until("the copy stored, its answers lost", |rig| {
        rig.outcomes().len() == 1
    });
    // Retired after 35 s, put again at the next heads: lost again.
    rig.clock.add_mono(PUT_DEADLINE);
    rig.heads();
    rig.serve_until("put again", |rig| rig.outcomes().len() == 2);
    rig.custody_line("rotating, none done", |l| {
        l.contains("rotating: epoch 1 (pairing), 0 of 1 custodian done")
    });
    rig.station().lose_custody_results(0);
    rig.a_day_later();
    rig.heads();
    rig.until_complete(2);
    assert!(
        rig.custody_lines()
            .iter()
            .any(|l| l
                .starts_with("custody epoch 1 abandoned (no custodian newly done in 24 hours)")),
        "{:?}",
        rig.custody_lines()
    );
    let begun = rig.begun();
    assert!(
        begun[1].starts_with("custody epoch 2 (generation 1) begun (keep_alive)"),
        "{begun:?}"
    );
}

/// The next message of type `kind` the runtime sent the fake Astation, and
/// its link; the types of the messages before it go to `seen`.
#[track_caller]
fn astation_saw(rig: &Rig, kind: &str, seen: &mut Vec<String>) -> (u64, Value) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        match rig.astation.events.recv_timeout(left) {
            Ok(Event::Message(link, value)) if value["type"] == kind => return (link, value),
            Ok(Event::Message(_, value)) => {
                seen.push(value["type"].as_str().unwrap_or_default().to_owned())
            }
            Ok(_) => {}
            Err(_) => panic!("Astation never got {kind} (got {seen:?})"),
        }
    }
}

/// `atem pair` through the real binary on the rig's unpaired profile (the
/// custody plan's row 12): the
/// pairing-code link Astation grants, the ceremony on it (the account's
/// list grown with this host's `add_host` and `host_enc_key`), the codes
/// confirmed, the certificate sent; then the Station serves the account's
/// list and requires the relay proof, and the runtime's next link that
/// proves its route becomes the rig's: the operation's local link is
/// dropped once it ended (a paired host connects only through the relay:
/// the owner's decision of 2026-12-20), and the relay link proves its route
/// at connect. Another link Astation authenticates may come in between
/// under load (a local one, which never proves), so the rig's link is the
/// first relay link after the pairing's that Astation authenticated. The
/// CLI, the reveal, and the types of what the runtime sent Astation
/// meanwhile.
fn pair(
    rig: &mut Rig,
    ceremony: &mut Ceremony,
    env: &[(&str, &str)],
) -> (support::Frontend, Value, Vec<String>) {
    let mut cli = rig.sandbox.spawn(&["pair"], &rig.sandbox.home, env);
    let mut seen = Vec::new();
    let (link, commit) = astation_saw(rig, "verifyCommit", &mut seen);
    rig.astation
        .send(link, ceremony.verify_keys(&commit["data"]).to_string());
    let (_, reveal) = astation_saw(rig, "verifyReveal", &mut seen);
    let (certificate, _) = ceremony
        .device_verified(&reveal["data"], true)
        .unwrap_or_else(|e| panic!("Astation refuses the reveal: {e}"));
    cli.shows("Does the code on your Astation device match? Type y or n:");
    cli.send(b"y\r");
    rig.astation.send(link, certificate.to_string());
    std::mem::swap(&mut rig.log, &mut ceremony.log);
    rig.station().set_log(&rig.log);
    rig.station().require_relay_proof(ASTATION, HOST);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let relay_links = rig.astation.relay_nonces();
    rig.link = loop {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        match rig.astation.events.recv_timeout(left) {
            // A relay identity room's link: the Station's challenge went
            // there at connect, its nonce kept until the Station judged a
            // proof answering it.
            Ok(Event::Authenticated(n))
                if n > link
                    && (relay_links.lock().unwrap().contains_key(&n)
                        || rig.station().proofs().iter().any(|p| p.link == n)) =>
            {
                break n;
            }
            Ok(Event::Message(_, value)) => {
                seen.push(value["type"].as_str().unwrap_or_default().to_owned())
            }
            Ok(_) => {}
            Err(_) => panic!(
                "the runtime's relay link never came up after the pairing\n{}\n{}",
                cli.written(),
                rig.runtime_log()
            ),
        }
    };
    (cli, reveal, seen)
}

/// The CLI wrote `text` (within the CLI's wait and a margin).
#[track_caller]
fn cli_wrote(cli: &support::Frontend, text: &str) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
    while !cli.written().contains(text) {
        assert!(
            std::time::Instant::now() < deadline,
            "the CLI never wrote {text:?}:\n{}",
            cli.written()
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// The custody plan's row 12 through the real `atem pair`, on a profile
/// an earlier pairing (generation 1) left its keys and a
/// custody alarm on, the real cred agent still unlocked with those keys:
/// the ceremony reveals fresh device keys, not the ones pinned before; the
/// agent ends holding the new ones; at the pin the old key files are retired
/// (`<name>.retired-<stamp>`, byte for byte) and the CLI says the alarm of
/// generation 1 is cleared; no `storageKeyRotate` goes. The operation ends;
/// the runtime's next link proves its route, the first rotation of
/// generation 2 (`pairing`) is sealed for the Mac and completes, the plain
/// `device_keys` file goes, and the CLI, which waited for it, says custody
/// is complete with the runtime's `Custody:` line and exits 0.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn atem_pair_draws_fresh_keys_and_waits_for_the_first_rotation() {
    let mut rig = Rig::start(Setup::pairing(2));
    let old = support::custody::write_old_keys(&rig.sandbox, 1, true);
    let cred = rig.sandbox.config().join("cred");
    let trust: Value =
        serde_json::from_slice(&std::fs::read(cred.join("state.json")).unwrap()).unwrap();
    let old_sign_pub = trust["astations"][ASTATION]["device_sign_pub"].clone();
    // The agent from the earlier pairing, still unlocked with its keys.
    rig.start_agent();
    rig.unlock();
    let held = |rig: &Rig| rig.ask(serde_json::json!({"op": "public_keys", "v": 2}));
    assert_eq!(
        held(&rig)["reply"]["device_sign_pub"],
        old_sign_pub,
        "{}",
        held(&rig)
    );
    let mut ceremony = Ceremony::new(ACCOUNT);
    let (mut cli, reveal, seen) = pair(&mut rig, &mut ceremony, &[]);
    assert_ne!(
        reveal["data"]["device_sign_pub"], old_sign_pub,
        "fresh keys, not the ones pinned before"
    );
    support::station::serve_until_verified(&rig.station, rig.link, &[]);
    rig.heads();
    rig.until_complete(1);
    cli_wrote(&cli, "Custody complete");
    assert!(cli.exits(), "{}", cli.written());
    let written = cli.written();
    for line in [
        "Device verified with Astation",
        "This device's old keys were retired",
        "The custody alarm of generation 1 (never_written) is cleared: this pairing is generation 2",
        "Waiting up to 60 s for the first custody rotation",
        "Custody: sealed for 1 custodian (epoch 1, generation 2)",
    ] {
        assert!(written.contains(line), "{line:?} in:\n{written}");
    }
    assert!(
        !seen.iter().any(|kind| kind == "storageKeyRotate"),
        "no escrow: {seen:?}"
    );
    rig.serve_for(500);
    while let Ok(event) = rig.astation.events.try_recv() {
        if let Event::Message(_, value) = event {
            assert_ne!(value["type"], "storageKeyRotate", "no escrow");
        }
    }
    // The old key files, set aside as they were.
    for (path, bytes) in &old {
        let name = path.file_name().unwrap().to_str().unwrap();
        let aside: Vec<String> = std::fs::read_dir(&cred)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(&format!("{name}.retired-")))
            .collect();
        assert_eq!(aside.len(), 1, "{name}: {aside:?}");
        assert_eq!(
            &std::fs::read(cred.join(&aside[0])).unwrap(),
            bytes,
            "{name}"
        );
    }
    // Custody no longer pending: generation 2's first rotation holds the
    // current key, the plain file is gone, and the Mac's copy opens it.
    let status = rig.custody_status();
    assert_eq!(status["pending"], false, "{status}");
    assert_eq!(status["last_complete"]["host_trust_gen"], 2, "{status}");
    assert_ne!(rig.kid_of("device_keys.sealed").as_deref(), Some(OLD_KID));
    assert_eq!(
        held(&rig)["reply"]["device_sign_pub"],
        reveal["data"]["device_sign_pub"],
        "the agent holds the new keys"
    );
    assert!(
        !rig.plain_keys(),
        "the plain file goes at the first rotation"
    );
    rig.open(MAC);
    let copy = rig.slot(MAC).expect("the Mac's copy");
    assert_eq!(
        copy.body().rotation.prev_storage_kid,
        None,
        "a first sealing"
    );
}

/// The custody plan's row 12, ruling O7: `atem pair` on a fresh profile,
/// its runtime's next link never served by the Station (no
/// proof, no `heads`): at the end of its wait (60 s; 3 s here, the debug
/// hook `ATEM_TEST_CUSTODY_WAIT_MS`) the CLI says custody is pending, with the
/// runtime's `Custody:` line (waiting for the Station link) and that `atem
/// status` shows when it completes, and exits 0: the pairing succeeded. The
/// plain `device_keys` file stays; once the Station serves the link the
/// first rotation completes, and `atem status` says so.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn atem_pair_says_custody_pending_when_the_first_rotation_waits() {
    let mut rig = Rig::start(Setup::pairing(1));
    let mut ceremony = Ceremony::new(ACCOUNT);
    let (mut cli, _, seen) = pair(
        &mut rig,
        &mut ceremony,
        &[("ATEM_TEST_CUSTODY_WAIT_MS", "3000")],
    );
    cli_wrote(&cli, "Custody pending");
    assert!(cli.exits(), "the pairing succeeded: {}", cli.written());
    let written = cli.written();
    for line in [
        "Waiting up to 3 s for the first custody rotation",
        "Custody: pending: no custodian holds this host's storage key yet",
        "a rotation waits for the Station link (its route proof and heads)",
        "`atem status` shows when it completes",
    ] {
        assert!(written.contains(line), "{line:?} in:\n{written}");
    }
    assert!(!written.contains("old keys were retired"), "none to retire");
    assert!(!written.contains("custody alarm"), "no alarm");
    assert!(
        !seen.iter().any(|kind| kind == "storageKeyRotate"),
        "{seen:?}"
    );
    assert!(
        rig.plain_keys(),
        "the plain file stays until the first rotation"
    );
    assert_eq!(rig.custody_status()["pending"], true);
    support::station::serve_until_verified(&rig.station, rig.link, &[]);
    rig.heads();
    rig.until_complete(1);
    rig.custody_line("sealed for the Mac", |l| {
        l == "sealed for 1 custodian (epoch 1, generation 1)"
    });
    assert!(!rig.plain_keys());
}

/// Review M5: unlock custody end to end in every build (no debug hook: the
/// host's clock is the OS's in a release build, and everything is read from
/// the files, the agent and `atem status`): `atem pair` on an unpaired
/// profile, the Station serving the runtime's next link, the first
/// rotation completes within the CLI's wait, which says so; the plain
/// `device_keys` file goes, and `atem status`'s `Custody:` line names the
/// custodian. No `storageKeyRotate` goes.
#[test]
fn atem_pair_completes_its_first_rotation_in_every_build() {
    let mut rig = Rig::start(Setup::pairing(1));
    let mut ceremony = Ceremony::new(ACCOUNT);
    let (mut cli, _, seen) = pair(&mut rig, &mut ceremony, &[]);
    support::station::serve_until_verified(&rig.station, rig.link, &[]);
    rig.heads();
    rig.until_complete(1);
    cli_wrote(&cli, "Custody complete");
    assert!(cli.exits(), "the pairing succeeded: {}", cli.written());
    assert!(
        !rig.plain_keys(),
        "the plain file goes at the first rotation"
    );
    assert_eq!(rig.custody_status()["pending"], false);
    rig.custody_line("sealed for the Mac", |l| {
        l == "sealed for 1 custodian (epoch 1, generation 1)"
    });
    // `ATEM_SERVICE=off` (every sandbox's): no service installed, nothing
    // said about one.
    assert!(!cli.written().contains("service"), "{}", cli.written());
    assert!(!rig.sandbox.home.join(".config/systemd").exists());
    assert!(!rig.sandbox.home.join("Library/LaunchAgents").exists());
    assert!(
        !seen.iter().any(|kind| kind == "storageKeyRotate"),
        "{seen:?}"
    );
}

/// Review M4, the custody plan's row 13, in every build: a host paired
/// before custody (keys and pins, no custody state) running the real
/// runtime and cred agent. runtime.log says to pair again once, at the
/// start; no rotation begins, its link proved and the Station's heads
/// read; `atem status`'s `Custody:` line says to pair again; and `atem cred
/// unlock` refuses with that text, its agent unlocked.
#[test]
fn a_host_paired_before_custody_is_told_to_pair_again() {
    const TEXT: &str = "custody: not set up on this host (paired before custody): let running work finish, then `atem unpair`, then `atem pair`";
    let rig = Rig::start(Setup {
        before_custody: true,
        ..Setup::custody(Via::Astation)
    });
    rig.serve_until("the start line", |rig| rig.runtime_log().contains(TEXT));
    rig.prove(&[]);
    rig.heads();
    rig.serve_for(3_000);
    assert_eq!(
        rig.runtime_log()
            .matches(&format!("atem runtime: {TEXT}"))
            .count(),
        1,
        "{}",
        rig.runtime_log()
    );
    assert!(rig.begun().is_empty(), "{:?}", rig.custody_lines());
    assert_eq!(
        rig.status_custody().as_deref(),
        Some(&TEXT["custody: ".len()..])
    );
    let (out, err, ok) = rig.sandbox.atem(&["cred", "unlock"]);
    assert!(!ok, "{out}{err}");
    assert!(format!("{out}{err}").contains(TEXT), "{out}{err}");
}

/// A previous release's cred agent, unlocked, on `run`'s agent socket: it
/// answers `status` as released agents do (`escrowed`, another build) and
/// a stopping lock with `done`, then goes (its socket removed); any other
/// request as an unknown one. The ops it was asked, in order.
fn previous_release_agent(run: &std::path::Path) -> std::sync::Arc<std::sync::Mutex<Vec<String>>> {
    use std::io::{BufRead, BufReader, Write};
    let socket = support::profile::agent_sock(run);
    std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
    std::fs::set_permissions(
        socket.parent().unwrap(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = asked.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let (seen, socket) = (seen.clone(), socket.clone());
            std::thread::spawn(move || {
                let mut writer = stream.try_clone().unwrap();
                for line in BufReader::new(stream).lines().map_while(Result::ok) {
                    let request: Value = serde_json::from_str(&line).unwrap_or_default();
                    let op = request["op"].as_str().unwrap_or_default().to_string();
                    let stops = op == "lock" && request["stop"] == true;
                    seen.lock().unwrap().push(if stops {
                        "lock stop".into()
                    } else {
                        op.clone()
                    });
                    let reply = match op.as_str() {
                        "status" => {
                            r#"{"v":2,"ok":true,"reply":{"kind":"status","unlocked":true,"storage_kid":"0a1b2c3d","escrowed":true,"build":"0.0.0+older"}}"#
                        }
                        "lock" => r#"{"v":2,"ok":true,"reply":{"kind":"done"}}"#,
                        _ => {
                            r#"{"v":2,"ok":false,"error":"cred agent request is malformed: unknown variant"}"#
                        }
                    };
                    let _ = writeln!(writer, "{reply}");
                    if stops {
                        let _ = std::fs::remove_file(&socket);
                        return;
                    }
                }
            });
        }
    });
    asked
}

/// Review R1 of the custody plan's row 13, in every build: at the cutover
/// a host still runs its previous release's cred agent, unlocked, which
/// answers `status` with `escrowed` (this build's `custodian_held`).
/// `atem status` shows it as another build's (the other-build note, never
/// `unknown`), and `atem pair` stops it as `atem cred lock` does (at the
/// pin's forget) and succeeds: this build's agent takes the new keys, and
/// the first rotation completes.
#[test]
fn atem_pair_stops_a_previous_releases_agent_and_completes() {
    let mut rig = Rig::start(Setup::pairing(1));
    let asked = previous_release_agent(&rig.sandbox.run);
    let (out, err, _) = rig.sandbox.atem(&["status"]);
    let credentials = out
        .lines()
        .find(|l| l.starts_with("Credentials:"))
        .unwrap_or_default()
        .to_string();
    assert!(
        credentials.contains("unlocked (started by another atem build"),
        "{out}{err}"
    );
    assert!(!credentials.contains("unknown"), "{credentials}");
    let mut ceremony = Ceremony::new(ACCOUNT);
    let (mut cli, _, _) = pair(&mut rig, &mut ceremony, &[]);
    support::station::serve_until_verified(&rig.station, rig.link, &[]);
    rig.heads();
    rig.until_complete(1);
    cli_wrote(&cli, "Custody complete");
    assert!(cli.exits(), "the pairing succeeded: {}", cli.written());
    let asked = asked.lock().unwrap().clone();
    assert!(asked.iter().any(|op| op == "lock stop"), "{asked:?}");
    assert!(!asked.iter().any(|op| op == "load_unlocked"), "{asked:?}");
    assert!(!rig.plain_keys());
}

/// #234 item 2 (option B; owner decision 2026-12-20): `atem pair` during
/// the account's recovery, after a Recovery Kit restore where every manager
/// was lost. The kit manager (Astation, restored as dev-kit) signed this
/// host's `add_host` and `host_enc_key` once its own 24 h passed; this host
/// first sees the recovery at its pairing, so both wait behind it. The
/// ceremony is unchanged: the list is pinned up to the recovery with the
/// rest held, and `atem pair` ends saying the account is recovering and
/// when the host is usable (on its own clock), waiting for no custody
/// rotation. Meanwhile the host proves no route (none of its relay links'
/// challenges answered) and begins no rotation; `atem status` says it
/// waits. 24 hours later on the debug host clock the held entries apply,
/// the relay link reconnects and proves its route, and the first rotation
/// (`pairing`) seals the storage key for both custodians at the head (the
/// lost Mac, still a member, and the kit manager) and completes.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug ATEM_TEST_HOST_CLOCK and ATEM_TEST_STATE_DUMP hooks"
)]
fn atem_pair_during_the_accounts_recovery_waits_its_own_24_h_then_proves_and_rotates() {
    let mut rig = Rig::start(Setup::pairing(1));
    let mut ceremony = Ceremony::recovering(ACCOUNT, KIT);
    let (mut cli, _, seen) = pair(&mut rig, &mut ceremony, &[]);
    cli_wrote(&cli, "This account is recovering");
    assert!(cli.exits(), "the pairing succeeded: {}", cli.written());
    let written = cli.written();
    for line in [
        "Device verified with Astation",
        "This device's storage key goes to its custodians with the runtime's first custody rotation, once the account's recovery takes effect on this host; until then, custody is pending.",
        "This account is recovering; this host is usable after about 24 more hours of running (time while it's off doesn't count), or once another manager approves the recovery.",
    ] {
        assert!(written.contains(line), "{line:?} in:\n{written}");
    }
    assert!(
        !written.contains("Waiting up to"),
        "no custody wait: {written}"
    );
    assert!(
        !seen.iter().any(|kind| kind == "storageKeyRotate"),
        "{seen:?}"
    );
    // Pinned up to the recovery, the rest held.
    assert_eq!(rig.head(), 2, "genesis and the kit manager's recovery_add");
    // Waiting: no proof, nothing put; atem status says so.
    rig.serve_for(3_000);
    assert!(rig.station().proofs().is_empty(), "no route proof");
    assert_eq!(rig.puts(), 0);
    rig.custody_line("waiting for the account's recovery", |l| {
        l.starts_with(
            "waits for the account's recovery (usable after about 24 h more of this host running)",
        )
    });
    // Read until the runtime answered the passive look (a busy runtime may
    // miss its 500 ms).
    let mut out = String::new();
    rig.serve_until("atem status from the runtime", |rig| {
        out = rig.sandbox.atem(&["status"]).0;
        out.contains("Authorization:  not authorized (paired, waiting")
    });
    let status = |name: &str| {
        out.lines()
            .find_map(|l| l.strip_prefix(&format!("{name}:")))
            .map(|l| l.trim().to_string())
            .unwrap_or_else(|| panic!("no {name} line in:\n{out}"))
    };
    for (name, start) in [
        (
            "Device list",
            "paired, waiting for the recovery (usable after about 24 h more of this host running);",
        ),
        (
            "Authorization",
            "not authorized (paired, waiting for the account's recovery: usable after about 24 h more of this host running, or once another manager approves it)",
        ),
        ("Relay", "connected via relay ("),
    ] {
        assert!(status(name).starts_with(start), "{name}: {}", status(name));
    }
    assert!(
        status("Relay").ends_with("no r9 route yet: waiting for the account's recovery)"),
        "{}",
        status("Relay")
    );
    assert_eq!(
        written.trim_end().lines().last(),
        Some(
            "This account is recovering; this host is usable after about 24 more hours of running (time while it's off doesn't count), or once another manager approves the recovery."
        ),
        "the last line"
    );
    assert_eq!(rig.custody_status()["pending"], true);
    // 24 h on the host's clock: the held entries apply, the relay link
    // reconnects to prove its route, and the first rotation completes.
    rig.a_day_later();
    rig.link = rig.next_link(rig.link);
    support::station::serve_until_verified(&rig.station, rig.link, &[]);
    assert_eq!(rig.head(), 4, "its add_host and host_enc_key committed");
    rig.heads();
    rig.until_complete(1);
    rig.custody_line("sealed for both custodians", |l| {
        l == "sealed for 2 custodians (epoch 1, generation 1)"
    });
    assert!(
        rig.custody_lines()
            .iter()
            .any(|l| l.starts_with("custody epoch 1 (generation 1) begun (pairing)")),
        "{:?}",
        rig.custody_lines()
    );
    assert!(
        !rig.plain_keys(),
        "the plain file goes at the first rotation"
    );
}
