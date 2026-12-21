//! A host paired during the account's recovery (#234 item 2, option B;
//! owner decision 2026-12-20) and r9 admission, in process: the engine with
//! the real device list pinned as such a pairing pins it (up to the kit
//! manager's pending `recovery_add`, this host's own `add_host` held behind
//! it), the real session host, and clients that are the shared core. A
//! `hello`'s carriage applies first; then, while the host waits, every
//! principal is refused `busy` (a member and a browser alike); a manager's
//! approval carried behind the held entries ends the wait at once and
//! admits that very carrier; a veto leaves the host unusable.
use super::tests::{HOST, PGEN, Rig, SID, phone};
use super::*;
use crate::session_protocol::membership::r9log::{self, MAC, TestLog, secret};
use crate::session_protocol::membership::{
    DETAIL_RECOVERY_UNUSABLE, DETAIL_RECOVERY_WAIT, RecoveryWait,
};
use atem_client::connect::Identity;
use atem_client::membership::entry::Action;
use serde_json::json;

/// The kit-restored manager (the restored Astation).
const KIT: &str = "dev-kit";

/// An account recovering: the genesis Mac (a manager here, found again), a
/// phone (control, view), the kit manager's `recovery_add` (pending on this
/// host since its pairing) and the kit manager's `add_host` of this host,
/// held behind it.
fn waiting() -> Rig {
    let dir = tempfile::tempdir().unwrap();
    let host_seed = secret("host seed");
    let mut log = TestLog::genesis(super::tests::ACCOUNT, &secret("astation"));
    log.add_native("dev-phone", &["control", "view"]);
    log.recovery_add_keyed(KIT, &secret("kit astation"));
    let host_pub = ed25519_dalek::SigningKey::from_bytes(&host_seed)
        .verifying_key()
        .to_bytes();
    log.add_host_pub_by(KIT, HOST, 1, &host_pub);
    let sessions = json!([{"session_id": SID, "process_gen": PGEN, "chat": true}]);
    Rig::build(dir, log, HOST, 1, host_seed, sessions)
}

fn wait_of(rig: &Rig) -> Option<RecoveryWait> {
    rig.m.as_ref().unwrap().recovery_wait(&rig.now.host)
}

fn the_mac() -> Identity {
    Identity::native(MAC, r9log::auth(MAC))
}

/// The recovery the held entries wait for (the log's third entry).
fn recovery(rig: &Rig) -> atem_client::encoding::Hash32 {
    rig.log.entries[2].hash()
}

/// A member's `hello` on a waiting host: its carriage applies (the host
/// records the stop at its held `add_host`), then the `hello` is `busy`,
/// "this host waits for the account's recovery". Nothing is admitted. The
/// client's connection reads it as the host waiting for the recovery, its
/// `entry_hash` and when it takes effect on the host's clock
/// (`NextStep::HostWaitsForRecovery`).
#[test]
fn a_hello_on_a_waiting_host_is_busy_after_its_carriage_applied() {
    let mut rig = waiting();
    let Some(RecoveryWait::Waiting {
        entry_hash,
        effective_at,
    }) = wait_of(&rig)
    else {
        panic!("waiting");
    };
    assert_eq!(entry_hash, recovery(&rig));
    assert_eq!(rig.m.as_ref().unwrap().head().seq, 3);
    rig.link_up();
    rig.connect("ch-phone", phone());
    let (code, detail) = rig.refused("ch-phone");
    assert_eq!(
        (code.as_str(), detail.as_deref()),
        ("busy", Some(DETAIL_RECOVERY_WAIT))
    );
    assert_eq!(
        rig.next_steps["ch-phone"],
        atem_client::connect::NextStep::HostWaitsForRecovery {
            entry_hash,
            effective_at,
        }
    );
    // The carriage applied first: it stopped at the held add_host.
    assert_eq!(
        rig.m.as_ref().unwrap().deferred_stop().map(|d| d.seq),
        Some(4)
    );
    assert_eq!(rig.engine.status().attachments, 0);
    assert!(matches!(wait_of(&rig), Some(RecoveryWait::Waiting { .. })));
}

/// A browser grant's `hello` on a waiting host: refused `busy` the same
/// way, after its carriage.
#[test]
fn a_browser_hello_on_a_waiting_host_is_busy() {
    let mut rig = waiting();
    rig.link_up();
    let wall = rig.now.host.wall_ms;
    let grant_id = "aaaaaaaa-1111-4111-8111-000000000077";
    let (grant, key) = rig.log.grant(
        "dev-phone",
        grant_id,
        HOST,
        1,
        Some(SID),
        &["view"],
        wall,
        wall + 600_000,
    );
    rig.connect("ch-browser", Identity::browser(grant, key).unwrap());
    let (code, detail) = rig.refused("ch-browser");
    assert_eq!(
        (code.as_str(), detail.as_deref()),
        ("busy", Some(DETAIL_RECOVERY_WAIT))
    );
    assert_eq!(rig.engine.status().attachments, 0);
}

/// The Mac, a manager here, approves the recovery after the held entries:
/// its `hello` carries the held `add_host` and the approval; the approval
/// ends the wait at once (`approved`, at the host's head), the held entry
/// commits, and the Mac itself is admitted, its welcome at the approval's
/// head with nothing pending. The phone then is admitted too.
#[test]
fn an_approval_carried_in_a_hello_ends_the_wait_and_admits_its_carrier() {
    let mut rig = waiting();
    let target = recovery(&rig);
    rig.log.append(MAC, Action::RecoveryApprove { target });
    rig.link_up();
    rig.connect("ch-mac", the_mac());
    let welcome = rig.attached("ch-mac").welcome().clone();
    assert_eq!(welcome.principal, format!("member:{MAC}"));
    assert_eq!(welcome.head.seq, 5);
    assert!(welcome.pending_recovery.is_empty());
    let m = rig.m.as_ref().unwrap();
    assert_eq!(m.recovery_wait(&rig.now.host), None);
    assert!(m.held_tail().is_none());
    assert!(m.membership().host(HOST).is_some());
    let decision = m
        .membership()
        .record(&target)
        .unwrap()
        .decision
        .clone()
        .unwrap();
    assert_eq!(
        (decision.reason, decision.at_seq),
        (atem_client::membership::RecoveryReason::Approved, 3)
    );
    rig.advance(1000);
    rig.connect("ch-phone", phone());
    assert_eq!(
        rig.attached("ch-phone").welcome().principal,
        "member:dev-phone"
    );
}

/// A veto carried the same way cancels the recovery here: the carrier is
/// refused `busy` ("this host must be paired again"), and so is every
/// later `hello`, whatever it carries.
#[test]
fn a_veto_carried_in_a_hello_leaves_the_host_unusable() {
    let mut rig = waiting();
    let target = recovery(&rig);
    rig.log.append(MAC, Action::RecoveryVeto { target });
    rig.link_up();
    rig.connect("ch-mac", the_mac());
    let (code, detail) = rig.refused("ch-mac");
    assert_eq!(
        (code.as_str(), detail.as_deref()),
        ("busy", Some(DETAIL_RECOVERY_UNUSABLE))
    );
    assert_eq!(wait_of(&rig), Some(RecoveryWait::Vetoed));
    rig.advance(1000);
    rig.connect("ch-phone", phone());
    assert_eq!(rig.refused("ch-phone").0, "busy");
}

/// The `busy` refusal of a waiting host carries the pending recovery and
/// when the host is usable on its clock (`entry_hash`, `effective_at`: the
/// fields `recovery_pending` carries), which a client's connection turns
/// into its next step, `HostWaitsForRecovery` (the bindings' `NextStep`);
/// one that never becomes usable carries neither: a plain `busy`.
#[test]
fn the_waiting_refusal_names_the_recovery_and_when() {
    use atem_client::connect::NextStep;
    let hash = atem_client::encoding::Hash32([7; 32]);
    let e = super::recovery_wait_error(
        RecoveryWait::Waiting {
            entry_hash: hash,
            effective_at: 1_800_000_000_000,
        },
        Some("h-1"),
    );
    assert_eq!(e.code, "busy");
    assert_eq!(e.detail.as_deref(), Some(DETAIL_RECOVERY_WAIT));
    assert_eq!(e.entry_hash, Some(hash));
    assert_eq!(e.effective_at, Some(1_800_000_000_000));
    // What a client's reader takes back.
    let data: serde_json::Value = serde_json::from_slice(&e.to_bytes()).unwrap();
    let read = SessionError::from_data(&data["data"]).unwrap();
    assert_eq!(read.effective_at, Some(1_800_000_000_000));
    assert_eq!(read.entry_hash, Some(hash));
    assert_eq!(
        NextStep::for_refusal(&read),
        NextStep::HostWaitsForRecovery {
            entry_hash: hash,
            effective_at: 1_800_000_000_000,
        }
    );
    let e = super::recovery_wait_error(RecoveryWait::Vetoed, None);
    assert_eq!(e.detail.as_deref(), Some(DETAIL_RECOVERY_UNUSABLE));
    assert_eq!((e.entry_hash, e.effective_at), (None, None));
    assert_eq!(NextStep::for_refusal(&e), NextStep::RetryLater);
}
