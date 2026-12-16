// Unlock custody's plumbing in the bridge (#234, the custody plan's row 7),
// on the local rig: what runs with its gate (`HostFeatures::custody`) and a
// pinned device list, not opted in to delegated work, and what doesn't.
// Included into the host-work bridge's local tests (`include!`), beside
// the rig. The transport is the binary test's
// (`tests/custody_plumbing_binary.rs`).

use crate::runtime::test_hooks::HostFeatures;

/// The gate alone: no control feeds, nothing delegated.
fn custody_alone() -> HostFeatures {
    HostFeatures {
        custody: true,
        ..HostFeatures::default()
    }
}

/// The custody plan's row 7: custody runs with its gate on a host with a
/// pinned device list (`custody_runs`), and with neither alone; the
/// control feeds or delegated work never turn it on.
#[test]
fn custody_runs_only_with_its_gate_and_a_pinned_list() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        rig.bridge.list_pinned_in_test = false;
        assert!(!rig.bridge.custody_runs(), "neither");
        rig.bridge.features = custody_alone();
        assert!(!rig.bridge.custody_runs(), "no list pinned");
        pin_phone_log(&mut rig, root);
        assert!(rig.bridge.custody_runs(), "the gate and a pinned list");
        rig.bridge.features = HostFeatures::parse("host.delegated,host.senders").unwrap();
        assert!(!rig.bridge.custody_runs(), "delegated work isn't custody");
    });
}

/// The custody plan's row 7(b) (e2e-encryption.md "A rotation", "Build
/// change"): the delegated clock `D` is built whenever custody runs: the
/// host-work store opens for it with agent hosting off, and the clock
/// writes its row, with no control table made. With the gate off, as on
/// main: no store opened with hosting off, no clock.
#[test]
fn the_delegated_clock_is_built_whenever_custody_runs() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        pin_phone_log(&mut rig, root);
        // A host with agent hosting off (no `runtime.toml` here) and no
        // store open yet.
        let fresh = |rig: &mut LocalRig| {
            rig.bridge.work.store = None;
            rig.bridge.work.clock = None;
            rig.bridge.work.clock_checked = false;
            rig.bridge.work.available = true;
            rig.bridge.work.refresh = Instant::now();
        };
        fresh(&mut rig);
        rig.bridge.work_config();
        assert!(!rig.bridge.hosting_enabled());
        rig.bridge.ensure_clock();
        assert!(rig.bridge.work.store.is_none(), "the gate off: as main");
        assert!(rig.bridge.work.clock.is_none());

        rig.bridge.features = custody_alone();
        fresh(&mut rig);
        rig.bridge.work_config();
        assert!(!rig.bridge.hosting_enabled());
        assert!(rig.bridge.work.store.is_some(), "opened for custody");
        rig.bridge.ensure_clock();
        assert!(rig.bridge.work.clock.is_some(), "built for custody");
        rig.bridge.work.clock_due = Instant::now();
        rig.bridge.clock_pass();
        let db = &rig.bridge.work.store.as_ref().unwrap().db;
        let rows: i64 = db
            .query_row("SELECT count(*) FROM clock", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 1, "the clock's row");
        let tables: i64 = db
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE name LIKE 'control%'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(tables, 0, "no control table: no control feeds");
    });
}
