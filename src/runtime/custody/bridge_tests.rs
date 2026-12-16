// Unlock custody's plumbing in the bridge (#234, the custody plan's row 7),
// on the local rig: what runs with its gate (`HostFeatures::custody`) and a
// pinned device list, not opted in to delegated work, and what doesn't.
// Included into the host-work bridge's local tests (`include!`), beside
// the rig. The transport is the binary test's
// (`tests/custody_plumbing_binary.rs`).

use crate::runtime::test_hooks::HostFeatures;
use crate::session_protocol::membership::r9log::{MAC, secret};
use crate::session_protocol::r9::route::RouteContact;

/// The gate alone: no control feeds, nothing delegated.
fn custody_alone() -> HostFeatures {
    HostFeatures {
        custody: true,
        ..HostFeatures::default()
    }
}

/// One pass of the rig's broker.
fn pass(rig: &mut LocalRig) {
    for s in rig.sessions.values_mut() {
        s.pump();
    }
    rig.bridge.tick(&mut rig.app, &mut rig.sessions, false);
}

/// `text` from the Station on the rig's link, read by the App (as the
/// link's reader hands it over), then a pass.
fn from_station(rig: &mut LocalRig, text: String) {
    let link = rig.app.astation_link_gen;
    rig.app
        .hosted
        .get_or_insert_with(Default::default)
        .relay
        .push_back((link, text, RouteContact::default()));
    pass(rig);
}

/// The Station calls the rig's link carried since the last look, by `op`.
fn calls(sent: &mut crate::websocket_client::SentForTest) -> Vec<Value> {
    sent.texts()
        .iter()
        .filter_map(|t| serde_json::from_str::<Value>(t).ok())
        .filter(|v| v["type"] == "relay")
        .collect()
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

/// The custody plan's row 7(c) and ruling O8: with custody running and
/// the control feeds off, the bridge's Station link runs: its device-list
/// fetch goes at a `heads` naming a newer list head, a custody copy is put
/// once the `heads` came, and its answer reaches the custody client; no
/// `control_sync` goes for the feed the `heads` names, a page it never
/// asked for is ignored, and nothing reaches the start view. With the gate
/// off there is no Station link, as on main.
#[test]
fn the_station_link_runs_for_custody_without_the_control_feeds() {
    use atem_client::control::{CustodyPutResult, FeedHead, Heads};
    use atem_client::custody::Outcome;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let (mut log, _) = pin_phone_log(&mut rig, root);
        let copy = log.custody_copy("host", 1, &secret("delegated host"), MAC, 1);
        let mut sent = rig.app.astation_client.capture_sent_for_test();
        rig.app.astation_routed = true;
        rig.app.astation_link_gen = 7;
        pass(&mut rig);
        assert_eq!(rig.bridge.r9_link, Some(7));
        assert!(
            rig.bridge.station.is_none(),
            "the gate off: no Station link"
        );

        rig.bridge.features = custody_alone();
        rig.bridge.r9.set_custody_feature(true);
        pass(&mut rig);
        let station = rig.bridge.station.as_mut().expect("a Station link");
        assert!(station.custody_on());
        assert_eq!(station.dump()["feeds"], false);
        station.custody.put(&copy).unwrap();
        pass(&mut rig);
        assert!(calls(&mut sent).is_empty(), "nothing before the heads");

        // The Station's `heads`: a newer list head, and a feed.
        log.add_native("dev-tablet", &["view"]);
        let heads = Heads {
            feeds: vec![FeedHead {
                origin: "https://station.test".into(),
                feed_id: "33333333-3333-4333-8333-333333333333".into(),
                head: 2,
                station_time: host_now().wall_ms,
            }],
            membership: log.log.head(),
        };
        from_station(&mut rig, heads.to_json().unwrap().to_string());
        pass(&mut rig);
        let out = calls(&mut sent);
        let ops: Vec<&str> = out.iter().filter_map(|c| c["op"].as_str()).collect();
        assert_eq!(ops, ["membership_fetch", "custody_put"], "{out:?}");
        assert_eq!(out[0]["after"], 3);
        assert_eq!(
            CustodyObject::parse(out[1]["object"].to_string().as_bytes()).unwrap(),
            copy
        );

        // Its answer reaches the custody client.
        let request_id = out[1]["request_id"].as_str().unwrap().to_string();
        let stored = String::from_utf8(copy.to_bytes()).unwrap();
        let answer = CustodyPutResult::new(request_id, Outcome::Stored, Some(stored));
        from_station(&mut rig, answer.to_text().unwrap());
        let station = rig.bridge.station.as_ref().unwrap().dump();
        assert_eq!(station["custody"]["answered"], 1, "{station}");
        assert_eq!(station["custody"]["wanted"], 0);

        // A page nobody asked for: ignored, nothing of the feeds moves.
        let page = r#"{"type":"relay","op":"control_sync_result","request_id":"87b0db11-7508-437c-82de-658f0edace06","origin":"https://station.test","feed_id":"33333333-3333-4333-8333-333333333333","after":0,"head":0,"station_time":1793620940000,"records":[]}"#;
        from_station(&mut rig, page.to_string());
        let station = rig.bridge.station.as_ref().unwrap().dump();
        assert_eq!(station["ignored"], 1, "{station}");
        assert!(calls(&mut sent).iter().all(|c| c["op"] != "control_sync"));
        assert!(rig.bridge.start_view().list.is_none(), "no start view");
        assert_eq!(rig.bridge.feeds_status(), None, "no `Control feeds:` line");
        assert!(!rig.bridge.membership.as_ref().unwrap().has_publisher());
    });
}

/// Row 7's review, M1 (ruling C1b-a, as the feed sync and the mailboxes
/// do): custody's 35 s retirement runs after the pass's messages, so an
/// answer read in the pass that reaches its put's deadline (a slow pass,
/// a host that slept) answers it, never drained.
#[test]
fn an_answer_read_in_its_puts_deadline_pass_counts() {
    use atem_client::control::{CustodyPutResult, Heads};
    use atem_client::custody::Outcome;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let (log, _) = pin_phone_log(&mut rig, root);
        let copy = log.custody_copy("host", 1, &secret("delegated host"), MAC, 1);
        let mut sent = rig.app.astation_client.capture_sent_for_test();
        rig.app.astation_routed = true;
        rig.app.astation_link_gen = 7;
        rig.bridge.features = custody_alone();
        rig.bridge.r9.set_custody_feature(true);
        pass(&mut rig);
        rig.bridge
            .station
            .as_mut()
            .expect("a Station link")
            .custody
            .put(&copy)
            .unwrap();
        let heads = Heads {
            feeds: Vec::new(),
            membership: log.log.head(),
        };
        // The heads and the put at the pass's clocks `now`.
        let now = sync_clocks();
        let mut cx = Cx {
            client: &rig.app.astation_client,
            sessions: &mut rig.sessions,
        };
        rig.bridge.station_pass_at(
            vec![(heads.to_json().unwrap().to_string(), None)],
            now,
            &mut cx,
        );
        let put = calls(&mut sent)
            .into_iter()
            .find(|c| c["op"] == "custody_put")
            .expect("the put");
        // Its answer, read in the pass at its deadline.
        let request_id = put["request_id"].as_str().unwrap().to_string();
        let stored = String::from_utf8(copy.to_bytes()).unwrap();
        let answer = CustodyPutResult::new(request_id, Outcome::Stored, Some(stored));
        let deadline = crate::runtime::delegated::sync::Clocks {
            mono_ms: now.mono_ms + crate::runtime::delegated::sync::SYNC_TIMEOUT_MS,
            boot_ms: now.boot_ms,
        };
        let mut cx = Cx {
            client: &rig.app.astation_client,
            sessions: &mut rig.sessions,
        };
        rig.bridge
            .station_pass_at(vec![(answer.to_text().unwrap(), None)], deadline, &mut cx);
        let custody = rig.bridge.station.as_ref().unwrap().dump()["custody"].clone();
        assert_eq!(custody["answered"], 1, "{custody}");
        assert_eq!(custody["drained"], 0, "{custody}");
        assert_eq!(custody["timeouts"], 0, "{custody}");
    });
}

/// Row 7's review, M3: on a custody-only host (agent hosting off), a
/// host-work store that can't be opened (here: not private) is said once
/// (`custody_store_error`, runtime.log), not retried every pass but after
/// [`CUSTODY_STORE_RETRY`], and the clock waits for it; once it opens, the
/// clock is built and the error clears.
#[test]
fn a_custody_store_that_cant_open_is_said_and_retried_after_a_minute() {
    use std::os::unix::fs::PermissionsExt;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        pin_phone_log(&mut rig, root);
        rig.bridge.features = custody_alone();
        let file = root.join("runtime/host-work.sqlite");
        rig.bridge.work.store = None;
        rig.bridge.work.clock = None;
        rig.bridge.work.available = true;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        rig.bridge.work.refresh = Instant::now();
        rig.bridge.work_config();
        assert!(rig.bridge.work.store.is_none());
        let (error, retry) = rig.bridge.work.custody_store.clone().expect("said");
        assert!(error.contains("not private"), "{error}");
        assert!(retry >= Instant::now() + CUSTODY_STORE_RETRY - Duration::from_secs(5));
        // Fixed, but not tried again before the minute is out.
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        rig.bridge.work.refresh = Instant::now();
        rig.bridge.work_config();
        assert!(rig.bridge.work.store.is_none(), "held back");
        rig.bridge.ensure_clock();
        assert!(
            rig.bridge.work.clock.is_none(),
            "the clock waits for the store"
        );
        // The minute out: opened, the error cleared, the clock built.
        rig.bridge.work.custody_store.as_mut().unwrap().1 = Instant::now();
        rig.bridge.work.refresh = Instant::now();
        rig.bridge.work_config();
        assert!(rig.bridge.work.store.is_some());
        assert!(rig.bridge.work.custody_store.is_none());
        rig.bridge.ensure_clock();
        assert!(rig.bridge.work.clock.is_some());
    });
}
