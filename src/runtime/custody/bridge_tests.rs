// Unlock custody's plumbing in the bridge (#234, the custody plan's row 7;
// in every build since the cutover, row 13), on the local rig: what runs on
// a host with a pinned device list, not opted in to delegated work, and
// what doesn't.
// Included into the host-work bridge's local tests (`include!`), beside
// the rig. The transport is the binary test's
// (`tests/custody_plumbing_binary.rs`).

use crate::memory::cred_agent::CredAgentApi;
use crate::runtime::test_hooks::HostFeatures;
use crate::session_protocol::membership::r9log::{MAC, secret};
use crate::session_protocol::r9::route::RouteContact;

/// Custody alone (in every build since the cutover): no control feeds,
/// nothing delegated.
fn custody_alone() -> HostFeatures {
    HostFeatures::default()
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

/// The custody plan's rows 7 and 13: custody runs on a host with a pinned
/// device list (`custody_runs`), whatever it runs besides, and on no other
/// (the rig's stand-in for a pinned list, with no list to seal for, runs
/// none).
#[test]
fn custody_runs_with_a_pinned_list() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        assert!(rig.bridge.list_pinned(), "the stand-in");
        assert!(!rig.bridge.custody_runs(), "no list pinned");
        pin_phone_log(&mut rig, root);
        assert!(rig.bridge.custody_runs(), "a pinned list");
        rig.bridge.features = HostFeatures::parse("host.delegated,host.senders").unwrap();
        assert!(rig.bridge.custody_runs(), "beside delegated work too");
    });
}

/// The custody plan's row 7(b) (e2e-encryption.md "A rotation", "Build
/// change"): the delegated clock `D` is built whenever custody runs: the
/// host-work store opens for it with agent hosting off, and the clock
/// writes its row, with no control table made. With no list pinned, no
/// store opened with hosting off, no clock.
#[test]
fn the_delegated_clock_is_built_whenever_custody_runs() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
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
        assert!(rig.bridge.work.store.is_none(), "no list pinned: none");
        assert!(rig.bridge.work.clock.is_none());

        pin_phone_log(&mut rig, root);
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
/// asked for is ignored, and nothing reaches the start view. With no list
/// pinned there is no Station link.
#[test]
fn the_station_link_runs_for_custody_without_the_control_feeds() {
    use atem_client::control::{CustodyPutResult, FeedHead, Heads};
    use atem_client::custody::Outcome;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let mut sent = rig.app.astation_client.capture_sent_for_test();
        rig.app.astation_routed = true;
        rig.app.astation_link_gen = 7;
        pass(&mut rig);
        assert_eq!(rig.bridge.r9_link, Some(7));
        assert!(
            rig.bridge.station.is_none(),
            "no list pinned: no Station link"
        );

        let (mut log, _) = pin_phone_log(&mut rig, root);
        let copy = log.custody_copy("host", 1, &secret("delegated host"), MAC, 1);
        rig.bridge.features = custody_alone();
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

/// #296's review, finding 6: a paired host's local link (Astation's
/// `:8080`, for pairing only since the owner's decision of 2026-12-20)
/// carries no Station link, whatever runs on it (custody alone, or the
/// control feeds beside it): a `heads` naming a newer list head read on it
/// asks nothing. The same link as the relay's asks the fetch.
#[test]
fn a_local_link_carries_no_station_link() {
    use crate::websocket_client::LinkVia;
    use atem_client::control::Heads;
    for features in [
        custody_alone(),
        HostFeatures::parse("host.delegated").unwrap(),
    ] {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let (mut log, _) = pin_phone_log(&mut rig, root);
            rig.bridge.features = features;
            let mut sent = rig.app.astation_client.capture_sent_for_test();
            rig.app.astation_connected = true;
            rig.app.astation_link_gen = 7;
            rig.app.astation_client.socket_id_for_test(41);
            rig.app.astation_client.set_via_for_test(LinkVia::Local);
            pass(&mut rig);
            assert_eq!(rig.bridge.r9_link, Some(7), "{features:?}");
            let station = rig.bridge.station.as_ref().expect("a Station part");
            assert!(station.link().is_none(), "{features:?}: no Station link");
            log.add_native("dev-tablet", &["view"]);
            let heads = Heads {
                feeds: Vec::new(),
                membership: log.log.head(),
            }
            .to_json()
            .unwrap()
            .to_string();
            from_station(&mut rig, heads.clone());
            pass(&mut rig);
            assert!(
                calls(&mut sent).is_empty(),
                "{features:?}: nothing asked on the local link"
            );
            // The same link, the relay's: its Station link asks the fetch.
            rig.app
                .astation_client
                .set_via_for_test(LinkVia::Relay { label: "r".into() });
            pass(&mut rig);
            let link = rig.bridge.station.as_ref().unwrap().link().cloned();
            assert_eq!(link.map(|l| l.link_gen), Some(7), "{features:?}");
            from_station(&mut rig, heads);
            pass(&mut rig);
            let ops: Vec<String> = calls(&mut sent)
                .iter()
                .filter_map(|c| c["op"].as_str().map(str::to_string))
                .collect();
            assert!(
                ops.iter().any(|op| op == "membership_fetch"),
                "{features:?}: {ops:?}"
            );
        });
    }
}

/// #296's review, findings 2 and 3: a pin read while it was still being
/// written (its key first, the list last), its list landing between the
/// reopen's read of the pin and its open (`BEFORE_OPEN`, where debug
/// builds' `reopen_hold` waits): the list opens before the host takes the
/// pin's identity (trust generation 2; the host runs in 1), which the next
/// reopen takes. Meanwhile unlock custody's Station link gets no link
/// (`runs_under_pin`), so its association is never taken under the
/// passing identity, and one runtime.log line says why, however many
/// passes; once the host runs under the pin, the link comes up under the
/// pin's identity, no identity reconnect is due (the old association's end
/// would have read as the host's identity changing on its link), and one
/// line says it is no longer withheld.
#[test]
fn a_pin_opened_before_its_identity_withholds_the_station_link() {
    use crate::runtime::host_bridge::{BEFORE_OPEN, PIN_WITHHELD_SAID};
    use crate::session_protocol::membership::r9log::TestLog;
    use crate::session_protocol::membership::{HostPin, MembershipHost};
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        rig.bridge.features = custody_alone();
        rig.app.astation_routed = true;
        rig.app.astation_link_gen = 7;
        rig.app.astation_client.socket_id_for_test(41);
        pass(&mut rig);
        assert_eq!(rig.bridge.r9_link, Some(7));
        assert!(rig.bridge.station.is_none(), "no list pinned yet");
        // The whole pin in trust generation 2, then its list moved aside:
        // the key and the applied head first, as the pin writes them.
        let pairing = crate::profile::Sources::in_dir(&root.join("profile"))
            .paths
            .pairing;
        let seed = secret("delegated host, generation 2");
        let mut log = TestLog::genesis("acct", &secret("delegated astation"));
        log.add_host("host", 2, &seed);
        MembershipHost::pin(
            &pairing,
            &rig.bridge.dir,
            &HostPin {
                host_id: "host".into(),
                host_trust_gen: 2,
            },
            &log.log,
            &seed,
        )
        .unwrap();
        let aside = root.join("membership.json.aside");
        std::fs::rename(&pairing.membership, &aside).unwrap();
        // The list lands after the reopen read the pin, before the open.
        let list = pairing.membership.clone();
        BEFORE_OPEN.lock().unwrap().push((
            pairing.dir().to_path_buf(),
            Box::new(move || std::fs::rename(&aside, &list).unwrap()),
        ));
        PIN_WITHHELD_SAID.with(|said| said.borrow_mut().clear());
        let reopen = |rig: &mut LocalRig| {
            rig.bridge.pairing = Some(pairing.clone());
            rig.bridge.reopen_list_if_changed(&mut Cx {
                client: &rig.app.astation_client,
                sessions: &mut rig.sessions,
            });
            // Nothing else of the pairing takes part in these tests.
            rig.bridge.pairing = None;
        };
        reopen(&mut rig);
        assert!(rig.bridge.membership.is_some(), "the list opened");
        assert_eq!(rig.bridge.host().context().host_trust_gen, 1);
        assert!(!rig.bridge.runs_under_pin());
        for _ in 0..3 {
            pass(&mut rig);
            let station = rig.bridge.station.as_ref().expect("custody runs");
            assert!(station.custody_on());
            assert!(station.link().is_none(), "withheld for the pin");
            assert_eq!(rig.app.identity_reconnect, None);
        }
        let said = PIN_WITHHELD_SAID.with(|said| said.borrow().clone());
        assert_eq!(said.len(), 1, "once: {said:?}");
        assert!(
            said[0].contains("Station link withheld")
                && said[0].contains("trust generation 1")
                && said[0].contains("trust generation 2"),
            "{said:?}"
        );
        // The next reopen takes the pin's identity: the link comes up
        // under it.
        reopen(&mut rig);
        assert_eq!(rig.bridge.host().context().host_trust_gen, 2);
        assert!(rig.bridge.runs_under_pin());
        for _ in 0..3 {
            pass(&mut rig);
            let link = rig.bridge.station.as_ref().unwrap().link().cloned();
            assert_eq!(link.map(|l| (l.link_gen, l.socket)), Some((7, 41)));
            assert_eq!(rig.app.identity_reconnect, None, "no identity move");
        }
        assert!(!rig.app.identity_reconnect_due(false, false));
        let said = PIN_WITHHELD_SAID.with(|said| said.borrow().clone());
        assert_eq!(said.len(), 2, "{said:?}");
        assert!(said[1].contains("no longer withheld"), "{said:?}");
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

// ------------------------------------------- the rotation driver (row 9)

/// The sealed file a host starts with, and its key.
const OLD_KID: &str = "0a1b2c3d";
const OLD_KEY: [u8; 32] = [0x23; 32];

/// The rig's host ("host" in "acct", `pin_phone_log`'s list: the Mac its
/// one custodian) verified with this device's keys pinned and its custody
/// state started (as every pairing since the cutover leaves it), its
/// sealed file under `OLD_KID`, and an in-process cred agent unlocked with
/// that file's key, given to the rotation driver.
fn custody_agent(
    rig: &mut LocalRig,
    root: &Path,
) -> Arc<std::sync::Mutex<crate::memory::cred_agent::CredAgent>> {
    use crate::memory::device_keys::DeviceKeys;
    use crate::memory::fake_astation::{ASTATION_ID, pin_device, start_custody};
    use crate::memory::statements::FakeAstation;
    use crate::memory::storage_key::SealedDeviceKeys;
    let cred = crate::paths::CredPaths::in_dir(&root.join("profile"));
    let keys = DeviceKeys::from_secrets([0x11; 32], [0x12; 32], [0x13; 32]);
    pin_device(
        &cred,
        ASTATION_ID,
        &FakeAstation::new(),
        &keys,
        true,
        "acct",
        "host",
    );
    start_custody(&cred);
    SealedDeviceKeys::seal(&keys, "host", OLD_KID, &OLD_KEY)
        .unwrap()
        .save_to(&cred.device_keys_sealed)
        .unwrap();
    keys.unlock_auth_key()
        .save_to(&cred.unlock_auth_key)
        .unwrap();
    let agent = Arc::new(crate::memory::cred_agent::test_agent(&cred));
    agent
        .load_unlocked("host", &keys, OLD_KID, &OLD_KEY)
        .unwrap();
    rig.bridge
        .custody
        .set_source(Arc::new(crate::runtime::custody::jobs::Given(
            agent.clone(),
            Some((
                cred.device_keys.clone(),
                root.join("runtime")
                    .join(crate::runtime::custody::ORIGIN_FILE),
            )),
        )));
    // Inside `atem runtime` (the hosted App's Station step runs each pass).
    rig.app.hosted.get_or_insert_with(Default::default);
    agent
}

/// Passes until `done` (the driver's agent requests run on threads of
/// their own), at most 10 s.
#[track_caller]
fn pass_until(rig: &mut LocalRig, what: &str, mut done: impl FnMut(&mut LocalRig) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done(rig) {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {what}: {}",
            rig.bridge.custody.dump()
        );
        std::thread::sleep(Duration::from_millis(5));
        pass(rig);
    }
}

/// The custody plan's row 9, end to end in the bridge: with custody
/// running, an unlocked agent and the Station link associated at the
/// list's head, the driver begins the first rotation (custody pending,
/// `pairing`) with a reading of `D`, takes the Mac's copy from the agent's
/// `custody_seal_for`, signs it with `host_channel_key` and puts it; the
/// Station's answer (the shared core's reference store) goes to the agent,
/// which reads it done; the completion promotes `.next` and deletes
/// nothing it shouldn't. The status line goes from custody pending to the
/// key held by the Mac.
#[test]
fn the_driver_rotates_through_the_agent_and_the_station() {
    use atem_client::control::{CustodyPutResult, Heads};
    use atem_client::custody::ReferenceStore;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let (log, _) = pin_phone_log(&mut rig, root);
        let agent = custody_agent(&mut rig, root);
        let cred = crate::paths::CredPaths::in_dir(&root.join("profile"));
        let mut sent = rig.app.astation_client.capture_sent_for_test();
        rig.app.astation_routed = true;
        rig.app.astation_link_gen = 7;
        rig.bridge.features = custody_alone();
        rig.bridge.work.store = None;
        rig.bridge.work.available = true;
        rig.bridge.work.refresh = Instant::now();
        pass(&mut rig);
        assert!(rig.bridge.custody_status().is_some());
        pass_until(&mut rig, "the agent seen, pending", |rig| {
            rig.bridge
                .custody_status()
                .is_some_and(|l| l.starts_with(crate::runtime::custody::driver::PENDING))
        });
        assert!(calls(&mut sent).is_empty(), "nothing before the heads");
        assert!(
            rig.bridge
                .custody_status()
                .unwrap()
                .contains("waits for the Station link"),
            "{:?}",
            rig.bridge.custody_status()
        );
        let heads = Heads {
            feeds: Vec::new(),
            membership: log.log.head(),
        };
        from_station(&mut rig, heads.to_json().unwrap().to_string());
        let mut put = None;
        pass_until(&mut rig, "the Mac's copy put", |_| {
            put = calls(&mut sent)
                .into_iter()
                .find(|c| c["op"] == "custody_put");
            put.is_some()
        });
        let put = put.unwrap();
        let object = CustodyObject::parse(put["object"].to_string().as_bytes()).unwrap();
        let rotation = object.body().rotation.clone();
        assert_eq!((rotation.host_trust_gen, rotation.epoch), (1, 1));
        assert_eq!(object.body().custodian.device_id, MAC);
        assert!(cred.device_keys_next.exists(), "written before the put");
        // The Station stores it; the answer goes to the agent: done, complete.
        let mut store = ReferenceStore::default();
        let answer = store.put(&object.to_bytes(), "host", &log.log);
        let result =
            CustodyPutResult::of_answer(put["request_id"].as_str().unwrap().to_string(), &answer)
                .unwrap();
        from_station(&mut rig, result.to_text().unwrap());
        pass_until(&mut rig, "the rotation complete", |_| {
            !cred.device_keys_next.exists()
        });
        let sealed =
            crate::memory::storage_key::SealedDeviceKeys::load_from(&cred.device_keys_sealed)
                .unwrap()
                .unwrap();
        assert_eq!(sealed.storage_kid, rotation.storage_kid);
        assert_eq!(
            crate::memory::storage_key::SealedDeviceKeys::load_from(&cred.device_keys_prev)
                .unwrap()
                .unwrap()
                .storage_kid,
            OLD_KID
        );
        pass_until(&mut rig, "the key held by the Mac", |rig| {
            rig.bridge.custody_status().as_deref()
                == Some("sealed for 1 custodian (epoch 1, generation 1)")
        });
        // Nothing more is due: no begin, no put.
        for _ in 0..20 {
            pass(&mut rig);
        }
        assert!(
            calls(&mut sent).iter().all(|c| c["op"] != "custody_put"),
            "nothing put again"
        );
        let status = agent.custody_status().unwrap();
        assert!(!status.pending && status.rotation.is_none(), "{status:?}");
    });
}

/// A runtime restart in the middle of a rotation (the agent, another
/// process, goes on): a fresh driver takes the agent's live rotation up at
/// its first look, puts the Mac's copy again from `custody_seal_for` (the
/// same bytes: the Station answers `unchanged`, which the agent reads
/// done) and completes it; it begins no other rotation.
#[test]
fn a_fresh_driver_takes_up_the_agents_live_rotation() {
    use atem_client::control::{CustodyPutResult, Heads};
    use atem_client::custody::{Outcome, ReferenceStore};
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let (log, _) = pin_phone_log(&mut rig, root);
        let agent = custody_agent(&mut rig, root);
        let cred = crate::paths::CredPaths::in_dir(&root.join("profile"));
        let mut sent = rig.app.astation_client.capture_sent_for_test();
        rig.app.astation_routed = true;
        rig.app.astation_link_gen = 7;
        rig.bridge.features = custody_alone();
        rig.bridge.work.store = None;
        rig.bridge.work.available = true;
        rig.bridge.work.refresh = Instant::now();
        let heads = Heads {
            feeds: Vec::new(),
            membership: log.log.head(),
        }
        .to_json()
        .unwrap()
        .to_string();
        from_station(&mut rig, heads.clone());
        let mut put = None;
        pass_until(&mut rig, "the Mac's copy put", |_| {
            put = calls(&mut sent)
                .into_iter()
                .find(|c| c["op"] == "custody_put");
            put.is_some()
        });
        let first = put.unwrap();
        let mut store = ReferenceStore::default();
        store.put(first["object"].to_string().as_bytes(), "host", &log.log);
        // The runtime restarts: a fresh driver (the puts' client starts
        // afresh with a new link generation too).
        rig.bridge.custody = crate::runtime::custody::Custody::new(Arc::new(
            crate::runtime::custody::jobs::Given(agent.clone(), None),
        ));
        rig.app.astation_link_gen = 8;
        pass(&mut rig);
        from_station(&mut rig, heads);
        let mut again = None;
        pass_until(&mut rig, "the copy put again", |_| {
            again = calls(&mut sent)
                .into_iter()
                .find(|c| c["op"] == "custody_put");
            again.is_some()
        });
        let again = again.unwrap();
        assert_eq!(again["object"], first["object"], "the same bytes");
        assert_ne!(again["request_id"], first["request_id"]);
        let answer = store.put(again["object"].to_string().as_bytes(), "host", &log.log);
        assert_eq!(answer.outcome, Outcome::Unchanged);
        let result =
            CustodyPutResult::of_answer(again["request_id"].as_str().unwrap().to_string(), &answer)
                .unwrap();
        from_station(&mut rig, result.to_text().unwrap());
        pass_until(&mut rig, "the rotation complete", |_| {
            !cred.device_keys_next.exists()
        });
        let status = agent.custody_status().unwrap();
        assert_eq!(
            status.last_complete.map(|f| f.epoch),
            Some(1),
            "no other rotation"
        );
    });
}
