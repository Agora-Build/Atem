// K rotation v2's keys pass in the bridge (review 2 of PR B, M8), on the
// local rig: a pinned list whose newest `k_backup` names KID, an in-process
// cred agent (`Given`) and a migrator that reports through it. The glue the
// units don't see: the status read and refreshed, a migration due → started
// → failed (said) → kept (need `on`), `on` ending the need, the idle hold
// following it (never on an agent that can't be read: re-review M-1), an
// absent agent read as such, a re-pin resetting what counts through the
// path that restarts the channels (M1; re-review M-4).
// Included into the host-work bridge's local tests (`include!`).

use atem_client::account_key::{
    HostKeyIdentity, KeyMode, KeySigned, key_grant_request, key_state_request, sign_key_statement,
};
use std::sync::Mutex;

const KID: &str = "7a3c9e10";

/// One pass of the rig's broker.
fn keys_pass(rig: &mut LocalRig) {
    for s in rig.sessions.values_mut() {
        s.pump();
    }
    rig.bridge.tick(&mut rig.app, &mut rig.sessions, false);
}

/// Passes (what counts read again at each) until `done`, at most 10 s.
#[track_caller]
fn keys_until(rig: &mut LocalRig, what: &str, mut done: impl FnMut(&mut LocalRig) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        rig.bridge.keys.next_refresh = 0;
        keys_pass(rig);
        if done(rig) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {what}: {:?}",
            rig.bridge.keys_status()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The list (the Mac's genesis, a `k_backup` naming KID, this host at
/// `trust_gen`) pinned in the rig's bridge, which opens it (a list changed
/// on disk ends every channel), and the Mac's test log.
fn pin_key_log(
    rig: &mut LocalRig,
    root: &Path,
    trust_gen: u64,
) -> crate::session_protocol::membership::r9log::TestLog {
    use crate::session_protocol::membership::r9log::{TestLog, secret};
    use crate::session_protocol::membership::{HostPin, MembershipHost};
    let mut log = TestLog::genesis("acct", &secret("keys astation"));
    log.k_backup(&[KID]);
    log.add_host("host", trust_gen, &secret("keys host"));
    let pairing = crate::profile::Sources::in_dir(&root.join("profile"))
        .paths
        .pairing;
    let pin = HostPin {
        host_id: "host".into(),
        host_trust_gen: trust_gen,
    };
    MembershipHost::pin(
        &pairing,
        &rig.bridge.dir,
        &pin,
        &log.log,
        &secret("keys host"),
    )
    .unwrap();
    rig.bridge.pairing = Some(pairing);
    rig.bridge.reopen_list_if_changed(&mut Cx {
        client: &rig.app.astation_client,
        sessions: &mut rig.sessions,
    });
    rig.bridge.pairing = None;
    assert!(rig.bridge.custody_list());
    log
}

/// A migrator that fails while `fail` holds, then has the agent keep its
/// report for KID (as `migrate_and_report` does after a read-back).
struct Reporting {
    agent: Arc<dyn crate::memory::cred_agent::CredAgentApi>,
    fail: Mutex<bool>,
}

impl crate::runtime::keys::Migrator for Reporting {
    fn migrate(
        &self,
        _: Option<&crate::memory::migration::PassInputs>,
    ) -> Result<crate::memory::migration::Migrated, String> {
        if *self.fail.lock().unwrap() {
            return Err("the relay refused the session".into());
        }
        self.agent
            .migration_report(KID, 0)
            .map(|report| crate::memory::migration::Migrated::Reported {
                report,
                inputs: crate::memory::migration::PassInputs {
                    names: atem_client::encoding::Hash32([0; 32]),
                    directory: None,
                },
            })
            .map_err(|e| format!("{e:#}"))
    }
}

#[test]
fn the_keys_pass_glue_in_the_bridge() {
    use crate::memory::cred_agent::CredAgentApi;
    use crate::memory::device_keys::DeviceKeys;
    use crate::memory::fake_astation::{ASTATION_ID, pin_device};
    use crate::memory::statements::FakeAstation;
    use crate::session_protocol::membership::r9log::{MAC, auth};
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let log = pin_key_log(&mut rig, root, 1);
        let cred = crate::paths::CredPaths::in_dir(&root.join("profile"));
        let keys = DeviceKeys::from_secrets([0x21; 32], [0x22; 32], [0x23; 32]);
        pin_device(
            &cred,
            ASTATION_ID,
            &FakeAstation::new(),
            &keys,
            true,
            "acct",
            "host",
        );
        keys.save_to(&cred.device_keys).unwrap();
        let agent: Arc<dyn CredAgentApi> = Arc::new(crate::memory::cred_agent::test_agent(&cred));
        let migrator = Arc::new(Reporting {
            agent: agent.clone(),
            fail: Mutex::new(true),
        });
        rig.bridge
            .keys
            .carrier
            .set_source(Arc::new(crate::runtime::custody::jobs::Given(
                agent.clone(),
                None,
            )));
        rig.bridge.keys.migration.set_migrator(migrator.clone());
        // The host lacks KID's K: it says so, and the need holds the runtime.
        keys_until(&mut rig, "the need", |rig| {
            rig.bridge.keys_status().is_some_and(|l| {
                l.starts_with(&format!("waiting for a manager (this host lacks key {KID}"))
            })
        });
        assert!(rig.bridge.keys_holds_runtime());
        // The Mac's `enabling` and grant: a migration is due; it fails, and
        // the status says so.
        let host = HostKeyIdentity {
            account_id: "acct".into(),
            device_id: "host".into(),
            device_pub: keys.device_pub(),
        };
        let sign = |request| match sign_key_statement(&log.keys, &auth(MAC), &request).unwrap() {
            KeySigned::State(state) => (Some(state), None),
            KeySigned::Grant(grant) => (None, Some(grant)),
        };
        let (enabling, _) = sign(key_state_request(&log.log, MAC, KeyMode::Enabling, KID).unwrap());
        let (_, grant) = sign(key_grant_request(&log.log, MAC, &host, KID, &[9; 32]).unwrap());
        agent.key_put(enabling.as_ref(), &[grant.unwrap()]).unwrap();
        keys_until(&mut rig, "the failed pass", |rig| {
            rig.bridge.keys_status().is_some_and(|l| {
                l.contains("the last pass failed") && l.contains("the relay refused the session")
            })
        });
        assert!(rig.bridge.keys_holds_runtime(), "a migration is still due");
        // An agent that can't be read holds nothing (re-review of PR B,
        // M-1): `Memory key:` says why instead.
        let given = Arc::new(crate::runtime::custody::jobs::Given(agent.clone(), None));
        rig.bridge
            .keys
            .carrier
            .set_source(Arc::new(crate::runtime::custody::jobs::NoAgent));
        keys_until(&mut rig, "no agent", |rig| {
            rig.bridge.keys_status().as_deref() == Some(crate::runtime::keys::STATUS_NO_AGENT)
        });
        assert!(!rig.bridge.keys_holds_runtime());
        rig.bridge.keys.carrier.set_source(given);
        keys_until(&mut rig, "the agent again", |rig| {
            rig.bridge.keys.unreadable.is_none()
        });
        assert!(rig.bridge.keys_holds_runtime());
        // The next pass keeps its report: the need is `on`.
        *migrator.fail.lock().unwrap() = false;
        rig.bridge.keys.migration = crate::runtime::keys::Migration::new(migrator.clone());
        keys_until(&mut rig, "the report", |rig| {
            rig.bridge.keys_status()
                == Some(format!("{KID} (migrated; waiting for a manager's on)"))
        });
        assert!(rig.bridge.keys_holds_runtime());
        // `on`: nothing more is needed, nothing holds the runtime.
        let (on, _) = sign(key_state_request(&log.log, MAC, KeyMode::On, KID).unwrap());
        agent.key_put(on.as_ref(), &[]).unwrap();
        keys_until(&mut rig, "on", |rig| {
            rig.bridge.keys_status() == Some(format!("{KID} (on)"))
        });
        assert!(!rig.bridge.keys_holds_runtime());
        // No agent: said as such (review 2 of PR B, I2).
        rig.bridge
            .keys
            .carrier
            .set_source(Arc::new(crate::runtime::custody::jobs::NoAgent));
        keys_until(&mut rig, "no agent", |rig| {
            rig.bridge.keys_status().as_deref() == Some(crate::runtime::keys::STATUS_NO_AGENT)
        });
        // A new identity (a re-pin: the list changed on disk, so every
        // channel ends) forgets what counts (review 2 of PR B, M1).
        pin_key_log(&mut rig, root, 2);
        assert_eq!(
            rig.bridge.keys_status().as_deref(),
            Some(crate::runtime::keys::STATUS_NOT_READ)
        );
    });
}
