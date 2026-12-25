// The lock state's pass in the bridge (`lock_pass.rs`), on the local rig
// with the cred agent of `custody/bridge_tests.rs`: included after it. The
// requests of `host.creds` end to end are `tests/custody_unlock_binary.rs`'s.

use crate::runtime::host_bridge::host_work_bridge::lock_pass::{LockSource, Locks};
use atem_client::account_key::SignedStatement;
use atem_client::session::creds::{CredCause, CredState, LockState};

/// A Station that hands out `lock`, and how often it was asked.
#[derive(Default)]
struct KeepsLock {
    lock: std::sync::Mutex<Option<SignedStatement>>,
    asked: std::sync::atomic::AtomicUsize,
}

impl KeepsLock {
    fn asked(&self) -> usize {
        self.asked.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl LockSource for KeepsLock {
    fn newest(&self) -> Result<Option<SignedStatement>, String> {
        self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(self.lock.lock().unwrap().clone())
    }
}

/// The rig's list pinned, its cred agent open for the whole host, and its
/// Station.
fn lock_rig(
    rig: &mut LocalRig,
    root: &Path,
) -> (
    TestLog,
    Arc<std::sync::Mutex<crate::memory::cred_agent::CredAgent>>,
    Arc<KeepsLock>,
) {
    let (log, _) = pin_phone_log(rig, root);
    let agent = custody_agent(rig, root);
    let station = Arc::new(KeepsLock::default());
    let source = crate::runtime::custody::jobs::Given(agent.clone(), None);
    let paths = crate::paths::CredPaths::in_dir(&root.join("profile"));
    rig.bridge.locks = Locks::new(Arc::new(source), station.clone(), Some(paths));
    (log, agent, station)
}

fn cred(rig: &LocalRig) -> CredState {
    rig.bridge.locks.holder.cred(&|_| false)
}

/// Passes until the lock state is `state`, begun by `cause`.
#[track_caller]
fn pass_until_state(rig: &mut LocalRig, state: LockState, cause: CredCause) {
    pass_until(rig, "the lock state", |rig| {
        let cred = cred(rig);
        cred.state == state && cred.cause == cause
    });
}

/// An unlock that waits for its grant: one the host's lock ends.
fn waiting_unlock(rig: &mut LocalRig) -> impl Fn() -> bool + use<> {
    use crate::runtime::custody::unlock::{Outcome, Unlocks, ask};
    let unlocks = Unlocks::new();
    rig.bridge.set_unlocks(unlocks.clone());
    let request = unlocks.request(
        uuid::Uuid::new_v4().to_string(),
        b"a request".to_vec(),
        [7; 64],
        "0a1b2c3d".into(),
        300_000,
    );
    struct NoAgent;
    impl CredAgentApi for NoAgent {
        fn call(
            &self,
            _: crate::memory::cred_agent::Request,
        ) -> anyhow::Result<crate::memory::cred_agent::Reply> {
            anyhow::bail!("no grant comes")
        }
    }
    let run = unlocks.start(Arc::new(NoAgent), ask(Some("ses-1")), request);
    move || matches!(unlocks.outcome(run), Some(Outcome::Withdrawn(_)))
}

/// `GET device` is asked once for each Station link, and a statement in it
/// that locks the host does so, whatever was open.
#[test]
fn the_stations_statement_is_read_when_the_link_comes_up() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        rig.unpin();
        assert!(rig.bridge.locked_status().is_none(), "no list pinned");
        let (log, agent, station) = lock_rig(&mut rig, root);
        assert_eq!(cred(&rig).state, LockState::Locked, "a host that starts");
        assert_eq!(rig.bridge.locked_status().unwrap().cause, "start");
        pass_until_state(&mut rig, LockState::Unlocked, CredCause::Grant);
        assert!(rig.bridge.locked_status().is_none());
        assert_eq!(station.asked(), 0, "no Station link");

        rig.app.astation_routed = true;
        rig.app.astation_link_gen = 7;
        pass_until(&mut rig, "the first ask", |_| station.asked() == 1);
        for _ in 0..3 {
            pass(&mut rig);
        }
        assert_eq!(station.asked(), 1);
        assert_eq!(cred(&rig).state, LockState::Unlocked, "it keeps none");

        let ended = waiting_unlock(&mut rig);
        *station.lock.lock().unwrap() = Some(log.host_lock(MAC, "host", 4, (true, true)));
        rig.app.astation_link_gen = 8;
        pass_until_state(&mut rig, LockState::Locked, CredCause::Manager);
        assert_eq!(station.asked(), 2);
        assert_eq!((cred(&rig).lock, cred(&rig).by.as_deref()), (4, Some(MAC)));
        assert!(!agent.status().unwrap().unlocked);
        assert!(ended(), "the lock ended the unlock that was open");
    });
}

/// Station refusing the host's route locks it once while it does; the list
/// it holds still names the host, so nothing is deleted.
#[test]
fn a_host_station_refuses_locks_and_keeps_its_keys() {
    use crate::app::retry::Failure;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let (_, agent, _) = lock_rig(&mut rig, root);
        pass_until_state(&mut rig, LockState::Unlocked, CredCause::Grant);
        rig.app.connect_retry.failed(Failure::UnknownHost);
        pass_until_state(&mut rig, LockState::Locked, CredCause::Removed);
        assert!(!agent.status().unwrap().unlocked);
        let sealed = root.join("profile/cred/device_keys.sealed");
        assert!(sealed.exists());
    });
}

/// The entries a Station still answers a host it refused are a carriage as
/// any: its own `remove_host` among them locks the host, and its keys go.
#[test]
fn a_host_that_reads_its_removal_deletes_its_keys() {
    use crate::app::retry::Failure;
    use atem_client::membership::entry::Action;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let (mut log, agent, _) = lock_rig(&mut rig, root);
        pass_until_state(&mut rig, LockState::Unlocked, CredCause::Grant);
        let known = log.entries.len();
        log.add_native("dev-tablet", &["view"]);
        let host_id = "host".to_string();
        log.append(MAC, Action::RemoveHost { host_id });
        let pages = log.entries[known..].iter();
        rig.app.removal = pages.map(|e| vec![e.object().clone()]).collect();
        rig.app.connect_retry.failed(Failure::UnknownHost);
        pass_until_state(&mut rig, LockState::Locked, CredCause::Removed);
        assert!(rig.app.removal.is_empty());
        assert!(!agent.status().unwrap().unlocked);
        let cred = root.join("profile/cred");
        assert!(!cred.join("device_keys.sealed").exists());
        assert!(!cred.join("unlock_auth_key").exists());
    });
}

/// An entry that takes this host out of a project drops what it opened;
/// one that puts it into another doesn't.
#[test]
fn a_host_that_leaves_a_project_is_told_once() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let (mut log, _, _) = lock_rig(&mut rig, root);
        let locks = &mut rig.bridge.locks;
        assert_eq!(locks.left_project(&log.log, "host"), None, "the first look");
        assert_eq!(locks.left_project(&log.log, "host"), Some(false));
        log.set_project("app", &["host"], false);
        log.set_project("web", &["host"], false);
        assert_eq!(locks.left_project(&log.log, "host"), Some(false), "joined");
        log.set_project("app", &[], false);
        assert_eq!(locks.left_project(&log.log, "host"), Some(true));
        assert_eq!(locks.left_project(&log.log, "host"), Some(false));
        log.remove_project("web");
        assert_eq!(locks.left_project(&log.log, "host"), Some(true));
    });
}

/// A read's lock statement reaches the holder, and the read is told once it
/// was judged.
#[test]
fn a_reads_statement_is_judged_before_it_goes_on() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let (log, agent, _) = lock_rig(&mut rig, root);
        pass_until_state(&mut rig, LockState::Unlocked, CredCause::Grant);
        let of_phone = log.host_lock("dev-phone", "host", 1, (true, true));
        rig.bridge.lock_statement(of_phone, 5).unwrap();
        let mut heeded = Vec::new();
        pass_until(&mut rig, "the refusal", |rig| {
            heeded = rig.bridge.take_heeded();
            !heeded.is_empty()
        });
        assert!(matches!(&heeded[..], [(5, Err(_))]), "{heeded:?}");
        assert!(agent.status().unwrap().unlocked);

        let lock = log.host_lock(MAC, "host", 1, (true, true));
        rig.bridge.lock_statement(lock, 6).unwrap();
        pass_until(&mut rig, "the judgement", |rig| {
            heeded = rig.bridge.take_heeded();
            !heeded.is_empty()
        });
        assert_eq!(heeded, [(6, Ok(()))]);
        assert!(!agent.status().unwrap().unlocked, "locked by then");
        assert_eq!(cred(&rig).cause, CredCause::Manager);

        rig.unpin();
        let lock = log.host_lock(MAC, "host", 2, (true, true));
        assert!(rig.bridge.lock_statement(lock, 7).is_err());
    });
}
