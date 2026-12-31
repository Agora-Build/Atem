// The lock state's pass in the bridge (`lock_pass.rs`), on the local rig
// with the cred agent of `custody/bridge_tests.rs`: included after it. The
// requests of `host.creds` end to end are `tests/custody_unlock_binary.rs`'s.

use crate::memory::may_hold::test_store::{names, open as store_of, put};
use crate::runtime::host_bridge::host_work_bridge::lock_pass::{CredReads, Locks};
use atem_client::account_key::SignedStatement;
use atem_client::custody::unlock::{Ask, AskedBy};
use atem_client::session::creds::{CredCause, CredState, LockState};

/// A Station that hands out `lock`, or doesn't answer, and how often it was
/// asked.
#[derive(Default)]
struct KeepsLock {
    lock: std::sync::Mutex<Option<SignedStatement>>,
    down: std::sync::atomic::AtomicBool,
    /// It keeps a request waiting for its answer.
    slow: std::sync::atomic::AtomicBool,
    asked: std::sync::atomic::AtomicUsize,
    /// What was read again, after an approval.
    read: std::sync::Mutex<Vec<String>>,
}

impl KeepsLock {
    fn asked(&self) -> usize {
        self.asked.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl CredReads for KeepsLock {
    fn newest_lock(&self) -> Result<Option<SignedStatement>, String> {
        self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        while self.slow.load(std::sync::atomic::Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(2));
        }
        if self.down.load(std::sync::atomic::Ordering::SeqCst) {
            return Err("HTTP 503".into());
        }
        Ok(self.lock.lock().unwrap().clone())
    }

    fn read_again(&self, request: &atem_client::credentials::CredRequest) -> Result<(), String> {
        let reference = request.reference.clone();
        self.read.lock().unwrap().push(reference);
        Ok(())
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
    let (agent, station) = open_agent(rig, root);
    (log, agent, station)
}

/// The rig's cred agent, open for the whole host, and its Station.
fn open_agent(
    rig: &mut LocalRig,
    root: &Path,
) -> (
    Arc<std::sync::Mutex<crate::memory::cred_agent::CredAgent>>,
    Arc<KeepsLock>,
) {
    let agent = custody_agent(rig, root);
    let station = Arc::new(KeepsLock::default());
    let source = crate::runtime::custody::jobs::Given(agent.clone(), None);
    let paths = crate::paths::CredPaths::in_dir(&root.join("profile"));
    rig.bridge.locks = Locks::new(Arc::new(source), station.clone(), Some(paths));
    (agent, station)
}

fn cred(rig: &LocalRig) -> CredState {
    rig.bridge.locks.holder.cred(&|_| false)
}

/// The store of the profile `root` has, with rows and unsent changes of
/// each group in `groups`, of this host (`own`) and of the account
/// (`global`), and Claude's own file recorded as written.
fn stored(root: &Path, groups: &[&str]) -> crate::memory::store::Store {
    use crate::memory::model::Scope;
    use crate::memory::place::Here;
    use crate::session_protocol::membership::r9log::group_id;
    let store = store_of(&crate::paths::CredPaths::in_dir(&root.join("profile")));
    for group in groups {
        put(&store, &Scope::Group(group_id(group)), group);
    }
    put(&store, &Scope::Host("host".into()), "own");
    put(&store, &Scope::Global, "global");
    let profile = root.join("profile");
    std::fs::create_dir_all(profile.join("home/.claude")).unwrap();
    let here = Here::on(&profile, None, "host".into(), None, false).unwrap();
    crate::memory::sync::apply_all(&store, &here.ctx).unwrap();
    store
}

/// Passes until the lock state is `state`, begun by `cause`.
#[track_caller]
fn pass_until_state(rig: &mut LocalRig, state: LockState, cause: CredCause) {
    pass_until(rig, "the lock state", |rig| {
        let cred = cred(rig);
        cred.state == state && cred.cause == cause
    });
}

/// An unlock of a session that waits for its grant: one the host's lock ends.
fn waiting_unlock(rig: &mut LocalRig) -> impl Fn() -> bool + use<> {
    let session_id = "ses-1".to_string();
    waiting_unlock_of(rig, AskedBy::Session { session_id })
}

/// An unlock asked for by `by`, and whether the host has ended it.
fn waiting_unlock_of(rig: &mut LocalRig, by: AskedBy) -> impl Fn() -> bool + use<> {
    use crate::runtime::custody::unlock::{Outcome, Unlocks};
    let unlocks = Unlocks::new();
    rig.bridge.set_unlocks(unlocks.clone());
    let request = unlocks.request(
        uuid::Uuid::new_v4().to_string(),
        b"a request".to_vec(),
        [7; 64],
        Ask { by, machine: None },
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
    let run = unlocks.start(Arc::new(NoAgent), request);
    move || matches!(unlocks.outcome(run), Some(Outcome::Withdrawn(_)))
}

/// The cred agent as it judges the grants of a host that may be locked by
/// hand: by what `cred/host_lock.json` keeps.
struct ByTheLock(crate::paths::CredPaths);

impl CredAgentApi for ByTheLock {
    fn call(
        &self,
        _: crate::memory::cred_agent::Request,
    ) -> anyhow::Result<crate::memory::cred_agent::Reply> {
        use crate::memory::cred_keys::Coded;
        use crate::memory::custody_grant::{LOCKED_BY_MANAGER, Unlocked};
        if crate::memory::host_lock::load(&self.0)
            .locked_by()
            .is_some()
        {
            return Err(Coded::error(LOCKED_BY_MANAGER, "locked by hand"));
        }
        Ok(crate::memory::cred_agent::Reply::CustodyUnlocked(
            Unlocked {
                storage_kid: "0a1b2c3d".into(),
                signer: MAC.into(),
                file: "current".into(),
                via_prev: false,
            },
        ))
    }
}

/// A grant that comes ahead of the statement that clears a lock by hand is
/// judged again once the host has that: from the Station, or over a channel
/// while the Station doesn't answer. It is refused after one read when the
/// lock stands, and when the Station can't be read.
#[test]
fn a_grant_ahead_of_its_lock_statement_waits_for_it() {
    use crate::runtime::custody::unlock::{Unlocks, ask};
    use std::sync::atomic::Ordering::SeqCst;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let (log, _agent, station) = lock_rig(&mut rig, root);
        let lock = |counter, locked| log.host_lock(MAC, "host", counter, (locked, true));
        let unlocks = Unlocks::new();
        rig.bridge.set_unlocks(unlocks.clone());
        let agent = ByTheLock(crate::paths::CredPaths::in_dir(&root.join("profile")));
        let agent: Arc<dyn CredAgentApi> = Arc::new(agent);
        // A grant for a new unlock, judged on a thread of its own: whether
        // it was taken.
        let grant = || {
            let request = unlocks.request(
                uuid::Uuid::new_v4().to_string(),
                b"a request".to_vec(),
                [7; 64],
                ask(None),
                "0a1b2c3d".into(),
                300_000,
            );
            let unlock_id = request.unlock_id.clone();
            unlocks.start(agent.clone(), request);
            let (unlocks, agent) = (unlocks.clone(), agent.clone());
            std::thread::spawn(move || {
                let grant = serde_json::from_value(serde_json::json!({
                    "grant": {"statement": "", "signature": ""},
                    "encapped_key": "", "ciphertext": "",
                }))
                .unwrap();
                let judged = unlocks.judge(agent.as_ref(), &unlock_id, "", &grant);
                judged.is_ok()
            })
        };
        let judged = |rig: &mut LocalRig, grant: std::thread::JoinHandle<bool>| {
            pass_until(rig, "the judgement", |_| grant.is_finished());
            grant.join().unwrap()
        };
        let locked_at = |rig: &mut LocalRig, counter| {
            rig.bridge.lock_statement(lock(counter, true), 1).unwrap();
            pass_until(rig, "the lock", |rig| cred(rig).lock == counter);
        };

        locked_at(&mut rig, 1);
        *station.lock.lock().unwrap() = Some(lock(1, true));
        let stands = grant();
        assert!(!judged(&mut rig, stands), "the lock stands");
        assert_eq!(station.asked(), 1);

        station.down.store(true, SeqCst);
        let unread = grant();
        assert!(!judged(&mut rig, unread), "the Station can't be read");
        assert_eq!(station.asked(), 2);
        assert!(rig.bridge.locks.ask.is_none(), "no link: not asked again");
        station.down.store(false, SeqCst);

        *station.lock.lock().unwrap() = Some(lock(2, false));
        let cleared = grant();
        assert!(judged(&mut rig, cleared), "cleared at the Station");
        assert_eq!((station.asked(), cred(&rig).lock), (3, 2));

        locked_at(&mut rig, 3);
        station.slow.store(true, SeqCst);
        let ahead = grant();
        pass_until(&mut rig, "the read", |_| station.asked() == 4);
        pass(&mut rig);
        assert!(!ahead.is_finished(), "it waits");
        rig.bridge.lock_statement(lock(4, false), 1).unwrap();
        assert!(judged(&mut rig, ahead), "cleared over the channel");
        station.slow.store(false, SeqCst);
    });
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

/// `atem cred lock && atem cred unlock`: the command ends the unlocks that
/// were open, and the copy of its lock that a manager's app then signs leaves
/// the new one open.
#[test]
fn an_unlock_right_after_a_lock_by_command_stays_open() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let (log, agent, _station) = lock_rig(&mut rig, root);
        pass_until_state(&mut rig, LockState::Unlocked, CredCause::Grant);
        let before = waiting_unlock_of(&mut rig, AskedBy::Person);
        let paths = crate::paths::CredPaths::in_dir(&root.join("profile"));
        crate::memory::host_lock::update(&paths, |kept| kept.command_since = Some(180)).unwrap();
        agent.lock_keys().unwrap();
        rig.bridge.locked_by_command();
        assert!(before());

        let ended = waiting_unlock_of(&mut rig, AskedBy::Person);
        pass_until_state(&mut rig, LockState::Locked, CredCause::Command);
        let copy = log.host_lock(MAC, "host", 1, (true, true));
        rig.bridge.lock_statement(copy, 1).unwrap();
        pass_until(&mut rig, "the copy", |rig| cred(rig).lock == 1);
        assert_eq!(cred(&rig).cause, CredCause::Command);
        assert!(!ended(), "the unlock asked for after the lock goes on");
    });
}

/// One that doesn't answer is asked again until it does: a lock signed while
/// the host was away holds although the Station restarts as it comes back.
#[test]
fn a_station_that_does_not_answer_is_asked_for_the_statement_again() {
    use std::sync::atomic::Ordering::SeqCst;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let (log, agent, station) = lock_rig(&mut rig, root);
        pass_until_state(&mut rig, LockState::Unlocked, CredCause::Grant);
        *station.lock.lock().unwrap() = Some(log.host_lock(MAC, "host", 1, (true, true)));
        station.down.store(true, SeqCst);
        rig.app.astation_routed = true;
        rig.app.astation_link_gen = 7;
        for asked in 1..3 {
            pass_until(&mut rig, "the pause after a failure", |rig| {
                station.asked() == asked && rig.bridge.locks.ask.is_some()
            });
            let pause = rig.bridge.locks.ask.unwrap() - Instant::now();
            assert!(pause > Duration::from_secs(20), "{pause:?}");
            // The pause is over.
            rig.bridge.locks.ask = Some(Instant::now());
        }
        station.down.store(false, SeqCst);
        pass_until_state(&mut rig, LockState::Locked, CredCause::Manager);
        assert!(!agent.status().unwrap().unlocked);
        assert_eq!(rig.bridge.locks.ask, None, "it answered");
    });
}

/// A host that starts asks for its unlock by itself, once, and only with the
/// Station's newest lock statement: not with no link, nor while the Station
/// doesn't answer. It is due again when that unlock couldn't be opened, and
/// not after the owner's denial. A statement that switches it off ends one
/// that is open.
#[test]
fn a_host_asks_by_itself_once_it_has_the_newest_statement() {
    use std::sync::atomic::Ordering::SeqCst;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let (log, agent, station) = lock_rig(&mut rig, root);
        agent.lock_keys().unwrap();
        pass_until(&mut rig, "the first look", |rig| {
            rig.bridge.locks.holder.may_ask()
        });
        pass(&mut rig);
        assert_eq!(rig.bridge.take_unlock_wanted(), None, "no link");

        station.down.store(true, SeqCst);
        rig.app.astation_routed = true;
        rig.app.astation_link_gen = 7;
        pass_until(&mut rig, "a read that fails", |rig| {
            station.asked() == 1 && rig.bridge.locks.ask.is_some()
        });
        assert_eq!(rig.bridge.take_unlock_wanted(), None, "not read");
        station.down.store(false, SeqCst);
        // The pause is over.
        rig.bridge.locks.ask = Some(Instant::now());
        let mut wanted = None;
        let mut until_wanted = |rig: &mut LocalRig| {
            pass_until(rig, "its own unlock", |rig| {
                wanted = rig.bridge.take_unlock_wanted();
                wanted.is_some()
            });
            assert_eq!(wanted, Some(AskedBy::Auto));
            pass(rig);
            assert_eq!(rig.bridge.take_unlock_wanted(), None, "once");
        };
        until_wanted(&mut rig);
        rig.bridge.unlock_due();
        until_wanted(&mut rig);
        rig.bridge.unlock_denied();
        rig.bridge.unlock_due();
        pass(&mut rig);
        assert_eq!(rig.bridge.take_unlock_wanted(), None, "denied");

        let ended = waiting_unlock_of(&mut rig, AskedBy::Auto);
        pass(&mut rig);
        assert!(!ended());
        *station.lock.lock().unwrap() = Some(log.host_lock(MAC, "host", 1, (false, false)));
        rig.app.astation_link_gen = 8;
        pass_until(&mut rig, "the end of its own unlock", |_| ended());
        let ended = waiting_unlock_of(&mut rig, AskedBy::Person);
        pass(&mut rig);
        assert!(!ended(), "a person's goes on");
    });
}

/// A host that was removed, and is paired again while the account's recovery
/// is pending, isn't removed: the committed list still ends in the earlier
/// removal, and its new `add_host` is held behind the recovery. What it
/// stores stays too.
#[test]
fn a_host_paired_again_during_a_recovery_keeps_its_new_keys() {
    use crate::session_protocol::membership::{HostPin, MembershipHost};
    use atem_client::membership::entry::Action;
    use atem_client::membership::{HeldTail, Membership};
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let mut log = TestLog::genesis("acct", &secret("lost mac"));
        log.add_host("host", 1, &secret("the first pairing"));
        let host_id = "host".to_string();
        log.append(MAC, Action::RemoveHost { host_id });
        log.recovery_add_keyed("dev-kit", &secret("kit astation"));
        let host_pub = ed25519_dalek::SigningKey::from_bytes(&secret("delegated host"))
            .verifying_key()
            .to_bytes();
        log.add_host_pub_by("dev-kit", "host", 2, &host_pub);
        let genesis = log.genesis_hash();
        let list = Membership::verify_chain("acct", &genesis, &log.entries, &log.now).unwrap();
        let (index, on) = list.deferred.expect("held behind the recovery");
        let held = HeldTail {
            on,
            entries: log.entries[index..].to_vec(),
        };
        let pin = HostPin {
            host_id: "host".into(),
            host_trust_gen: 2,
        };
        rig.fresh_store();
        let pairing = crate::profile::Sources::in_dir(&root.join("profile"))
            .paths
            .pairing;
        let (dir, seed) = (rig.bridge.dir.clone(), secret("delegated host"));
        let (list, held) = (&list.membership, Some(&held));
        MembershipHost::pin_locked(&pairing, &dir, &pin, list, held, &seed, None, None).unwrap();
        rig.bridge.pairing = Some(pairing);
        rig.reopen_list();
        rig.bridge.pairing = None;
        let status = rig.bridge.device_list_status().expect("a pinned list");
        assert_eq!(status.state, "waiting");

        let store = stored(root, &["app"]);
        let (agent, _) = open_agent(&mut rig, root);
        pass_until_state(&mut rig, LockState::Unlocked, CredCause::Grant);
        assert!(agent.status().unwrap().unlocked);
        assert_eq!(names(&store), ["app", "global", "own"]);
        let profile = root.join("profile");
        for kept in [
            "cred/device_keys.sealed",
            "cred/unlock_auth_key",
            "pairing/host_channel_key",
        ] {
            assert!(profile.join(kept).exists(), "{kept}");
        }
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
/// any: its own `remove_host` among them locks the host, and its keys go,
/// with all it stores.
#[test]
fn a_host_that_reads_its_removal_deletes_its_keys() {
    use crate::app::retry::Failure;
    use atem_client::membership::entry::Action;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let (mut log, agent, _) = lock_rig(&mut rig, root);
        let store = stored(root, &[]);
        pass_until_state(&mut rig, LockState::Unlocked, CredCause::Grant);
        assert_eq!(names(&store), ["global", "own"]);
        let written = root.join("profile/home/.claude/CLAUDE.md");
        let written = || std::fs::read_to_string(&written).unwrap_or_default();
        assert!(written().contains("a fact of own"));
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
        let profile = root.join("profile");
        for gone in [
            "cred/device_keys.sealed",
            "cred/unlock_auth_key",
            "pairing/host_channel_key",
        ] {
            assert!(!profile.join(gone).exists(), "{gone}");
        }
        assert!(names(&store).is_empty());
        assert!(!written().contains("a fact of"), "{}", written());
        assert!(store.due_checkouts().unwrap().is_empty());
    });
}

/// An entry that takes this host out of a group drops what it opened;
/// one that puts it into another doesn't.
#[test]
fn a_host_that_leaves_a_group_is_told_once() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let (mut log, _, _) = lock_rig(&mut rig, root);
        let locks = &mut rig.bridge.locks;
        assert_eq!(locks.left_group(&log.log, "host"), None, "the first look");
        assert_eq!(locks.left_group(&log.log, "host"), Some(false));
        log.set_group("app", &["host"], false);
        log.set_group("web", &["host"], false);
        assert_eq!(locks.left_group(&log.log, "host"), Some(false), "joined");
        log.set_group("app", &[], false);
        assert_eq!(locks.left_group(&log.log, "host"), Some(true));
        assert_eq!(locks.left_group(&log.log, "host"), Some(false));
        log.remove_group("web");
        assert_eq!(locks.left_group(&log.log, "host"), Some(true));
    });
}

/// The runtime deletes what the host stores of a group when it commits the
/// entry that takes the host out of it, and at its first look, as it may
/// have stopped in between; never because Station refuses the host.
#[test]
fn a_host_that_leaves_a_group_deletes_what_it_stored_of_it() {
    use crate::app::retry::Failure;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let mut log = TestLog::genesis("acct", &secret("delegated astation"));
        log.add_host("host", 1, &secret("delegated host"));
        log.set_group("app", &["host"], false);
        log.set_group("web", &["host"], false);
        rig.pin(&root.join("profile"), &log, "delegated host");
        let store = stored(root, &["app", "web", "left"]);
        let _agent = open_agent(&mut rig, root);
        pass_until(&mut rig, "the first look", |_| {
            names(&store) == ["app", "global", "own", "web"]
        });

        let known = log.entries.len();
        log.set_group("app", &[], false);
        rig.app.connect_retry.failed(Failure::UnknownHost);
        pass_until_state(&mut rig, LockState::Locked, CredCause::Removed);
        assert_eq!(names(&store), ["app", "global", "own", "web"], "refused");

        let written = root.join("profile/home/.claude/CLAUDE.md");
        pass_until(&mut rig, "the agents' files", |_| {
            store.due_checkouts().unwrap().is_empty()
        });
        std::fs::remove_file(&written).unwrap();
        let pages = log.entries[known..].iter();
        rig.app.removal = pages.map(|e| vec![e.object().clone()]).collect();
        pass_until(&mut rig, "the entry", |_| {
            names(&store) == ["global", "own", "web"]
        });
        pass_until(&mut rig, "them again", |_| written.exists());
    });
}

/// A comparison that failed is tried again, with no other entry and no
/// start.
#[test]
fn a_comparison_that_failed_is_tried_again() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let _rig = lock_rig(&mut rig, root);
        drop(stored(root, &["left"]));
        let db = root.join("profile/knowledge.db");
        let aside = root.join("profile/aside.db");
        std::fs::rename(&db, &aside).unwrap();
        std::fs::write(&db, "no database, for a while").unwrap();
        pass_until(&mut rig, "it fails", |rig| {
            rig.bridge.locks.compare_failed.is_some()
        });
        // In one step: a comparison that finds no file there has nothing to do.
        std::fs::rename(&aside, &db).unwrap();
        pass_until(&mut rig, "the comparison", |rig| {
            rig.bridge.locks.compare_failed.is_none()
        });
        let store = store_of(&crate::paths::CredPaths::in_dir(&root.join("profile")));
        assert_eq!(names(&store), ["global", "own"]);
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
