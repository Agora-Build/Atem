use super::*;
use atem_client::account_key::{KeyNeed, KeyStatus};
use atem_client::encoding::Hash32;
use std::sync::Mutex;

const KID: &str = "0123abcd";

fn report(state: Option<KeyMode>, held: bool, migration: bool) -> KeyReport {
    KeyReport {
        status: KeyStatus {
            head: Head {
                seq: 3,
                hash: Hash32([3; 32]),
            },
            current_kid: Some(KID.into()),
            listed: vec![KID.into()],
            retired: Vec::new(),
            state,
            locked: false,
            held: if held { vec![KID.into()] } else { vec![] },
            lacking: (!held).then(|| KID.into()),
            need: if !held {
                Some(KeyNeed::Grant)
            } else if migration {
                Some(KeyNeed::On)
            } else {
                None
            },
            pending: 0,
        },
        migration: migration.then(|| MigrationReport {
            kid: KID.into(),
            state_hash: Hash32([1; 32]),
            key_proof: [2; 32],
        }),
        device_id: "dev-1".into(),
        device_pub: [5; 32],
        plain_readable: false,
    }
}

/// A migrator that answers what it is told, counting its passes.
struct Scripted {
    answer: Mutex<Result<Option<MigrationReport>, String>>,
    runs: Mutex<usize>,
}

impl Migrator for Scripted {
    fn migrate(&self) -> Result<Option<MigrationReport>, String> {
        *self.runs.lock().unwrap() += 1;
        self.answer.lock().unwrap().clone()
    }
}

fn wait(migration: &mut Migration, now: u64) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        if let Some(kept) = migration.poll(now) {
            return kept;
        }
        assert!(std::time::Instant::now() < deadline, "the pass never ended");
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
}

/// A pass is due only under the counting `enabling` state with its key
/// held and no report served; one at a time; a failed one is tried again
/// after [`MIGRATION_RETRY_MS`]; one that kept its report isn't run again
/// while the report is served.
#[test]
fn a_migration_runs_once_due_and_again_only_after_a_failure_waits() {
    let scripted = Arc::new(Scripted {
        answer: Mutex::new(Err("the relay is down".into())),
        runs: Mutex::new(0),
    });
    let mut migration = Migration::new(scripted.clone());
    assert_eq!(
        migration.due(&report(None, true, false), 0),
        None,
        "no state"
    );
    assert_eq!(
        migration.due(&report(Some(KeyMode::On), true, false), 0),
        None,
        "on: nothing to migrate"
    );
    assert_eq!(
        migration.due(&report(Some(KeyMode::Enabling), false, false), 0),
        None,
        "the key isn't held"
    );
    assert_eq!(
        migration.due(&report(Some(KeyMode::Enabling), true, true), 0),
        None,
        "a report is served"
    );
    let ready = report(Some(KeyMode::Enabling), true, false);
    assert_eq!(migration.due(&ready, 0).as_deref(), Some(KID));
    migration.start(KID.into());
    assert!(migration.running());
    assert_eq!(migration.due(&ready, 0), None, "one at a time");
    assert!(!wait(&mut migration, 10));
    assert_eq!(migration.due(&ready, 10 + MIGRATION_RETRY_MS - 1), None);
    assert_eq!(
        migration.due(&ready, 10 + MIGRATION_RETRY_MS).as_deref(),
        Some(KID)
    );
    *scripted.answer.lock().unwrap() = Ok(Some(MigrationReport {
        kid: KID.into(),
        state_hash: Hash32([1; 32]),
        key_proof: [2; 32],
    }));
    migration.start(KID.into());
    assert!(wait(&mut migration, 20 + MIGRATION_RETRY_MS));
    assert_eq!(*scripted.runs.lock().unwrap(), 2);
}

/// `atem status`'s `Memory key:` value, each case from a fixed status.
#[test]
fn each_memory_key_line() {
    let line =
        |state, held, migration, asked| status_line(&report(state, held, migration).status, asked);
    assert_eq!(
        line(Some(KeyMode::On), true, false, None),
        format!("{KID} (on)")
    );
    assert_eq!(
        line(Some(KeyMode::Enabling), true, false, None),
        format!("{KID} (migrating to it)")
    );
    assert_eq!(
        line(Some(KeyMode::Enabling), true, true, None),
        format!("{KID} (migrated; waiting for a manager's on)")
    );
    assert_eq!(
        line(None, false, false, Some(2)),
        format!("waiting for a manager (this host lacks key {KID}; 2 managers asked)")
    );
    assert_eq!(
        line(None, false, false, Some(1)),
        format!("waiting for a manager (this host lacks key {KID}; 1 manager asked)")
    );
    assert_eq!(
        line(None, false, false, None),
        format!("waiting for a manager (this host lacks key {KID})")
    );
    let mut waiting = report(None, true, false).status;
    waiting.need = Some(KeyNeed::State);
    waiting.pending = 2;
    assert_eq!(
        status_line(&waiting, None),
        format!("waiting for a manager's signed state (key {KID}), 2 items pending")
    );
    let mut none = report(None, false, false).status;
    none.current_kid = None;
    none.listed.clear();
    none.lacking = None;
    none.need = None;
    none.pending = 1;
    assert_eq!(
        status_line(&none, Some(0)),
        "none yet (the account has no K backup; a manager creates the key), 1 item pending"
    );
    let mut locked = report(Some(KeyMode::On), false, false).status;
    locked.locked = true;
    locked.held.clear();
    locked.lacking = None;
    locked.need = None;
    assert_eq!(
        status_line(&locked, None),
        format!("{KID} (locked: run `atem cred unlock`)")
    );
}
