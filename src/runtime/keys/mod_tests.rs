use super::*;
use atem_client::account_key::{KeyNeed, KeyStatus, MigrationReport};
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
        history: crate::memory::cred_agent::KeyHistory::Encrypted,
    }
}

/// A migrator that answers what it is told, counting its passes.
struct Scripted {
    answer: Mutex<Result<Option<Migrated>, String>>,
    runs: Mutex<usize>,
}

impl Migrator for Scripted {
    fn migrate(&self) -> Result<Option<Migrated>, String> {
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
    *scripted.answer.lock().unwrap() = Ok(Some(Migrated::Reported(MigrationReport {
        kid: KID.into(),
        state_hash: Hash32([1; 32]),
        key_proof: [2; 32],
    })));
    migration.start(KID.into());
    assert!(wait(&mut migration, 20 + MIGRATION_RETRY_MS));
    assert_eq!(*scripted.runs.lock().unwrap(), 2);
}

/// A pass that held plain rows without a report (re-review of PR B, I-1
/// (a)) keeps nothing, is no failure, says what it held for its kid, is
/// checked again after [`MIGRATION_RETRY_MS`], and a later report ends it;
/// a new identity forgets it (review of PR B, N-2).
#[test]
fn a_pass_that_held_plain_rows_keeps_no_report_and_says_so() {
    let held = HeldPlain {
        memories: 2,
        skills: 1,
        vault_fields: 3,
    };
    let scripted = Arc::new(Scripted {
        answer: Mutex::new(Ok(Some(Migrated::Held(held)))),
        runs: Mutex::new(0),
    });
    let mut migration = Migration::new(scripted.clone());
    let ready = report(Some(KeyMode::Enabling), true, false);
    migration.start(KID.into());
    assert!(!wait(&mut migration, 50), "held: no report");
    assert_eq!(migration.held(KID), Some((50, held)));
    assert_eq!(migration.failure(KID), None, "no failure");
    assert_eq!(migration.held("89abcdef"), None);
    assert_eq!(migration.due(&ready, 50 + MIGRATION_RETRY_MS - 1), None);
    assert_eq!(
        migration.due(&ready, 50 + MIGRATION_RETRY_MS).as_deref(),
        Some(KID)
    );
    assert_eq!(
        status_line(
            &ready.status,
            Some(2),
            Some(PassNote::Held {
                rows: held.total(),
                retry_in_ms: 4 * 60_000,
            })
        ),
        format!(
            "{KID} (migrating to it; 6 items the relay served in plain text are held, never sealed or applied to agents: this host has no sign the account was encrypted before, so they may be its legacy rows, and it keeps no migration report meanwhile; the owner decides in Astation (#130's quarantine); checked again in 4 min)"
        )
    );
    *scripted.answer.lock().unwrap() = Ok(Some(Migrated::Reported(MigrationReport {
        kid: KID.into(),
        state_hash: Hash32([1; 32]),
        key_proof: [2; 32],
    })));
    migration.start(KID.into());
    assert!(wait(&mut migration, 60 + MIGRATION_RETRY_MS));
    assert_eq!(migration.held(KID), None, "a report ends it");
    *scripted.answer.lock().unwrap() = Ok(Some(Migrated::Held(held)));
    migration.start(KID.into());
    assert!(!wait(&mut migration, 70));
    migration.forget();
    assert_eq!(migration.held(KID), None);
    assert_eq!(migration.due(&ready, 71).as_deref(), Some(KID), "forgotten");
}

/// `atem status`'s `Memory key:` value, each case from a fixed status.
#[test]
fn each_memory_key_line() {
    let line = |state, held, migration, asked| {
        status_line(&report(state, held, migration).status, asked, None)
    };
    assert_eq!(
        line(Some(KeyMode::On), true, false, None),
        format!("{KID} (on)")
    );
    assert_eq!(
        line(Some(KeyMode::Enabling), true, false, Some(1)),
        format!("{KID} (migrating to it)")
    );
    assert_eq!(
        line(Some(KeyMode::Enabling), true, true, Some(1)),
        format!("{KID} (migrated; waiting for a manager's on)")
    );
    // No runtime: nothing migrates or asks (re-review of PR B, M-2).
    assert_eq!(
        line(Some(KeyMode::Enabling), true, false, None),
        format!("{KID} (a migration to it is due: {NO_RUNTIME})")
    );
    assert_eq!(
        line(Some(KeyMode::Enabling), true, true, None),
        format!("{KID} (migrated; waiting for a manager's on: {NO_RUNTIME})")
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
        format!("waiting for a manager (this host lacks key {KID}; {NO_RUNTIME})"),
        "no runtime: nothing asks (review 2 of PR B, I4)"
    );
    assert_eq!(
        line(None, false, false, Some(0)),
        format!(
            "waiting for a manager (this host lacks key {KID}; no manager asked yet: no custodian is at the head, the link is down, or hints wait (the device list's recovery, a halted journal))"
        )
    );
    let mut waiting = report(None, true, false).status;
    waiting.need = Some(KeyNeed::State);
    waiting.pending = 2;
    assert_eq!(
        status_line(&waiting, Some(2), None),
        format!(
            "waiting for a manager's signed state (key {KID}; 2 managers asked), 2 items pending"
        )
    );
    let mut none = report(None, false, false).status;
    none.current_kid = None;
    none.listed.clear();
    none.lacking = None;
    none.need = None;
    none.pending = 1;
    assert_eq!(
        status_line(&none, Some(0), None),
        "none yet (the account has no K backup; a manager creates the key), 1 item pending"
    );
    let mut locked = report(Some(KeyMode::On), false, false).status;
    locked.locked = true;
    locked.held.clear();
    locked.lacking = None;
    locked.need = None;
    assert_eq!(
        status_line(&locked, None, None),
        format!("{KID} (locked: run `atem cred unlock`)")
    );
    // A retired current kid (review 2 of PR B, M7).
    let mut retired = report(Some(KeyMode::On), true, false).status;
    retired.retired = vec![KID.into()];
    assert_eq!(
        status_line(&retired, Some(2), None),
        format!("{KID} (retired here: sealed writes wait for a manager's new key)")
    );
    // A migration whose last pass failed (review 2 of PR B, I3).
    let failing = report(Some(KeyMode::Enabling), true, false).status;
    assert_eq!(
        status_line(
            &failing,
            Some(2),
            Some(PassNote::Failed(PassFailure {
                ago_ms: 3 * 60_000,
                why: "the relay refused the session",
                retry_in_ms: 7 * 60_000
            }))
        ),
        format!(
            "{KID} (migrating to it; the last pass failed 3 min ago: the relay refused the session; tried again in 7 min; if it keeps failing, a manager signs on without this host's report, or re-pair it: atem unpair, then atem pair)"
        )
    );
    // What the runtime says while the agent can't be read (review 2 of PR B, I2).
    use crate::runtime::keys::carrier::Unread;
    assert_eq!(unread_line(&Unread::NoAgent), STATUS_NO_AGENT);
    assert_eq!(unread_line(&Unread::BookDamaged), STATUS_BOOK_DAMAGED);
    assert_eq!(
        unread_line(&Unread::Failed("list unavailable".into())),
        "unknown (list unavailable)"
    );
}

/// A pass's failure is kept for its kid until a later pass keeps a report
/// (review 2 of PR B, I3).
#[test]
fn a_failed_pass_is_kept_until_one_reports() {
    let scripted = Arc::new(Scripted {
        answer: Mutex::new(Err("the relay refused the session".into())),
        runs: Mutex::new(0),
    });
    let mut migration = Migration::new(scripted.clone());
    migration.start(KID.into());
    assert!(!wait(&mut migration, 20), "failed: no report");
    assert_eq!(
        migration.failure(KID),
        Some((20, "the relay refused the session"))
    );
    assert_eq!(migration.failure("89abcdef"), None);
    *scripted.answer.lock().unwrap() = Ok(Some(Migrated::Reported(MigrationReport {
        kid: KID.into(),
        state_hash: Hash32([1; 32]),
        key_proof: [2; 32],
    })));
    migration.start(KID.into());
    assert!(wait(&mut migration, 40));
    assert_eq!(migration.failure(KID), None);
}
