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
        retired_by_on: Vec::new(),
        migration: migration.then(|| MigrationReport {
            kid: KID.into(),
            state_hash: Hash32([1; 32]),
            remaining: 0,
            key_proof: [2; 32],
        }),
        device_id: "dev-1".into(),
        device_pub: [5; 32],
    }
}

/// A migrator that answers what it is told, counting its passes and
/// keeping what each was asked to skip unless changed.
struct Scripted {
    answer: Mutex<Result<Migrated, String>>,
    runs: Mutex<usize>,
    asked: Mutex<Vec<Option<PassInputs>>>,
}

impl Scripted {
    fn answering(answer: Result<Migrated, String>) -> Arc<Scripted> {
        Arc::new(Scripted {
            answer: Mutex::new(answer),
            runs: Mutex::new(0),
            asked: Mutex::new(Vec::new()),
        })
    }
}

impl Migrator for Scripted {
    fn migrate(&self, unchanged: Option<&PassInputs>) -> Result<Migrated, String> {
        *self.runs.lock().unwrap() += 1;
        self.asked.lock().unwrap().push(unchanged.cloned());
        self.answer.lock().unwrap().clone()
    }
}

/// What a pass named rows with, told apart by `n`.
fn inputs(n: u8) -> PassInputs {
    PassInputs {
        names: Hash32([n; 32]),
        directory: Some(Hash32([n + 100; 32])),
    }
}

/// A pass that kept a report leaving `remaining` rows.
fn reported(remaining: u64, inputs: PassInputs) -> Migrated {
    Migrated::Reported {
        report: MigrationReport {
            kid: KID.into(),
            state_hash: Hash32([1; 32]),
            remaining,
            key_proof: [2; 32],
        },
        inputs,
    }
}

/// A whole pass under KID at the fixed head.
fn whole() -> Due {
    Due {
        kid: KID.into(),
        unchanged: None,
        head: report(None, true, false).status.head,
        listed: vec![KID.into()],
        held: vec![KID.into()],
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
    let scripted = Scripted::answering(Err("the relay is down".into()));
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
    assert_eq!(migration.due(&ready, 0), Some(whole()));
    migration.start(whole());
    assert!(migration.running());
    assert_eq!(migration.due(&ready, 0), None, "one at a time");
    assert!(!wait(&mut migration, 10));
    assert_eq!(migration.due(&ready, 10 + MIGRATION_RETRY_MS - 1), None);
    assert_eq!(
        migration.due(&ready, 10 + MIGRATION_RETRY_MS),
        Some(whole())
    );
    *scripted.answer.lock().unwrap() = Ok(reported(0, inputs(1)));
    migration.start(whole());
    assert!(wait(&mut migration, 20 + MIGRATION_RETRY_MS));
    assert_eq!(*scripted.runs.lock().unwrap(), 2);
}

/// A report that left rows (under projects this host couldn't name) is
/// served, and a later pass runs only when it could name more: every
/// [`MIGRATION_RETRY_MS`] one asked to skip unless the names it names rows
/// with changed (the migrator reads only the directory then), a whole one
/// once the committed head or the listed kids moved, and one an hour after
/// the last whole one anyway (the backstop). One that left none isn't run
/// again while served.
#[test]
fn a_report_that_left_rows_runs_again_only_when_it_could_name_more() {
    let scripted = Scripted::answering(Ok(reported(4, inputs(1))));
    let mut migration = Migration::new(scripted.clone());
    let mut served = report(Some(KeyMode::Enabling), true, true);
    served.migration.as_mut().unwrap().remaining = 4;
    served.status.need = None;
    assert_eq!(
        migration.due(&served, 0),
        Some(whole()),
        "a fresh runtime: a whole pass"
    );
    migration.start(whole());
    assert!(wait(&mut migration, 10), "kept");
    assert_eq!(migration.failure(KID), None);
    assert_eq!(migration.due(&served, 10 + MIGRATION_RETRY_MS - 1), None);
    let skip = migration.due(&served, 10 + MIGRATION_RETRY_MS).unwrap();
    assert_eq!(skip.unchanged, Some(inputs(1)));
    *scripted.answer.lock().unwrap() = Ok(Migrated::Unchanged);
    migration.start(skip);
    assert!(
        !wait(&mut migration, 20 + MIGRATION_RETRY_MS),
        "skipped: nothing kept"
    );
    assert_eq!(*scripted.asked.lock().unwrap(), [None, Some(inputs(1))]);
    let next = 20 + 2 * MIGRATION_RETRY_MS;
    assert_eq!(
        migration.due(&served, next).unwrap().unchanged,
        Some(inputs(1))
    );
    // The list moved, or another kid is listed: a whole pass.
    let mut moved = served.clone();
    moved.status.head = Head {
        seq: 4,
        hash: Hash32([4; 32]),
    };
    assert_eq!(migration.due(&moved, next).unwrap().unchanged, None);
    let mut listed = served.clone();
    listed.status.listed.push("89abcdef".into());
    assert_eq!(migration.due(&listed, next).unwrap().unchanged, None);
    // A newly held kid (a grant of an older one): a whole pass.
    let mut held = served.clone();
    held.status.held.push("89abcdef".into());
    assert_eq!(migration.due(&held, next).unwrap().unchanged, None);
    // The backstop: an hour after the last whole pass.
    assert_eq!(
        migration
            .due(&served, 10 + MIGRATION_BACKSTOP_MS - 1)
            .unwrap()
            .unchanged,
        Some(inputs(1))
    );
    let backstop = migration.due(&served, 10 + MIGRATION_BACKSTOP_MS).unwrap();
    assert_eq!(backstop, whole());
    // A pass that left nothing: never again while served.
    *scripted.answer.lock().unwrap() = Ok(reported(0, inputs(2)));
    migration.start(backstop);
    assert!(wait(&mut migration, 20 + MIGRATION_BACKSTOP_MS));
    let finished = report(Some(KeyMode::Enabling), true, true);
    assert_eq!(
        migration.due(&finished, 30 + 2 * MIGRATION_BACKSTOP_MS),
        None
    );
}

/// `atem status`'s `Memory key:` value, each case from a fixed status.
#[test]
fn each_memory_key_line() {
    let line = |state, held, migration, asked| {
        status_line(&report(state, held, migration).status, asked, None, 0)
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
    // A report that left rows says how many, and why; no `on` is asked.
    let mut left = report(Some(KeyMode::Enabling), true, true).status;
    left.need = None;
    assert_eq!(
        status_line(&left, Some(1), None, 3),
        format!(
            "{KID} (migrated but for 3 rows under projects this host has never used; a host that used them, or the project-name directory, finishes them; a manager's on waits until none are left)"
        )
    );
    assert_eq!(
        status_line(&left, None, None, 1),
        format!(
            "{KID} (migrated but for 1 row under projects this host has never used; a host that used them, or the project-name directory, finishes them; a manager's on waits until none are left: {NO_RUNTIME})"
        )
    );
    // A later pass that failed says so too (what to do may be in it).
    assert_eq!(
        status_line(
            &left,
            Some(1),
            Some(PassFailure {
                ago_ms: 2 * 60_000,
                why: "remove that version",
                retry_in_ms: 8 * 60_000,
            }),
            3
        ),
        format!(
            "{KID} (migrated but for 3 rows under projects this host has never used; a host that used them, or the project-name directory, finishes them; a manager's on waits until none are left; the last pass failed 2 min ago: remove that version; tried again in 8 min)"
        )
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
        status_line(&waiting, Some(2), None, 0),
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
        status_line(&none, Some(0), None, 0),
        "none yet (the account has no K backup; a manager creates the key), 1 item pending"
    );
    let mut locked = report(Some(KeyMode::On), false, false).status;
    locked.locked = true;
    locked.held.clear();
    locked.lacking = None;
    locked.need = None;
    assert_eq!(
        status_line(&locked, None, None, 0),
        format!("{KID} (locked: run `atem cred unlock`)")
    );
    // A runtime that runs but reports no key line (re-review 2 of PR B,
    // N-4): never "start it".
    assert_eq!(
        runtime_silent(line(Some(KeyMode::Enabling), true, false, None)),
        format!("{KID} (a migration to it is due: {RUNTIME_SILENT})")
    );
    // A retired current kid (review 2 of PR B, M7).
    let mut retired = report(Some(KeyMode::On), true, false).status;
    retired.retired = vec![KID.into()];
    assert_eq!(
        status_line(&retired, Some(2), None, 0),
        format!("{KID} (retired here: sealed writes wait for a manager's new key)")
    );
    // A migration whose last pass failed (review 2 of PR B, I3).
    let failing = report(Some(KeyMode::Enabling), true, false).status;
    assert_eq!(
        status_line(
            &failing,
            Some(2),
            Some(PassFailure {
                ago_ms: 3 * 60_000,
                why: "the relay refused the session",
                retry_in_ms: 7 * 60_000,
            }),
            0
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
    let scripted = Scripted::answering(Err("the relay refused the session".into()));
    let mut migration = Migration::new(scripted.clone());
    migration.start(whole());
    assert!(!wait(&mut migration, 20), "failed: no report");
    assert_eq!(
        migration.failure(KID),
        Some((20, "the relay refused the session"))
    );
    assert_eq!(migration.failure("89abcdef"), None);
    *scripted.answer.lock().unwrap() = Ok(reported(0, inputs(1)));
    migration.start(whole());
    assert!(wait(&mut migration, 40));
    assert_eq!(migration.failure(KID), None);
    // A new identity forgets what ended (review of PR B, N-2).
    *scripted.answer.lock().unwrap() = Err("the relay is down".into());
    migration.start(whole());
    assert!(!wait(&mut migration, 50));
    assert!(migration.failure(KID).is_some());
    migration.forget();
    assert_eq!(migration.failure(KID), None);
    let ready = report(Some(KeyMode::Enabling), true, false);
    assert_eq!(migration.due(&ready, 51), Some(whole()), "forgotten");
}
