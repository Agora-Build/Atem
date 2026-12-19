// A retired store's owed mailbox dones (Astation's answer (b), #120
// 7808168877): what is read of a retired file (read-only: each mailbox's
// cursor row and the dones it owed in that mailbox), whose they are (this
// host at an earlier trust generation, in its account and genesis), the
// bound, the record in the current store and a file that can't be read.
use super::*;
use crate::runtime::delegated::{mailbox_store, native_mail_store};
use atem_client::encoding::Hash32;
use atem_client::session::host_work::HostTarget;
use serde_json::json;

const MAILBOX: &str = "9d2f6c1e-3b4a-4c5d-8e6f-7a8b9c0d1e2f";
const MAILBOX_2: &str = "3e9fd05f-183e-4b70-be0e-3ffa66120f48";
const NATIVE: &str = "4c1b8a2e-7d3f-4e6a-9b5c-1d2e3f4a5b6c";
/// The retirement's time (the file's `<ms>`).
const AT: u64 = 1_800_000_000_000;

fn identity(account: &str, host_trust_gen: u64, genesis: u8) -> HostIdentity {
    HostIdentity {
        host: HostTarget {
            account_id: account.into(),
            atem_device_id: "host".into(),
            host_trust_gen,
        },
        genesis: Some(Hash32([genesis; 32])),
        host_key: None,
    }
}

/// A store in `dir` bound to `old`, its two mailboxes read (host senders'
/// at `MAILBOX`, the native mailbox at `NATIVE`) and owing `host` and
/// `native` dones there, retired at [`AT`]: the file's path.
fn retired(dir: &Path, old: &HostIdentity, host: &[u64], native: &[u64]) -> std::path::PathBuf {
    let store = Store::open(dir).unwrap();
    store.bind(&old.host).unwrap();
    mailbox_store::prepare(&store).unwrap();
    native_mail_store::prepare(&store).unwrap();
    for (kind, mailbox, owed) in [
        (MailboxKind::Host, MAILBOX, host),
        (MailboxKind::Native, NATIVE, native),
    ] {
        mailbox_store::mark_reset_in(&store, kind, old, mailbox).unwrap();
        for position in owed {
            store
                .db
                .execute(
                    &Tables::of(kind)
                        .sql("INSERT INTO {p}dones(mailbox_id, position) VALUES(?1, ?2)"),
                    params![mailbox, position],
                )
                .unwrap();
        }
    }
    // A stray row of another mailbox: never read (the cursor's alone are).
    store
        .db
        .execute(
            "INSERT INTO mailbox_dones(mailbox_id, position) VALUES(?1, 1)",
            [MAILBOX_2],
        )
        .unwrap();
    store.retire(AT).unwrap()
}

/// The current store of `now` in `dir` (the new identity's).
fn current(dir: &Path, now: &HostIdentity) -> Store {
    let store = Store::open(dir).unwrap();
    store.bind(&now.host).unwrap();
    store
}

fn done(kind: MailboxKind, mailbox: &str, position: u64) -> RetiredDone {
    RetiredDone {
        kind,
        mailbox_id: mailbox.into(),
        position,
    }
}

fn why_of(store: &Store, file: &str) -> Option<String> {
    store
        .db
        .query_row(
            "SELECT why FROM retired_stores_done WHERE file=?1",
            [file],
            |r| r.get(0),
        )
        .optional()
        .unwrap()
}

/// Of a retired store of this host at an earlier generation (its account
/// and genesis), each mailbox's owed dones in its cursor's mailbox, both
/// mailboxes, its bound its retirement plus [`RETIRED_DONES_FOR_MS`]; the
/// file is read only (its bytes as they were).
#[test]
fn a_retired_stores_owed_dones_are_read_from_its_cursors_mailboxes() {
    let dir = tempfile::tempdir().unwrap();
    let old = identity("acct", 1, 9);
    let path = retired(dir.path(), &old, &[3, 5], &[2]);
    let before = std::fs::read(&path).unwrap();
    let now = identity("acct", 2, 9);
    let store = current(dir.path(), &now);
    let mut logged = BTreeSet::new();
    let found = scan(&store, &now, AT + 1_000, None, &mut logged).unwrap();
    let file = path.file_name().unwrap().to_str().unwrap().to_string();
    assert_eq!(
        found,
        [RetiredStore {
            file: file.clone(),
            until_ms: AT + RETIRED_DONES_FOR_MS,
            until_d: None,
            owed: vec![
                done(MailboxKind::Host, MAILBOX, 3),
                done(MailboxKind::Host, MAILBOX, 5),
                done(MailboxKind::Native, NATIVE, 2),
            ],
        }]
    );
    assert_eq!(std::fs::read(&path).unwrap(), before, "never written");
    assert!(logged.is_empty());
    assert_eq!(why_of(&store, &file), None, "still owed");
}

/// A done answered is recorded and not read again; once every one is, the
/// store is done with (`answered`) and never read again (its file may then
/// be anything).
#[test]
fn answered_dones_are_recorded_and_an_answered_store_is_done_with() {
    let dir = tempfile::tempdir().unwrap();
    let old = identity("acct", 1, 9);
    let path = retired(dir.path(), &old, &[3], &[2]);
    let file = path.file_name().unwrap().to_str().unwrap().to_string();
    let now = identity("acct", 2, 9);
    let store = current(dir.path(), &now);
    let mut logged = BTreeSet::new();
    prepare(&store).unwrap();
    answered(&store, &file, MAILBOX, 3).unwrap();
    answered(&store, &file, MAILBOX, 3).unwrap();
    let found = scan(&store, &now, AT + 1_000, None, &mut logged).unwrap();
    assert_eq!(found[0].owed, [done(MailboxKind::Native, NATIVE, 2)]);
    answered(&store, &file, NATIVE, 2).unwrap();
    assert!(
        scan(&store, &now, AT + 1_000, None, &mut logged)
            .unwrap()
            .is_empty()
    );
    assert_eq!(why_of(&store, &file).as_deref(), Some(why::ANSWERED));
    std::fs::write(&path, b"not a database").unwrap();
    assert!(
        scan(&store, &now, AT + 1_000, None, &mut logged)
            .unwrap()
            .is_empty()
    );
    assert!(logged.is_empty(), "never read again");
}

/// Only this host's own mailbox at an earlier trust generation, in the
/// same account and genesis (the recovery generation as Atem knows it):
/// never across an account change, another genesis, another host, or the
/// same or a later generation. A store owing none of this host's is done
/// with (`none owed`).
#[test]
fn only_this_hosts_earlier_generation_in_its_account_and_genesis() {
    let now = identity("acct", 3, 9);
    let stored = |account: &str, device: &str, generation: u64, genesis: Option<u8>| {
        json!({
            "account_id": account,
            "atem_device_id": device,
            "host_trust_gen": generation,
            "genesis": genesis.map(|g| Hash32([g; 32]).to_hex()),
        })
    };
    assert!(eligible(&stored("acct", "host", 2, Some(9)), &now));
    assert!(eligible(&stored("acct", "host", 1, Some(9)), &now));
    for (case, value) in [
        ("another account", stored("acct-2", "host", 2, Some(9))),
        ("another genesis", stored("acct", "host", 2, Some(8))),
        ("no genesis", stored("acct", "host", 2, None)),
        ("another host", stored("acct", "host-2", 2, Some(9))),
        ("the same generation", stored("acct", "host", 3, Some(9))),
        ("a later generation", stored("acct", "host", 4, Some(9))),
        ("not an identity", json!("acct")),
    ] {
        assert!(!eligible(&value, &now), "{case}");
    }
    let mut no_genesis = now.clone();
    no_genesis.genesis = None;
    assert!(!eligible(&stored("acct", "host", 2, Some(9)), &no_genesis));
    // Across an account change: none of it read, done with.
    let dir = tempfile::tempdir().unwrap();
    let path = retired(dir.path(), &identity("acct-old", 1, 9), &[3], &[2]);
    let file = path.file_name().unwrap().to_str().unwrap().to_string();
    let now = identity("acct-new", 2, 9);
    let store = current(dir.path(), &now);
    let mut logged = BTreeSet::new();
    assert!(
        scan(&store, &now, AT + 1_000, None, &mut logged)
            .unwrap()
            .is_empty()
    );
    assert_eq!(why_of(&store, &file).as_deref(), Some(why::NONE_OWED));
}

/// The bound: from [`RETIRED_DONES_FOR_MS`] after its retirement, every
/// object a store owed a done for has expired, so its dones are dropped
/// and it is done with (`expired`), never read.
#[test]
fn a_store_past_its_bound_is_done_with() {
    let dir = tempfile::tempdir().unwrap();
    let path = retired(dir.path(), &identity("acct", 1, 9), &[3], &[]);
    let file = path.file_name().unwrap().to_str().unwrap().to_string();
    let now = identity("acct", 2, 9);
    let store = current(dir.path(), &now);
    let mut logged = BTreeSet::new();
    let until = AT + RETIRED_DONES_FOR_MS;
    assert_eq!(
        scan(&store, &now, until - 1, None, &mut logged)
            .unwrap()
            .len(),
        1
    );
    assert!(
        scan(&store, &now, until, None, &mut logged)
            .unwrap()
            .is_empty()
    );
    assert_eq!(why_of(&store, &file).as_deref(), Some(why::EXPIRED));
    const { assert!(RETIRED_DONES_FOR_MS > 24 * 60 * 60 * 1000) };
}

/// A retired file that can't be read is skipped, with one runtime.log line
/// per file and run (`logged`), not done with: read again at the next
/// scan. A hot journal moved aside with it isn't a store, nor is any other
/// name.
#[test]
fn an_unreadable_retired_store_is_skipped() {
    let dir = tempfile::tempdir().unwrap();
    let now = identity("acct", 2, 9);
    let store = current(dir.path(), &now);
    let bad = format!("host-work.sqlite.retired-{AT}");
    std::fs::write(dir.path().join(&bad), b"not a database").unwrap();
    for other in [
        format!("host-work.sqlite.retired-{AT}-journal"),
        "host-work.sqlite.retired-".to_string(),
        "host-work.sqlite.retired-12x".to_string(),
    ] {
        std::fs::write(dir.path().join(other), b"junk").unwrap();
    }
    let mut logged = BTreeSet::new();
    assert!(
        scan(&store, &now, AT + 1_000, None, &mut logged)
            .unwrap()
            .is_empty()
    );
    assert_eq!(logged, BTreeSet::from([bad.clone()]));
    assert_eq!(why_of(&store, &bad), None, "read again next time");
    assert!(
        scan(&store, &now, AT + 1_000, None, &mut logged)
            .unwrap()
            .is_empty()
    );
    assert_eq!(logged.len(), 1);
}

/// Review M3: the bound runs on the delegated clock's `D` as well, from
/// the store's first read (recorded in the current store): a wall clock
/// set back, which never reaches the file's own bound, can't stretch it
/// past `D`'s.
#[test]
fn the_bound_runs_on_d_too() {
    let dir = tempfile::tempdir().unwrap();
    let path = retired(dir.path(), &identity("acct", 1, 9), &[3], &[]);
    let file = path.file_name().unwrap().to_str().unwrap().to_string();
    let now = identity("acct", 2, 9);
    let store = current(dir.path(), &now);
    let mut logged = BTreeSet::new();
    // The wall clock set back ten days: its own bound far off.
    let wall = AT - 10 * 24 * 60 * 60 * 1000;
    let d0 = 5_000_000;
    let found = scan(&store, &now, wall, Some(d0), &mut logged).unwrap();
    assert_eq!(found[0].until_d, Some(d0 + RETIRED_DONES_FOR_MS));
    assert!(!found[0].expired(wall, Some(d0 + RETIRED_DONES_FOR_MS - 1)));
    assert!(found[0].expired(wall, Some(d0 + RETIRED_DONES_FOR_MS)));
    // The first read stays the one recorded: a later read keeps it.
    let found = scan(&store, &now, wall, Some(d0 + 1_000), &mut logged).unwrap();
    assert_eq!(found[0].until_d, Some(d0 + RETIRED_DONES_FOR_MS));
    assert!(
        scan(
            &store,
            &now,
            wall,
            Some(d0 + RETIRED_DONES_FOR_MS),
            &mut logged
        )
        .unwrap()
        .is_empty()
    );
    assert_eq!(why_of(&store, &file).as_deref(), Some(why::EXPIRED));
}

/// Review M5: a file retired with a hot journal can't be rolled back
/// read-only, and `immutable=1` would read the uncommitted transaction's
/// pages: it is skipped with its one line, not done with. Each mailbox's
/// tables are read on their own: one that can't be read (here its dones'
/// table gone) skips only its own dones, with a line of its own, and the
/// store isn't done with for owing none.
#[test]
fn a_hot_journal_skips_the_file_and_a_bad_table_skips_only_its_mailbox() {
    let dir = tempfile::tempdir().unwrap();
    let now = identity("acct", 2, 9);
    let store = current(dir.path(), &now);
    let hot = tempfile::tempdir().unwrap();
    crate::runtime::host_work::hot_journal_store(hot.path());
    let name = format!("host-work.sqlite.retired-{AT}");
    std::fs::copy(hot.path().join("host-work.sqlite"), dir.path().join(&name)).unwrap();
    std::fs::copy(
        hot.path().join("host-work.sqlite-journal"),
        dir.path().join(format!("{name}-journal")),
    )
    .unwrap();
    let mut logged = BTreeSet::new();
    assert!(
        scan(&store, &now, AT + 1_000, None, &mut logged)
            .unwrap()
            .is_empty()
    );
    assert_eq!(logged, BTreeSet::from([name.clone()]));
    assert_eq!(why_of(&store, &name), None);
    // One mailbox's tables unreadable: the other's dones read.
    let other = tempfile::tempdir().unwrap();
    let path = retired(other.path(), &identity("acct", 1, 9), &[3], &[2]);
    let db = Connection::open(&path).unwrap();
    db.execute_batch("DROP TABLE native_mailbox_dones").unwrap();
    drop(db);
    let file = path.file_name().unwrap().to_str().unwrap().to_string();
    let store = current(other.path(), &now);
    let mut logged = BTreeSet::new();
    let found = scan(&store, &now, AT + 1_000, None, &mut logged).unwrap();
    assert_eq!(found[0].owed, [done(MailboxKind::Host, MAILBOX, 3)]);
    assert_eq!(logged, BTreeSet::from([format!("{file} Native")]));
    // Its own dones answered: not done with, the other's unknown.
    answered(&store, &file, MAILBOX, 3).unwrap();
    assert!(
        scan(&store, &now, AT + 1_000, None, &mut logged)
            .unwrap()
            .is_empty()
    );
    assert_eq!(why_of(&store, &file), None);
}
