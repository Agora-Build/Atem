// The put engine's rows (host-work-v1 §11.5 rule 3; design II.4.4): an
// object enqueued in its caller's transaction, the Station's answers, the
// two policies, quota backoff, expiry, settling and pruning. Objects are
// sealed with the shared core: envelopes (repeat) and a receipt (until
// stored) from host `a` to host `b`.
use super::*;
use crate::runtime::host_work::Store;
use atem_client::encoding::Hash32;
use atem_client::host_mail::{EnvelopePlain, MailFields, MailItem, seal_envelope, seal_result};
use atem_client::membership::Head;
use atem_client::session::items::{Kind, Receipt, Status};
use atem_client::{KeyId, KeyProvider, SoftwareKeys};

const T0: u64 = 1_800_000_000_000;
const HOUR: u64 = 3_600_000;
/// The link generation and committed head the puts go at.
pub(crate) const AT: Place = Place {
    link_gen: 1,
    head_seq: 5,
};

pub(crate) fn host(id: &str) -> HostRef {
    HostRef {
        host_id: id.into(),
        host_trust_gen: 1,
    }
}

fn keys() -> SoftwareKeys {
    let mut keys = SoftwareKeys::new();
    keys.insert_ed25519(KeyId::new("a"), &[7; 32]);
    keys.insert_x25519(KeyId::new("b-enc"), &[9; 32]);
    keys
}

fn fields(to: &str, id: &str, expires_at: u64) -> MailFields {
    let enc = keys().public_key(&KeyId::new("b-enc")).unwrap();
    MailFields {
        account_id: "acct".into(),
        genesis_hash: Hash32([1; 32]),
        sender: host("a"),
        recipient: host(to),
        enc_kid: atem_client::keys::enc_kid(&enc).unwrap(),
        id: id.into(),
        created_at: T0,
        expires_at,
        signed_at_head: Head {
            seq: 3,
            hash: Hash32([2; 32]),
        },
        item: None,
    }
}

/// A cancel envelope from `a` to `to`, its id `id`: its exact bytes.
pub(crate) fn envelope(to: &str, id: &str, expires_at: u64) -> Vec<u8> {
    let keys = keys();
    let enc = keys.public_key(&KeyId::new("b-enc")).unwrap();
    let uuid = || uuid::Uuid::new_v4().to_string();
    let plain = EnvelopePlain::Cancel { id: uuid() };
    let fields = MailFields {
        item: Some(MailItem {
            kind: Kind::Task,
            project_id: uuid(),
        }),
        ..fields(to, id, expires_at)
    };
    seal_envelope(&keys, &KeyId::new("a"), &fields, &plain, &enc)
        .unwrap()
        .to_json()
        .to_string()
        .into_bytes()
}

/// A receipt from `a` to `to`.
fn receipt(to: &str, id: &str, expires_at: u64) -> Vec<u8> {
    let keys = keys();
    let enc = keys.public_key(&KeyId::new("b-enc")).unwrap();
    let receipt = Receipt::new(&new_id(), Status::Delivered, None, T0, 1, None).unwrap();
    seal_result(
        &keys,
        &KeyId::new("a"),
        &fields(to, id, expires_at),
        &receipt,
        &enc,
    )
    .unwrap()
    .to_json()
    .to_string()
    .into_bytes()
}

fn store() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    (dir, store)
}

/// `write` in a transaction of its own.
pub(crate) fn within<T>(store: &Store, write: impl FnOnce(&Transaction) -> Result<T>) -> T {
    let tx = store.db.unchecked_transaction().unwrap();
    let written = write(&tx).unwrap();
    tx.commit().unwrap();
    written
}

fn put(store: &Store, bytes: &[u8], to: &str, policy: Policy) -> Result<i64> {
    let tx = store.db.unchecked_transaction()?;
    let n = enqueue(&tx, bytes, &host(to), policy)?;
    tx.commit()?;
    Ok(n)
}

fn due_now(store: &Store, now: u64) -> Vec<i64> {
    due(store, &host("a"), now, AT, &[], 16)
        .unwrap()
        .into_iter()
        .map(|d| d.n)
        .collect()
}

fn state(store: &Store, n: i64) -> (String, Option<String>) {
    let s = row_state(&store.db, n).unwrap().unwrap();
    (s.state, s.code)
}

/// An object is durable with its caller's transaction, its exact bytes
/// kept; the same object again is the same row, other bytes under its key
/// are refused, and it goes only to its own recipient.
#[test]
fn an_object_is_enqueued_in_its_callers_transaction() {
    let (_dir, store) = store();
    let id = uuid::Uuid::new_v4().to_string();
    let bytes = envelope("b", &id, T0 + HOUR);
    {
        let tx = store.db.unchecked_transaction().unwrap();
        enqueue(&tx, &bytes, &host("b"), Policy::Repeat).unwrap();
        // Rolled back with its transaction: nothing to put.
    }
    assert_eq!(due_now(&store, T0), Vec::<i64>::new());
    let n = put(&store, &bytes, "b", Policy::Repeat).unwrap();
    let rows = due(&store, &host("a"), T0, AT, &[], 16).unwrap();
    assert_eq!(
        rows,
        [Due {
            n,
            bytes: bytes.clone()
        }]
    );
    assert_eq!(put(&store, &bytes, "b", Policy::Repeat).unwrap(), n);
    let other = envelope("b", &id, T0 + HOUR);
    assert_eq!(
        put(&store, &other, "b", Policy::Repeat)
            .unwrap_err()
            .to_string(),
        "id_reused"
    );
    assert!(put(&store, &bytes, "c", Policy::Repeat).is_err());
    assert!(put(&store, b"junk", "b", Policy::Repeat).is_err());
    // Another sender's rows aren't this host's to put, nor this host's of an
    // older trust generation (review L6); live ones wait.
    let newer = HostRef {
        host_id: "a".into(),
        host_trust_gen: 2,
    };
    assert!(due(&store, &newer, T0, AT, &[], 16).unwrap().is_empty());
    assert!(due(&store, &host("b"), T0, AT, &[], 16).unwrap().is_empty());
    assert!(
        due(&store, &host("a"), T0, AT, &[n], 16)
            .unwrap()
            .is_empty()
    );
}

/// `mailbox_stored`: an envelope is put again with the same bytes every 10
/// minutes until settled; a receipt never again.
#[test]
fn stored_repeats_an_envelope_and_finishes_a_receipt() {
    let (_dir, store) = store();
    let envelope = put(
        &store,
        &envelope("b", &new_id(), T0 + HOUR),
        "b",
        Policy::Repeat,
    )
    .unwrap();
    let result = put(
        &store,
        &receipt("b", &new_id(), T0 + HOUR),
        "b",
        Policy::UntilStored,
    )
    .unwrap();
    for n in [envelope, result] {
        within(&store, |tx| stored(tx, n, T0));
    }
    assert_eq!(state(&store, envelope), ("stored".into(), None));
    assert_eq!(state(&store, result), ("done".into(), None));
    assert_eq!(due_now(&store, T0 + RESEND_MS - 1), Vec::<i64>::new());
    assert_eq!(due_now(&store, T0 + RESEND_MS), [envelope]);
    within(&store, |tx| stored(tx, envelope, T0 + RESEND_MS));
    assert_eq!(due_now(&store, T0 + 2 * RESEND_MS), [envelope]);
    within(&store, |tx| settle(tx, envelope));
    assert_eq!(state(&store, envelope), ("done".into(), None));
    assert_eq!(due_now(&store, T0 + 3 * RESEND_MS), Vec::<i64>::new());
}

/// `quota` puts it again after a backoff that doubles from 30 s to 10
/// minutes (reset once stored); every other code refuses it for good.
#[test]
fn quota_backs_off_and_other_refusals_are_final() {
    let (_dir, store) = store();
    let n = put(
        &store,
        &envelope("b", &new_id(), T0 + 2 * HOUR),
        "b",
        Policy::Repeat,
    )
    .unwrap();
    let mut now = T0;
    for wait in [30_000, 60_000, 120_000, 240_000, 480_000, 600_000, 600_000] {
        within(&store, |tx| refused(tx, n, PutRefusal::Quota, now, AT));
        assert_eq!(due_now(&store, now + wait - 1), Vec::<i64>::new(), "{wait}");
        assert_eq!(due_now(&store, now + wait), [n], "{wait}");
        now += wait;
    }
    assert_eq!(state(&store, n), ("queued".into(), Some("quota".into())));
    within(&store, |tx| stored(tx, n, now));
    assert_eq!(state(&store, n), ("stored".into(), None));
    within(&store, |tx| {
        refused(tx, n, PutRefusal::Quota, now + RESEND_MS, AT)
    });
    assert_eq!(due_now(&store, now + RESEND_MS + 30_000), [n]);
    for code in [PutRefusal::IdReused, PutRefusal::Expired] {
        let n = put(
            &store,
            &envelope("b", &new_id(), T0 + HOUR),
            "b",
            Policy::Repeat,
        )
        .unwrap();
        let for_good = within(&store, |tx| refused(tx, n, code, T0, AT));
        assert!(for_good, "never stored: refused");
        assert_eq!(
            state(&store, n),
            ("refused".into(), Some(code.code().into()))
        );
        assert!(!due_now(&store, T0 + HOUR - 1).contains(&n));
        // A later answer changes nothing.
        within(&store, |tx| stored(tx, n, T0));
        assert_eq!(state(&store, n).0, "refused");
    }
}

/// An object not settled by its expiry is `expired` and put no more; a
/// final row's bytes go a day after its expiry, the row stays.
#[test]
fn an_unsettled_object_expires_and_its_bytes_are_pruned() {
    let (_dir, store) = store();
    let n = put(
        &store,
        &envelope("b", &new_id(), T0 + HOUR),
        "b",
        Policy::Repeat,
    )
    .unwrap();
    let done = put(
        &store,
        &receipt("b", &new_id(), T0 + HOUR),
        "b",
        Policy::UntilStored,
    )
    .unwrap();
    within(&store, |tx| stored(tx, done, T0));
    assert_eq!(
        due_now(&store, T0 + HOUR),
        Vec::<i64>::new(),
        "past its expiry"
    );
    assert!(within(&store, |tx| expire(tx, T0 + HOUR - 1)).is_empty());
    assert_eq!(within(&store, |tx| expire(tx, T0 + HOUR)), [n]);
    assert_eq!(state(&store, n), ("expired".into(), None));
    assert_eq!(state(&store, done), ("done".into(), None));
    let bytes = |n: i64| -> usize {
        store
            .db
            .query_row(
                "SELECT length(bytes) FROM mail_outbox WHERE n=?1",
                [n],
                |r| r.get(0),
            )
            .unwrap()
    };
    assert_eq!(prune(&store, T0 + HOUR + KEEP_BYTES_MS - 1).unwrap(), 0);
    assert_eq!(prune(&store, T0 + HOUR + KEEP_BYTES_MS).unwrap(), 2);
    assert_eq!((bytes(n), bytes(done)), (0, 0));
    assert!(row_state(&store.db, n).unwrap().is_some());
}

fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// `forbidden` is final on the link generation it came on (host-work-v1
/// §11.5 rule 3, ruling R41): the row isn't put again there, but is on a
/// later generation, or once this host's device list moved, until its
/// object expires; a store ends the hold.
#[test]
fn forbidden_holds_a_row_until_the_link_or_the_list_moves() {
    let (_dir, store) = store();
    let n = put(
        &store,
        &envelope("b", &new_id(), T0 + HOUR),
        "b",
        Policy::Repeat,
    )
    .unwrap();
    let due_at = |place: Place| -> Vec<i64> {
        due(&store, &host("a"), T0, place, &[], 16)
            .unwrap()
            .into_iter()
            .map(|d| d.n)
            .collect()
    };
    within(&store, |tx| refused(tx, n, PutRefusal::Forbidden, T0, AT));
    assert_eq!(
        state(&store, n),
        ("queued".into(), Some("forbidden".into()))
    );
    assert_eq!(
        due_at(AT),
        Vec::<i64>::new(),
        "final on this link generation"
    );
    let later = Place { link_gen: 2, ..AT };
    let moved = Place { head_seq: 6, ..AT };
    assert_eq!(due_at(later), [n]);
    assert_eq!(due_at(moved), [n]);
    within(&store, |tx| stored(tx, n, T0));
    within(&store, |tx| {
        refused(tx, n, PutRefusal::Quota, T0 + RESEND_MS, later)
    });
    assert_eq!(
        due(&store, &host("a"), T0 + RESEND_MS + 30_000, AT, &[], 16)
            .unwrap()
            .len(),
        1,
        "the hold ended with the store"
    );
    within(&store, |tx| {
        refused(tx, n, PutRefusal::Forbidden, T0 + RESEND_MS, AT)
    });
    assert_eq!(
        state(&store, n),
        ("stored".into(), Some("forbidden".into()))
    );
    within(&store, |tx| expire(tx, T0 + HOUR));
    assert_eq!(state(&store, n).0, "expired");
}
