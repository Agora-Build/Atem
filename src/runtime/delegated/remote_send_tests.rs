// The sending host's delivery rows (design II.4.4): a list of this host `a`
// and host `b`, each with a key, and a project that lists both; an item's
// envelope sealed once at acceptance, its row moved by the put engine,
// accepted by the results back.
use super::*;
use crate::runtime::delegated::send_plan::Me;
use crate::runtime::host_work::Store;
use crate::session_protocol::membership::r9log::{MAC, TestLog, project_id, secret};
use atem_client::host_mail::mailbox::PutRefusal;
use atem_client::host_mail::{VerifiedMail, unseal_envelope};
use atem_client::session::host_work::{ContextKind, ContextSnapshot, digest};
use atem_client::{KeyId, SoftwareKeys};

const ME: Me<'static> = Me {
    host_id: "a",
    host_trust_gen: 1,
};
const T0: u64 = 1_800_000_000_000;

fn list() -> TestLog {
    let mut log = TestLog::genesis("acct", &secret("rows astation"));
    for host in ["a", "b"] {
        log.add_host(host, 1, &secret(host));
        crate::runtime::delegated::send_plan::tests::add_enc(&mut log, host);
    }
    log.set_project("build", &["a", "b"], true);
    log
}

fn store() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    (dir, store)
}

/// An item for `b`, with `context`, from the owner's terminal.
fn item(context: Vec<ContextSnapshot>) -> Sent {
    Sent {
        task_id: uuid::Uuid::new_v4().to_string(),
        workflow_id: uuid::Uuid::new_v4().to_string(),
        project_id: project_id("build"),
        host_id: "b".into(),
        host_trust_gen: 1,
        repo: Some("api".into()),
        session: None,
        origin: None,
        created_at: T0,
        expires_at: T0 + 3_600_000,
        text: "adapt the client".into(),
        specs: vec![],
        context,
    }
}

fn snapshot(text: &str) -> ContextSnapshot {
    ContextSnapshot {
        kind: ContextKind::Memory,
        id: "mem_1".into(),
        version: 1,
        digest: digest(text.as_bytes()),
        text: text.into(),
    }
}

/// (state, code, detail) of `sent`'s one row.
fn row_of(store: &Store, sent: &Sent) -> (String, Option<String>, String) {
    store
        .db
        .query_row(
            "SELECT state, code, detail FROM remote_deliveries WHERE task_id=?1",
            [&sent.task_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap()
}

fn is(state: &str, code: Option<&str>, detail: &str) -> (String, Option<String>, String) {
    (state.into(), code.map(Into::into), detail.into())
}

fn engine_bytes(store: &Store, sent: &Sent) -> (i64, Vec<u8>) {
    store
        .db
        .query_row(
            "SELECT n, bytes FROM mail_outbox WHERE target_host='b' AND object_id=?1",
            [&sent.task_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
}

fn commit(store: &Store, log: &TestLog, me: Me, sent: &Sent) -> Result<()> {
    let key = HostKey::new(&secret("a"));
    let sealer = Sealer {
        list: &log.log,
        me,
        account: "acct",
        key: &key,
    };
    let tx = store.db.unchecked_transaction()?;
    commit_request(&tx, &sealer, sent)?;
    tx.commit()?;
    Ok(())
}

/// A committed item: itself and its engine row.
fn committed(store: &Store, log: &TestLog) -> (Sent, i64) {
    let sent = item(vec![]);
    commit(store, log, ME, &sent).unwrap();
    let (n, _) = engine_bytes(store, &sent);
    (sent, n)
}

/// The item's envelope is sealed once to its host's current key in the
/// committed list, signed by this host at the committed head: its kind and
/// project in the body, its text, target and frozen context sealed. Its exact
/// bytes are the engine's, committed with the row `ready`.
#[test]
fn an_envelope_is_sealed_once_with_the_frozen_context() {
    let (_dir, store) = store();
    let log = list();
    let sent = item(vec![snapshot("the contract changed")]);
    commit(&store, &log, ME, &sent).unwrap();
    assert_eq!(
        row_of(&store, &sent),
        is("ready", None, "waiting to be put in the host's mailbox")
    );
    let (_, bytes) = engine_bytes(&store, &sent);
    let object = atem_client::host_mail::parse_object(&bytes).unwrap();
    assert_eq!(
        object.to_json().to_string().into_bytes(),
        bytes,
        "kept exactly"
    );
    let (_, body) = atem_client::host_mail::MailBody::from_object(&object).unwrap();
    assert_eq!(body.signed_at_head, log.log.head());
    assert_eq!(
        (body.id.as_str(), body.recipient.host_id.as_str()),
        (sent.task_id.as_str(), "b")
    );
    assert_eq!((body.created_at, body.expires_at), (T0, T0 + 3_600_000));
    assert_eq!(
        body.item,
        Some(MailItem {
            kind: Kind::Task,
            project_id: project_id("build"),
        })
    );
    let sender = log.log.host("a").unwrap().host_key.clone();
    let verified = VerifiedMail::verify(&object, &sender).unwrap();
    let mut keys = SoftwareKeys::new();
    keys.insert_x25519(KeyId::new("enc"), &secret("b enc"));
    assert_eq!(
        unseal_envelope(&keys, &KeyId::new("enc"), &verified).unwrap(),
        EnvelopePlain::Request(sent.request())
    );
    assert_eq!(sent.request().context, sent.context);
}

/// An item that can't be sealed to its host now is refused for good with why,
/// nothing kept: the host removed, or this host no longer signing.
#[test]
fn an_item_that_cant_be_sealed_is_refused_with_why() {
    let (_dir, store) = store();
    let mut log = list();
    let refused = |log: &TestLog, me: Me| {
        let sent = item(vec![]);
        let why = commit(&store, log, me, &sent).unwrap_err();
        assert!(why.downcast_ref::<ForGood>().is_some(), "{why}");
        assert!(rows(&store.db, &sent.task_id).unwrap().is_empty());
        why.to_string()
    };
    let stale = Me {
        host_trust_gen: 2,
        ..ME
    };
    let why = refused(&log, stale);
    assert!(why.contains("trust generation 2"), "{why}");
    log.append(
        MAC,
        atem_client::membership::entry::Action::RemoveHost {
            host_id: "b".into(),
        },
    );
    assert_eq!(
        refused(&log, ME),
        "host b is no longer a current host at trust generation 1"
    );
}

/// The engine moves a request's row: `ready` through the Station's quota and
/// `forbidden` (held for a later link or a moved list, ruling R41), refused
/// with its code, stored `sent`, expired; the results back accept it,
/// settling its engine row.
#[test]
fn the_engine_moves_the_rows_and_acceptance_settles_them() {
    let (_dir, store) = store();
    let log = list();
    let (refused, n) = committed(&store, &log);
    let refuse = |n, code| outbox::refused(&store, n, code, T0, outbox::tests::AT).unwrap();
    for (code, now) in [
        (
            PutRefusal::Quota,
            is(
                "ready",
                Some("quota"),
                "the Station's quota is full; put again after a backoff",
            ),
        ),
        (
            PutRefusal::Forbidden,
            is(
                "ready",
                Some("forbidden"),
                "the Station refused it (forbidden); put again on a later link or once the device list moves",
            ),
        ),
        (
            PutRefusal::IdReused,
            is(
                "refused",
                Some("id_reused"),
                "the Station refused it (id_reused)",
            ),
        ),
    ] {
        refuse(n, code);
        assert_eq!(row_of(&store, &refused), now);
    }
    let (sent, n) = committed(&store, &log);
    outbox::stored(&store, n, T0).unwrap();
    outbox::stored(&store, n, T0 + outbox::RESEND_MS).unwrap();
    assert_eq!(
        row_of(&store, &sent),
        is(
            "sent",
            None,
            "stored in the host's mailbox; put again every 10 minutes until accepted"
        )
    );
    let tx = store.db.unchecked_transaction().unwrap();
    assert!(accepted(&tx, &sent.task_id, "b").unwrap());
    assert!(
        !accepted(&tx, &refused.task_id, "b").unwrap(),
        "refused stays refused"
    );
    tx.commit().unwrap();
    assert_eq!(row_of(&store, &sent).0, "accepted");
    let engine = outbox::row_state(&store.db, n).unwrap().unwrap();
    assert_eq!(engine.state, "done");
    // Expiry, for one never accepted.
    let (late, _) = committed(&store, &log);
    outbox::expire(&store, late.expires_at).unwrap();
    assert_eq!(
        row_of(&store, &late),
        is("expired", None, "expired before it was accepted")
    );
}

/// A Station refusal of a resend says only that this copy wasn't stored
/// again (review M2): a `sent` row stays `sent`, the code recorded, and
/// the results back may still accept it; a Station `expired` on a stored
/// object is the row's expiry.
#[test]
fn a_refused_resend_keeps_a_sent_row() {
    let (_dir, store) = store();
    let log = list();
    let resend = |code| {
        let (sent, n) = committed(&store, &log);
        outbox::stored(&store, n, T0).unwrap();
        let at = T0 + outbox::RESEND_MS;
        outbox::refused(&store, n, code, at, outbox::tests::AT).unwrap();
        sent
    };
    let sent = resend(PutRefusal::IdReused);
    assert_eq!(
        row_of(&store, &sent),
        is(
            "sent",
            Some("id_reused"),
            "stored in the host's mailbox; the Station refused a later copy (id_reused)"
        )
    );
    let tx = store.db.unchecked_transaction().unwrap();
    assert!(accepted(&tx, &sent.task_id, "b").unwrap());
    tx.commit().unwrap();
    assert_eq!(row_of(&store, &sent).0, "accepted");
    let sent = resend(PutRefusal::Expired);
    assert_eq!(
        row_of(&store, &sent),
        is("expired", Some("expired"), "expired before it was accepted")
    );
}

/// The results back's other seam (review L5): the receiver's status
/// refusing an envelope refuses its row with the code and settles its
/// engine row; a row already final stays as it is.
#[test]
fn the_receivers_refusal_refuses_the_row_and_settles_it() {
    let (_dir, store) = store();
    let log = list();
    let (sent, n) = committed(&store, &log);
    outbox::stored(&store, n, T0).unwrap();
    let tx = store.db.unchecked_transaction().unwrap();
    assert!(refused_by_receiver(&tx, &sent.task_id, "b", "forbidden").unwrap());
    tx.commit().unwrap();
    assert_eq!(
        row_of(&store, &sent),
        is(
            "refused",
            Some("forbidden"),
            "refused by the host (forbidden)"
        )
    );
    let engine = outbox::row_state(&store.db, n).unwrap().unwrap();
    assert_eq!(engine.state, "done");
    let tx = store.db.unchecked_transaction().unwrap();
    assert!(!refused_by_receiver(&tx, &sent.task_id, "b", "forbidden").unwrap());
    assert!(!accepted(&tx, &sent.task_id, "b").unwrap());
}

/// A `sent` row whose later copy is refused `id_reused`, or whose bytes no
/// longer read, is put no more but still expires at its object's expiry
/// (review L-N4).
#[test]
fn a_sent_row_whose_later_copy_is_refused_still_expires() {
    let (_dir, store) = store();
    let log = list();
    let (reused, b) = committed(&store, &log);
    let (unread, c) = committed(&store, &log);
    for n in [b, c] {
        outbox::stored(&store, n, T0).unwrap();
    }
    let at = T0 + outbox::RESEND_MS;
    outbox::refused(&store, b, PutRefusal::IdReused, at, outbox::tests::AT).unwrap();
    outbox::unreadable(&store, c).unwrap();
    let states = || {
        [&reused, &unread].map(|sent| {
            let (state, code, _) = row_of(&store, sent);
            (state, code.unwrap())
        })
    };
    let both = |state: &str| {
        [
            (state.to_owned(), "id_reused".to_owned()),
            (state.to_owned(), "malformed".to_owned()),
        ]
    };
    assert_eq!(states(), both("sent"));
    let sender = HostRef {
        host_id: "a".into(),
        host_trust_gen: 1,
    };
    let last = reused.expires_at - 1;
    let due = outbox::due(&store, &sender, last, outbox::tests::AT, &[], 8);
    assert!(due.unwrap().is_empty(), "put no more");
    outbox::expire(&store, reused.expires_at).unwrap();
    assert_eq!(states(), both("expired"));
}
