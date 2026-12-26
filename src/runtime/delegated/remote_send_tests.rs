// The sending host's envelopes (design II.4.4): a list of this host `a`
// and host `b`, each with a key, and a project that lists both; an item's
// envelope sealed once at acceptance, put no more once settled.
use super::*;
use crate::runtime::collab::To;
use crate::runtime::delegated::send_plan::Me;
use crate::runtime::host_work::Store;
use crate::session_protocol::membership::r9log::{MAC, TestLog, project_id, secret};
use atem_client::host_mail::{VerifiedMail, unseal_envelope};
use atem_client::session::host_work::{ContextKind, ContextSnapshot, digest};
use atem_client::session::items::Kind;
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

/// The host `b`.
fn b() -> HostRef {
    HostRef {
        host_id: "b".into(),
        host_trust_gen: 1,
    }
}

/// A task for `b`, with `context`, from the owner's terminal.
fn item(context: Vec<ContextSnapshot>) -> Sent {
    Sent {
        kind: Kind::Task,
        task_id: uuid::Uuid::new_v4().to_string(),
        workflow_id: uuid::Uuid::new_v4().to_string(),
        to: To::Agents {
            project_id: project_id("build"),
            repo: Some("api".into()),
            session: None,
        },
        origin: None,
        reply_to: None,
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
    commit_request(&tx, &sealer, sent, &b())?;
    tx.commit()?;
    Ok(())
}

/// The item's envelope is sealed once to its host's current key in the
/// committed list, signed by this host at the committed head: its kind and
/// project in the body, its text, target and frozen context sealed. Its exact
/// bytes are the engine's.
#[test]
fn an_envelope_is_sealed_once_with_the_frozen_context() {
    let (_dir, store) = store();
    let log = list();
    let sent = item(vec![snapshot("the contract changed")]);
    commit(&store, &log, ME, &sent).unwrap();
    let (n, bytes) = engine_bytes(&store, &sent);
    let tx = store.db.unchecked_transaction().unwrap();
    assert_eq!(
        item_of(&tx, n).unwrap(),
        Some((sent.task_id.clone(), "b".into()))
    );
    drop(tx);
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
        EnvelopePlain::Request(sent.request().unwrap())
    );
    assert_eq!(sent.request().unwrap().context, sent.context);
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
        assert!(
            standing(&store.db, &sent.task_id, "b", false)
                .unwrap()
                .is_empty()
        );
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

/// A receipt ends its item's envelope's puts ([`settle`]), whose cancels go
/// on until one shows it finished. Only a request's row names its item: what
/// the Station says of a cancel says nothing of the item.
#[test]
fn a_receipt_settles_the_request_and_a_finished_item_its_cancels() {
    let (_dir, store) = store();
    let log = list();
    let sent = item(vec![]);
    commit(&store, &log, ME, &sent).unwrap();
    let request = engine_bytes(&store, &sent).0;
    let key = HostKey::new(&secret("a"));
    let sealer = Sealer {
        list: &log.log,
        me: ME,
        account: "acct",
        key: &key,
    };
    let (id, plain) = (
        uuid::Uuid::new_v4().to_string(),
        EnvelopePlain::Cancel {
            id: sent.task_id.clone(),
        },
    );
    let bytes = seal(&sealer, &sent, &b(), &id, (T0, T0 + 1_000), &plain).unwrap();
    assert!(!cancelling(&store.db, &sent.task_id, "b").unwrap());
    let tx = store.db.unchecked_transaction().unwrap();
    enqueue(&tx, &sent.task_id, &bytes, &b(), true).unwrap();
    assert!(cancelling(&tx, &sent.task_id, "b").unwrap());
    let cancel = standing(&tx, &sent.task_id, "b", true).unwrap()[0];
    assert_eq!(
        item_of(&tx, request).unwrap(),
        Some((sent.task_id.clone(), "b".into()))
    );
    assert_eq!(item_of(&tx, cancel).unwrap(), None);
    let state = |n| outbox::row_state(&tx, n).unwrap().unwrap().state;
    settle(&tx, &sent.task_id, "b", false).unwrap();
    assert_eq!(
        (state(request), state(cancel)),
        ("done".into(), "queued".into())
    );
    settle(&tx, &sent.task_id, "b", true).unwrap();
    assert_eq!(state(cancel), "done");
    assert!(!cancelling(&tx, &sent.task_id, "b").unwrap());
}
