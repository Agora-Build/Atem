// The receiving host's native mailbox in its host-work store
// (designs/offline-tasks.md §3.2, §1.8, §1.9): its own tables, apart from
// host senders' mailbox's; each page's one transaction (each object's
// `open_native_envelope` verdict with its rows, the dones owed and the
// cursor); claims and duplicates; the waiting objects; back-pressure and
// the rewind; resets; pruning. The phone's objects are sealed with the
// shared core's builder (and, for what no builder seals, by hand).
use super::*;
use crate::runtime::delegated::mailbox_store::{
    self, Commit, commit_in, done_answered_in, freed_in, mark_reset_in, owed_dones_in,
    pending_expiry_in, prune_in, read_in, rejudge_in, rewind_if_room_in,
};
use crate::runtime::delegated::sync::HostIdentity;
use crate::session_protocol::membership::r9log::{TestLog, auth, secret};
use atem_client::host_mail::mailbox::MailboxSyncResult;
use atem_client::host_mail::native::reason;
use atem_client::host_mail::{NativeFields, NativePlain, native_seal_info, seal_native_envelope};
use atem_client::membership::Head;
use atem_client::session::host_work::{HostTarget, WorkTask};
use atem_client::session::wire::Target;
use atem_client::{KeyId, KeyProvider, PublicKey, SignedObject, SoftwareKeys};

const MAILBOX: &str = "4c1b8a2e-7d3f-4e6a-9b5c-1d2e3f4a5b6c";
const MAILBOX_2: &str = "3e9fd05f-183e-4b70-be0e-3ffa66120f48";
const REQUEST: &str = "55aa5bab-e253-4b6c-a83f-c86e6b028aa1";
const HOUR: u64 = 3_600_000;
const NATIVE: MailboxKind = MailboxKind::Native;

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn uuid() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// This host (`host`, generation 1), the phone `dev-phone` (a native
/// holding `control`) and the store's identity.
struct Phone {
    log: TestLog,
    keys: SoftwareKeys,
    enc_pub: PublicKey,
    recipient: Recipient,
}

impl Phone {
    fn new() -> Phone {
        let mut log = TestLog::genesis("acct-n", &secret("native astation"));
        log.add_host("host", 1, &secret("native host"));
        log.add_native("dev-phone", &["control", "view"]);
        let mut keys = SoftwareKeys::new();
        keys.insert_x25519(KeyId::new("enc"), &secret("native host enc"));
        let enc_pub = keys.public_key(&KeyId::new("enc")).unwrap();
        let kid = atem_client::keys::enc_kid_bytes(&enc_pub).unwrap();
        Phone {
            log,
            keys,
            enc_pub,
            recipient: Recipient {
                host_id: "host".into(),
                host_trust_gen: 1,
                keys: vec![(KeyId::new("enc"), kid)],
                generated: vec![],
            },
        }
    }

    fn identity(&self) -> HostIdentity {
        HostIdentity {
            host: HostTarget {
                account_id: self.log.account.clone(),
                atem_device_id: "host".into(),
                host_trust_gen: 1,
            },
            genesis: Some(self.log.genesis_hash()),
            host_key: None,
        }
    }

    fn cx(&self) -> NativeCx<'_> {
        self.cx_with(Limits::default())
    }

    fn cx_with(&self, limits: Limits) -> NativeCx<'_> {
        NativeCx {
            list: &self.log.log,
            recipient: &self.recipient,
            provider: &self.keys,
            now_ms: now_ms(),
            limits,
        }
    }

    /// `device`'s object to this host, signed at `head`, live an hour.
    fn fields(&self, device: &str, head: Head) -> NativeFields {
        let now = now_ms();
        NativeFields {
            account_id: self.log.account.clone(),
            genesis_hash: self.log.genesis_hash(),
            device_id: device.into(),
            recipient: atem_client::host_mail::HostRef {
                host_id: "host".into(),
                host_trust_gen: 1,
            },
            enc_kid: atem_client::keys::enc_kid(&self.enc_pub).unwrap(),
            id: uuid(),
            created_at: now - 1_000,
            expires_at: now + HOUR,
            signed_at_head: head,
        }
    }

    fn seal(&self, fields: &NativeFields, plain: &NativePlain) -> SignedObject {
        seal_native_envelope(
            &self.log.keys,
            &auth(&fields.device_id),
            fields,
            plain,
            &self.enc_pub,
        )
        .unwrap()
    }

    /// The phone's cancel at this list's head.
    fn cancel(&self) -> SignedObject {
        let fields = self.fields("dev-phone", self.log.log.head());
        self.seal(&fields, &NativePlain::Cancel { task_id: uuid() })
    }

    /// A task to this host's session, valid unless `prompt` is blank.
    fn task_plain(&self, fields: &NativeFields, prompt: &str) -> NativePlain {
        let host = fields.host_target();
        NativePlain::Task {
            task: WorkTask {
                task_id: uuid(),
                workflow_id: uuid(),
                target: Target {
                    account_id: host.account_id.clone(),
                    atem_device_id: host.atem_device_id.clone(),
                    host_trust_gen: host.host_trust_gen,
                    session_id: "ses-ab23cd45ef67".into(),
                    process_gen: "1c2d3e4f-5a6b-4c7d-8e9f-0a1b2c3d4e5f".into(),
                },
                expires_at: fields.expires_at,
                prompt: prompt.into(),
                context: vec![],
                attachments: vec![],
            },
            host,
            route_id: "direct".into(),
            route_revision: 1,
        }
    }

    /// Bytes no builder seals (a task with a blank prompt: `invalid_task`),
    /// under the native seal and the phone's signature.
    fn seal_raw(&self, fields: &NativeFields, plaintext: &[u8]) -> SignedObject {
        let sealed = atem_client::hpke::seal(
            self.enc_pub.as_32().unwrap(),
            &native_seal_info(fields),
            b"",
            plaintext,
        )
        .unwrap();
        let body = atem_client::host_mail::NativeBody {
            fields: fields.clone(),
            sealed_hash: sealed.hash(),
        };
        SignedObject::sign(&self.log.keys, &auth(&fields.device_id), body.to_value())
            .unwrap()
            .with_sealed(atem_client::signed::SealedPart {
                enc: sealed.enc.to_vec(),
                ct: sealed.ct,
            })
    }

    /// One signed at a head beyond this list's: it waits.
    fn beyond(&self) -> SignedObject {
        let head = self.log.log.head();
        let beyond = Head {
            seq: head.seq + 5,
            hash: Hash32([7; 32]),
        };
        let fields = self.fields("dev-phone", beyond);
        self.seal(&fields, &NativePlain::Cancel { task_id: uuid() })
    }
}

/// The store, both mailboxes' tables made, read since a cursor at
/// `MAILBOX`'s `at`.
struct Box {
    _dir: tempfile::TempDir,
    store: Store,
    at: u64,
}

impl Box {
    fn new() -> Box {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        prepare(&store).unwrap();
        mailbox_store::prepare(&store).unwrap();
        Box {
            _dir: dir,
            store,
            at: 0,
        }
    }

    /// The next position holds `object` (any JSON): its page committed.
    fn put(&mut self, phone: &Phone, object: &serde_json::Value) -> Commit {
        self.put_with(phone, &phone.cx(), object)
    }

    fn put_with(&mut self, phone: &Phone, cx: &NativeCx, object: &serde_json::Value) -> Commit {
        let page = MailboxSyncResult {
            request_id: REQUEST.into(),
            mailbox_id: MAILBOX.into(),
            after: self.at,
            head: self.at + 1,
            through: self.at + 1,
            objects: vec![entry(self.at + 1, &object.to_string())],
        };
        let commit = commit_in(&self.store, NATIVE, &phone.identity(), &page, Some(cx)).unwrap();
        if matches!(commit, Commit::Committed(_)) {
            self.at += 1;
        }
        commit
    }

    fn count(&self, table: &str) -> u64 {
        self.store
            .db
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
            .unwrap()
    }

    fn owed(&self, phone: &Phone) -> Vec<u64> {
        owed_dones_in(&self.store, NATIVE, &phone.identity()).unwrap()
    }
}

/// A page's object at `position`, its bytes `text` (read as a page carries
/// it: through the shared reader).
fn entry(position: u64, text: &str) -> MailboxEntry {
    let page = format!(
        r#"{{"type":"relay","op":"mailbox_sync_result","request_id":"{REQUEST}","mailbox_id":"{MAILBOX}","after":{},"head":{position},"through":{position},"objects":[{{"position":{position},"object":{text}}}]}}"#,
        position - 1
    );
    MailboxSyncResult::decode(page.as_bytes())
        .unwrap()
        .objects
        .remove(0)
}

fn decided(commit: Commit) -> Decision {
    match commit {
        Commit::Committed(c) => c.decided.into_iter().next().expect("an object"),
        other => panic!("not committed: {other:?}"),
    }
}

/// §3.2: the native mailbox's tables are its own: made only by its
/// `prepare` (`native_mailbox_*`, never host senders' `mailbox_*`), its
/// cursor bound to the host's identity and moved only from its own cursor
/// (rule 4), apart from host senders' cursor in the same store.
#[test]
fn the_native_mailbox_has_tables_of_its_own() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    assert!(!made_in(&store));
    prepare(&store).unwrap();
    assert!(made_in(&store));
    assert!(!mailbox_store::made_in(&store), "no host senders' table");
    prepare(&store).unwrap();
    mailbox_store::prepare(&store).unwrap();
    let phone = Phone::new();
    let identity = phone.identity();
    let page = |after, through| MailboxSyncResult {
        request_id: REQUEST.into(),
        mailbox_id: MAILBOX.into(),
        after,
        head: 3,
        through,
        objects: vec![],
    };
    assert_eq!(
        commit_in(&store, NATIVE, &identity, &page(1, 3), None).unwrap(),
        Commit::Stale,
        "never read: only a read from 0"
    );
    assert!(matches!(
        commit_in(&store, NATIVE, &identity, &page(0, 2), None).unwrap(),
        Commit::Committed(_)
    ));
    let cursor = |kind| read_in(&store, kind, &identity).unwrap().cursor;
    assert_eq!(cursor(NATIVE), Some((MAILBOX.into(), 2)));
    assert_eq!(cursor(MailboxKind::Host), None, "host senders' untouched");
    let mut other = identity.clone();
    other.host.host_trust_gen = 2;
    assert!(
        read_in(&store, NATIVE, &other).is_err(),
        "another identity's"
    );
    assert_eq!(
        commit_in(&store, NATIVE, &other, &page(2, 3), None).unwrap(),
        Commit::Stale
    );
}

/// §1.8, §1.9: an opened cancel is an inbox row (its device, id, kind,
/// expiry and `signed_at_head.seq`) and a claim; a refusal before the copy
/// is shown to be the phone's (another account) is a refusal row under its
/// `object_hash`, the bytes as fetched, claiming nothing; one after it
/// (expired) a refusal row with the device and id, and its claim, nothing
/// reported (natives have no mailbox); bytes that don't parse are refused
/// under the SHA-256 of the bytes; a host's own object `wrong_kind`; one
/// signed beyond this host's head waits. Every one but the waiting one is
/// owed a done in its page's commit.
#[test]
fn each_native_verdict_has_its_row() {
    let phone = Phone::new();
    let mut b = Box::new();
    let open = phone.cancel();
    assert_eq!(decided(b.put(&phone, &open.to_json())), Decision::Opened);
    let (device, object_id, kind, signed_seq, expires_at): (String, String, String, u64, u64) = b
        .store
        .db
        .query_row(
            "SELECT device_id, object_id, kind, signed_seq, expires_at FROM native_mailbox_inbox",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .unwrap();
    let body = atem_client::host_mail::NativeBody::from_object(&open).unwrap();
    assert_eq!(
        (
            device.as_str(),
            object_id,
            kind.as_str(),
            signed_seq,
            expires_at
        ),
        (
            "dev-phone",
            body.fields.id.clone(),
            kind::CANCEL,
            body.fields.signed_at_head.seq,
            body.fields.expires_at
        )
    );
    assert_eq!(b.count("native_mailbox_claims"), 1);
    let observed = read_in(&b.store, NATIVE, &phone.identity()).unwrap();
    assert_eq!(observed.inbox, 1);
    assert_eq!(
        observed.undecided.into_iter().collect::<Vec<_>>(),
        ["dev-phone"]
    );
    assert_eq!(b.count("mailbox_inbox"), 0, "host senders' inbox untouched");

    // Another account: refused before the copy is the phone's.
    let mut fields = phone.fields("dev-phone", phone.log.log.head());
    fields.account_id = "acct-other".into();
    let pin = phone.seal(&fields, &NativePlain::Cancel { task_id: uuid() });
    assert_eq!(
        decided(b.put(&phone, &pin.to_json())),
        Decision::Refused(reason::PIN_MISMATCH)
    );
    let (evidence, bytes, device): (String, Vec<u8>, Option<String>) = b
        .store
        .db
        .query_row(
            "SELECT evidence, bytes, device_id FROM native_mailbox_refused WHERE reason=?1",
            [reason::PIN_MISMATCH],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(evidence, atem_client::host_mail::object_hash(&pin).to_hex());
    assert_eq!(bytes, pin.to_json().to_string().as_bytes());
    assert_eq!(device, None);

    // The phone's own copy, expired: refused authenticated, claimed.
    let mut fields = phone.fields("dev-phone", phone.log.log.head());
    fields.created_at = now_ms() - HOUR;
    fields.expires_at = now_ms() - 1;
    let expired = phone.seal(&fields, &NativePlain::Cancel { task_id: uuid() });
    assert_eq!(
        decided(b.put(&phone, &expired.to_json())),
        Decision::Refused(reason::EXPIRED)
    );
    let (device, object_id, report): (String, String, i64) = b
        .store
        .db
        .query_row(
            "SELECT device_id, object_id, report FROM native_mailbox_refused WHERE reason=?1",
            [reason::EXPIRED],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(
        (device.as_str(), object_id, report),
        ("dev-phone", fields.id, 0)
    );
    assert_eq!(b.count("native_mailbox_claims"), 2);

    // Junk: refused under the SHA-256 of its bytes.
    assert_eq!(
        decided(b.put(&phone, &serde_json::json!("junk"))),
        Decision::Refused(reason::MALFORMED)
    );
    let junk: String = b
        .store
        .db
        .query_row(
            "SELECT evidence FROM native_mailbox_refused WHERE reason=?1",
            [reason::MALFORMED],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(junk, Hash32::of(br#""junk""#).to_hex());

    // A host's own object (a Station that misroutes): `wrong_kind`.
    let mut host = atem_client::SoftwareKeys::new();
    host.insert_ed25519(KeyId::new("host"), &secret("native host"));
    let mail = atem_client::host_mail::MailFields {
        account_id: phone.log.account.clone(),
        genesis_hash: phone.log.genesis_hash(),
        sender: atem_client::host_mail::HostRef {
            host_id: "host".into(),
            host_trust_gen: 1,
        },
        recipient: atem_client::host_mail::HostRef {
            host_id: "host".into(),
            host_trust_gen: 1,
        },
        enc_kid: atem_client::keys::enc_kid(&phone.enc_pub).unwrap(),
        id: uuid(),
        created_at: now_ms() - 1_000,
        expires_at: now_ms() + HOUR,
        signed_at_head: phone.log.log.head(),
    };
    let envelope = atem_client::host_mail::seal_envelope(
        &host,
        &KeyId::new("host"),
        &mail,
        &atem_client::host_mail::EnvelopePlain::Cancel { task_id: uuid() },
        &phone.enc_pub,
    )
    .unwrap();
    assert_eq!(
        decided(b.put(&phone, &envelope.to_json())),
        Decision::Refused(reason::WRONG_KIND)
    );

    // Beyond this host's head: it waits, owing nothing.
    assert_eq!(
        decided(b.put(&phone, &phone.beyond().to_json())),
        Decision::Pending
    );
    assert_eq!(b.count("native_mailbox_pending"), 1);
    assert_eq!(b.owed(&phone), [1, 2, 3, 4, 5], "all but the waiting one");
    assert_eq!(b.count("mailbox_dones"), 0, "host senders' untouched");
}

/// §1.9: only a copy whose signature verified claims `(device_id, id)`;
/// the same `sealed_hash` again is a duplicate with the first verdict
/// (done, nothing recorded); another sealed part under that id is
/// `id_reused` evidence; the first stands.
#[test]
fn native_duplicates_keep_the_first_verdict() {
    let phone = Phone::new();
    let mut b = Box::new();
    let open = phone.cancel();
    assert_eq!(decided(b.put(&phone, &open.to_json())), Decision::Opened);
    assert_eq!(decided(b.put(&phone, &open.to_json())), Decision::Duplicate);
    assert_eq!(b.count("native_mailbox_inbox"), 1);
    // The same id, another sealed part (the phone's own signature).
    let body = atem_client::host_mail::NativeBody::from_object(&open).unwrap();
    let again = phone.seal(&body.fields, &NativePlain::Cancel { task_id: uuid() });
    assert_eq!(
        decided(b.put(&phone, &again.to_json())),
        Decision::Refused(mailbox_store::ID_REUSED)
    );
    let (device, object_id): (String, String) = b
        .store
        .db
        .query_row(
            "SELECT device_id, object_id FROM native_mailbox_refused WHERE reason=?1",
            [mailbox_store::ID_REUSED],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!((device.as_str(), object_id), ("dev-phone", body.fields.id));
    assert_eq!(b.count("native_mailbox_inbox"), 1, "the first stands");
    assert_eq!(b.owed(&phone), [1, 2, 3]);
}

/// §3.4: a task opens as an inbox row of kind `task`; a task step 6
/// refused for what it says (a blank prompt: `invalid_task`) after the copy
/// proved its sender's is a refusal row, its claim and an inbox row of kind
/// `closed`, carrying what admission's closed record needs (the task's ids
/// as read, the body's `expires_at`, the reason), its sender and head.
#[test]
fn a_refused_task_keeps_what_its_closed_record_needs() {
    let phone = Phone::new();
    let mut b = Box::new();
    let fields = phone.fields("dev-phone", phone.log.log.head());
    let task = phone.task_plain(&fields, "Fix the failing test");
    let object = phone.seal(&fields, &task);
    assert_eq!(decided(b.put(&phone, &object.to_json())), Decision::Opened);
    let (kind, plain): (String, Vec<u8>) = b
        .store
        .db
        .query_row("SELECT kind, plain FROM native_mailbox_inbox", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!(kind, kind::TASK);
    assert_eq!(NativePlain::parse(&plain).unwrap(), task);

    let fields = phone.fields("dev-phone", phone.log.log.head());
    let invalid = phone.task_plain(&fields, "");
    let NativePlain::Task { task: inner, .. } = &invalid else {
        unreachable!()
    };
    let raw = phone.seal_raw(&fields, &invalid.to_bytes().unwrap());
    assert_eq!(
        decided(b.put(&phone, &raw.to_json())),
        Decision::Refused(reason::INVALID_TASK)
    );
    let (device, kind, plain, signed_seq): (String, String, Vec<u8>, u64) = b
        .store
        .db
        .query_row(
            "SELECT device_id, kind, plain, signed_seq FROM native_mailbox_inbox WHERE kind=?1",
            [kind::CLOSED],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(
        (device.as_str(), kind.as_str()),
        ("dev-phone", kind::CLOSED)
    );
    assert_eq!(signed_seq, fields.signed_at_head.seq);
    assert_eq!(
        ClosedRow::read(&plain).unwrap(),
        ClosedRow {
            task_id: inner.task_id.clone(),
            workflow_id: inner.workflow_id.clone(),
            expires_at: fields.expires_at,
            reason: reason::INVALID_TASK.into(),
        }
    );
    assert_eq!(b.count("native_mailbox_claims"), 2);
    let report: i64 = b
        .store
        .db
        .query_row(
            "SELECT report FROM native_mailbox_refused WHERE reason=?1",
            [reason::INVALID_TASK],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(report, 0, "nothing reported to a native");
    // Again: a duplicate, no second row.
    assert_eq!(decided(b.put(&phone, &raw.to_json())), Decision::Duplicate);
    assert_eq!(b.count("native_mailbox_inbox"), 2);
}

/// §1.8: the pending limits are §11.5's, per claimed device (64) and in
/// all (256): one over is dropped with no verdict and marked done; a
/// waiting object is judged again once the list holds its head, then
/// decided with its done owed.
#[test]
fn waiting_native_objects_are_bounded_and_judged_again() {
    let mut phone = Phone::new();
    let mut b = Box::new();
    for _ in 0..mailbox_store::MAX_PENDING_PER_SENDER {
        assert_eq!(
            decided(b.put(&phone, &phone.beyond().to_json())),
            Decision::Pending
        );
    }
    assert_eq!(
        decided(b.put(&phone, &phone.beyond().to_json())),
        Decision::Overflow
    );
    assert_eq!(b.owed(&phone), [65]);
    assert!(pending_expiry_in(&b.store, NATIVE).unwrap().is_some());
    // A cancel signed at the head the list reaches next: judged on the
    // list before that entry, it waits; once the list holds it, it opens.
    let mut b = Box::new();
    let before = phone.log.log.clone();
    phone.log.add_native("dev-tablet", &["view"]);
    let fields = phone.fields("dev-phone", phone.log.log.head());
    let cancel = phone.seal(&fields, &NativePlain::Cancel { task_id: uuid() });
    let early = NativeCx {
        list: &before,
        recipient: &phone.recipient,
        provider: &phone.keys,
        now_ms: now_ms(),
        limits: Limits::default(),
    };
    assert_eq!(
        decided(b.put_with(&phone, &early, &cancel.to_json())),
        Decision::Pending
    );
    assert!(b.owed(&phone).is_empty());
    // Waiting, it holds its native's starts as an inbox row does (final
    // review M1: a re-judge may lag the list).
    let undecided = |b: &Box| {
        read_in(&b.store, NATIVE, &phone.identity())
            .unwrap()
            .undecided
            .into_iter()
            .collect::<Vec<String>>()
    };
    assert_eq!(undecided(&b), ["dev-phone"]);
    let judged = rejudge_in(&b.store, NATIVE, &phone.identity(), &early).unwrap();
    assert!(judged.is_empty(), "the list didn't move");
    let judged = rejudge_in(&b.store, NATIVE, &phone.identity(), &phone.cx()).unwrap();
    assert_eq!(judged, [Decision::Opened]);
    assert_eq!(b.owed(&phone), [1]);
    assert_eq!(b.count("native_mailbox_pending"), 0);
    assert_eq!(b.count("native_mailbox_inbox"), 1);
    assert_eq!(undecided(&b), ["dev-phone"], "now its inbox row");
}

/// §3.2, ruling R31: the inbox holds 32 per sending native and 128 in all;
/// an object that doesn't fit is left on the Station (no row, no claim, no
/// done) and holds the native mailbox's gate part; once room frees (an
/// inbox row gone: admission), the cursor rewinds to just before it and the
/// re-read opens it.
#[test]
fn a_full_native_inbox_leaves_the_object_on_the_station_until_room_frees() {
    let phone = Phone::new();
    let mut b = Box::new();
    let limits = Limits {
        inbox_per_sender: 2,
        ..Limits::default()
    };
    let cx = phone.cx_with(limits);
    for _ in 0..2 {
        assert_eq!(
            decided(b.put_with(&phone, &cx, &phone.cancel().to_json())),
            Decision::Opened
        );
    }
    let third = phone.cancel();
    assert_eq!(
        decided(b.put_with(&phone, &cx, &third.to_json())),
        Decision::Skipped
    );
    let observed = read_in(&b.store, NATIVE, &phone.identity()).unwrap();
    assert!(observed.skipped && observed.skipped_inbox);
    assert!(!observed.rewind_due);
    assert_eq!(b.owed(&phone), [1, 2]);
    assert_eq!(b.count("native_mailbox_claims"), 2, "unclaimed");
    // Admission takes a row: room frees, the rewind is due.
    let freed = freed_in(&b.store, NATIVE).unwrap();
    b.store
        .db
        .execute("DELETE FROM native_mailbox_inbox WHERE n=1", [])
        .unwrap();
    assert_eq!(freed_in(&b.store, NATIVE).unwrap(), freed + 1);
    assert!(
        read_in(&b.store, NATIVE, &phone.identity())
            .unwrap()
            .rewind_due
    );
    assert!(rewind_if_room_in(&b.store, NATIVE, &phone.identity(), now_ms()).unwrap());
    let observed = read_in(&b.store, NATIVE, &phone.identity()).unwrap();
    assert_eq!(observed.cursor, Some((MAILBOX.into(), 2)));
    assert!(observed.skipped_inbox, "until the re-read passes it");
    b.at = 2;
    assert_eq!(
        decided(b.put_with(&phone, &cx, &third.to_json())),
        Decision::Opened
    );
    let observed = read_in(&b.store, NATIVE, &phone.identity()).unwrap();
    assert!(!observed.skipped && !observed.skipped_inbox);
    assert_eq!(b.owed(&phone), [1, 2, 3]);
}

/// Rule 7: a reset is marked durably in the native mailbox's tables (its
/// cursor at 0 of the announced mailbox, its dones owed to the old one
/// dropped, its waiting objects detached), host senders' untouched; an
/// answered done is no longer owed; claims and evidence are pruned a margin
/// after their object's expiry.
#[test]
fn native_resets_dones_and_pruning() {
    let phone = Phone::new();
    let mut b = Box::new();
    b.put(&phone, &phone.cancel().to_json());
    b.put(&phone, &serde_json::json!("junk"));
    b.put(&phone, &phone.beyond().to_json());
    assert_eq!(b.owed(&phone), [1, 2]);
    done_answered_in(&b.store, NATIVE, &phone.identity(), MAILBOX, 1).unwrap();
    assert_eq!(b.owed(&phone), [2]);
    mark_reset_in(&b.store, NATIVE, &phone.identity(), MAILBOX_2).unwrap();
    let observed = read_in(&b.store, NATIVE, &phone.identity()).unwrap();
    assert_eq!(observed.cursor, Some((MAILBOX_2.into(), 0)));
    assert!(observed.owed.is_empty());
    let detached: String = b
        .store
        .db
        .query_row("SELECT mailbox_id FROM native_mailbox_pending", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(detached, "");
    // Pruned a day past the expiry: the claim and the evidence go.
    assert_eq!(b.count("native_mailbox_claims"), 1);
    assert_eq!(b.count("native_mailbox_refused"), 1);
    // The evidence of bytes with no expiry is kept the longest life (a
    // day and a minute) past its arrival, then the margin.
    let later = now_ms() + 2 * mailbox_store::KEEP_MARGIN_MS + 120_000;
    assert_eq!(prune_in(&b.store, NATIVE, now_ms()).unwrap(), 0);
    assert_eq!(prune_in(&b.store, NATIVE, later).unwrap(), 2);
}

/// §3.4 with a full inbox (review M5): a refused task a closed record is
/// made of needs its inbox row, so with no room it is left on the Station
/// (no row, no claim, no refusal, no done) and holds the native part; once
/// room frees the re-read keeps it as a `closed` row, claimed.
#[test]
fn a_refused_task_with_no_room_is_left_on_the_station() {
    let phone = Phone::new();
    let mut b = Box::new();
    let cx = phone.cx_with(Limits {
        inbox_per_sender: 1,
        ..Limits::default()
    });
    assert_eq!(
        decided(b.put_with(&phone, &cx, &phone.cancel().to_json())),
        Decision::Opened
    );
    let fields = phone.fields("dev-phone", phone.log.log.head());
    let raw = phone.seal_raw(&fields, &phone.task_plain(&fields, "").to_bytes().unwrap());
    assert_eq!(
        decided(b.put_with(&phone, &cx, &raw.to_json())),
        Decision::Skipped
    );
    assert_eq!(b.count("native_mailbox_claims"), 1, "unclaimed");
    assert_eq!(b.count("native_mailbox_refused"), 0);
    assert_eq!(b.owed(&phone), [1]);
    let observed = read_in(&b.store, NATIVE, &phone.identity()).unwrap();
    assert!(observed.skipped && observed.skipped_inbox);
    // Admission takes the cancel: the rewind, then the re-read.
    b.store
        .db
        .execute("DELETE FROM native_mailbox_inbox", [])
        .unwrap();
    assert!(rewind_if_room_in(&b.store, NATIVE, &phone.identity(), now_ms()).unwrap());
    b.at = 1;
    assert_eq!(
        decided(b.put_with(&phone, &cx, &raw.to_json())),
        Decision::Refused(reason::INVALID_TASK)
    );
    let kind: String = b
        .store
        .db
        .query_row("SELECT kind FROM native_mailbox_inbox", [], |r| r.get(0))
        .unwrap();
    assert_eq!(kind, kind::CLOSED);
    assert_eq!(b.count("native_mailbox_claims"), 2);
    assert_eq!(b.owed(&phone), [1, 2]);
}

/// Ruling R39 for natives (review M5): a waiting object that decides to
/// open when the inbox has no room for it keeps waiting, marked `no_room`,
/// owing no done; it holds the native part (`waiting_for_room`); once room
/// frees it is judged again and opens.
#[test]
fn a_waiting_native_object_that_opens_with_no_room_holds_the_part() {
    use crate::runtime::delegated::mailbox::MailboxClient;
    use crate::runtime::delegated::station::{LinkKind, StationLink};
    let mut phone = Phone::new();
    let mut b = Box::new();
    let limits = Limits {
        inbox_per_sender: 1,
        ..Limits::default()
    };
    let before = phone.log.log.clone();
    phone.log.add_native("dev-tablet", &["view"]);
    let early = NativeCx {
        list: &before,
        recipient: &phone.recipient,
        provider: &phone.keys,
        now_ms: now_ms(),
        limits,
    };
    // A cancel signed at the list's newest head waits on the earlier list;
    // another, at the earlier head, fills the phone's share.
    let fields = phone.fields("dev-phone", phone.log.log.head());
    let waiting = phone.seal(&fields, &NativePlain::Cancel { task_id: uuid() });
    assert_eq!(
        decided(b.put_with(&phone, &early, &waiting.to_json())),
        Decision::Pending
    );
    let fields = phone.fields("dev-phone", before.head());
    let open = phone.seal(&fields, &NativePlain::Cancel { task_id: uuid() });
    assert_eq!(
        decided(b.put_with(&phone, &early, &open.to_json())),
        Decision::Opened
    );
    // The list moves: the waiting one decides to open, with no room.
    let cx = phone.cx_with(limits);
    assert!(
        rejudge_in(&b.store, NATIVE, &phone.identity(), &cx)
            .unwrap()
            .is_empty()
    );
    let observed = read_in(&b.store, NATIVE, &phone.identity()).unwrap();
    assert_eq!(observed.waiting_for_room, 1);
    assert_eq!(observed.owed, [2], "none for the waiting one");
    // The native part closed on it.
    let mut client = MailboxClient::native();
    client.on_link(Some(&StationLink {
        link_gen: 1,
        socket: 1,
        kind: LinkKind::Routed,
        origin: Some("https://s.test".into()),
    }));
    client.observe(Some(observed));
    client.on_heads(Some(atem_client::control::MailboxHead {
        mailbox_id: MAILBOX.into(),
        head: 2,
    }));
    assert!(
        client.closed().unwrap().contains("wait for room"),
        "{:?}",
        client.closed()
    );
    // Room frees: judged again, it opens and owes its done.
    b.store
        .db
        .execute("DELETE FROM native_mailbox_inbox", [])
        .unwrap();
    assert_eq!(
        rejudge_in(&b.store, NATIVE, &phone.identity(), &cx).unwrap(),
        [Decision::Opened]
    );
    let observed = read_in(&b.store, NATIVE, &phone.identity()).unwrap();
    assert_eq!((observed.waiting_for_room, observed.inbox), (0, 1));
    assert_eq!(observed.owed, [1, 2]);
}

/// A copy arriving a day or more past its expiry (review M5): done as
/// expired, evidence only, claiming nothing, judged no further.
#[test]
fn a_native_copy_a_day_past_its_expiry_is_evidence_only() {
    let phone = Phone::new();
    let mut b = Box::new();
    let mut fields = phone.fields("dev-phone", phone.log.log.head());
    fields.expires_at = now_ms() - mailbox_store::KEEP_MARGIN_MS - 60_000;
    fields.created_at = fields.expires_at - HOUR;
    let late = phone.seal(&fields, &NativePlain::Cancel { task_id: uuid() });
    assert_eq!(
        decided(b.put(&phone, &late.to_json())),
        Decision::Refused(reason::EXPIRED)
    );
    let (evidence, device): (String, Option<String>) = b
        .store
        .db
        .query_row(
            "SELECT evidence, device_id FROM native_mailbox_refused",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        evidence,
        atem_client::host_mail::object_hash(&late).to_hex()
    );
    assert_eq!(device, None, "not judged as the phone's");
    assert_eq!(b.count("native_mailbox_claims"), 0);
    assert_eq!(b.owed(&phone), [1]);
}

/// The native mailbox's tables keep host senders' shape (review M8): the
/// shared SQL runs on both, so every column of host senders' tables is one
/// of the native mailbox's, the sender column `sender_host` named
/// `device_id` and a waiting object's `host_id, host_trust_gen` its
/// `device_id`; host senders' results table alone has no native twin.
#[test]
fn the_native_tables_keep_host_senders_shape() {
    let b = Box::new();
    let tables = |prefix: &str| -> Vec<String> {
        let mut q = b
            .store
            .db
            .prepare(
                "SELECT name FROM sqlite_master WHERE type='table' AND name GLOB ?1 ORDER BY name",
            )
            .unwrap();
        q.query_map([format!("{prefix}*")], |r| r.get::<_, String>(0))
            .unwrap()
            .map(Result::unwrap)
            .map(|name| name[prefix.len()..].to_string())
            .collect()
    };
    let columns = |table: &str| -> Vec<String> {
        let mut q = b
            .store
            .db
            .prepare("SELECT name FROM pragma_table_info(?1) ORDER BY cid")
            .unwrap();
        q.query_map([table], |r| r.get::<_, String>(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    let host: Vec<String> = tables("mailbox_")
        .into_iter()
        .filter(|t| t != "results")
        .collect();
    assert_eq!(host, tables("native_mailbox_"));
    for table in host {
        let mut expected = Vec::new();
        for column in columns(&format!("mailbox_{table}")) {
            match column.as_str() {
                "sender_host" => expected.push("device_id".to_string()),
                "host_id" if table == "pending" => expected.push("device_id".to_string()),
                "host_trust_gen" if table == "pending" => {}
                _ => expected.push(column),
            }
        }
        let mut native = columns(&format!("native_mailbox_{table}"));
        expected.sort();
        native.sort();
        assert_eq!(native, expected, "{table}");
    }
}

/// Admission's side of the native inbox (designs/offline-tasks.md §3.3 to
/// §3.5), made with the native mailbox's tables (`native_stops`): rows read
/// back as their objects (a `closed` row as its `ClosedRow`; a row whose
/// kind and plaintext disagree, or whose bytes don't read, as none), held
/// and taken; a refusal row of admission's reported to no one, a closed
/// row's earlier one kept as it is; early stops at most
/// [`MAX_EARLY_STOPS`] per native, taken by their task (all of them), and
/// pruned at their expiry.
#[test]
fn admissions_rows_and_early_stops() {
    use rusqlite::params;
    let b = Box::new();
    let db = &b.store.db;
    assert!(stops_made(db).unwrap());
    let insert = |kind: &str, plain: &[u8]| {
        db.execute(
            "INSERT INTO native_mailbox_inbox(device_id, object_id, kind, plain, object_hash,
                at_ms, expires_at, signed_seq) VALUES('dev-phone', ?1, ?2, ?3, ?4, 0, 100, 7)",
            params![uuid(), kind, plain, uuid()],
        )
        .unwrap();
    };
    let cancel = NativePlain::Cancel { task_id: uuid() };
    let closed = ClosedRow {
        task_id: uuid(),
        workflow_id: uuid(),
        expires_at: 100,
        reason: reason::INVALID_TASK.into(),
    };
    insert(kind::CANCEL, &cancel.to_bytes().unwrap());
    insert(kind::INTERRUPT, &cancel.to_bytes().unwrap());
    insert(kind::TASK, b"junk");
    insert(kind::CLOSED, &serde_json::to_vec(&closed).unwrap());
    let rows = inbox(db, 10).unwrap();
    assert_eq!(rows.len(), 4);
    assert!(matches!(&rows[0].object, Some(RowObject::Plain(p)) if *p == cancel));
    assert!(rows[1].object.is_none(), "its kind and plaintext disagree");
    assert!(rows[2].object.is_none(), "bytes that don't read");
    assert!(matches!(&rows[3].object, Some(RowObject::Closed(c)) if *c == closed));
    assert_eq!(
        (rows[0].expires_at, rows[0].signed_seq, rows[0].held),
        (100, 7, false)
    );
    let tx = b.store.immediate().unwrap();
    hold_row(&tx, rows[0].n).unwrap();
    assert!(take_row(&tx, rows[1].n).unwrap());
    assert!(!take_row(&tx, rows[1].n).unwrap(), "taken once");
    refuse_row(&tx, &rows[2], "malformed", 50).unwrap();
    refuse_row(&tx, &rows[2], "busy", 60).unwrap();
    tx.commit().unwrap();
    assert!(inbox(db, 10).unwrap()[0].held);
    assert_eq!(
        refusal_of(db, &rows[2].object_hash).unwrap().as_deref(),
        Some("malformed"),
        "the first reason kept"
    );
    let reported: i64 = db
        .query_row(
            "SELECT report FROM native_mailbox_refused WHERE evidence=?1",
            [&rows[2].object_hash],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(reported, 0, "reported to no one");
    // Early stops.
    let tx = b.store.immediate().unwrap();
    let mut row = rows[0].clone();
    for i in 0..MAX_EARLY_STOPS {
        row.object_id = uuid();
        let task = if i < 2 { "task-a".to_string() } else { uuid() };
        assert!(keep_stop(&tx, &row, &task, kind::CANCEL).unwrap());
    }
    assert!(stops_full(&tx, "dev-phone").unwrap());
    row.object_id = uuid();
    assert!(
        !keep_stop(&tx, &row, "task-b", kind::CANCEL).unwrap(),
        "the 33rd"
    );
    let mut theirs = row.clone();
    theirs.device_id = "dev-tablet".into();
    assert!(keep_stop(&tx, &theirs, "task-a", kind::INTERRUPT).unwrap());
    assert!(!stops_full(&tx, "dev-tablet").unwrap());
    let taken = take_stops(&tx, "dev-phone", "task-a").unwrap();
    assert_eq!(taken.len(), 2, "all of its sender's for that task");
    assert!(
        taken
            .iter()
            .all(|s| s.kind == kind::CANCEL && s.signed_seq == 7)
    );
    assert!(!stops_full(&tx, "dev-phone").unwrap());
    assert!(keep_stop(&tx, &row, "task-b", kind::CANCEL).unwrap());
    tx.commit().unwrap();
    // No plaintext kept (M2): a stop's kind, expiry and head only.
    let columns: Vec<String> = {
        let mut q = db
            .prepare("SELECT name FROM pragma_table_info('native_stops') ORDER BY cid")
            .unwrap();
        q.query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    assert_eq!(
        columns,
        [
            "device_id",
            "object_id",
            "task_id",
            "kind",
            "expires_at",
            "signed_seq"
        ]
    );
    // The phone's 30 and task-b's, the tablet's one.
    assert_eq!(stops(db).unwrap().len() as u64, MAX_EARLY_STOPS);
    assert_eq!(prune_stops(db, 99).unwrap(), 0);
    assert_eq!(prune_stops(db, 100).unwrap() as u64, MAX_EARLY_STOPS);
}
