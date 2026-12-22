//! A K-backup writer and an enrollment survive a restart in their durable
//! form (§R9.5 "Writing a backup" step 2, §R9.4 rules 1 and 4): the resumed
//! writer stands at the same step and signs the same body, never a sibling.
mod support;

use atem_client::backup::{BackupKey, KBackupEnvelope};
use atem_client::backup_writer::{
    BackupError, BackupJob, BackupWriter, PutReply, SavedEntry, Step,
};
use atem_client::membership::publish::{AppendReply, Prepared};
use atem_client::membership::{ChangeRefusal, Membership};
use support::*;
use zeroize::Zeroizing;

fn log_l(v: &Vectors, clock: &Clock) -> Membership {
    Membership::verify_chain(
        ACCOUNT,
        &genesis_hash(),
        &v.entries(&["E1", "E2", "E3", "E4", "E5", "E6"]),
        &clock.now,
    )
    .unwrap()
    .membership
}

fn keys() -> Vec<BackupKey> {
    vec![BackupKey {
        kid: "b982533d".into(),
        k: Zeroizing::new([7u8; 32]),
    }]
}

fn roundtrip(writer: &BackupWriter) -> (BackupWriter, Step) {
    let saved = writer.to_json().expect("in flight");
    // Through bytes, as an app stores it.
    let text = saved.to_string();
    BackupWriter::from_json(&serde_json::from_str(&text).unwrap()).unwrap()
}

#[test]
fn a_restarted_writer_signs_the_same_body_and_resends_the_same_bytes() {
    let v = Vectors::load();
    let book = Book::load();
    let clock = Clock::at(1_793_264_001_000);
    let mut log = log_l(&v, &clock);
    let kit = book.kit("recovery");
    let job = BackupJob {
        kids: vec!["b982533d".into()],
        pruned: Vec::new(),
        relist: Vec::new(),
        kit: kit.recovery_key(),
        signer: "dev-mac".into(),
    };
    let (mut writer, step) = BackupWriter::start(&log, job);
    assert_eq!(
        step,
        Step::Seal {
            blob_version: 1,
            kids: vec!["b982533d".into()]
        }
    );
    let (resumed, again) = roundtrip(&writer);
    assert_eq!(again, step, "allocation survives");
    drop(resumed);

    let envelope =
        KBackupEnvelope::seal(ACCOUNT, genesis_hash(), 1, &kit.recovery_key(), &keys()).unwrap();
    let Step::Sign { body } = writer.sealed(&log, envelope.clone(), 1_792_400_009_000) else {
        panic!("sign next");
    };
    // Crash after storing the body, before (or while) signing.
    let (mut resumed, step) = roundtrip(&writer);
    assert_eq!(step, Step::Sign { body: body.clone() }, "the same body");
    let a = writer.sign(&book.provider, &book.auth("dev-mac"));
    let b = resumed.sign(&book.provider, &book.auth("dev-mac"));
    let (Step::Put { bytes: ba, .. }, Step::Put { bytes: bb, .. }) = (&a, &b) else {
        panic!("put next: {a:?} {b:?}");
    };
    assert_eq!(ba, bb, "the same envelope bytes");
    assert_eq!(
        writer.prepared().unwrap().signed.as_ref().unwrap().hash(),
        resumed.prepared().unwrap().signed.as_ref().unwrap().hash(),
        "the same entry_hash: no sibling"
    );

    // Crash after the upload's 200, before the append's answer.
    let step = resumed.put_reply(&log, PutReply::Stored);
    let Step::Append { entry, expected } = step else {
        panic!("append next");
    };
    let (mut again, step) = roundtrip(&resumed);
    // §R9.5 step 6: the upload first (the same bytes), then the same entry.
    assert_eq!(
        step,
        Step::Put {
            blob_version: 1,
            bytes: bb.clone()
        },
        "the upload is resent first"
    );
    assert_eq!(
        again.put_reply(&log, PutReply::Stored),
        Step::Append {
            entry: entry.clone(),
            expected
        },
        "the same signed entry is resent"
    );
    assert_eq!(
        again.append_reply(&mut log, AppendReply::Stored, &clock.now, 1),
        Step::Done { committed: 1 }
    );
    assert!(again.to_json().is_none(), "nothing in flight once done");
}

#[test]
fn damaged_or_inconsistent_writer_state_is_refused() {
    let v = Vectors::load();
    let book = Book::load();
    let clock = Clock::at(1_793_264_001_000);
    let log = log_l(&v, &clock);
    let kit = book.kit("recovery");
    let job = BackupJob {
        kids: vec!["b982533d".into()],
        pruned: Vec::new(),
        relist: Vec::new(),
        kit: kit.recovery_key(),
        signer: "dev-mac".into(),
    };
    let (mut writer, _) = BackupWriter::start(&log, job);
    let envelope =
        KBackupEnvelope::seal(ACCOUNT, genesis_hash(), 1, &kit.recovery_key(), &keys()).unwrap();
    writer.sealed(&log, envelope, 1);
    writer.sign(&book.provider, &book.auth("dev-mac"));
    let saved = writer.to_json().unwrap();
    let mut no_envelope = saved.clone();
    no_envelope["envelope"] = serde_json::Value::Null;
    assert!(BackupWriter::from_json(&no_envelope).is_err());
    let mut other_body = saved.clone();
    other_body["prepared"]["body"]["signed_at"] = serde_json::json!(2);
    assert!(
        BackupWriter::from_json(&other_body).is_err(),
        "signed entry != body"
    );
    // Parts that don't belong together are refused.
    let mut other_signer = saved.clone();
    other_signer["job"]["signer"] = serde_json::json!("dev-phone");
    assert!(
        BackupWriter::from_json(&other_signer).is_err(),
        "signer != job's"
    );
    let mut other_version = saved.clone();
    other_version["envelope"]["blob_version"] = serde_json::json!(2);
    assert!(
        BackupWriter::from_json(&other_version).is_err(),
        "body names another envelope"
    );
    let mut unsigned_upload = saved.clone();
    unsigned_upload["prepared"]["signed"] = serde_json::Value::Null;
    assert_eq!(unsigned_upload["phase"]["name"], "upload");
    assert!(
        BackupWriter::from_json(&unsigned_upload).is_err(),
        "an upload needs its entry"
    );
    let mut extra = saved.clone();
    extra["x"] = serde_json::json!(1);
    assert!(BackupWriter::from_json(&extra).is_err());
    // A prepared entry round-trips on its own too.
    let prepared = writer.prepared().unwrap().clone();
    assert_eq!(Prepared::from_json(&prepared.to_json()).unwrap(), prepared);
}

/// A writer's `pruned` needs a committed backup to prune from, and a job
/// names a kid: the account's first backup refuses both before any seal.
#[test]
fn a_first_backup_prunes_nothing_and_needs_a_kid() {
    let v = Vectors::load();
    let book = Book::load();
    let log = log_l(&v, &Clock::at(1_793_264_001_000));
    let job = |kids: &[&str], pruned: &[&str]| BackupJob {
        kids: kids.iter().map(|k| k.to_string()).collect(),
        pruned: pruned.iter().map(|k| k.to_string()).collect(),
        relist: Vec::new(),
        kit: book.kit("recovery").recovery_key(),
        signer: "dev-mac".into(),
    };
    assert_eq!(
        BackupWriter::start(&log, job(&["b982533d", "1f2e3d4c"], &["b982533d"])).1,
        Step::Failed(BackupError::Refused(
            ChangeRefusal::KBackupPruneNotTrailing {
                kid: "b982533d".into()
            }
        ))
    );
    assert_eq!(
        BackupWriter::start(&log, job(&[], &[])).1,
        Step::Failed(BackupError::NoKids)
    );
    assert!(matches!(
        BackupWriter::start(&log, job(&["b982533d", "1f2e3d4c"], &[])).1,
        Step::Seal { ref kids, .. } if kids.len() == 2
    ));
}

/// A saved writer state an app can't resume (an earlier build's) is judged
/// by its prepared entry against the verified log, never resent: nothing
/// prepared, unsigned, unanswered on its head, committed, lost to another
/// entry at its `seq`, or a log behind it.
#[test]
fn a_saved_states_entry_is_judged_against_the_log_without_resuming() {
    let v = Vectors::load();
    let book = Book::load();
    let clock = Clock::at(1_793_264_001_000);
    let mut log = log_l(&v, &clock);
    let kit = book.kit("recovery");
    let job = BackupJob {
        kids: vec!["b982533d".into()],
        pruned: Vec::new(),
        relist: Vec::new(),
        kit: kit.recovery_key(),
        signer: "dev-mac".into(),
    };
    let as_v1 = |writer: &BackupWriter| {
        let mut saved = writer.to_json().unwrap();
        saved["v"] = serde_json::json!(1);
        assert!(BackupWriter::from_json(&saved).is_err(), "never resumed");
        saved
    };
    let (mut writer, _) = BackupWriter::start(&log, job);
    let judge = |saved: &serde_json::Value, log: &Membership| {
        BackupWriter::saved_entry(saved, log).unwrap()
    };
    assert_eq!(judge(&as_v1(&writer), &log), SavedEntry::Nothing);
    let envelope =
        KBackupEnvelope::seal(ACCOUNT, genesis_hash(), 1, &kit.recovery_key(), &keys()).unwrap();
    writer.sealed(&log, envelope, 1_792_400_009_000);
    assert_eq!(judge(&as_v1(&writer), &log), SavedEntry::Unsigned);
    writer.sign(&book.provider, &book.auth("dev-mac"));
    writer.put_reply(&log, PutReply::Stored);
    let saved = as_v1(&writer);
    assert_eq!(judge(&saved, &log), SavedEntry::Unanswered { seq: 7 });
    // Another entry took seq 7 (E7, the phone's removal).
    let mut lost = log.clone();
    let eval = lost.evaluate_objects(&[v.object("E7")], &clock.now);
    assert_eq!(eval.stop, None);
    lost = eval.next;
    assert_eq!(judge(&saved, &lost), SavedEntry::Lost { seq: 7 });
    // A log behind the head the entry was built on.
    let behind = Membership::verify_chain(
        ACCOUNT,
        &genesis_hash(),
        &v.entries(&["E1", "E2", "E3", "E4", "E5"]),
        &clock.now,
    )
    .unwrap()
    .membership;
    assert_eq!(judge(&saved, &behind), SavedEntry::Behind);
    // Committed.
    writer.append_reply(&mut log, AppendReply::Stored, &clock.now, 1);
    assert_eq!(judge(&saved, &log), SavedEntry::Committed { seq: 7 });
    // Another log's state is refused.
    let mut other = saved.clone();
    other["prepared"]["body"]["account_id"] = serde_json::json!("acct-other");
    other["prepared"]["signed"] = serde_json::Value::Null;
    assert!(BackupWriter::saved_entry(&other, &log).is_err());
}
