use super::*;
use crate::session_protocol::journal::{MemJournal, Replayed, Stored};
use serde_json::json;
use std::collections::BTreeMap;

const S1: &str = "ses-aaaaaaaaaaaa";
const S2: &str = "ses-bbbbbbbbbbbb";
const SECRET: &str = "prompt-text-that-must-be-dropped";

fn target(sid: &str) -> Target {
    Target {
        account_id: "account-a".into(),
        atem_device_id: "host-a".into(),
        host_trust_gen: 1,
        session_id: sid.into(),
        process_gen: "22222222-2222-4222-8222-222222222222".into(),
    }
}

fn accepted(id: &str, sid: &str, text: &str) -> Record {
    Record::Accepted {
        request_id: id.into(),
        target: target(sid),
        kind: ReceiptKind::Prompt,
        payload_digest: "0".repeat(64),
        payload: json!({ "text": text }),
        updated_at: 1,
        principal: "astation:account-a:a1".into(),
        control_gen: 1,
        provenance: None,
        queue: false,
    }
}

fn to(id: &str, state: ReceiptState, at: u64) -> Record {
    Record::Transition {
        request_id: id.into(),
        state,
        detail: Some(format!("d{at}")),
        updated_at: at,
        result: None,
    }
}

fn floor(sid: &str, reserved: u64) -> Record {
    Record::LeaseEpochs {
        session_id: sid.into(),
        reserved,
    }
}

fn evicted(id: &str) -> Record {
    Record::Evicted {
        request_id: id.into(),
    }
}

/// A mixed history over two sessions: every state, payload drops, an
/// eviction and lease floors.
fn history() -> Vec<Record> {
    use ReceiptState::*;
    vec![
        floor(S1, 64),
        accepted("a", S1, SECRET),
        accepted("b", S2, "b text"),
        to("a", Executing, 2),
        accepted("c", S1, "still accepted"),
        to("b", Rejected, 3),
        to("a", Completed, 4),
        accepted("d", S2, "d text"),
        to("d", Executing, 5),
        to("d", OutcomeUnknown, 6),
        accepted("e", S1, "e text"),
        to("e", Executing, 7),
        floor(S2, 64),
        floor(S1, 128),
        evicted("b"),
        accepted("f", S2, "f text"),
    ]
}

/// The replayed state with admission order replaced by its rank, so journals
/// that number records differently (compaction) compare equal.
fn state(records: Vec<Record>) -> (BTreeMap<String, Stored>, Vec<(String, u64)>) {
    let Replayed {
        receipts,
        lease_epochs,
        ..
    } = journal::replay(records).unwrap();
    let mut by_order: Vec<Stored> = receipts.into_values().collect();
    by_order.sort_by_key(|s| s.order);
    let receipts = by_order
        .into_iter()
        .enumerate()
        .map(|(i, mut s)| {
            s.order = i as u64;
            (s.request_id.clone(), s)
        })
        .collect();
    let mut floors: Vec<(String, u64)> = lease_epochs.into_iter().collect();
    floors.sort();
    (receipts, floors)
}

fn mem_state(records: &[Record]) -> (BTreeMap<String, Stored>, Vec<(String, u64)>) {
    let mut mem = MemJournal::default();
    for r in records {
        mem.append(r.clone()).unwrap();
    }
    state(mem.load().unwrap())
}

/// The journal's state dir inside a test temp dir (which may not be 0700).
fn sd(dir: &tempfile::TempDir) -> PathBuf {
    dir.path().join("state")
}

fn open(dir: &Path) -> FileJournal {
    FileJournal::open(dir).unwrap()
}

fn log(dir: &Path, sid: &str) -> PathBuf {
    dir.join("receipts").join(format!("{sid}.log"))
}

fn text(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_default()
}

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().mode() & 0o777
}

#[test]
fn crc32_matches_the_ieee_check_value() {
    assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    assert_eq!(crc32(b""), 0);
}

#[test]
fn reload_equals_the_in_memory_state() {
    let dir = tempfile::tempdir().unwrap();
    let records = history();
    let expected = mem_state(&records);
    let mut j = open(&sd(&dir));
    for r in &records {
        j.append(r.clone()).unwrap();
    }
    assert_eq!(state(j.load().unwrap()), expected);
    drop(j);
    let mut j = open(&sd(&dir));
    assert_eq!(state(j.load().unwrap()), expected);
    // Compacted, then reopened: still the same state, and appends go on.
    j.compact_all().unwrap();
    assert_eq!(state(j.load().unwrap()), expected);
    drop(j);
    let mut j = open(&sd(&dir));
    assert_eq!(state(j.load().unwrap()), expected);
    let more = [
        to("c", ReceiptState::Executing, 8),
        to("e", ReceiptState::Completed, 9),
    ];
    let mut all = records.clone();
    for r in more {
        j.append(r.clone()).unwrap();
        all.push(r);
    }
    drop(j);
    assert_eq!(state(open(&sd(&dir)).load().unwrap()), mem_state(&all));
}

#[test]
fn load_keeps_the_append_order_across_sessions() {
    let dir = tempfile::tempdir().unwrap();
    let mut j = open(&sd(&dir));
    for (id, sid) in [("x", S2), ("y", S1), ("z", S2)] {
        j.append(accepted(id, sid, "t")).unwrap();
    }
    let ids: Vec<String> = j
        .load()
        .unwrap()
        .into_iter()
        .map(|r| match r {
            Record::Accepted { request_id, .. } => request_id,
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(ids, ["x", "y", "z"]);
}

#[test]
fn a_torn_last_record_is_truncated_and_earlier_ones_kept() {
    let dir = tempfile::tempdir().unwrap();
    let mut j = open(&sd(&dir));
    let records = &history()[..4];
    for r in records {
        j.append(r.clone()).unwrap();
    }
    drop(j);
    let path = log(&sd(&dir), S1);
    let good = fs::metadata(&path).unwrap().len();
    let line = encode(99, to("a", ReceiptState::Completed, 9)).unwrap();
    let mut f = OpenOptions::new().append(true).open(&path).unwrap();
    f.write_all(&line[..line.len() - 3]).unwrap();
    drop(f);

    let mut j = open(&sd(&dir));
    assert_eq!(fs::metadata(&path).unwrap().len(), good);
    assert_eq!(state(j.load().unwrap()), mem_state(records));
    // The journal goes on after the cut.
    j.append(to("a", ReceiptState::Completed, 9)).unwrap();
    drop(j);
    let mut all = records.to_vec();
    all.push(to("a", ReceiptState::Completed, 9));
    assert_eq!(state(open(&sd(&dir)).load().unwrap()), mem_state(&all));
}

#[test]
fn a_corrupted_middle_record_truncates_the_log_there() {
    let dir = tempfile::tempdir().unwrap();
    drop(open(&sd(&dir)));
    let records = [
        accepted("a", S1, "one"),
        accepted("c", S1, "two"),
        to("a", ReceiptState::Executing, 2),
        to("c", ReceiptState::Rejected, 3),
    ];
    let path = log(&sd(&dir), S1);
    let mut bytes = Vec::new();
    for (seq, r) in records.iter().enumerate() {
        bytes.extend(encode(seq as u64 + 1, r.clone()).unwrap());
    }
    let first_end = bytes.iter().position(|&b| b == b'\n').unwrap() + 1;
    // Flip one byte inside the second record's JSON (checksum mismatch).
    let at = first_end + 30;
    bytes[at] ^= 0x01;
    fs::write(&path, &bytes).unwrap();

    let j = open(&sd(&dir));
    assert_eq!(fs::metadata(&path).unwrap().len(), first_end as u64);
    assert_eq!(state(j.load().unwrap()), mem_state(&records[..1]));
}

#[test]
fn a_record_naming_another_session_or_going_back_in_seq_is_not_trusted() {
    let dir = tempfile::tempdir().unwrap();
    drop(open(&sd(&dir)));
    let path = log(&sd(&dir), S1);
    let mut bytes = encode(5, accepted("a", S1, "t")).unwrap();
    let good = bytes.len() as u64;
    bytes.extend(encode(6, accepted("b", S2, "t")).unwrap());
    bytes.extend(encode(7, accepted("c", S1, "t")).unwrap());
    fs::write(&path, &bytes).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    drop(open(&sd(&dir)));
    assert_eq!(fs::metadata(&path).unwrap().len(), good);

    let mut bytes = encode(5, accepted("a", S1, "t")).unwrap();
    bytes.extend(encode(4, to("a", ReceiptState::Executing, 2)).unwrap());
    fs::write(&path, &bytes).unwrap();
    drop(open(&sd(&dir)));
    assert_eq!(fs::metadata(&path).unwrap().len(), good);
}

#[test]
fn a_failed_fsync_or_write_stops_every_later_append() {
    for fault in [Fault::Fsync, Fault::Write] {
        let dir = tempfile::tempdir().unwrap();
        let mut j = open(&sd(&dir));
        j.append(accepted("a", S1, "t")).unwrap();
        let path = log(&sd(&dir), S1);
        let len = fs::metadata(&path).unwrap().len();
        j.inject(fault);
        assert!(j.append(to("a", ReceiptState::Executing, 2)).is_err());
        assert!(j.failed().is_some());
        // No admission afterwards, in any session.
        assert!(j.append(to("a", ReceiptState::Rejected, 3)).is_err());
        assert!(j.append(accepted("b", S2, "t")).is_err());
        assert!(j.append(floor(S2, 64)).is_err());
        // The failed record was cut back off.
        assert_eq!(fs::metadata(&path).unwrap().len(), len, "{fault:?}");
        drop(j);
        // A restart reloads and appends again.
        let mut j = open(&sd(&dir));
        assert!(j.failed().is_none());
        assert_eq!(
            state(j.load().unwrap()),
            mem_state(&[accepted("a", S1, "t")])
        );
        j.append(to("a", ReceiptState::Rejected, 3)).unwrap();
    }
}

#[test]
fn caller_errors_do_not_fail_the_journal() {
    let dir = tempfile::tempdir().unwrap();
    let mut j = open(&sd(&dir));
    assert!(j.append(to("nope", ReceiptState::Executing, 2)).is_err());
    assert!(j.append(evicted("nope")).is_err());
    assert!(j.append(accepted("a", "../escape", "t")).is_err());
    j.append(accepted("a", S1, "t")).unwrap();
    assert!(j.append(accepted("a", S1, "t")).is_err());
    assert!(j.failed().is_none());
    j.append(to("a", ReceiptState::Executing, 2)).unwrap();
}

#[test]
fn a_log_with_nothing_live_is_removed_by_compaction() {
    let dir = tempfile::tempdir().unwrap();
    let mut j = open(&sd(&dir));
    j.append(accepted("a", S2, "t")).unwrap();
    j.append(to("a", ReceiptState::Rejected, 2)).unwrap();
    j.append(evicted("a")).unwrap();
    j.compact_all().unwrap();
    assert!(!log(&sd(&dir), S2).exists());
    // The request id is free again, and its session log comes back.
    j.append(accepted("a", S2, "t")).unwrap();
    drop(j);
    assert_eq!(
        state(open(&sd(&dir)).load().unwrap()),
        mem_state(&[accepted("a", S2, "t")])
    );
}

#[test]
fn a_large_log_is_compacted_on_append() {
    let dir = tempfile::tempdir().unwrap();
    let mut j = open(&sd(&dir)).with_compact_threshold(4096);
    let mut all = Vec::new();
    for n in 0..200 {
        let id = format!("r{n}");
        for r in [
            accepted(&id, S1, &"x".repeat(200)),
            to(&id, ReceiptState::Rejected, n),
            evicted(&id),
        ] {
            j.append(r.clone()).unwrap();
            all.push(r);
        }
    }
    j.append(floor(S1, 64)).unwrap();
    all.push(floor(S1, 64));
    let len = fs::metadata(log(&sd(&dir), S1)).map_or(0, |m| m.len());
    assert!(len <= 4096 + 1024, "log stays bounded: {len}");
    drop(j);
    assert_eq!(state(open(&sd(&dir)).load().unwrap()), mem_state(&all));
}

#[test]
fn lease_floors_never_decrease_across_reloads_and_compaction() {
    let dir = tempfile::tempdir().unwrap();
    let mut j = open(&sd(&dir));
    for reserved in [64, 192, 128] {
        j.append(floor(S1, reserved)).unwrap();
    }
    drop(j);
    let mut j = open(&sd(&dir));
    let floors = |j: &FileJournal| state(j.load().unwrap()).1;
    assert_eq!(floors(&j), vec![(S1.to_string(), 192)]);
    j.compact_all().unwrap();
    j.append(floor(S1, 64)).unwrap();
    drop(j);
    let mut j = open(&sd(&dir));
    assert_eq!(floors(&j), vec![(S1.to_string(), 192)]);
    j.compact_all().unwrap();
    drop(j);
    assert_eq!(floors(&open(&sd(&dir))), vec![(S1.to_string(), 192)]);
}

#[test]
fn files_are_private_and_symlinks_refused() {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let mut j = open(&state_dir);
    j.append(accepted("a", S1, "t")).unwrap();
    j.compact_all().unwrap();
    j.append(to("a", ReceiptState::Executing, 2)).unwrap();
    assert_eq!(mode(&state_dir), 0o700);
    assert_eq!(mode(&state_dir.join("receipts")), 0o700);
    assert_eq!(mode(&log(&state_dir, S1)), 0o600);
    assert_eq!(mode(&state_dir.join("journal.lock")), 0o600);
    drop(j);

    // A symlinked state dir, an open one, or a symlinked log is refused.
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&state_dir, &link).unwrap();
    assert!(FileJournal::open(&link).is_err());
    let open_dir = dir.path().join("open");
    fs::create_dir(&open_dir).unwrap();
    fs::set_permissions(&open_dir, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(FileJournal::open(&open_dir).is_err());
    let victim = dir.path().join("victim");
    fs::write(&victim, b"").unwrap();
    std::os::unix::fs::symlink(&victim, log(&state_dir, S2)).unwrap();
    assert!(FileJournal::open(&state_dir).is_err());
}

#[test]
fn one_journal_per_state_dir() {
    let dir = tempfile::tempdir().unwrap();
    let j = open(&sd(&dir));
    assert!(FileJournal::open(&sd(&dir)).is_err());
    drop(j);
    open(&sd(&dir));
}

#[test]
fn compaction_drops_payloads_and_evicted_receipts_and_keeps_finals_and_floors() {
    let dir = tempfile::tempdir().unwrap();
    let mut j = open(&sd(&dir));
    let records = history();
    for r in &records {
        j.append(r.clone()).unwrap();
    }
    j.compact_all().unwrap();
    let s1 = text(&log(&sd(&dir), S1));
    let s2 = text(&log(&sd(&dir), S2));
    // `a` left accepted: payload gone, digest and final state kept.
    assert!(!s1.contains(SECRET));
    assert!(s1.contains("\"completed\""));
    // `c` is still accepted: its payload stays for a dispatch after a crash.
    assert!(s1.contains("still accepted"));
    // Floors live in their own file, the highest per session.
    assert!(!s1.contains("lease_epochs") && !s2.contains("lease_epochs"));
    let floors = text(&sd(&dir).join("floors"));
    assert!(floors.contains(&format!("\"{S1}\":128")), "{floors}");
    assert!(floors.contains(&format!("\"{S2}\":64")), "{floors}");
    // `b` was evicted: gone with its records.
    assert!(!s2.contains("\"b\""));
    assert!(!s2.contains("evicted"));
    assert!(s2.contains("\"outcome_unknown\""));
    assert_eq!(state(j.load().unwrap()), mem_state(&records));
}

#[test]
fn a_finished_prompt_leaves_no_text_on_disk() {
    let dir = tempfile::tempdir().unwrap();
    let mut j = open(&sd(&dir));
    j.append(accepted("a", S1, SECRET)).unwrap();
    j.append(accepted("c", S1, "still accepted")).unwrap();
    assert!(text(&log(&sd(&dir), S1)).contains(SECRET));
    // The transition out of `accepted` takes the text off the disk at once.
    j.append(to("a", ReceiptState::Executing, 2)).unwrap();
    let s1 = text(&log(&sd(&dir), S1));
    assert!(!s1.contains(SECRET), "{s1}");
    assert!(s1.contains("still accepted"));
    // Rejected straight from `accepted`, and evicted: same.
    j.append(accepted("d", S2, SECRET)).unwrap();
    j.append(to("d", ReceiptState::Rejected, 3)).unwrap();
    assert!(!text(&log(&sd(&dir), S2)).contains(SECRET));
    drop(j);

    // A log left with a finished prompt's text (a crash before the rewrite)
    // is rewritten when the journal opens.
    let path = log(&sd(&dir), S2);
    let mut bytes = encode(50, accepted("e", S2, SECRET)).unwrap();
    bytes.extend(encode(51, to("e", ReceiptState::Rejected, 4)).unwrap());
    fs::write(&path, &bytes).unwrap();
    let j = open(&sd(&dir));
    assert!(!text(&path).contains(SECRET));
    assert_eq!(
        j.load()
            .unwrap()
            .iter()
            .filter(|r| matches!(r, Record::Accepted { request_id, .. } if request_id == "e"))
            .count(),
        1
    );
}

#[test]
fn a_session_with_every_receipt_evicted_leaves_no_log_and_no_handle() {
    let dir = tempfile::tempdir().unwrap();
    let mut j = open(&sd(&dir));
    j.append(floor(S2, 64)).unwrap();
    j.append(accepted("a", S2, "t")).unwrap();
    j.append(accepted("b", S1, "t")).unwrap();
    assert_eq!(j.open_handles(), 2);
    j.append(to("a", ReceiptState::Rejected, 2)).unwrap();
    j.append(evicted("a")).unwrap();
    assert!(!log(&sd(&dir), S2).exists());
    assert_eq!(j.open_handles(), 1);
    drop(j);
    let j = open(&sd(&dir));
    assert!(!log(&sd(&dir), S2).exists());
    assert_eq!(state(j.load().unwrap()).1, vec![(S2.to_string(), 64)]);
}

#[test]
fn compaction_backs_off_as_the_live_state_grows() {
    let dir = tempfile::tempdir().unwrap();
    let mut j = open(&sd(&dir)).with_compact_threshold(1024);
    // Live receipts without payload text: every compaction keeps them all.
    for n in 0..400 {
        j.append(Record::Accepted {
            request_id: format!("i{n}"),
            target: target(S1),
            kind: ReceiptKind::Interrupt,
            payload_digest: "0".repeat(64),
            payload: json!({}),
            updated_at: n,
            principal: "p1".into(),
            control_gen: 1,
            provenance: None,
            queue: false,
        })
        .unwrap();
    }
    assert!(j.compactions() <= 12, "{} compactions", j.compactions());
}

#[test]
fn an_invalid_transition_truncates_instead_of_failing_the_load() {
    let dir = tempfile::tempdir().unwrap();
    drop(open(&sd(&dir)));
    let path = log(&sd(&dir), S1);
    let mut bytes = encode(5, accepted("a", S1, "t")).unwrap();
    let good = bytes.len() as u64;
    bytes.extend(encode(6, to("a", ReceiptState::Completed, 2)).unwrap());
    bytes.extend(encode(7, to("a", ReceiptState::Executing, 3)).unwrap());
    fs::write(&path, &bytes).unwrap();
    let j = open(&sd(&dir));
    assert_eq!(fs::metadata(&path).unwrap().len(), good);
    assert_eq!(
        state(j.load().unwrap()),
        mem_state(&[accepted("a", S1, "t")])
    );
}

#[test]
fn a_failed_undo_is_retried_on_refused_appends_and_on_drop() {
    for retry_on_drop in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut j = open(&sd(&dir));
        j.append(accepted("a", S1, "t")).unwrap();
        let path = log(&sd(&dir), S1);
        let len = fs::metadata(&path).unwrap().len();
        j.inject(Fault::FsyncAndUndo);
        assert!(j.append(accepted("b", S1, "t")).is_err());
        assert!(fs::metadata(&path).unwrap().len() > len, "undo failed");
        if retry_on_drop {
            drop(j);
        } else {
            assert!(j.append(accepted("c", S1, "t")).is_err());
            assert_eq!(fs::metadata(&path).unwrap().len(), len);
            drop(j);
        }
        assert_eq!(fs::metadata(&path).unwrap().len(), len);
        let j = open(&sd(&dir));
        assert_eq!(
            state(j.load().unwrap()),
            mem_state(&[accepted("a", S1, "t")])
        );
    }
}

#[test]
fn a_crash_during_compaction_leaves_a_valid_log() {
    for fault in [Fault::CrashBeforeRename, Fault::CrashAfterRename] {
        let dir = tempfile::tempdir().unwrap();
        let records = [
            accepted("a", S1, SECRET),
            accepted("c", S1, "still accepted"),
            to("a", ReceiptState::Executing, 2),
        ];
        let mut j = open(&sd(&dir));
        j.append(records[0].clone()).unwrap();
        j.append(records[1].clone()).unwrap();
        j.inject(fault);
        // The record is durable; the rewrite after it "crashed".
        j.append(records[2].clone()).unwrap();
        assert!(j.failed().is_some(), "{fault:?}");
        assert!(j.append(floor(S1, 192)).is_err());
        drop(j);
        let tmp = sd(&dir).join("receipts").join(format!("{S1}{TMP_SUFFIX}"));
        assert_eq!(tmp.exists(), fault == Fault::CrashBeforeRename, "{fault:?}");
        assert_eq!(
            text(&log(&sd(&dir), S1)).contains(SECRET),
            fault == Fault::CrashBeforeRename
        );
        let j = open(&sd(&dir));
        assert!(!tmp.exists(), "leftover temp removed on open");
        assert!(
            !text(&log(&sd(&dir), S1)).contains(SECRET),
            "rewritten on open"
        );
        assert_eq!(state(j.load().unwrap()), mem_state(&records), "{fault:?}");
    }
}

/// r8 §D: a completed prompt's turn ids survive a reload and compaction,
/// and nothing but ids and the outcome word reaches the disk.
#[test]
fn a_completed_prompts_turn_ids_survive_reload_and_compaction() {
    use crate::session_protocol::journal::TurnIds;
    let dir = tempfile::tempdir().unwrap();
    let mut j = open(&sd(&dir));
    let ids = TurnIds {
        turn_id: "turn-7".into(),
        user_message_id: "turn-7-u".into(),
    };
    j.append(accepted("a", S1, SECRET)).unwrap();
    j.append(to("a", ReceiptState::Executing, 2)).unwrap();
    j.append(Record::Transition {
        request_id: "a".into(),
        state: ReceiptState::Completed,
        detail: Some("done".into()),
        updated_at: 3,
        result: Some(ids.clone()),
    })
    .unwrap();
    let result_of = |j: &FileJournal| {
        let r = crate::session_protocol::journal::replay(j.load().unwrap()).unwrap();
        r.receipts["a"].result.clone()
    };
    assert_eq!(result_of(&j), Some(ids.clone()));
    drop(j);
    let mut j = open(&sd(&dir));
    assert_eq!(result_of(&j), Some(ids.clone()));
    j.compact_all().unwrap();
    let s1 = text(&log(&sd(&dir), S1));
    assert!(s1.contains("\"turn-7-u\"") && !s1.contains(SECRET), "{s1}");
    drop(j);
    let j = open(&sd(&dir));
    assert_eq!(result_of(&j), Some(ids));
}

/// A turn result on anything but a completed prompt is a corrupt journal.
#[test]
fn a_turn_result_off_a_completed_prompt_is_not_trusted() {
    use crate::session_protocol::journal::{TurnIds, replay};
    let ids = Some(TurnIds {
        turn_id: "t".into(),
        user_message_id: "u".into(),
    });
    let mut executing = to("a", ReceiptState::Executing, 2);
    if let Record::Transition { result, .. } = &mut executing {
        *result = ids;
    }
    assert!(replay(vec![accepted("a", S1, "x"), executing]).is_err());
}

/// A `principals` file past the 8 MiB record bound (grown before browser
/// principals were pruned) is still read whole on open: remote sessions
/// aren't disabled for its size, and no fence is forgotten. Its next
/// control write keeps every state the host didn't forget.
#[test]
fn a_large_principals_file_is_read_whole() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    drop(FileJournal::open(&state).unwrap());
    let mut principals = BTreeMap::new();
    for n in 0..150_000u64 {
        principals.insert(
            format!("browser:cccccccc-0000-4000-8000-{n:012}"),
            DiskControl {
                control: false,
                control_gen: 2,
                fence_seq: 0,
            },
        );
    }
    principals.insert(
        "member:dev-phone".to_string(),
        DiskControl {
            control: false,
            control_gen: 7,
            fence_seq: 3,
        },
    );
    let json = serde_json::to_vec(&PrincipalsFile { principals }).unwrap();
    assert!(json.len() > MAX_RECORD_BYTES);
    let path = state.join(PRINCIPALS);
    std::fs::write(&path, frame(&json)).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut j = FileJournal::open(&state).unwrap();
    let replayed = journal::replay(j.load().unwrap()).unwrap();
    assert_eq!(replayed.principals.len(), 150_001);
    assert_eq!(replayed.principals["member:dev-phone"].control_gen, 7);
    // The host forgets the browsers; the next control write shrinks it.
    let gone: Vec<String> = replayed
        .principals
        .keys()
        .filter(|p| p.starts_with("browser:"))
        .cloned()
        .collect();
    j.forget_principals(&gone);
    j.append(Record::Control {
        principal: "member:dev-mac".into(),
        control: true,
        control_gen: 1,
        fence_seq: 0,
    })
    .unwrap();
    assert!(std::fs::metadata(&path).unwrap().len() < 1024);
    drop(j);
    let j = FileJournal::open(&state).unwrap();
    let replayed = journal::replay(j.load().unwrap()).unwrap();
    assert_eq!(replayed.principals.len(), 2);
    assert_eq!(replayed.principals["member:dev-phone"].control_gen, 7);
    assert_eq!(replayed.principals["member:dev-phone"].fence_seq, 3);
}

/// A refusal-list entry of one size (ids of one length).
fn refusal(n: u64, provenance: Option<Provenance>) -> Refusal {
    Refusal {
        request_id: format!("44444444-4444-4444-8444-{n:012}"),
        target: target(S1),
        kind: ReceiptKind::Prompt,
        payload_digest: "0".repeat(64),
        updated_at: 1,
        detail: Some("withdrawn by the host".into()),
        provenance,
    }
}

/// The refusal list never grows past what `refusals` reads back (its JSON
/// within `MAX_RECORD_BYTES`): the entry that would is refused `refusal
/// list full` with nothing written, and the list at the bound is read
/// whole, here and by a new process.
#[test]
fn the_refusal_list_never_grows_past_what_it_reads_back() {
    let dir = tempfile::tempdir().unwrap();
    let state = sd(&dir);
    let path = state.join(REFUSED);
    let mut j = open(&state);
    let size = |list: &[Refusal]| {
        serde_json::to_vec(&RefusedFile {
            refused: list.to_vec(),
        })
        .unwrap()
        .len()
    };
    let empty = size(&[]);
    let entry = size(&[refusal(0, None)]) - empty;
    // The most entries whose list fits: `empty + n * entry + (n - 1)`.
    let n = ((MAX_RECORD_BYTES - empty + 1) / (entry + 1)) as u64;
    let mut list: Vec<Refusal> = (0..n - 1).map(|i| refusal(i, None)).collect();
    let json = serde_json::to_vec(&RefusedFile {
        refused: list.clone(),
    })
    .unwrap();
    fs::write(&path, frame(&json)).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

    // The last one that fits is written: the list is at the bound.
    j.record_refusal(refusal(n - 1, None)).unwrap();
    list.push(refusal(n - 1, None));
    let at_bound = fs::read(&path).unwrap();
    let written = size(&list);
    assert!(written <= MAX_RECORD_BYTES, "{written}");
    assert!(written + entry + 1 > MAX_RECORD_BYTES, "{written}");
    // One more is refused, and the file is left as it was.
    let full = j.record_refusal(refusal(n, None)).unwrap_err();
    assert!(full.refusal_list_full(), "{full:?}");
    assert_eq!(full.0, "refusal list full");
    assert_eq!(fs::read(&path).unwrap(), at_bound);
    // Read whole, here and in a new process.
    assert_eq!(j.refusals().unwrap().len(), n as usize);
    drop(j);
    let j = open(&state);
    assert_eq!(j.refusals().unwrap(), list);
}

/// One entry per request id, never replaced: a refusal of an id already
/// listed, by the same submitter or another, writes nothing, in both
/// journals.
#[test]
fn a_listed_request_id_is_never_listed_again_or_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let state = sd(&dir);
    let provenance = Provenance {
        task_id: "5ba7b810-9dad-41d1-80b4-00c04fd430c8".into(),
        sender: "member:phone-1".into(),
    };
    let first = refusal(1, Some(provenance));
    let again = [
        // The same submitter (a provenance names `host-work`), another detail.
        Refusal {
            detail: None,
            ..first.clone()
        },
        // Another submitter (no provenance).
        Refusal {
            detail: None,
            provenance: None,
            ..first.clone()
        },
    ];
    let mut j = open(&state);
    j.record_refusal(first.clone()).unwrap();
    let bytes = fs::read(state.join(REFUSED)).unwrap();
    let mut m = MemJournal::default();
    m.record_refusal(first.clone()).unwrap();
    for r in again {
        j.record_refusal(r.clone()).unwrap();
        m.record_refusal(r).unwrap();
    }
    assert_eq!(fs::read(state.join(REFUSED)).unwrap(), bytes);
    assert_eq!(j.refusals().unwrap(), vec![first.clone()]);
    assert_eq!(m.refusals().unwrap(), vec![first]);
}

// ── Session-v1 R9.14: provenance coherence (Task 13's review, M3) and the
//    turn a host-work prompt started (items 5, 6) ──

const TASK: &str = "5ba7b810-9dad-41d1-80b4-00c04fd430c8";

/// A `host-work` prompt's `accepted` record, with its provenance.
fn host_work_accepted(id: &str) -> Record {
    Record::Accepted {
        request_id: id.into(),
        target: target(S1),
        kind: ReceiptKind::Prompt,
        payload_digest: "0".repeat(64),
        payload: json!({ "text": "run the tests" }),
        updated_at: 1,
        principal: wire::HOST_WORK_PRINCIPAL.into(),
        control_gen: 1,
        provenance: Some(Provenance {
            task_id: TASK.into(),
            sender: "member:phone-1".into(),
        }),
        queue: false,
    }
}

fn turn_started(id: &str, turn: &str) -> Record {
    Record::TurnStarted {
        request_id: id.into(),
        turn: journal::TurnIds {
            turn_id: turn.into(),
            user_message_id: format!("{turn}-u"),
        },
    }
}

/// What a journal replays to (`state`): its receipts and lease floors.
type Replay = (BTreeMap<String, Stored>, Vec<(String, u64)>);

/// `records` written as one session log in a fresh journal, then opened:
/// the bytes written, the log's length after the open and what it replays
/// to.
fn reopen_log(records: &[Record]) -> (u64, u64, Replay) {
    let dir = tempfile::tempdir().unwrap();
    drop(open(&sd(&dir)));
    let path = log(&sd(&dir), S1);
    let mut bytes = Vec::new();
    for (i, r) in records.iter().enumerate() {
        bytes.extend(encode(5 + i as u64, r.clone()).unwrap());
    }
    fs::write(&path, &bytes).unwrap();
    let j = open(&sd(&dir));
    let len = fs::metadata(&path).map_or(0, |m| m.len());
    (bytes.len() as u64, len, state(j.load().unwrap()))
}

/// The length of `records`' framed lines.
fn framed(records: &[Record]) -> u64 {
    records
        .iter()
        .enumerate()
        .map(|(i, r)| encode(5 + i as u64, r.clone()).unwrap().len() as u64)
        .sum()
}

/// Task 13's review (M3): a provenance on anything but a `host-work`
/// prompt (another principal's record, or another kind) is incoherent.
/// `replay` refuses it, and the file journal truncates its log there, as
/// for an invalid transition, so it can't fail the whole start.
#[test]
fn a_provenance_off_a_host_work_prompt_truncates_the_log() {
    let good = [accepted("a", S1, "t")];
    let mut other_principal = host_work_accepted("b");
    if let Record::Accepted { principal, .. } = &mut other_principal {
        *principal = "astation:account-a:a1".into();
    }
    let mut other_kind = host_work_accepted("b");
    if let Record::Accepted { kind, .. } = &mut other_kind {
        *kind = ReceiptKind::Interrupt;
    }
    for bad in [other_principal, other_kind] {
        assert!(journal::replay(vec![bad.clone()]).is_err(), "{bad:?}");
        let records = [
            good[0].clone(),
            bad.clone(),
            to("a", ReceiptState::Executing, 2),
        ];
        let (written, len, replayed) = reopen_log(&records);
        assert!(len < written);
        assert_eq!(len, framed(&good), "{bad:?}");
        assert_eq!(replayed, mem_state(&good));
    }
    // A host-work prompt's is coherent.
    let records = [host_work_accepted("b")];
    let (written, len, replayed) = reopen_log(&records);
    assert_eq!(len, written);
    assert_eq!(replayed, mem_state(&records));
}

/// A turn result off a completed prompt is mirrored the same way: the log
/// is truncated there (`replay` refuses it,
/// `a_turn_result_off_a_completed_prompt_is_not_trusted`).
#[test]
fn a_turn_result_off_a_completed_prompt_truncates_the_log() {
    let mut executing = to("a", ReceiptState::Executing, 2);
    if let Record::Transition { result, .. } = &mut executing {
        *result = Some(journal::TurnIds {
            turn_id: "t".into(),
            user_message_id: "u".into(),
        });
    }
    let good = [accepted("a", S1, "x")];
    let (_, len, replayed) = reopen_log(&[good[0].clone(), executing]);
    assert_eq!(len, framed(&good));
    assert_eq!(replayed, mem_state(&good));
}

/// R9.14 items 5, 6: `turn_started` is coherent once, on an `executing`
/// prompt of the `host-work` principal, with opaque ids. Anything else is
/// refused by `replay` and truncates the log there.
#[test]
fn a_turn_started_record_is_trusted_only_on_an_executing_host_work_prompt() {
    use ReceiptState::*;
    let base = [
        host_work_accepted("h"),
        to("h", Executing, 2),
        turn_started("h", "turn-1"),
    ];
    assert!(journal::replay(base.to_vec()).is_ok());
    // (Opening compacts a log whose payload is stale: compare states.)
    let (_, _, replayed) = reopen_log(&base);
    assert_eq!(replayed, mem_state(&base));
    assert_eq!(
        replayed.0["h"].turn,
        Some(journal::TurnIds {
            turn_id: "turn-1".into(),
            user_message_id: "turn-1-u".into(),
        })
    );

    let cases: Vec<(Vec<Record>, Vec<Record>)> = vec![
        // Before `executing`.
        (
            vec![host_work_accepted("h")],
            vec![turn_started("h", "turn-1")],
        ),
        // Another principal's prompt.
        (
            vec![accepted("a", S1, "x"), to("a", Executing, 2)],
            vec![turn_started("a", "turn-1")],
        ),
        // Twice.
        (base.to_vec(), vec![turn_started("h", "turn-2")]),
        // After the receipt settled.
        (
            vec![
                host_work_accepted("h"),
                to("h", Executing, 2),
                to("h", OutcomeUnknown, 3),
            ],
            vec![turn_started("h", "turn-1")],
        ),
        // Not an opaque id.
        (
            vec![host_work_accepted("h"), to("h", Executing, 2)],
            vec![turn_started("h", "turn 1")],
        ),
        // An unknown request.
        (vec![], vec![turn_started("h", "turn-1")]),
    ];
    for (good, bad) in cases {
        let all: Vec<Record> = good.iter().chain(&bad).cloned().collect();
        assert!(journal::replay(all.clone()).is_err(), "{bad:?}");
        let (_, _, replayed) = reopen_log(&all);
        assert_eq!(replayed, mem_state(&good), "{bad:?}");
    }
}

/// The turn survives a reload and every compaction, while the receipt
/// executes and once it settled.
#[test]
fn a_turn_started_survives_reload_and_compaction() {
    let dir = tempfile::tempdir().unwrap();
    let mut j = open(&sd(&dir));
    let records = [
        host_work_accepted("h"),
        to("h", ReceiptState::Executing, 2),
        turn_started("h", "turn-1"),
    ];
    for r in &records {
        j.append(r.clone()).unwrap();
    }
    assert_eq!(state(j.load().unwrap()), mem_state(&records));
    j.compact_all().unwrap();
    drop(j);
    let mut j = open(&sd(&dir));
    assert_eq!(state(j.load().unwrap()), mem_state(&records));
    let settled = to("h", ReceiptState::OutcomeUnknown, 4);
    j.append(settled.clone()).unwrap();
    j.compact_all().unwrap();
    drop(j);
    let j = open(&sd(&dir));
    let mut all = records.to_vec();
    all.push(settled);
    assert_eq!(state(j.load().unwrap()), mem_state(&all));
    let text = text(&log(&sd(&dir), S1));
    assert!(!text.contains("run the tests"), "{text}");
}

/// Task 16a's review (M2): compaction keeps the turn on the other settled
/// states too: a prompt `completed` with its result (the common path:
/// `executing`, `turn_started`, `completed{result}`), and one `rejected`
/// after `executing` (its turn written between the two, so it replays).
#[test]
fn compaction_keeps_the_turn_of_a_completed_and_a_rejected_prompt() {
    use crate::session_protocol::journal::TurnIds;
    let dir = tempfile::tempdir().unwrap();
    let mut j = open(&sd(&dir));
    let records = vec![
        host_work_accepted("c"),
        to("c", ReceiptState::Executing, 2),
        turn_started("c", "turn-1"),
        Record::Transition {
            request_id: "c".into(),
            state: ReceiptState::Completed,
            detail: Some("done".into()),
            updated_at: 3,
            result: Some(TurnIds {
                turn_id: "turn-1".into(),
                user_message_id: "turn-1-u".into(),
            }),
        },
        host_work_accepted("r"),
        to("r", ReceiptState::Executing, 4),
        turn_started("r", "turn-2"),
        to("r", ReceiptState::Rejected, 5),
    ];
    for r in &records {
        j.append(r.clone()).unwrap();
    }
    j.compact_all().unwrap();
    drop(j);
    let j = open(&sd(&dir));
    let state = state(j.load().unwrap());
    assert_eq!(state, mem_state(&records));
    for (id, turn) in [("c", "turn-1"), ("r", "turn-2")] {
        assert_eq!(
            state.0[id].turn.as_ref().map(|t| t.turn_id.as_str()),
            Some(turn),
            "{id}"
        );
    }
    assert_eq!(state.0["c"].state, ReceiptState::Completed);
    assert_eq!(state.0["r"].state, ReceiptState::Rejected);
    assert!(state.0["c"].result.is_some());
}
