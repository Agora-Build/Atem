//! `chat_files`: uploads, their resume, their checks and their end.
use super::*;
use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, Instant};

const SES: &str = "ses-abcdefgh2345";
const ME: &str = "member:phone-1";

fn id(n: u32) -> String {
    format!("11111111-1111-4111-8111-{n:012}")
}

fn digest(bytes: &[u8]) -> String {
    atem_client::encoding::hex(&Sha256::digest(bytes))
}

fn file(n: u32, name: &str, bytes: &[u8]) -> ChatFile {
    ChatFile {
        file_id: id(n),
        name: name.into(),
        size: bytes.len() as u64,
        digest: digest(bytes),
        media_type: "application/octet-stream".into(),
    }
}

const KIB: u64 = 1024;

struct Rig {
    state: tempfile::TempDir,
    files: ChatFiles,
    now: u64,
    asked: u32,
}

/// What a request came to: its answer, with what the pass said beside it.
struct Got {
    answer: Answer,
    ready: Vec<(Key, String)>,
    gone: Vec<Key>,
}

fn asked_as(re: &str) -> Asked {
    Asked {
        attachment: "a".into(),
        re: re.into(),
    }
}

impl Got {
    fn code(&self) -> ErrorCode {
        self.answer.as_ref().expect_err("a refusal").0
    }

    fn at(&self) -> (u64, bool) {
        match self.answer.as_ref().expect("a state") {
            Op::FileState(state) => (state.received, state.ready),
            other => panic!("{other:?}"),
        }
    }

    /// A piece's bytes.
    fn data(&self) -> Vec<u8> {
        match self.answer.as_ref().expect("a piece") {
            Op::FileData { data, .. } => STANDARD.decode(data).unwrap(),
            other => panic!("{other:?}"),
        }
    }
}

/// Small bounds; the disk's own free space is the test machine's, so none
/// is asked for.
fn limits() -> Limits {
    Limits {
        total: 1000 * KIB,
        free: 0,
        ..Limits::default()
    }
}

impl Rig {
    fn new() -> Self {
        Self::with(limits())
    }

    fn with(limits: Limits) -> Self {
        let state = tempfile::tempdir().unwrap();
        let files = ChatFiles::open(state.path(), limits);
        Self {
            state,
            files,
            now: 1_000_000,
            asked: 0,
        }
    }

    /// The runtime starts again.
    fn restart(&mut self) {
        self.files = ChatFiles::open(self.state.path(), self.files.limits.clone());
    }

    /// `request` with its answer, a check's waited for.
    fn ask(&mut self, session: &str, owner: &str, request: FileRequest) -> Got {
        self.asked += 1;
        let asked = asked_as(&self.asked.to_string());
        let mut out = Pass::default();
        self.files
            .handle(session, owner, request, asked.clone(), self.now, &mut out);
        let until = Instant::now() + Duration::from_secs(20);
        while out.answers.is_empty() {
            assert!(Instant::now() < until, "no answer");
            std::thread::sleep(Duration::from_millis(1));
            self.files.pass(self.now, &|_| false, &mut out);
        }
        assert_eq!(out.answers.len(), 1);
        let (to, answer) = out.answers.remove(0);
        assert_eq!(to, asked);
        Got {
            answer,
            ready: out.ready,
            gone: out.gone,
        }
    }

    fn open(&mut self, file: &ChatFile) -> Got {
        self.ask(SES, ME, FileRequest::Open(file.clone()))
    }

    fn put(&mut self, n: u32, offset: u64, bytes: &[u8]) -> Got {
        let put = FileRequest::Put {
            file_id: id(n),
            offset,
            data: STANDARD.encode(bytes),
        };
        self.ask(SES, ME, put)
    }

    fn drop_file(&mut self, n: u32) -> Got {
        self.ask(SES, ME, FileRequest::Drop { file_id: id(n) })
    }

    /// The piece at `offset`, asked for in the chat of `session`.
    fn get(&mut self, session: &str, n: u32, offset: u64) -> Got {
        let file_id = id(n);
        self.ask(session, "member:mac", FileRequest::Get { file_id, offset })
    }

    /// Waits for the end of the checks.
    fn checked(&mut self, out: &mut Pass) {
        let until = Instant::now() + Duration::from_secs(20);
        while out.answers.is_empty() {
            assert!(Instant::now() < until, "no answer");
            std::thread::sleep(Duration::from_millis(1));
            self.files.pass(self.now, &|_| false, out);
        }
    }

    /// Whether the store judged file `n`, as its last check left it.
    fn judged(&self, n: u32) -> Option<bool> {
        let kept = &self.files.kept[&(SES.to_string(), id(n))];
        kept.judged.map(|(_, same)| same)
    }

    /// A whole small file, ready.
    fn send(&mut self, n: u32, name: &str, bytes: &[u8]) {
        self.open(&file(n, name, bytes));
        assert_eq!(self.put(n, 0, bytes).at(), (bytes.len() as u64, true));
    }

    fn refs(&self, session: &str, n: u32) -> Option<Vec<FileRef>> {
        self.files.refs(session, &[id(n)], &mut Pass::default())
    }

    fn folder(&self) -> PathBuf {
        folder(self.state.path(), SES)
    }

    /// Everything under the files' folder, sorted.
    fn on_disk(&self) -> Vec<String> {
        fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
            for name in names_in(dir) {
                let path = dir.join(name);
                if path.is_dir() {
                    walk(&path, out);
                }
                out.push(path);
            }
        }
        let root = self.state.path().join("files");
        let mut found = Vec::new();
        walk(&root, &mut found);
        let mut found: Vec<String> = found
            .iter()
            .map(|p| p.strip_prefix(&root).unwrap().display().to_string())
            .collect();
        found.sort();
        found
    }

    fn clean_at(&mut self, now: u64) -> Vec<Key> {
        self.clean_but(now, &|_| false)
    }

    /// The files of a message that `waits` stay.
    fn clean_but(&mut self, now: u64, waits: &dyn Fn(&Key) -> bool) -> Vec<Key> {
        let mut out = Pass::default();
        self.now = now;
        self.files.pass(now, waits, &mut out);
        out.gone
    }
}

#[test]
fn a_file_sent_in_pieces_is_ready_once_it_is_whole_and_checked() {
    let mut rig = Rig::new();
    let bytes = b"one two three";
    let f = file(1, "notes (1).txt", bytes);
    assert_eq!(rig.open(&f).at(), (0, false));
    let got = rig.put(1, 0, &bytes[..4]);
    assert_eq!((got.at(), got.ready.len()), ((4, false), 0));
    assert!(rig.refs(SES, 1).is_none(), "not whole yet");
    let got = rig.put(1, 4, &bytes[4..]);
    assert_eq!(got.at(), (13, true));
    assert_eq!(got.ready, [((SES.into(), id(1)), ME.into())]);

    let refs = rig.refs(SES, 1).unwrap();
    let path = rig.folder().join(id(1)).join("notes (1).txt");
    assert_eq!(refs[0].path, path.to_string_lossy());
    assert_eq!((refs[0].size, refs[0].removed()), (13, false));
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&path), 0o600);
    for dir in [path.parent().unwrap(), &rig.folder()] {
        assert_eq!(mode(dir), 0o700);
    }
    // Asked again (a lost answer): the same state.
    assert_eq!(rig.open(&f).at(), (13, true));
}

#[test]
fn an_empty_file_is_ready_when_it_is_opened() {
    let mut rig = Rig::new();
    let got = rig.open(&file(1, "empty", b""));
    assert_eq!((got.at(), got.ready.len()), ((0, true), 1));
    let wrong = ChatFile {
        digest: digest(b"x"),
        ..file(2, "empty", b"")
    };
    assert_eq!(rig.open(&wrong).code(), ErrorCode::DigestMismatch);
}

#[test]
fn an_upload_goes_on_after_a_cut_and_after_a_restart() {
    let mut rig = Rig::new();
    let f = file(1, "a.bin", b"0123456789");
    rig.open(&f);
    rig.put(1, 0, b"0123");
    // The answer was lost: sent again, it isn't the next piece.
    assert_eq!(rig.put(1, 0, b"0123").code(), ErrorCode::InvalidRequest);
    assert_eq!(rig.open(&f).at(), (4, false));
    rig.restart();
    assert_eq!(rig.files.ready(), []);
    assert_eq!(rig.open(&f).at(), (4, false));
    assert_eq!(rig.put(1, 4, b"456789").at(), (10, true));
    // Ready stays so.
    rig.restart();
    assert_eq!(rig.files.ready(), [((SES.into(), id(1)), ME.into())]);
    assert_eq!(rig.open(&f).at(), (10, true));

    // Whole, but the runtime went before its check ended: checked when it
    // is asked for again.
    let f = file(2, "b.bin", b"abc");
    rig.open(&f);
    std::fs::write(rig.folder().join(id(2)).join("b.bin"), b"abc").unwrap();
    rig.restart();
    let got = rig.open(&f);
    assert_eq!((got.at(), got.ready.len()), ((3, true), 1));
}

#[test]
fn two_who_ask_during_the_check_both_hear_its_end() {
    let mut rig = Rig::new();
    let f = file(1, "a.bin", b"abc");
    rig.open(&f);
    let ask = |rig: &mut Rig, re: &str, request, out: &mut Pass| {
        let asked = Asked {
            attachment: "a".into(),
            re: re.into(),
        };
        rig.files.handle(SES, ME, request, asked, rig.now, out);
    };
    let mut out = Pass::default();
    let last = FileRequest::Put {
        file_id: id(1),
        offset: 0,
        data: STANDARD.encode(b"abc"),
    };
    ask(&mut rig, "put", last, &mut out);
    ask(&mut rig, "open", FileRequest::Open(f), &mut out);
    assert!(out.answers.is_empty());
    ask(
        &mut rig,
        "drop",
        FileRequest::Drop { file_id: id(1) },
        &mut out,
    );
    assert!(matches!(&out.answers[..], [(a, Err((ErrorCode::Busy, _)))] if a.re == "drop"));
    out.answers.clear();
    while out.answers.is_empty() {
        std::thread::sleep(Duration::from_millis(1));
        rig.files.pass(rig.now, &|_| false, &mut out);
    }
    let heard: Vec<&str> = out.answers.iter().map(|(a, _)| a.re.as_str()).collect();
    assert_eq!(heard, ["put", "open"]);
    assert!(
        out.answers
            .iter()
            .all(|(_, a)| matches!(a, Ok(Op::FileState(state)) if state.ready))
    );
}

#[test]
fn other_bytes_than_the_file_named_are_dropped() {
    let mut rig = Rig::new();
    let f = file(1, "a.bin", b"abc");
    rig.open(&f);
    let got = rig.put(1, 0, b"abd");
    assert_eq!(got.code(), ErrorCode::DigestMismatch);
    assert_eq!(got.gone, [(SES.into(), id(1))]);
    assert_eq!(rig.on_disk(), [""; 0]);
    // From the start again.
    assert_eq!(rig.open(&f).at(), (0, false));
    assert_eq!(rig.put(1, 0, b"abc").at(), (3, true));
}

#[test]
fn a_piece_must_be_the_next_one_and_within_its_file() {
    let mut rig = Rig::new();
    rig.open(&file(1, "a.bin", b"0123456789"));
    rig.put(1, 0, b"0123");
    for (offset, bytes) in [
        (0, &b"01"[..]),
        (5, b"5"),
        (u64::MAX, b"5"),
        (4, b"4567890"),
        (4, b""),
    ] {
        let got = rig.put(1, offset, bytes);
        assert_eq!(got.code(), ErrorCode::InvalidRequest, "{offset}");
    }
    let raw = |data: String| FileRequest::Put {
        file_id: id(1),
        offset: 4,
        data,
    };
    for data in [
        "not base64".to_string(),
        "NDU".to_string(),
        STANDARD.encode(vec![0; PIECE_BYTES + 1]),
    ] {
        assert_eq!(
            rig.ask(SES, ME, raw(data)).code(),
            ErrorCode::InvalidRequest
        );
    }
    assert_eq!(rig.put(2, 0, b"x").code(), ErrorCode::InvalidRequest);
    // None of it counted.
    assert_eq!(rig.put(1, 4, b"456789").at(), (10, true));
    assert_eq!(rig.put(1, 10, b"x").code(), ErrorCode::InvalidRequest);
}

#[test]
fn a_file_is_its_senders_and_its_sessions() {
    let mut rig = Rig::new();
    let f = file(1, "a.bin", b"abc");
    rig.open(&f);
    let other = "service:bot-1";
    let open = || FileRequest::Open(f.clone());
    let put = || FileRequest::Put {
        file_id: id(1),
        offset: 0,
        data: STANDARD.encode(b"abc"),
    };
    let drop = || FileRequest::Drop { file_id: id(1) };
    assert_eq!(
        rig.ask(SES, other, open()).code(),
        ErrorCode::RequestIdReused
    );
    assert_eq!(rig.ask(SES, other, put()).code(), ErrorCode::InvalidRequest);
    assert_eq!(rig.ask(SES, other, drop()).at(), (0, false));
    assert_eq!(rig.put(1, 0, b"abc").at(), (3, true), "nothing was dropped");
    // The same id, another file.
    let renamed = ChatFile {
        name: "b.bin".into(),
        ..f.clone()
    };
    assert_eq!(rig.open(&renamed).code(), ErrorCode::RequestIdReused);
    // Another session has files of its own.
    let elsewhere = "ses-zzzzzzzz2345";
    assert!(rig.refs(elsewhere, 1).is_none());
    assert_eq!(rig.ask(elsewhere, ME, open()).at(), (0, false));
}

#[test]
fn a_file_that_breaks_a_rule_makes_nothing() {
    let mut rig = Rig::new();
    let good = file(1, "a.bin", b"abc");
    for bad in [
        ChatFile {
            name: "../../a".into(),
            ..good.clone()
        },
        ChatFile {
            name: "..".into(),
            ..good.clone()
        },
        ChatFile {
            file_id: "../x".into(),
            ..good.clone()
        },
        ChatFile {
            size: 50 * 1024 * 1024 + 1,
            ..good.clone()
        },
        ChatFile {
            digest: "ABC".into(),
            ..good.clone()
        },
        ChatFile {
            media_type: "a\nb".into(),
            ..good.clone()
        },
    ] {
        assert_eq!(rig.open(&bad).code(), ErrorCode::InvalidRequest);
    }
    assert_eq!(rig.on_disk(), [""; 0]);
}

#[test]
fn a_full_host_takes_no_more() {
    let mut rig = Rig::new();
    let sized = |n, size| ChatFile {
        size,
        ..file(n, "a.bin", b"")
    };
    // What was announced counts, not what came.
    rig.open(&sized(1, 600 * KIB));
    assert_eq!(rig.open(&sized(2, 401 * KIB)).code(), ErrorCode::NoSpace);
    assert_eq!(rig.open(&sized(3, 400 * KIB)).at(), (0, false));
    assert_eq!(
        rig.open(&sized(1, 600 * KIB)).at(),
        (0, false),
        "it goes on"
    );
    rig.drop_file(1);
    assert_eq!(rig.open(&sized(2, 401 * KIB)).at(), (0, false));
    // The smallest counts as a piece: their number has a bound.
    let mut rig = Rig::new();
    let taken = (0..20).filter(|n| rig.open(&file(*n, "a", b"")).answer.is_ok());
    assert_eq!(taken.count(), 1000 / 96);

    // The disk keeps its free space.
    let mut rig = Rig::with(Limits {
        free: u64::MAX / 2,
        ..limits()
    });
    assert_eq!(rig.open(&file(1, "a", b"abc")).code(), ErrorCode::NoSpace);
    assert_eq!(rig.on_disk(), [""; 0]);
}

#[test]
fn a_file_no_message_has_can_be_dropped() {
    let mut rig = Rig::new();
    rig.send(1, "a.bin", b"abc");
    let got = rig.drop_file(1);
    assert_eq!((got.at(), got.gone.len()), ((0, false), 1));
    assert_eq!(rig.drop_file(1).at(), (0, false), "already gone");
    assert_eq!(rig.on_disk(), [""; 0]);

    rig.send(1, "a.bin", b"abc");
    rig.files.named(SES, &[id(1)], rig.now);
    assert_eq!(rig.drop_file(1).code(), ErrorCode::InvalidRequest);
    rig.restart();
    assert_eq!(rig.drop_file(1).code(), ErrorCode::InvalidRequest);
}

#[test]
fn files_go_after_their_time() {
    let mut rig = Rig::new();
    let start = rig.now;
    let day = 24 * HOUR_MS;
    rig.send(1, "sent.txt", b"abc");
    rig.send(2, "kept.txt", b"abc");
    rig.open(&file(3, "half.txt", b"abc"));
    rig.files.named(SES, &[id(1)], start + 1000);
    assert_eq!(rig.clean_at(start + day - 1), []);
    let gone = rig.clean_at(start + day + CLEAN_EVERY_MS);
    assert_eq!(gone, [(SES.into(), id(2)), (SES.into(), id(3))]);
    let refs = rig.refs(SES, 1).unwrap();
    // Its time counts from the message, also after a restart.
    rig.restart();
    assert_eq!(rig.clean_at(start + 7 * day), []);
    assert_eq!(rig.on_disk().len(), 4);
    let gone = rig.clean_at(start + 7 * day + 2 * CLEAN_EVERY_MS);
    assert_eq!(gone, [(SES.into(), id(1))]);
    assert_eq!(rig.on_disk(), [""; 0]);
    assert!(refs[0].removed());
}

/// A waiting message's file stays however long it waits, and its time counts
/// from when the message was given.
#[test]
fn a_waiting_messages_files_stay() {
    let mut rig = Rig::new();
    let start = rig.now;
    let day = 24 * HOUR_MS;
    rig.send(1, "waits.txt", b"abc");
    rig.files.named(SES, &[id(1)], start);
    let waits = |key: &Key| key.1 == id(1);
    assert_eq!(rig.clean_but(start + 30 * day, &waits), []);
    rig.files.named(SES, &[id(1)], start + 30 * day);
    assert_eq!(rig.clean_at(start + 37 * day - 1), []);
    let gone = rig.clean_at(start + 37 * day + CLEAN_EVERY_MS);
    assert_eq!(gone, [(SES.into(), id(1))]);
}

/// A ready file is the agent's too: its edits stay, and what it put beside
/// a file it moved away.
#[test]
fn what_the_agent_does_with_a_file_stays() {
    let mut rig = Rig::new();
    let f = file(1, "a.csv", b"abc");
    let dir = rig.folder().join(id(1));
    rig.send(1, "a.csv", b"abc");
    rig.files.named(SES, &[id(1)], rig.now);
    std::fs::write(dir.join("a.csv"), b"longer than it was").unwrap();
    for _ in 0..2 {
        assert!(rig.refs(SES, 1).is_some());
        assert_eq!(rig.open(&f).at(), (3, true));
        rig.restart();
    }
    assert_eq!(
        std::fs::read(dir.join("a.csv")).unwrap(),
        b"longer than it was"
    );

    std::fs::rename(dir.join("a.csv"), dir.join("b.csv")).unwrap();
    let mut out = Pass::default();
    assert!(rig.files.refs(SES, &[id(1)], &mut out).is_none());
    assert_eq!(out.gone, [(SES.into(), id(1))]);
    rig.restart();
    assert_eq!(rig.files.ready(), []);
    // The place is the agent's, whatever it puts there; the id stays the
    // message's.
    for other in ["nothing", "a folder", "a link"] {
        match other {
            "a folder" => std::fs::create_dir(dir.join("a.csv")).unwrap(),
            "a link" => {
                std::fs::remove_dir(dir.join("a.csv")).unwrap();
                std::os::unix::fs::symlink("b.csv", dir.join("a.csv")).unwrap();
            }
            _ => {}
        }
        let got = rig.open(&f);
        assert_eq!(got.gone.len(), 1, "{other}");
        assert_eq!(got.code(), ErrorCode::RequestIdReused, "{other}");
        assert!(dir.join("b.csv").exists(), "{other}");
    }
    // Back in its place, it may be named again.
    std::fs::rename(dir.join("b.csv"), dir.join("a.csv")).unwrap();
    let got = rig.open(&f);
    assert_eq!(got.ready.len(), 1);
    assert_eq!(got.at(), (3, true));
    assert!(rig.refs(SES, 1).is_some());
}

#[test]
fn an_upload_changed_on_disk_starts_again() {
    let mut rig = Rig::new();
    let f = file(1, "a.bin", b"abc");
    let path = rig.folder().join(id(1)).join("a.bin");
    rig.open(&f);
    rig.put(1, 0, b"ab");
    std::fs::write(&path, b"a").unwrap();
    assert_eq!(rig.put(1, 2, b"c").code(), ErrorCode::Busy);
    assert_eq!(rig.open(&f).at(), (0, false));
    // A link in its place is never written through.
    let elsewhere = rig.state.path().join("elsewhere");
    std::fs::write(&elsewhere, b"").unwrap();
    std::fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
    assert_eq!(rig.put(1, 0, b"abc").code(), ErrorCode::Busy);
    assert_eq!(std::fs::read(&elsewhere).unwrap(), b"");
}

/// What a crash or a failed removal leaves goes at the next start; what
/// isn't the store's stays.
#[test]
fn a_start_removes_what_belongs_to_no_upload() {
    let mut rig = Rig::new();
    for n in 1..=4 {
        rig.send(n, "a.bin", b"abc");
    }
    let at = |name: String| rig.folder().join(name);
    std::fs::write(at(format!("{}.json", id(1))), b"{").unwrap();
    std::fs::remove_file(at(format!("{}.json", id(2)))).unwrap();
    std::fs::remove_dir_all(at(id(3))).unwrap();
    std::fs::write(at(format!("{}.tmp", id(5))), b"{").unwrap();
    std::fs::write(at("notes.txt".into()), b"the agent's").unwrap();
    // The agent unpacked something its owner may not remove.
    let locked = at(id(4)).join("locked");
    std::fs::create_dir(&locked).unwrap();
    std::fs::write(locked.join("x"), b"").unwrap();
    let mode = |m| std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(m)).unwrap();
    mode(0o500);
    rig.restart();
    let kept = format!("{SES}/{}", id(4));
    let left: Vec<String> = rig.on_disk();
    let ours = |p: &&String| **p != SES && !p.starts_with(&kept);
    assert_eq!(
        left.iter().filter(ours).collect::<Vec<_>>(),
        [&format!("{SES}/notes.txt")]
    );
    // Its time is over, but it can't go: tried again at the next start.
    let later = rig.now + 25 * HOUR_MS;
    // (Root removes it at once.)
    if rig.clean_at(later).len() == 1 && locked.exists() {
        mode(0o700);
        rig.restart();
        assert_eq!(rig.clean_at(later).len(), 1);
    }
    assert!(!locked.exists());
}

#[test]
fn a_clock_wrong_for_a_moment_removes_nothing() {
    let mut rig = Rig::new();
    let now = 1000 * 24 * HOUR_MS;
    rig.now = now;
    rig.open(&file(1, "a.bin", b"abc"));
    assert_eq!(rig.clean_at(0), []);
    assert_eq!(rig.clean_at(now + HOUR_MS), []);
}

/// Another device reads a message's file: every piece, the last one short,
/// and each is what was sent.
#[test]
fn a_messages_file_is_read_in_pieces() {
    let mut rig = Rig::new();
    let bytes: Vec<u8> = (0..PIECE_BYTES * 2 + 7).map(|n| (n % 251) as u8).collect();
    rig.open(&file(1, "a.bin", &bytes));
    assert_eq!(rig.get(SES, 1, 0).code(), ErrorCode::FileGone, "no upload");
    for (n, piece) in bytes.chunks(PIECE_BYTES).enumerate() {
        rig.put(1, (n * PIECE_BYTES) as u64, piece);
    }
    assert_eq!(
        rig.get(SES, 1, 0).code(),
        ErrorCode::FileGone,
        "no message has it"
    );
    rig.files.named(SES, &[id(1)], rig.now);
    for restarted in [false, true] {
        // The upload's check stands; after a restart the file is compared
        // once more.
        assert_eq!(rig.judged(1), (!restarted).then_some(true));
        let mut read = Vec::new();
        while read.len() < bytes.len() {
            let piece = rig.get(SES, 1, read.len() as u64).data();
            assert!(piece.len() == PIECE_BYTES || read.len() + piece.len() == bytes.len());
            read.extend(piece);
        }
        assert!(read == bytes);
        assert_eq!(rig.judged(1), Some(true));
        let end = rig.get(SES, 1, bytes.len() as u64);
        assert_eq!(end.code(), ErrorCode::InvalidRequest);
        assert_eq!(rig.get(SES, 1, 7).data(), &bytes[7..PIECE_BYTES + 7]);
        rig.restart();
    }
    assert_eq!(rig.get(SES, 2, 0).code(), ErrorCode::FileGone);
    // An empty one has no piece.
    rig.open(&file(3, "empty", b""));
    rig.files.named(SES, &[id(3)], rig.now);
    assert_eq!(rig.get(SES, 3, 0).code(), ErrorCode::InvalidRequest);
}

/// A conversation continued in a new session shows its older messages: their
/// files are found by their ids. This session's own come first.
#[test]
fn an_older_sessions_file_is_found_by_its_id() {
    const NEXT: &str = "ses-abcdefgh2346";
    let mut rig = Rig::new();
    rig.send(1, "a.txt", b"sent before");
    rig.files.named(SES, &[id(1)], rig.now);
    assert_eq!(rig.get(NEXT, 1, 0).data(), b"sent before");
    let own = file(1, "b.txt", b"sent now");
    rig.ask(NEXT, ME, FileRequest::Open(own));
    // Its upload has begun; no message has it yet.
    assert_eq!(rig.get(NEXT, 1, 0).data(), b"sent before");
    let put = FileRequest::Put {
        file_id: id(1),
        offset: 0,
        data: STANDARD.encode(b"sent now"),
    };
    rig.ask(NEXT, ME, put);
    rig.files.named(NEXT, &[id(1)], rig.now);
    assert_eq!(rig.get(NEXT, 1, 0).data(), b"sent now");
    assert_eq!(rig.get(SES, 1, 0).data(), b"sent before");
}

/// Nothing goes out that isn't the file that was sent, whenever the agent
/// changes it; one put back, or only touched, does.
#[test]
fn a_file_the_agent_changed_is_not_given() {
    let mut rig = Rig::new();
    let sent = vec![7; PIECE_BYTES + 5];
    rig.open(&file(1, "a.bin", &sent));
    rig.put(1, 0, &sent[..PIECE_BYTES]);
    rig.put(1, PIECE_BYTES as u64, &sent[PIECE_BYTES..]);
    rig.files.named(SES, &[id(1)], rig.now);
    let path = PathBuf::from(&rig.refs(SES, 1).unwrap()[0].path);
    let rest = PIECE_BYTES as u64;
    let write = |bytes: &[u8]| std::fs::write(&path, bytes).unwrap();
    assert_eq!(rig.get(SES, 1, 0).data().len(), PIECE_BYTES);
    // Halfway: as long as before, and longer.
    let mut other = sent.clone();
    other[3] = 8;
    write(&other);
    assert_eq!(rig.get(SES, 1, rest).code(), ErrorCode::FileChanged);
    assert_eq!(rig.judged(1), Some(false));
    assert_eq!(rig.get(SES, 1, 0).code(), ErrorCode::FileChanged);
    write(&[&sent[..], b"!"].concat());
    assert_eq!(rig.get(SES, 1, 0).code(), ErrorCode::FileChanged);
    write(&sent);
    assert_eq!(rig.get(SES, 1, rest).data(), [7; 5]);

    // Gone; a link, a folder and a pipe in its place.
    let aside = path.with_file_name("aside");
    std::fs::rename(&path, &aside).unwrap();
    assert_eq!(rig.get(SES, 1, 0).code(), ErrorCode::FileGone);
    std::os::unix::fs::symlink(&aside, &path).unwrap();
    assert_eq!(rig.get(SES, 1, 0).code(), ErrorCode::FileGone);
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    assert_eq!(rig.get(SES, 1, 0).code(), ErrorCode::FileGone);
    std::fs::remove_dir(&path).unwrap();
    let pipe = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(pipe.as_ptr(), 0o600) }, 0);
    assert_eq!(rig.get(SES, 1, 0).code(), ErrorCode::FileGone);
    std::fs::remove_file(&path).unwrap();
    std::fs::rename(&aside, &path).unwrap();
    assert_eq!(rig.get(SES, 1, 0).data().len(), PIECE_BYTES);
}

/// A write that ended as a piece was read keeps the piece back.
#[test]
fn a_piece_read_as_the_file_changed_is_not_given() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a");
    std::fs::write(&path, b"sent").unwrap();
    let (disk, _) = open(&path).unwrap();
    // As close to the last write as it gets.
    for _ in 0..10 {
        std::fs::write(&path, b"sent").unwrap();
        let (stamp, _) = check(&path, "", false).unwrap();
        assert_eq!(read_as(&disk, stamp, 1, 3), Some(b"ent".to_vec()));
        std::fs::write(&path, b"else").unwrap();
        assert_eq!(read_as(&disk, stamp, 1, 3), None);
    }
}

/// A device asks again only for what may pass.
#[test]
fn a_file_that_cant_be_read_is_gone() {
    let code = |errno| not_read(&io::Error::from_raw_os_error(errno)).0;
    for errno in [libc::ENOENT, libc::ELOOP, libc::EACCES, libc::ENXIO] {
        assert_eq!(code(errno), ErrorCode::FileGone, "{errno}");
    }
    assert_eq!(code(libc::EMFILE), ErrorCode::Busy);
}

/// A rig whose file 1, of two pieces, a message has, not compared yet since
/// the restart.
fn unchecked() -> Rig {
    let mut rig = Rig::new();
    let sent = vec![7; PIECE_BYTES + 5];
    rig.open(&file(1, "a.bin", &sent));
    rig.put(1, 0, &sent[..PIECE_BYTES]);
    rig.put(1, PIECE_BYTES as u64, &sent[PIECE_BYTES..]);
    rig.files.named(SES, &[id(1)], rig.now);
    rig.restart();
    rig
}

/// Pieces asked for while the file is compared are answered by the one
/// check: two of each device, whose others are refused at once.
#[test]
fn pieces_asked_for_during_the_check_come_after_it() {
    let mut rig = unchecked();
    let mut out = Pass::default();
    let last = PIECE_BYTES as u64;
    for (device, re, offset) in [("a", 1, 0), ("a", 2, last), ("a", 3, 0), ("b", 4, last)] {
        let get = FileRequest::Get {
            file_id: id(1),
            offset,
        };
        let asked = Asked {
            attachment: device.into(),
            re: re.to_string(),
        };
        rig.files.handle(SES, ME, get, asked, rig.now, &mut out);
    }
    let (refused, answer) = out.answers.pop().unwrap();
    assert_eq!(refused, asked_as("3"));
    assert_eq!(answer.unwrap_err().0, ErrorCode::Busy);
    assert!(out.answers.is_empty(), "compared first");
    rig.checked(&mut out);
    let given: Vec<(String, u64)> = (out.answers.iter())
        .map(|(asked, answer)| match answer {
            Ok(Op::FileData { offset, .. }) => (asked.re.clone(), *offset),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(
        given,
        [("1".into(), 0), ("2".into(), last), ("4".into(), last)]
    );
    assert!(rig.files.reads.is_empty());
}

/// A file written to during its check isn't checked again and again: the
/// device is told to ask once more.
#[test]
fn a_file_written_to_during_its_check_is_asked_for_again() {
    let mut rig = unchecked();
    let path = rig.folder().join(id(1)).join("a.bin");
    let mut out = Pass::default();
    let get = || FileRequest::Get {
        file_id: id(1),
        offset: 0,
    };
    rig.files
        .handle(SES, ME, get(), asked_as("1"), rig.now, &mut out);
    // The check's end, taken in only after the next write.
    let wait = Duration::from_secs(20);
    let (key, checked) = rig.files.checks.1.recv_timeout(wait).unwrap();
    let bytes = std::fs::read(&path).unwrap();
    std::fs::write(&path, bytes).unwrap();
    rig.files.checked(&key, checked, &mut out);
    assert_eq!(out.answers[0].1.as_ref().unwrap_err().0, ErrorCode::Busy);
    assert!(rig.files.kept.values().all(|k| k.checking.is_none()));
    assert_eq!(rig.get(SES, 1, 0).data().len(), PIECE_BYTES);
}

/// A message's file that went is said to be gone to who would send it again,
/// also while a check of it runs.
#[test]
fn a_file_that_went_during_its_check_is_not_ready() {
    let mut rig = unchecked();
    let path = rig.folder().join(id(1)).join("a.bin");
    let sent = std::fs::read(&path).unwrap();
    let get = FileRequest::Get {
        file_id: id(1),
        offset: 0,
    };
    let mut out = Pass::default();
    rig.files
        .handle(SES, ME, get, asked_as("get"), rig.now, &mut out);
    assert!(out.answers.is_empty());
    std::fs::remove_file(&path).unwrap();
    let open = FileRequest::Open(file(1, "a.bin", &sent));
    rig.files
        .handle(SES, ME, open, asked_as("open"), rig.now, &mut out);
    assert_eq!(out.answers.len(), 1);
    let code = out.answers[0].1.as_ref().unwrap_err().0;
    assert_eq!(code, ErrorCode::RequestIdReused);
    assert!(out.ready.is_empty());
}

/// A message's file says its digest while it is on the host, from its record
/// alone.
#[test]
fn a_messages_file_says_its_digest() {
    let mut rig = Rig::new();
    rig.send(1, "a.txt", b"abc");
    let shown = rig.refs(SES, 1).unwrap().remove(0);
    assert_eq!(shown.digest(), Some(digest(b"abc")));
    let record = rig.folder().join(format!("{}.json", id(1)));
    let good = std::fs::read(&record).unwrap();
    for bad in [b"{}".to_vec(), vec![b' '; 5000]] {
        std::fs::write(&record, [&bad[..], &good[..]].concat()).unwrap();
        assert_eq!(shown.digest(), None);
    }
    std::fs::write(&record, &good).unwrap();
    assert_eq!(shown.digest(), Some(digest(b"abc")));
    std::fs::remove_file(&shown.path).unwrap();
    assert_eq!((shown.digest(), shown.removed()), (None, true));
}
