//! (test-only) Binary `Crypt` frames on the agent socket (agent_frame.rs):
//! agreed per connection in the build check, and no `Crypt` to an agent that
//! reads other frames; round trips and limits; how the agent reads malformed
//! frames; what a framed request leaves behind; and its refusals
//! (designs/e2e-encryption.md "Keys on disk (atem)").
use super::client_tests::{Proxy, feed, holds, served_device};
use super::tests::{eventually, make_private, own_uid, short_dir, sock};
use super::*;
use crate::memory::cred_agent::error_of;
use crate::memory::crypto::EncryptionMode;
use crate::memory::fake_astation::{ASTATION_ID, UnlockedDevice};
use crate::memory::row_ops::CryptOp;
use crate::memory::test_rows::{open_op, repo_op, seal_op, text_of};
use std::io::{BufRead, BufReader, Write};

const KID: &str = "0123abcd";

/// A client as `autostart` makes them: it checks the build on every new
/// connection, and with that check agrees to frames.
fn framing_client(socket: &Path) -> CredAgentClient {
    CredAgentClient::at(socket.to_path_buf()).checking_build(build_id())
}

/// Serves `agent` on its own thread; with `held`, its connections report
/// what they hold once they have answered.
fn serve_on_thread(socket: &Path, agent: Arc<Mutex<CredAgent>>, held: Option<HeldLog>) {
    let (ready, started) = std::sync::mpsc::channel();
    let path = socket.to_path_buf();
    std::thread::spawn(move || {
        SETTLED.with(|settled| *settled.borrow_mut() = held);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let listener = bind(&path).unwrap();
            ready.send(()).unwrap();
            let _ = serve(listener, agent, own_uid()).await;
        });
    });
    started.recv().unwrap();
}

/// A verified device whose agent holds `K` (mode on).
fn device_with_key(dir: &Path) -> UnlockedDevice {
    let mut device = UnlockedDevice::new(&dir.join("device"));
    device.set_key(EncryptionMode::On, KID, [7; 32]);
    device
}

#[test]
fn a_client_that_checks_the_build_sends_crypt_as_frames() {
    let dir = short_dir();
    let (device, socket) = served_device(dir.path());
    let proxy = Proxy::start(dir.path(), socket);
    let client = framing_client(&proxy.socket);
    let sealed = text_of(
        client
            .crypt(ASTATION_ID, vec![seal_op("v-1", "an entry")])
            .unwrap(),
    );
    assert!(sealed.starts_with("e1.0123abcd."));
    let ops = || {
        vec![
            open_op("v-1", &sealed),
            repo_op("github.com/agora/atem", None),
        ]
    };
    let by_frame = client.crypt(ASTATION_ID, ops()).unwrap();
    let in_process = device.agent.crypt(ASTATION_ID, ops()).unwrap();
    for results in [by_frame, in_process] {
        let texts: Vec<String> = results.into_iter().map(|out| text_of(vec![out])).collect();
        assert_eq!(
            texts,
            [
                "an entry",
                &crate::memory::test_rows::repo_hash("github.com/agora/atem")
            ]
        );
    }
    assert_eq!(
        (client.traffic().frames(), proxy.frames()),
        (2, 2),
        "{:?}",
        proxy.seen()
    );
    // Frames go on the connection the build check agreed on.
    assert_eq!(client.traffic().connections(), 1);
    assert_eq!(client.traffic().probes(), 1);
}

#[test]
fn frames_carry_the_largest_batches_and_a_bigger_one_is_refused() {
    let dir = short_dir();
    let (_device, socket) = served_device(dir.path());
    let proxy = Proxy::start(dir.path(), socket);
    let client = framing_client(&proxy.socket);
    let hashes = |count: usize| -> Vec<CryptOp> {
        (0..count)
            .map(|n| repo_op(&format!("github.com/a/repo-{n}"), None))
            .collect()
    };
    assert_eq!(client.crypt(ASTATION_ID, hashes(1024)).unwrap().len(), 1024);
    let error = error_of(client.crypt(ASTATION_ID, hashes(1025)));
    assert!(
        error.contains("a cred agent request of 1025 ops"),
        "{error}"
    );
    assert_eq!(client.traffic().frames(), 1);
    // The most one op may carry: a frame body of exactly 6 MiB, answered
    // with an `e1.` text of about 8 MiB, which reads as a frame too.
    let body = |ops: &[CryptOp]| {
        agent_frame::crypt_request(ASTATION_ID, ops).unwrap().len() - agent_frame::HEADER
    };
    let text = "x".repeat((6 << 20) - body(&[seal_op("v-1", "")]));
    assert_eq!(body(&[seal_op("v-1", &text)]), 6 << 20);
    let sealed = text_of(
        client
            .crypt(ASTATION_ID, vec![seal_op("v-1", &text)])
            .unwrap(),
    );
    assert!(sealed.len() > (8 << 20) - (1 << 10), "{}", sealed.len());
    assert_eq!((client.traffic().frames(), proxy.frames()), (2, 2));
}

/// An agent that names no frames, or another build's, never gets a `Crypt`:
/// it has to be restarted. Nor does one a client didn't check.
#[test]
fn an_agent_that_reads_other_frames_gets_no_crypt() {
    for frames in ["", r#","frames":1"#] {
        let dir = short_dir();
        let (socket, read) = start_frame_scripted_agent(dir.path(), frames, Vec::new(), false);
        let client = framing_client(&socket);
        let error = error_of(client.crypt(ASTATION_ID, vec![seal_op("v-1", "plain")]));
        assert!(error.contains("another atem build"), "{error}");
        assert_eq!(read.load(std::sync::atomic::Ordering::SeqCst), 0);
    }
    let dir = short_dir();
    let (_device, socket) = served_device(dir.path());
    let client = CredAgentClient::at(socket);
    assert!(
        client
            .crypt(ASTATION_ID, vec![seal_op("v-1", "plain")])
            .is_err()
    );
    assert_eq!(client.traffic().frames(), 0);
}

/// Writes `line` on `stream` and reads one line back, as JSON.
fn line_round_trip(stream: &UnixStream, line: &str) -> serde_json::Value {
    (&*stream).write_all(line.as_bytes()).unwrap();
    let mut reply = String::new();
    BufReader::new(stream).read_line(&mut reply).unwrap();
    serde_json::from_str(&reply).unwrap()
}

#[test]
fn a_frame_on_a_connection_that_never_agreed_is_read_as_a_line() {
    let dir = short_dir();
    let (_device, socket) = served_device(dir.path());
    let stream = UnixStream::connect(&socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut frame =
        agent_frame::crypt_request(ASTATION_ID, &[seal_op("r", "x")]).unwrap()[..].to_vec();
    frame.push(b'\n');
    (&stream).write_all(&frame).unwrap();
    let mut reply = String::new();
    BufReader::new(&stream).read_line(&mut reply).unwrap();
    let reply: serde_json::Value = serde_json::from_str(&reply).unwrap();
    assert_eq!(reply["ok"], false, "{reply}");
    assert!(
        reply["error"].as_str().unwrap().contains("not JSON"),
        "{reply}"
    );
}

/// A connection on which a `status` agreed to frames.
fn agreed(socket: &Path) -> UnixStream {
    let stream = UnixStream::connect(socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let status = line_round_trip(&stream, "{\"op\":\"status\",\"v\":2}\n");
    assert_eq!(status["reply"]["frames"], agent_frame::VERSION, "{status}");
    stream
}

/// Whether the agent closed `stream` without answering.
fn closed_unanswered(mut stream: &UnixStream) -> bool {
    let mut byte = [0u8; 1];
    match stream.read(&mut byte) {
        Ok(0) => true,
        Ok(_) => false,
        Err(error) => error.kind() == std::io::ErrorKind::ConnectionReset,
    }
}

/// `frame` with its header's count and body length set.
fn with_head(mut frame: Vec<u8>, count: u32, len: u32) -> Vec<u8> {
    frame[2..6].copy_from_slice(&count.to_le_bytes());
    frame[6..10].copy_from_slice(&len.to_le_bytes());
    frame
}

#[test]
fn a_malformed_or_truncated_frame_closes_the_connection_and_the_agent_goes_on() {
    let dir = short_dir();
    let (_device, socket) = served_device(dir.path());
    let valid =
        agent_frame::crypt_request(ASTATION_ID, &[seal_op("r", "SECRET"), seal_op("r", "x")])
            .unwrap()[..]
            .to_vec();
    let len = (valid.len() - agent_frame::HEADER) as u32;
    // Cut at every byte: the agent never answers, and closes once the
    // client is done writing.
    for cut in 0..valid.len() {
        let stream = agreed(&socket);
        (&stream).write_all(&valid[..cut]).unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        assert!(closed_unanswered(&stream), "cut at {cut}");
    }
    // Headers out of bounds close it at once, before any body is read or
    // allocated: the client keeps its side open and sends no body.
    let header = |kind: u8, count: u32, len: u32| {
        let mut frame = with_head(valid[..agent_frame::HEADER].to_vec(), count, len);
        frame[1] = kind;
        frame
    };
    for (what, bytes) in [
        ("unknown kind", header(9, 2, len)),
        ("zero ops", header(agent_frame::REQUEST_CRYPT, 0, len)),
        ("1,025 ops", header(agent_frame::REQUEST_CRYPT, 1025, len)),
        (
            "over 2 MiB",
            header(agent_frame::REQUEST_CRYPT, 2, (2 << 20) + 1),
        ),
        (
            "one op over 6 MiB",
            header(agent_frame::REQUEST_CRYPT, 1, (6 << 20) + 1),
        ),
        ("4 GiB", header(agent_frame::REQUEST_CRYPT, 1, u32::MAX)),
    ] {
        let stream = agreed(&socket);
        (&stream).write_all(&bytes).unwrap();
        assert!(closed_unanswered(&stream), "{what}");
    }
    // Bodies that don't read: a count over the ops it holds, a byte past its
    // last field, a field longer than what is left, an unknown op.
    let mut trailing = with_head(valid.clone(), 2, len + 1);
    trailing.push(0);
    let mut long_field = valid.clone();
    long_field[agent_frame::HEADER..agent_frame::HEADER + 4]
        .copy_from_slice(&u32::MAX.to_le_bytes());
    let mut unknown_op = valid.clone();
    let tag_at = agent_frame::HEADER + 4 + ASTATION_ID.len();
    unknown_op[tag_at] = 77;
    for (what, bytes) in [
        ("count over its ops", with_head(valid.clone(), 3, len)),
        ("a byte past the end", trailing),
        ("a field past the end", long_field),
        ("an unknown op", unknown_op),
    ] {
        let stream = agreed(&socket);
        (&stream).write_all(&bytes).unwrap();
        assert!(closed_unanswered(&stream), "{what}");
    }
    // The agent still serves, frames included.
    let client = framing_client(&socket);
    let results = client.crypt(ASTATION_ID, vec![seal_op("r", "x")]).unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(client.traffic().frames(), 1);
}

#[test]
fn a_frame_is_read_whole_however_it_arrives_and_leaves_nothing_behind() {
    let frame = agent_frame::crypt_request(
        ASTATION_ID,
        &[seal_op("r", &"SECRET-PLAIN-TEXT".repeat(400))],
    )
    .unwrap();
    for piece in [1usize, 7, 4096, frame.len()] {
        let mut lines = Lines::new();
        lines.frames = true;
        let mut got = None;
        for part in frame.chunks(piece) {
            assert!(got.is_none(), "whole before its end");
            feed(&mut lines, part);
            got = lines.next_message().unwrap();
        }
        let Some(Message::Frame(head, body)) = got else {
            panic!("a frame");
        };
        assert_eq!(head.len, frame.len() - agent_frame::HEADER);
        assert!(body[..] == frame[agent_frame::HEADER..]);
        // Answered: the body goes with its answer (wiped), the rest is
        // wiped by `settle`.
        drop(body);
        lines.settle();
        let retained = lines.held();
        assert!(!holds(&retained, b"SECRET"), "pieces of {piece}");
        assert!(retained.iter().all(|byte| *byte == 0), "pieces of {piece}");
    }
}

#[test]
fn a_frame_and_the_line_after_it_are_read_apart() {
    let frame = agent_frame::crypt_request(ASTATION_ID, &[seal_op("r", "x")]).unwrap();
    let mut lines = Lines::new();
    lines.frames = true;
    feed(
        &mut lines,
        &[&frame[..], b"{\"op\":\"status\",\"v\":2}\n"].concat(),
    );
    assert!(matches!(
        lines.next_message().unwrap(),
        Some(Message::Frame(..))
    ));
    let Some(Message::Line(line)) = lines.next_message().unwrap() else {
        panic!("a line");
    };
    assert_eq!(&line[..], b"{\"op\":\"status\",\"v\":2}\n");
    assert!(lines.next_message().unwrap().is_none());
}

#[test]
fn a_frame_header_out_of_bounds_is_refused_before_its_body_is_allocated() {
    let frame = agent_frame::crypt_request(ASTATION_ID, &[seal_op("r", "x")]).unwrap();
    let mut lines = Lines::new();
    lines.frames = true;
    feed(&mut lines, &with_head(frame[..].to_vec(), 1, (6 << 20) + 1));
    assert!(lines.next_message().is_err());
    assert!(lines.frame.is_none(), "nothing allocated for it");
    // Before the agreement the same bytes are part of a line.
    let mut lines = Lines::new();
    feed(&mut lines, &[&frame[..], b"\n"].concat());
    assert!(matches!(
        lines.next_message().unwrap(),
        Some(Message::Line(_))
    ));
}

#[test]
fn the_agent_wipes_what_a_framed_request_left_once_it_has_answered() {
    let dir = short_dir();
    // A locked agent refuses it; an unlocked one answers it.
    let locked = Arc::new(Mutex::new(
        CredAgent::new(CredPaths::in_dir(&dir.path().join("locked"))).unwrap(),
    ));
    let unlocked = device_with_key(dir.path()).agent;
    for (name, agent) in [("locked", locked), ("unlocked", unlocked)] {
        let socket = sock(&dir.path().join(name));
        make_private(socket.parent().unwrap());
        let held = HeldLog::default();
        serve_on_thread(&socket, agent, Some(held.clone()));
        let client = framing_client(&socket);
        let secret = "SECRET-PLAIN-TEXT";
        let ops = vec![seal_op("r", secret), seal_op("s", secret)];
        let result = client.crypt(ASTATION_ID, ops);
        if name == "locked" {
            let error = error_of(result);
            assert!(error.contains(crate::memory::cred_agent::LOCKED), "{error}");
        } else {
            assert_eq!(result.unwrap().len(), 2);
        }
        assert_eq!(client.traffic().frames(), 1, "{name}");
        assert!(eventually(|| held.lock().unwrap().len() >= 2), "{name}");
        for bytes in held.lock().unwrap().iter() {
            assert!(
                !holds(bytes, secret.as_bytes()),
                "{name}: {}",
                String::from_utf8_lossy(bytes)
            );
            assert!(bytes.iter().all(|byte| *byte == 0), "{name}");
        }
        // The client keeps the connection, with nothing unread on it.
        assert_eq!(client.kept_unread(), Some(0), "{name}");
    }
}

#[test]
fn a_framed_crypt_dropped_unanswered_goes_once_more_as_a_frame() {
    let dir = short_dir();
    let (_device, socket) = served_device(dir.path());
    let proxy = Proxy::start(dir.path(), socket);
    let client = framing_client(&proxy.socket);
    let hash = || vec![repo_op("github.com/agora/atem", None)];
    let first = client.crypt(ASTATION_ID, hash()).unwrap();
    proxy.swallow_ops("crypt", 1);
    let again = client.crypt(ASTATION_ID, hash()).unwrap();
    assert_eq!(text_of(first), text_of(again));
    // The new connection was checked (and agreed again), and the resend
    // went there as a frame; the agent got it once.
    assert_eq!(
        proxy.seen(),
        ["status", "crypt", "crypt", "status", "crypt"]
    );
    assert_eq!(Proxy::count(&proxy.passed(), "crypt"), 2);
    assert_eq!(client.traffic().frames(), 3);
    assert_eq!(proxy.frames(), 3);
    // The dropped connection was closed, not only shut down (on macOS a
    // shutdown alone can leave the client's read asleep until its reply
    // wait ends: EAGAIN, a timeout, never resent); the kept one is open.
    assert!(eventually(|| proxy.open() == 1), "{}", proxy.open());
}

#[test]
fn every_refusal_reaches_the_client() {
    let dir = short_dir();
    let mut device = device_with_key(dir.path());
    let socket = sock(&dir.path().join("run"));
    serve_on_thread(&socket, device.agent.clone(), None);
    let client = framing_client(&socket);
    let refused = |what: &str, astation: &str, ops: &dyn Fn() -> Vec<CryptOp>, expected: &str| {
        let error = error_of(client.crypt(astation, ops()));
        assert!(error.contains(expected), "{what}: {error}");
        assert_eq!(
            client.kept_unread(),
            Some(0),
            "{what}: the connection stays"
        );
    };
    let seal = || vec![seal_op("r", "plain")];
    refused(
        "unverified Astation",
        "astation-unknown",
        &seal,
        "isn't verified with Astation astation-unknown",
    );
    refused(
        "a kid it doesn't hold",
        ASTATION_ID,
        &|| vec![repo_op("github.com/agora/atem", Some("89abcdef"))],
        crate::memory::account_keys::NOT_RETAINED,
    );
    device.state(EncryptionMode::On, Some("89abcdef"));
    refused(
        "a signed state naming another kid",
        ASTATION_ID,
        &seal,
        crate::memory::account_keys::MISSING_KEY,
    );
    // K rotation v2: a new current kid whose K came before any state.
    crate::memory::fake_astation::make_current(&device.paths, &device.server.astation, "fedcba98");
    let grant = device.grant("fedcba98", [5; 32]);
    device.agent.key_put(None, &[grant]).unwrap();
    refused(
        "a held key with no state",
        ASTATION_ID,
        &seal,
        crate::memory::account_keys::WAITING_FOR_STATE,
    );
    let kept = std::fs::read(&device.paths.trust).unwrap();
    let mut store: serde_json::Value = serde_json::from_slice(&kept).unwrap();
    store["keys"] = "not a key book".into();
    std::fs::write(&device.paths.trust, serde_json::to_vec(&store).unwrap()).unwrap();
    refused(
        "a key book that doesn't read",
        ASTATION_ID,
        &seal,
        "the key book in cred/state.json doesn't read",
    );
    std::fs::write(&device.paths.trust, kept).unwrap();
    device.agent.lock_keys().unwrap();
    refused(
        "a locked agent",
        ASTATION_ID,
        &seal,
        crate::memory::cred_agent::LOCKED,
    );
    // No key at all (no K backup in the device list).
    let fresh = UnlockedDevice::new(&dir.path().join("fresh"));
    let socket = sock(&dir.path().join("fresh-run"));
    serve_on_thread(&socket, fresh.agent.clone(), None);
    let error = error_of(framing_client(&socket).crypt(ASTATION_ID, seal()));
    assert!(
        error.contains(crate::memory::account_keys::NO_KEY_YET),
        "{error}"
    );
}

/// `atem cred-agent` with only HOME, XDG_RUNTIME_DIR and PATH (temp dirs).
fn real_agent_process(home: &Path, run: &Path, log: &Path) -> super::tests::Reaped {
    let log = std::fs::File::create(log).unwrap();
    super::tests::Reaped(
        std::process::Command::new(super::tests::atem_binary())
            .arg("cred-agent")
            .env_clear()
            .env("HOME", home)
            .env("XDG_RUNTIME_DIR", run)
            .env("PATH", "/usr/bin:/bin")
            .stdin(std::process::Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap(),
    )
}

#[test]
fn the_real_agent_seals_opens_and_hashes_over_frames() {
    use crate::memory::device_keys::DeviceKeys;
    use crate::memory::fake_astation::{pin, set_state};
    use crate::memory::statements::FakeAstation;
    let dir = short_dir();
    let (home, run) = (dir.path().join("h"), dir.path().join("r"));
    std::fs::create_dir_all(&home).unwrap();
    make_private(&run);
    let paths = CredPaths::in_dir(&home.join(".config").join("atem"));
    crate::profile::make(paths.profile_dir(), "").unwrap();
    crate::paths::create_private_dir(&paths.dir).unwrap();
    // A fresh verified device: its agent starts unlocked from the plain
    // `device_keys` file.
    let keys = DeviceKeys::generate();
    keys.save_to(&paths.device_keys).unwrap();
    let astation = FakeAstation::new();
    pin(&paths, &astation, &keys, true);
    crate::memory::fake_astation::custodian_list(&paths, &astation);
    set_state(&paths, &astation, EncryptionMode::On, Some(KID), 2);
    let _agent = real_agent_process(&home, &run, &dir.path().join("agent.log"));
    let lines = CredAgentClient::for_paths(&paths, Some(run.clone().into_os_string()), None);
    assert!(eventually(|| lines
        .status()
        .is_ok_and(|status| status.unlocked)));
    let grant = crate::memory::fake_astation::signed_grant(
        &paths,
        &astation,
        keys.device_pub(),
        KID,
        [7; 32],
    );
    lines.key_put(None, &[grant]).unwrap();
    let build = lines.status().unwrap().build;
    let framed =
        CredAgentClient::for_paths(&paths, Some(run.into_os_string()), None).checking_build(&build);
    let one = |op: CryptOp| text_of(framed.crypt(ASTATION_ID, vec![op]).unwrap());
    let sealed = one(seal_op("r", "real agent"));
    assert_eq!(one(open_op("r", &sealed)), "real agent");
    let repo = "github.com/agora/atem";
    assert_eq!(
        one(repo_op(repo, None)),
        crate::memory::test_rows::repo_hash(repo)
    );
    assert_eq!(framed.traffic().frames(), 3);
}
/// An agent whose `status` ends with `frames` ([`AGREES`]: this build's) and
/// that answers every `Crypt` frame with `reply` (closing the connection after it when `close`); the
/// number of frames it read.
fn start_frame_scripted_agent(
    dir: &Path,
    frames: &str,
    reply: Vec<u8>,
    close: bool,
) -> (PathBuf, Arc<std::sync::atomic::AtomicUsize>) {
    use super::client_tests::read_message;
    let socket = sock(&dir.join("run"));
    make_private(socket.parent().unwrap());
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let status = format!(
        r#"{{"v":2,"ok":true,"reply":{{"kind":"status","unlocked":true,"storage_kid":"0a1b2c3d","custodian_held":true,"build":"{}"{frames}}}}}"#,
        build_id()
    );
    let read = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = read.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { return };
            let mut requests = BufReader::new(&stream);
            while let Some((_, framed)) = read_message(&mut requests) {
                if !framed {
                    let _ = (&stream).write_all(format!("{status}\n").as_bytes());
                    continue;
                }
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _ = (&stream).write_all(&reply);
                if close {
                    break;
                }
            }
        }
    });
    (socket, read)
}

const AGREES: &str = r#","frames":2"#;

#[test]
fn a_reply_frame_that_does_not_read_is_an_error_and_its_connection_goes() {
    let header = |kind: u8, count: u32, len: u32| {
        let mut head = vec![agent_frame::MAGIC, kind];
        head.extend_from_slice(&count.to_le_bytes());
        head.extend_from_slice(&len.to_le_bytes());
        head
    };
    let results = agent_frame::crypted_reply(&[CryptOut::Sealed {
        text: "e1.x".into(),
    }])[..]
        .to_vec();
    let mut bad_tag = results.clone();
    bad_tag[agent_frame::HEADER] = 99;
    for (what, reply, expected) in [
        ("an unknown kind", header(7, 1, 0), "unreadable reply"),
        (
            "another count",
            header(agent_frame::REPLY_CRYPTED, 2, 0),
            "unreadable reply",
        ),
        (
            "over the bound",
            header(agent_frame::REPLY_CRYPTED, 1, (12 << 20) + 1),
            "unreadable reply",
        ),
        ("a result of unknown kind", bad_tag, "unreadable reply"),
        (
            "a JSON body that isn't UTF-8",
            [header(agent_frame::REPLY_JSON, 0, 1), vec![0xFF]].concat(),
            "unreadable reply",
        ),
    ] {
        let dir = short_dir();
        let (socket, frames) = start_frame_scripted_agent(dir.path(), AGREES, reply, false);
        let client = framing_client(&socket);
        let error = error_of(client.crypt(ASTATION_ID, vec![seal_op("r", "x")]));
        assert!(error.contains(expected), "{what}: {error}");
        assert_eq!(client.kept_unread(), None, "{what}: the connection went");
        assert_eq!(
            frames.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "{what}"
        );
    }
    // Cut short after its first byte: an error, never sent again (the
    // agent began to answer).
    let dir = short_dir();
    let cut = header(agent_frame::REPLY_CRYPTED, 1, 100)[..4].to_vec();
    let (socket, frames) = start_frame_scripted_agent(dir.path(), AGREES, cut, true);
    let client = framing_client(&socket);
    let error = error_of(client.crypt(ASTATION_ID, vec![seal_op("r", "x")]));
    assert!(error.contains("closed the connection"), "{error}");
    assert_eq!(frames.load(std::sync::atomic::Ordering::SeqCst), 1);
    // A refusal frame reads as the refusal, and the connection stays.
    let dir = short_dir();
    let refusal =
        agent_frame::json_reply(br#"{"v":2,"ok":false,"error":"no thanks"}"#)[..].to_vec();
    let (socket, _) = start_frame_scripted_agent(dir.path(), AGREES, refusal, false);
    let client = framing_client(&socket);
    let error = error_of(client.crypt(ASTATION_ID, vec![seal_op("r", "x")]));
    assert_eq!(error, "no thanks");
    assert_eq!(client.kept_unread(), Some(0));
}
