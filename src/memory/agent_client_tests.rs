//! (test-only) Kept connections to the cred agent: one client per agent in a
//! process (`shared`), one connection kept between requests, the build check
//! on each new connection, which requests go again when a connection drops,
//! the clean error an agent that closes after each reply gets, and what a
//! kept connection retains (designs/e2e-encryption.md "Keys on disk (atem)").
use super::tests::{
    OTHER_DONE, Unreadable, cred_agent_process, eventually, make_private, own_uid, short_dir, sock,
    start_agent, start_scripted_agent, start_stoppable_agent,
};
use super::*;
use crate::memory::test_rows;
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};

/// Serves `agent` at `socket` on its own thread.
pub(super) fn serve_agent(socket: &Path, agent: Arc<Mutex<CredAgent>>) {
    let (ready, started) = std::sync::mpsc::channel();
    let path = socket.to_path_buf();
    std::thread::spawn(move || {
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

/// A verified device whose agent holds `K` (mode on), served at the
/// returned socket.
pub(super) fn served_device(dir: &Path) -> (crate::memory::fake_astation::UnlockedDevice, PathBuf) {
    use crate::memory::crypto::EncryptionMode;
    let mut device = crate::memory::fake_astation::UnlockedDevice::new(&dir.join("device"));
    device.set_key(EncryptionMode::On, "0123abcd", [7; 32]);
    let socket = sock(&dir.join("run"));
    serve_agent(&socket, device.agent.clone());
    (device, socket)
}

fn seal_one(client: &dyn CredAgentApi) -> Result<Vec<CryptOut>> {
    client.crypt(
        crate::memory::fake_astation::ASTATION_ID,
        vec![test_rows::seal_op("v-1", "an entry")],
    )
}

/// The `op` of a request line.
pub(super) fn op_of(line: &str) -> String {
    serde_json::from_str::<serde_json::Value>(line)
        .ok()
        .and_then(|v| v["op"].as_str().map(str::to_string))
        .unwrap_or_default()
}

/// One message off `reader`, as the agent reads them: a frame (header and
/// body) when it starts with the frame byte, else a line. `None` at the end.
pub(super) fn read_message(reader: &mut impl BufRead) -> Option<(Vec<u8>, bool)> {
    let first = *reader.fill_buf().ok()?.first()?;
    if first != crate::memory::agent_frame::MAGIC {
        let mut line = Vec::new();
        reader.read_until(b'\n', &mut line).ok()?;
        return Some((line, false));
    }
    let mut frame = vec![0u8; crate::memory::agent_frame::HEADER];
    reader.read_exact(&mut frame).ok()?;
    let len = u32::from_le_bytes(frame[6..10].try_into().unwrap()) as usize;
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).ok()?;
    frame.extend_from_slice(&body);
    Some((frame, true))
}

/// Sits between clients and the agent at `upstream`: counts the
/// connections it accepts and the requests it reads (by op; a frame is a
/// `crypt`), and on request closes every open client connection (as the
/// agent does with idle ones) or swallows requests (the next one, or the
/// next ones of an op): reads one, never passes it on, and closes that
/// connection unanswered.
///
/// A connection it ends is closed, not only shut down, as an agent that
/// stops or restarts closes it: on macOS a peer's `shutdown` can fail to
/// wake a reader already blocked in `recv` on a Unix stream socket (an XNU
/// race; Linux never misses it), and a client then sleeps through its
/// whole reply wait and reads EAGAIN, a timeout, never resent. A close
/// always wakes it.
pub(super) struct Proxy {
    pub(super) socket: PathBuf,
    connections: Arc<std::sync::atomic::AtomicUsize>,
    seen: Arc<Mutex<Vec<String>>>,
    passed: Arc<Mutex<Vec<String>>>,
    /// The requests that were frames.
    frames: Arc<std::sync::atomic::AtomicUsize>,
    /// The op to swallow (any when `None`) and how many more.
    swallow: Arc<Mutex<(Option<String>, usize)>>,
    /// A copy of each open client connection, by its number: it goes when
    /// the connection's thread ends, so that end closes the connection.
    live: Arc<Mutex<HashMap<usize, UnixStream>>>,
}

/// Closes a proxied client connection's copy in `live` when its thread ends
/// (any way it ends): with the thread's own, its last descriptor.
struct Closing {
    id: usize,
    live: Arc<Mutex<HashMap<usize, UnixStream>>>,
}

impl Drop for Closing {
    fn drop(&mut self) {
        if let Ok(mut live) = self.live.lock() {
            live.remove(&self.id);
        }
    }
}

impl Proxy {
    pub(super) fn start(dir: &Path, upstream: PathBuf) -> Self {
        use std::sync::atomic::Ordering::SeqCst;
        let socket = dir.join("proxy.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let proxy = Self {
            socket,
            connections: Default::default(),
            seen: Default::default(),
            passed: Default::default(),
            frames: Default::default(),
            swallow: Default::default(),
            live: Default::default(),
        };
        let (connections, seen, passed, frames, swallow, live) = (
            proxy.connections.clone(),
            proxy.seen.clone(),
            proxy.passed.clone(),
            proxy.frames.clone(),
            proxy.swallow.clone(),
            proxy.live.clone(),
        );
        std::thread::spawn(move || {
            for client in listener.incoming() {
                let Ok(client) = client else { return };
                let id = connections.fetch_add(1, SeqCst);
                live.lock().unwrap().insert(id, client.try_clone().unwrap());
                let closing = Closing {
                    id,
                    live: live.clone(),
                };
                let (seen, passed, frames, swallow, upstream) = (
                    seen.clone(),
                    passed.clone(),
                    frames.clone(),
                    swallow.clone(),
                    upstream.clone(),
                );
                std::thread::spawn(move || {
                    let _closing = closing;
                    let Ok(agent) = UnixStream::connect(&upstream) else {
                        return;
                    };
                    let mut from_client = BufReader::new(&client);
                    let mut from_agent = BufReader::new(&agent);
                    loop {
                        let Some((request, framed)) = read_message(&mut from_client) else {
                            return;
                        };
                        let op = if framed {
                            frames.fetch_add(1, SeqCst);
                            "crypt".to_string()
                        } else {
                            op_of(&String::from_utf8_lossy(&request))
                        };
                        seen.lock().unwrap().push(op.clone());
                        let swallowed = {
                            let mut rule = swallow.lock().unwrap();
                            let hit = rule.1 > 0 && rule.0.as_deref().is_none_or(|want| want == op);
                            if hit {
                                rule.1 -= 1;
                            }
                            hit
                        };
                        if swallowed {
                            let _ = client.shutdown(std::net::Shutdown::Both);
                            return;
                        }
                        passed.lock().unwrap().push(op);
                        let reply = (&agent)
                            .write_all(&request)
                            .ok()
                            .and_then(|_| read_message(&mut from_agent));
                        let Some((reply, _)) = reply else {
                            let _ = client.shutdown(std::net::Shutdown::Both);
                            return;
                        };
                        if (&client).write_all(&reply).is_err() {
                            let _ = client.shutdown(std::net::Shutdown::Both);
                            return;
                        }
                    }
                });
            }
        });
        proxy
    }

    pub(super) fn connections(&self) -> usize {
        self.connections.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub(super) fn seen(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }

    pub(super) fn passed(&self) -> Vec<String> {
        self.passed.lock().unwrap().clone()
    }

    /// The requests that went as frames.
    pub(super) fn frames(&self) -> usize {
        self.frames.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The client connections it holds open now.
    pub(super) fn open(&self) -> usize {
        self.live.lock().unwrap().len()
    }

    pub(super) fn count(ops: &[String], op: &str) -> usize {
        ops.iter().filter(|seen| *seen == op).count()
    }

    /// Closes every client connection open now.
    fn drop_connections(&self) {
        for (_, stream) in self.live.lock().unwrap().drain() {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
    }

    /// The next request line is read and dropped with its connection.
    fn swallow_next(&self) {
        *self.swallow.lock().unwrap() = (None, 1);
    }

    /// The next `count` request lines of `op` are each read and dropped
    /// with their connection.
    pub(super) fn swallow_ops(&self, op: &str, count: usize) {
        *self.swallow.lock().unwrap() = (Some(op.to_string()), count);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_whole_sync_uses_one_agent_connection() {
    use crate::memory::adapters::Ctx;
    use crate::memory::api::KnowledgeClient;
    use crate::memory::e2e_tests::{RelayState, stub_relay};
    use crate::memory::model::{Memory, Scope, content_hash};
    use crate::memory::store::{PendingOp, Store};
    use crate::memory::sync::{SyncOptions, run_sync};
    let (_profile, _scope) = crate::test_profile::temp();
    let dir = short_dir();
    let (device, socket) = served_device(dir.path());
    let proxy = Proxy::start(dir.path(), socket);
    let client = Arc::new(CredAgentClient::at(proxy.socket.clone()).checking_build(build_id()));
    let base = stub_relay(Arc::new(Mutex::new(RelayState::empty()))).await;
    let knowledge = KnowledgeClient::new(
        base,
        "atem-1".into(),
        "session-1".into(),
        crate::memory::fake_astation::ASTATION_ID.into(),
    )
    .with_encryption(device.paths.clone(), client.clone());
    let store = Store::open_in_memory().unwrap();
    for n in 0..120 {
        let content = format!("fact number {n}");
        let memory = Memory {
            id: format!("mem-{n}"),
            scope: Scope::Repo("github.com/agora/atem".into()),
            content_hash: content_hash(&content),
            content,
            confidence: "high".into(),
            source_agent: "test".into(),
            source_machine: "mac".into(),
            created_at: 1,
            ..Memory::default()
        };
        store.upsert_memory(&memory).unwrap();
        store.enqueue(&PendingOp::AddMemory { memory }).unwrap();
    }
    let home = dir.path().join("home");
    std::fs::create_dir_all(home.join(".claude")).unwrap();
    std::fs::create_dir_all(home.join(".codex")).unwrap();
    let ctx = Ctx {
        profile: home.join("profile"),
        home,
        repo: None,
        labels: Default::default(),
        atem_id: "atem-1".into(),
        allow_tracked: false,
        groups: Default::default(),
        applied: Vec::new(),
        unread: Vec::new(),
    };
    let out = run_sync(
        &store,
        Some(&knowledge),
        &ctx,
        &SyncOptions { harvest: None },
    )
    .await
    .unwrap();
    assert!(!out.relay_error && !out.offline, "{:?}", out.notes);
    let seen = proxy.seen();
    assert!(
        Proxy::count(&seen, "crypt") >= 2,
        "a push and a pull: {seen:?}"
    );
    assert_eq!(
        proxy.connections(),
        1,
        "one connection for the whole sync: {seen:?}"
    );
    // One build check; then what counts read for each context and again
    // before each chunk sent as sealed ahead (K rotation v2: a kid that
    // moved meanwhile is sealed again).
    assert_eq!(
        Proxy::count(&seen, "status"),
        1,
        "one build check: {seen:?}"
    );
    assert!(
        Proxy::count(&seen, "key_status") >= 2,
        "the sealed-ahead chunks confirmed: {seen:?}"
    );
    assert_eq!(client.traffic().connections(), 1);
}

#[test]
fn contexts_share_the_process_client_and_its_one_build_check() {
    let dir = short_dir();
    let socket = start_agent(dir.path(), own_uid());
    let proxy = Proxy::start(dir.path(), socket);
    // What `default_agent` hands each `EncryptionContext`.
    let first = shared(CredAgentClient::at(proxy.socket.clone()).checking_build(build_id()));
    let second = shared(CredAgentClient::at(proxy.socket.clone()).checking_build(build_id()));
    assert!(Arc::ptr_eq(&first, &second), "one client per agent");
    for _ in 0..5 {
        assert!(!first.custody_status().unwrap().unlocked);
        assert!(!second.custody_status().unwrap().unlocked);
    }
    let seen = proxy.seen();
    assert_eq!(proxy.connections(), 1, "{seen:?}");
    assert_eq!(
        Proxy::count(&seen, "status"),
        1,
        "no status probe after the first: {seen:?}"
    );
    assert_eq!(Proxy::count(&seen, "custody_status"), 10, "{seen:?}");
    assert_eq!(first.traffic().probes(), 1);
    assert_eq!(first.traffic().requests(), 11, "the check and ten requests");
}

#[test]
fn two_threads_with_their_own_agents_share_no_client() {
    let run = || {
        std::thread::spawn(|| {
            let dir = short_dir();
            let socket = start_agent(dir.path(), own_uid());
            let proxy = Proxy::start(dir.path(), socket);
            let client = shared(CredAgentClient::at(proxy.socket.clone()));
            assert!(Arc::ptr_eq(
                &client,
                &shared(CredAgentClient::at(proxy.socket.clone()))
            ));
            for _ in 0..3 {
                assert!(!client.status().unwrap().unlocked);
            }
            assert_eq!(proxy.connections(), 1);
            assert_eq!(Proxy::count(&proxy.seen(), "status"), 3);
            (Arc::as_ptr(&client) as usize, dir)
        })
    };
    let (a, b) = (run(), run());
    let (a, _dir_a) = a.join().unwrap();
    let (b, _dir_b) = b.join().unwrap();
    assert_ne!(a, b, "two agents, two clients");
}

#[test]
fn a_connection_the_agent_closed_while_idle_is_replaced_before_sending() {
    let dir = short_dir();
    let socket = start_agent(dir.path(), own_uid());
    let proxy = Proxy::start(dir.path(), socket);
    let client = CredAgentClient::at(proxy.socket.clone());
    assert!(!client.custody_status().unwrap().unlocked);
    assert!(!client.custody_status().unwrap().unlocked);
    // The agent drops connections idle for a minute.
    proxy.drop_connections();
    assert!(!client.custody_status().unwrap().unlocked);
    assert!(!client.custody_status().unwrap().unlocked);
    proxy.drop_connections();
    // A request that changes the agent goes on a new connection too:
    // nothing had been written on the closed one.
    client.lock_keys().unwrap();
    assert_eq!(proxy.connections(), 3);
    assert_eq!(
        proxy.seen(),
        [
            "custody_status",
            "custody_status",
            "custody_status",
            "custody_status",
            "lock"
        ]
    );
    assert_eq!(proxy.passed(), proxy.seen(), "nothing sent twice");
}

#[test]
fn a_connection_reused_after_the_idle_limit_is_replaced() {
    let dir = short_dir();
    let socket = start_agent(dir.path(), own_uid());
    let proxy = Proxy::start(dir.path(), socket);
    let client = CredAgentClient::at(proxy.socket.clone());
    assert!(!client.custody_status().unwrap().unlocked);
    assert!(!client.custody_status().unwrap().unlocked);
    // Idle for half the limit: kept. The clock is moved, never waited for.
    client.idle_for(REUSE_IDLE / 2);
    assert!(!client.custody_status().unwrap().unlocked);
    assert_eq!(proxy.connections(), 1);
    // Idle past the limit (kept well under the agent's own): replaced
    // before anything is written.
    client.idle_for(REUSE_IDLE);
    client.lock_keys().unwrap();
    assert_eq!(proxy.connections(), 2);
    assert_eq!(proxy.passed(), proxy.seen(), "nothing sent twice");
}

#[test]
fn a_stateless_request_whose_connection_drops_unanswered_is_sent_again() {
    let dir = short_dir();
    let socket = start_agent(dir.path(), own_uid());
    let proxy = Proxy::start(dir.path(), socket);
    let client = CredAgentClient::at(proxy.socket.clone());
    assert!(!client.custody_status().unwrap().unlocked);
    assert!(!client.custody_status().unwrap().unlocked);
    // The connection drops after the request was written, before any
    // byte of the reply: the agent never acted, and reading again is safe.
    proxy.swallow_next();
    assert!(!client.custody_status().unwrap().unlocked);
    assert_eq!(proxy.seen(), ["custody_status"; 4]);
    assert_eq!(proxy.passed(), ["custody_status"; 3]);
    assert_eq!(proxy.connections(), 2);
    assert_eq!(client.traffic().connections(), 2);
}

/// A connection that never answered (here: a client without a build check,
/// so its first request is the connection's first) may be one the agent
/// never served at all: even a stateless request dropped on it is an error,
/// never sent again.
#[test]
fn a_request_on_a_connection_that_never_answered_is_never_sent_again() {
    let dir = short_dir();
    let socket = start_agent(dir.path(), own_uid());
    let proxy = Proxy::start(dir.path(), socket);
    let client = CredAgentClient::at(proxy.socket.clone());
    proxy.swallow_next();
    let error = format!("{:#}", client.custody_status().err().unwrap());
    assert!(error.contains("closed the connection"), "{error}");
    let (seen, passed) = (proxy.seen(), proxy.passed());
    assert_eq!(Proxy::count(&seen, "custody_status"), 1, "{seen:?}");
    assert_eq!(Proxy::count(&passed, "custody_status"), 0, "{passed:?}");
    // The next request works on a new connection.
    assert!(!client.custody_status().unwrap().unlocked);
    assert_eq!(Proxy::count(&proxy.passed(), "custody_status"), 1);
}

#[test]
fn a_request_that_changes_the_agent_is_never_sent_again() {
    let dir = short_dir();
    let socket = start_agent(dir.path(), own_uid());
    let proxy = Proxy::start(dir.path(), socket);
    let client = CredAgentClient::at(proxy.socket.clone());
    assert!(!client.custody_status().unwrap().unlocked);
    assert!(!client.custody_status().unwrap().unlocked);
    proxy.swallow_next();
    let error = format!("{:#}", client.lock_keys().err().unwrap());
    assert!(error.contains("closed the connection"), "{error}");
    // Seen once, never passed to the agent, never resent (the status
    // that explains the error asks for the agent's version).
    let (seen, passed) = (proxy.seen(), proxy.passed());
    assert_eq!(Proxy::count(&seen, "lock"), 1, "{seen:?}");
    assert_eq!(Proxy::count(&passed, "lock"), 0, "{passed:?}");
    // The next request works on a new connection.
    client.lock_keys().unwrap();
    assert_eq!(Proxy::count(&proxy.passed(), "lock"), 1);
}

#[test]
fn a_stateless_request_goes_at_most_once_more() {
    let dir = short_dir();
    let socket = start_agent(dir.path(), own_uid());
    let proxy = Proxy::start(dir.path(), socket);
    let client = CredAgentClient::at(proxy.socket.clone()).checking_build(build_id());
    assert!(!client.custody_status().unwrap().unlocked);
    // Dropped on the kept connection, then again on the new (checked) one:
    // written twice, never a third time.
    proxy.swallow_ops("custody_status", 2);
    let error = format!("{:#}", client.custody_status().err().unwrap());
    assert!(error.contains("closed the connection"), "{error}");
    assert_eq!(Proxy::count(&proxy.seen(), "custody_status"), 3);
    assert_eq!(Proxy::count(&proxy.passed(), "custody_status"), 1);
}

#[test]
fn a_lock_between_two_requests_on_one_connection_is_seen() {
    let dir = short_dir();
    let (_device, socket) = served_device(dir.path());
    let client = CredAgentClient::at(socket.clone()).checking_build(build_id());
    seal_one(&client).unwrap();
    CredAgentClient::at(socket.clone()).lock_keys().unwrap();
    let error = format!("{:#}", seal_one(&client).err().unwrap());
    assert!(error.contains(crate::memory::cred_agent::LOCKED), "{error}");
    assert_eq!(client.traffic().connections(), 1, "the same connection");
    // `atem cred lock` stops the agent: the client's connection closes
    // and nothing answers any more.
    assert!(CredAgentClient::at(socket.clone()).lock_and_stop().unwrap());
    let error = format!("{:#}", seal_one(&client).err().unwrap());
    assert!(error.contains("isn't running"), "{error}");
}

/// Another build's unlocked agent, as it answers `status`: with a field
/// this build doesn't know, and without `custodian_held`.
const OTHER_UNLOCKED: &str = r#"{"v":2,"ok":true,"reply":{"kind":"status","unlocked":true,"storage_kid":"0a1b2c3d","a_field_of_that_build":true,"build":"0.0.0+other"}}"#;

#[test]
fn an_agent_restarted_as_another_build_is_checked_on_the_new_connection() {
    let dir = short_dir();
    let (socket, stopped) = start_stoppable_agent(dir.path());
    let client = CredAgentClient::at(socket.clone()).checking_build(build_id());
    assert!(!client.status().unwrap().older_build);
    assert_eq!(client.older_build_warning(), None);
    assert!(CredAgentClient::at(socket.clone()).lock_and_stop().unwrap());
    stopped.recv_timeout(Duration::from_secs(3)).unwrap();
    // Another build's agent, already unlocked, now serves the socket.
    start_scripted_agent(dir.path(), OTHER_UNLOCKED, OTHER_DONE);
    let status = client.status().unwrap();
    assert!(status.older_build && status.unlocked);
    assert_eq!(
        client.older_build_warning().as_deref(),
        Some(crate::memory::cred_agent::OLDER_BUILD)
    );
    assert_eq!(
        client.traffic().probes(),
        2,
        "checked again after reconnecting"
    );
}

#[test]
fn a_client_reconnects_to_a_restarted_agent_process_and_checks_it_again() {
    let dir = short_dir();
    let home = dir.path().join("home");
    let run = dir.path().join("run");
    std::fs::create_dir_all(&home).unwrap();
    make_private(&run);
    let config = home.join(".config").join("atem");
    let finding = || CredAgentClient::finding(&config, Some(run.clone().into_os_string()), None);
    let started = |log: &str| {
        let log = std::fs::read_to_string(dir.path().join(log)).unwrap_or_default();
        format!("the agent never answered; its log:\n{log}")
    };
    let first = cred_agent_process(&home, &run, &dir.path().join("a.log"));
    assert!(
        eventually(|| finding().is_running()),
        "{}",
        started("a.log")
    );
    let build = finding().status().unwrap().build;
    let client = finding().checking_build(&build);
    for _ in 0..3 {
        assert!(!client.status().unwrap().unlocked);
    }
    assert_eq!(client.traffic().connections(), 1);
    assert_eq!(client.traffic().probes(), 1);
    drop(first);
    let _second = cred_agent_process(&home, &run, &dir.path().join("b.log"));
    assert!(
        eventually(|| finding().is_running()),
        "{}",
        started("b.log")
    );
    assert!(!client.status().unwrap().unlocked);
    assert_eq!(client.traffic().connections(), 2);
    assert_eq!(client.traffic().probes(), 2);
    assert_eq!(client.older_build_warning(), None, "the same build");
}

/// An agent that closes every connection after its first reply (no released
/// build does: v0.6.11 to v0.8.3 all serve several requests per
/// connection), answering `status` as this build; the ops of the request
/// lines it read.
fn start_one_reply_agent(dir: &Path) -> (PathBuf, Arc<Mutex<Vec<String>>>) {
    let socket = sock(&dir.join("run"));
    make_private(socket.parent().unwrap());
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let status = format!(
        r#"{{"v":2,"ok":true,"reply":{{"kind":"status","unlocked":true,"storage_kid":"0a1b2c3d","custodian_held":true,"build":"{}"}}}}"#,
        build_id()
    );
    let read = Arc::new(Mutex::new(Vec::new()));
    let seen = read.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { return };
            let mut line = String::new();
            if BufReader::new(&stream).read_line(&mut line).unwrap_or(0) == 0 {
                continue;
            }
            seen.lock().unwrap().push(op_of(&line));
            let reply = if line.contains("\"op\":\"status\"") {
                status.as_str()
            } else {
                OTHER_DONE
            };
            let _ = (&stream).write_all(format!("{reply}\n").as_bytes());
        }
    });
    (socket, read)
}

#[test]
fn an_agent_that_closes_after_each_reply_gets_a_clean_error() {
    // As `autostart` makes clients: it may start an agent (never needed
    // here) and checks the build on each new connection. The build check
    // takes each connection's only reply, so every request after it fails,
    // promptly, and one that changes the agent is never sent again.
    let dir = short_dir();
    let (socket, read) = start_one_reply_agent(dir.path());
    let client = CredAgentClient::with_launcher(
        socket,
        Box::new(|| -> Result<()> { panic!("an agent answers") }),
    )
    .checking_build(build_id());
    let started = std::time::Instant::now();
    let error = format!("{:#}", client.lock_keys().err().unwrap());
    assert!(error.contains("closed the connection"), "{error}");
    let error = format!("{:#}", client.custody_status().err().unwrap());
    assert!(error.contains("closed the connection"), "{error}");
    assert!(started.elapsed() < Duration::from_secs(5), "no hang");
    // The agent read build checks (and the statuses that explain the
    // errors) only: the lock never reached it, let alone twice. The
    // stateless request was written twice (once more, as for any agent).
    let read = read.lock().unwrap().clone();
    assert!(read.iter().all(|op| op == "status"), "{read:?}");
    assert_eq!(client.traffic().probes(), 3, "a check per new connection");
}

/// Whether `needle` occurs in `bytes`.
pub(super) fn holds(bytes: &[u8], needle: &[u8]) -> bool {
    bytes.windows(needle.len()).any(|window| window == needle)
}

/// Reads `bytes` into `lines` the way the agent does: into the chunk, or
/// the rest of the body of a frame being read, as much as it takes.
pub(super) fn feed(lines: &mut Lines, mut bytes: &[u8]) {
    while !bytes.is_empty() {
        let buffer = lines.buffer();
        let n = buffer.len().min(bytes.len());
        buffer[..n].copy_from_slice(&bytes[..n]);
        lines.take(n);
        bytes = &bytes[n..];
    }
}

#[test]
fn an_answered_request_leaves_nothing_in_the_agents_connection_buffers() {
    let request = br#"{"op":"load_unlocked","device":"SECRET-DEVICE-KEY","storage_key":"SECRET-STORAGE-KEY","v":2}
"#;
    let mut lines = Lines::new();
    feed(&mut lines, request);
    assert_eq!(&lines.next_line().unwrap()[..], &request[..]);
    assert!(lines.next_line().is_none());
    lines.settle();
    let retained = lines.retained(request.len());
    assert!(
        !holds(&retained, b"SECRET"),
        "{}",
        String::from_utf8_lossy(&retained)
    );
    assert!(retained.iter().all(|byte| *byte == 0));
}

#[test]
fn the_next_requests_first_bytes_stay_and_nothing_of_the_answered_one() {
    let first = br#"{"op":"load_unlocked","device":"SECRET-ONE","v":2}
"#;
    let next = br#"{"op":"status""#;
    let mut lines = Lines::new();
    feed(&mut lines, &[&first[..], &next[..]].concat());
    assert_eq!(&lines.next_line().unwrap()[..], &first[..]);
    assert!(lines.next_line().is_none());
    lines.settle();
    let retained = lines.retained(first.len() + next.len());
    assert!(
        !holds(&retained, b"SECRET-ONE"),
        "{}",
        String::from_utf8_lossy(&retained)
    );
    assert_eq!(&retained[..next.len()], &next[..]);
    feed(&mut lines, b",\"v\":2}\n");
    assert_eq!(
        &lines.next_line().unwrap()[..],
        b"{\"op\":\"status\",\"v\":2}\n"
    );
}

#[test]
fn a_big_answered_request_gives_its_buffer_back() {
    let big = format!(
        "{{\"op\":\"key_put\",\"grants\":\"SECRET-{}\",\"v\":2}}\n",
        "x".repeat(20 << 10)
    );
    let mut lines = Lines::new();
    feed(&mut lines, big.as_bytes());
    assert_eq!(&lines.next_line().unwrap()[..], big.as_bytes());
    lines.settle();
    // The grown buffer went (wiped as it was dropped); the chunk is wiped.
    assert_eq!(lines.pending.0.capacity(), 4096);
    assert!(lines.retained(0).iter().all(|byte| *byte == 0));
}

/// An agent for the key files in `dir`, served on its own thread, whose
/// connections report what they hold once they have answered.
pub(super) fn start_reporting_agent(dir: &Path) -> (PathBuf, HeldLog) {
    let socket = sock(&dir.join("run"));
    let paths = CredPaths::in_dir(dir);
    let held = Arc::new(Mutex::new(Vec::new()));
    let (ready, started) = std::sync::mpsc::channel();
    let (path, log) = (socket.clone(), held.clone());
    std::thread::spawn(move || {
        SETTLED.with(|settled| *settled.borrow_mut() = Some(log));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let listener = bind(&path).unwrap();
            let agent = Arc::new(Mutex::new(CredAgent::new(paths).unwrap()));
            ready.send(()).unwrap();
            let _ = serve(listener, agent, own_uid()).await;
        });
    });
    started.recv().unwrap();
    (socket, held)
}

#[test]
fn the_agent_wipes_what_a_request_left_once_it_has_answered() {
    let dir = short_dir();
    let (socket, held) = start_reporting_agent(dir.path());
    let client = CredAgentClient::at(socket);
    let secret = || Zeroizing::new("SECRET-KEY".to_string());
    // Read and answered: keys that don't read are refused.
    let refused = client.call(Request::LoadUnlocked {
        device_id: "dev".into(),
        device: secret(),
        device_sign: secret(),
        unlock_auth: secret(),
        storage_kid: "abcd1234".into(),
        storage_key: secret(),
    });
    assert!(refused.is_err());
    assert!(eventually(|| !held.lock().unwrap().is_empty()));
    for bytes in held.lock().unwrap().iter() {
        assert!(
            !holds(bytes, b"SECRET-KEY"),
            "{}",
            String::from_utf8_lossy(bytes)
        );
        assert!(bytes.iter().all(|byte| *byte == 0));
    }
}

#[test]
fn a_kept_connection_holds_no_reply_bytes_after_a_request() {
    let dir = short_dir();
    let client = CredAgentClient::at(start_agent(dir.path(), own_uid()));
    assert!(!client.status().unwrap().unlocked);
    assert!(!client.custody_status().unwrap().unlocked);
    assert_eq!(client.kept_unread(), Some(0), "kept, nothing unread");
    // An agent that sends more than one line for a request: the reply is
    // refused and its connection not kept.
    let other = short_dir();
    let doubled = r#"{"v":2,"ok":true,"reply":{"kind":"done"}}
{"v":2,"ok":true,"reply":{"kind":"done"}}"#;
    let client = CredAgentClient::at(start_scripted_agent(other.path(), doubled, doubled));
    assert!(client.lock_keys().is_err());
    assert_eq!(client.kept_unread(), None, "not kept");
}

#[test]
fn clients_that_may_start_an_agent_and_clients_that_never_do_are_shared_apart() {
    let dir = short_dir();
    let paths = CredPaths::in_dir(&dir.path().join("config"));
    let run = dir.path().join("run");
    make_private(&run);
    let never = || CredAgentClient::for_paths(&paths, Some(run.clone().into_os_string()), None);
    let starting = || {
        CredAgentClient::for_paths(
            &paths,
            Some(run.clone().into_os_string()),
            Some(Box::new(|| -> Result<()> { Ok(()) })),
        )
        .waiting(Duration::from_millis(100))
    };
    let first = shared(never());
    assert!(Arc::ptr_eq(&first, &shared(never())));
    assert!(!Arc::ptr_eq(&first, &shared(starting())));
    // `running_agent`'s client never starts one.
    let error = format!("{:#}", first.status().err().unwrap());
    assert!(error.contains("isn't running"), "{error}");
}

// ───────────── the wait for an agent this client started (F7) ─────────────

use std::sync::atomic::{AtomicUsize, Ordering};

/// A launcher that starts an in-process agent for `dir` `delay` from now and
/// returns at once, as spawning a process does; counts its calls.
fn spawning_after(dir: &Path, delay: Duration, launches: &Arc<AtomicUsize>) -> Launcher {
    let (dir, launches) = (dir.to_path_buf(), launches.clone());
    Box::new(move || {
        launches.fetch_add(1, Ordering::SeqCst);
        let dir = dir.clone();
        std::thread::spawn(move || {
            std::thread::sleep(delay);
            start_agent(&dir, own_uid());
        });
        Ok(())
    })
}

/// A launcher that starts nothing; counts its calls.
fn spawning_nothing(launches: &Arc<AtomicUsize>) -> Launcher {
    let launches = launches.clone();
    Box::new(move || {
        launches.fetch_add(1, Ordering::SeqCst);
        Ok(())
    })
}

/// A socket file nobody listens on, as a dead agent leaves it. A process
/// another test starts meanwhile has a copy of the listener until its program
/// runs: the socket answers that long.
fn leave_stale_socket(socket: &Path) {
    use std::os::unix::net::{UnixListener, UnixStream};
    make_private(socket.parent().unwrap());
    drop(UnixListener::bind(socket).unwrap());
    let until = std::time::Instant::now() + Duration::from_secs(10);
    while UnixStream::connect(socket).is_ok() {
        assert!(std::time::Instant::now() < until, "someone listens");
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(socket.exists());
}

/// A launcher that starts an in-process agent for `dir` before it returns
/// (it listens before the client's first look); counts its calls.
fn spawning_now(dir: &Path, launches: &Arc<AtomicUsize>) -> Launcher {
    let (dir, launches) = (dir.to_path_buf(), launches.clone());
    Box::new(move || {
        launches.fetch_add(1, Ordering::SeqCst);
        start_agent(&dir, own_uid());
        Ok(())
    })
}

#[test]
fn an_agent_that_comes_up_at_once_is_reached_without_the_old_fixed_wait() {
    // The client used to sleep 100 ms before its first look at an agent it
    // had just started, however quickly it came up. Now it sleeps the
    // schedule's first pause (5 ms) and finds an agent already listening.
    // The pauses it actually slept are checked, not the wall clock, so a
    // loaded host can't make this flaky and a fixed wait can't pass.
    let dir = short_dir();
    let launches = Arc::new(AtomicUsize::new(0));
    let client = CredAgentClient::with_launcher(
        sock(&dir.path().join("run")),
        spawning_now(dir.path(), &launches),
    );
    assert!(!client.status().unwrap().unlocked);
    assert_eq!(launches.load(Ordering::SeqCst), 1);
    assert_eq!(client.traffic().polls(), 1, "found at the first look");
    assert_eq!(client.traffic().pauses(), [Duration::from_millis(5)]);
}

#[test]
fn an_agent_that_starts_slowly_is_reached_at_the_next_look() {
    // Up only once the client has looked 12 times (past the 5 ms looks into
    // the 10 ms ones, about 70 ms in on an idle host; the old fixed wait
    // looked every 100 ms): it is found at the next look after it listens,
    // however slow the host, and every pause before it is the schedule's
    // (`start_poll_pause`), never a fixed wait.
    let dir = short_dir();
    let launches = Arc::new(AtomicUsize::new(0));
    // A wait long enough that no pause is cut short by its end.
    let client = Arc::new(
        CredAgentClient::with_launcher(sock(&dir.path().join("run")), spawning_nothing(&launches))
            .waiting(Duration::from_secs(60)),
    );
    let starter = {
        let (client, dir) = (client.clone(), dir.path().to_path_buf());
        std::thread::spawn(move || {
            while client.traffic().polls() < 12 {
                std::thread::sleep(Duration::from_millis(1));
            }
            start_agent(&dir, own_uid());
            // The looks made by the time it listens.
            client.traffic().polls()
        })
    };
    assert!(!client.status().unwrap().unlocked);
    let listening = starter.join().unwrap();
    let found = client.traffic().polls();
    assert_eq!(launches.load(Ordering::SeqCst), 1, "one start, one agent");
    assert!(found >= 12, "found at look {found}, before it listened");
    assert!(
        found <= listening + 1,
        "found at look {found}; it listened by look {listening}"
    );
    let pauses = client.traffic().pauses();
    assert_eq!(pauses.len(), found);
    for (look, pause) in pauses.iter().enumerate() {
        assert_eq!(
            *pause,
            start_poll_pause(look),
            "the pause before look {look}"
        );
    }
}

#[test]
fn a_stale_socket_file_is_not_an_agent_and_is_replaced_by_the_one_that_starts() {
    let dir = short_dir();
    let socket = sock(&dir.path().join("run"));
    leave_stale_socket(&socket);
    let launches = Arc::new(AtomicUsize::new(0));
    let client = CredAgentClient::with_launcher(
        socket,
        spawning_after(dir.path(), Duration::from_millis(60), &launches),
    );
    // The refused connections while the file is stale are "not yet".
    assert!(!client.status().unwrap().unlocked);
    assert_eq!(launches.load(Ordering::SeqCst), 1);
}

#[test]
fn no_agent_within_the_wait_is_todays_error_after_that_wait() {
    let dir = short_dir();
    let socket = sock(&dir.path().join("run"));
    leave_stale_socket(&socket);
    let launches = Arc::new(AtomicUsize::new(0));
    let wait = Duration::from_millis(300);
    let client = CredAgentClient::with_launcher(socket.clone(), spawning_nothing(&launches))
        .waiting(wait)
        .logging_to(dir.path().join("agent.log"));
    let started = std::time::Instant::now();
    let error = format!("{:#}", client.status().err().unwrap());
    let took = started.elapsed();
    assert_eq!(
        error,
        format!(
            "the cred agent didn't start; see {}",
            dir.path().join("agent.log").display()
        )
    );
    assert_eq!(
        launches.load(Ordering::SeqCst),
        1,
        "started once, then polled"
    );
    assert!(took >= wait, "gave up after {took:?}");
    assert!(
        took < wait + Duration::from_secs(2),
        "gave up after {took:?}"
    );
    assert!(
        socket.exists(),
        "the stale file is not the client's to remove"
    );
}

#[test]
fn a_running_agent_is_neither_started_again_nor_waited_for() {
    let dir = short_dir();
    let socket = start_agent(dir.path(), own_uid());
    let launches = Arc::new(AtomicUsize::new(0));
    let client = CredAgentClient::with_launcher(socket, spawning_nothing(&launches))
        .waiting(Duration::from_millis(50));
    for _ in 0..3 {
        assert!(!client.status().unwrap().unlocked);
    }
    // Another client of the same agent, with its own connection.
    let (socket, other) = (sock(&dir.path().join("run")), Arc::new(AtomicUsize::new(0)));
    let second = CredAgentClient::with_launcher(socket, spawning_nothing(&other));
    assert!(!second.status().unwrap().unlocked);
    assert_eq!(launches.load(Ordering::SeqCst), 0);
    assert_eq!(other.load(Ordering::SeqCst), 0);
}

#[test]
fn a_listener_of_another_user_that_appears_is_refused_not_polled_past() {
    let dir = short_dir();
    let launches = Arc::new(AtomicUsize::new(0));
    let client = CredAgentClient::with_launcher(
        sock(&dir.path().join("run")),
        spawning_after(dir.path(), Duration::ZERO, &launches),
    )
    .expecting_uid(own_uid() + 1)
    .waiting(Duration::from_secs(20));
    let started = std::time::Instant::now();
    let error = format!("{:#}", client.status().err().unwrap());
    assert!(error.contains("served by another user"), "{error}");
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "not the end of the wait"
    );
    assert_eq!(launches.load(Ordering::SeqCst), 1);
}

#[test]
fn the_polls_of_a_started_agent_begin_at_5_ms_and_back_off_to_the_old_interval() {
    let pauses: Vec<Duration> = (0..40).map(start_poll_pause).collect();
    assert_eq!(pauses[0], Duration::from_millis(5));
    assert!(
        pauses.windows(2).all(|pair| pair[0] <= pair[1]),
        "{pauses:?}"
    );
    assert_eq!(pauses[pauses.len() - 1], START_POLL_MAX);
    assert_eq!(START_POLL_MAX, Duration::from_millis(100), "the old poll");
    // An agent within its 25 ms startup budget is found within one 5 ms step.
    let mut at = Duration::ZERO;
    for pause in &pauses {
        at += *pause;
        if at <= Duration::from_millis(40) {
            assert_eq!(*pause, Duration::from_millis(5), "{pauses:?}");
        }
    }
}

// ───────────── "not running" only when proven (macOS error mapping) ─────────────

#[test]
fn only_a_missing_or_refused_socket_proves_no_agent() {
    use std::io::{Error, ErrorKind};
    for kind in [ErrorKind::NotFound, ErrorKind::ConnectionRefused] {
        assert!(proves_absent(&Error::from(kind)), "{kind:?}");
    }
    // What macOS answers for a peer that closed or a listener closing, and
    // anything else: they may hide a running, unlocked agent.
    for kind in [
        ErrorKind::NotConnected,
        ErrorKind::ConnectionReset,
        ErrorKind::ConnectionAborted,
        ErrorKind::BrokenPipe,
        ErrorKind::PermissionDenied,
        ErrorKind::WouldBlock,
        ErrorKind::InvalidInput,
        ErrorKind::Other,
    ] {
        assert!(!proves_absent(&Error::from(kind)), "{kind:?}");
    }
    for errno in [libc::ENOTCONN, libc::ECONNRESET, libc::EPIPE, libc::EINVAL] {
        assert!(!proves_absent(&Error::from_raw_os_error(errno)), "{errno}");
    }
    assert!(proves_absent(&Error::from_raw_os_error(libc::ENOENT)));
    assert!(proves_absent(&Error::from_raw_os_error(libc::ECONNREFUSED)));
    // A peer gone (the agent's side: a client that left before it was served).
    assert!(peer_gone(&Error::from_raw_os_error(libc::ENOTCONN)));
    assert!(peer_gone(&Error::from_raw_os_error(libc::ECONNRESET)));
    assert!(!peer_gone(&Error::from_raw_os_error(libc::EACCES)));
}

#[test]
fn an_agent_that_cannot_be_reached_is_never_taken_for_none() {
    if running_as_root() {
        return;
    }
    let dir = short_dir();
    let socket = start_agent(dir.path(), own_uid());
    let client = CredAgentClient::at(socket.clone());
    assert!(client.probe().unwrap(), "running");
    // Its socket can't be reached (here: its directory can't be searched,
    // EACCES; on macOS also a reset or not-connected socket).
    let blocked = Unreadable::new(socket.parent().unwrap());
    let error = format!("{:#}", client.probe().err().unwrap());
    assert!(error.contains("could not reach the cred agent"), "{error}");
    assert!(client.answers(), "`running_agent` hands it out, not `None`");
    assert!(!client.wait_gone(Duration::from_millis(200)), "not gone");
    // `atem cred lock` reports the failure, never "no cred agent was running".
    let message = format!(
        "{:#}",
        crate::memory::unlock::lock_keys_message(Some(&client))
            .err()
            .unwrap()
    );
    assert!(message.starts_with("Not locked"), "{message}");
    drop(blocked);
    // A missing socket, or one nobody listens on, proves no agent.
    let gone = short_dir();
    assert!(
        !CredAgentClient::at(gone.path().join("none.sock"))
            .probe()
            .unwrap()
    );
    let stale = sock(&gone.path().join("run"));
    leave_stale_socket(&stale);
    let stale_client = CredAgentClient::at(stale);
    assert!(!stale_client.probe().unwrap());
    assert!(!stale_client.answers());
    assert!(stale_client.wait_gone(Duration::ZERO));
    // A listener of another user is an error too.
    let other = CredAgentClient::at(socket).expecting_uid(own_uid() + 1);
    assert!(other.probe().is_err());
}

#[test]
fn an_unreachable_recorded_agent_is_not_hidden_by_a_missing_default_socket() {
    // The agent records its socket (`agent.socket`); a client from another
    // session looks there first, then at its own runtime dir's path.
    if running_as_root() {
        return;
    }
    let dir = short_dir();
    let config = dir.path().join("config");
    let paths = CredPaths::in_dir(&config);
    crate::paths::create_private_dir(&paths.dir).unwrap();
    let elsewhere = start_agent(&dir.path().join("a"), own_uid());
    {
        use std::os::unix::ffi::OsStrExt;
        crate::memory::crypto::write_private(&paths.agent_socket, elsewhere.as_os_str().as_bytes())
            .unwrap();
    }
    let run = dir.path().join("rb");
    make_private(&run);
    let client = CredAgentClient::for_paths(&paths, Some(run.into_os_string()), None);
    assert!(client.probe().unwrap());
    let _blocked = Unreadable::new(elsewhere.parent().unwrap());
    // The default path is missing, but the recorded agent may be running.
    assert!(client.probe().is_err());
    assert!(client.answers());
}

/// Root searches a 0o000 directory anyway: the permission-denied cases
/// can't be set up (a container run as root).
fn running_as_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

/// A client of the key files in `config` (it never starts an agent, as
/// `running_agent`'s), from a session whose runtime dir is `run`.
fn never_starting(config: &Path, run: &Path) -> CredAgentClient {
    CredAgentClient::finding(config, Some(run.as_os_str().to_owned()), None)
}

/// The runtime sees the lock `atem cred lock` wrote and may stop the agent
/// before the command does: the host is locked, and the command says so.
#[test]
fn an_agent_another_process_stopped_first_is_locked() {
    let dir = short_dir();
    let socket = start_agent(dir.path(), own_uid());
    let command = CredAgentClient::at(socket.clone());
    assert!(command.status().is_ok(), "it runs");
    assert!(CredAgentClient::at(socket).lock_and_stop().unwrap());
    let message = crate::memory::unlock::lock_keys_message(Some(&command)).unwrap();
    assert!(message.starts_with("Locked"), "{message}");
}

#[test]
fn a_held_key_directory_lock_is_never_reported_as_no_agent() {
    use crate::memory::unlock::lock_keys_message;
    let dir = short_dir();
    let config = dir.path().join("config");
    let paths = CredPaths::in_dir(&config);
    let run = dir.path().join("run");
    make_private(&run);
    // An agent holds the key files but answers on no socket: none there,
    // then a socket nobody listens on (refused, as macOS also answers a
    // live agent behind a full accept queue).
    let held = lock_key_dir(&paths, Duration::ZERO).unwrap();
    let socket = sock(&run);
    for refused in [false, true] {
        if refused {
            leave_stale_socket(&socket);
        }
        let client = never_starting(&config, &run);
        assert!(!client.probe().unwrap(), "nothing answers");
        assert!(client.answers(), "`running_agent` hands it out");
        let message = format!("{:#}", lock_keys_message(Some(&client)).err().unwrap());
        assert!(message.starts_with("Not locked"), "{message}");
        assert!(message.contains("holds the key files"), "{message}");
        let io = if refused { "refused" } else { "No such file" };
        assert!(
            message.contains(io),
            "the socket's own error kept: {message}"
        );
    }
    // One that is stopping: it lets go of the key files while `atem cred
    // lock` waits, and is reported gone (never "Not locked").
    let releaser = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        drop(held);
    });
    let client = never_starting(&config, &run);
    let message = lock_keys_message(Some(&client)).unwrap();
    assert!(message.starts_with("Locked"), "{message}");
    releaser.join().unwrap();
    // Free and nothing answers: no agent, for `running_agent` too.
    assert!(!never_starting(&config, &run).answers());
}

#[test]
fn a_stale_record_names_itself_and_a_free_key_directory_lets_an_agent_start() {
    if running_as_root() {
        return;
    }
    let dir = short_dir();
    let config = dir.path().join("config");
    let paths = CredPaths::in_dir(&config);
    crate::paths::create_private_dir(&paths.dir).unwrap();
    // The record names a socket that answers with an error proving nothing
    // (its directory can't be searched); no agent holds the key files.
    let gone = dir.path().join("gone");
    make_private(&gone);
    let recorded = sock(&gone);
    {
        use std::os::unix::ffi::OsStrExt;
        crate::memory::crypto::write_private(&paths.agent_socket, recorded.as_os_str().as_bytes())
            .unwrap();
    }
    drop(lock_key_dir(&paths, Duration::ZERO).unwrap());
    let _blocked = Unreadable::new(&gone);
    let run = dir.path().join("run");
    make_private(&run);
    // A client that never starts one says what to remove.
    let error = format!(
        "{:#}",
        never_starting(&config, &run).status().err().unwrap()
    );
    assert!(
        error.contains(&paths.agent_socket.display().to_string()),
        "{error}"
    );
    assert!(
        error.contains("remove that file if no cred agent runs"),
        "{error}"
    );
    // One that may start one does: nothing holds the key files.
    let launches = Arc::new(AtomicUsize::new(0));
    let client = CredAgentClient::finding(
        &config,
        Some(run.clone().into_os_string()),
        Some(spawning_now(dir.path(), &launches)),
    );
    assert!(!client.status().unwrap().unlocked);
    assert_eq!(launches.load(Ordering::SeqCst), 1);
}
